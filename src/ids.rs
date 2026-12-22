//! Watching for Wi-Fi attacks in monitor mode (defensive only): it listens
//! and raises findings; it never transmits.
//!
//! Each rule looks for a pattern that ordinary networks don't produce:
//!
//! * **Disconnect flood**: many deauthentication / disassociation frames for
//!   one access point in a short time (knocks devices off a network).
//! * **Fake network flood**: many new access points appearing at once
//!   (beacon-flood tools).
//! * **Join flood**: many different devices authenticating to one access
//!   point at once (overloads it).
//! * **Evil twin**: a network name that is protected on one access point but
//!   open (or WEP / WPA1) on another.
//! * **Cloned access point**: one address advertised with different channels
//!   or security, switching back and forth (two radios using one address).
//! * **Answers for many networks**: one address advertising several network
//!   names (rogue access points that impersonate whatever devices ask for).
//!
//! Every table is bounded, so a flood of random addresses can't grow memory.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime};

use crate::ap::{SecLevel, format_mac};
use crate::frames::{self, Frame, Mac};

const WINDOW: Duration = Duration::from_secs(10);
const KICK_FLOOD: usize = 20;
const KICK_FLOOD_BROADCAST: usize = 5;
const BEACON_FLOOD: usize = 20;
/// The first sweep of the channels finds every real network at once.
const WARMUP: Duration = Duration::from_secs(30);
const JOIN_FLOOD: usize = 30;
const NAMES_WINDOW: Duration = Duration::from_secs(120);
const MANY_NAMES: usize = 3;
const CLONE_WINDOW: Duration = Duration::from_secs(60);
/// A real access point changing channel once is fine; flipping isn't.
const CLONE_CHANGES: usize = 2;
/// A finding quiet for this long is over; a new one starts afresh.
const INCIDENT_GAP: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 4096;
const MAX_FINDINGS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Warning,
    Danger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Threat {
    DisconnectFlood,
    FakeNetworkFlood,
    JoinFlood,
    EvilTwin,
    ClonedAp,
    ManyNames,
}

impl Threat {
    pub fn title(self) -> &'static str {
        match self {
            Threat::DisconnectFlood => "Disconnect flood",
            Threat::FakeNetworkFlood => "Fake network flood",
            Threat::JoinFlood => "Join flood",
            Threat::EvilTwin => "Possible evil twin",
            Threat::ClonedAp => "Cloned access point",
            Threat::ManyNames => "Access point answering for many networks",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Threat::DisconnectFlood => {
                "Deauthentication / disassociation frames knock devices off a network. A few are \
                 normal; a stream of them is a denial-of-service attack, often used to make \
                 devices reconnect to a fake network or to capture their handshakes."
            }
            Threat::FakeNetworkFlood => {
                "Many access points appearing at once is how beacon-flood tools fill network \
                 lists with fake names."
            }
            Threat::JoinFlood => {
                "Many different devices trying to join one access point at once overloads it so \
                 real devices can't connect."
            }
            Threat::EvilTwin => {
                "A copy of a protected network without its protection lets an attacker see the \
                 traffic of devices that join it. It can also be a guest network that happens to \
                 share the name."
            }
            Threat::ClonedAp => {
                "Two radios advertising the same address with different settings usually means \
                 one of them is impersonating the other."
            }
            Threat::ManyNames => {
                "Answering to several network names from one address is how rogue access points \
                 (KARMA, Wi-Fi Pineapple) lure devices that look for networks they know."
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub threat: Threat,
    pub severity: Severity,
    /// What was seen, in plain words.
    pub detail: String,
    pub bssid: Option<Mac>,
    pub ssid: Option<String>,
    pub channel: Option<u32>,
    /// Frames (or networks) involved so far.
    pub count: u64,
    pub first: SystemTime,
    pub last: SystemTime,
    pub last_at: Instant,
}

/// What `on_*` needs to know about an access point.
#[derive(Clone, Debug)]
pub struct ApInfo {
    pub bssid: Mac,
    pub ssid: Option<String>,
    pub channel: Option<u32>,
    pub sec_level: SecLevel,
    pub security: String,
}

#[derive(Default)]
struct Kicks {
    at: VecDeque<Instant>,
    broadcast: VecDeque<Instant>,
    targets: BTreeSet<Mac>,
    reasons: BTreeSet<u16>,
}

#[derive(Default)]
struct Advertised {
    last: Option<(u32, SecLevel)>,
    changes: VecDeque<Instant>,
    channels: BTreeSet<u32>,
    security: BTreeSet<String>,
}

#[derive(Default)]
pub struct Detector {
    started: Option<Instant>,
    kicks: HashMap<Mac, Kicks>,
    seen_aps: HashSet<Mac>,
    new_aps: VecDeque<Instant>,
    auths: HashMap<Mac, VecDeque<(Instant, Mac)>>,
    names: HashMap<Mac, VecDeque<(Instant, String)>>,
    advertised: HashMap<Mac, Advertised>,
    findings: HashMap<(Threat, String), Finding>,
    /// One-line messages for findings raised since the last `take_fresh`.
    fresh: Vec<String>,
}

fn push_window<T>(q: &mut VecDeque<(Instant, T)>, now: Instant, v: T, keep: Duration) {
    q.push_back((now, v));
    while q
        .front()
        .is_some_and(|(t, _)| now.duration_since(*t) > keep)
    {
        q.pop_front();
    }
}

fn push_times(q: &mut VecDeque<Instant>, now: Instant, keep: Duration) -> usize {
    q.push_back(now);
    while q.front().is_some_and(|t| now.duration_since(*t) > keep) {
        q.pop_front();
    }
    q.len()
}

/// Keep a per-address table bounded: drop everything if a flood of random
/// addresses fills it (the floods themselves are reported elsewhere).
fn bound<K, V>(m: &mut HashMap<K, V>) {
    if m.len() > MAX_TRACKED {
        m.clear();
    }
}

fn name(ssid: &Option<String>, bssid: &Mac) -> String {
    match ssid {
        Some(s) => format!("\"{s}\" ({})", format_mac(bssid)),
        None => format_mac(bssid),
    }
}

pub fn reason_text(code: u16) -> &'static str {
    match code {
        1 => "unspecified",
        2 => "previous authentication no longer valid",
        3 => "sender is leaving",
        4 => "inactivity",
        5 => "access point is full",
        6 => "not authenticated yet",
        7 => "not associated yet",
        8 => "sender is leaving the network",
        9 => "not authenticated",
        14 => "message integrity failure",
        15 => "4-way handshake timeout",
        23 => "802.1X authentication failed",
        _ => "other",
    }
}

impl Detector {
    /// Findings, most recent first.
    pub fn findings(&self) -> Vec<Finding> {
        let mut v: Vec<Finding> = self.findings.values().cloned().collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.last_at));
        v
    }

    pub fn take_fresh(&mut self) -> Vec<String> {
        std::mem::take(&mut self.fresh)
    }

    /// Note that capture is running (for the warm-up period).
    pub fn tick(&mut self, now: Instant) {
        self.started.get_or_insert(now);
    }

    #[allow(clippy::too_many_arguments)]
    fn raise(
        &mut self,
        threat: Threat,
        key: String,
        severity: Severity,
        detail: String,
        ap: Option<(&Mac, &Option<String>)>,
        channel: Option<u32>,
        count: u64,
        now: Instant,
    ) {
        let wall = SystemTime::now();
        let k = (threat, key);
        if let Some(f) = self.findings.get_mut(&k)
            && now.duration_since(f.last_at) < INCIDENT_GAP
        {
            f.detail = detail;
            f.count = f.count.max(count);
            f.severity = f.severity.max(severity);
            f.channel = channel.or(f.channel);
            f.last = wall;
            f.last_at = now;
            return;
        }
        if self.findings.len() >= MAX_FINDINGS {
            let oldest = self
                .findings
                .iter()
                .min_by_key(|(_, f)| f.last_at)
                .map(|(k, _)| k.clone());
            if let Some(o) = oldest {
                self.findings.remove(&o);
            }
        }
        self.fresh.push(format!("{}: {detail}", threat.title()));
        self.findings.insert(
            k,
            Finding {
                threat,
                severity,
                detail,
                bssid: ap.map(|(b, _)| *b),
                ssid: ap.and_then(|(_, s)| s.clone()),
                channel,
                count,
                first: wall,
                last: wall,
                last_at: now,
            },
        );
    }

    /// A deauthentication or disassociation frame.
    pub fn on_kick(
        &mut self,
        f: &Frame,
        ap_ssid: Option<String>,
        channel: Option<u32>,
        now: Instant,
    ) {
        self.tick(now);
        let Some(bssid) = f.addr3 else { return };
        bound(&mut self.kicks);
        let k = self.kicks.entry(bssid).or_default();
        let total = push_times(&mut k.at, now, WINDOW);
        let broadcast = if frames::is_group(&f.addr1) {
            push_times(&mut k.broadcast, now, WINDOW)
        } else {
            while k
                .broadcast
                .front()
                .is_some_and(|t| now.duration_since(*t) > WINDOW)
            {
                k.broadcast.pop_front();
            }
            k.broadcast.len()
        };
        if !frames::is_group(&f.addr1) && k.targets.len() < 64 {
            k.targets.insert(f.addr1);
        }
        if let Some(r) = f.body.get(..2) {
            k.reasons.insert(u16::from_le_bytes([r[0], r[1]]));
        }
        if total < KICK_FLOOD && broadcast < KICK_FLOOD_BROADCAST {
            return;
        }
        let aimed = match (broadcast > 0, k.targets.len()) {
            (true, _) => "aimed at every device on it (broadcast)".to_string(),
            (false, 1) => format!("aimed at {}", format_mac(k.targets.first().expect("one"))),
            (false, n) => format!("aimed at {n} devices"),
        };
        let reasons: Vec<String> = k
            .reasons
            .iter()
            .take(3)
            .map(|r| format!("{r} ({})", reason_text(*r)))
            .collect();
        let detail = format!(
            "{total} disconnect frames in 10 s for {}, {aimed}; reason {}",
            name(&ap_ssid, &bssid),
            reasons.join(", ")
        );
        let count = total as u64;
        self.raise(
            Threat::DisconnectFlood,
            format_mac(&bssid),
            Severity::Danger,
            detail,
            Some((&bssid, &ap_ssid)),
            channel,
            count,
            now,
        );
    }

    /// An authentication frame (a device starting to join).
    pub fn on_auth(
        &mut self,
        f: &Frame,
        ap_ssid: Option<String>,
        channel: Option<u32>,
        now: Instant,
    ) {
        self.tick(now);
        // Step 1 of open / shared-key / SAE authentication comes from the device.
        let step = f.body.get(2..4).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let (Some(ap), Some(sta), Some(1)) = (f.addr3, f.addr2, step) else {
            return;
        };
        if f.addr1 != ap {
            return;
        }
        bound(&mut self.auths);
        let q = self.auths.entry(ap).or_default();
        push_window(q, now, sta, WINDOW);
        let devices: HashSet<Mac> = q.iter().map(|(_, m)| *m).collect();
        if devices.len() < JOIN_FLOOD {
            return;
        }
        let detail = format!(
            "{} different devices tried to join {} in 10 s",
            devices.len(),
            name(&ap_ssid, &ap)
        );
        self.raise(
            Threat::JoinFlood,
            format_mac(&ap),
            Severity::Warning,
            detail,
            Some((&ap, &ap_ssid)),
            channel,
            devices.len() as u64,
            now,
        );
    }

    /// A beacon or probe response from `ap`; `same_name` are all access
    /// points currently known with the same network name (including it).
    pub fn on_ap(&mut self, ap: &ApInfo, first_time: bool, same_name: &[ApInfo], now: Instant) {
        self.tick(now);
        let started = *self.started.get_or_insert(now);

        // Fake network flood: many brand-new access points at once.
        if first_time && self.seen_aps.insert(ap.bssid) {
            if self.seen_aps.len() > 50_000 {
                self.seen_aps.clear();
            }
            let n = push_times(&mut self.new_aps, now, WINDOW);
            if n >= BEACON_FLOOD && now.duration_since(started) >= WARMUP {
                self.raise(
                    Threat::FakeNetworkFlood,
                    "flood".into(),
                    Severity::Danger,
                    format!("{n} new access points appeared within 10 s"),
                    None,
                    ap.channel,
                    n as u64,
                    now,
                );
            }
        }

        // One address, many names.
        if let Some(ssid) = ap.ssid.clone().filter(|s| !s.is_empty()) {
            bound(&mut self.names);
            let q = self.names.entry(ap.bssid).or_default();
            push_window(q, now, ssid, NAMES_WINDOW);
            let names: BTreeSet<&String> = q.iter().map(|(_, s)| s).collect();
            if names.len() >= MANY_NAMES {
                let list: Vec<String> = names.iter().take(5).map(|s| format!("\"{s}\"")).collect();
                let detail = format!(
                    "{} advertised {} different network names in 2 minutes: {}",
                    format_mac(&ap.bssid),
                    names.len(),
                    list.join(", ")
                );
                let n = names.len() as u64;
                self.raise(
                    Threat::ManyNames,
                    format_mac(&ap.bssid),
                    Severity::Danger,
                    detail,
                    Some((&ap.bssid, &None)),
                    ap.channel,
                    n,
                    now,
                );
            }
        }

        // Cloned access point: settings that keep switching.
        if let Some(ch) = ap.channel {
            bound(&mut self.advertised);
            let a = self.advertised.entry(ap.bssid).or_default();
            let now_adv = (ch, ap.sec_level);
            if a.last.is_some_and(|l| l != now_adv) {
                push_times(&mut a.changes, now, CLONE_WINDOW);
            }
            a.last = Some(now_adv);
            a.channels.insert(ch);
            if !ap.security.is_empty() && a.security.len() < 8 {
                a.security.insert(ap.security.clone());
            }
            while a
                .changes
                .front()
                .is_some_and(|t| now.duration_since(*t) > CLONE_WINDOW)
            {
                a.changes.pop_front();
            }
            if a.changes.len() >= CLONE_CHANGES {
                let chans: Vec<String> = a.channels.iter().map(u32::to_string).collect();
                let secs: Vec<&str> = a.security.iter().map(String::as_str).collect();
                let detail = format!(
                    "{} is advertised on channel {} with {} security, switching back and forth",
                    name(&ap.ssid, &ap.bssid),
                    chans.join(" and "),
                    secs.join(" / ")
                );
                let n = a.changes.len() as u64;
                self.raise(
                    Threat::ClonedAp,
                    format_mac(&ap.bssid),
                    Severity::Danger,
                    detail,
                    Some((&ap.bssid, &ap.ssid)),
                    ap.channel,
                    n,
                    now,
                );
            }
        }

        // Evil twin: same name, protected elsewhere, unprotected here.
        let Some(ssid) = &ap.ssid else { return };
        let Some(best) = same_name
            .iter()
            .filter(|o| o.bssid != ap.bssid)
            .max_by_key(|o| o.sec_level)
        else {
            return;
        };
        if best.sec_level >= SecLevel::Good && ap.sec_level <= SecLevel::Weak {
            let severity = if ap.sec_level == SecLevel::Open {
                Severity::Danger
            } else {
                Severity::Warning
            };
            let what = if ap.sec_level == SecLevel::Open {
                "as an open network".to_string()
            } else {
                format!("with weak {} security", ap.security)
            };
            let detail = format!(
                "\"{ssid}\" is advertised by {} {what}, while {} uses {}",
                format_mac(&ap.bssid),
                format_mac(&best.bssid),
                best.security
            );
            self.raise(
                Threat::EvilTwin,
                format_mac(&ap.bssid),
                severity,
                detail,
                Some((&ap.bssid, &ap.ssid)),
                ap.channel,
                1,
                now,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::synth::mgmt;
    use crate::frames::{BROADCAST, parse_80211};

    const AP: Mac = [0x02, 0, 0, 0, 0, 1];
    const STA: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn info(bssid: Mac, ssid: &str, ch: u32, sec: SecLevel) -> ApInfo {
        ApInfo {
            bssid,
            ssid: Some(ssid.into()),
            channel: Some(ch),
            sec_level: sec,
            security: match sec {
                SecLevel::Open => "Open",
                SecLevel::Weak => "WEP",
                SecLevel::Good => "WPA2",
                SecLevel::Strong => "WPA3",
            }
            .into(),
        }
    }

    #[test]
    fn disconnect_floods_but_not_the_odd_deauth() {
        let t = Instant::now();
        let mut d = Detector::default();
        let deauth = |to: Mac| mgmt(12, to, AP, AP, &7u16.to_le_bytes());
        // A few ordinary disconnects: nothing.
        for i in 0..3 {
            let f = deauth(STA);
            d.on_kick(
                &parse_80211(&f).unwrap(),
                Some("Home".into()),
                Some(6),
                t + Duration::from_secs(i * 20),
            );
        }
        assert!(d.findings().is_empty());
        // A stream aimed at one device.
        let base = t + Duration::from_secs(100);
        for i in 0..25 {
            let f = deauth(STA);
            d.on_kick(
                &parse_80211(&f).unwrap(),
                Some("Home".into()),
                Some(6),
                base + Duration::from_millis(i * 100),
            );
        }
        let f = d.findings();
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].threat, f[0].severity),
            (Threat::DisconnectFlood, Severity::Danger)
        );
        assert!(
            f[0].detail.contains("\"Home\"") && f[0].detail.contains("reason 7"),
            "{}",
            f[0].detail
        );
        assert_eq!(d.take_fresh().len(), 1, "announced once");
        // More of the same incident updates it without a new announcement.
        for i in 0..10 {
            let f = deauth(STA);
            d.on_kick(
                &parse_80211(&f).unwrap(),
                None,
                Some(6),
                base + Duration::from_millis(2600 + i * 100),
            );
        }
        assert!(d.take_fresh().is_empty());
        // Broadcast disconnects trip sooner.
        let mut d = Detector::default();
        for i in 0..5 {
            let f = deauth(BROADCAST);
            d.on_kick(
                &parse_80211(&f).unwrap(),
                None,
                None,
                t + Duration::from_millis(i * 50),
            );
        }
        assert!(d.findings()[0].detail.contains("broadcast"));
    }

    #[test]
    fn fake_network_flood_after_warmup_only() {
        let t = Instant::now();
        let mut d = Detector::default();
        // The first sweep finds 40 real networks at once: fine.
        for i in 0..40u8 {
            d.on_ap(
                &info([2, 0, 0, 0, 1, i], "real", 6, SecLevel::Good),
                true,
                &[],
                t,
            );
        }
        assert!(d.findings().is_empty());
        // Later, 25 brand-new ones within a few seconds.
        let later = t + Duration::from_secs(60);
        for i in 0..25u8 {
            d.on_ap(
                &info([2, 0, 0, 0, 2, i], &format!("free{i}"), 6, SecLevel::Open),
                true,
                &[],
                later,
            );
        }
        assert!(
            d.findings()
                .iter()
                .any(|f| f.threat == Threat::FakeNetworkFlood)
        );
    }

    #[test]
    fn join_flood_needs_many_devices() {
        let t = Instant::now();
        let mut d = Detector::default();
        let auth = |sta: Mac| {
            let mut body = vec![0, 0, 1, 0, 0, 0]; // open system, step 1, status 0
            body.truncate(6);
            mgmt(11, AP, sta, AP, &body)
        };
        // One device retrying many times: no flood.
        for _ in 0..50 {
            d.on_auth(&parse_80211(&auth(STA)).unwrap(), None, None, t);
        }
        assert!(d.findings().is_empty());
        for i in 0..35u8 {
            d.on_auth(
                &parse_80211(&auth([2, 9, 9, 9, 9, i])).unwrap(),
                Some("Cafe".into()),
                Some(1),
                t,
            );
        }
        let f = d.findings();
        assert_eq!(f[0].threat, Threat::JoinFlood);
        assert!(
            f[0].detail.contains("36 different devices"),
            "{}",
            f[0].detail
        ); // 35 + the retrying one
    }

    #[test]
    fn evil_twin_cloned_ap_and_many_names() {
        let t = Instant::now();
        let mut d = Detector::default();
        let home = info([2, 0, 0, 0, 0, 1], "Home", 6, SecLevel::Good);
        let twin = info([2, 0, 0, 0, 0, 9], "Home", 11, SecLevel::Open);
        // WPA2 + WPA3 under one name is normal.
        let wpa3 = info([2, 0, 0, 0, 0, 2], "Home", 1, SecLevel::Strong);
        d.on_ap(&home, true, &[home.clone(), wpa3.clone()], t);
        d.on_ap(&wpa3, true, &[home.clone(), wpa3.clone()], t);
        assert!(d.findings().is_empty());
        d.on_ap(&twin, true, &[home.clone(), wpa3.clone(), twin.clone()], t);
        let f = d.findings();
        assert_eq!(
            (f[0].threat, f[0].severity),
            (Threat::EvilTwin, Severity::Danger)
        );
        assert!(f[0].detail.contains("open network"));

        // One channel change is fine; flipping back and forth isn't.
        let mut d = Detector::default();
        d.on_ap(&info(AP, "Lab", 6, SecLevel::Good), true, &[], t);
        d.on_ap(
            &info(AP, "Lab", 11, SecLevel::Good),
            false,
            &[],
            t + Duration::from_secs(1),
        );
        assert!(d.findings().is_empty());
        d.on_ap(
            &info(AP, "Lab", 6, SecLevel::Good),
            false,
            &[],
            t + Duration::from_secs(2),
        );
        assert_eq!(d.findings()[0].threat, Threat::ClonedAp);

        // One address, several names.
        let mut d = Detector::default();
        for (i, n) in ["attwifi", "Starbucks", "xfinitywifi"].iter().enumerate() {
            d.on_ap(&info(AP, n, 6, SecLevel::Open), i == 0, &[], t);
        }
        assert_eq!(d.findings()[0].threat, Threat::ManyNames);
    }

    #[test]
    fn floods_of_random_addresses_stay_bounded() {
        let t = Instant::now();
        let mut d = Detector::default();
        for i in 0..20_000u32 {
            let b = i.to_be_bytes();
            let ap = [2, 0, b[0], b[1], b[2], b[3]];
            let f = mgmt(12, BROADCAST, ap, ap, &[1, 0]);
            d.on_kick(&parse_80211(&f).unwrap(), None, None, t);
            d.on_ap(
                &info(ap, &format!("n{i}"), 6, SecLevel::Open),
                true,
                &[],
                t + WARMUP,
            );
        }
        assert!(d.kicks.len() <= MAX_TRACKED + 1);
        assert!(d.names.len() <= MAX_TRACKED + 1);
        assert!(d.findings.len() <= MAX_FINDINGS);
    }
}

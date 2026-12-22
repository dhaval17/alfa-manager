//! The access-point protocol behind the soft AP, as pure logic: received
//! 802.11 frames and host Ethernet frames go in; frames to transmit, frames
//! for the host and events come out. No I/O here, so it's unit-tested.
//!
//! It's an open network (no encryption): beacons, probe responses, open
//! system authentication, (re)association, and data in both directions.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::ap::channel_from_freq;
use crate::frames::{self, BROADCAST, Kind, Mac};

pub const BEACON_INTERVAL_TU: u16 = 100;
/// 100 TU = 102.4 ms.
pub const BEACON_EVERY: Duration = Duration::from_micros(102_400);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_REPORT_GAP: Duration = Duration::from_secs(5);
const DEAUTH_GAP: Duration = Duration::from_secs(1);
/// How long a device may wait for approval before it's sent away.
const HOLD_TIMEOUT: Duration = Duration::from_secs(300);

/// Transmit rates in 500 kb/s units (as radiotap wants them).
pub const RATE_MGMT: u8 = 2; // 1 Mb/s: every device hears it
pub const RATE_DATA: u8 = 48; // 24 Mb/s

const LLC_SNAP: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];
const CAPABILITY: u16 = 0x0021; // ESS + short preamble; no privacy bit: open

pub struct Config {
    pub ssid: Vec<u8>,
    pub freq: u32,
    /// Our BSSID: the card's own MAC, so its hardware acknowledges frames.
    pub bssid: Mac,
    /// The host side (TAP interface) MAC: the gateway devices talk to.
    pub host: Mac,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A device asked for this network by name.
    Probe {
        mac: Mac,
        dbm: Option<i8>,
    },
    /// A device passed (open) authentication: it's about to join.
    Auth {
        mac: Mac,
        dbm: Option<i8>,
    },
    /// Associated, but held until the user approves it (no traffic passes).
    Pending {
        mac: Mac,
        dbm: Option<i8>,
    },
    Joined {
        mac: Mac,
        dbm: Option<i8>,
        aid: u16,
    },
    Refused {
        mac: Mac,
        dbm: Option<i8>,
        why: &'static str,
    },
    Left {
        mac: Mac,
        why: &'static str,
    },
    /// Another access point broadcasts our network name.
    NameTaken {
        bssid: Mac,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// An 802.11 frame to transmit (without radiotap), at `rate`.
    Air {
        frame: Vec<u8>,
        rate: u8,
    },
    /// An Ethernet frame for the host (TAP interface).
    Host(Vec<u8>),
    Event(Event),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaStats {
    pub dbm: Option<i8>,
    /// From the device (its upload).
    pub rx_bytes: u64,
    /// To the device (its download).
    pub tx_bytes: u64,
}

struct Sta {
    associated: bool,
    /// Associated but waiting for approval: its traffic is dropped.
    held: bool,
    held_since: Instant,
    aid: u16,
    last_seen: Instant,
    last_seq: Option<u16>,
    stats: StaStats,
}

pub struct Engine {
    cfg: Config,
    stas: HashMap<Mac, Sta>,
    blocked: HashSet<Mac>,
    seq: u16,
    started: Instant,
    probe_reported: HashMap<Mac, Instant>,
    deauthed: HashMap<Mac, Instant>,
    /// Last management sequence number per device, to spot retransmissions.
    mgmt_seq: HashMap<Mac, u16>,
    /// Ask before letting devices use the network.
    approval: bool,
    /// Approved for their current (or next) connection only.
    approved: HashSet<Mac>,
}

impl Engine {
    pub fn new(cfg: Config, now: Instant) -> Self {
        Self {
            cfg,
            stas: HashMap::new(),
            blocked: HashSet::new(),
            seq: 0,
            started: now,
            probe_reported: HashMap::new(),
            deauthed: HashMap::new(),
            mgmt_seq: HashMap::new(),
            approval: false,
            approved: HashSet::new(),
        }
    }

    fn seq_ctrl(&mut self) -> [u8; 2] {
        self.seq = (self.seq + 1) & 0x0fff;
        (self.seq << 4).to_le_bytes()
    }

    fn mgmt(&mut self, subtype: u8, da: Mac) -> Vec<u8> {
        let mut f = vec![subtype << 4, 0x00, 0x00, 0x00];
        f.extend_from_slice(&da);
        f.extend_from_slice(&self.cfg.bssid);
        f.extend_from_slice(&self.cfg.bssid);
        let sc = self.seq_ctrl();
        f.extend_from_slice(&sc);
        f
    }

    fn rates_ies() -> Vec<u8> {
        let mut ies = vec![1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];
        ies.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
        ies
    }

    fn ies(&self, with_tim: bool) -> Vec<u8> {
        let mut ies = vec![0, self.cfg.ssid.len() as u8];
        ies.extend_from_slice(&self.cfg.ssid);
        ies.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        let ch = channel_from_freq(self.cfg.freq).unwrap_or(1) as u8;
        ies.extend_from_slice(&[3, 1, ch]);
        if with_tim {
            ies.extend_from_slice(&[5, 4, 0, 1, 0, 0]); // DTIM every beacon, nothing buffered
        }
        ies.extend_from_slice(&[42, 1, 0]); // ERP: no protection needed
        ies.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
        ies
    }

    fn fixed(&self, now: Instant) -> Vec<u8> {
        let tsf = now.saturating_duration_since(self.started).as_micros() as u64;
        let mut b = tsf.to_le_bytes().to_vec();
        b.extend_from_slice(&BEACON_INTERVAL_TU.to_le_bytes());
        b.extend_from_slice(&CAPABILITY.to_le_bytes());
        b
    }

    pub fn beacon(&mut self, now: Instant) -> Vec<u8> {
        let mut f = self.mgmt(8, BROADCAST);
        f.extend(self.fixed(now));
        f.extend(self.ies(true));
        f
    }

    fn probe_response(&mut self, to: Mac, now: Instant) -> Vec<u8> {
        let mut f = self.mgmt(5, to);
        f.extend(self.fixed(now));
        f.extend(self.ies(false));
        f
    }

    fn deauth(&mut self, to: Mac, reason: u16) -> Out {
        let mut f = self.mgmt(12, to);
        f.extend_from_slice(&reason.to_le_bytes());
        Out::Air {
            frame: f,
            rate: RATE_MGMT,
        }
    }

    fn air(frame: Vec<u8>, rate: u8) -> Out {
        Out::Air { frame, rate }
    }

    /// Handle one received frame (radiotap and FCS already removed).
    pub fn on_air(&mut self, raw: &[u8], dbm: Option<i8>, now: Instant) -> Vec<Out> {
        let Some(f) = frames::parse_80211(raw) else {
            return Vec::new();
        };
        let me = self.cfg.bssid;
        let mut out = Vec::new();
        match f.kind {
            Kind::Beacon | Kind::ProbeResp => {
                let ssid = frames::ie_ssid(frames::mgmt_ies(&f));
                if let Some(other) = f.addr3.filter(|b| *b != me)
                    && ssid == Some(&self.cfg.ssid[..])
                {
                    out.push(Out::Event(Event::NameTaken { bssid: other }));
                }
            }
            Kind::ProbeReq => {
                let Some(sta) = f.addr2.filter(|m| !frames::is_group(m)) else {
                    return out;
                };
                let asked = frames::ie_ssid(frames::mgmt_ies(&f)).unwrap_or(&[]);
                let directed = asked == &self.cfg.ssid[..];
                if (asked.is_empty() || directed) && !self.blocked.contains(&sta) {
                    let resp = self.probe_response(sta, now);
                    out.push(Self::air(resp, RATE_MGMT));
                }
                if directed
                    && self
                        .probe_reported
                        .get(&sta)
                        .is_none_or(|t| now.duration_since(*t) >= PROBE_REPORT_GAP)
                {
                    self.probe_reported.insert(sta, now);
                    out.push(Out::Event(Event::Probe { mac: sta, dbm }));
                }
            }
            Kind::Auth if f.addr1 == me => {
                let Some(sta) = f.addr2 else { return out };
                let repeat = self.mgmt_retry(sta, raw);
                let alg = f
                    .body
                    .get(..2)
                    .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
                let (status, refuse) = if self.blocked.contains(&sta) {
                    (1, Some("blocked"))
                } else if alg != 0 {
                    (13, Some("asked for shared-key authentication"))
                } else {
                    (0, None)
                };
                let mut resp = self.mgmt(11, sta);
                resp.extend_from_slice(&0u16.to_le_bytes()); // open system
                resp.extend_from_slice(&2u16.to_le_bytes()); // transaction 2
                resp.extend_from_slice(&(status as u16).to_le_bytes());
                out.push(Self::air(resp, RATE_MGMT));
                match refuse {
                    Some(why) if !repeat => {
                        out.push(Out::Event(Event::Refused { mac: sta, dbm, why }))
                    }
                    Some(_) => {}
                    None => {
                        let entry = self.stas.entry(sta).or_insert(Sta {
                            associated: false,
                            held: false,
                            held_since: now,
                            aid: 0,
                            last_seen: now,
                            last_seq: None,
                            stats: StaStats::default(),
                        });
                        entry.last_seen = now;
                        entry.stats.dbm = dbm.or(entry.stats.dbm);
                        if !repeat {
                            out.push(Out::Event(Event::Auth { mac: sta, dbm }));
                        }
                    }
                }
            }
            Kind::AssocReq | Kind::ReassocReq if f.addr1 == me => {
                let Some(sta) = f.addr2 else { return out };
                let repeat = self.mgmt_retry(sta, raw);
                let asked = frames::ie_ssid(frames::mgmt_ies(&f))
                    .unwrap_or(&[])
                    .to_vec();
                let refuse = if self.blocked.contains(&sta) {
                    Some("blocked")
                } else if asked != self.cfg.ssid {
                    Some("asked for a different network")
                } else {
                    None
                };
                let subtype = if f.kind == Kind::AssocReq { 1 } else { 3 };
                let aid = match refuse {
                    None => self
                        .stas
                        .get(&sta)
                        .filter(|s| s.associated)
                        .map(|s| s.aid)
                        .unwrap_or_else(|| self.free_aid()),
                    Some(_) => 0,
                };
                let mut resp = self.mgmt(subtype, sta);
                resp.extend_from_slice(&CAPABILITY.to_le_bytes());
                resp.extend_from_slice(&u16::from(refuse.is_some()).to_le_bytes());
                resp.extend_from_slice(&(aid | 0xc000).to_le_bytes());
                resp.extend(Self::rates_ies());
                out.push(Self::air(resp, RATE_MGMT));
                match refuse {
                    Some(why) if !repeat => {
                        out.push(Out::Event(Event::Refused { mac: sta, dbm, why }))
                    }
                    Some(_) => {}
                    None => {
                        let s = self.stas.entry(sta).or_insert(Sta {
                            associated: false,
                            held: false,
                            held_since: now,
                            aid,
                            last_seen: now,
                            last_seq: None,
                            stats: StaStats::default(),
                        });
                        let rejoin = s.associated;
                        s.associated = true;
                        s.aid = aid;
                        s.last_seen = now;
                        s.stats.dbm = dbm.or(s.stats.dbm);
                        if !rejoin {
                            // Every new connection needs approval (when it's on),
                            // unless the user approved this device in advance.
                            if self.approval && !self.approved.contains(&sta) {
                                s.held = true;
                                s.held_since = now;
                                out.push(Out::Event(Event::Pending { mac: sta, dbm }));
                            } else {
                                s.held = false;
                                out.push(Out::Event(Event::Joined { mac: sta, dbm, aid }));
                            }
                        }
                    }
                }
            }
            Kind::Deauth | Kind::Disassoc if f.addr1 == me => {
                if let Some(sta) = f.addr2
                    && let Some(s) = self.stas.remove(&sta)
                    && s.associated
                {
                    let why = if s.held {
                        "gave up waiting for approval"
                    } else {
                        self.approved.remove(&sta); // next time: ask again
                        "left"
                    };
                    out.push(Out::Event(Event::Left { mac: sta, why }));
                }
            }
            Kind::Data if f.to_ds && !f.from_ds && f.addr1 == me => {
                self.data_from_sta(raw, &f, dbm, now, &mut out);
            }
            _ => {}
        }
        out
    }

    /// A retransmission of the device's previous management frame? (Answer it
    /// again, since our reply may have been lost, but don't report it twice.)
    fn mgmt_retry(&mut self, sta: Mac, raw: &[u8]) -> bool {
        let retry = raw.get(1).is_some_and(|f| f & 0x08 != 0);
        let seq = raw
            .get(22..24)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) >> 4);
        let prev = seq.and_then(|s| self.mgmt_seq.insert(sta, s));
        retry && seq.is_some() && prev == seq
    }

    fn free_aid(&self) -> u16 {
        (1..=2007)
            .find(|a| !self.stas.values().any(|s| s.associated && s.aid == *a))
            .unwrap_or(2007)
    }

    fn data_from_sta(
        &mut self,
        raw: &[u8],
        f: &frames::Frame,
        dbm: Option<i8>,
        now: Instant,
        out: &mut Vec<Out>,
    ) {
        let Some(sta) = f.addr2 else { return };
        let associated = self.stas.get(&sta).is_some_and(|s| s.associated);
        if !associated {
            // Class 3 frame from a device that isn't associated: tell it so
            // (at most once a second), so it starts joining again.
            if self
                .deauthed
                .get(&sta)
                .is_none_or(|t| now.duration_since(*t) >= DEAUTH_GAP)
            {
                self.deauthed.insert(sta, now);
                out.push(self.deauth(sta, 7));
            }
            return;
        }
        let fc1 = raw[1];
        let retry = fc1 & 0x08 != 0;
        let seq = raw
            .get(22..24)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) >> 4);
        let s = self.stas.get_mut(&sta).expect("associated");
        s.last_seen = now;
        s.stats.dbm = dbm.or(s.stats.dbm);
        if s.held {
            return; // waiting for approval: nothing gets through
        }
        if retry && seq.is_some() && s.last_seq == seq {
            return; // a retransmission we already handled
        }
        s.last_seq = seq;

        let subtype = (raw[0] >> 4) & 0x0f;
        if subtype & 0x04 != 0 || f.protected {
            return; // null-data (keep-alive / power save) or encrypted: nothing to deliver
        }
        let qos = subtype & 0x08 != 0;
        let mut hdr = 24 + if qos { 2 } else { 0 };
        if qos && fc1 & 0x80 != 0 {
            hdr += 4; // HT control field
        }
        let Some(body) = raw.get(hdr..) else { return };
        if body.len() < 8 || body[..6] != LLC_SNAP {
            return;
        }
        let Some(dst) = f.addr3 else { return };
        let mut eth = Vec::with_capacity(6 + 6 + body.len() - 6);
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&sta);
        eth.extend_from_slice(&body[6..]); // ethertype + payload
        s.stats.rx_bytes += eth.len() as u64;

        if frames::is_group(&dst) {
            // To the host, and relayed over the air to the other devices.
            let relay = self.data_frame(dst, sta, &body[6..]);
            out.push(Out::Host(eth));
            out.push(Self::air(relay, RATE_MGMT));
        } else if dst != self.cfg.host
            && self.stas.get(&dst).is_some_and(|d| d.associated && !d.held)
        {
            let frame = self.data_frame(dst, sta, &body[6..]);
            if let Some(d) = self.stas.get_mut(&dst) {
                d.stats.tx_bytes += eth.len() as u64;
            }
            out.push(Self::air(frame, RATE_DATA));
        } else {
            out.push(Out::Host(eth));
        }
    }

    /// 802.11 data frame from the AP (FromDS) carrying an Ethernet payload.
    fn data_frame(&mut self, dst: Mac, src: Mac, type_and_payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x08, 0x02, 0x00, 0x00];
        f.extend_from_slice(&dst);
        f.extend_from_slice(&self.cfg.bssid);
        f.extend_from_slice(&src);
        let sc = self.seq_ctrl();
        f.extend_from_slice(&sc);
        f.extend_from_slice(&LLC_SNAP);
        f.extend_from_slice(type_and_payload);
        f
    }

    /// Handle one Ethernet frame from the host (TAP interface).
    pub fn on_host(&mut self, eth: &[u8]) -> Vec<Out> {
        if eth.len() < 14 {
            return Vec::new();
        }
        let dst: Mac = eth[..6].try_into().expect("6 bytes");
        let src: Mac = eth[6..12].try_into().expect("6 bytes");
        if frames::is_group(&dst) {
            let f = self.data_frame(dst, src, &eth[12..]);
            return vec![Self::air(f, RATE_MGMT)];
        }
        if !self.stas.get(&dst).is_some_and(|s| s.associated && !s.held) {
            return Vec::new(); // not one of ours
        }
        let f = self.data_frame(dst, src, &eth[12..]);
        if let Some(s) = self.stas.get_mut(&dst) {
            s.stats.tx_bytes += eth.len() as u64;
        }
        vec![Self::air(f, RATE_DATA)]
    }

    /// Time out idle devices and abandoned join attempts.
    pub fn tick(&mut self, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        let expired: Vec<(Mac, bool, bool)> = self
            .stas
            .iter()
            .filter(|(_, s)| {
                let idle = now.saturating_duration_since(s.last_seen);
                if s.held {
                    now.saturating_duration_since(s.held_since) >= HOLD_TIMEOUT
                        || idle >= IDLE_TIMEOUT
                } else if s.associated {
                    idle >= IDLE_TIMEOUT
                } else {
                    idle >= JOIN_TIMEOUT
                }
            })
            .map(|(m, s)| (*m, s.associated, s.held))
            .collect();
        for (mac, was_associated, held) in expired {
            self.stas.remove(&mac);
            if held {
                out.push(self.deauth(mac, 1));
                out.push(Out::Event(Event::Left {
                    mac,
                    why: "not approved in time",
                }));
            } else if was_associated {
                self.approved.remove(&mac);
                out.push(self.deauth(mac, 4)); // inactivity
                out.push(Out::Event(Event::Left {
                    mac,
                    why: "timed out",
                }));
            } else {
                out.push(Out::Event(Event::Left {
                    mac,
                    why: "gave up joining",
                }));
            }
        }
        self.probe_reported
            .retain(|_, t| now.saturating_duration_since(*t) < PROBE_REPORT_GAP * 4);
        self.deauthed
            .retain(|_, t| now.saturating_duration_since(*t) < DEAUTH_GAP * 10);
        out
    }

    /// Disconnect a device of ours; with `block`, refuse it from now on.
    pub fn kick(&mut self, mac: Mac, block: bool) -> Vec<Out> {
        let mut out = Vec::new();
        if block {
            self.blocked.insert(mac);
        }
        self.approved.remove(&mac);
        if self.stas.remove(&mac).is_some_and(|s| s.associated) {
            out.push(self.deauth(mac, 1));
            out.push(Out::Event(Event::Left {
                mac,
                why: if block {
                    "blocked"
                } else {
                    "disconnected by you"
                },
            }));
        }
        out
    }

    /// Turn "ask before letting devices in" on or off. Turning it off lets
    /// everyone who's waiting in.
    pub fn set_approval(&mut self, on: bool) -> Vec<Out> {
        self.approval = on;
        if on {
            return Vec::new();
        }
        let waiting: Vec<Mac> = self
            .stas
            .iter()
            .filter(|(_, s)| s.held)
            .map(|(m, _)| *m)
            .collect();
        waiting.into_iter().flat_map(|m| self.approve(m)).collect()
    }

    /// Let a device in: now if it's waiting, or on its next try if it isn't
    /// connected. Good for this one connection only.
    pub fn approve(&mut self, mac: Mac) -> Vec<Out> {
        self.blocked.remove(&mac);
        self.approved.insert(mac);
        match self.stas.get_mut(&mac) {
            Some(s) if s.held => {
                s.held = false;
                let (dbm, aid) = (s.stats.dbm, s.aid);
                vec![Out::Event(Event::Joined { mac, dbm, aid })]
            }
            _ => Vec::new(),
        }
    }

    /// Turn a waiting (or connected) device away; it may ask again.
    pub fn deny(&mut self, mac: Mac) -> Vec<Out> {
        self.approved.remove(&mac);
        let mut out = Vec::new();
        if self.stas.remove(&mac).is_some_and(|s| s.associated) {
            out.push(self.deauth(mac, 1));
            out.push(Out::Event(Event::Left { mac, why: "denied" }));
        }
        out
    }

    pub fn unblock(&mut self, mac: &Mac) {
        self.blocked.remove(mac);
    }

    /// Associated devices and their counters.
    pub fn stations(&self) -> Vec<(Mac, StaStats)> {
        self.stas
            .iter()
            .filter(|(_, s)| s.associated && !s.held)
            .map(|(m, s)| (*m, s.stats.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ap::{AccessPoint, SecLevel};
    use crate::frames::tests::mgmt;
    use crate::nl80211::RawBss;

    const AP: Mac = [0x00, 0xc0, 0xca, 0x11, 0x22, 0x33];
    const HOST: Mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const PHONE: Mac = [0x5e, 0x10, 0x20, 0x30, 0x40, 0x50];
    const LAPTOP: Mac = [0x3c, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn engine() -> (Engine, Instant) {
        let now = Instant::now();
        let e = Engine::new(
            Config {
                ssid: b"alfa-lab".to_vec(),
                freq: 2437,
                bssid: AP,
                host: HOST,
            },
            now,
        );
        (e, now)
    }

    fn ssid_ie(s: &[u8]) -> Vec<u8> {
        let mut v = vec![0, s.len() as u8];
        v.extend_from_slice(s);
        v
    }

    fn auth(sta: Mac) -> Vec<u8> {
        mgmt(11, AP, sta, AP, &[0, 0, 1, 0, 0, 0])
    }

    fn assoc(sta: Mac, ssid: &[u8]) -> Vec<u8> {
        let mut body = vec![0x21, 0x04, 0x0a, 0x00];
        body.extend(ssid_ie(ssid));
        mgmt(0, AP, sta, AP, &body)
    }

    /// Client -> AP data frame carrying an Ethernet payload.
    fn up(
        sta: Mac,
        dst: Mac,
        ethertype: [u8; 2],
        payload: &[u8],
        seq: u16,
        retry: bool,
    ) -> Vec<u8> {
        let mut f = vec![0x08, 0x01 | if retry { 0x08 } else { 0 }, 0, 0];
        f.extend_from_slice(&AP);
        f.extend_from_slice(&sta);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&(seq << 4).to_le_bytes());
        f.extend_from_slice(&LLC_SNAP);
        f.extend_from_slice(&ethertype);
        f.extend_from_slice(payload);
        f
    }

    fn join(e: &mut Engine, sta: Mac, now: Instant) {
        e.on_air(&auth(sta), Some(-50), now);
        e.on_air(&assoc(sta, b"alfa-lab"), Some(-50), now);
    }

    fn events(out: &[Out]) -> Vec<&Event> {
        out.iter()
            .filter_map(|o| if let Out::Event(e) = o { Some(e) } else { None })
            .collect()
    }

    fn air(out: &[Out]) -> Vec<&Vec<u8>> {
        out.iter()
            .filter_map(|o| {
                if let Out::Air { frame, .. } = o {
                    Some(frame)
                } else {
                    None
                }
            })
            .collect()
    }

    #[test]
    fn beacon_decodes_as_an_open_network() {
        let (mut e, now) = engine();
        let b = e.beacon(now);
        let f = frames::parse_80211(&b).unwrap();
        assert_eq!(f.kind, Kind::Beacon);
        assert_eq!(f.addr3, Some(AP));
        let ap = AccessPoint::from_raw(&RawBss {
            bssid: AP,
            freq: 2437,
            capability: frames::mgmt_capability(&f),
            ies: frames::mgmt_ies(&f).to_vec(),
            ..Default::default()
        });
        assert_eq!(ap.ssid.as_deref(), Some("alfa-lab"));
        assert_eq!(ap.channel, Some(6));
        assert_eq!(
            (ap.security.as_str(), ap.sec_level),
            ("Open", SecLevel::Open)
        );
        assert_eq!(ap.standards, "b/g");
    }

    #[test]
    fn full_join_and_data_both_ways() {
        let (mut e, now) = engine();

        // Wildcard probe: answered, not reported. Directed probe: answered and reported.
        let out = e.on_air(
            &mgmt(4, BROADCAST, PHONE, BROADCAST, &ssid_ie(b"")),
            Some(-60),
            now,
        );
        assert_eq!(air(&out).len(), 1);
        assert!(events(&out).is_empty());
        let out = e.on_air(
            &mgmt(4, BROADCAST, PHONE, BROADCAST, &ssid_ie(b"alfa-lab")),
            Some(-60),
            now,
        );
        let resp = frames::parse_80211(air(&out)[0]).unwrap();
        assert_eq!((resp.kind, resp.addr1), (Kind::ProbeResp, PHONE));
        assert_eq!(
            events(&out),
            vec![&Event::Probe {
                mac: PHONE,
                dbm: Some(-60)
            }]
        );

        // Authentication then association.
        let out = e.on_air(&auth(PHONE), Some(-55), now);
        let a = air(&out)[0];
        assert_eq!(
            &a[24..30],
            &[0, 0, 2, 0, 0, 0],
            "open system, seq 2, success"
        );
        let out = e.on_air(&assoc(PHONE, b"alfa-lab"), Some(-55), now);
        let r = air(&out)[0];
        assert_eq!(r[0], 0x10, "association response");
        assert_eq!(u16::from_le_bytes([r[26], r[27]]), 0, "status success");
        assert_eq!(u16::from_le_bytes([r[28], r[29]]), 0xc001, "AID 1");
        assert_eq!(
            events(&out),
            vec![&Event::Joined {
                mac: PHONE,
                dbm: Some(-55),
                aid: 1
            }]
        );

        // Phone -> host: IPv4 frame becomes Ethernet for the TAP.
        let out = e.on_air(
            &up(PHONE, HOST, [0x08, 0x00], b"ipv4", 10, false),
            Some(-52),
            now,
        );
        let Out::Host(eth) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!(&eth[..6], &HOST);
        assert_eq!(&eth[6..12], &PHONE);
        assert_eq!(&eth[12..], b"\x08\x00ipv4");

        // The same frame retransmitted is dropped.
        assert!(
            e.on_air(&up(PHONE, HOST, [0x08, 0x00], b"ipv4", 10, true), None, now)
                .is_empty()
        );

        // Host -> phone: Ethernet becomes a FromDS data frame.
        let mut eth = PHONE.to_vec();
        eth.extend_from_slice(&HOST);
        eth.extend_from_slice(b"\x08\x00reply");
        let out = e.on_host(&eth);
        let Out::Air { frame, rate } = &out[0] else {
            panic!()
        };
        assert_eq!(*rate, RATE_DATA);
        assert_eq!(&frame[..2], &[0x08, 0x02]);
        assert_eq!(&frame[4..10], &PHONE);
        assert_eq!(&frame[10..16], &AP);
        assert_eq!(&frame[16..22], &HOST);
        assert_eq!(&frame[24..30], &LLC_SNAP);
        assert_eq!(&frame[30..], b"\x08\x00reply");

        let st = e.stations();
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].1.rx_bytes, 18);
        assert_eq!(st[0].1.tx_bytes, 19);
        assert_eq!(st[0].1.dbm, Some(-52));

        // Leaving.
        let out = e.on_air(&mgmt(12, AP, PHONE, AP, &[3, 0]), None, now);
        assert_eq!(
            events(&out),
            vec![&Event::Left {
                mac: PHONE,
                why: "left"
            }]
        );
        assert!(e.stations().is_empty());
    }

    #[test]
    fn broadcasts_reach_host_and_other_devices() {
        let (mut e, now) = engine();
        join(&mut e, PHONE, now);
        join(&mut e, LAPTOP, now);
        let out = e.on_air(
            &up(PHONE, BROADCAST, [0x08, 0x06], b"arp", 1, false),
            None,
            now,
        );
        assert!(matches!(out[0], Out::Host(_)));
        let relay = air(&out)[0];
        assert_eq!(&relay[4..10], &BROADCAST);
        assert_eq!(&relay[16..22], &PHONE, "source kept");

        // Device to device: relayed over the air, not sent to the host.
        let out = e.on_air(&up(PHONE, LAPTOP, [0x08, 0x00], b"hi", 2, false), None, now);
        assert_eq!(out.len(), 1);
        assert_eq!(&air(&out)[0][4..10], &LAPTOP);
    }

    #[test]
    fn blocked_and_unknown_devices() {
        let (mut e, now) = engine();
        join(&mut e, PHONE, now);
        let out = e.kick(PHONE, true);
        assert_eq!(
            frames::parse_80211(air(&out)[0]).unwrap().kind,
            Kind::Deauth
        );
        assert_eq!(
            events(&out),
            vec![&Event::Left {
                mac: PHONE,
                why: "blocked"
            }]
        );

        let out = e.on_air(&auth(PHONE), Some(-50), now);
        assert_eq!(&air(&out)[0][28..30], &[1, 0], "refused");
        assert_eq!(
            events(&out),
            vec![&Event::Refused {
                mac: PHONE,
                dbm: Some(-50),
                why: "blocked"
            }]
        );
        assert!(
            air(&e.on_air(
                &mgmt(4, BROADCAST, PHONE, BROADCAST, &ssid_ie(b"")),
                None,
                now
            ))
            .is_empty()
        );

        e.unblock(&PHONE);
        join(&mut e, PHONE, now);
        assert_eq!(e.stations().len(), 1);

        // Data from a stranger gets a deauth, once per second at most.
        let out = e.on_air(&up(LAPTOP, HOST, [0x08, 0x00], b"x", 1, false), None, now);
        assert_eq!(
            frames::parse_80211(air(&out)[0]).unwrap().kind,
            Kind::Deauth
        );
        assert!(
            e.on_air(&up(LAPTOP, HOST, [0x08, 0x00], b"x", 2, false), None, now)
                .is_empty()
        );
    }

    #[test]
    fn wrong_network_name_and_name_clash() {
        let (mut e, now) = engine();
        e.on_air(&auth(PHONE), None, now);
        let out = e.on_air(&assoc(PHONE, b"other"), None, now);
        assert_eq!(
            events(&out),
            vec![&Event::Refused {
                mac: PHONE,
                dbm: None,
                why: "asked for a different network"
            }]
        );

        let mut body = vec![0u8; 12];
        body.extend(ssid_ie(b"alfa-lab"));
        let other: Mac = [0x02, 9, 9, 9, 9, 9];
        let out = e.on_air(&mgmt(8, BROADCAST, other, other, &body), None, now);
        assert_eq!(events(&out), vec![&Event::NameTaken { bssid: other }]);
        // Our own beacons, heard back, don't count.
        let own = e.beacon(now);
        assert!(e.on_air(&own, None, now).is_empty());
    }

    #[test]
    fn retransmitted_requests_are_answered_but_reported_once() {
        let (mut e, now) = engine();
        let first = auth(PHONE);
        let mut again = first.clone();
        again[1] |= 0x08; // retry flag, same sequence number
        let out = e.on_air(&first, None, now);
        assert_eq!((air(&out).len(), events(&out).len()), (1, 1));
        let out = e.on_air(&again, None, now);
        assert_eq!(
            (air(&out).len(), events(&out).len()),
            (1, 0),
            "answered, not reported"
        );

        e.kick(LAPTOP, true);
        let mut refused = auth(LAPTOP);
        assert_eq!(events(&e.on_air(&refused, None, now)).len(), 1);
        refused[1] |= 0x08;
        assert!(events(&e.on_air(&refused, None, now)).is_empty());
    }

    #[test]
    fn approval_holds_devices_until_approved() {
        let (mut e, now) = engine();
        e.set_approval(true);
        e.on_air(&auth(PHONE), Some(-50), now);
        let out = e.on_air(&assoc(PHONE, b"alfa-lab"), Some(-50), now);
        let r = air(&out)[0];
        assert_eq!(
            u16::from_le_bytes([r[26], r[27]]),
            0,
            "association itself succeeds"
        );
        assert_eq!(
            events(&out),
            vec![&Event::Pending {
                mac: PHONE,
                dbm: Some(-50)
            }]
        );
        assert!(e.stations().is_empty(), "not counted as connected");

        // Held: nothing passes either way.
        assert!(
            e.on_air(&up(PHONE, HOST, [0x08, 0x00], b"dhcp", 1, false), None, now)
                .is_empty()
        );
        let mut eth = PHONE.to_vec();
        eth.extend_from_slice(&HOST);
        eth.extend_from_slice(b"\x08\x00x");
        assert!(e.on_host(&eth).is_empty());

        // Approved: joins, traffic flows.
        let out = e.approve(PHONE);
        assert_eq!(
            events(&out),
            vec![&Event::Joined {
                mac: PHONE,
                dbm: Some(-50),
                aid: 1
            }]
        );
        assert!(matches!(
            e.on_air(&up(PHONE, HOST, [0x08, 0x00], b"dhcp", 2, false), None, now)[0],
            Out::Host(_)
        ));
        assert_eq!(e.on_host(&eth).len(), 1);

        // It leaves: next time it must be approved again.
        e.on_air(&mgmt(12, AP, PHONE, AP, &[3, 0]), None, now);
        e.on_air(&auth(PHONE), None, now);
        let out = e.on_air(&assoc(PHONE, b"alfa-lab"), None, now);
        assert!(matches!(events(&out)[0], Event::Pending { .. }));
    }

    #[test]
    fn deny_pre_approve_and_switching_approval_off() {
        let (mut e, now) = engine();
        e.set_approval(true);
        join(&mut e, PHONE, now);
        let out = e.deny(PHONE);
        assert_eq!(
            frames::parse_80211(air(&out)[0]).unwrap().kind,
            Kind::Deauth
        );
        assert_eq!(
            events(&out),
            vec![&Event::Left {
                mac: PHONE,
                why: "denied"
            }]
        );

        // Approved before it (re)joins: straight in.
        e.approve(LAPTOP);
        e.on_air(&auth(LAPTOP), None, now);
        let out = e.on_air(&assoc(LAPTOP, b"alfa-lab"), None, now);
        assert!(matches!(events(&out)[0], Event::Joined { .. }));

        // Switching approval off lets waiting devices in.
        join(&mut e, PHONE, now);
        let out = e.set_approval(false);
        assert!(matches!(events(&out)[0], Event::Joined { mac: PHONE, .. }));
    }

    #[test]
    fn waiting_devices_are_sent_away_after_a_while() {
        let (mut e, now) = engine();
        e.set_approval(true);
        join(&mut e, PHONE, now);
        // Keeps talking (so not idle), but nobody approves it.
        let later = now + HOLD_TIMEOUT;
        e.on_air(&up(PHONE, HOST, [0x08, 0x00], b"x", 5, false), None, later);
        let out = e.tick(later);
        assert!(events(&out).contains(&&Event::Left {
            mac: PHONE,
            why: "not approved in time"
        }));
    }

    #[test]
    fn idle_devices_time_out() {
        let (mut e, now) = engine();
        join(&mut e, PHONE, now);
        e.on_air(&auth(LAPTOP), None, now); // authenticated, never associates
        assert!(e.tick(now + Duration::from_secs(10)).is_empty());
        let out = e.tick(now + JOIN_TIMEOUT);
        assert_eq!(
            events(&out),
            vec![&Event::Left {
                mac: LAPTOP,
                why: "gave up joining"
            }]
        );
        let out = e.tick(now + IDLE_TIMEOUT);
        assert!(events(&out).contains(&&Event::Left {
            mac: PHONE,
            why: "timed out"
        }));
    }
}

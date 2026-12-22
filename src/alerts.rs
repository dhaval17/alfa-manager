//! Alerts: new networks, possible evil twins, and watched access points
//! leaving, returning or getting weak. Kept in an in-app log and optionally
//! sent as desktop notifications (`notify-send`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::analysis::{TwinFlag, TwinLevel};
use crate::ap::AccessPoint;

/// Time to learn what's normally around before "new network" alerts start.
const BASELINE: Duration = Duration::from_secs(30);
/// A watched AP counts as recovered this far above its threshold (no flapping).
const HYSTERESIS_DB: i32 = 3;
const LOG_LEN: usize = 100;

/// Alert settings and watched networks, as remembered between runs.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AlertPrefs {
    pub new_networks: bool,
    pub twins: bool,
    pub desktop: bool,
    pub watched: Vec<WatchPref>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WatchPref {
    pub bssid: String,
    pub name: String,
    pub min_dbm: Option<i32>,
}

impl Default for AlertPrefs {
    fn default() -> Self {
        let a = Alerts::default();
        Self {
            new_networks: a.new_networks,
            twins: a.twins,
            desktop: a.desktop,
            watched: Vec::new(),
        }
    }
}

pub struct Watch {
    pub name: String,
    /// Alert when the signal drops below this (dBm).
    pub min_dbm: Option<i32>,
    in_range: Option<bool>,
    weak: bool,
}

pub struct Alerts {
    pub new_networks: bool,
    pub twins: bool,
    pub desktop: bool,
    pub watched: BTreeMap<[u8; 6], Watch>,
    pub log: VecDeque<(SystemTime, String)>,
    known: HashSet<[u8; 6]>,
    announced_twins: HashSet<[u8; 6]>,
    iface: Option<String>,
    baseline_until: Option<Instant>,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            new_networks: false,
            twins: true,
            desktop: true,
            watched: BTreeMap::new(),
            log: VecDeque::new(),
            known: HashSet::new(),
            announced_twins: HashSet::new(),
            iface: None,
            baseline_until: None,
        }
    }
}

impl Alerts {
    pub fn watch(&mut self, ap: &AccessPoint) {
        self.watched.entry(ap.bssid).or_insert(Watch {
            name: ap.ssid_display().to_string(),
            min_dbm: None,
            in_range: None,
            weak: false,
        });
    }

    pub fn prefs(&self) -> AlertPrefs {
        AlertPrefs {
            new_networks: self.new_networks,
            twins: self.twins,
            desktop: self.desktop,
            watched: self
                .watched
                .iter()
                .map(|(b, w)| WatchPref {
                    bssid: crate::ap::format_mac(b),
                    name: w.name.clone(),
                    min_dbm: w.min_dbm,
                })
                .collect(),
        }
    }

    pub fn apply_prefs(&mut self, p: &AlertPrefs) {
        self.new_networks = p.new_networks;
        self.twins = p.twins;
        self.desktop = p.desktop;
        for w in &p.watched {
            if let Some(mac) = crate::netdev::parse_mac(&w.bssid) {
                self.watched.insert(
                    mac,
                    Watch {
                        name: w.name.clone(),
                        min_dbm: w.min_dbm,
                        in_range: None,
                        weak: false,
                    },
                );
            }
        }
    }

    pub fn unwatch(&mut self, bssid: &[u8; 6]) {
        self.watched.remove(bssid);
    }

    pub fn is_watched(&self, bssid: &[u8; 6]) -> bool {
        self.watched.contains_key(bssid)
    }

    /// Compare the latest AP list with what we knew; returns new alert texts
    /// (already logged and, if enabled, sent to the desktop).
    pub fn check(
        &mut self,
        iface: &str,
        aps: &[AccessPoint],
        twins: &HashMap<[u8; 6], TwinFlag>,
        now: Instant,
    ) -> Vec<String> {
        if self.iface.as_deref() != Some(iface) {
            // Another card sees other networks: learn afresh.
            self.iface = Some(iface.to_string());
            self.known.clear();
            self.announced_twins.clear();
            self.baseline_until = Some(now + BASELINE);
        }
        let learning = self.baseline_until.is_some_and(|t| now < t);
        let mut out = Vec::new();

        for ap in aps {
            if self.known.insert(ap.bssid) && !learning && self.new_networks {
                out.push(format!(
                    "New network: {} ({}){}{}",
                    ap.ssid_display(),
                    ap.bssid_str(),
                    ap.channel
                        .map_or(String::new(), |c| format!(", channel {c}")),
                    ap.signal_dbm
                        .map_or(String::new(), |d| format!(", {d:.0} dBm")),
                ));
            }
        }

        if self.twins {
            for (bssid, flag) in twins {
                if flag.level == TwinLevel::Warn && self.announced_twins.insert(*bssid) {
                    let name = aps
                        .iter()
                        .find(|a| &a.bssid == bssid)
                        .map_or("?", |a| a.ssid_display());
                    out.push(format!(
                        "Possible evil twin: \"{name}\" ({}) has weaker security than other \
                         networks with that name",
                        crate::ap::format_mac(bssid)
                    ));
                }
            }
        }

        for (bssid, w) in &mut self.watched {
            let ap = aps.iter().find(|a| &a.bssid == bssid);
            let present = ap.is_some();
            match w.in_range {
                Some(true) if !present => out.push(format!("{} went out of range", w.name)),
                Some(false) if present => out.push(format!(
                    "{} is back in range{}",
                    w.name,
                    ap.and_then(|a| a.signal_dbm)
                        .map_or(String::new(), |d| format!(" ({d:.0} dBm)"))
                )),
                _ => {}
            }
            w.in_range = Some(present);

            if let (Some(min), Some(dbm)) = (w.min_dbm, ap.and_then(|a| a.signal_dbm)) {
                let dbm = dbm.round() as i32;
                if !w.weak && dbm < min {
                    w.weak = true;
                    out.push(format!("{} is weak: {dbm} dBm (below {min} dBm)", w.name));
                } else if w.weak && dbm >= min + HYSTERESIS_DB {
                    w.weak = false;
                    out.push(format!("{} recovered: {dbm} dBm", w.name));
                }
            }
        }

        for msg in &out {
            self.log.push_front((SystemTime::now(), msg.clone()));
        }
        self.log.truncate(LOG_LEN);
        if self.desktop && !out.is_empty() {
            notify(&out);
        }
        out
    }
}

impl Alerts {
    /// Alerts raised elsewhere (attack findings in monitor mode): logged
    /// and, if enabled, sent to the desktop.
    pub fn external(&mut self, msgs: Vec<String>) -> Vec<String> {
        for msg in &msgs {
            self.log.push_front((SystemTime::now(), msg.clone()));
        }
        self.log.truncate(LOG_LEN);
        if self.desktop && !msgs.is_empty() {
            notify(&msgs);
        }
        msgs
    }
}

/// One desktop notification per batch, so a burst doesn't flood the screen.
pub(crate) fn notify(msgs: &[String]) {
    let (title, body) = match msgs {
        [one] => ("Alfa Manager".to_string(), one.clone()),
        many => {
            let mut body: Vec<String> = many.iter().take(4).cloned().collect();
            if many.len() > 4 {
                body.push(format!("and {} more", many.len() - 4));
            }
            (
                format!("Alfa Manager: {} alerts", many.len()),
                body.join("\n"),
            )
        }
    };
    // They pop up over whatever is on screen: honour privacy mode.
    let (title, body) = (crate::privacy::scrub(&title), crate::privacy::scrub(&body));
    // Waited on in a thread, so no zombie processes and no UI stall.
    let _ = thread::Builder::new().name("notify".into()).spawn(move || {
        let _ = Command::new("notify-send")
            .args([
                "-a",
                "Alfa Manager",
                "-i",
                "network-wireless",
                &title,
                &body,
            ])
            .status();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ap(last: u8, dbm: i32) -> AccessPoint {
        AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, last],
            freq: 2437,
            ies: vec![0, 4, b'n', b'e', b't', last + b'0'],
            signal_mbm: Some(dbm * 100),
            ..Default::default()
        })
    }

    fn quiet() -> Alerts {
        Alerts {
            desktop: false,
            new_networks: true,
            ..Default::default()
        }
    }

    #[test]
    fn new_networks_only_after_the_baseline() {
        let t0 = Instant::now();
        let mut a = quiet();
        let none = HashMap::new();
        assert!(
            a.check("wlan0", &[ap(1, -50)], &none, t0).is_empty(),
            "learning"
        );
        let later = t0 + BASELINE + Duration::from_secs(1);
        let msgs = a.check("wlan0", &[ap(1, -50), ap(2, -60)], &none, later);
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].starts_with("New network: net2"));
        assert!(
            a.check("wlan0", &[ap(1, -50), ap(2, -60)], &none, later)
                .is_empty()
        );
        assert_eq!(a.log.len(), 1);
    }

    #[test]
    fn watched_ap_leaves_returns_and_weakens() {
        let t0 = Instant::now();
        let mut a = quiet();
        a.new_networks = false;
        let none = HashMap::new();
        a.watch(&ap(1, -50));
        a.watched.get_mut(&[0x02, 0, 0, 0, 0, 1]).unwrap().min_dbm = Some(-70);

        assert!(a.check("wlan0", &[ap(1, -50)], &none, t0).is_empty());
        assert_eq!(
            a.check("wlan0", &[], &none, t0),
            vec!["net1 went out of range"]
        );
        assert_eq!(
            a.check("wlan0", &[ap(1, -60)], &none, t0),
            vec!["net1 is back in range (-60 dBm)"]
        );
        assert_eq!(
            a.check("wlan0", &[ap(1, -75)], &none, t0),
            vec!["net1 is weak: -75 dBm (below -70 dBm)"]
        );
        assert!(
            a.check("wlan0", &[ap(1, -69)], &none, t0).is_empty(),
            "within hysteresis"
        );
        assert_eq!(
            a.check("wlan0", &[ap(1, -66)], &none, t0),
            vec!["net1 recovered: -66 dBm"]
        );
    }

    #[test]
    fn twins_are_announced_once() {
        let t0 = Instant::now();
        let mut a = quiet();
        a.new_networks = false;
        let mut twins = HashMap::new();
        twins.insert(
            [0x02, 0, 0, 0, 0, 1],
            TwinFlag {
                level: TwinLevel::Warn,
                reason: String::new(),
            },
        );
        assert_eq!(a.check("wlan0", &[ap(1, -50)], &twins, t0).len(), 1);
        assert!(a.check("wlan0", &[ap(1, -50)], &twins, t0).is_empty());
    }
}

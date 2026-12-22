//! Session history: every access point heard since the app started (per
//! interface), including ones that have since gone out of range.
//! Kept in memory only, so it ends with the session.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ap::AccessPoint;
use crate::nl80211::IfType;
use crate::scanner::Snapshot;

/// Signal samples kept per AP (oldest dropped first).
const MAX_SAMPLES: usize = 720;

/// The scan cache is re-read every second, so the same beacon shows up many
/// times. Reads whose "heard at" times are this close count as one sample.
const SAME_OBSERVATION: Duration = Duration::from_millis(400);

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub at: Instant,
    pub dbm: f32,
    /// First sample after the AP was out of range: don't join it to the last one.
    pub new_run: bool,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub iface: String,
    /// Latest decoded details for this BSSID.
    pub ap: AccessPoint,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub last_seen_at: Instant,
    pub best_dbm: Option<f32>,
    pub samples: VecDeque<Sample>,
    /// Still in the kernel's current scan results.
    pub in_range: bool,
}

impl Entry {
    pub fn worst_dbm(&self) -> Option<f32> {
        self.samples.iter().map(|s| s.dbm).reduce(f32::min)
    }

    pub fn avg_dbm(&self) -> Option<f32> {
        let n = self.samples.len();
        (n > 0).then(|| self.samples.iter().map(|s| s.dbm).sum::<f32>() / n as f32)
    }
}

#[derive(Default)]
pub struct History {
    entries: HashMap<(String, [u8; 6]), Entry>,
    started: Option<(Instant, SystemTime)>,
    /// Interfaces whose recording was paused (monitor mode): their next
    /// samples start a new line segment.
    paused: HashSet<String>,
}

impl History {
    /// Fold one scanner snapshot into the history.
    pub fn record(&mut self, snap: &Snapshot) {
        let (Some(refreshed), Some(iface)) = (snap.refreshed, snap.selected.as_deref()) else {
            return;
        };
        if snap.error.is_some() {
            return;
        }
        // Only managed mode scans, so in monitor/ad-hoc mode "not listed"
        // wouldn't mean "out of range": pause instead of marking things gone.
        if snap
            .selected_iface()
            .is_some_and(|i| i.mode != IfType::Station)
        {
            self.paused.insert(iface.to_string());
            return;
        }
        let resumed = self.paused.remove(iface);
        let wall_refreshed = SystemTime::now()
            .checked_sub(refreshed.elapsed())
            .unwrap_or_else(SystemTime::now);
        self.started.get_or_insert((refreshed, wall_refreshed));

        for ap in &snap.aps {
            let ago = Duration::from_millis(ap.seen_ms_ago.unwrap_or(0).into());
            let heard_at = refreshed.checked_sub(ago).unwrap_or(refreshed);
            let heard_wall = wall_refreshed.checked_sub(ago).unwrap_or(wall_refreshed);

            let key = (iface.to_string(), ap.bssid);
            let Some(entry) = self.entries.get_mut(&key) else {
                let mut samples = VecDeque::new();
                if let Some(dbm) = ap.signal_dbm {
                    samples.push_back(Sample {
                        at: heard_at,
                        dbm,
                        new_run: true,
                    });
                }
                self.entries.insert(
                    key,
                    Entry {
                        iface: iface.to_string(),
                        ap: ap.clone(),
                        first_seen: heard_wall,
                        last_seen: heard_wall,
                        last_seen_at: heard_at,
                        best_dbm: ap.signal_dbm,
                        samples,
                        in_range: true,
                    },
                );
                continue;
            };

            // Keep a name learned earlier if the AP now hides it again.
            let known_ssid = entry.ap.ssid.take();
            entry.ap = ap.clone();
            if entry.ap.ssid.is_none() {
                entry.ap.ssid = known_ssid;
            }

            if heard_at > entry.last_seen_at + SAME_OBSERVATION {
                entry.last_seen_at = heard_at;
                entry.last_seen = heard_wall;
                if let Some(dbm) = ap.signal_dbm {
                    entry.best_dbm = Some(entry.best_dbm.map_or(dbm, |b| b.max(dbm)));
                    entry.samples.push_back(Sample {
                        at: heard_at,
                        dbm,
                        new_run: !entry.in_range || resumed,
                    });
                    if entry.samples.len() > MAX_SAMPLES {
                        entry.samples.pop_front();
                    }
                }
            }
        }

        let present: HashSet<[u8; 6]> = snap.aps.iter().map(|a| a.bssid).collect();
        for e in self.entries.values_mut().filter(|e| e.iface == iface) {
            e.in_range = present.contains(&e.ap.bssid);
        }
    }

    pub fn for_iface<'a>(&'a self, iface: &'a str) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries.values().filter(move |e| e.iface == iface)
    }

    /// Forget everything recorded for this interface.
    pub fn clear(&mut self, iface: &str) {
        self.entries.retain(|(name, _), _| name != iface);
    }

    /// Every network name heard this session, on any card.
    pub fn all_ssids(&self) -> std::collections::HashSet<String> {
        self.entries
            .values()
            .filter_map(|e| e.ap.ssid.clone())
            .collect()
    }

    pub fn entry(&self, iface: &str, bssid: &[u8; 6]) -> Option<&Entry> {
        self.entries.get(&(iface.to_string(), *bssid))
    }

    pub fn is_paused(&self, iface: &str) -> bool {
        self.paused.contains(iface)
    }

    /// When recording began (monotonic, wall-clock).
    pub fn started(&self) -> Option<(Instant, SystemTime)> {
        self.started
    }
}

/// Local wall-clock time as HH:MM:SS.
pub fn clock(t: SystemTime) -> String {
    local(t).map_or("--:--:--".into(), |tm| {
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    })
}

/// Local date and time, e.g. "2026-12-22 13:05:41".
pub fn date_time(t: SystemTime) -> String {
    local(t).map_or("----------".into(), |tm| {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    })
}

fn local(t: SystemTime) -> Option<libc::tm> {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    // SAFETY: tm is plain data; localtime_r only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return None;
    }
    Some(tm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ap(last: u8, ssid: &[u8], dbm: i32, seen_ms: u32) -> AccessPoint {
        let mut ies = vec![0, ssid.len() as u8];
        ies.extend_from_slice(ssid);
        AccessPoint::from_raw(&RawBss {
            bssid: [2, 0, 0, 0, 0, last],
            freq: 2412,
            ies,
            signal_mbm: Some(dbm * 100),
            seen_ms_ago: Some(seen_ms),
            ..Default::default()
        })
    }

    fn snap(at: Instant, aps: Vec<AccessPoint>) -> Snapshot {
        Snapshot {
            selected: Some("wlan0".into()),
            refreshed: Some(at),
            aps,
            ..Default::default()
        }
    }

    fn entry(h: &History, last: u8) -> &Entry {
        h.for_iface("wlan0")
            .find(|e| e.ap.bssid[5] == last)
            .expect("entry")
    }

    #[test]
    fn keeps_aps_that_leave_and_marks_them_gone() {
        let t0 = Instant::now();
        let mut h = History::default();
        h.record(&snap(t0, vec![ap(1, b"a", -50, 0), ap(2, b"b", -70, 0)]));
        h.record(&snap(
            t0 + Duration::from_secs(5),
            vec![ap(1, b"a", -55, 0)],
        ));

        assert_eq!(h.for_iface("wlan0").count(), 2);
        assert!(entry(&h, 1).in_range);
        let gone = entry(&h, 2);
        assert!(!gone.in_range);
        assert_eq!(gone.ap.ssid.as_deref(), Some("b"));
        assert_eq!(gone.best_dbm, Some(-70.0));
    }

    #[test]
    fn rereading_the_same_observation_adds_no_sample() {
        let t0 = Instant::now();
        let mut h = History::default();
        h.record(&snap(t0, vec![ap(1, b"a", -60, 0)]));
        // One second later the cache still holds the same beacon (now 1 s old).
        h.record(&snap(
            t0 + Duration::from_secs(1),
            vec![ap(1, b"a", -60, 1000)],
        ));
        assert_eq!(entry(&h, 1).samples.len(), 1);
        // A fresh beacon is a new sample and can raise the best value.
        h.record(&snap(
            t0 + Duration::from_secs(10),
            vec![ap(1, b"a", -45, 0)],
        ));
        let e = entry(&h, 1);
        assert_eq!(e.samples.len(), 2);
        assert_eq!(e.best_dbm, Some(-45.0));
        assert_eq!(e.worst_dbm(), Some(-60.0));
    }

    #[test]
    fn coming_back_starts_a_new_run() {
        let t0 = Instant::now();
        let mut h = History::default();
        h.record(&snap(t0, vec![ap(1, b"a", -60, 0)]));
        h.record(&snap(t0 + Duration::from_secs(40), vec![]));
        h.record(&snap(
            t0 + Duration::from_secs(80),
            vec![ap(1, b"a", -62, 0)],
        ));
        let e = entry(&h, 1);
        assert!(e.in_range);
        assert_eq!(e.samples.len(), 2);
        assert!(e.samples[1].new_run);
    }

    #[test]
    fn monitor_mode_pauses_instead_of_marking_gone() {
        use crate::device::InterfaceInfo;
        use crate::nl80211::Interface;
        let t0 = Instant::now();
        let mut h = History::default();
        h.record(&snap(t0, vec![ap(1, b"a", -60, 0)]));

        let mut paused = snap(t0 + Duration::from_secs(5), vec![]);
        paused.interfaces = vec![InterfaceInfo::from_nl(&Interface {
            ifindex: 1,
            name: "wlan0".into(),
            wiphy: 0,
            iftype: IfType::Monitor,
            mac: [0; 6],
            freq: None,
            txpower_mbm: None,
            ssid: None,
        })];
        h.record(&paused);
        assert!(entry(&h, 1).in_range, "not marked gone while paused");
        assert!(h.is_paused("wlan0"));

        h.record(&snap(
            t0 + Duration::from_secs(60),
            vec![ap(1, b"a", -61, 0)],
        ));
        assert!(!h.is_paused("wlan0"));
        let e = entry(&h, 1);
        assert_eq!(e.samples.len(), 2);
        assert!(
            e.samples[1].new_run,
            "line breaks across the monitor-mode gap"
        );
    }

    #[test]
    fn hidden_ssid_keeps_known_name_and_clear_is_per_iface() {
        let t0 = Instant::now();
        let mut h = History::default();
        h.record(&snap(t0, vec![ap(1, b"cafe", -60, 0)]));
        h.record(&snap(t0 + Duration::from_secs(5), vec![ap(1, b"", -60, 0)]));
        assert_eq!(entry(&h, 1).ap.ssid.as_deref(), Some("cafe"));

        h.clear("other0");
        assert_eq!(h.for_iface("wlan0").count(), 1);
        h.clear("wlan0");
        assert_eq!(h.for_iface("wlan0").count(), 0);
    }
}

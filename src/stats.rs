//! Totals and breakdowns over a set of networks (live list, session or all
//! time) for the Stats view.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ap::{AccessPoint, channel_from_freq, signal_label};
use crate::frames::Mac;
use crate::history::Entry;
use crate::netlog::KnownNet;
use crate::oui;

/// The facts about one network that the stats need.
#[derive(Clone, Debug)]
pub struct Facts {
    pub bssid: Mac,
    pub ssid: Option<String>,
    pub security: String,
    pub generation: Option<u8>,
    pub freq: u32,
    pub dbm: Option<f32>,
    pub wps: bool,
}

impl From<&AccessPoint> for Facts {
    fn from(a: &AccessPoint) -> Self {
        Self {
            bssid: a.bssid,
            ssid: a.ssid.clone(),
            security: a.security.clone(),
            generation: a.generation,
            freq: a.freq,
            dbm: a.signal_dbm,
            wps: a.wps,
        }
    }
}

impl From<&Entry> for Facts {
    /// Uses the best signal seen this session.
    fn from(e: &Entry) -> Self {
        Self {
            dbm: e.best_dbm.or(e.ap.signal_dbm),
            ..Facts::from(&e.ap)
        }
    }
}

impl From<&KnownNet> for Facts {
    fn from(n: &KnownNet) -> Self {
        Self {
            bssid: n.mac().unwrap_or_default(),
            ssid: n.ssid.clone(),
            security: n.security.clone(),
            generation: n.generation,
            freq: n.freq,
            dbm: n.best_dbm,
            wps: n.wps,
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Stats {
    pub bssids: usize,
    /// Distinct network names (hidden ones not counted).
    pub names: usize,
    pub hidden: usize,
    pub wps: usize,
    pub open: usize,
    /// Most common first.
    pub security: Vec<(String, usize)>,
    /// Legacy, Wi-Fi 4, 5, 6, 7 (only those present).
    pub generation: Vec<(String, usize)>,
    pub bands: Vec<(String, usize)>,
    /// Networks per 2.4 GHz channel 1-14 (zeros included, for a chart).
    pub channels_24: Vec<(u32, usize)>,
    /// Networks per 5/6 GHz channel (only used ones).
    pub channels_high: Vec<(u32, usize)>,
    /// Top makers, most common first; randomised/unknown grouped.
    pub vendors: Vec<(String, usize)>,
    /// Excellent ... Poor, then "no reading".
    pub signal: Vec<(String, usize)>,
}

fn ranked(map: HashMap<String, usize>) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

/// Count names, treating "TP-Link" and "TP-LINK" as one (registry entries
/// differ in capitalisation); shown with the first spelling seen.
fn group_ignoring_case(names: Vec<String>) -> Vec<(String, usize)> {
    let mut groups: HashMap<String, (String, usize)> = HashMap::new();
    for n in names {
        groups
            .entry(n.to_lowercase())
            .or_insert_with(|| (n.clone(), 0))
            .1 += 1;
    }
    ranked(groups.into_values().collect())
}

pub fn compute(facts: &[Facts]) -> Stats {
    let mut s = Stats {
        bssids: facts.len(),
        ..Default::default()
    };
    let mut names = HashSet::new();
    let mut security = HashMap::new();
    let mut generation = BTreeMap::new();
    let mut bands = BTreeMap::new();
    let mut ch24 = BTreeMap::new();
    let mut high = BTreeMap::new();
    let mut vendors: Vec<String> = Vec::new();
    let mut signal = HashMap::new();

    for f in facts {
        match &f.ssid {
            Some(n) => {
                names.insert(n.clone());
            }
            None => s.hidden += 1,
        }
        s.wps += usize::from(f.wps);
        s.open += usize::from(f.security == "Open");
        let sec = if f.security.is_empty() {
            "Unknown"
        } else {
            &f.security
        };
        *security.entry(sec.to_string()).or_default() += 1;
        // Ordered by generation number; 0 = before 802.11n.
        *generation.entry(f.generation.unwrap_or(0)).or_insert(0) += 1;
        let band = match f.freq {
            2400..=2500 => "2.4 GHz",
            4900..=5900 => "5 GHz",
            5925..=7125 => "6 GHz",
            _ => "other",
        };
        *bands.entry(band).or_insert(0) += 1;
        if let Some(ch) = channel_from_freq(f.freq) {
            if f.freq < 3000 {
                *ch24.entry(ch).or_insert(0) += 1;
            } else {
                *high.entry(ch).or_insert(0) += 1;
            }
        }
        let maker = match oui::vendor(&f.bssid) {
            Some(v) => oui::short(v),
            None if f.bssid[0] & 0x02 != 0 => "Randomised / extra network".into(),
            None => "Unknown maker".into(),
        };
        vendors.push(maker);
        let bucket = f.dbm.map_or("No reading", signal_label);
        *signal.entry(bucket.to_string()).or_default() += 1;
    }

    s.names = names.len();
    s.security = ranked(security);
    s.generation = generation
        .into_iter()
        .map(|(g, n)| {
            let label = match g {
                0 => "Legacy (a/b/g)".to_string(),
                g => format!("Wi-Fi {g}"),
            };
            (label, n)
        })
        .collect();
    s.bands = bands.into_iter().map(|(b, n)| (b.to_string(), n)).collect();
    s.channels_24 = (1..=14)
        .map(|c| (c, ch24.get(&c).copied().unwrap_or(0)))
        .collect();
    if s.channels_24.last().is_some_and(|(_, n)| *n == 0) {
        s.channels_24.pop(); // channel 14 only if someone uses it
    }
    s.channels_high = high.into_iter().collect();
    let mut v = group_ignoring_case(vendors);
    v.truncate(8);
    s.vendors = v;
    s.signal = ["Excellent", "Good", "Fair", "Weak", "Poor", "No reading"]
        .iter()
        .filter_map(|b| signal.get(*b).map(|n| (b.to_string(), *n)))
        .collect();
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(
        last: u8,
        ssid: Option<&str>,
        security: &str,
        generation: Option<u8>,
        freq: u32,
        dbm: Option<f32>,
        wps: bool,
    ) -> Facts {
        Facts {
            bssid: [0x02, 0, 0, 0, 0, last],
            ssid: ssid.map(str::to_string),
            security: security.into(),
            generation,
            freq,
            dbm,
            wps,
        }
    }

    #[test]
    fn counts_and_breakdowns() {
        let facts = [
            f(1, Some("home"), "WPA2", Some(6), 2437, Some(-45.0), false),
            f(2, Some("home"), "WPA2", Some(5), 5180, Some(-65.0), true),
            f(3, None, "WPA2", Some(4), 2437, Some(-75.0), false),
            f(4, Some("cafe"), "Open", None, 2412, Some(-90.0), false),
            f(5, Some("lab"), "WPA3", Some(6), 2462, None, true),
        ];
        let s = compute(&facts);
        assert_eq!(
            (s.bssids, s.names, s.hidden, s.wps, s.open),
            (5, 3, 1, 2, 1)
        );
        assert_eq!(s.security[0], ("WPA2".to_string(), 3));
        assert_eq!(
            s.generation,
            vec![
                ("Legacy (a/b/g)".into(), 1),
                ("Wi-Fi 4".into(), 1),
                ("Wi-Fi 5".into(), 1),
                ("Wi-Fi 6".into(), 2)
            ]
        );
        assert_eq!(s.bands, vec![("2.4 GHz".into(), 4), ("5 GHz".into(), 1)]);
        assert_eq!(s.channels_24.len(), 13, "no channel 14 column when unused");
        assert_eq!(s.channels_24[5], (6, 2));
        assert_eq!(s.channels_high, vec![(36, 1)]);
        assert_eq!(s.vendors, vec![("Randomised / extra network".into(), 5)]);
        assert_eq!(
            s.signal,
            vec![
                ("Excellent".into(), 1),
                ("Fair".into(), 1),
                ("Weak".into(), 1),
                ("Poor".into(), 1),
                ("No reading".into(), 1)
            ]
        );
    }

    #[test]
    fn makers_differing_only_in_case_are_one() {
        let v = group_ignoring_case(vec![
            "TP-Link".into(),
            "TP-LINK".into(),
            "ASUSTek".into(),
            "tp-link".into(),
        ]);
        assert_eq!(v, vec![("TP-Link".into(), 3), ("ASUSTek".into(), 1)]);
    }

    #[test]
    fn empty_is_fine() {
        let s = compute(&[]);
        assert_eq!(s.bssids, 0);
        assert!(s.security.is_empty());
        assert_eq!(s.channels_24.len(), 13);
    }
}

//! Analysis over the current AP list: evil-twin warnings and channel advice.

use std::collections::HashMap;

use crate::ap::{AccessPoint, SecLevel, channel_from_freq, quality_from_dbm};
use crate::oui;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TwinLevel {
    /// Same name, same security, different maker: often just an extender.
    Note,
    /// Same name with weaker security than the others: a classic evil twin.
    Warn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinFlag {
    pub level: TwinLevel,
    pub reason: String,
}

/// Look for networks that copy another network's name.
pub fn twin_flags(aps: &[AccessPoint]) -> HashMap<[u8; 6], TwinFlag> {
    let mut by_name: HashMap<&str, Vec<&AccessPoint>> = HashMap::new();
    for ap in aps {
        if let Some(name) = ap.ssid.as_deref().filter(|s| !s.is_empty()) {
            by_name.entry(name).or_default().push(ap);
        }
    }
    let mut flags = HashMap::new();
    for (name, group) in by_name {
        if group.len() < 2 {
            continue;
        }
        let strongest = group
            .iter()
            .map(|a| a.sec_level)
            .max()
            .unwrap_or(SecLevel::Open);
        let strong_label = group
            .iter()
            .find(|a| a.sec_level == strongest)
            .map(|a| a.security.clone())
            .unwrap_or_default();
        for ap in &group {
            if ap.sec_level < strongest
                && (ap.sec_level == SecLevel::Open || strongest >= SecLevel::Good)
            {
                let others = group.iter().filter(|o| o.sec_level == strongest).count();
                flags.insert(
                    ap.bssid,
                    TwinFlag {
                        level: TwinLevel::Warn,
                        reason: format!(
                            "\"{name}\" also appears as {others} network{} using {strong_label}, \
                             but this one is {}. It could be an impostor (evil twin): \
                             don't connect unless you know it's genuine.",
                            if others == 1 { "" } else { "s" },
                            ap.security
                        ),
                    },
                );
            }
        }
        // Same security everywhere: compare makers (only when both are known).
        let makers: Vec<(&AccessPoint, &str)> = group
            .iter()
            .filter_map(|a| oui::vendor(&a.bssid).map(|v| (*a, v)))
            .collect();
        for (ap, maker) in &makers {
            let other = makers.iter().find(|(o, m)| {
                o.bssid != ap.bssid
                    && oui::short(m) != oui::short(maker)
                    && o.sec_level == ap.sec_level
            });
            if let Some((_, other_maker)) = other {
                flags.entry(ap.bssid).or_insert_with(|| TwinFlag {
                    level: TwinLevel::Note,
                    reason: format!(
                        "\"{name}\" is also broadcast by a {} device, this one is {}. Often a \
                         range extender or mesh unit; worth a look if you don't own both.",
                        oui::short(other_maker),
                        oui::short(maker)
                    ),
                });
            }
        }
    }
    flags
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChannelScore {
    pub freq: u32,
    pub channel: u32,
    /// Lower is better: overlap with neighbours, weighted by their signal.
    pub score: f32,
    /// Networks on exactly this channel (they share airtime politely).
    pub same: usize,
    /// Networks partly overlapping it (they interfere).
    pub overlapping: usize,
    pub strongest_dbm: Option<f32>,
}

/// Score candidate 20 MHz channels against the networks around.
pub fn score_channels(aps: &[&AccessPoint], candidates: &[u32]) -> Vec<ChannelScore> {
    candidates
        .iter()
        .filter_map(|&f| {
            let channel = channel_from_freq(f)?;
            let (lo, hi) = (f - 10, f + 10);
            let mut s = ChannelScore {
                freq: f,
                channel,
                score: 0.0,
                same: 0,
                overlapping: 0,
                strongest_dbm: None,
            };
            for ap in aps {
                let overlap = ap.span_mhz.1.min(hi).saturating_sub(ap.span_mhz.0.max(lo));
                if overlap == 0 {
                    continue;
                }
                let weight = ap
                    .signal_dbm
                    .map_or(0.3, |d| f32::from(quality_from_dbm(d)) / 100.0);
                let frac = overlap as f32 / 20.0;
                if ap.freq == f {
                    s.same += 1;
                    s.score += frac * weight;
                } else {
                    s.overlapping += 1;
                    s.score += frac * weight * 1.5;
                }
                if let Some(d) = ap.signal_dbm {
                    s.strongest_dbm = Some(s.strongest_dbm.map_or(d, |m: f32| m.max(d)));
                }
            }
            Some(s)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ap(last: u8, ssid: &str, freq: u32, dbm: i32, rsn: bool) -> AccessPoint {
        let mut ies = vec![0, ssid.len() as u8];
        ies.extend_from_slice(ssid.as_bytes());
        if rsn {
            ies.extend_from_slice(&[
                48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0,
                0,
            ]);
        }
        AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, last],
            freq,
            capability: if rsn { 0x0011 } else { 0x0001 },
            ies,
            signal_mbm: Some(dbm * 100),
            ..Default::default()
        })
    }

    #[test]
    fn open_copy_of_a_protected_network_is_flagged() {
        let aps = [
            ap(1, "home", 2437, -50, true),
            ap(2, "home", 2462, -40, false), // open impostor
            ap(3, "cafe", 2412, -60, false), // open, but unique name
        ];
        let flags = twin_flags(&aps);
        assert_eq!(flags.len(), 1);
        let f = &flags[&[0x02, 0, 0, 0, 0, 2]];
        assert_eq!(f.level, TwinLevel::Warn);
        assert!(f.reason.contains("WPA2") && f.reason.contains("Open"));
    }

    #[test]
    fn same_security_same_name_is_fine() {
        let aps = [
            ap(1, "mesh", 2412, -50, true),
            ap(2, "mesh", 2437, -60, true),
        ];
        assert!(twin_flags(&aps).is_empty());
    }

    #[test]
    fn prefers_the_quiet_channel() {
        let busy6 = ap(1, "a", 2437, -45, true);
        let also6 = ap(2, "b", 2437, -50, true);
        let near11 = ap(3, "c", 2457, -85, true); // channel 10, weak, overlaps 11 a bit
        let aps = [&busy6, &also6, &near11];
        let scores = score_channels(&aps, &[2412, 2437, 2462]);
        let by = |ch: u32| scores.iter().find(|s| s.channel == ch).unwrap();
        assert_eq!(by(6).same, 2);
        assert_eq!(by(11).overlapping, 1);
        assert_eq!(by(1).score, 0.0);
        let best = scores
            .iter()
            .min_by(|a, b| a.score.total_cmp(&b.score))
            .unwrap();
        assert_eq!(best.channel, 1);
        assert!(by(6).score > by(11).score);
    }
}

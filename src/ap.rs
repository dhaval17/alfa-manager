//! Turn raw scan results into displayable access-point rows by decoding the
//! 802.11 information elements (SSID, RSN/WPA, HT/VHT/HE capabilities, ...).

use crate::nl80211::RawBss;

/// How trustworthy the network's security is, for colouring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecLevel {
    Open,
    Weak,
    Good,
    Strong,
}

#[derive(Clone, Debug)]
pub struct AccessPoint {
    pub bssid: [u8; 6],
    /// `None` for a hidden network.
    pub ssid: Option<String>,
    pub freq: u32,
    pub channel: Option<u32>,
    pub signal_dbm: Option<f32>,
    /// 0..=100
    pub quality: u8,
    pub security: String,
    pub sec_level: SecLevel,
    pub wps: bool,
    /// e.g. "b/g/n"
    pub standards: String,
    /// Wi-Fi generation (4 = n, 5 = ac, 6 = ax, 7 = be), if any.
    pub generation: Option<u8>,
    pub width_mhz: u16,
    pub max_legacy_rate: f32,
    pub beacon_interval: u16,
    pub seen_ms_ago: Option<u32>,
    /// This interface is associated with this AP right now.
    pub associated: bool,
    /// Frequencies the AP's channel occupies (MHz), for the congestion chart.
    pub span_mhz: (u32, u32),
    /// Capability field and raw information elements, for the detail view.
    pub capability: u16,
    pub ies: Vec<u8>,
}

impl AccessPoint {
    pub fn from_raw(raw: &RawBss) -> Self {
        let ies = parse_ies(&raw.ies);
        let signal_dbm = raw.signal_mbm.map(|mbm| mbm as f32 / 100.0);
        let quality = match (signal_dbm, raw.signal_unspec) {
            (Some(dbm), _) => quality_from_dbm(dbm),
            (None, Some(q)) => q.min(100),
            (None, None) => 0,
        };
        let (security, sec_level) = security(&ies, raw.capability);

        let band_24 = (2400..2500).contains(&raw.freq);
        let mut stds: Vec<&str> = Vec::new();
        if band_24 {
            stds.push(if ies.max_rate > 11.0 { "b/g" } else { "b" });
        } else {
            stds.push("a");
        }
        let mut generation = None;
        if ies.ht {
            stds.push("n");
            generation = Some(4);
        }
        if ies.vht {
            stds.push("ac");
            generation = Some(5);
        }
        if ies.he {
            stds.push("ax");
            generation = Some(6);
        }
        if ies.eht {
            stds.push("be");
            generation = Some(7);
        }

        let (width_mhz, span_mhz) = channel_span(raw.freq, &ies);

        Self {
            bssid: raw.bssid,
            ssid: ies.ssid.as_deref().and_then(decode_ssid),
            freq: raw.freq,
            channel: channel_from_freq(raw.freq).or(ies.ds_channel.map(u32::from)),
            signal_dbm,
            quality,
            security,
            sec_level,
            wps: ies.wps,
            standards: stds.join("/"),
            generation,
            width_mhz,
            max_legacy_rate: ies.max_rate,
            beacon_interval: raw.beacon_interval,
            seen_ms_ago: raw.seen_ms_ago,
            // NL80211_BSS_STATUS: 0 authenticated, 1 associated, 2 IBSS joined
            associated: matches!(raw.status, Some(1) | Some(2)),
            span_mhz,
            capability: raw.capability,
            ies: raw.ies.clone(),
        }
    }

    pub fn bssid_str(&self) -> String {
        format_mac(&self.bssid)
    }

    pub fn ssid_display(&self) -> &str {
        self.ssid.as_deref().unwrap_or("<hidden>")
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Map dBm to 0..100 % the way NetworkManager does: -100 dBm or worse is 0 %,
/// -40 dBm or better is 100 %, linear in between.
pub fn quality_from_dbm(dbm: f32) -> u8 {
    let c = dbm.clamp(-100.0, -40.0);
    ((c + 100.0) * 100.0 / 60.0).round() as u8
}

/// A plain-words rating for a signal level.
pub fn signal_label(dbm: f32) -> &'static str {
    match dbm {
        d if d >= -50.0 => "Excellent",
        d if d >= -60.0 => "Good",
        d if d >= -70.0 => "Fair",
        d if d >= -80.0 => "Weak",
        _ => "Poor",
    }
}

/// Channel number for a channel's centre frequency (MHz); anything that
/// isn't exactly on a channel gives `None`.
pub fn channel_from_freq(freq: u32) -> Option<u32> {
    let on_grid = |base: u32| (freq - base).is_multiple_of(5).then(|| (freq - base) / 5);
    match freq {
        2484 => Some(14),
        2412..=2472 => on_grid(2407),
        5000..=5895 => on_grid(5000),
        5955..=7115 => on_grid(5950),
        _ => None,
    }
}

pub fn band_label(freq: u32) -> &'static str {
    match freq {
        2400..=2500 => "2.4 GHz",
        4900..=5900 => "5 GHz",
        5925..=7125 => "6 GHz",
        _ => "?",
    }
}

#[derive(Default, Debug)]
struct Ies {
    ssid: Option<Vec<u8>>,
    ds_channel: Option<u8>,
    max_rate: f32,
    rsn: Option<Rsn>,
    wpa1: bool,
    wps: bool,
    ht: bool,
    ht_40: bool,
    /// HT secondary channel: 1 = above, 3 = below the primary.
    ht_sec_offset: u8,
    vht: bool,
    vht_width: Option<u8>,
    /// VHT operation centre segments (channel numbers).
    vht_seg: (u8, u8),
    he: bool,
    eht: bool,
}

#[derive(Default, Debug)]
struct Rsn {
    pairwise: Vec<u8>,
    akms: Vec<u8>,
}

fn parse_ies(data: &[u8]) -> Ies {
    let mut ies = Ies::default();
    let mut i = 0;
    while i + 2 <= data.len() {
        let id = data[i];
        let len = data[i + 1] as usize;
        let Some(v) = data.get(i + 2..i + 2 + len) else {
            break;
        };
        i += 2 + len;
        match id {
            0 if ies.ssid.is_none() => ies.ssid = Some(v.to_vec()),
            // Supported / extended rates, in 500 kb/s units. Values >= 0x7a with
            // the high bit set are BSS-membership selectors, not rates.
            1 | 50 => {
                for &r in v {
                    let rate = r & 0x7f;
                    if rate < 0x7a {
                        ies.max_rate = ies.max_rate.max(rate as f32 * 0.5);
                    }
                }
            }
            3 => ies.ds_channel = v.first().copied(),
            45 => ies.ht = true,
            // HT operation: secondary channel offset set + STA channel width 40
            61 if v.len() >= 2 => {
                ies.ht_40 = v[1] & 0x03 != 0 && v[1] & 0x04 != 0;
                ies.ht_sec_offset = v[1] & 0x03;
            }
            48 => ies.rsn = Some(parse_rsn(v)),
            191 => ies.vht = true,
            192 => {
                ies.vht_width = v.first().copied();
                ies.vht_seg = (
                    v.get(1).copied().unwrap_or(0),
                    v.get(2).copied().unwrap_or(0),
                );
            }
            221 if v.len() >= 4 && v[..3] == [0x00, 0x50, 0xf2] => match v[3] {
                1 => ies.wpa1 = true,
                4 => ies.wps = true,
                _ => {}
            },
            255 => match v.first() {
                Some(35) => ies.he = true,
                Some(108) => ies.eht = true,
                _ => {}
            },
            _ => {}
        }
    }
    ies
}

/// RSN element: version(2) group(4) n(2) pairwise(4n) m(2) akm(4m) ...
/// Only suites under the IEEE OUI 00-0F-AC are kept (by suite type byte).
fn parse_rsn(v: &[u8]) -> Rsn {
    fn suites(v: &[u8], at: usize) -> (Vec<u8>, usize) {
        let Some(n) = v.get(at..at + 2) else {
            return (Vec::new(), v.len());
        };
        let n = u16::from_le_bytes([n[0], n[1]]) as usize;
        let mut out = Vec::new();
        for k in 0..n {
            let s = at + 2 + 4 * k;
            if let Some(suite) = v.get(s..s + 4)
                && suite[..3] == [0x00, 0x0f, 0xac]
            {
                out.push(suite[3]);
            }
        }
        (out, at + 2 + 4 * n)
    }
    let (pairwise, next) = suites(v, 6);
    let (akms, _) = suites(v, next);
    Rsn { pairwise, akms }
}

fn security(ies: &Ies, capability: u16) -> (String, SecLevel) {
    let privacy = capability & 0x0010 != 0;
    let Some(rsn) = &ies.rsn else {
        return if ies.wpa1 {
            ("WPA".into(), SecLevel::Weak)
        } else if privacy {
            ("WEP".into(), SecLevel::Weak)
        } else {
            ("Open".into(), SecLevel::Open)
        };
    };

    let has = |set: &[u8]| rsn.akms.iter().any(|a| set.contains(a));
    let sae = has(&[8, 9, 24, 25]);
    let psk = has(&[2, 4, 6]);
    let ent_192 = has(&[11, 12, 13]);
    let ent = has(&[1, 3, 5]);
    let owe = has(&[18]);

    let (base, mut level) = if sae && psk {
        ("WPA2/WPA3", SecLevel::Good)
    } else if sae {
        ("WPA3", SecLevel::Strong)
    } else if ent_192 {
        ("WPA3-Enterprise", SecLevel::Strong)
    } else if ent {
        ("WPA2-Enterprise", SecLevel::Good)
    } else if owe {
        ("OWE", SecLevel::Good)
    } else {
        ("WPA2", SecLevel::Good)
    };
    // TKIP-only pairwise cipher is the broken legacy setup.
    if !rsn.pairwise.is_empty() && rsn.pairwise.iter().all(|&c| c == 2) {
        level = SecLevel::Weak;
    }
    let label = if ies.wpa1 {
        level = level.min(SecLevel::Good);
        format!("WPA/{base}")
    } else {
        base.to_string()
    };
    (label, level)
}

/// Channel width and the frequency range it covers.
fn channel_span(freq: u32, ies: &Ies) -> (u16, (u32, u32)) {
    let is_5g = (4900..5900).contains(&freq);
    let (seg0, seg1) = ies.vht_seg;
    let vht_centre = |seg: u8| 5000 + 5 * u32::from(seg);
    match ies.vht_width {
        // 80 MHz, or 160 MHz signalled the newer way (seg1 is the 160 centre).
        Some(1) if is_5g && seg0 != 0 => {
            if seg1 != 0 && seg1.abs_diff(seg0) == 8 {
                let c = vht_centre(seg1);
                (160, (c - 80, c + 80))
            } else {
                let c = vht_centre(seg0);
                (80, (c - 40, c + 40))
            }
        }
        Some(2) if is_5g && seg0 != 0 => {
            let c = vht_centre(seg0);
            (160, (c - 80, c + 80))
        }
        Some(3) => (160, (freq - 10, freq + 10)), // 80+80: two separate blocks; show primary
        _ if ies.ht_40 && ies.ht_sec_offset == 1 => (40, (freq - 10, freq + 30)),
        _ if ies.ht_40 && ies.ht_sec_offset == 3 => (40, (freq.saturating_sub(30), freq + 10)),
        _ => (20, (freq.saturating_sub(10), freq + 10)),
    }
}

fn decode_ssid(raw: &[u8]) -> Option<String> {
    // Hidden networks send an empty SSID or one made of NUL bytes.
    if raw.iter().all(|&b| b == 0) {
        return None;
    }
    Some(
        String::from_utf8_lossy(raw)
            .chars()
            .map(|c| if c.is_control() { '\u{b7}' } else { c })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ie(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![id, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    fn rsn(akms: &[u8]) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x0f, 0xac, a]);
        }
        b.extend_from_slice(&[0, 0]); // RSN capabilities
        ie(48, &b)
    }

    fn bss(ies: Vec<u8>, capability: u16) -> RawBss {
        RawBss {
            bssid: [0x00, 0xc0, 0xca, 1, 2, 3],
            freq: 2437,
            capability,
            ies,
            signal_mbm: Some(-5500),
            ..Default::default()
        }
    }

    #[test]
    fn quality_mapping() {
        assert_eq!(quality_from_dbm(-30.0), 100);
        assert_eq!(quality_from_dbm(-40.0), 100);
        assert_eq!(quality_from_dbm(-70.0), 50);
        assert_eq!(quality_from_dbm(-100.0), 0);
        assert_eq!(quality_from_dbm(-110.0), 0);
    }

    #[test]
    fn channels() {
        assert_eq!(channel_from_freq(2412), Some(1));
        assert_eq!(channel_from_freq(2472), Some(13));
        assert_eq!(channel_from_freq(2484), Some(14));
        assert_eq!(channel_from_freq(5180), Some(36));
        assert_eq!(channel_from_freq(5745), Some(149));
        assert_eq!(channel_from_freq(5955), Some(1));
        // Off-grid frequencies are not channels.
        assert_eq!(channel_from_freq(2413), None);
        assert_eq!(channel_from_freq(5181), None);
        assert_eq!(channel_from_freq(2400), None);
    }

    #[test]
    fn wpa2_psk_with_n_and_g() {
        let mut ies = ie(0, b"HomeNet");
        ies.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c])); // up to 54 Mb/s
        ies.extend(ie(3, &[6]));
        ies.extend(ie(45, &[0; 26]));
        ies.extend(rsn(&[2]));
        let ap = AccessPoint::from_raw(&bss(ies, 0x0011));
        assert_eq!(ap.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(ap.security, "WPA2");
        assert_eq!(ap.sec_level, SecLevel::Good);
        assert_eq!(ap.standards, "b/g/n");
        assert_eq!(ap.generation, Some(4));
        assert_eq!(ap.channel, Some(6));
        assert_eq!(ap.signal_dbm, Some(-55.0));
        assert_eq!(ap.quality, 75);
        assert_eq!(ap.max_legacy_rate, 54.0);
    }

    #[test]
    fn channel_spans() {
        let mut ies = ie(0, b"x");
        ies.extend(ie(61, &[6, 0x07, 0, 0, 0])); // primary 6, secondary below, 40 MHz
        let mut b = bss(ies, 0);
        b.freq = 2437;
        let ap = AccessPoint::from_raw(&b);
        assert_eq!((ap.width_mhz, ap.span_mhz), (40, (2407, 2447)));

        let mut ies = ie(0, b"x");
        ies.extend(ie(192, &[1, 42, 0, 0, 0])); // VHT 80, centre channel 42
        let mut b = bss(ies, 0);
        b.freq = 5180;
        let ap = AccessPoint::from_raw(&b);
        assert_eq!((ap.width_mhz, ap.span_mhz), (80, (5170, 5250)));

        let plain = AccessPoint::from_raw(&bss(ie(0, b"x"), 0));
        assert_eq!(plain.span_mhz, (2427, 2447));
    }

    #[test]
    fn wpa3_transition_and_wps() {
        let mut ies = ie(0, b"x");
        ies.extend(rsn(&[2, 8]));
        ies.extend(ie(221, &[0x00, 0x50, 0xf2, 4, 0x10, 0x4a]));
        let ap = AccessPoint::from_raw(&bss(ies, 0x0011));
        assert_eq!(ap.security, "WPA2/WPA3");
        assert!(ap.wps);
    }

    #[test]
    fn open_wep_hidden() {
        let open = AccessPoint::from_raw(&bss(ie(0, b"cafe"), 0x0001));
        assert_eq!(
            (open.security.as_str(), open.sec_level),
            ("Open", SecLevel::Open)
        );

        let wep = AccessPoint::from_raw(&bss(ie(0, &[0, 0, 0]), 0x0011));
        assert_eq!(wep.security, "WEP");
        assert_eq!(wep.ssid, None);
        assert_eq!(wep.ssid_display(), "<hidden>");
    }

    #[test]
    fn truncated_ie_does_not_panic() {
        let ap = AccessPoint::from_raw(&bss(vec![0, 10, b'a'], 0));
        assert_eq!(ap.ssid, None);
    }
}

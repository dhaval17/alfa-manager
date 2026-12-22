//! Everything an access point advertises in its beacon, decoded into plain
//! rows for the detail panel.

use crate::ap::{AccessPoint, band_label};
use crate::oui;

pub struct Section {
    pub title: &'static str,
    pub rows: Vec<(String, String)>,
}

impl Section {
    fn new(title: &'static str) -> Self {
        Self {
            title,
            rows: Vec::new(),
        }
    }

    fn row(&mut self, key: &str, value: impl Into<String>) {
        self.rows.push((key.to_string(), value.into()));
    }
}

/// Iterate information elements as (id, payload).
fn elements(ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut i = 0;
    std::iter::from_fn(move || {
        let id = *ies.get(i)?;
        let len = *ies.get(i + 1)? as usize;
        let v = ies.get(i + 2..i + 2 + len)?;
        i += 2 + len;
        Some((id, v))
    })
}

fn u16le(v: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(v.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(v: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(v.get(at..at + 4)?.try_into().ok()?))
}

pub fn describe(ap: &AccessPoint) -> Vec<Section> {
    let mut net = Section::new("Network");
    let mut sec = Section::new("Security");
    let mut phy = Section::new("Speeds and standards");
    let mut extra = Section::new("Load and roaming");
    let mut vendors = Section::new("Vendor elements");

    net.row("SSID", ap.ssid.clone().unwrap_or_else(|| "<hidden>".into()));
    net.row("BSSID", ap.bssid_str());
    net.row(
        "Vendor",
        match oui::vendor(&ap.bssid) {
            Some(v) => v.to_string(),
            None if ap.bssid[0] & 0x02 != 0 => {
                "none (locally administered: usually an extra network on the same router)".into()
            }
            None if !oui::available() => "unknown (no OUI database: install `ieee-data`)".into(),
            None => "unknown".into(),
        },
    );
    if let Some(ch) = ap.channel {
        net.row(
            "Channel",
            format!("{ch} · {} MHz · {}", ap.freq, band_label(ap.freq)),
        );
    }
    net.row(
        "Width",
        format!(
            "{} MHz ({}–{} MHz)",
            ap.width_mhz, ap.span_mhz.0, ap.span_mhz.1
        ),
    );
    if ap.beacon_interval > 0 {
        let ms = f32::from(ap.beacon_interval) * 1.024;
        net.row(
            "Beacon interval",
            format!("{} TU ({ms:.0} ms)", ap.beacon_interval),
        );
    }
    net.row("Capabilities", capabilities(ap.capability));

    sec.row("Summary", ap.security.clone());
    let mut rates: Vec<(f32, bool)> = Vec::new();
    let mut required = Vec::new();
    let mut ht_streams = None;
    let mut vht_streams = None;

    for (id, v) in elements(&ap.ies) {
        match id {
            1 | 50 => {
                for &r in v {
                    match r {
                        0xff => required.push("HT (802.11n)"),
                        0xfe => required.push("VHT (802.11ac)"),
                        0xfb | 0xfa => required.push("SAE hash-to-element"),
                        _ => rates.push((f32::from(r & 0x7f) / 2.0, r & 0x80 != 0)),
                    }
                }
            }
            5 if v.len() >= 2 => net.row("DTIM period", format!("every {} beacons", v[1])),
            7 if v.len() >= 3 => net.row("Country", country(v)),
            11 if v.len() >= 3 => {
                let stations = u16le(v, 0).unwrap_or(0);
                let util = f32::from(v[2]) * 100.0 / 255.0;
                extra.row("Clients connected", stations.to_string());
                extra.row(
                    "Channel busy",
                    format!("{util:.0}% (as measured by the AP)"),
                );
            }
            45 => {
                let cap = u16le(v, 0).unwrap_or(0);
                let streams = v
                    .get(3..7)
                    .map_or(0, |m| m.iter().filter(|b| **b != 0).count());
                ht_streams = Some(streams);
                let mut f = vec![format!("{streams} stream{}", plural(streams))];
                if cap & 0x0002 != 0 {
                    f.push("40 MHz capable".into());
                }
                if cap & 0x0060 != 0 {
                    f.push("short guard interval".into());
                }
                phy.row("802.11n (HT)", f.join(", "));
            }
            48 => rsn(v, &mut sec),
            54 => extra.row("Fast roaming (802.11r)", "yes"),
            70 => extra.row("Radio measurement (802.11k)", "yes"),
            127 => {
                if v.get(2).is_some_and(|b| b & 0x08 != 0) {
                    extra.row("Steering (802.11v BSS transition)", "yes");
                }
                if v.get(3).is_some_and(|b| b & 0x80 != 0) {
                    extra.row("Interworking (Hotspot 2.0 / Passpoint)", "yes");
                }
            }
            191 if v.len() >= 6 => {
                let cap = u32le(v, 0).unwrap_or(0);
                let rx_map = u16le(v, 4).unwrap_or(0xffff);
                let streams = (0..8).filter(|i| (rx_map >> (i * 2)) & 3 != 3).count();
                vht_streams = Some(streams);
                let widths = match (cap >> 2) & 3 {
                    0 => "up to 80 MHz",
                    _ => "up to 160 MHz",
                };
                phy.row(
                    "802.11ac (VHT)",
                    format!("{streams} stream{}, {widths}", plural(streams)),
                );
            }
            221 => vendor_element(v, &mut sec, &mut extra, &mut vendors),
            255 => match v.first() {
                Some(35) => phy.row("802.11ax (HE, Wi-Fi 6)", "yes"),
                Some(36) if v.len() >= 5 => {
                    extra.row("BSS colour (Wi-Fi 6)", (v[4] & 0x3f).to_string())
                }
                Some(108) => phy.row("802.11be (EHT, Wi-Fi 7)", "yes"),
                _ => {}
            },
            _ => {}
        }
    }

    phy.rows
        .insert(0, ("Standards".into(), ap.standards.clone()));
    // Rates arrive split over two elements; show them in order.
    rates.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mbps = |r: f32| {
        if r.fract() == 0.0 {
            format!("{r:.0}")
        } else {
            format!("{r}")
        }
    };
    let all: Vec<String> = rates.iter().map(|(r, _)| mbps(*r)).collect();
    let basic: Vec<String> = rates
        .iter()
        .filter(|(_, b)| *b)
        .map(|(r, _)| mbps(*r))
        .collect();
    if !all.is_empty() {
        phy.rows.insert(
            1,
            ("Legacy rates".into(), format!("{} Mb/s", all.join(", "))),
        );
    }
    if !basic.is_empty() {
        phy.rows.insert(
            2,
            (
                "Required (basic) rates".into(),
                format!("{} Mb/s", basic.join(", ")),
            ),
        );
    }
    if !required.is_empty() {
        phy.row("Clients must support", required.join(", "));
    }
    if let Some(n) = vht_streams.or(ht_streams) {
        phy.row("Spatial streams", n.to_string());
    }

    [net, sec, phy, extra, vendors]
        .into_iter()
        .filter(|s| !s.rows.is_empty())
        .collect()
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn capabilities(cap: u16) -> String {
    let names = [
        (0, "infrastructure"),
        (1, "ad-hoc"),
        (4, "encrypted"),
        (5, "short preamble"),
        (8, "spectrum management"),
        (9, "QoS"),
        (10, "short slot time"),
        (12, "radio measurement"),
    ];
    let set: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| cap & (1 << bit) != 0)
        .map(|(_, n)| *n)
        .collect();
    if set.is_empty() {
        "none".into()
    } else {
        set.join(", ")
    }
}

/// Country element: code, environment, then (first channel, count, max dBm) triplets.
fn country(v: &[u8]) -> String {
    let code = String::from_utf8_lossy(&v[..2]).to_string();
    // ISO reserves these for private use: routers left on a generic setting.
    let code = if matches!(code.as_str(), "AA" | "XX" | "ZZ" | "00")
        || !code.bytes().all(|b| b.is_ascii_uppercase())
    {
        format!("{code} (not a real country code)")
    } else {
        code
    };
    let env = match v[2] {
        b'I' => " (indoor)",
        b'O' => " (outdoor)",
        _ => "",
    };
    let ranges: Vec<String> = v[3..]
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|t| t[0] < 201) // >= 201 are operating-class entries
        .map(|t| {
            let last = u16::from(t[0]) + u16::from(t[1]).saturating_sub(1);
            if t[1] <= 1 {
                format!("ch {} up to {} dBm", t[0], t[2])
            } else {
                format!("ch {}–{last} up to {} dBm", t[0], t[2])
            }
        })
        .collect();
    if ranges.is_empty() {
        format!("{code}{env}")
    } else {
        format!("{code}{env}: {}", ranges.join("; "))
    }
}

fn cipher(t: u8) -> &'static str {
    match t {
        1 => "WEP-40",
        2 => "TKIP",
        4 => "CCMP (AES)",
        5 => "WEP-104",
        6 => "BIP-CMAC-128",
        8 => "GCMP-128",
        9 => "GCMP-256",
        10 => "CCMP-256",
        11 => "BIP-GMAC-128",
        12 => "BIP-GMAC-256",
        13 => "BIP-CMAC-256",
        _ => "other",
    }
}

fn akm(t: u8) -> &'static str {
    match t {
        1 => "802.1X (enterprise)",
        2 => "PSK (password)",
        3 => "FT-802.1X",
        4 => "FT-PSK",
        5 => "802.1X-SHA256",
        6 => "PSK-SHA256",
        8 => "SAE (WPA3 password)",
        9 => "FT-SAE",
        11 => "802.1X Suite-B",
        12 => "802.1X Suite-B-192",
        13 => "FT-802.1X-SHA384",
        18 => "OWE (enhanced open)",
        24 => "SAE-EXT-KEY",
        25 => "FT-SAE-EXT-KEY",
        _ => "other",
    }
}

/// Suites under the IEEE OUI 00-0F-AC (or Microsoft 00-50-F2 for WPA1).
fn suites(v: &[u8], at: usize, oui: [u8; 3]) -> (Vec<u8>, usize) {
    let Some(n) = u16le(v, at) else {
        return (Vec::new(), v.len());
    };
    let n = n as usize;
    let list = (0..n)
        .filter_map(|k| v.get(at + 2 + 4 * k..at + 6 + 4 * k))
        .filter(|s| s[..3] == oui)
        .map(|s| s[3])
        .collect();
    (list, at + 2 + 4 * n)
}

fn rsn(v: &[u8], sec: &mut Section) {
    const IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
    if let Some(g) = v.get(2..6).filter(|g| g[..3] == IEEE) {
        sec.row("Group cipher", cipher(g[3]));
    }
    let (pairwise, next) = suites(v, 6, IEEE);
    let (akms, next) = suites(v, next, IEEE);
    if !pairwise.is_empty() {
        let names: Vec<&str> = pairwise.iter().map(|c| cipher(*c)).collect();
        sec.row("Pairwise ciphers", names.join(", "));
    }
    if !akms.is_empty() {
        let names: Vec<&str> = akms.iter().map(|a| akm(*a)).collect();
        sec.row("Key management", names.join(", "));
    }
    if let Some(caps) = u16le(v, next) {
        let pmf = match (caps & 0x0040 != 0, caps & 0x0080 != 0) {
            (true, _) => "required",
            (false, true) => "optional",
            _ => "off",
        };
        sec.row("Protected management frames", pmf);
    }
}

fn vendor_element(v: &[u8], sec: &mut Section, extra: &mut Section, vendors: &mut Section) {
    let Some(oui) = v.get(..3).map(|o| [o[0], o[1], o[2]]) else {
        return;
    };
    let kind = v.get(3).copied().unwrap_or(0);
    let known = match (oui, kind) {
        ([0x00, 0x50, 0xf2], 1) => {
            let (pw, _) = suites(v, 8, [0x00, 0x50, 0xf2]);
            let names: Vec<&str> = pw.iter().map(|c| cipher(*c)).collect();
            sec.row(
                "WPA (legacy)",
                if names.is_empty() {
                    "yes".into()
                } else {
                    names.join(", ")
                },
            );
            Some("WPA (legacy)")
        }
        ([0x00, 0x50, 0xf2], 2) => {
            extra.row("WMM (Wi-Fi multimedia QoS)", "yes");
            Some("WMM")
        }
        ([0x00, 0x50, 0xf2], 4) => {
            wps(&v[4..], sec);
            Some("WPS")
        }
        ([0x50, 0x6f, 0x9a], 9) => Some("Wi-Fi Direct (P2P)"),
        ([0x50, 0x6f, 0x9a], 0x10) => Some("Hotspot 2.0 indication"),
        ([0x50, 0x6f, 0x9a], 0x1c) => {
            sec.row("OWE transition", "paired with an enhanced-open network");
            Some("OWE transition")
        }
        _ => None,
    };
    let who = oui::vendor_of_oui(oui).map_or_else(
        || format!("{:02x}:{:02x}:{:02x}", oui[0], oui[1], oui[2]),
        oui::short,
    );
    vendors.row(&who, known.map_or(format!("type {kind}"), str::to_string));
}

/// WPS attributes are big-endian (type u16, length u16, value) TLVs.
fn wps(mut v: &[u8], sec: &mut Section) {
    let mut parts = Vec::new();
    let text = |label: &str, val: &[u8], out: &mut Vec<String>| {
        let s = String::from_utf8_lossy(val).trim().to_string();
        if !s.is_empty() {
            out.push(format!("{label} {s}"));
        }
    };
    while v.len() >= 4 {
        let t = u16::from_be_bytes([v[0], v[1]]);
        let len = u16::from_be_bytes([v[2], v[3]]) as usize;
        let Some(val) = v.get(4..4 + len) else { break };
        match t {
            0x1044 => parts.push(
                match val.first() {
                    Some(2) => "configured",
                    Some(1) => "not configured",
                    _ => "state unknown",
                }
                .to_string(),
            ),
            0x1057 if val.first() == Some(&1) => parts.push("setup locked".into()),
            0x1021 => text("maker", val, &mut parts),
            0x1023 => text("model", val, &mut parts),
            0x1024 => text("no.", val, &mut parts),
            0x1011 => text("device", val, &mut parts),
            _ => {}
        }
        v = &v[4 + len..];
    }
    sec.row(
        "WPS",
        if parts.is_empty() {
            "enabled".into()
        } else {
            format!("enabled: {}", parts.join(", "))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ie(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![id, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    fn find<'a>(s: &'a [Section], key: &str) -> Option<&'a str> {
        s.iter()
            .flat_map(|sec| sec.rows.iter())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn decodes_a_rich_beacon() {
        let mut ies = ie(0, b"office");
        ies.extend(ie(1, &[0x82, 0x84, 0x0b, 0x16, 0x8c, 0x12, 0x98, 0x24])); // 1*,2*,5.5,11,6*,9,12*,18
        ies.extend(ie(5, &[0, 3, 0, 0])); // DTIM 3
        ies.extend(ie(7, b"IN \x01\x0d\x1e")); // IN, ch 1-13, 30 dBm
        ies.extend(ie(11, &[12, 0, 128, 0, 0])); // 12 stations, ~50%
        ies.extend(ie(
            45,
            &[
                0x6e, 0x01, 0x17, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0,
            ],
        ));
        let mut rsn = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0];
        rsn.extend_from_slice(&[0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8]);
        rsn.extend_from_slice(&[0x80, 0x00]); // PMF capable
        ies.extend(ie(48, &rsn));
        ies.extend(ie(54, &[0x12, 0x34, 0x01]));
        ies.extend(ie(127, &[0, 0, 0x08]));
        let mut wps = vec![0x00, 0x50, 0xf2, 4];
        wps.extend_from_slice(&[0x10, 0x44, 0, 1, 2]);
        wps.extend_from_slice(&[0x10, 0x21, 0, 4]);
        wps.extend_from_slice(b"ACME");
        ies.extend(ie(221, &wps));

        let ap = AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, 1],
            freq: 2437,
            beacon_interval: 100,
            capability: 0x0411,
            ies,
            signal_mbm: Some(-5000),
            ..Default::default()
        });
        let d = describe(&ap);
        assert_eq!(find(&d, "SSID"), Some("office"));
        assert_eq!(find(&d, "DTIM period"), Some("every 3 beacons"));
        assert_eq!(find(&d, "Country"), Some("IN: ch 1–13 up to 30 dBm"));
        assert_eq!(find(&d, "Clients connected"), Some("12"));
        assert_eq!(
            find(&d, "Channel busy"),
            Some("50% (as measured by the AP)")
        );
        assert_eq!(
            find(&d, "Legacy rates"),
            Some("1, 2, 5.5, 6, 9, 11, 12, 18 Mb/s")
        );
        assert_eq!(find(&d, "Required (basic) rates"), Some("1, 2, 6, 12 Mb/s"));
        assert_eq!(find(&d, "Spatial streams"), Some("2"));
        assert_eq!(find(&d, "Group cipher"), Some("CCMP (AES)"));
        assert_eq!(
            find(&d, "Key management"),
            Some("PSK (password), SAE (WPA3 password)")
        );
        assert_eq!(find(&d, "Protected management frames"), Some("optional"));
        assert_eq!(find(&d, "Fast roaming (802.11r)"), Some("yes"));
        assert_eq!(find(&d, "Steering (802.11v BSS transition)"), Some("yes"));
        assert_eq!(find(&d, "WPS"), Some("enabled: configured, maker ACME"));
        assert_eq!(find(&d, "Beacon interval"), Some("100 TU (102 ms)"));
        assert!(find(&d, "Capabilities").unwrap().contains("encrypted"));
        assert!(
            find(&d, "Vendor")
                .unwrap()
                .starts_with("none (locally administered")
        );
    }

    #[test]
    fn truncated_elements_do_not_panic() {
        for cut in 0..40 {
            let mut ies = ie(
                48,
                &[1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0],
            );
            ies.extend(ie(221, &[0x00, 0x50, 0xf2, 4, 0x10, 0x21, 0, 9, b'x']));
            ies.extend(ie(7, b"IN"));
            ies.truncate(cut);
            let ap = AccessPoint::from_raw(&RawBss {
                ies,
                freq: 2412,
                ..Default::default()
            });
            let _ = describe(&ap);
        }
    }
}

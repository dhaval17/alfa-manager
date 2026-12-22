//! Captured frames in plain words, for the frame viewer: a one-line summary
//! per frame and a full breakdown of the selected one.

use crate::ap::{AccessPoint, channel_from_freq, format_mac};
use crate::ap_details;
use crate::frames::{self, Kind, Mac};
use crate::ids::reason_text;
use crate::nl80211::RawBss;
use crate::oui;
use crate::privacy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Management,
    Control,
    Data,
    /// Corrupt or undecodable.
    Bad,
}

#[derive(Clone, Debug)]
pub struct Summary {
    pub group: Group,
    pub kind: &'static str,
    pub channel: Option<u32>,
    pub dbm: Option<i8>,
    /// 500 kb/s units.
    pub rate: Option<u8>,
    /// Length of the 802.11 frame.
    pub len: usize,
    pub from: Option<Mac>,
    pub to: Option<Mac>,
    pub bssid: Option<Mac>,
    pub info: String,
    pub retry: bool,
    pub protected: bool,
}

impl Summary {
    pub fn is_beacon(&self) -> bool {
        self.kind == "Beacon"
    }
}

fn kind_name(ftype: u8, subtype: u8) -> &'static str {
    match (ftype, subtype) {
        (0, 0) => "Association request",
        (0, 1) => "Association response",
        (0, 2) => "Reassociation request",
        (0, 3) => "Reassociation response",
        (0, 4) => "Probe request",
        (0, 5) => "Probe response",
        (0, 6) => "Timing advertisement",
        (0, 8) => "Beacon",
        (0, 9) => "ATIM",
        (0, 10) => "Disassociation",
        (0, 11) => "Authentication",
        (0, 12) => "Deauthentication",
        (0, 13) => "Action",
        (0, 14) => "Action (no ack)",
        (0, _) => "Management",
        (1, 4) => "Beamforming report poll",
        (1, 5) => "NDP announcement",
        (1, 8) => "Block ack request",
        (1, 9) => "Block ack",
        (1, 10) => "PS-Poll",
        (1, 11) => "RTS",
        (1, 12) => "CTS",
        (1, 13) => "ACK",
        (1, 14) | (1, 15) => "CF-End",
        (1, _) => "Control",
        (2, 4) => "Null (keep-alive)",
        (2, 8) => "QoS data",
        (2, 12) => "QoS null",
        _ => "Data",
    }
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn auth_algorithm(a: u16) -> &'static str {
    match a {
        0 => "Open system",
        1 => "Shared key (WEP)",
        2 => "Fast transition",
        3 => "SAE (WPA3)",
        _ => "Other",
    }
}

fn action_category(c: u8) -> &'static str {
    match c {
        0 => "spectrum management",
        1 => "QoS",
        3 => "block ack",
        4 => "public",
        5 => "radio measurement",
        6 => "fast transition",
        7 => "HT",
        8 => "SA query",
        10 => "WNM",
        21 => "VHT",
        127 => "vendor specific",
        _ => "other",
    }
}

fn ethertype_name(t: u16) -> Option<&'static str> {
    match t {
        0x0800 => Some("IPv4"),
        0x86dd => Some("IPv6"),
        0x0806 => Some("ARP"),
        0x888e => Some("Key handshake (EAPOL)"),
        _ => None,
    }
}

/// The LLC/SNAP ethertype of an unencrypted data frame.
fn data_ethertype(f: &[u8], to_ds: bool, from_ds: bool, subtype: u8) -> Option<u16> {
    let mut hdr = 24 + if to_ds && from_ds { 6 } else { 0 };
    let qos = subtype & 0x08 != 0;
    if qos {
        hdr += 2;
        if f.get(1).is_some_and(|b| b & 0x80 != 0) {
            hdr += 4; // HT control
        }
    }
    let llc = f.get(hdr..hdr + 8)?;
    (llc[..6] == [0xaa, 0xaa, 0x03, 0, 0, 0]).then(|| u16::from_be_bytes([llc[6], llc[7]]))
}

fn ap_from(f: &frames::Frame) -> Option<AccessPoint> {
    Some(AccessPoint::from_raw(&RawBss {
        bssid: f.addr3?,
        freq: 0,
        capability: frames::mgmt_capability(f),
        ies: frames::mgmt_ies(f).to_vec(),
        ..Default::default()
    }))
}

fn quoted(ssid: Option<String>) -> Option<String> {
    ssid.map(|s| format!("\"{}\"", privacy::ssid(&s)))
}

/// One line per frame (radiotap + 802.11 as captured).
pub fn summarize(pkt: &[u8]) -> Summary {
    let mut s = Summary {
        group: Group::Bad,
        kind: "Undecodable",
        channel: None,
        dbm: None,
        rate: None,
        len: 0,
        from: None,
        to: None,
        bssid: None,
        info: String::new(),
        retry: false,
        protected: false,
    };
    let Some(rt) = frames::parse_radiotap(pkt) else {
        return s;
    };
    s.channel = rt.freq.and_then(|f| channel_from_freq(f.into()));
    s.dbm = rt.dbm;
    s.rate = rt.rate;
    let end = if rt.has_fcs {
        pkt.len().saturating_sub(4)
    } else {
        pkt.len()
    };
    let raw = pkt.get(rt.len..end).unwrap_or(&[]);
    s.len = raw.len();
    if rt.bad_fcs {
        s.kind = "Corrupt frame";
        s.info = "checksum failed (interference or a weak signal)".into();
        return s;
    }
    let Some(f) = frames::parse_80211(raw) else {
        return s;
    };
    s.group = match f.ftype {
        0 => Group::Management,
        1 => Group::Control,
        _ => Group::Data,
    };
    s.kind = kind_name(f.ftype, f.subtype);
    s.retry = f.retry;
    s.protected = f.protected;
    s.to = Some(f.addr1);
    s.from = f.addr2;
    s.bssid = match f.ftype {
        0 => f.addr3,
        2 => f.data_link().map(|(ap, _)| ap),
        _ => None,
    };
    let ssid_ie = || frames::ie_ssid(frames::mgmt_ies(&f)).and_then(frames::visible_ssid);
    s.info = match f.kind {
        Kind::Beacon | Kind::ProbeResp => {
            let Some(ap) = ap_from(&f) else {
                return s;
            };
            let mut parts = vec![quoted(ap.ssid.clone()).unwrap_or("hidden network".into())];
            if let Some(c) = ap.channel {
                parts.push(format!("ch {c}"));
            }
            if !ap.security.is_empty() {
                parts.push(ap.security.clone());
            }
            let line = parts.join(" · ");
            if f.kind == Kind::ProbeResp {
                format!("answer: {line}")
            } else {
                line
            }
        }
        Kind::ProbeReq => match quoted(ssid_ie()) {
            Some(n) => format!("looking for {n}"),
            None => "looking for any network".into(),
        },
        Kind::Auth => {
            let alg = u16le(f.body, 0).map_or("?", auth_algorithm);
            let step = u16le(f.body, 2).unwrap_or(0);
            match u16le(f.body, 4) {
                Some(0) | None => format!("{alg}, step {step}"),
                Some(st) => format!("{alg}, step {step}, refused (status {st})"),
            }
        }
        Kind::AssocReq | Kind::ReassocReq => {
            let mut t = match quoted(ssid_ie()) {
                Some(n) => format!("to {n}"),
                None => "to a hidden network".into(),
            };
            if f.kind == Kind::ReassocReq
                && let Some(cur) = f.body.get(4..10).and_then(|b| <Mac>::try_from(b).ok())
            {
                t.push_str(&format!(" from {}", privacy::mac(&cur)));
            }
            t
        }
        Kind::AssocResp | Kind::ReassocResp => match (u16le(f.body, 2), u16le(f.body, 4)) {
            (Some(0), Some(aid)) => format!("accepted, AID {}", aid & 0x3fff),
            (Some(st), _) => format!("refused (status {st})"),
            _ => String::new(),
        },
        Kind::Deauth | Kind::Disassoc => match u16le(f.body, 0) {
            Some(r) => format!("reason {r}: {}", reason_text(r)),
            None => String::new(),
        },
        Kind::OtherMgmt if f.subtype == 13 || f.subtype == 14 => f
            .body
            .first()
            .map_or(String::new(), |c| format!("{} action", action_category(*c))),
        Kind::Data => {
            let dir = match (f.to_ds, f.from_ds) {
                (true, false) => "to AP",
                (false, true) => "from AP",
                (true, true) => "between APs",
                (false, false) => "direct",
            };
            if f.subtype & 0x04 != 0 {
                dir.to_string() // null frames carry nothing
            } else if f.protected {
                format!("{dir} · encrypted")
            } else {
                let what = data_ethertype(raw, f.to_ds, f.from_ds, f.subtype)
                    .map(|t| ethertype_name(t).map_or(format!("type 0x{t:04x}"), str::to_string))
                    .unwrap_or_else(|| "unencrypted".into());
                format!("{dir} · {what}")
            }
        }
        _ => String::new(),
    };
    s
}

fn addr_row(mac: &Mac) -> String {
    match oui::vendor(mac) {
        Some(v) => format!("{}  ({v})", privacy::mac(mac)),
        None if frames::is_group(mac) => format!("{}  (everyone)", privacy::mac(mac)),
        None if frames::is_local(mac) => format!("{}  (private address)", privacy::mac(mac)),
        None => privacy::mac(mac),
    }
}

/// Everything about one frame, as (section, rows).
pub fn details(pkt: &[u8]) -> Vec<(String, Vec<(String, String)>)> {
    let mut out = Vec::new();
    let Some(rt) = frames::parse_radiotap(pkt) else {
        out.push((
            "Frame".into(),
            vec![("Radio header".into(), "unreadable".into())],
        ));
        return out;
    };
    let end = if rt.has_fcs {
        pkt.len().saturating_sub(4)
    } else {
        pkt.len()
    };
    let raw = pkt.get(rt.len..end).unwrap_or(&[]);
    let on_air = raw.len() + 4;
    let mut radio = Vec::new();
    if let Some(f) = rt.freq {
        let ch = channel_from_freq(f.into()).map_or(String::new(), |c| format!("{c}  "));
        radio.push(("Channel".into(), format!("{ch}({f} MHz)")));
    }
    if let Some(d) = rt.dbm {
        radio.push(("Signal".into(), format!("{d} dBm")));
    }
    if let Some(r) = rt.rate {
        let mbps = f32::from(r) / 2.0;
        radio.push(("Rate".into(), format!("{mbps} Mb/s")));
    }
    radio.push(("Length".into(), format!("{} bytes", raw.len())));
    radio.push((
        "Air time".into(),
        format!(
            "about {} µs",
            frames::airtime_us(on_air, rt.rate, rt.short_preamble)
        ),
    ));
    radio.push((
        "Checksum".into(),
        match (rt.has_fcs, rt.bad_fcs) {
            (_, true) => "failed: the frame is corrupt".into(),
            (true, false) => "OK".into(),
            (false, false) => "not captured".into(),
        },
    ));
    out.push(("Radio".into(), radio));
    if rt.bad_fcs {
        return out;
    }
    let Some(f) = frames::parse_80211(raw) else {
        out.push((
            "802.11".into(),
            vec![("Header".into(), "undecodable".into())],
        ));
        return out;
    };

    let mut hdr = Vec::new();
    let group = ["Management", "Control", "Data"]
        .get(f.ftype as usize)
        .copied()
        .unwrap_or("?");
    hdr.push((
        "Type".into(),
        format!("{group} · {}", kind_name(f.ftype, f.subtype)),
    ));
    let fc1 = raw.get(1).copied().unwrap_or(0);
    let flags: Vec<&str> = [
        (0x01, "to AP"),
        (0x02, "from AP"),
        (0x04, "more fragments"),
        (0x08, "retry"),
        (0x10, "power saving"),
        (0x20, "more data"),
        (0x40, "protected"),
        (0x80, "ordered"),
    ]
    .iter()
    .filter(|(b, _)| fc1 & b != 0)
    .map(|(_, n)| *n)
    .collect();
    hdr.push((
        "Flags".into(),
        if flags.is_empty() {
            "none".into()
        } else {
            flags.join(", ")
        },
    ));
    if let Some(d) = u16le(raw, 2) {
        hdr.push(("Duration".into(), format!("{} µs", d & 0x7fff)));
    }
    let roles: [&str; 3] = match (f.ftype, f.to_ds, f.from_ds) {
        (2, true, false) => ["Access point", "Sender (device)", "Destination"],
        (2, false, true) => ["Receiver (device)", "Access point", "Source"],
        (2, true, true) => ["Receiver", "Transmitter", "Destination"],
        (1, _, _) => ["Receiver", "Transmitter", "-"],
        _ => ["Receiver", "Transmitter", "Access point (BSSID)"],
    };
    hdr.push((roles[0].into(), addr_row(&f.addr1)));
    if let Some(a) = f.addr2 {
        hdr.push((roles[1].into(), addr_row(&a)));
    }
    if f.ftype != 1
        && let Some(a) = f.addr3
    {
        hdr.push((roles[2].into(), addr_row(&a)));
    }
    if let Some(seq) = f.seq {
        hdr.push(("Sequence".into(), seq.to_string()));
    }
    out.push(("802.11 header".into(), hdr));

    let mut body = Vec::new();
    match f.kind {
        Kind::Beacon | Kind::ProbeResp => {
            if let Some(ap) = ap_from(&f) {
                for sec in ap_details::describe(&ap) {
                    let rows = sec
                        .rows
                        .into_iter()
                        .map(|(k, v)| (k, privacy::scrub(&v)))
                        .collect();
                    out.push((sec.title.to_string(), rows));
                }
            }
        }
        Kind::ProbeReq | Kind::AssocReq | Kind::ReassocReq => {
            let n = frames::ie_ssid(frames::mgmt_ies(&f)).and_then(frames::visible_ssid);
            body.push((
                "Network asked for".into(),
                quoted(n).unwrap_or("any (wildcard)".into()),
            ));
        }
        Kind::Auth => {
            if let Some(a) = u16le(f.body, 0) {
                body.push(("Method".into(), auth_algorithm(a).into()));
            }
            if let Some(s) = u16le(f.body, 2) {
                body.push(("Step".into(), s.to_string()));
            }
            if let Some(s) = u16le(f.body, 4) {
                body.push((
                    "Status".into(),
                    if s == 0 {
                        "success".into()
                    } else {
                        format!("refused ({s})")
                    },
                ));
            }
        }
        Kind::AssocResp | Kind::ReassocResp => {
            if let Some(s) = u16le(f.body, 2) {
                body.push((
                    "Status".into(),
                    if s == 0 {
                        "accepted".into()
                    } else {
                        format!("refused ({s})")
                    },
                ));
            }
            if let Some(aid) = u16le(f.body, 4) {
                body.push(("Association ID".into(), (aid & 0x3fff).to_string()));
            }
        }
        Kind::Deauth | Kind::Disassoc => {
            if let Some(r) = u16le(f.body, 0) {
                body.push(("Reason".into(), format!("{r}: {}", reason_text(r))));
            }
        }
        Kind::Data => {
            let payload = if f.subtype & 0x04 != 0 {
                "none (keep-alive / power save)".to_string()
            } else if f.protected {
                "encrypted".to_string()
            } else {
                data_ethertype(raw, f.to_ds, f.from_ds, f.subtype)
                    .and_then(ethertype_name)
                    .unwrap_or("unencrypted")
                    .to_string()
            };
            body.push(("Payload".into(), payload));
        }
        _ => {}
    }
    if !body.is_empty() {
        out.push(("Contents".into(), body));
    }
    out
}

/// Classic hex dump: offset, 16 bytes in hex, then printable ASCII.
pub fn hex_dump(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes[..bytes.len().min(max)].chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!("{:04x}  {:<47}  {ascii}\n", i * 16, hex.join(" ")));
    }
    if bytes.len() > max {
        out.push_str(&format!("… {} more bytes\n", bytes.len() - max));
    }
    out
}

/// For filtering: everything a user might type to find this frame.
pub fn haystack(s: &Summary) -> String {
    let mut h = format!("{} {}", s.kind, s.info).to_lowercase();
    for m in [s.from, s.to, s.bssid].into_iter().flatten() {
        h.push(' ');
        h.push_str(&format_mac(&m));
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::BROADCAST;
    use crate::frames::synth::{auth_body, beacon_body_sec, mgmt, radiotap, radiotap_rate};

    const AP: Mac = [2, 0, 0, 0, 0, 1];
    const STA: Mac = [0x5e, 1, 2, 3, 4, 5];

    fn pkt(frame: Vec<u8>) -> Vec<u8> {
        [radiotap_rate(2437, -55, 2), frame].concat()
    }

    #[test]
    fn summaries_in_plain_words() {
        let b = summarize(&pkt(mgmt(
            8,
            BROADCAST,
            AP,
            AP,
            &beacon_body_sec(b"Home", 6, true),
        )));
        assert_eq!(
            (b.kind, b.group, b.channel),
            ("Beacon", Group::Management, Some(6))
        );
        assert!(
            b.info.contains("\"Home\"") && b.info.contains("WPA2"),
            "{}",
            b.info
        );

        let mut probe = vec![0, 0];
        probe.extend_from_slice(&[1, 1, 0x82]);
        let p = summarize(&pkt(mgmt(4, BROADCAST, STA, BROADCAST, &probe)));
        assert_eq!(
            (p.kind, p.info.as_str()),
            ("Probe request", "looking for any network")
        );

        let d = summarize(&pkt(mgmt(12, STA, AP, AP, &7u16.to_le_bytes())));
        assert_eq!(d.info, "reason 7: not associated yet");

        let a = summarize(&pkt(mgmt(11, AP, STA, AP, &auth_body(3, 1, 0))));
        assert_eq!(a.info, "SAE (WPA3), step 1");

        // An unencrypted key-handshake message (EAPOL) from the access point.
        let mut eapol = vec![0x08, 0x02, 0, 0];
        eapol.extend_from_slice(&STA);
        eapol.extend_from_slice(&AP);
        eapol.extend_from_slice(&AP);
        eapol.extend_from_slice(&[0, 0, 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e, 2, 3]);
        let e = summarize(&pkt(eapol));
        assert_eq!(
            (e.kind, e.info.as_str()),
            ("Data", "from AP · Key handshake (EAPOL)")
        );
        assert_eq!(e.bssid, Some(AP));

        let ack = summarize(&pkt(vec![0xd4, 0, 0, 0, 2, 0, 0, 0, 0, 1]));
        assert_eq!((ack.kind, ack.group), ("ACK", Group::Control));

        // A corrupt frame says so.
        let mut bad = radiotap(2437, -80, true);
        bad[8] |= 0x40;
        bad.extend_from_slice(&[0u8; 30]);
        assert_eq!(summarize(&bad).kind, "Corrupt frame");
    }

    #[test]
    fn details_and_hex() {
        let beacon = pkt(mgmt(
            8,
            BROADCAST,
            AP,
            AP,
            &beacon_body_sec(b"Home", 6, true),
        ));
        let d = details(&beacon);
        let titles: Vec<&str> = d.iter().map(|(t, _)| t.as_str()).collect();
        assert!(
            titles.starts_with(&["Radio", "802.11 header"]),
            "{titles:?}"
        );
        assert!(d.len() > 2, "beacon contents decoded");
        let radio = &d[0].1;
        assert!(radio.iter().any(|(k, v)| k == "Rate" && v == "1 Mb/s"));
        let hdr = &d[1].1;
        assert!(
            hdr.iter()
                .any(|(k, v)| k == "Receiver" && v.contains("everyone"))
        );

        let dump = hex_dump(&[0x41; 20], 16);
        assert!(dump.starts_with("0000  41 41"));
        assert!(dump.contains("AAAAAAAAAAAAAAAA"));
        assert!(dump.contains("4 more bytes"));
    }

    #[test]
    fn junk_never_panics() {
        let base = pkt(mgmt(
            8,
            BROADCAST,
            AP,
            AP,
            &beacon_body_sec(b"Home", 6, true),
        ));
        for cut in 0..base.len() {
            let _ = summarize(&base[..cut]);
            let _ = details(&base[..cut]);
        }
        let mut seed = 7u32;
        for _ in 0..3000 {
            let mut d = base.clone();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = (seed as usize >> 4) % d.len();
                d[i] = (seed >> 24) as u8;
            }
            let _ = summarize(&d);
            let _ = details(&d);
        }
    }
}

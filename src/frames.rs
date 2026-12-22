//! Decoding captured frames: the pcap stream from the capture helper, the
//! radiotap header the kernel adds in monitor mode, and the 802.11 header.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// pcap link type for 802.11 frames with a radiotap header.
pub const LINKTYPE_IEEE802_11_RADIOTAP: u32 = 127;
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const PCAP_SNAPLEN: u32 = 65_535;

/// pcap file header, native byte order (readers detect it from the magic).
pub fn pcap_global_header() -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&PCAP_MAGIC.to_ne_bytes());
    h[4..6].copy_from_slice(&2u16.to_ne_bytes()); // version 2.4
    h[6..8].copy_from_slice(&4u16.to_ne_bytes());
    // thiszone, sigfigs = 0
    h[16..20].copy_from_slice(&PCAP_SNAPLEN.to_ne_bytes());
    h[20..24].copy_from_slice(&LINKTYPE_IEEE802_11_RADIOTAP.to_ne_bytes());
    h
}

pub fn pcap_record_header(ts: SystemTime, len: usize) -> [u8; 16] {
    let d = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&(d.as_secs() as u32).to_ne_bytes());
    h[4..8].copy_from_slice(&d.subsec_micros().to_ne_bytes());
    h[8..12].copy_from_slice(&(len as u32).to_ne_bytes());
    h[12..16].copy_from_slice(&(len as u32).to_ne_bytes());
    h
}

/// One captured frame as it appeared in the pcap stream.
pub struct Record {
    /// The 16-byte record header followed by the frame: ready to append to a file.
    pub raw: Vec<u8>,
}

impl Record {
    pub fn packet(&self) -> &[u8] {
        &self.raw[16..]
    }

    /// When the helper captured it (from the record header).
    pub fn time(&self) -> SystemTime {
        let secs = u32::from_le_bytes(self.raw[0..4].try_into().expect("4 bytes"));
        let usecs = u32::from_le_bytes(self.raw[4..8].try_into().expect("4 bytes"));
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(secs.into())
            + Duration::from_micros(usecs.min(999_999).into())
    }
}

/// Splits a pcap byte stream into records; input may arrive in any chunks.
#[derive(Default)]
pub struct PcapStream {
    buf: Vec<u8>,
    header_seen: bool,
}

impl PcapStream {
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Record>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut off = 0;
        if !self.header_seen {
            if self.buf.len() < 24 {
                return Ok(out);
            }
            let magic = u32::from_ne_bytes(self.buf[0..4].try_into().expect("4 bytes"));
            let link = u32::from_ne_bytes(self.buf[20..24].try_into().expect("4 bytes"));
            if magic != PCAP_MAGIC || link != LINKTYPE_IEEE802_11_RADIOTAP {
                return Err("capture stream has an unexpected format".into());
            }
            self.header_seen = true;
            off = 24;
        }
        while self.buf.len() - off >= 16 {
            let len = u32::from_ne_bytes(self.buf[off + 8..off + 12].try_into().expect("4 bytes"))
                as usize;
            if len > PCAP_SNAPLEN as usize {
                return Err(format!("capture record too large ({len} bytes)"));
            }
            if self.buf.len() - off < 16 + len {
                break; // rest arrives with the next chunk
            }
            out.push(Record {
                raw: self.buf[off..off + 16 + len].to_vec(),
            });
            off += 16 + len;
        }
        self.buf.drain(..off);
        Ok(out)
    }
}

/// What the radiotap header says about a received frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Radiotap {
    /// Length of the radiotap header; the 802.11 frame starts here.
    pub len: usize,
    pub freq: Option<u16>,
    pub dbm: Option<i8>,
    /// The frame ends with a 4-byte FCS (checksum).
    pub has_fcs: bool,
    /// The checksum didn't match: the frame is corrupt.
    pub bad_fcs: bool,
    /// Legacy bit rate in 500 kb/s units (2 = 1 Mb/s, 108 = 54 Mb/s).
    pub rate: Option<u8>,
    /// Sent with the short 802.11b preamble.
    pub short_preamble: bool,
}

/// Parse the fields we need (flags, channel, signal). Fields are laid out in
/// bit order, each aligned to its natural size from the header start.
pub fn parse_radiotap(pkt: &[u8]) -> Option<Radiotap> {
    if pkt.len() < 8 || pkt[0] != 0 {
        return None;
    }
    let len = u16::from_le_bytes([pkt[2], pkt[3]]) as usize;
    if len < 8 || len > pkt.len() {
        return None;
    }
    let mut rt = Radiotap {
        len,
        ..Default::default()
    };
    let present = u32::from_le_bytes(pkt[4..8].try_into().ok()?);
    // Skip any extended presence words (bit 31 = another word follows).
    let mut off = 8;
    let mut word = present;
    while word & (1 << 31) != 0 {
        word = u32::from_le_bytes(pkt.get(off..off + 4)?.try_into().ok()?);
        off += 4;
    }
    // (alignment, size) for bits 0..=5 of the first presence word.
    const FIELDS: [(usize, usize); 6] = [(8, 8), (1, 1), (1, 1), (2, 4), (1, 2), (1, 1)];
    for (bit, &(align, size)) in FIELDS.iter().enumerate() {
        if present & (1 << bit) == 0 {
            continue;
        }
        off = off.next_multiple_of(align);
        let field = pkt[..len].get(off..off + size)?;
        match bit {
            1 => {
                rt.short_preamble = field[0] & 0x02 != 0;
                rt.has_fcs = field[0] & 0x10 != 0;
                rt.bad_fcs = field[0] & 0x40 != 0;
            }
            2 => rt.rate = Some(field[0]).filter(|r| *r > 0),
            3 => rt.freq = Some(u16::from_le_bytes([field[0], field[1]])),
            5 => rt.dbm = Some(field[0] as i8),
            _ => {}
        }
        off += size;
    }
    Some(rt)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    AssocReq,
    AssocResp,
    ReassocReq,
    ReassocResp,
    ProbeReq,
    ProbeResp,
    Beacon,
    Disassoc,
    Auth,
    Deauth,
    OtherMgmt,
    Control,
    Data,
}

pub type Mac = [u8; 6];
pub const BROADCAST: Mac = [0xff; 6];

pub fn is_group(mac: &Mac) -> bool {
    mac[0] & 0x01 != 0
}

/// "Locally administered" bit: typical of the random MACs phones use while probing.
pub fn is_local(mac: &Mac) -> bool {
    mac[0] & 0x02 != 0
}

/// The parts of an 802.11 frame this app uses.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: Kind,
    /// 0 management, 1 control, 2 data.
    pub ftype: u8,
    pub subtype: u8,
    /// A retransmission.
    pub retry: bool,
    /// Sequence number (management and data frames).
    pub seq: Option<u16>,
    pub to_ds: bool,
    pub from_ds: bool,
    pub protected: bool,
    pub addr1: Mac,
    pub addr2: Option<Mac>,
    pub addr3: Option<Mac>,
    /// Management frame body (after the 24-byte header), FCS removed.
    pub body: &'a [u8],
}

fn mac_at(f: &[u8], at: usize) -> Option<Mac> {
    f.get(at..at + 6)?.try_into().ok()
}

/// Parse an 802.11 frame (no radiotap, no FCS).
pub fn parse_80211(f: &[u8]) -> Option<Frame<'_>> {
    if f.len() < 10 {
        return None;
    }
    let fc = u16::from_le_bytes([f[0], f[1]]);
    if fc & 0x3 != 0 {
        return None; // protocol version must be 0
    }
    let ftype = (fc >> 2) & 0x3;
    let subtype = (fc >> 4) & 0xf;
    let flags = (fc >> 8) as u8;
    let kind = match ftype {
        0 => match subtype {
            0 => Kind::AssocReq,
            1 => Kind::AssocResp,
            2 => Kind::ReassocReq,
            3 => Kind::ReassocResp,
            4 => Kind::ProbeReq,
            5 => Kind::ProbeResp,
            8 => Kind::Beacon,
            10 => Kind::Disassoc,
            11 => Kind::Auth,
            12 => Kind::Deauth,
            _ => Kind::OtherMgmt,
        },
        1 => Kind::Control,
        2 => Kind::Data,
        _ => return None,
    };
    let body = if ftype == 0 {
        f.get(24..).unwrap_or(&[])
    } else {
        &[]
    };
    let seq = (ftype != 1)
        .then(|| f.get(22..24))
        .flatten()
        .map(|b| u16::from_le_bytes([b[0], b[1]]) >> 4);
    Some(Frame {
        kind,
        ftype: ftype as u8,
        subtype: subtype as u8,
        retry: flags & 0x08 != 0,
        seq,
        to_ds: flags & 0x01 != 0,
        from_ds: flags & 0x02 != 0,
        protected: flags & 0x40 != 0,
        addr1: mac_at(f, 4)?,
        addr2: mac_at(f, 10),
        addr3: mac_at(f, 16),
        body,
    })
}

impl Frame<'_> {
    /// For data frames: (access point, client) from the DS bits.
    /// `None` for WDS/mesh links (both bits set) or a missing address.
    pub fn data_link(&self) -> Option<(Mac, Option<Mac>)> {
        let (a2, a3) = (self.addr2?, self.addr3?);
        let unicast = |m: Mac| (!is_group(&m)).then_some(m);
        match (self.to_ds, self.from_ds) {
            (true, false) => Some((self.addr1, unicast(a2))), // client -> AP
            (false, true) => Some((a2, unicast(self.addr1))), // AP -> client
            (false, false) => Some((a3, unicast(a2))),        // ad-hoc / direct
            (true, true) => None,
        }
    }
}

/// Microseconds a frame of `len` bytes (including its checksum) spends on
/// the air at a legacy rate (500 kb/s units): 802.11b DSSS/CCK or 802.11g
/// OFDM. Unknown rates count as 1 Mb/s, the slowest (beacons' usual rate).
pub fn airtime_us(len: usize, rate: Option<u8>, short_preamble: bool) -> u32 {
    let bits = len as u64 * 8;
    match rate.unwrap_or(2) {
        // 1, 2, 5.5, 11 Mb/s: 192 µs long preamble (96 µs short, not at 1 Mb/s)
        r @ (2 | 4 | 11 | 22) => {
            let preamble = if short_preamble && r != 2 { 96 } else { 192 };
            (preamble + (bits * 2).div_ceil(u64::from(r))) as u32
        }
        // OFDM: 20 µs preamble + 4 µs symbols (16 service + 6 tail bits) + 6 µs extension
        r @ (12 | 18 | 24 | 36 | 48 | 72 | 96 | 108) => {
            let per_symbol = u64::from(r) * 2; // data bits per 4 µs symbol
            (20 + 4 * (16 + bits + 6).div_ceil(per_symbol) + 6) as u32
        }
        // Anything else (HT etc. isn't decodable by this card): count by rate.
        r => (192 + (bits * 2).div_ceil(u64::from(r.max(1)))) as u32,
    }
}

/// Information elements of a management frame body, by subtype.
pub fn mgmt_ies<'a>(frame: &Frame<'a>) -> &'a [u8] {
    let skip = match frame.kind {
        Kind::Beacon | Kind::ProbeResp => 12, // timestamp, interval, capability
        Kind::AssocReq => 4,                  // capability, listen interval
        Kind::ReassocReq => 10,               // ... + current AP
        Kind::ProbeReq => 0,
        _ => return &[],
    };
    frame.body.get(skip..).unwrap_or(&[])
}

/// Capability field of a beacon / probe response.
pub fn mgmt_capability(frame: &Frame) -> u16 {
    frame
        .body
        .get(10..12)
        .map_or(0, |c| u16::from_le_bytes([c[0], c[1]]))
}

/// The SSID element, if present (may be empty or all zeros when hidden).
pub fn ie_ssid(ies: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (id, len) = (ies[i], ies[i + 1] as usize);
        let v = ies.get(i + 2..i + 2 + len)?;
        if id == 0 {
            return Some(v);
        }
        i += 2 + len;
    }
    None
}

/// A visible SSID: non-empty and not all NUL bytes.
pub fn visible_ssid(raw: &[u8]) -> Option<String> {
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

/// Build a broadcast probe request (with a minimal radiotap header for
/// injection), as any Wi-Fi client sends when looking for networks.
pub fn probe_request(source: Mac, seq: u16) -> Vec<u8> {
    let mut f = vec![0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]; // radiotap: v0, len 8, no fields
    f.extend_from_slice(&[0x40, 0x00]); // mgmt / probe request
    f.extend_from_slice(&[0x00, 0x00]); // duration
    f.extend_from_slice(&BROADCAST);
    f.extend_from_slice(&source);
    f.extend_from_slice(&BROADCAST);
    f.extend_from_slice(&((seq & 0x0fff) << 4).to_le_bytes());
    f.extend_from_slice(&[0x00, 0x00]); // SSID: wildcard
    f.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8b, 0x96]); // rates 1, 2, 5.5, 11
    f.extend_from_slice(&[0x32, 0x08, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c]); // 6..54
    f
}

/// Hand-built frames, for tests and `--demo` (made-up networks and devices).
pub mod synth {
    use super::Mac;

    /// radiotap: flags (with FCS) + channel + dBm signal, as rtl8187 sends.
    #[cfg(test)]
    pub fn radiotap(freq: u16, dbm: i8, fcs: bool) -> Vec<u8> {
        let present: u32 = (1 << 1) | (1 << 3) | (1 << 5);
        let mut r = vec![0, 0, 0, 0];
        r.extend_from_slice(&present.to_le_bytes());
        r.push(if fcs { 0x10 } else { 0 }); // flags @8
        r.push(0); // pad to 2 for channel
        r.extend_from_slice(&freq.to_le_bytes()); // @10
        r.extend_from_slice(&0x00a0u16.to_le_bytes());
        r.push(dbm as u8); // @14
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_le_bytes());
        r
    }

    pub fn mgmt(subtype: u8, a1: Mac, a2: Mac, a3: Mac, body: &[u8]) -> Vec<u8> {
        let mut f = vec![subtype << 4, 0x00, 0, 0];
        f.extend_from_slice(&a1);
        f.extend_from_slice(&a2);
        f.extend_from_slice(&a3);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(body);
        f
    }

    #[cfg(test)]
    pub fn beacon_body(ssid: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 8]; // timestamp
        b.extend_from_slice(&100u16.to_le_bytes());
        b.extend_from_slice(&0x0411u16.to_le_bytes()); // ESS + privacy
        b.extend_from_slice(&[0, ssid.len() as u8]);
        b.extend_from_slice(ssid);
        b.extend_from_slice(&[3, 1, 6]); // DS: channel 6
        b
    }

    pub fn data(to_ds: bool, from_ds: bool, a1: Mac, a2: Mac, a3: Mac) -> Vec<u8> {
        let flags = u8::from(to_ds) | (u8::from(from_ds) << 1) | 0x40;
        let mut f = vec![0x08, flags, 0, 0];
        f.extend_from_slice(&a1);
        f.extend_from_slice(&a2);
        f.extend_from_slice(&a3);
        f.extend_from_slice(&[0, 0, 0xde, 0xad]);
        f
    }

    /// radiotap with a legacy bit rate (500 kb/s units).
    pub fn radiotap_rate(freq: u16, dbm: i8, rate: u8) -> Vec<u8> {
        let present: u32 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5);
        let mut r = vec![0, 0, 0, 0];
        r.extend_from_slice(&present.to_le_bytes());
        r.push(0); // flags @8
        r.push(rate); // @9
        r.extend_from_slice(&freq.to_le_bytes()); // @10
        r.extend_from_slice(&0x00a0u16.to_le_bytes());
        r.push(dbm as u8); // @14
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_le_bytes());
        r
    }

    /// A beacon body: name, channel and either WPA2-Personal or open.
    pub fn beacon_body_sec(ssid: &[u8], channel: u8, wpa2: bool) -> Vec<u8> {
        let mut b = vec![0u8; 8]; // timestamp
        b.extend_from_slice(&100u16.to_le_bytes());
        let cap: u16 = if wpa2 { 0x0411 } else { 0x0401 };
        b.extend_from_slice(&cap.to_le_bytes());
        b.extend_from_slice(&[0, ssid.len() as u8]);
        b.extend_from_slice(ssid);
        b.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]); // 1, 2, 5.5, 11 Mb/s
        b.extend_from_slice(&[3, 1, channel]);
        if wpa2 {
            b.extend_from_slice(&[
                0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f,
                0xac, 2, 0, 0,
            ]);
        }
        b
    }

    /// Authentication body: algorithm (0 open), step, status.
    pub fn auth_body(alg: u16, step: u16, status: u16) -> Vec<u8> {
        [alg.to_le_bytes(), step.to_le_bytes(), status.to_le_bytes()].concat()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub use super::synth::{beacon_body, data, mgmt, radiotap};

    const AP: Mac = [0x02, 0, 0, 0, 0, 1];
    const STA: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    #[test]
    fn pcap_stream_handles_split_chunks() {
        let mut bytes = pcap_global_header().to_vec();
        for n in 0..3u8 {
            let pkt = vec![n; 10 + n as usize];
            bytes.extend_from_slice(&pcap_record_header(SystemTime::now(), pkt.len()));
            bytes.extend_from_slice(&pkt);
        }
        let mut s = PcapStream::default();
        let mut got = Vec::new();
        for chunk in bytes.chunks(7) {
            got.extend(s.push(chunk).unwrap());
        }
        assert_eq!(got.len(), 3);
        assert_eq!(got[2].packet(), &[2u8; 12][..]);
    }

    #[test]
    fn pcap_stream_rejects_other_formats() {
        let mut s = PcapStream::default();
        assert!(s.push(&[0u8; 24]).is_err());
    }

    #[test]
    fn radiotap_fields_with_alignment() {
        let r = parse_radiotap(&radiotap(2437, -61, true)).unwrap();
        assert_eq!(r.freq, Some(2437));
        assert_eq!(r.dbm, Some(-61));
        assert!(r.has_fcs && !r.bad_fcs);
        assert_eq!(r.len, 15);

        // TSFT (8 bytes, 8-aligned) before the others shifts everything.
        let present: u32 = 1 | (1 << 3) | (1 << 5);
        let mut t = vec![0, 0, 0, 0];
        t.extend_from_slice(&present.to_le_bytes());
        t.extend_from_slice(&[9; 8]); // TSFT @8
        t.extend_from_slice(&5180u16.to_le_bytes()); // @16
        t.extend_from_slice(&[0, 0]);
        t.push((-40i8) as u8); // @20
        let len = t.len() as u16;
        t[2..4].copy_from_slice(&len.to_le_bytes());
        let r = parse_radiotap(&t).unwrap();
        assert_eq!((r.freq, r.dbm), (Some(5180), Some(-40)));

        assert!(
            parse_radiotap(&[1, 0, 8, 0, 0, 0, 0, 0]).is_none(),
            "bad version"
        );
        assert!(
            parse_radiotap(&[0, 0, 99, 0, 0, 0, 0, 0]).is_none(),
            "len past end"
        );
    }

    #[test]
    fn parses_beacon_and_its_ssid() {
        let f = mgmt(8, BROADCAST, AP, AP, &beacon_body(b"cafe"));
        let fr = parse_80211(&f).unwrap();
        assert_eq!(fr.kind, Kind::Beacon);
        assert_eq!(fr.addr3, Some(AP));
        assert_eq!(ie_ssid(mgmt_ies(&fr)), Some(&b"cafe"[..]));
        assert_eq!(mgmt_capability(&fr) & 0x10, 0x10);
        assert_eq!(visible_ssid(&[0, 0, 0]), None);
    }

    #[test]
    fn data_frames_name_the_ap_and_client() {
        let up = data(true, false, AP, STA, BROADCAST);
        assert_eq!(parse_80211(&up).unwrap().data_link(), Some((AP, Some(STA))));
        let down = data(false, true, STA, AP, AP);
        assert_eq!(
            parse_80211(&down).unwrap().data_link(),
            Some((AP, Some(STA)))
        );
        let bcast = data(false, true, BROADCAST, AP, AP);
        assert_eq!(parse_80211(&bcast).unwrap().data_link(), Some((AP, None)));
        let wds = data(true, true, AP, STA, AP);
        assert_eq!(parse_80211(&wds).unwrap().data_link(), None);
        assert!(parse_80211(&up).unwrap().protected);
    }

    #[test]
    fn probe_request_frame_is_well_formed() {
        let p = probe_request(STA, 5);
        let rt = parse_radiotap(&p).unwrap();
        let fr = parse_80211(&p[rt.len..]).unwrap();
        assert_eq!(fr.kind, Kind::ProbeReq);
        assert_eq!(fr.addr1, BROADCAST);
        assert_eq!(fr.addr2, Some(STA));
        assert_eq!(ie_ssid(mgmt_ies(&fr)), Some(&[][..]));
    }

    #[test]
    fn airtime_of_common_frames() {
        // A 100-byte beacon at 1 Mb/s: 192 + 800 µs.
        assert_eq!(airtime_us(100, Some(2), false), 992);
        assert_eq!(airtime_us(100, None, false), 992);
        // 1500 bytes at 11 Mb/s, short preamble: 96 + ceil(12000/11).
        assert_eq!(airtime_us(1500, Some(22), true), 96 + 1091);
        // 1500 bytes at 54 Mb/s OFDM: 20 + 4*ceil(12022/216) + 6 = 250.
        assert_eq!(airtime_us(1500, Some(108), false), 250);
        // 14-byte ACK at 6 Mb/s: 20 + 4*ceil(134/24) + 6 = 50.
        assert_eq!(airtime_us(14, Some(12), false), 50);
    }

    #[test]
    fn rate_retry_and_sequence() {
        // flags (bit 1), rate (bit 2), channel (bit 3), signal (bit 5)
        let mut rt = vec![0, 0, 0, 0, 0b0010_1110, 0, 0, 0, 0x02, 22, 0, 0, 0, 0, 0, 0];
        // header: flags(1) rate(1) pad(0) channel(2+2 aligned at 10) signal(1)
        rt[2] = 16;
        rt[10..12].copy_from_slice(&2437u16.to_le_bytes());
        rt[14] = (-50i8) as u8;
        let r = parse_radiotap(&rt).unwrap();
        assert_eq!(
            (r.rate, r.short_preamble, r.freq, r.dbm),
            (Some(22), true, Some(2437), Some(-50))
        );

        let mut f = mgmt(
            12,
            BROADCAST,
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 1],
            &[7, 0],
        );
        f[1] |= 0x08; // retry
        f[22..24].copy_from_slice(&(1234u16 << 4).to_le_bytes());
        let p = parse_80211(&f).unwrap();
        assert_eq!(
            (p.kind, p.retry, p.seq, p.subtype, p.ftype),
            (Kind::Deauth, true, Some(1234), 12, 0)
        );
    }

    #[test]
    fn garbage_never_panics() {
        for n in 0..64 {
            let junk: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
            let _ = parse_radiotap(&junk);
            if let Some(f) = parse_80211(&junk) {
                let _ = ie_ssid(mgmt_ies(&f));
                let _ = f.data_link();
            }
        }
    }
}

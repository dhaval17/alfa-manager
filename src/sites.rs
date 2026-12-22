//! Which websites devices on the soft AP visit, by name: the names they
//! look up (DNS), the names they open secure connections to (the TLS
//! "server name" sent in the clear, over TCP or QUIC) and plain-HTTP `Host`
//! headers. Data is counted per name by matching each connection to the
//! name it was opened for. Pages, searches and anything else inside HTTPS
//! stay encrypted and aren't looked at.
//!
//! Runs inside the root helper on packets from untrusted devices: every
//! read is bounds-checked, nothing panics, and every table has a size cap.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::frames::Mac;
use crate::quic;

pub const VIA_DNS: u8 = 1;
pub const VIA_TLS: u8 = 2;
pub const VIA_HTTP: u8 = 4;
pub const VIA_QUIC: u8 = 8;

const MAX_FLOWS: usize = 8192;
const MAX_NAMES: usize = 8192;
const MAX_HELLOS: usize = 512;
const MAX_TALLY: usize = 4096;
/// A ClientHello is ~0.5–2 KB; give up on anything far bigger.
const HELLO_MAX: usize = 16 * 1024;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const QUIC_KEEP: Duration = Duration::from_secs(30);
const FLOW_IDLE: Duration = Duration::from_secs(300);
const NAME_TTL: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    FromDevice,
    ToDevice,
}

/// Activity for one device and name since the last report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// How the name was seen (VIA_* bits).
    pub via: u8,
    /// DNS lookups plus connections opened with this name.
    pub requests: u32,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub mac: Mac,
    pub domain: String,
    pub tally: Tally,
}

/// `dshq` letters for the VIA_* bits ("-" for none).
pub fn via_letters(via: u8) -> String {
    let s: String = [
        (VIA_DNS, 'd'),
        (VIA_TLS, 's'),
        (VIA_HTTP, 'h'),
        (VIA_QUIC, 'q'),
    ]
    .iter()
    .filter(|(bit, _)| via & bit != 0)
    .map(|(_, c)| *c)
    .collect();
    if s.is_empty() { "-".into() } else { s }
}

pub fn parse_via(s: &str) -> Option<u8> {
    if s == "-" {
        return Some(0);
    }
    s.chars().try_fold(0u8, |acc, c| {
        Some(
            acc | match c {
                'd' => VIA_DNS,
                's' => VIA_TLS,
                'h' => VIA_HTTP,
                'q' => VIA_QUIC,
                _ => return None,
            },
        )
    })
}

/// A host name fit to show and to pass on: lowercase letters, digits, `-`,
/// `_` and dots, at least two labels, not an IP address or a local name.
pub fn clean_domain(raw: &[u8]) -> Option<String> {
    let raw = raw.strip_suffix(b".").unwrap_or(raw);
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?.to_ascii_lowercase();
    if !s
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
    {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return None;
    }
    if labels.iter().all(|l| l.bytes().all(|c| c.is_ascii_digit())) {
        return None; // an IPv4 address
    }
    let tld = labels[labels.len() - 1];
    if matches!(
        tld,
        "arpa" | "local" | "localhost" | "lan" | "home" | "internal"
    ) {
        return None;
    }
    Some(s)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    mac: Mac,
    proto: u8,
    remote: Ipv4Addr,
    port: u16,
    remote_port: u16,
}

struct Flow {
    domain: Option<String>,
    last: Instant,
    hello: Hello,
    /// Bytes sent before the name was known, credited once it is.
    early_up: u64,
    early_down: u64,
}

enum Hello {
    /// Nothing sent by the device yet.
    Waiting,
    /// Gathering the first bytes of a TLS connection.
    Collecting {
        base: u32,
        pieces: Pieces,
        started: Instant,
    },
    Done,
}

/// Bytes at offsets, put back together from the start.
#[derive(Default)]
struct Pieces {
    parts: BTreeMap<u64, Vec<u8>>,
    size: usize,
}

impl Pieces {
    /// False when it's getting too big to be a ClientHello.
    fn add(&mut self, offset: u64, data: &[u8]) -> bool {
        if offset > HELLO_MAX as u64 || self.size + data.len() > 2 * HELLO_MAX {
            return false;
        }
        let slot = self.parts.entry(offset).or_default();
        if data.len() > slot.len() {
            self.size += data.len() - slot.len();
            *slot = data.to_vec();
        }
        true
    }

    fn contiguous(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (&off, data) in &self.parts {
            let off = off as usize;
            if off > out.len() {
                break;
            }
            if off + data.len() > out.len() {
                out.extend_from_slice(&data[out.len() - off..]);
            }
        }
        out
    }
}

struct QuicHello {
    pieces: Pieces,
    started: Instant,
    done: bool,
}

pub struct Inspector {
    gateway: Ipv4Addr,
    /// Address -> the name a device looked up to get it.
    names: HashMap<(Mac, Ipv4Addr), (String, Instant)>,
    flows: HashMap<FlowKey, Flow>,
    /// QUIC handshakes by device and destination connection ID.
    quic: HashMap<(Mac, Vec<u8>), QuicHello>,
    tally: HashMap<(Mac, String), Tally>,
}

/// The parts of an IPv4 packet we use.
struct Packet<'a> {
    mac: Mac,
    proto: u8,
    remote: Ipv4Addr,
    port: u16,
    remote_port: u16,
    size: u64,
    seq: u32,
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(eth: &'a [u8], dir: Dir) -> Option<Self> {
        let dst: Mac = eth.get(0..6)?.try_into().ok()?;
        let src: Mac = eth.get(6..12)?.try_into().ok()?;
        if eth.get(12..14)? != [0x08, 0x00] {
            return None; // IPv4 only: the soft AP hands out IPv4 addresses only
        }
        let ip = eth.get(14..)?;
        let first = *ip.first()?;
        let ihl = usize::from(first & 0x0f) * 4;
        if first >> 4 != 4 || ihl < 20 {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
        if total < ihl {
            return None; // a length that doesn't even cover the header
        }
        let ip = ip.get(..total)?;
        let frag = u16::from_be_bytes([ip[6], ip[7]]);
        if frag & 0x1fff != 0 {
            return None; // later fragments carry no headers
        }
        let proto = ip[9];
        let s = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let d = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        let l4 = ip.get(ihl..)?;
        let sport = u16::from_be_bytes([*l4.first()?, *l4.get(1)?]);
        let dport = u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?]);
        let (payload, seq) = match proto {
            6 => {
                let off = usize::from(*l4.get(12)? >> 4) * 4;
                let seq = u32::from_be_bytes(l4.get(4..8)?.try_into().ok()?);
                (l4.get(off..)?, seq)
            }
            17 => {
                let len = usize::from(u16::from_be_bytes([*l4.get(4)?, *l4.get(5)?]));
                if l4.len() < 8 {
                    return None;
                }
                (l4.get(8..len.max(8).min(l4.len()))?, 0)
            }
            _ => return None,
        };
        let (mac, remote, port, remote_port) = match dir {
            Dir::FromDevice => (src, d, sport, dport),
            Dir::ToDevice => (dst, s, dport, sport),
        };
        Some(Packet {
            mac,
            proto,
            remote,
            port,
            remote_port,
            size: ip.len() as u64,
            seq,
            payload,
        })
    }
}

impl Inspector {
    pub fn new(gateway: Ipv4Addr) -> Self {
        Self {
            gateway,
            names: HashMap::new(),
            flows: HashMap::new(),
            quic: HashMap::new(),
            tally: HashMap::new(),
        }
    }

    /// Look at one Ethernet frame passing to or from a device.
    pub fn on_frame(&mut self, eth: &[u8], dir: Dir, now: Instant) {
        let Some(p) = Packet::parse(eth, dir) else {
            return;
        };
        if p.proto == 17 && p.remote_port == 53 {
            self.on_dns(&p, dir, now);
            return; // lookups aren't counted as a site's data
        }
        if p.remote == self.gateway
            || p.remote.is_broadcast()
            || p.remote.is_multicast()
            || p.remote.is_unspecified()
        {
            return;
        }
        let key = FlowKey {
            mac: p.mac,
            proto: p.proto,
            remote: p.remote,
            port: p.port,
            remote_port: p.remote_port,
        };
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS {
                self.prune(now);
            }
            let domain = self.names.get(&(p.mac, p.remote)).map(|(n, _)| n.clone());
            if self.flows.len() >= MAX_FLOWS {
                if let Some(d) = domain {
                    self.count(p.mac, d, dir, p.size);
                }
                return;
            }
            self.flows.insert(
                key,
                Flow {
                    domain,
                    last: now,
                    hello: Hello::Waiting,
                    early_up: 0,
                    early_down: 0,
                },
            );
        }

        let mut named = None;
        if dir == Dir::FromDevice && !p.payload.is_empty() {
            named = match p.proto {
                6 => self.flows.get_mut(&key).and_then(|f| tcp_hello(f, &p, now)),
                _ => self.quic_hello(key, p.payload, now),
            };
        }
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        flow.last = now;
        let mut early = (0, 0);
        if let Some((name, _)) = &named {
            if flow.domain.is_none() {
                early = (flow.early_up, flow.early_down);
            }
            (flow.early_up, flow.early_down) = (0, 0);
            flow.domain = Some(name.clone());
            if p.proto == 17 {
                flow.hello = Hello::Done;
            }
        }
        let domain = flow.domain.clone();
        if domain.is_none() && !matches!(flow.hello, Hello::Done) {
            // Maybe the name is still to come (the rest of a ClientHello).
            match dir {
                Dir::FromDevice => flow.early_up += p.size,
                Dir::ToDevice => flow.early_down += p.size,
            }
        }
        if let Some((name, via)) = named {
            self.hit(p.mac, name.clone(), via);
            self.count(p.mac, name.clone(), Dir::FromDevice, early.0);
            self.count(p.mac, name, Dir::ToDevice, early.1);
        }
        if let Some(d) = domain {
            self.count(p.mac, d, dir, p.size);
        }
    }

    fn on_dns(&mut self, p: &Packet, dir: Dir, now: Instant) {
        let Some(m) = parse_dns(p.payload) else {
            return;
        };
        match dir {
            Dir::FromDevice if !m.response => {
                // A, AAAA and HTTPS lookups: what a browser asks when opening a site.
                if matches!(m.qtype, 1 | 28 | 65) {
                    self.hit(p.mac, m.qname, VIA_DNS);
                }
            }
            Dir::ToDevice if m.response => {
                for ip in m.answers_v4 {
                    if !self.names.contains_key(&(p.mac, ip)) && self.names.len() >= MAX_NAMES {
                        self.prune(now);
                        if self.names.len() >= MAX_NAMES {
                            return;
                        }
                    }
                    self.names.insert((p.mac, ip), (m.qname.clone(), now));
                }
            }
            _ => {}
        }
    }

    fn quic_hello(&mut self, key: FlowKey, payload: &[u8], now: Instant) -> Option<(String, u8)> {
        let flow = self.flows.get(&key)?;
        if matches!(flow.hello, Hello::Done) || !quic::looks_like_initial(payload) {
            return None;
        }
        let init = quic::parse_initial(payload)?;
        let k = (key.mac, init.dcid);
        if !self.quic.contains_key(&k) && self.quic.len() >= MAX_HELLOS {
            self.prune(now);
            if self.quic.len() >= MAX_HELLOS {
                return None;
            }
        }
        let h = self.quic.entry(k).or_insert_with(|| QuicHello {
            pieces: Pieces::default(),
            started: now,
            done: false,
        });
        if h.done {
            return None; // a resend of a handshake already read
        }
        for (off, data) in &init.crypto {
            if !h.pieces.add(*off, data) {
                h.done = true;
                return None;
            }
        }
        match sni_from_handshake(&h.pieces.contiguous()) {
            Sni::Name(n) => {
                h.done = true;
                Some((n, VIA_QUIC))
            }
            Sni::None => {
                h.done = true;
                None
            }
            Sni::More => None,
        }
    }

    fn hit(&mut self, mac: Mac, name: String, via: u8) {
        if let Some(t) = self.tally_for(mac, name) {
            t.via |= via;
            t.requests = t.requests.saturating_add(1);
        }
    }

    fn count(&mut self, mac: Mac, name: String, dir: Dir, bytes: u64) {
        if let Some(t) = self.tally_for(mac, name) {
            match dir {
                Dir::FromDevice => t.up += bytes,
                Dir::ToDevice => t.down += bytes,
            }
        }
    }

    fn tally_for(&mut self, mac: Mac, name: String) -> Option<&mut Tally> {
        let k = (mac, name);
        if !self.tally.contains_key(&k) && self.tally.len() >= MAX_TALLY {
            return None;
        }
        Some(self.tally.entry(k).or_default())
    }

    /// Everything seen since the last call (call about once a second).
    pub fn take_reports(&mut self, now: Instant) -> Vec<Report> {
        self.prune(now);
        let mut out: Vec<Report> = self
            .tally
            .drain()
            .map(|((mac, domain), tally)| Report { mac, domain, tally })
            .collect();
        out.sort_by(|a, b| (a.mac, &a.domain).cmp(&(b.mac, &b.domain)));
        out
    }

    /// A device left: forget its connections.
    pub fn forget(&mut self, mac: &Mac) {
        self.flows.retain(|k, _| &k.mac != mac);
        self.names.retain(|(m, _), _| m != mac);
        self.quic.retain(|(m, _), _| m != mac);
    }

    fn prune(&mut self, now: Instant) {
        self.flows.retain(|_, f| {
            if let Hello::Collecting { started, .. } = f.hello
                && now.duration_since(started) > HELLO_TIMEOUT
            {
                f.hello = Hello::Done;
            }
            now.duration_since(f.last) < FLOW_IDLE
        });
        self.names
            .retain(|_, (_, at)| now.duration_since(*at) < NAME_TTL);
        self.quic
            .retain(|_, h| now.duration_since(h.started) < QUIC_KEEP);
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize, usize, usize) {
        (
            self.flows.len(),
            self.names.len(),
            self.quic.len(),
            self.tally.len(),
        )
    }
}

/// Plain HTTP request, or the start of a TLS connection, from a device.
fn tcp_hello(flow: &mut Flow, p: &Packet, now: Instant) -> Option<(String, u8)> {
    if let Some(host) = http_host(p.payload) {
        flow.hello = Hello::Done;
        return Some((host, VIA_HTTP));
    }
    let sni = match &mut flow.hello {
        Hello::Done => return None,
        Hello::Waiting => {
            if p.payload.first() != Some(&0x16) {
                flow.hello = Hello::Done; // not TLS: nothing more to learn
                return None;
            }
            let mut pieces = Pieces::default();
            pieces.add(0, p.payload);
            let sni = sni_from_records(&pieces.contiguous());
            flow.hello = Hello::Collecting {
                base: p.seq,
                pieces,
                started: now,
            };
            sni
        }
        Hello::Collecting {
            base,
            pieces,
            started,
        } => {
            let off = u64::from(p.seq.wrapping_sub(*base));
            if now.duration_since(*started) > HELLO_TIMEOUT || !pieces.add(off, p.payload) {
                flow.hello = Hello::Done;
                return None;
            }
            sni_from_records(&pieces.contiguous())
        }
    };
    match sni {
        Sni::More => None,
        Sni::Name(n) => {
            flow.hello = Hello::Done;
            Some((n, VIA_TLS))
        }
        Sni::None => {
            flow.hello = Hello::Done;
            None
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Sni {
    More,
    Name(String),
    None,
}

/// From the start of a TLS-over-TCP stream (records of handshake data).
fn sni_from_records(s: &[u8]) -> Sni {
    if s.len() < 5 {
        return Sni::More;
    }
    let mut hs = Vec::new();
    let mut i = 0;
    while let Some(h) = s.get(i..i + 5) {
        if h[0] != 0x16 || h[1] != 0x03 {
            if i == 0 {
                return Sni::None;
            }
            break;
        }
        let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        match s.get(i + 5..i + 5 + len) {
            Some(frag) => hs.extend_from_slice(frag),
            None => {
                hs.extend_from_slice(&s[i + 5..]);
                break;
            }
        }
        i += 5 + len;
    }
    sni_from_handshake(&hs)
}

/// From TLS handshake messages (as carried in QUIC CRYPTO frames).
fn sni_from_handshake(hs: &[u8]) -> Sni {
    let Some(&kind) = hs.first() else {
        return Sni::More;
    };
    if kind != 1 {
        return Sni::None; // not a ClientHello
    }
    let Some(l) = hs.get(1..4) else {
        return Sni::More;
    };
    let len = (usize::from(l[0]) << 16) | (usize::from(l[1]) << 8) | usize::from(l[2]);
    if len > HELLO_MAX {
        return Sni::None;
    }
    match hs.get(4..4 + len) {
        None => Sni::More,
        Some(body) => client_hello_sni(body).map_or(Sni::None, Sni::Name),
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
}

/// The server_name extension of a ClientHello body.
fn client_hello_sni(body: &[u8]) -> Option<String> {
    let mut r = Reader::new(body);
    r.take(2 + 32)?; // version, random
    let n = r.u8()?;
    r.take(n.into())?; // session id
    let n = r.u16()?;
    r.take(n.into())?; // cipher suites
    let n = r.u8()?;
    r.take(n.into())?; // compression
    let n = r.u16()?;
    let mut ext = Reader::new(r.take(n.into())?);
    while let (Some(kind), Some(len)) = (ext.u16(), ext.u16()) {
        let data = ext.take(len.into())?;
        if kind != 0 {
            continue;
        }
        let mut s = Reader::new(data);
        let n = s.u16()?;
        let mut list = Reader::new(s.take(n.into())?);
        while let Some(name_type) = list.u8() {
            let n = list.u16()?;
            let name = list.take(n.into())?;
            if name_type == 0 {
                return clean_domain(name);
            }
        }
        return None;
    }
    None
}

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// `Host` of a plain-HTTP request.
fn http_host(p: &[u8]) -> Option<String> {
    if !METHODS.iter().any(|m| p.starts_with(m)) {
        return None;
    }
    let head = &p[..p.len().min(4096)];
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let v = line[5..].trim_ascii();
            if v.first() == Some(&b'[') {
                return None; // IPv6 literal
            }
            let host = match v.iter().rposition(|&c| c == b':') {
                Some(i) if v[i + 1..].iter().all(u8::is_ascii_digit) => &v[..i],
                _ => v,
            };
            return clean_domain(host);
        }
    }
    None
}

struct Dns {
    response: bool,
    qname: String,
    qtype: u16,
    answers_v4: Vec<Ipv4Addr>,
}

/// A name at `pos`, following compression pointers: (name, end of it).
fn dns_name(msg: &[u8], mut pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = usize::from(*msg.get(pos)?);
        match len & 0xc0 {
            0xc0 => {
                let ptr = ((len & 0x3f) << 8) | usize::from(*msg.get(pos + 1)?);
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                pos = ptr;
            }
            0 if len == 0 => return Some((name, end.unwrap_or(pos + 1))),
            0 => {
                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend_from_slice(msg.get(pos + 1..pos + 1 + len)?);
                if name.len() > 255 {
                    return None;
                }
                pos += 1 + len;
            }
            _ => return None,
        }
    }
}

fn parse_dns(msg: &[u8]) -> Option<Dns> {
    let h = msg.get(..12)?;
    let flags = u16::from_be_bytes([h[2], h[3]]);
    let qd = u16::from_be_bytes([h[4], h[5]]);
    let an = u16::from_be_bytes([h[6], h[7]]);
    if qd != 1 || (flags >> 11) & 0x0f != 0 {
        return None; // standard queries carry exactly one question
    }
    let (q, mut pos) = dns_name(msg, 12)?;
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    pos += 4;
    let qname = clean_domain(&q)?;
    let response = flags & 0x8000 != 0;
    let mut answers_v4 = Vec::new();
    if response {
        for _ in 0..an.min(64) {
            let Some((_, p)) = dns_name(msg, pos) else {
                break;
            };
            let Some(rr) = msg.get(p..p + 10) else { break };
            let ty = u16::from_be_bytes([rr[0], rr[1]]);
            let rdlen = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
            let Some(rdata) = msg.get(p + 10..p + 10 + rdlen) else {
                break;
            };
            if ty == 1 && rdlen == 4 {
                answers_v4.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            }
            pos = p + 10 + rdlen;
        }
    }
    Some(Dns {
        response,
        qname,
        qtype,
        answers_v4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::tests::{build_initial, crypto_frame};

    const PHONE: Mac = [0x02, 0, 0, 0, 0, 0x01];
    const HOST: Mac = [0x02, 0, 0, 0, 0, 0xfe];
    const PHONE_IP: [u8; 4] = [10, 84, 42, 50];
    const GW: Ipv4Addr = Ipv4Addr::new(10, 84, 42, 1);
    const SERVER: [u8; 4] = [93, 184, 216, 34];

    fn ip_packet(dir: Dir, proto: u8, remote: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let (dst, src, sip, dip) = match dir {
            Dir::FromDevice => (HOST, PHONE, PHONE_IP, remote),
            Dir::ToDevice => (PHONE, HOST, remote, PHONE_IP),
        };
        let mut e = Vec::new();
        e.extend_from_slice(&dst);
        e.extend_from_slice(&src);
        e.extend_from_slice(&[0x08, 0x00]);
        let total = 20 + l4.len();
        e.extend_from_slice(&[
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0x40,
            0,
            64,
            proto,
            0,
            0,
        ]);
        e.extend_from_slice(&sip);
        e.extend_from_slice(&dip);
        e.extend_from_slice(l4);
        e
    }

    fn udp(dir: Dir, remote: [u8; 4], port: u16, remote_port: u16, payload: &[u8]) -> Vec<u8> {
        let (s, d) = match dir {
            Dir::FromDevice => (port, remote_port),
            Dir::ToDevice => (remote_port, port),
        };
        let mut l4 = Vec::new();
        l4.extend_from_slice(&s.to_be_bytes());
        l4.extend_from_slice(&d.to_be_bytes());
        l4.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        l4.extend_from_slice(&[0, 0]);
        l4.extend_from_slice(payload);
        ip_packet(dir, 17, remote, &l4)
    }

    fn tcp(
        dir: Dir,
        remote: [u8; 4],
        port: u16,
        remote_port: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let (s, d) = match dir {
            Dir::FromDevice => (port, remote_port),
            Dir::ToDevice => (remote_port, port),
        };
        let mut l4 = Vec::new();
        l4.extend_from_slice(&s.to_be_bytes());
        l4.extend_from_slice(&d.to_be_bytes());
        l4.extend_from_slice(&seq.to_be_bytes());
        l4.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        l4.extend_from_slice(payload);
        ip_packet(dir, 6, remote, &l4)
    }

    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m
    }

    fn dns_answer(name: &str, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut m = dns_query(name, 1);
        m[2] = 0x81;
        m[3] = 0x80;
        // a CNAME first, then A records, all with compressed names
        m[7] = (ips.len() + 1) as u8;
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        for ip in ips {
            m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(ip);
        }
        m
    }

    /// A ClientHello handshake message naming `sni`, with a big key share
    /// first (like current browsers), so it spans more than one packet.
    fn client_hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x33]); // key_share, ~1.2 KB
        ext.extend_from_slice(&1200u16.to_be_bytes());
        ext.extend(std::iter::repeat_n(0xab, 1200));
        let mut name = vec![0];
        name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        name.extend_from_slice(sni.as_bytes());
        let mut list = (name.len() as u16).to_be_bytes().to_vec();
        list.extend(name);
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend(list);
        let mut body = vec![0x03, 0x03];
        body.extend([7u8; 32]);
        body.push(32);
        body.extend([9u8; 32]);
        body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        hs
    }

    fn tls_record(hs: &[u8]) -> Vec<u8> {
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        r.extend_from_slice(hs);
        r
    }

    fn reports(i: &mut Inspector, t: Instant) -> HashMap<String, Tally> {
        i.take_reports(t)
            .into_iter()
            .inspect(|r| assert_eq!(r.mac, PHONE))
            .map(|r| (r.domain, r.tally))
            .collect()
    }

    #[test]
    fn dns_lookups_name_the_data_that_follows() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        let q = udp(
            Dir::FromDevice,
            [10, 84, 42, 1],
            5555,
            53,
            &dns_query("www.Example.com", 1),
        );
        i.on_frame(&q, Dir::FromDevice, t);
        let a = udp(
            Dir::ToDevice,
            [10, 84, 42, 1],
            5555,
            53,
            &dns_answer("www.example.com", &[SERVER]),
        );
        i.on_frame(&a, Dir::ToDevice, t);
        // Unencrypted traffic to that address, with no name of its own.
        i.on_frame(
            &tcp(Dir::FromDevice, SERVER, 40000, 8080, 1, b"\x00hello"),
            Dir::FromDevice,
            t,
        );
        i.on_frame(
            &tcp(Dir::ToDevice, SERVER, 40000, 8080, 1, &[0u8; 500]),
            Dir::ToDevice,
            t,
        );
        // Reverse lookups and other record types aren't sites.
        let ptr = udp(
            Dir::FromDevice,
            [10, 84, 42, 1],
            5555,
            53,
            &dns_query("4.3.2.1.in-addr.arpa", 12),
        );
        i.on_frame(&ptr, Dir::FromDevice, t);

        let r = reports(&mut i, t);
        assert_eq!(r.len(), 1, "{r:?}");
        let s = &r["www.example.com"];
        assert_eq!((s.via, s.requests), (VIA_DNS, 1));
        assert_eq!(s.up, 20 + 20 + 6);
        assert_eq!(s.down, 20 + 20 + 500);
        assert!(i.take_reports(t).is_empty(), "reports are deltas");
    }

    #[test]
    fn tls_name_split_across_tcp_segments() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        let rec = tls_record(&client_hello("video.example.org"));
        assert!(rec.len() > 1200, "spans two segments");
        let (a, b) = rec.split_at(1000);
        i.on_frame(
            &tcp(Dir::FromDevice, SERVER, 40001, 443, 5000, a),
            Dir::FromDevice,
            t,
        );
        assert!(i.take_reports(t).is_empty(), "needs the rest");
        // The second segment arrives twice (a retransmission).
        for _ in 0..2 {
            i.on_frame(
                &tcp(Dir::FromDevice, SERVER, 40001, 443, 6000, b),
                Dir::FromDevice,
                t,
            );
        }
        i.on_frame(
            &tcp(Dir::ToDevice, SERVER, 40001, 443, 1, &[0u8; 1000]),
            Dir::ToDevice,
            t,
        );
        let r = reports(&mut i, t);
        let s = &r["video.example.org"];
        assert_eq!((s.via, s.requests), (VIA_TLS, 1));
        assert_eq!(s.down, 1040);
        assert!(s.up > rec.len() as u64);
    }

    #[test]
    fn http_host_header() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        let req =
            b"GET /path?q=secret HTTP/1.1\r\nUser-Agent: x\r\nHOST: Plain.Example.net:8080\r\n\r\n";
        i.on_frame(
            &tcp(Dir::FromDevice, SERVER, 40002, 80, 1, req),
            Dir::FromDevice,
            t,
        );
        let r = reports(&mut i, t);
        assert_eq!(r["plain.example.net"].via, VIA_HTTP);
        // Only the name is kept, never the path.
        assert!(r.keys().all(|k| !k.contains("secret")));
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n"),
            None
        );
        assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), None);
        assert_eq!(http_host(b"HELLO\r\nHost: a.example\r\n"), None);
    }

    #[test]
    fn quic_name_from_scrambled_initial_packets() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        let hs = client_hello("rr3.sn-example.googlevideo.com");
        let (a, b) = hs.split_at(700);
        let dcid = [0x5a; 8];
        // The second half arrives first, in two pieces in reverse order.
        let (b1, b2) = b.split_at(300);
        let mut f1 = crypto_frame(700 + 300, b2);
        f1.extend(crypto_frame(700, b1));
        let p1 = build_initial(1, &dcid, 0, &f1);
        let p2 = build_initial(1, &dcid, 1, &crypto_frame(0, a));
        i.on_frame(
            &udp(Dir::FromDevice, SERVER, 50000, 443, &p1),
            Dir::FromDevice,
            t,
        );
        assert!(i.take_reports(t).is_empty());
        i.on_frame(
            &udp(Dir::FromDevice, SERVER, 50000, 443, &p2),
            Dir::FromDevice,
            t,
        );
        // A resend of the first packet doesn't count again.
        i.on_frame(
            &udp(Dir::FromDevice, SERVER, 50000, 443, &p1),
            Dir::FromDevice,
            t,
        );
        i.on_frame(
            &udp(Dir::ToDevice, SERVER, 50000, 443, &[0u8; 1200]),
            Dir::ToDevice,
            t,
        );
        let r = reports(&mut i, t);
        let s = &r["rr3.sn-example.googlevideo.com"];
        assert_eq!((s.via, s.requests), (VIA_QUIC, 1));
        assert!(s.down >= 1200 && s.up >= 2400);
    }

    #[test]
    fn real_client_hellos() {
        // Captured from real clients: see src/testdata/README.md.
        let t = Instant::now();
        for (stream, name) in [
            (&include_bytes!("testdata/curl-tls.bin")[..], "curl.example"),
            (
                &include_bytes!("testdata/chrome-tls.bin")[..],
                "tls.example",
            ),
        ] {
            let mut i = Inspector::new(GW);
            let mut seq = 1000u32;
            for chunk in stream.chunks(1448) {
                let f = tcp(Dir::FromDevice, SERVER, 40100, 443, seq, chunk);
                i.on_frame(&f, Dir::FromDevice, t);
                seq = seq.wrapping_add(chunk.len() as u32);
            }
            let r = reports(&mut i, t);
            assert_eq!(r.get(name).map(|s| s.via), Some(VIA_TLS), "{name}: {r:?}");
        }
        let mut i = Inspector::new(GW);
        for d in [
            &include_bytes!("testdata/chrome-quic-1.bin")[..],
            &include_bytes!("testdata/chrome-quic-2.bin")[..],
            &include_bytes!("testdata/chrome-quic-3.bin")[..],
        ] {
            i.on_frame(
                &udp(Dir::FromDevice, SERVER, 50100, 443, d),
                Dir::FromDevice,
                t,
            );
        }
        let r = reports(&mut i, t);
        let s = r.get("quic.example").expect("QUIC name");
        assert_eq!((s.via, s.requests), (VIA_QUIC, 1));
    }

    #[test]
    fn names_are_checked() {
        assert_eq!(
            clean_domain(b"WWW.Example.COM.").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            clean_domain(b"_dns.example.com").as_deref(),
            Some("_dns.example.com")
        );
        for bad in [
            &b"localhost"[..],
            b"printer.local",
            b"1.2.3.4",
            b"a..b",
            b"has space.com",
            b"new\nline.com",
            b"",
            b"x",
            b"caf\xc3\xa9.com",
        ] {
            assert_eq!(clean_domain(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_via(&via_letters(VIA_DNS | VIA_QUIC)),
            Some(VIA_DNS | VIA_QUIC)
        );
        assert_eq!(via_letters(0), "-");
        assert_eq!(parse_via("dx"), None);
    }

    #[test]
    fn tables_stay_bounded_under_a_flood() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        for n in 0..20_000u32 {
            let ip = n.to_be_bytes();
            let a = udp(
                Dir::ToDevice,
                [10, 84, 42, 1],
                5555,
                53,
                &dns_answer(&format!("n{n}.example.com"), &[[100, ip[1], ip[2], ip[3]]]),
            );
            i.on_frame(&a, Dir::ToDevice, t);
            let q = udp(
                Dir::FromDevice,
                [10, 84, 42, 1],
                5555,
                53,
                &dns_query(&format!("n{n}.example.com"), 1),
            );
            i.on_frame(&q, Dir::FromDevice, t);
            i.on_frame(
                &tcp(
                    Dir::FromDevice,
                    [100, ip[1], ip[2], ip[3]],
                    (n % 60000) as u16,
                    443,
                    1,
                    &[0x16, 3, 1, 0x40, 0],
                ),
                Dir::FromDevice,
                t,
            );
        }
        let (flows, names, quic, tally) = i.sizes();
        assert!(
            flows <= MAX_FLOWS && names <= MAX_NAMES && quic <= MAX_HELLOS && tally <= MAX_TALLY
        );
        // Idle state goes away with time.
        i.take_reports(t + NAME_TTL + FLOW_IDLE);
        assert_eq!(i.sizes(), (0, 0, 0, 0));
    }

    #[test]
    fn junk_never_panics() {
        let t = Instant::now();
        let mut i = Inspector::new(GW);
        let samples = [
            udp(
                Dir::FromDevice,
                SERVER,
                1,
                53,
                &dns_query("a.example.com", 1),
            ),
            udp(
                Dir::ToDevice,
                SERVER,
                1,
                53,
                &dns_answer("a.example.com", &[SERVER]),
            ),
            tcp(
                Dir::FromDevice,
                SERVER,
                2,
                443,
                9,
                &tls_record(&client_hello("b.example.com")),
            ),
            udp(
                Dir::FromDevice,
                SERVER,
                3,
                443,
                &build_initial(
                    1,
                    &[1; 8],
                    0,
                    &crypto_frame(0, &client_hello("c.example.com")),
                ),
            ),
        ];
        let mut seed = 0x9e37_79b9u32;
        for s in &samples {
            for cut in (0..s.len()).step_by(7) {
                i.on_frame(&s[..cut], Dir::FromDevice, t);
                i.on_frame(&s[..cut], Dir::ToDevice, t);
            }
            for _ in 0..3000 {
                let mut d = s.clone();
                for _ in 0..3 {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let k = (seed as usize >> 3) % d.len();
                    d[k] = (seed >> 24) as u8;
                }
                i.on_frame(&d, Dir::FromDevice, t);
                i.on_frame(&d, Dir::ToDevice, t);
            }
        }
        let _ = i.take_reports(t);
        // DNS compression loops end.
        let mut lp = dns_query("a.example.com", 1);
        lp[12] = 0xc0;
        lp[13] = 12;
        assert!(parse_dns(&lp).is_none());
    }
}

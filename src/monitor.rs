//! The unprivileged half of a monitor session: starts the capture helper,
//! decodes its frames into statistics, and optionally records them to a
//! pcap file owned by the user.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::ap::{AccessPoint, SecLevel, channel_from_freq};
use crate::frames::{self, Kind, Mac, PcapStream};
use crate::monitor_helper::Cmd;
use crate::nl80211::RawBss;

const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;

// ---------------------------------------------------------------- statistics

#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub total: u64,
    pub beacons: u64,
    pub probe_req: u64,
    pub probe_resp: u64,
    /// Authentication, association and reassociation.
    pub joins: u64,
    /// Deauthentication and disassociation.
    pub kicks: u64,
    pub other_mgmt: u64,
    pub control: u64,
    pub data: u64,
    /// Corrupt (bad checksum) or undecodable frames.
    pub bad: u64,
}

#[derive(Clone, Debug)]
pub struct MonAp {
    pub bssid: Mac,
    pub ssid: Option<String>,
    /// The beacon hides the name, but we learned it from a probe response
    /// or an association request.
    pub revealed: bool,
    pub channel: Option<u32>,
    pub security: String,
    pub sec_level: SecLevel,
    pub dbm: Option<i8>,
    pub beacons: u64,
    pub data: u64,
    pub kicks: u64,
    pub last_seen: Instant,
}

#[derive(Clone, Debug)]
pub struct Client {
    pub mac: Mac,
    /// The AP it exchanged data with most recently.
    pub bssid: Option<Mac>,
    pub dbm: Option<i8>,
    pub frames: u64,
    /// Network names it asked for in probe requests.
    pub probed: BTreeSet<String>,
    pub probes: u64,
    pub last_seen: Instant,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub counters: Counters,
    /// Frames seen per channel number.
    pub per_channel: BTreeMap<u32, u64>,
    pub aps: HashMap<Mac, MonAp>,
    pub clients: HashMap<Mac, Client>,
    /// (when, total) once a second, for the frames/s rate.
    samples: VecDeque<(Instant, u64)>,
}

impl Stats {
    /// Account for one captured packet (radiotap + 802.11).
    pub fn record(&mut self, pkt: &[u8], now: Instant) {
        self.counters.total += 1;
        if self
            .samples
            .back()
            .is_none_or(|(t, _)| now.duration_since(*t) >= Duration::from_secs(1))
        {
            self.samples.push_back((now, self.counters.total));
            while self.samples.len() > 6 {
                self.samples.pop_front();
            }
        }

        let Some(rt) = frames::parse_radiotap(pkt) else {
            self.counters.bad += 1;
            return;
        };
        if rt.bad_fcs {
            self.counters.bad += 1;
            return;
        }
        let mut end = pkt.len();
        if rt.has_fcs {
            end = end.saturating_sub(4);
        }
        let Some(f) = pkt.get(rt.len..end).and_then(frames::parse_80211) else {
            self.counters.bad += 1;
            return;
        };
        let channel = rt.freq.and_then(|f| channel_from_freq(f.into()));
        if let Some(ch) = channel {
            *self.per_channel.entry(ch).or_default() += 1;
        }

        let c = &mut self.counters;
        match f.kind {
            Kind::Beacon => c.beacons += 1,
            Kind::ProbeReq => c.probe_req += 1,
            Kind::ProbeResp => c.probe_resp += 1,
            Kind::Auth
            | Kind::AssocReq
            | Kind::AssocResp
            | Kind::ReassocReq
            | Kind::ReassocResp => c.joins += 1,
            Kind::Deauth | Kind::Disassoc => c.kicks += 1,
            Kind::OtherMgmt => c.other_mgmt += 1,
            Kind::Control => c.control += 1,
            Kind::Data => c.data += 1,
        }

        match f.kind {
            Kind::Beacon | Kind::ProbeResp => self.ap_frame(&f, rt, channel, now),
            Kind::ProbeReq => {
                if let Some(sta) = f.addr2.filter(|m| !frames::is_group(m)) {
                    let ssid = frames::ie_ssid(frames::mgmt_ies(&f)).and_then(frames::visible_ssid);
                    let cl = self.client(sta, rt.dbm, now);
                    cl.probes += 1;
                    if let Some(s) = ssid {
                        cl.probed.insert(s);
                    }
                }
            }
            Kind::AssocReq | Kind::ReassocReq => {
                // The client names the network it joins: reveals hidden SSIDs.
                let ssid = frames::ie_ssid(frames::mgmt_ies(&f)).and_then(frames::visible_ssid);
                if let (Some(bssid), Some(s)) = (f.addr3, ssid)
                    && let Some(ap) = self.aps.get_mut(&bssid)
                    && ap.ssid.is_none()
                {
                    ap.ssid = Some(s);
                    ap.revealed = true;
                }
                if let Some(sta) = f.addr2.filter(|m| !frames::is_group(m)) {
                    self.client(sta, rt.dbm, now).bssid = f.addr3;
                }
            }
            Kind::Deauth | Kind::Disassoc => {
                if let Some(ap) = f.addr3.and_then(|b| self.aps.get_mut(&b)) {
                    ap.kicks += 1;
                }
            }
            Kind::Data => {
                if let Some((bssid, sta)) = f.data_link() {
                    if let Some(ap) = self.aps.get_mut(&bssid) {
                        ap.data += 1;
                    }
                    // A station transmitting is near us; frames *to* it don't
                    // tell us its signal, only that it exists.
                    if let Some(sta) = sta.filter(|s| !self.aps.contains_key(s)) {
                        let dbm = (f.addr2 == Some(sta)).then_some(rt.dbm).flatten();
                        let cl = self.client(sta, dbm, now);
                        cl.bssid = Some(bssid);
                    }
                }
            }
            _ => {}
        }
    }

    fn ap_frame(
        &mut self,
        f: &frames::Frame,
        rt: frames::Radiotap,
        channel: Option<u32>,
        now: Instant,
    ) {
        let Some(bssid) = f.addr3 else { return };
        let ies = frames::mgmt_ies(f);
        // freq 0: take the channel from the AP's own DS element, not from
        // where we heard it (neighbouring 2.4 GHz channels overlap).
        let decoded = AccessPoint::from_raw(&RawBss {
            bssid,
            freq: 0,
            capability: frames::mgmt_capability(f),
            ies: ies.to_vec(),
            ..Default::default()
        });
        let ap = self.aps.entry(bssid).or_insert_with(|| MonAp {
            bssid,
            ssid: None,
            revealed: false,
            channel: None,
            security: String::new(),
            sec_level: SecLevel::Open,
            dbm: None,
            beacons: 0,
            data: 0,
            kicks: 0,
            last_seen: now,
        });
        // The AP's own channel (from its DS element) beats the channel we
        // happened to hear it on (neighbouring channels overlap at 2.4 GHz).
        ap.channel = decoded.channel.or(channel).or(ap.channel);
        ap.security = decoded.security;
        ap.sec_level = decoded.sec_level;
        ap.dbm = rt.dbm.or(ap.dbm);
        ap.last_seen = now;
        match (f.kind, decoded.ssid) {
            (Kind::Beacon, Some(s)) => {
                ap.ssid = Some(s);
                ap.revealed = false;
            }
            (Kind::ProbeResp, Some(s)) if ap.ssid.is_none() => {
                ap.ssid = Some(s);
                ap.revealed = ap.beacons > 0; // beacon hid it, the response didn't
            }
            _ => {}
        }
        if f.kind == Kind::Beacon {
            ap.beacons += 1;
        }
        // An AP isn't a client.
        self.clients.remove(&bssid);
    }

    fn client(&mut self, mac: Mac, dbm: Option<i8>, now: Instant) -> &mut Client {
        let c = self.clients.entry(mac).or_insert_with(|| Client {
            mac,
            bssid: None,
            dbm: None,
            frames: 0,
            probed: BTreeSet::new(),
            probes: 0,
            last_seen: now,
        });
        c.frames += 1;
        c.dbm = dbm.or(c.dbm);
        c.last_seen = now;
        c
    }

    /// Frames per second over the last few seconds.
    pub fn rate(&self) -> f32 {
        match (self.samples.front(), self.samples.back()) {
            (Some((t0, n0)), Some((t1, _))) if t1 > t0 => {
                (self.counters.total - n0) as f32 / t1.duration_since(*t0).as_secs_f32().max(1.0)
            }
            _ => 0.0,
        }
    }
}

// ------------------------------------------------------------------ session

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Waiting for the helper (and the password prompt).
    Starting,
    Capturing,
    Ended(String),
}

#[derive(Clone, Debug)]
pub struct InjectResult {
    pub sent: u32,
    pub responses: u32,
    pub aps: u32,
}

pub struct Recording {
    pub path: PathBuf,
    file: BufWriter<File>,
    pub frames: u64,
    pub bytes: u64,
}

pub struct Shared {
    pub state: State,
    pub stats: Stats,
    pub freq: Option<u32>,
    pub hopping: bool,
    pub inject: Option<Result<InjectResult, String>>,
    pub injecting: bool,
    /// Latest problem the helper reported (e.g. a channel it couldn't use).
    pub warning: Option<String>,
    pub recording: Option<Recording>,
    pub started: Instant,
}

pub struct Session {
    stdin: Option<ChildStdin>,
    shared: Arc<Mutex<Shared>>,
}

impl Session {
    /// Start capturing on a monitor-mode interface. Returns at once; the
    /// password prompt (if any) and the capture run in the background.
    pub fn start(ifname: &str) -> io::Result<Self> {
        let mut cmd = if has_capture_caps() {
            Command::new(std::env::current_exe()?)
        } else {
            let mut c = Command::new("pkexec");
            c.arg(crate::setup::pkexec_program()?);
            c
        };
        let mut child = cmd
            .args(["--helper", "monitor-session", ifname])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let shared = Arc::new(Mutex::new(Shared {
            state: State::Starting,
            stats: Stats::default(),
            freq: None,
            hopping: false,
            inject: None,
            injecting: false,
            warning: None,
            recording: None,
            started: Instant::now(),
        }));
        let stdout = child.stdout.take().expect("piped");
        let stderr = child.stderr.take().expect("piped");
        let stdin = child.stdin.take();

        let s = shared.clone();
        thread::Builder::new()
            .name("capture-frames".into())
            .spawn(move || read_frames(stdout, s))?;
        let s = shared.clone();
        thread::Builder::new()
            .name("capture-status".into())
            .spawn(move || {
                let last_error = read_status(stderr, &s);
                // Status ends when the helper exits; collect its exit code.
                let code = child.wait().ok().and_then(|st| st.code());
                let reason = match (code, last_error) {
                    (Some(126), _) => "Cancelled: the password prompt was dismissed".to_string(),
                    (_, Some(e)) => e,
                    (Some(127), None) => "Not authorised to capture".to_string(),
                    (Some(0), None) => "Stopped".to_string(),
                    (code, None) => format!("Capture ended (exit code {code:?})"),
                };
                let mut g = lock(&s);
                if let Some(mut rec) = g.recording.take() {
                    let _ = rec.file.flush();
                }
                g.state = State::Ended(reason);
            })?;

        Ok(Self { stdin, shared })
    }

    pub fn shared(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    pub fn send(&mut self, cmd: &Cmd) {
        if let Some(stdin) = &mut self.stdin
            && (stdin.write_all(cmd.to_line().as_bytes()).is_err() || stdin.flush().is_err())
        {
            self.stdin = None;
        }
        if *cmd == Cmd::Inject {
            let mut g = self.shared();
            g.injecting = true;
            g.inject = None;
        }
    }

    pub fn is_live(&self) -> bool {
        !matches!(self.shared().state, State::Ended(_))
    }

    /// Start writing frames to a new pcap file under ~/alfa-captures.
    pub fn start_recording(&self) -> io::Result<PathBuf> {
        let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME not set"))?;
        let dir = PathBuf::from(home).join("alfa-captures");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("capture-{}.pcap", file_stamp(SystemTime::now())));
        let mut file = BufWriter::new(File::create(&path)?);
        file.write_all(&frames::pcap_global_header())?;
        self.shared().recording = Some(Recording {
            path: path.clone(),
            file,
            frames: 0,
            bytes: 24,
        });
        Ok(path)
    }

    pub fn stop_recording(&self) -> Option<PathBuf> {
        let mut rec = self.shared().recording.take()?;
        let _ = rec.file.flush();
        Some(rec.path)
    }
}

#[cfg(test)]
impl Session {
    /// A capturing session with given stats and no helper process.
    pub fn fake(stats: Stats) -> Self {
        Self {
            stdin: None,
            shared: Arc::new(Mutex::new(Shared {
                state: State::Capturing,
                stats,
                freq: Some(2437),
                hopping: true,
                inject: Some(Ok(InjectResult {
                    sent: 5,
                    responses: 3,
                    aps: 2,
                })),
                injecting: false,
                warning: Some("Channel 14 isn't allowed here".into()),
                recording: None,
                started: Instant::now(),
            })),
        }
    }
}

impl Drop for Session {
    /// Closing stdin tells the helper to stop (it may be running as root,
    /// so it can't simply be killed from here).
    fn drop(&mut self) {
        self.stdin = None;
        if let Some(rec) = &mut lock(&self.shared).recording {
            let _ = rec.file.flush();
        }
    }
}

fn lock(m: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn read_frames(mut stdout: impl Read, shared: Arc<Mutex<Shared>>) {
    let mut stream = PcapStream::default();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match stdout.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let records = match stream.push(&buf[..n]) {
            Ok(r) => r,
            Err(e) => {
                lock(&shared).warning = Some(e);
                return;
            }
        };
        let now = Instant::now();
        let mut g = lock(&shared);
        for r in &records {
            if let Some(rec) = &mut g.recording {
                if rec.file.write_all(&r.raw).is_ok() {
                    rec.frames += 1;
                    rec.bytes += r.raw.len() as u64;
                } else {
                    g.warning = Some("Writing the capture file failed; recording stopped".into());
                    g.recording = None;
                }
            }
            g.stats.record(r.packet(), now);
        }
    }
}

/// Handle the helper's status lines; returns its last error, if any.
fn read_status(stderr: impl Read, shared: &Mutex<Shared>) -> Option<String> {
    let mut last_error = None;
    for line in BufReader::new(stderr).lines() {
        let Ok(line) = line else { break };
        let mut g = lock(shared);
        let (word, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match word {
            "ready" => {
                g.state = State::Capturing;
                g.started = Instant::now();
            }
            "channel" => g.freq = rest.parse().ok(),
            "hopping" => g.hopping = rest == "on",
            "inject" => {
                let n: Vec<u32> = rest.split(' ').filter_map(|x| x.parse().ok()).collect();
                if let [sent, responses, aps] = n[..] {
                    g.inject = Some(Ok(InjectResult {
                        sent,
                        responses,
                        aps,
                    }));
                }
                g.injecting = false;
            }
            "inject-error" => {
                g.inject = Some(Err(rest.to_string()));
                g.injecting = false;
            }
            "error" => {
                // Before "ready" it's fatal; afterwards just a warning.
                if g.state == State::Starting {
                    last_error = Some(capitalise(rest));
                } else {
                    g.warning = Some(capitalise(rest));
                }
            }
            // pkexec's own messages, e.g. "Error executing command as another user"
            _ if !line.trim().is_empty() => last_error = Some(line.trim().to_string()),
            _ => {}
        }
    }
    last_error
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| {
        f.to_uppercase().collect::<String>() + c.as_str()
    })
}

/// Can we capture without a password (root, or setcap on the binary)?
pub fn has_capture_caps() -> bool {
    let caps = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            let hex = s
                .lines()
                .find_map(|l| l.strip_prefix("CapEff:"))?
                .trim()
                .to_string();
            u64::from_str_radix(&hex, 16).ok()
        })
        .unwrap_or(0);
    let need = (1 << CAP_NET_ADMIN) | (1 << CAP_NET_RAW);
    caps & need == need
}

/// Local time as YYYYMMDD-HHMMSS for file names.
pub fn file_stamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    // SAFETY: tm is plain data; localtime_r only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return secs.to_string();
    }
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::BROADCAST;
    use crate::frames::tests::{beacon_body, data, mgmt, radiotap};

    const AP: Mac = [0x02, 0, 0, 0, 0, 1];
    const STA: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const PHONE: Mac = [0xda, 0xa1, 0x19, 0, 0, 7]; // locally administered

    fn pkt(freq: u16, dbm: i8, frame: Vec<u8>) -> Vec<u8> {
        let mut p = radiotap(freq, dbm, true);
        p.extend(frame);
        p.extend_from_slice(&[0, 0, 0, 0]); // FCS
        p
    }

    fn probe_req(sta: Mac, ssid: &[u8]) -> Vec<u8> {
        let mut ies = vec![0, ssid.len() as u8];
        ies.extend_from_slice(ssid);
        mgmt(4, BROADCAST, sta, BROADCAST, &ies)
    }

    #[test]
    fn builds_aps_clients_and_probes() {
        let now = Instant::now();
        let mut s = Stats::default();
        s.record(
            &pkt(2437, -50, mgmt(8, BROADCAST, AP, AP, &beacon_body(b"home"))),
            now,
        );
        s.record(&pkt(2437, -62, data(true, false, AP, STA, BROADCAST)), now);
        s.record(&pkt(2437, -70, probe_req(PHONE, b"cafe-wifi")), now);
        s.record(&pkt(2437, -70, probe_req(PHONE, b"")), now); // wildcard

        assert_eq!(s.counters.total, 4);
        assert_eq!(
            (s.counters.beacons, s.counters.data, s.counters.probe_req),
            (1, 1, 2)
        );
        assert_eq!(s.per_channel.get(&6), Some(&4));

        let ap = &s.aps[&AP];
        assert_eq!(ap.ssid.as_deref(), Some("home"));
        assert_eq!(ap.channel, Some(6));
        assert_eq!(ap.security, "WEP"); // privacy bit, no RSN in this test beacon
        assert_eq!((ap.beacons, ap.data, ap.dbm), (1, 1, Some(-50)));

        let sta = &s.clients[&STA];
        assert_eq!(sta.bssid, Some(AP));
        assert_eq!(sta.dbm, Some(-62));

        let phone = &s.clients[&PHONE];
        assert_eq!(phone.probes, 2);
        assert_eq!(phone.probed.iter().collect::<Vec<_>>(), vec!["cafe-wifi"]);
        assert!(frames::is_local(&phone.mac));
    }

    #[test]
    fn reveals_hidden_network_names() {
        let now = Instant::now();
        let mut s = Stats::default();
        s.record(
            &pkt(2412, -50, mgmt(8, BROADCAST, AP, AP, &beacon_body(&[0; 6]))),
            now,
        );
        assert_eq!(s.aps[&AP].ssid, None);

        // A client associating names the network.
        let mut assoc = vec![0x31, 0x04, 0x0a, 0x00]; // capability, listen interval
        assoc.extend_from_slice(&[0, 6]);
        assoc.extend_from_slice(b"secret");
        s.record(&pkt(2412, -60, mgmt(0, AP, STA, AP, &assoc)), now);
        let ap = &s.aps[&AP];
        assert_eq!(ap.ssid.as_deref(), Some("secret"));
        assert!(ap.revealed);
        assert_eq!(s.clients[&STA].bssid, Some(AP));

        // The next (hidden) beacon doesn't erase what we learned.
        s.record(
            &pkt(2412, -50, mgmt(8, BROADCAST, AP, AP, &beacon_body(&[0; 6]))),
            now,
        );
        assert_eq!(s.aps[&AP].ssid.as_deref(), Some("secret"));
    }

    #[test]
    fn counts_deauths_and_bad_frames() {
        let now = Instant::now();
        let mut s = Stats::default();
        s.record(
            &pkt(2412, -50, mgmt(8, BROADCAST, AP, AP, &beacon_body(b"x"))),
            now,
        );
        for _ in 0..3 {
            s.record(&pkt(2412, -50, mgmt(12, STA, AP, AP, &[7, 0])), now);
        }
        assert_eq!(s.counters.kicks, 3);
        assert_eq!(s.aps[&AP].kicks, 3);

        let mut corrupt = radiotap(2412, -50, true);
        corrupt[8] |= 0x40; // bad FCS flag
        corrupt.extend(mgmt(8, BROADCAST, AP, AP, &beacon_body(b"x")));
        s.record(&corrupt, now);
        s.record(&[1, 2, 3], now);
        assert_eq!(s.counters.bad, 2);
    }

    #[test]
    fn file_stamp_looks_like_a_date() {
        let s = file_stamp(SystemTime::now());
        assert_eq!(s.len(), 15);
        assert_eq!(&s[8..9], "-");
        assert!(s.starts_with("20"));
    }
}

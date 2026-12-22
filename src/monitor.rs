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
use crate::ids::{ApInfo, Detector};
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

/// Frames kept for the frame viewer (a few MB at most).
pub const FRAME_LOG: usize = 3000;
/// Bounds, so floods of made-up addresses can't grow memory without limit.
const MAX_APS: usize = 2000;
const MAX_CLIENTS: usize = 4000;
const MAX_ROAMS: usize = 500;

/// A captured frame, as received (radiotap + 802.11).
#[derive(Debug)]
pub struct Captured {
    /// 1 for the first frame of the session.
    pub n: u64,
    pub at: SystemTime,
    pub pkt: Vec<u8>,
}

/// A device moving from one access point to another.
#[derive(Clone, Debug)]
pub struct Roam {
    pub at: SystemTime,
    pub client: Mac,
    pub from: Mac,
    pub to: Mac,
    pub from_ssid: Option<String>,
    pub to_ssid: Option<String>,
    pub from_ch: Option<u32>,
    pub to_ch: Option<u32>,
    pub dbm: Option<i8>,
}

impl Roam {
    /// Same network name: a roam; otherwise it switched networks.
    pub fn same_network(&self) -> bool {
        self.from_ssid.is_some() && self.from_ssid == self.to_ssid
    }
}

/// How long the radio listened on each channel (for airtime percentages).
#[derive(Clone, Debug, Default)]
pub struct Listen {
    per: BTreeMap<u32, Duration>,
    current: Option<(u32, Instant)>,
}

impl Listen {
    /// The radio is now on `channel` (None: stopped).
    pub fn tuned(&mut self, channel: Option<u32>, now: Instant) {
        if let Some((c, since)) = self.current.take() {
            *self.per.entry(c).or_default() += now.saturating_duration_since(since);
        }
        self.current = channel.map(|c| (c, now));
    }

    pub fn time_on(&self, channel: u32, now: Instant) -> Duration {
        let open = match self.current {
            Some((c, since)) if c == channel => now.saturating_duration_since(since),
            _ => Duration::ZERO,
        };
        self.per.get(&channel).copied().unwrap_or_default() + open
    }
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
    /// Times it moved between access points.
    pub roams: u32,
    pub last_seen: Instant,
}

#[derive(Default)]
pub struct Stats {
    pub counters: Counters,
    /// Frames seen per channel number.
    pub per_channel: BTreeMap<u32, u64>,
    pub aps: HashMap<Mac, MonAp>,
    pub clients: HashMap<Mac, Client>,
    /// The latest frames, oldest first.
    pub frames: VecDeque<Arc<Captured>>,
    /// Microseconds of air time of decoded frames, per channel.
    pub airtime_us: BTreeMap<u32, u64>,
    pub listen: Listen,
    pub roams: VecDeque<Roam>,
    pub ids: Detector,
    /// (when, total) once a second, for the frames/s rate.
    samples: VecDeque<(Instant, u64)>,
}

impl Stats {
    /// Account for one captured packet (radiotap + 802.11).
    pub fn record(&mut self, pkt: &[u8], now: Instant) {
        self.record_at(pkt, now, SystemTime::now());
    }

    /// The same, with the time the helper captured it.
    pub fn record_at(&mut self, pkt: &[u8], now: Instant, at: SystemTime) {
        self.counters.total += 1;
        if self.frames.len() >= FRAME_LOG {
            self.frames.pop_front();
        }
        self.frames.push_back(Arc::new(Captured {
            n: self.counters.total,
            at,
            pkt: pkt[..pkt.len().min(2400)].to_vec(),
        }));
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
            // Air time, checksum included (on the air even when not captured).
            let len = (pkt.len() - rt.len) + if rt.has_fcs { 0 } else { 4 };
            *self.airtime_us.entry(ch).or_default() +=
                u64::from(frames::airtime_us(len, rt.rate, rt.short_preamble));
        }
        self.ids.tick(now);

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
                if let (Some(sta), Some(bssid)) =
                    (f.addr2.filter(|m| !frames::is_group(m)), f.addr3)
                {
                    // A reassociation names the access point it comes from.
                    let from = (f.kind == Kind::ReassocReq)
                        .then(|| f.body.get(4..10))
                        .flatten()
                        .and_then(|b| <Mac>::try_from(b).ok());
                    self.associate(sta, bssid, from, rt.dbm, now);
                }
            }
            Kind::Auth => {
                let ssid = f
                    .addr3
                    .and_then(|b| self.aps.get(&b))
                    .and_then(|a| a.ssid.clone());
                self.ids.on_auth(&f, ssid, channel, now);
            }
            Kind::Deauth | Kind::Disassoc => {
                if let Some(ap) = f.addr3.and_then(|b| self.aps.get_mut(&b)) {
                    ap.kicks += 1;
                }
                let ssid = f
                    .addr3
                    .and_then(|b| self.aps.get(&b))
                    .and_then(|a| a.ssid.clone());
                self.ids.on_kick(&f, ssid, channel, now);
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
                        if f.to_ds != f.from_ds {
                            self.associate(sta, bssid, None, dbm, now);
                        } else {
                            self.client(sta, dbm, now).bssid = Some(bssid);
                        }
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
        let first_time = !self.aps.contains_key(&bssid);
        if first_time && self.aps.len() >= MAX_APS {
            // Make room: the access point heard least recently goes.
            if let Some(old) = self
                .aps
                .values()
                .min_by_key(|a| a.last_seen)
                .map(|a| a.bssid)
            {
                self.aps.remove(&old);
            }
        }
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
        let info = ApInfo {
            bssid,
            ssid: ap.ssid.clone(),
            channel: ap.channel,
            sec_level: ap.sec_level,
            security: ap.security.clone(),
        };
        // An AP isn't a client.
        self.clients.remove(&bssid);

        let same_name: Vec<ApInfo> = match &info.ssid {
            Some(s) => self
                .aps
                .values()
                .filter(|a| a.ssid.as_ref() == Some(s))
                .map(|a| ApInfo {
                    bssid: a.bssid,
                    ssid: a.ssid.clone(),
                    channel: a.channel,
                    sec_level: a.sec_level,
                    security: a.security.clone(),
                })
                .collect(),
            None => Vec::new(),
        };
        self.ids.on_ap(&info, first_time, &same_name, now);
    }

    /// A device talks to `bssid` (or reassociates there from `from`):
    /// note a roam when it moved between two real access points.
    fn associate(
        &mut self,
        sta: Mac,
        bssid: Mac,
        from: Option<Mac>,
        dbm: Option<i8>,
        now: Instant,
    ) {
        let prev = from.or_else(|| self.clients.get(&sta).and_then(|c| c.bssid));
        let beaconing = |m: &Mac| self.aps.get(m).filter(|a| a.beacons > 0);
        if let Some(prev) = prev
            && prev != bssid
            && let (Some(a), Some(b)) = (beaconing(&prev), beaconing(&bssid))
        {
            let roam = Roam {
                at: SystemTime::now(),
                client: sta,
                from: prev,
                to: bssid,
                from_ssid: a.ssid.clone(),
                to_ssid: b.ssid.clone(),
                from_ch: a.channel,
                to_ch: b.channel,
                dbm,
            };
            if self.roams.len() >= MAX_ROAMS {
                self.roams.pop_front();
            }
            self.roams.push_back(roam);
            self.client(sta, dbm, now).roams += 1;
        }
        self.client(sta, dbm, now).bssid = Some(bssid);
    }

    fn client(&mut self, mac: Mac, dbm: Option<i8>, now: Instant) -> &mut Client {
        if !self.clients.contains_key(&mac)
            && self.clients.len() >= MAX_CLIENTS
            && let Some(old) = self
                .clients
                .values()
                .min_by_key(|c| c.last_seen)
                .map(|c| c.mac)
        {
            self.clients.remove(&old);
        }
        let c = self.clients.entry(mac).or_insert_with(|| Client {
            mac,
            bssid: None,
            dbm: None,
            frames: 0,
            probed: BTreeSet::new(),
            probes: 0,
            roams: 0,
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
                g.stats.listen.tuned(None, Instant::now());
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

    /// Attack findings raised since the last call (for the Alerts log).
    pub fn take_alerts(&self) -> Vec<String> {
        self.shared().stats.ids.take_fresh()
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

impl Session {
    /// A capturing session with given stats and no helper process (tests and
    /// `--demo capture`).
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

/// Made-up capture for `--demo capture`: networks, devices, a roaming phone,
/// a disconnect flood and an evil twin, all fed through the real decoder.
pub fn demo_stats() -> Stats {
    use frames::BROADCAST;
    use frames::synth::{auth_body, beacon_body_sec, data, mgmt, radiotap_rate};
    let now = Instant::now();
    let mut s = Stats::default();
    let rec = |s: &mut Stats, freq: u16, dbm: i8, rate: u8, f: Vec<u8>| {
        s.record(&[radiotap_rate(freq, dbm, rate), f].concat(), now);
    };
    let home1: Mac = [0x02, 0x1c, 0x2d, 0x00, 0x00, 0x01];
    let home2: Mac = [0x02, 0x1c, 0x2d, 0x00, 0x00, 0x02];
    let office: Mac = [0x02, 0x3a, 0x4b, 0x00, 0x00, 0x10];
    let cafe: Mac = [0x02, 0x5e, 0x6f, 0x00, 0x00, 0x20];
    let twin: Mac = [0x0a, 0x99, 0x88, 0x77, 0x66, 0x55];
    let phone: Mac = [0x5e, 0x10, 0x20, 0x30, 0x40, 0x50];
    let laptop: Mac = [0x3c, 0x11, 0x22, 0x33, 0x44, 0x55];
    let tablet: Mac = [0x6a, 0x21, 0x43, 0x65, 0x87, 0x09];
    let aps = [
        (home1, b"Home".as_slice(), 1u8, true, 2412u16, -48i8),
        (home2, b"Home", 11, true, 2462, -63),
        (office, b"Office", 6, true, 2437, -57),
        (cafe, b"Cafe Guest", 6, false, 2437, -71),
        (twin, b"Office", 11, false, 2462, -52),
    ];
    for _ in 0..6 {
        for (b, ssid, ch, wpa2, freq, dbm) in aps {
            rec(
                &mut s,
                freq,
                dbm,
                2,
                mgmt(8, BROADCAST, b, b, &beacon_body_sec(ssid, ch, wpa2)),
            );
        }
    }
    // Devices looking for networks.
    for (dev, name) in [
        (tablet, b"Home".as_slice()),
        (phone, b""),
        (laptop, b"Office"),
        (tablet, b"Airport Wi-Fi"),
    ] {
        let mut body = vec![0, name.len() as u8];
        body.extend_from_slice(name);
        rec(
            &mut s,
            2437,
            -66,
            2,
            mgmt(4, BROADCAST, dev, BROADCAST, &body),
        );
    }
    // The phone uses the first Home node, then roams to the second.
    for _ in 0..4 {
        rec(
            &mut s,
            2412,
            -55,
            108,
            data(true, false, home1, phone, home1),
        );
        rec(
            &mut s,
            2412,
            -49,
            108,
            data(false, true, phone, home1, home1),
        );
        rec(
            &mut s,
            2412,
            -55,
            24,
            vec![
                0xd4, 0, 0, 0, home1[0], home1[1], home1[2], home1[3], home1[4], home1[5],
            ],
        );
    }
    rec(
        &mut s,
        2462,
        -64,
        108,
        data(true, false, home2, phone, home2),
    );
    // The laptop on Office: joining, a key handshake, then knocked off.
    rec(
        &mut s,
        2437,
        -60,
        2,
        mgmt(11, office, laptop, office, &auth_body(0, 1, 0)),
    );
    let mut eapol = vec![0x08, 0x02, 0, 0];
    eapol.extend_from_slice(&laptop);
    eapol.extend_from_slice(&office);
    eapol.extend_from_slice(&office);
    eapol.extend_from_slice(&[0, 0, 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e, 2, 3, 0, 0x5f]);
    rec(&mut s, 2437, -58, 48, eapol);
    for _ in 0..12 {
        rec(
            &mut s,
            2437,
            -58,
            108,
            data(true, false, office, laptop, office),
        );
    }
    for _ in 0..32 {
        rec(
            &mut s,
            2437,
            -45,
            2,
            mgmt(12, laptop, office, office, &7u16.to_le_bytes()),
        );
    }
    // A little control traffic.
    for _ in 0..6 {
        let mut rts = vec![0xb4, 0, 0, 1];
        rts.extend_from_slice(&office);
        rts.extend_from_slice(&laptop);
        rec(&mut s, 2437, -60, 12, rts);
    }
    // Listening time and air time, as if the card had hopped for a while.
    let t0 = now - Duration::from_secs(60);
    for (i, ch) in [1u32, 6, 11, 1, 6, 11].iter().enumerate() {
        s.listen
            .tuned(Some(*ch), t0 + Duration::from_secs(i as u64 * 10));
    }
    s.listen.tuned(Some(6), now - Duration::from_secs(1));
    for (ch, us) in [(1u32, 4_200_000u64), (6, 9_800_000), (11, 1_900_000)] {
        *s.airtime_us.entry(ch).or_default() += us;
    }
    s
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
            g.stats.record_at(r.packet(), now, r.time());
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
            "channel" => {
                g.freq = rest.parse().ok();
                let ch = g.freq.and_then(channel_from_freq);
                g.stats.listen.tuned(ch, Instant::now());
            }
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
    fn roaming_airtime_and_frame_log() {
        use crate::frames::BROADCAST;
        use crate::frames::synth::{beacon_body_sec, radiotap_rate};
        let t = Instant::now();
        let mut s = Stats::default();
        let (a1, a2) = ([2, 0, 0, 0, 0, 0xa1], [2, 0, 0, 0, 0, 0xa2]);
        let phone = [0x5e, 1, 2, 3, 4, 5];
        for (ap, ch, freq) in [(a1, 1, 2412), (a2, 11, 2462)] {
            let b = mgmt(8, BROADCAST, ap, ap, &beacon_body_sec(b"Home", ch, true));
            s.record(&[radiotap_rate(freq, -50, 2), b].concat(), t);
        }
        // The phone talks to one access point, then the other: a roam.
        s.record(&pkt(2412, -60, data(true, false, a1, phone, a1)), t);
        s.record(&pkt(2412, -60, data(false, true, phone, a1, a1)), t);
        assert!(s.roams.is_empty());
        s.record(&pkt(2462, -62, data(true, false, a2, phone, a2)), t);
        assert_eq!(s.roams.len(), 1);
        let r = &s.roams[0];
        assert_eq!(
            (r.from, r.to, r.from_ch, r.to_ch),
            (a1, a2, Some(1), Some(11))
        );
        assert!(r.same_network());
        // A reassociation names the access point it leaves.
        let mut body = vec![0x11, 0x04, 10, 0];
        body.extend_from_slice(&a2);
        body.extend_from_slice(&[0, 4]);
        body.extend_from_slice(b"Home");
        s.record(&pkt(2412, -58, mgmt(2, a1, phone, a1, &body)), t);
        assert_eq!(s.roams.len(), 2);
        assert_eq!((s.roams[1].from, s.roams[1].to), (a2, a1));
        assert_eq!(s.clients[&phone].roams, 2);

        // Air time: each beacon at 1 Mb/s is ~1 ms on its channel.
        assert!(s.airtime_us[&1] > 500 && s.airtime_us[&11] > 500);

        // The frame log keeps only the newest frames, numbered.
        for _ in 0..FRAME_LOG + 10 {
            s.record(&[0u8; 4], t);
        }
        assert_eq!(s.frames.len(), FRAME_LOG);
        assert_eq!(s.frames.back().unwrap().n, s.counters.total);
    }

    #[test]
    fn listening_time_per_channel() {
        let t = Instant::now();
        let mut l = Listen::default();
        l.tuned(Some(1), t);
        l.tuned(Some(6), t + Duration::from_secs(2));
        l.tuned(Some(1), t + Duration::from_secs(3));
        assert_eq!(
            l.time_on(6, t + Duration::from_secs(10)),
            Duration::from_secs(1)
        );
        // Still on 1: the open stretch counts too.
        assert_eq!(
            l.time_on(1, t + Duration::from_secs(5)),
            Duration::from_secs(4)
        );
        l.tuned(None, t + Duration::from_secs(5));
        assert_eq!(
            l.time_on(1, t + Duration::from_secs(99)),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn floods_of_addresses_stay_bounded() {
        use crate::frames::BROADCAST;
        let t = Instant::now();
        let mut s = Stats::default();
        for i in 0..(MAX_APS + 500) as u32 {
            let b = i.to_be_bytes();
            let ap = [2, 0, b[0], b[1], b[2], b[3]];
            s.record(
                &pkt(2437, -70, mgmt(8, BROADCAST, ap, ap, &beacon_body(b"x"))),
                t,
            );
            let sta = [6, 0, b[0], b[1], b[2], b[3]];
            s.record(&pkt(2437, -70, probe_req(sta, b"")), t);
        }
        assert!(s.aps.len() <= MAX_APS);
        assert!(s.clients.len() <= MAX_CLIENTS);
    }

    #[test]
    fn file_stamp_looks_like_a_date() {
        let s = file_stamp(SystemTime::now());
        assert_eq!(s.len(), 15);
        assert_eq!(&s[8..9], "-");
        assert!(s.starts_with("20"));
    }
}

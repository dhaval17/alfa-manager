//! The unprivileged half of the soft AP: starts the root helper, turns its
//! event lines into a device list (connected, attempting, past, blocked)
//! and sends it commands (internet on/off, disconnect, block).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::ap::format_mac;
use crate::frames::Mac;
use crate::netdev;
use crate::oui;
use crate::softap_helper::Cmd;

const LOG_LEN: usize = 200;
/// "Attempting" only lists devices heard from this recently.
const ATTEMPT_WINDOW: Duration = Duration::from_secs(600);

/// One parsed status line from the helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    Ready {
        bssid: Mac,
        gateway: String,
    },
    Internet(bool),
    Approval(bool),
    /// Associated and waiting for the user's approval.
    Pending {
        mac: Mac,
        dbm: Option<i8>,
    },
    Probe {
        mac: Mac,
        dbm: Option<i8>,
    },
    Auth {
        mac: Mac,
        dbm: Option<i8>,
    },
    Joined {
        mac: Mac,
        dbm: Option<i8>,
    },
    Refused {
        mac: Mac,
        dbm: Option<i8>,
        why: String,
    },
    Left {
        mac: Mac,
        why: String,
    },
    Sta {
        mac: Mac,
        dbm: Option<i8>,
        rx: u64,
        tx: u64,
    },
    Lease {
        mac: Mac,
        ip: String,
        host: Option<String>,
    },
    /// The website log is on or off (confirmed by the helper).
    Sites(bool),
    /// Activity for one device and site name since the last report.
    Site {
        mac: Mac,
        via: u8,
        requests: u32,
        up: u64,
        down: u64,
        domain: String,
    },
    Warn(String),
    Error(String),
}

pub fn parse_line(line: &str) -> Option<Line> {
    let mut t = line.split_whitespace();
    let word = t.next()?;
    let rest_after = |n: usize| {
        line.split_whitespace()
            .skip(n)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mac = |s: Option<&str>| s.and_then(netdev::parse_mac);
    let dbm = |s: Option<&str>| s.and_then(|d| d.parse::<i8>().ok());
    Some(match word {
        "ready" => Line::Ready {
            bssid: mac(t.next())?,
            gateway: t.next()?.to_string(),
        },
        "internet" => Line::Internet(t.next()? == "on"),
        "approval" => Line::Approval(t.next()? == "on"),
        "pending" => Line::Pending {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
        },
        "probe" => Line::Probe {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
        },
        "auth" => Line::Auth {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
        },
        "joined" => Line::Joined {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
        },
        "refused" => Line::Refused {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
            why: rest_after(3),
        },
        "left" => Line::Left {
            mac: mac(t.next())?,
            why: rest_after(2),
        },
        "sta" => Line::Sta {
            mac: mac(t.next())?,
            dbm: dbm(t.next()),
            rx: t.next()?.parse().ok()?,
            tx: t.next()?.parse().ok()?,
        },
        "lease" => Line::Lease {
            mac: mac(t.next())?,
            ip: t.next()?.to_string(),
            host: t.next().map(str::to_string),
        },
        "sites" => Line::Sites(t.next()? == "on"),
        "site" => Line::Site {
            mac: mac(t.next())?,
            via: crate::sites::parse_via(t.next()?)?,
            requests: t.next()?.parse().ok()?,
            up: t.next()?.parse().ok()?,
            down: t.next()?.parse().ok()?,
            domain: crate::sites::clean_domain(t.next()?.as_bytes())?,
        },
        "warn" => Line::Warn(rest_after(1)),
        "error" => Line::Error(rest_after(1)),
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevState {
    /// Asked for this network by name.
    Looking,
    /// Authenticated, associating.
    Joining,
    /// Associated, waiting for your approval (no traffic passes).
    Pending,
    Connected,
    Refused,
    Left,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub mac: Mac,
    pub state: DevState,
    pub first_seen: SystemTime,
    pub last_seen: Instant,
    pub connected_at: Option<SystemTime>,
    pub dbm: Option<i8>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    /// Totals over all its connections this session.
    pub up_bytes: u64,
    pub down_bytes: u64,
    session_up: u64,
    session_down: u64,
    pub connections: u32,
    pub attempts: u32,
    /// Why it was refused or left, most recently.
    pub note: Option<String>,
    pub ever_connected: bool,
    /// Started waiting for approval (this attempt).
    pub waiting_since: Option<Instant>,
    /// You approved it while it wasn't waiting: it gets in on its next try.
    pub preapproved: bool,
}

impl Device {
    fn new(mac: Mac, now: Instant) -> Self {
        Self {
            mac,
            state: DevState::Looking,
            first_seen: SystemTime::now(),
            last_seen: now,
            connected_at: None,
            dbm: None,
            ip: None,
            hostname: None,
            up_bytes: 0,
            down_bytes: 0,
            session_up: 0,
            session_down: 0,
            connections: 0,
            attempts: 0,
            note: None,
            ever_connected: false,
            waiting_since: None,
            preapproved: false,
        }
    }

    /// Best human name: DHCP hostname, else maker, else the MAC.
    pub fn name(&self) -> String {
        self.hostname
            .clone()
            .or_else(|| oui::vendor(&self.mac).map(|v| format!("{} device", oui::short(v))))
            .unwrap_or_else(|| format_mac(&self.mac))
    }
}

/// A website one device visited (by name): totals for this app session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    pub mac: Mac,
    pub domain: String,
    pub first: SystemTime,
    pub last: SystemTime,
    pub last_at: Instant,
    /// How it was seen (sites::VIA_* bits).
    pub via: u8,
    /// DNS lookups plus connections opened.
    pub requests: u32,
    pub up: u64,
    pub down: u64,
}

/// Switches for a soft AP run.
#[derive(Clone, Copy, Debug)]
pub struct StartOptions {
    /// Share this laptop's internet.
    pub internet: bool,
    /// Ask before letting each device in.
    pub approval: bool,
    /// Log the websites devices visit.
    pub sites: bool,
    /// Save a troubleshooting capture and log.
    pub debug: bool,
}

/// Enough for hours of browsing by a few devices; the oldest go first.
const MAX_SITES: usize = 20_000;

#[derive(Default)]
pub struct Tracker {
    pub devices: HashMap<Mac, Device>,
    pub blocked: HashSet<Mac>,
    pub log: VecDeque<(SystemTime, String)>,
    /// Website log, by device and name.
    pub sites: HashMap<(Mac, String), Site>,
}

impl Tracker {
    fn note(&mut self, msg: String) {
        self.log.push_front((SystemTime::now(), msg));
        self.log.truncate(LOG_LEN);
    }

    fn dev(&mut self, mac: Mac, now: Instant) -> &mut Device {
        let d = self
            .devices
            .entry(mac)
            .or_insert_with(|| Device::new(mac, now));
        d.last_seen = now;
        d
    }

    pub fn apply(&mut self, line: &Line, now: Instant) {
        match line {
            Line::Probe { mac, dbm } => {
                let new = !self.devices.contains_key(mac);
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                // Announce a new device, or one coming back after leaving / being refused.
                let back = matches!(d.state, DevState::Left | DevState::Refused);
                if back {
                    d.state = DevState::Looking;
                }
                if new || back {
                    let who = d.name();
                    self.note(format!("{who} is looking for this network"));
                }
            }
            Line::Auth { mac, dbm } => {
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                d.attempts += 1;
                if d.state != DevState::Connected {
                    d.state = DevState::Joining;
                }
            }
            Line::Pending { mac, dbm } => {
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                d.state = DevState::Pending;
                d.waiting_since = Some(now);
                d.attempts += 1;
                d.note = None;
                let who = d.name();
                self.note(format!("{who} wants to join: approve or deny it"));
            }
            Line::Joined { mac, dbm } => {
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                d.state = DevState::Connected;
                d.waiting_since = None;
                d.preapproved = false;
                d.connected_at = Some(SystemTime::now());
                d.connections += 1;
                d.ever_connected = true;
                d.note = None;
                let who = d.name();
                self.note(format!("{who} joined"));
            }
            Line::Refused { mac, dbm, why } => {
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                d.attempts += 1;
                d.state = DevState::Refused;
                d.note = Some(why.clone());
                let who = d.name();
                self.note(format!("{who} was refused ({why})"));
            }
            Line::Left { mac, why } => {
                let d = self.dev(*mac, now);
                let was = d.state;
                // Totals already include this session (added as it went).
                d.session_up = 0;
                d.session_down = 0;
                d.state = DevState::Left;
                d.connected_at = None;
                d.waiting_since = None;
                d.note = Some(why.clone());
                let who = d.name();
                if was == DevState::Connected {
                    self.note(format!("{who} left ({why})"));
                } else {
                    self.note(format!("{who} stopped trying ({why})"));
                }
            }
            Line::Sta { mac, dbm, rx, tx } => {
                let d = self.dev(*mac, now);
                d.dbm = dbm.or(d.dbm);
                // The helper counts per connection; keep running totals.
                d.up_bytes += rx.saturating_sub(d.session_up);
                d.down_bytes += tx.saturating_sub(d.session_down);
                d.session_up = *rx;
                d.session_down = *tx;
                if d.state != DevState::Connected {
                    d.state = DevState::Connected;
                }
            }
            Line::Lease { mac, ip, host } => {
                let d = self.dev(*mac, now);
                let fresh = d.ip.as_deref() != Some(ip.as_str());
                d.ip = Some(ip.clone());
                if host.is_some() {
                    d.hostname = host.clone();
                }
                let who = d.name();
                if fresh {
                    self.note(format!("{who} got address {ip}"));
                }
            }
            Line::Site {
                mac,
                via,
                requests,
                up,
                down,
                domain,
            } => {
                let key = (*mac, domain.clone());
                if !self.sites.contains_key(&key) && self.sites.len() >= MAX_SITES {
                    let oldest = self
                        .sites
                        .iter()
                        .min_by_key(|(_, s)| s.last_at)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.sites.remove(&k);
                    }
                }
                let wall = SystemTime::now();
                let s = self.sites.entry(key).or_insert_with(|| Site {
                    mac: *mac,
                    domain: domain.clone(),
                    first: wall,
                    last: wall,
                    last_at: now,
                    via: 0,
                    requests: 0,
                    up: 0,
                    down: 0,
                });
                s.via |= via;
                s.requests = s.requests.saturating_add(*requests);
                s.up += up;
                s.down += down;
                s.last = wall;
                s.last_at = now;
            }
            Line::Ready { .. }
            | Line::Internet(_)
            | Line::Approval(_)
            | Line::Sites(_)
            | Line::Warn(_)
            | Line::Error(_) => {}
        }
    }

    fn sorted(&self, pick: impl Fn(&Device) -> bool) -> Vec<Device> {
        let mut v: Vec<Device> = self.devices.values().filter(|d| pick(d)).cloned().collect();
        v.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
        v
    }

    pub fn connected(&self) -> Vec<Device> {
        self.sorted(|d| d.state == DevState::Connected)
    }

    /// Looking for the network, joining or refused, recently.
    /// Waiting for approval now, or gave up waiting recently (approving those
    /// lets them in on their next try).
    pub fn pending(&self) -> Vec<Device> {
        self.sorted(|d| {
            d.state == DevState::Pending
                || (d.state == DevState::Left
                    && d.last_seen.elapsed() < ATTEMPT_WINDOW
                    && matches!(
                        d.note.as_deref(),
                        Some("gave up waiting for approval" | "not approved in time")
                    ))
        })
    }

    pub fn attempting(&self) -> Vec<Device> {
        self.sorted(|d| {
            matches!(
                d.state,
                DevState::Looking | DevState::Joining | DevState::Refused
            ) && d.last_seen.elapsed() < ATTEMPT_WINDOW
        })
    }

    /// Connected earlier, gone now.
    pub fn past(&self) -> Vec<Device> {
        self.sorted(|d| d.ever_connected && d.state != DevState::Connected)
    }

    pub fn blocked_devices(&self) -> Vec<Device> {
        let mut v: Vec<Device> = self
            .blocked
            .iter()
            .map(|m| {
                self.devices
                    .get(m)
                    .cloned()
                    .unwrap_or_else(|| Device::new(*m, Instant::now()))
            })
            .collect();
        v.sort_by_key(|d| d.mac);
        v
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Starting,
    Running,
    Ended(String),
}

pub struct Shared {
    pub state: State,
    pub bssid: Option<Mac>,
    pub gateway: Option<String>,
    /// Confirmed by the helper.
    pub internet: Option<bool>,
    /// "Ask before letting devices in", as confirmed by the helper.
    pub approval: Option<bool>,
    /// Website log on, as confirmed by the helper.
    pub sites: Option<bool>,
    pub tracker: Tracker,
    pub warning: Option<String>,
    pub started: Instant,
    /// Troubleshooting capture and log, when enabled.
    pub debug_files: Option<(PathBuf, PathBuf)>,
}

pub struct SoftAp {
    stdin: Option<ChildStdin>,
    shared: Arc<Mutex<Shared>>,
    pub ssid: String,
    pub freq: u32,
}

impl SoftAp {
    /// Start broadcasting. Returns at once; the password prompt and the
    /// access point run in the background.
    /// `tracker` carries device history over from earlier runs this session.
    pub fn start(
        iface: &str,
        ssid: &str,
        freq: u32,
        opts: StartOptions,
        tracker: Tracker,
    ) -> std::io::Result<Self> {
        let StartOptions {
            internet,
            approval,
            sites,
            debug,
        } = opts;
        let debug_files = if debug { Some(debug_paths()?) } else { None };
        // Needs real root: dnsmasq binds the DHCP port and IP forwarding is
        // a root-owned setting, which file capabilities can't reach.
        // SAFETY: plain syscall.
        let mut cmd = if unsafe { libc::geteuid() } == 0 {
            Command::new(std::env::current_exe()?)
        } else {
            let mut c = Command::new("pkexec");
            c.arg(crate::setup::pkexec_program()?);
            c
        };
        let mut child = cmd
            .args([
                "--helper",
                "softap",
                iface,
                &freq.to_string(),
                if internet { "on" } else { "off" },
                if approval { "on" } else { "off" },
                ssid,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let shared = Arc::new(Mutex::new(Shared {
            state: State::Starting,
            bssid: None,
            gateway: None,
            internet: None,
            approval: None,
            sites: None,
            tracker,
            warning: None,
            started: Instant::now(),
            debug_files: debug_files.clone(),
        }));
        let stderr = child.stderr.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let stdin = child.stdin.take();

        // The helper always streams its troubleshooting capture; keep it only
        // when asked (the pipe must be drained either way).
        let mut pcap = match &debug_files {
            Some((p, _)) => Some(File::create(p)?),
            None => None,
        };
        let mut log = match &debug_files {
            Some((_, l)) => Some(File::create(l)?),
            None => None,
        };
        thread::Builder::new()
            .name("softap-trace".into())
            .spawn(move || {
                let mut stdout = stdout;
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = stdout.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if let Some(f) = &mut pcap {
                        let _ = f.write_all(&buf[..n]);
                        let _ = f.flush();
                    }
                }
            })?;
        let ssid_for_notice = ssid.to_string();
        let s = shared.clone();
        thread::Builder::new()
            .name("softap-status".into())
            .spawn(move || {
                let mut last_error = None;
                for raw in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Some(f) = &mut log {
                        let t = crate::monitor::file_stamp(SystemTime::now());
                        let _ = writeln!(f, "{t} {raw}");
                        let _ = f.flush();
                    }
                    let mut g = lock(&s);
                    match parse_line(&raw) {
                        Some(Line::Ready { bssid, gateway }) => {
                            g.state = State::Running;
                            g.bssid = Some(bssid);
                            g.gateway = Some(gateway);
                            g.started = Instant::now();
                        }
                        Some(Line::Internet(on)) => g.internet = Some(on),
                        Some(Line::Approval(on)) => g.approval = Some(on),
                        Some(Line::Sites(on)) => g.sites = Some(on),
                        Some(line @ Line::Pending { .. }) => {
                            g.tracker.apply(&line, Instant::now());
                            if let Line::Pending { mac, .. } = line {
                                let who = g.tracker.devices.get(&mac).map(Device::name);
                                crate::alerts::notify(&[format!(
                                    "{} wants to join \"{}\": open Alfa Manager to approve it",
                                    who.unwrap_or_else(|| format_mac(&mac)),
                                    ssid_for_notice
                                )]);
                            }
                        }
                        Some(Line::Warn(w)) => g.warning = Some(w),
                        Some(Line::Error(e)) => last_error = Some(e),
                        Some(line) => g.tracker.apply(&line, Instant::now()),
                        // pkexec's own messages
                        None if !raw.trim().is_empty() => last_error = Some(raw.trim().to_string()),
                        None => {}
                    }
                }
                let code = child.wait().ok().and_then(|st| st.code());
                let reason = match (code, last_error) {
                    (Some(126), _) => "Cancelled: the password prompt was dismissed".to_string(),
                    (_, Some(e)) => e,
                    (Some(127), None) => "Not authorised to start the soft AP".to_string(),
                    (Some(0), None) => "Stopped".to_string(),
                    (code, None) => format!("Soft AP ended (exit code {code:?})"),
                };
                let mut g = lock(&s);
                g.state = State::Ended(reason);
                g.internet = Some(false);
                // Everyone is gone with the network.
                let now = Instant::now();
                let connected: Vec<Mac> = g.tracker.connected().iter().map(|d| d.mac).collect();
                for mac in connected {
                    g.tracker.apply(
                        &Line::Left {
                            mac,
                            why: "access point stopped".into(),
                        },
                        now,
                    );
                }
            })?;
        let mut ap = Self {
            stdin,
            shared,
            ssid: ssid.to_string(),
            freq,
        };
        // Read by the helper once it's running (stdin is buffered).
        ap.send(&Cmd::Sites(sites));
        Ok(ap)
    }

    pub fn shared(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    pub fn is_live(&self) -> bool {
        !matches!(self.shared().state, State::Ended(_))
    }

    pub fn send(&mut self, cmd: &Cmd) {
        if let Some(stdin) = &mut self.stdin
            && (stdin.write_all(cmd.to_line().as_bytes()).is_err() || stdin.flush().is_err())
        {
            self.stdin = None;
        }
        let mut g = self.shared();
        match cmd {
            Cmd::Block(m) => {
                g.tracker.blocked.insert(*m);
            }
            Cmd::Unblock(m) => {
                g.tracker.blocked.remove(m);
            }
            Cmd::Approve(m) => {
                g.tracker.blocked.remove(m);
                if let Some(d) = g.tracker.devices.get_mut(m)
                    && d.state != DevState::Pending
                {
                    d.preapproved = true;
                }
            }
            // A device that already gave up has no connection to end, so the
            // helper won't report anything: take it off the list here.
            Cmd::Deny(m) => {
                if let Some(d) = g.tracker.devices.get_mut(m)
                    && d.state != DevState::Pending
                {
                    d.preapproved = false;
                    d.note = Some("denied".into());
                }
            }
            _ => {}
        }
    }
}

impl Drop for SoftAp {
    /// Closing stdin makes the (root) helper undo everything and exit.
    fn drop(&mut self) {
        self.stdin = None;
    }
}

/// ~/alfa-captures/softap-<time>.pcap and .log
fn debug_paths() -> std::io::Result<(PathBuf, PathBuf)> {
    let home = std::env::var_os("HOME").ok_or_else(|| std::io::Error::other("HOME not set"))?;
    let dir = PathBuf::from(home).join("alfa-captures");
    fs::create_dir_all(&dir)?;
    let stamp = crate::monitor::file_stamp(SystemTime::now());
    Ok((
        dir.join(format!("softap-{stamp}.pcap")),
        dir.join(format!("softap-{stamp}.log")),
    ))
}

fn lock(m: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl SoftAp {
    /// A running AP with the given tracker and no helper process (tests and
    /// `--demo`).
    pub fn fake(tracker: Tracker) -> Self {
        Self {
            stdin: None,
            shared: Arc::new(Mutex::new(Shared {
                state: State::Running,
                bssid: Some([0x00, 0xc0, 0xca, 1, 2, 3]),
                gateway: Some("10.84.42.1".into()),
                internet: Some(true),
                approval: Some(true),
                sites: Some(true),
                tracker,
                warning: None,
                started: Instant::now(),
                debug_files: None,
            })),
            ssid: "alfa-lab".into(),
            freq: 2437,
        }
    }
}

/// Made-up devices and websites for `--demo` (no real device or person).
pub fn demo_tracker() -> Tracker {
    let mut t = Tracker::default();
    let now = Instant::now();
    for l in [
        "probe 5e:10:20:30:40:50 -54",
        "joined 5e:10:20:30:40:50 -52 1",
        "lease 5e:10:20:30:40:50 10.84.42.57 Pixel-7",
        "sta 5e:10:20:30:40:50 -51 3400000 182000000",
        "joined 6a:21:43:65:87:09 -63 2",
        "lease 6a:21:43:65:87:09 10.84.42.61 iPhone",
        "sta 6a:21:43:65:87:09 -62 910000 24500000",
        "joined 3c:11:22:33:44:55 -70 3",
        "lease 3c:11:22:33:44:55 10.84.42.88 lab-laptop",
        "sta 3c:11:22:33:44:55 -70 120000 800000",
        "left 3c:11:22:33:44:55 timed out",
        "probe 0a:aa:aa:aa:aa:03 -77",
        "pending 0a:aa:aa:aa:aa:01 -58",
    ] {
        if let Some(line) = parse_line(l) {
            t.apply(&line, now);
        }
    }
    // (device, via, requests, up, down, name, minutes ago)
    let sites: [(&str, &str, u32, u64, u64, &str, u64); 16] = [
        (
            "5e:10:20:30:40:50",
            "q",
            14,
            2_100_000,
            151_000_000,
            "rr3.sn-ab5l6nrs.googlevideo.com",
            0,
        ),
        (
            "5e:10:20:30:40:50",
            "q",
            6,
            600_000,
            22_400_000,
            "rr1.sn-ab5l6nrz.googlevideo.com",
            2,
        ),
        (
            "5e:10:20:30:40:50",
            "dq",
            9,
            90_000,
            2_300_000,
            "i.ytimg.com",
            0,
        ),
        (
            "5e:10:20:30:40:50",
            "dq",
            4,
            60_000,
            900_000,
            "www.youtube.com",
            1,
        ),
        (
            "5e:10:20:30:40:50",
            "ds",
            3,
            12_000,
            41_000,
            "play.googleapis.com",
            6,
        ),
        (
            "5e:10:20:30:40:50",
            "ds",
            2,
            30_000,
            380_000,
            "www.gstatic.com",
            6,
        ),
        (
            "5e:10:20:30:40:50",
            "ds",
            5,
            210_000,
            1_200_000,
            "mmg.whatsapp.net",
            9,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            7,
            80_000,
            3_900_000,
            "en.wikipedia.org",
            0,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            12,
            40_000,
            6_800_000,
            "upload.wikimedia.org",
            0,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            3,
            20_000,
            160_000,
            "www.bbc.co.uk",
            4,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            2,
            10_000,
            90_000,
            "static.files.bbci.co.uk",
            4,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            6,
            150_000,
            4_100_000,
            "scontent.cdninstagram.com",
            12,
        ),
        (
            "6a:21:43:65:87:09",
            "ds",
            4,
            50_000,
            2_700_000,
            "scontent-ams2-1.xx.fbcdn.net",
            12,
        ),
        ("6a:21:43:65:87:09", "d", 3, 0, 0, "gateway.icloud.com", 15),
        ("6a:21:43:65:87:09", "h", 1, 900, 12_000, "neverssl.com", 18),
        (
            "3c:11:22:33:44:55",
            "ds",
            8,
            60_000,
            700_000,
            "archive.ubuntu.com",
            25,
        ),
    ];
    let wall = SystemTime::now();
    for (mac, via, req, up, down, name, ago) in sites {
        let l = format!("site {mac} {via} {req} {up} {down} {name}");
        let Some(line) = parse_line(&l) else { continue };
        let at = now
            .checked_sub(Duration::from_secs(ago * 60))
            .unwrap_or(now);
        t.apply(&line, at);
        if let Line::Site { mac, domain, .. } = line
            && let Some(s) = t.sites.get_mut(&(mac, domain))
        {
            s.last = wall - Duration::from_secs(ago * 60);
            s.first = s.last - Duration::from_secs(60 + ago * 30);
        }
    }
    t.note("Pixel-7 joined".into());
    t.note("iPhone got address 10.84.42.61".into());
    t
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const PHONE: Mac = [0x5e, 0x10, 0x20, 0x30, 0x40, 0x50];
    pub const OLD: Mac = [0x3c, 0x11, 0x22, 0x33, 0x44, 0x55];
    pub const STRANGER: Mac = [0x02, 0x99, 0x99, 0x99, 0x99, 0x99];

    pub fn sample() -> Tracker {
        let mut t = Tracker::default();
        let now = Instant::now();
        for l in [
            "probe 5e:10:20:30:40:50 -61",
            "auth 5e:10:20:30:40:50 -60",
            "joined 5e:10:20:30:40:50 -60 1",
            "lease 5e:10:20:30:40:50 10.84.42.57 Pixel-7",
            "sta 5e:10:20:30:40:50 -58 1200 34000",
            "joined 3c:11:22:33:44:55 -70 2",
            "sta 3c:11:22:33:44:55 -70 100 200",
            "left 3c:11:22:33:44:55 timed out",
            "refused 02:99:99:99:99:99 -80 blocked",
            "pending 0a:aa:aa:aa:aa:01 -50",
            "pending 0a:aa:aa:aa:aa:02 -66",
            "left 0a:aa:aa:aa:aa:02 gave up waiting for approval",
        ] {
            t.apply(&parse_line(l).unwrap(), now);
        }
        t.blocked.insert(STRANGER);
        t
    }

    #[test]
    fn parses_every_line_kind() {
        assert_eq!(
            parse_line("ready 00:c0:ca:01:02:03 10.84.42.1"),
            Some(Line::Ready {
                bssid: [0, 0xc0, 0xca, 1, 2, 3],
                gateway: "10.84.42.1".into()
            })
        );
        assert_eq!(parse_line("internet off"), Some(Line::Internet(false)));
        assert_eq!(
            parse_line("refused 02:99:99:99:99:99 - asked for a different network"),
            Some(Line::Refused {
                mac: STRANGER,
                dbm: None,
                why: "asked for a different network".into()
            })
        );
        assert_eq!(
            parse_line("lease 5e:10:20:30:40:50 10.84.42.57"),
            Some(Line::Lease {
                mac: PHONE,
                ip: "10.84.42.57".into(),
                host: None
            })
        );
        assert_eq!(
            parse_line("warn DHCP: oops"),
            Some(Line::Warn("DHCP: oops".into()))
        );
        assert_eq!(parse_line("Error executing command as another user"), None);
        assert_eq!(parse_line("sta 5e:10:20:30:40:50 -58 notanumber 1"), None);
    }

    #[test]
    fn sorts_devices_into_lists() {
        let t = sample();
        let c = t.connected();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name(), "Pixel-7");
        assert_eq!(c[0].ip.as_deref(), Some("10.84.42.57"));
        assert_eq!(
            (c[0].up_bytes, c[0].down_bytes, c[0].dbm),
            (1200, 34000, Some(-58))
        );

        let past = t.past();
        assert_eq!(past.len(), 1);
        assert_eq!(past[0].mac, OLD);
        assert_eq!(past[0].note.as_deref(), Some("timed out"));
        assert_eq!((past[0].up_bytes, past[0].down_bytes), (100, 200));

        let trying = t.attempting();
        assert_eq!(trying.len(), 1);
        assert_eq!(trying[0].mac, STRANGER);
        assert_eq!(t.blocked_devices().len(), 1);
        assert!(
            t.log
                .iter()
                .any(|(_, m)| m == "Pixel-7 got address 10.84.42.57")
        );
    }

    #[test]
    fn pending_devices_and_approvals() {
        let t = sample();
        let p = t.pending();
        assert_eq!(p.len(), 2, "waiting now + gave up recently");
        assert!(
            p.iter()
                .any(|d| d.state == DevState::Pending && d.waiting_since.is_some())
        );
        assert!(p.iter().any(|d| d.state == DevState::Left));
        assert!(
            t.attempting().iter().all(|d| d.state != DevState::Pending),
            "not double-listed"
        );
        assert!(
            t.log
                .iter()
                .any(|(_, m)| m.ends_with("wants to join: approve or deny it"))
        );

        // Approving the one that gave up pre-approves it; denying drops it.
        let mut ap = SoftAp::fake(sample());
        let gave_up = [0x0a, 0xaa, 0xaa, 0xaa, 0xaa, 0x02];
        ap.send(&Cmd::Approve(gave_up));
        assert!(ap.shared().tracker.devices[&gave_up].preapproved);
        ap.send(&Cmd::Deny(gave_up));
        assert_eq!(ap.shared().tracker.pending().len(), 1);

        // Approved while waiting: the helper reports it joined.
        let mut t = sample();
        t.apply(
            &parse_line("joined 0a:aa:aa:aa:aa:01 -50 3").unwrap(),
            Instant::now(),
        );
        assert!(
            t.pending()
                .iter()
                .all(|d| d.mac != [0x0a, 0xaa, 0xaa, 0xaa, 0xaa, 0x01])
        );
        assert_eq!(parse_line("approval on"), Some(Line::Approval(true)));
    }

    #[test]
    fn totals_survive_reconnects() {
        let mut t = Tracker::default();
        let now = Instant::now();
        for l in [
            "joined 5e:10:20:30:40:50 -60 1",
            "sta 5e:10:20:30:40:50 -60 100 1000",
            "sta 5e:10:20:30:40:50 -60 150 1500",
            "left 5e:10:20:30:40:50 left",
            "joined 5e:10:20:30:40:50 -60 1",
            "sta 5e:10:20:30:40:50 -60 10 20",
        ] {
            t.apply(&parse_line(l).unwrap(), now);
        }
        let d = &t.devices[&PHONE];
        assert_eq!((d.up_bytes, d.down_bytes, d.connections), (160, 1520, 2));
    }

    #[test]
    fn website_lines_add_up() {
        use crate::sites::{Report, Tally, VIA_DNS, VIA_QUIC};
        let mut t = Tracker::default();
        let now = Instant::now();
        let line = crate::softap_helper::site_line(&Report {
            mac: PHONE,
            domain: "rr1.googlevideo.com".into(),
            tally: Tally {
                via: VIA_DNS | VIA_QUIC,
                requests: 2,
                up: 100,
                down: 5000,
            },
        });
        for l in [
            line.as_str(),
            "site 5e:10:20:30:40:50 - 0 50 2500 rr1.googlevideo.com",
        ] {
            t.apply(&parse_line(l).expect(l), now);
        }
        let s = &t.sites[&(PHONE, "rr1.googlevideo.com".to_string())];
        assert_eq!(
            (s.via, s.requests, s.up, s.down),
            (VIA_DNS | VIA_QUIC, 2, 150, 7500)
        );
        assert_eq!(parse_line("sites off"), Some(Line::Sites(false)));
        for bad in [
            "site 5e:10:20:30:40:50 dq 2 100 5000",
            "site 5e:10:20:30:40:50 x 1 1 1 a.example.com",
            "site 5e:10:20:30:40:50 d 1 1 1 a;b.example.com",
            "site 5e:10:20:30:40:50 d 1 1 1 192.168.1.1",
            "site nope d 1 1 1 a.example.com",
            "site 5e:10:20:30:40:50 d -1 1 1 a.example.com",
        ] {
            assert_eq!(parse_line(bad), None, "{bad}");
        }

        // The table stays bounded: the longest-unseen names make room.
        for n in 0..MAX_SITES + 5 {
            let l = format!("site 5e:10:20:30:40:50 d 1 0 0 n{n}.example.com");
            t.apply(
                &parse_line(&l).unwrap(),
                now + Duration::from_millis(n as u64),
            );
        }
        assert_eq!(t.sites.len(), MAX_SITES);
        assert!(
            !t.sites
                .contains_key(&(PHONE, "rr1.googlevideo.com".to_string()))
        );
    }
}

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

#[derive(Default)]
pub struct Tracker {
    pub devices: HashMap<Mac, Device>,
    pub blocked: HashSet<Mac>,
    pub log: VecDeque<(SystemTime, String)>,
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
            Line::Ready { .. }
            | Line::Internet(_)
            | Line::Approval(_)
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
        internet: bool,
        approval: bool,
        tracker: Tracker,
        debug: bool,
    ) -> std::io::Result<Self> {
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
        Ok(Self {
            stdin,
            shared,
            ssid: ssid.to_string(),
            freq,
        })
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

#[cfg(test)]
impl SoftAp {
    /// A running AP with the given tracker and no helper process.
    pub fn fake(tracker: Tracker) -> Self {
        Self {
            stdin: None,
            shared: Arc::new(Mutex::new(Shared {
                state: State::Running,
                bssid: Some([0x00, 0xc0, 0xca, 1, 2, 3]),
                gateway: Some("10.84.42.1".into()),
                internet: Some(true),
                approval: Some(true),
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
}

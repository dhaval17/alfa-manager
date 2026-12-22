//! Background worker: keeps the interface list and AP list fresh and hands
//! snapshots to the UI, so netlink calls never block a frame.

use std::collections::HashMap;
use std::io;
use std::process::Command as Process;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::ap::AccessPoint;
use crate::card;
use crate::device::{self, InterfaceInfo};
use crate::nl80211::{IfType, Nl80211, RegDomain, WiphyCaps};
use crate::privileged::Action;

/// How often the kernel's scan cache is re-read (cheap, no radio activity).
const REFRESH: Duration = Duration::from_secs(1);

pub enum Command {
    SelectInterface(String),
    ScanNow,
    SetAutoScan(Option<Duration>),
    /// Change the card: mode, TX power, country, MAC, ad-hoc, rfkill.
    /// May show a password prompt.
    Card(Action),
    /// "Find this AP": scan often, on this channel (MHz) only if possible.
    Focus(Option<u32>),
}

/// Scan interval while finding an AP.
const FOCUS_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub text: String,
    pub level: Level,
    pub at: Instant,
}

impl Status {
    fn new(level: Level, text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            level,
            at: Instant::now(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub interfaces: Vec<InterfaceInfo>,
    pub selected: Option<String>,
    /// The card the user chose, while it's missing (unplugged / USB reset);
    /// `selected` is a stand-in until it comes back.
    pub waiting_for: Option<String>,
    pub aps: Vec<AccessPoint>,
    /// When the AP list was last read from the kernel.
    pub refreshed: Option<Instant>,
    /// Outcome of the most recent scan request.
    pub scan: Option<Status>,
    /// Outcome of the most recent card change (mode, TX power, MAC...).
    pub card: Option<Status>,
    /// Current regulatory domain (country rules).
    pub reg: Option<RegDomain>,
    /// A problem reading data (shown instead of the table when set).
    pub error: Option<String>,
}

impl Snapshot {
    pub fn selected_iface(&self) -> Option<&InterfaceInfo> {
        let name = self.selected.as_deref()?;
        self.interfaces.iter().find(|i| i.name == name)
    }
}

pub struct Handle {
    pub commands: Sender<Command>,
    pub snapshots: Receiver<Snapshot>,
}

/// Start the worker. `on_update` is called after every new snapshot (the UI
/// passes a repaint request here).
pub fn spawn(
    initial_iface: Option<String>,
    auto_scan: Option<Duration>,
    on_update: impl Fn() + Send + 'static,
) -> Handle {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (snap_tx, snap_rx) = mpsc::channel();
    thread::Builder::new()
        .name("scanner".into())
        .spawn(move || {
            Worker {
                nl: None,
                selected: initial_iface.clone(),
                wanted: initial_iface,
                auto_scan,
                scan_requested: true, // scan once right away
                last_scan: None,
                scan: None,
                pending_action: None,
                card_status: None,
                caps_by_phy: HashMap::new(),
                focus: None,
            }
            .run(cmd_rx, snap_tx, on_update)
        })
        .expect("spawn scanner thread");
    Handle {
        commands: cmd_tx,
        snapshots: snap_rx,
    }
}

struct Worker {
    nl: Option<Nl80211>,
    selected: Option<String>,
    /// The card the user chose (or the first default): returned to whenever
    /// it's present, so a brief USB dropout doesn't strand us on another card.
    wanted: Option<String>,
    auto_scan: Option<Duration>,
    scan_requested: bool,
    last_scan: Option<Instant>,
    scan: Option<Status>,
    pending_action: Option<Action>,
    card_status: Option<Status>,
    /// Supported modes and channels per phy. Asked once per phy, and again
    /// after a country change (which can enable or disable channels).
    caps_by_phy: HashMap<u32, WiphyCaps>,
    focus: Option<u32>,
}

impl Worker {
    fn run(mut self, commands: Receiver<Command>, out: Sender<Snapshot>, on_update: impl Fn()) {
        loop {
            match commands.recv_timeout(REFRESH) {
                Ok(cmd) => {
                    self.apply(cmd);
                    while let Ok(cmd) = commands.try_recv() {
                        self.apply(cmd);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return, // UI closed
            }
            let snap = self.tick();
            if out.send(snap).is_err() {
                return;
            }
            on_update();
        }
    }

    fn apply(&mut self, cmd: Command) {
        match cmd {
            Command::SelectInterface(name) => {
                self.wanted = Some(name.clone());
                self.selected = Some(name);
                self.scan_requested = true;
                self.scan = None;
            }
            Command::ScanNow => self.scan_requested = true,
            Command::SetAutoScan(interval) => self.auto_scan = interval,
            Command::Card(action) => self.pending_action = Some(action),
            Command::Focus(freq) => {
                if freq.is_some() && self.focus != freq {
                    self.scan_requested = true;
                }
                self.focus = freq;
            }
        }
    }

    /// One refresh: interfaces, maybe a scan request, then the cached results.
    fn tick(&mut self) -> Snapshot {
        let mut snap = Snapshot::default();
        if self.nl.is_none() {
            match Nl80211::connect() {
                Ok(nl) => self.nl = Some(nl),
                Err(e) => {
                    snap.error = Some(format!("Cannot open nl80211: {e}"));
                    return snap;
                }
            }
        }
        if let Some(action) = self.pending_action.take() {
            // Blocks until done (including any password prompt); the UI shows
            // its own "applying" state meanwhile.
            self.card_status = Some(match card::execute(&action) {
                Ok(msg) => Status::new(Level::Info, msg),
                Err(msg) => Status::new(Level::Error, msg),
            });
            if matches!(action, Action::SetCountry { .. }) {
                self.caps_by_phy.clear(); // allowed channels may have changed
            }
            if matches!(action, Action::SetMode { .. }) {
                self.scan = None;
                self.scan_requested = true; // fresh scan once back in managed mode
            }
        }
        snap.card = self.card_status.clone();

        let nl = self.nl.as_mut().expect("connected above");
        snap.reg = nl.get_reg().ok();
        let interfaces = match nl.interfaces() {
            Ok(list) => list
                .iter()
                .map(|i| {
                    let mut info = InterfaceInfo::from_nl(i);
                    let caps = self
                        .caps_by_phy
                        .entry(i.wiphy)
                        .or_insert_with(|| nl.wiphy_caps(i.wiphy).unwrap_or_default());
                    info.supported_modes = caps.iftypes.clone();
                    info.channels = caps.channels.clone();
                    info
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                self.nl = None; // reconnect next time
                snap.error = Some(format!("Cannot list wireless interfaces: {e}"));
                return snap;
            }
        };
        let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
        let default = device::pick_default(&interfaces).map(|i| i.name.clone());
        let before = self.selected.clone();
        let (selected, wanted) = choose(self.selected.take(), self.wanted.take(), &names, default);
        if selected != before {
            self.scan_requested = true; // a different card: scan it now
        }
        self.selected = selected;
        self.wanted = wanted;
        snap.waiting_for = self.wanted.clone().filter(|w| !names.contains(&w.as_str()));
        snap.interfaces = interfaces;
        snap.selected = self.selected.clone();

        let Some(iface) = snap.selected_iface().cloned() else {
            snap.error = Some("No wireless interfaces found. Is the adapter plugged in?".into());
            return snap;
        };

        if iface.mode != IfType::Station {
            // Only managed mode scans here; old cache entries would only mislead.
            snap.refreshed = Some(Instant::now());
            return snap;
        }

        let interval = if self.focus.is_some() {
            Some(FOCUS_INTERVAL)
        } else {
            self.auto_scan
        };
        let due = match (interval, self.last_scan) {
            (Some(every), Some(last)) => last.elapsed() >= every,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if self.scan_requested || due {
            self.scan_requested = false;
            self.last_scan = Some(Instant::now());
            let freqs: Vec<u32> = self.focus.into_iter().collect();
            self.scan = Some(request_scan(nl, &iface, &freqs));
        }
        snap.scan = self.scan.clone();

        match nl.scan_results(iface.ifindex) {
            Ok(raw) => {
                snap.aps = raw.iter().map(AccessPoint::from_raw).collect();
                snap.refreshed = Some(Instant::now());
            }
            Err(e) => snap.error = Some(explain(&iface, "read scan results", &e)),
        }
        snap
    }
}

/// Which card to show: the wanted one whenever it's present; otherwise keep
/// the current one, or fall back to the default. The first default becomes
/// the wanted card.
fn choose(
    selected: Option<String>,
    wanted: Option<String>,
    present: &[&str],
    default: Option<String>,
) -> (Option<String>, Option<String>) {
    let here = |n: &Option<String>| n.as_deref().is_some_and(|n| present.contains(&n));
    if here(&wanted) {
        return (wanted.clone(), wanted);
    }
    let selected = if here(&selected) { selected } else { default };
    let wanted = wanted.or_else(|| selected.clone());
    (selected, wanted)
}

fn request_scan(nl: &mut Nl80211, iface: &InterfaceInfo, freqs: &[u32]) -> Status {
    if iface.mode != IfType::Station {
        return Status::new(
            Level::Warn,
            format!("{} isn't in managed mode, so it can't scan", iface.name),
        );
    }
    match nl.trigger_scan(iface.ifindex, freqs) {
        Ok(()) if freqs.is_empty() => Status::new(Level::Info, "Active scan started (nl80211)"),
        Ok(()) => Status::new(Level::Info, "Scanning one channel (finding an AP)"),
        Err(e) => match e.raw_os_error() {
            Some(libc::EBUSY) => Status::new(Level::Info, "A scan is already running"),
            Some(libc::EPERM) | Some(libc::EACCES) => nm_rescan(&iface.name),
            _ => Status::new(Level::Error, explain(iface, "start a scan", &e)),
        },
    }
}

/// Without CAP_NET_ADMIN, ask NetworkManager (which runs as root) to scan.
fn nm_rescan(ifname: &str) -> Status {
    let out = Process::new("nmcli")
        .args(["device", "wifi", "rescan", "ifname", ifname])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            Status::new(Level::Info, "Scan requested via NetworkManager")
        }
        Ok(o) => {
            let msg = String::from_utf8_lossy(&o.stderr);
            let msg = msg
                .trim()
                .trim_start_matches("Error: ")
                .trim_end_matches('.');
            Status::new(Level::Warn, format!("NetworkManager: {msg}"))
        }
        Err(_) => Status::new(
            Level::Warn,
            "Showing cached results only: run with CAP_NET_ADMIN (see README) to scan",
        ),
    }
}

fn explain(iface: &InterfaceInfo, what: &str, e: &io::Error) -> String {
    let hint = match e.raw_os_error() {
        Some(libc::ENETDOWN) => " (interface is down: `sudo ip link set <if> up`)",
        Some(libc::EOPNOTSUPP) => " (not supported in this interface mode)",
        Some(libc::ENODEV) => " (adapter was removed)",
        _ => "",
    };
    let hint = hint.replace("<if>", &iface.name);
    format!("Could not {what} on {}: {e}{hint}", iface.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn returns_to_the_chosen_card_after_a_dropout() {
        // First run: the default (the Alfa) becomes the wanted card.
        let (sel, want) = choose(None, None, &["alfa", "tplink"], o("alfa"));
        assert_eq!(
            (sel.as_deref(), want.as_deref()),
            (Some("alfa"), Some("alfa"))
        );
        // The Alfa drops off USB: show the other card, keep wanting the Alfa.
        let (sel, want) = choose(sel, want, &["tplink"], o("tplink"));
        assert_eq!(
            (sel.as_deref(), want.as_deref()),
            (Some("tplink"), Some("alfa"))
        );
        // It's back: switch back by itself.
        let (sel, want) = choose(sel, want, &["alfa", "tplink"], o("alfa"));
        assert_eq!(
            (sel.as_deref(), want.as_deref()),
            (Some("alfa"), Some("alfa"))
        );
        // The user picks the other card on purpose: that sticks.
        let (sel, want) = choose(o("tplink"), o("tplink"), &["alfa", "tplink"], o("alfa"));
        assert_eq!(
            (sel.as_deref(), want.as_deref()),
            (Some("tplink"), Some("tplink"))
        );
        // Nothing at all.
        assert_eq!(choose(None, o("alfa"), &[], None), (None, o("alfa")));
    }
}

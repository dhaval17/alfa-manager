//! The privileged half of the soft AP:
//! `--helper softap <iface> <freq> <on|off> <network name>`.
//!
//! Runs as root (via pkexec). The card must already be in monitor mode. It
//! - tunes the channel and runs the access-point engine over a raw socket,
//! - creates a TAP interface (`alfaap0`, 10.84.42.1/24) as the gateway,
//! - runs dnsmasq on it for DHCP and DNS,
//! - opens the firewall just enough: DHCP and DNS to this laptop always;
//!   forwarding + NAT to the internet only while sharing is on, and never
//!   to private (home-network) addresses,
//! - reports events on stderr and takes commands on stdin (see [`Cmd`]).
//!
//! Everything it changes is undone when it exits (stdin closed, `quit`,
//! error, or SIGTERM/SIGINT/SIGHUP). If it's ever killed outright, the next
//! start removes leftover firewall rules and restores IP forwarding.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::ap::{channel_from_freq, format_mac};
use crate::ap_engine::{self, Config, Engine, Event, Out};
use crate::frames::{self, Mac};
use crate::netdev;
use crate::nl80211::{IfType, Nl80211};
use crate::rawio::{
    PACKET_OUTGOING, packet_socket, poll_ready, read_lines, recv_frame, send_frame,
    set_nonblocking, status,
};
use crate::sites::{self, Dir, Inspector};

pub const TAP: &str = "alfaap0";
pub const GATEWAY: [u8; 4] = [10, 84, 42, 1];
pub const SUBNET: &str = "10.84.42.0/24";
const DHCP_FIRST: &str = "10.84.42.10";
const DHCP_LAST: &str = "10.84.42.200";
const TAG: &str = "alfa-softap";
const FORWARD_STATE: &str = "/run/alfa-softap.ip_forward";
const DNSMASQ_PID: &str = "/run/alfa-softap-dnsmasq.pid";
const DNSMASQ_LEASES: &str = "/run/alfa-softap.leases";
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// Home-network ranges soft-AP devices may not reach.
const PRIVATE: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
];

static STOP: AtomicBool = AtomicBool::new(false);
/// Set while cleaning up, so dnsmasq exiting isn't reported as a problem.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Commands the app may send. Anything else is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    Internet(bool),
    /// Disconnect a device (it may rejoin).
    Kick(Mac),
    /// Disconnect and refuse it from now on.
    Block(Mac),
    Unblock(Mac),
    /// Ask before letting devices in (on) or let everyone in (off).
    Approval(bool),
    /// Let a waiting device in (or pre-approve its next try).
    Approve(Mac),
    /// Turn a waiting device away.
    Deny(Mac),
    /// Log the websites devices visit (names only), or stop and forget.
    Sites(bool),
    Quit,
}

impl Cmd {
    pub fn to_line(&self) -> String {
        match self {
            Self::Internet(on) => format!("internet {}\n", if *on { "on" } else { "off" }),
            Self::Kick(m) => format!("kick {}\n", format_mac(m)),
            Self::Block(m) => format!("block {}\n", format_mac(m)),
            Self::Unblock(m) => format!("unblock {}\n", format_mac(m)),
            Self::Approval(on) => format!("approval {}\n", if *on { "on" } else { "off" }),
            Self::Approve(m) => format!("approve {}\n", format_mac(m)),
            Self::Deny(m) => format!("deny {}\n", format_mac(m)),
            Self::Sites(on) => format!("sites {}\n", if *on { "on" } else { "off" }),
            Self::Quit => "quit\n".into(),
        }
    }

    pub fn parse(line: &str) -> Result<Self, String> {
        let mac =
            |s: &str| netdev::parse_mac(s).ok_or_else(|| format!("`{s}` is not a MAC address"));
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["internet", "on"] => Ok(Self::Internet(true)),
            ["internet", "off"] => Ok(Self::Internet(false)),
            ["kick", m] => Ok(Self::Kick(mac(m)?)),
            ["block", m] => Ok(Self::Block(mac(m)?)),
            ["unblock", m] => Ok(Self::Unblock(mac(m)?)),
            ["approval", "on"] => Ok(Self::Approval(true)),
            ["approval", "off"] => Ok(Self::Approval(false)),
            ["approve", m] => Ok(Self::Approve(mac(m)?)),
            ["deny", m] => Ok(Self::Deny(mac(m)?)),
            ["sites", "on"] => Ok(Self::Sites(true)),
            ["sites", "off"] => Ok(Self::Sites(false)),
            ["quit"] => Ok(Self::Quit),
            _ => Err(format!("unknown command `{line}`")),
        }
    }
}

/// Check the helper's arguments (it runs as root, so trust nothing).
/// Validated start arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub iface: String,
    pub freq: u32,
    pub internet: bool,
    pub approval: bool,
    pub ssid: Vec<u8>,
}

pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let [iface, freq, internet, approval, ssid] = args else {
        return Err(
            "usage: softap <iface> <freq> <internet on|off> <approval on|off> <network name>"
                .into(),
        );
    };
    let on_off = |v: &str, what: &str| match v {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{what} must be on or off")),
    };
    let iface = crate::privileged::check_iface(iface)?;
    let freq: u32 = freq
        .parse()
        .ok()
        .filter(|f| (2412..=2484).contains(f) && channel_from_freq(*f).is_some())
        .ok_or("frequency must be a 2.4 GHz channel in MHz")?;
    let internet = on_off(internet, "internet")?;
    let approval = on_off(approval, "approval")?;
    let ssid = crate::privileged::check_ssid(ssid)?;
    if ssid.trim().is_empty() {
        return Err("network name can't be blank".into());
    }
    Ok(Args {
        iface,
        freq,
        internet,
        approval,
        ssid: ssid.into_bytes(),
    })
}

/// Status line for an engine event.
pub fn event_line(e: &Event) -> String {
    let dbm = |d: &Option<i8>| d.map_or("-".to_string(), |d| d.to_string());
    match e {
        Event::Probe { mac, dbm: d } => format!("probe {} {}", format_mac(mac), dbm(d)),
        Event::Auth { mac, dbm: d } => format!("auth {} {}", format_mac(mac), dbm(d)),
        Event::Pending { mac, dbm: d } => format!("pending {} {}", format_mac(mac), dbm(d)),
        Event::Joined { mac, dbm: d, aid } => {
            format!("joined {} {} {aid}", format_mac(mac), dbm(d))
        }
        Event::Refused { mac, dbm: d, why } => {
            format!("refused {} {} {why}", format_mac(mac), dbm(d))
        }
        Event::Left { mac, why } => format!("left {} {why}", format_mac(mac)),
        Event::NameTaken { bssid } => format!(
            "error Another network ({}) is broadcasting this name nearby; stopped so devices \
             can't confuse the two. Pick a different name.",
            format_mac(bssid)
        ),
    }
}

/// Parse a dnsmasq log line; `Some((mac, ip, hostname))` for a lease.
pub fn parse_lease(line: &str) -> Option<(Mac, String, Option<String>)> {
    let mut it = line
        .split_whitespace()
        .skip_while(|t| !t.starts_with("DHCPACK("));
    it.next()?;
    let ip = it.next()?.to_string();
    let mac = netdev::parse_mac(it.next()?)?;
    let host = it.next().map(str::to_string);
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    Some((mac, ip, host))
}

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub fn run(args: &[String]) -> ExitCode {
    let a = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            status!("error {e}");
            return ExitCode::from(2);
        }
    };
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(
                sig,
                on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
        }
    }
    match session(&a.iface, a.freq, a.internet, a.approval, a.ssid) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            status!("error {e}");
            ExitCode::FAILURE
        }
    }
}

/// Undoes everything on drop, in reverse order.
struct Cleanup {
    input_rules: bool,
    internet: bool,
    dnsmasq: Option<Child>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.internet {
            internet_off();
        }
        if self.input_rules {
            for r in input_rules() {
                let _ = iptables(&r, false);
            }
        }
        STOPPING.store(true, Ordering::SeqCst);
        if let Some(mut c) = self.dnsmasq.take() {
            // SAFETY: plain syscall on our own child's pid.
            unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
            let _ = c.wait();
        }
        // dnsmasq leaves its pid and lease files behind; nothing should remain.
        let _ = fs::remove_file(DNSMASQ_PID);
        let _ = fs::remove_file(DNSMASQ_LEASES);
        // The TAP interface disappears when its descriptor closes.
    }
}

fn session(
    ifname: &str,
    freq: u32,
    internet: bool,
    approval: bool,
    ssid: Vec<u8>,
) -> io::Result<()> {
    let mut nl = Nl80211::connect()?;
    let iface = nl
        .interfaces()?
        .into_iter()
        .find(|i| i.name == ifname)
        .ok_or_else(|| io::Error::other(format!("{ifname} is not a wireless interface")))?;
    if !crate::device::InterfaceInfo::from_nl(&iface).is_rtl8187() {
        return Err(io::Error::other(
            "the soft AP runs only on the Alfa AWUS036H (rtl8187 driver)",
        ));
    }
    if iface.iftype != IfType::Monitor {
        return Err(io::Error::other(format!(
            "{ifname} must be in monitor mode first"
        )));
    }
    // The BSSID must be the card's *factory* address: in monitor mode the
    // driver resets the chip, which reloads that address from EEPROM, and
    // the hardware only acknowledges (ACK/CTS) frames sent to it. With a
    // changed MAC as BSSID, devices get no ACKs and give up (iPhones fast).
    let bssid = netdev::permanent_mac(iface.wiphy).unwrap_or(iface.mac);
    if which("dnsmasq").is_none() {
        return Err(io::Error::other(
            "dnsmasq is not installed (needed to hand out addresses)",
        ));
    }

    remove_leftovers();
    nl.set_channel(iface.ifindex, freq)?;
    let sock = packet_socket(iface.ifindex)?;
    set_nonblocking(0)?; // stdin

    let tap = create_tap()?;
    let host_mac = netdev::hw_addr(TAP)?;

    let mut cleanup = Cleanup {
        input_rules: false,
        internet: false,
        dnsmasq: None,
    };
    for r in input_rules() {
        iptables(&r, true).map_err(|e| io::Error::other(format!("firewall: {e}")))?;
    }
    cleanup.input_rules = true;
    cleanup.dnsmasq = Some(start_dnsmasq()?);
    if internet {
        match internet_on() {
            Ok(()) => cleanup.internet = true,
            Err(e) => status!("warn Internet sharing failed: {e}"),
        }
    }

    let mut engine = Engine::new(
        Config {
            ssid,
            freq,
            bssid,
            host: host_mac,
        },
        Instant::now(),
    );
    engine.set_approval(approval);
    let gw = GATEWAY.map(|b| b.to_string()).join(".");
    status!("ready {} {gw}", format_mac(&bssid));
    status!("internet {}", if cleanup.internet { "on" } else { "off" });
    status!("approval {}", if approval { "on" } else { "off" });

    let mut trace = Trace::new(bssid);
    // Website log: off until the app asks for it.
    let mut inspector: Option<Inspector> = None;
    let mut line_buf = Vec::new();
    let mut pkt = vec![0u8; 4096];
    let mut eth = vec![0u8; 4096];
    let mut next_beacon = Instant::now();
    let mut next_tick = Instant::now() + Duration::from_secs(1);
    let mut tx = TxHealth::default();

    loop {
        if STOP.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = Instant::now();
        let wait = next_beacon.min(next_tick).saturating_duration_since(now);
        let ready = poll_ready(&[sock.as_raw_fd(), tap.as_raw_fd(), 0], wait)
            .map_err(|e| crate::rawio::explain_radio_loss(ifname, iface.ifindex, e))?;
        let mut outs = Vec::new();

        if ready[0] {
            while let Some((len, kind)) = recv_frame(&sock, &mut pkt)? {
                if kind == PACKET_OUTGOING {
                    continue;
                }
                let p = &pkt[..len];
                let Some(rt) = frames::parse_radiotap(p) else {
                    continue;
                };
                if rt.bad_fcs {
                    continue;
                }
                let end = if rt.has_fcs {
                    len.saturating_sub(4)
                } else {
                    len
                };
                if let Some(frame) = p.get(rt.len..end) {
                    trace.rx(p, frame);
                    outs.extend(engine.on_air(frame, rt.dbm, Instant::now()));
                }
            }
        }
        if ready[1] {
            for _ in 0..64 {
                // SAFETY: eth is a valid buffer of its length.
                let n = unsafe { libc::read(tap.as_raw_fd(), eth.as_mut_ptr().cast(), eth.len()) };
                if n <= 0 {
                    break;
                }
                let frame = &eth[..n as usize];
                let sent = engine.on_host(frame);
                if !sent.is_empty() && !frame.first().is_some_and(|b| b & 1 != 0) {
                    inspect(&mut inspector, frame, Dir::ToDevice);
                }
                outs.extend(sent);
            }
        }
        if ready[2] {
            let Some(lines) = read_lines(&mut line_buf)? else {
                return Ok(()); // stdin closed: the app stopped or quit
            };
            for line in lines {
                match Cmd::parse(&line) {
                    Ok(Cmd::Quit) => return Ok(()),
                    Ok(Cmd::Internet(true)) if !cleanup.internet => match internet_on() {
                        Ok(()) => {
                            cleanup.internet = true;
                            status!("internet on");
                        }
                        Err(e) => {
                            internet_off();
                            status!("warn Couldn't turn internet sharing on: {e}");
                            status!("internet off");
                        }
                    },
                    Ok(Cmd::Internet(false)) if cleanup.internet => {
                        internet_off();
                        cleanup.internet = false;
                        status!("internet off");
                    }
                    Ok(Cmd::Internet(on)) => status!("internet {}", if on { "on" } else { "off" }),
                    Ok(Cmd::Kick(m)) => outs.extend(engine.kick(m, false)),
                    Ok(Cmd::Block(m)) => outs.extend(engine.kick(m, true)),
                    Ok(Cmd::Unblock(m)) => engine.unblock(&m),
                    Ok(Cmd::Approval(on)) => {
                        outs.extend(engine.set_approval(on));
                        status!("approval {}", if on { "on" } else { "off" });
                    }
                    Ok(Cmd::Approve(m)) => outs.extend(engine.approve(m)),
                    Ok(Cmd::Deny(m)) => outs.extend(engine.deny(m)),
                    Ok(Cmd::Sites(on)) => {
                        if !on {
                            inspector = None; // forget everything
                        } else if inspector.is_none() {
                            inspector = Some(Inspector::new(GATEWAY.into()));
                        }
                        status!("sites {}", if on { "on" } else { "off" });
                    }
                    Err(e) => status!("warn {e}"),
                }
            }
        }

        let now = Instant::now();
        if now >= next_beacon {
            let b = engine.beacon(now);
            outs.push(Out::Air {
                frame: b,
                rate: ap_engine::RATE_MGMT,
            });
            next_beacon += ap_engine::BEACON_EVERY;
            if next_beacon < now {
                next_beacon = now + ap_engine::BEACON_EVERY; // fell behind: don't burst
            }
        }
        if now >= next_tick {
            next_tick = now + Duration::from_secs(1);
            outs.extend(engine.tick(now));
            for (mac, st) in engine.stations() {
                status!(
                    "sta {} {} {} {}",
                    format_mac(&mac),
                    st.dbm.map_or("-".to_string(), |d| d.to_string()),
                    st.rx_bytes,
                    st.tx_bytes
                );
            }
            if let Some(i) = inspector.as_mut() {
                for r in i.take_reports(now) {
                    status!("{}", site_line(&r));
                }
            }
        }

        for out in outs {
            match out {
                Out::Air { frame, rate } => {
                    let mut buf = vec![0x00, 0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x00, rate];
                    buf.extend_from_slice(&frame);
                    trace.tx(&buf, &frame);
                    let result = send_with_backoff(&sock, &buf);
                    if let Some(msg) = tx.record(result, Instant::now()) {
                        status!("warn {msg}");
                    }
                }
                Out::Host(e) => {
                    inspect(&mut inspector, &e, Dir::FromDevice);
                    // SAFETY: e is a valid buffer of e.len() bytes.
                    unsafe { libc::write(tap.as_raw_fd(), e.as_ptr().cast(), e.len()) };
                }
                Out::Event(ev @ Event::NameTaken { .. }) => {
                    status!("{}", event_line(&ev));
                    return Ok(());
                }
                Out::Event(ev) => {
                    if let (Event::Left { mac, .. }, Some(i)) = (&ev, inspector.as_mut()) {
                        i.forget(mac);
                    }
                    status!("{}", event_line(&ev))
                }
            }
        }
        trace.flush();
    }
}

/// Feed a frame to the website log. A bug in it must not take the network
/// down: on a panic the log switches itself off and says so.
fn inspect(inspector: &mut Option<Inspector>, eth: &[u8], dir: Dir) {
    let Some(i) = inspector.as_mut() else { return };
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        i.on_frame(eth, dir, Instant::now());
    }));
    if ok.is_err() {
        *inspector = None;
        status!("sites off");
        status!(
            "warn The website log hit an internal error and turned itself off; the network keeps running"
        );
    }
}

/// `site <mac> <via> <requests> <up> <down> <name>` (the name is checked:
/// no spaces, so it can come last).
pub fn site_line(r: &sites::Report) -> String {
    format!(
        "site {} {} {} {} {} {}",
        format_mac(&r.mac),
        sites::via_letters(r.tally.via),
        r.tally.requests,
        r.tally.up,
        r.tally.down,
        r.domain
    )
}

/// Send one frame; when the transmit queue is full (heavy downloads), wait
/// a moment for it to drain instead of dropping the frame.
fn send_with_backoff(sock: &OwnedFd, frame: &[u8]) -> io::Result<()> {
    for _ in 0..5 {
        match send_frame(sock, frame) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::EAGAIN)) => {
                thread::sleep(Duration::from_millis(2));
            }
            other => return other,
        }
    }
    send_frame(sock, frame)
}

/// Warns once when the card has really stopped transmitting (no successful
/// send for a while), not on the odd frame lost to a full queue.
#[derive(Default)]
struct TxHealth {
    failing_since: Option<Instant>,
    warned: bool,
}

impl TxHealth {
    const PATIENCE: Duration = Duration::from_secs(3);

    fn record(&mut self, result: io::Result<()>, now: Instant) -> Option<String> {
        match result {
            Ok(()) => {
                self.failing_since = None;
                self.warned = false;
                None
            }
            Err(e) => {
                let since = *self.failing_since.get_or_insert(now);
                if !self.warned && now.duration_since(since) >= Self::PATIENCE {
                    self.warned = true;
                    Some(format!("The card has stopped transmitting: {e}"))
                } else {
                    None
                }
            }
        }
    }
}

/// Troubleshooting capture, written to stdout as pcap: frames to or from
/// this AP, probe requests, and what we transmit (beacons only once). The
/// app saves it when asked to, otherwise discards it. Frames are cut at
/// 600 bytes: enough for every handshake and DHCP.
struct Trace {
    out: io::BufWriter<io::Stdout>,
    bssid: Mac,
    beacon_logged: bool,
    dirty: bool,
}

impl Trace {
    const SNAP: usize = 600;

    fn new(bssid: Mac) -> Self {
        let mut out = io::BufWriter::with_capacity(64 * 1024, io::stdout());
        let _ = out.write_all(&frames::pcap_global_header());
        let _ = out.flush();
        Self {
            out,
            bssid,
            beacon_logged: false,
            dirty: false,
        }
    }

    fn rx(&mut self, packet: &[u8], frame: &[u8]) {
        let Some(f) = frames::parse_80211(frame) else {
            return;
        };
        let ours =
            f.addr1 == self.bssid || f.addr2 == Some(self.bssid) || f.addr3 == Some(self.bssid);
        if ours || f.kind == frames::Kind::ProbeReq {
            self.write(packet);
        }
    }

    fn tx(&mut self, packet: &[u8], frame: &[u8]) {
        if frame.first() == Some(&0x80) {
            if self.beacon_logged {
                return;
            }
            self.beacon_logged = true;
        }
        self.write(packet);
    }

    fn write(&mut self, packet: &[u8]) {
        let incl = packet.len().min(Self::SNAP);
        let mut hdr = frames::pcap_record_header(std::time::SystemTime::now(), incl);
        hdr[12..16].copy_from_slice(&(packet.len() as u32).to_ne_bytes()); // original length
        let _ = self.out.write_all(&hdr);
        let _ = self.out.write_all(&packet[..incl]);
        self.dirty = true;
    }

    fn flush(&mut self) {
        if self.dirty {
            let _ = self.out.flush();
            self.dirty = false;
        }
    }
}

fn which(cmd: &str) -> Option<String> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{cmd}"))
        .find(|p| fs::metadata(p).is_ok())
}

/// The gateway side: a TAP interface with 10.84.42.1/24, up.
fn create_tap() -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is checked.
    let raw = unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid descriptor that we now own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut ifr = netdev::ifreq_for(TAP)?;
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: ifr is a valid ifreq naming the interface to create.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    netdev::set_ipv4(TAP, GATEWAY, [255, 255, 255, 0])?;
    netdev::set_up(TAP, true)?;
    Ok(fd)
}

fn start_dnsmasq() -> io::Result<Child> {
    let gw = GATEWAY.map(|b| b.to_string()).join(".");
    let mut cmd = Command::new(which("dnsmasq").unwrap_or_else(|| "dnsmasq".into()));
    cmd.args([
        "--keep-in-foreground",
        "--conf-file=/dev/null",
        "--bind-interfaces",
        &format!("--interface={TAP}"),
        "--except-interface=lo",
        &format!("--listen-address={gw}"),
        &format!("--dhcp-range={DHCP_FIRST},{DHCP_LAST},255.255.255.0,1h"),
        &format!("--dhcp-option=option:router,{gw}"),
        &format!("--dhcp-option=option:dns-server,{gw}"),
        "--dhcp-authoritative",
        &format!("--dhcp-leasefile={DNSMASQ_LEASES}"),
        &format!("--pid-file={DNSMASQ_PID}"),
        "--log-facility=-",
        "--log-dhcp",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    // SAFETY: prctl is async-signal-safe; it makes dnsmasq exit if we die.
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let stderr = child.stderr.take().expect("piped");
    thread::Builder::new()
        .name("dnsmasq".into())
        .spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some((mac, ip, host)) = parse_lease(&line) {
                    status!(
                        "lease {} {ip} {}",
                        format_mac(&mac),
                        host.unwrap_or_default()
                    );
                } else if line.contains("failed")
                    || line.contains("FAILED")
                    || line.contains("cannot")
                {
                    status!("warn DHCP: {}", line.trim());
                }
            }
            if !STOPPING.load(Ordering::SeqCst) {
                status!("warn The DHCP server stopped: new devices won't get an address");
            }
        })?;
    Ok(child)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    table: &'static str,
    chain: &'static str,
    spec: Vec<String>,
}

fn rule(table: &'static str, chain: &'static str, spec: &str) -> Rule {
    Rule {
        table,
        chain,
        spec: spec.split_whitespace().map(str::to_string).collect(),
    }
}

/// Devices may ask this laptop for an address and for DNS; nothing else.
fn input_rules() -> Vec<Rule> {
    [
        "-p udp --dport 67",
        "-p udp --dport 53",
        "-p tcp --dport 53",
    ]
    .iter()
    .map(|p| rule("filter", "INPUT", &format!("-i {TAP} {p} -j ACCEPT")))
    .collect()
}

/// Internet but not the home network. Inserted in this order at the top
/// of each chain, so the private-range drops end up above the accept.
fn internet_rules() -> Vec<Rule> {
    let mut v = vec![
        rule(
            "nat",
            "POSTROUTING",
            &format!("-s {SUBNET} ! -o {TAP} -j MASQUERADE"),
        ),
        rule(
            "filter",
            "FORWARD",
            &format!("-i {TAP} ! -o {TAP} -j ACCEPT"),
        ),
    ];
    for net in PRIVATE {
        v.push(rule(
            "filter",
            "FORWARD",
            &format!("-i {TAP} -d {net} -j DROP"),
        ));
    }
    v.push(rule(
        "filter",
        "FORWARD",
        &format!("-o {TAP} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
    ));
    v
}

fn iptables(r: &Rule, add: bool) -> Result<(), String> {
    let mut cmd = Command::new(which("iptables").ok_or("iptables is not installed")?);
    cmd.args(["-w", "-t", r.table]);
    if add {
        cmd.args(["-I", r.chain, "1"]);
    } else {
        cmd.args(["-D", r.chain]);
    }
    cmd.args(tagged(&r.spec));
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// The rule with our tag inserted before its target (`-j ...`), the order
/// `iptables -S` prints, so adding, deleting and crash clean-up all agree.
fn tagged(spec: &[String]) -> Vec<String> {
    let at = spec.iter().position(|t| t == "-j").unwrap_or(spec.len());
    let mut v = spec[..at].to_vec();
    v.extend(["-m", "comment", "--comment", TAG].map(str::to_string));
    v.extend_from_slice(&spec[at..]);
    v
}

fn internet_on() -> Result<(), String> {
    if fs::metadata(FORWARD_STATE).is_err() {
        let prev = fs::read_to_string(IP_FORWARD).map_err(|e| e.to_string())?;
        fs::write(FORWARD_STATE, prev.trim()).map_err(|e| e.to_string())?;
    }
    fs::write(IP_FORWARD, "1").map_err(|e| format!("enabling IP forwarding: {e}"))?;
    for r in internet_rules() {
        iptables(&r, true)?;
    }
    Ok(())
}

fn internet_off() {
    for r in internet_rules() {
        let _ = iptables(&r, false);
    }
    if let Ok(prev) = fs::read_to_string(FORWARD_STATE) {
        let _ = fs::write(IP_FORWARD, prev.trim());
        let _ = fs::remove_file(FORWARD_STATE);
    }
}

/// After a crash: delete our tagged rules and restore IP forwarding.
fn remove_leftovers() {
    for table in ["filter", "nat"] {
        let Some(ipt) = which("iptables") else { return };
        let Ok(out) = Command::new(&ipt).args(["-w", "-t", table, "-S"]).output() else {
            continue;
        };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(args) = leftover_delete_args(line) {
                let _ = Command::new(&ipt)
                    .args(["-w", "-t", table])
                    .args(args)
                    .status();
            }
        }
    }
    let _ = fs::remove_file(DNSMASQ_PID);
    let _ = fs::remove_file(DNSMASQ_LEASES);
    if let Ok(prev) = fs::read_to_string(FORWARD_STATE) {
        let _ = fs::write(IP_FORWARD, prev.trim());
        let _ = fs::remove_file(FORWARD_STATE);
    }
}

/// `-A CHAIN ... --comment alfa-softap` (from `iptables -S`) -> `-D CHAIN ...`.
fn leftover_delete_args(line: &str) -> Option<Vec<String>> {
    if !line.starts_with("-A ") || !line.split_whitespace().any(|t| t.trim_matches('"') == TAG) {
        return None;
    }
    let mut args: Vec<String> = line
        .split_whitespace()
        .map(|t| t.trim_matches('"').to_string())
        .collect();
    args[0] = "-D".into();
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn args_are_checked() {
        let ok = parse_args(&s(&["wlan0", "2437", "on", "off", "my lab"])).unwrap();
        assert_eq!(
            ok,
            Args {
                iface: "wlan0".into(),
                freq: 2437,
                internet: true,
                approval: false,
                ssid: b"my lab".to_vec()
            }
        );
        for bad in [
            &["wlan0", "5180", "on", "on", "x"][..], // not 2.4 GHz
            &["wlan0", "2413", "on", "on", "x"],
            &["wlan0", "2437", "yes", "on", "x"],
            &["wlan0", "2437", "on", "maybe", "x"],
            &["wlan0", "2437", "on", "on", "   "],
            &["wlan0", "2437", "on", "on", &"n".repeat(33)],
            &["../x", "2437", "on", "on", "x"],
            &["wlan0", "2437", "on", "x"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn commands_roundtrip_and_reject_junk() {
        let m = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        for c in [
            Cmd::Internet(true),
            Cmd::Internet(false),
            Cmd::Kick(m),
            Cmd::Block(m),
            Cmd::Unblock(m),
            Cmd::Approval(true),
            Cmd::Approval(false),
            Cmd::Approve(m),
            Cmd::Deny(m),
            Cmd::Sites(true),
            Cmd::Sites(false),
            Cmd::Quit,
        ] {
            assert_eq!(Cmd::parse(c.to_line().trim()), Ok(c.clone()));
        }
        for bad in [
            "internet maybe",
            "kick",
            "kick zz:zz",
            "block 1 2",
            "approve",
            "approval maybe",
            "deny 1",
            "sites maybe",
            "rm -rf /",
            "",
        ] {
            assert!(Cmd::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn reads_dnsmasq_leases() {
        let l =
            "dnsmasq-dhcp[1234]: 3612435 DHCPACK(alfaap0) 10.84.42.57 5e:10:20:30:40:50 Pixel-7";
        assert_eq!(
            parse_lease(l),
            Some((
                [0x5e, 0x10, 0x20, 0x30, 0x40, 0x50],
                "10.84.42.57".into(),
                Some("Pixel-7".into())
            ))
        );
        let no_name = "dnsmasq-dhcp: DHCPACK(alfaap0) 10.84.42.58 5e:10:20:30:40:51";
        assert_eq!(parse_lease(no_name).map(|l| l.2), Some(None));
        assert_eq!(
            parse_lease("dnsmasq-dhcp: DHCPDISCOVER(alfaap0) 5e:10:20:30:40:51"),
            None
        );
        assert_eq!(
            parse_lease("DHCPACK(alfaap0) not-an-ip 5e:10:20:30:40:51"),
            None
        );
    }

    #[test]
    fn firewall_rules_keep_home_network_out() {
        let input = input_rules();
        assert_eq!(input.len(), 3);
        assert!(
            input
                .iter()
                .all(|r| r.spec.join(" ").starts_with("-i alfaap0") && r.chain == "INPUT")
        );

        let net = internet_rules();
        let fwd: Vec<String> = net
            .iter()
            .filter(|r| r.chain == "FORWARD")
            .map(|r| r.spec.join(" "))
            .collect();
        // Inserted at the top one by one, so the effective order is reversed.
        let effective: Vec<&String> = fwd.iter().rev().collect();
        assert!(effective[0].contains("RELATED,ESTABLISHED"));
        assert!(effective[1..6].iter().all(|r| r.ends_with("-j DROP")));
        assert!(
            effective
                .last()
                .unwrap()
                .ends_with("! -o alfaap0 -j ACCEPT")
        );
        assert!(fwd.iter().any(|r| r.contains("192.168.0.0/16")));
        assert!(net.iter().any(|r| r.table == "nat"
            && r.spec.join(" ") == "-s 10.84.42.0/24 ! -o alfaap0 -j MASQUERADE"));
    }

    #[test]
    fn transmit_warning_needs_a_lasting_failure() {
        let t0 = Instant::now();
        let mut h = TxHealth::default();
        let full = || Err(io::Error::from_raw_os_error(libc::ENOBUFS));
        assert_eq!(h.record(full(), t0), None);
        assert_eq!(h.record(full(), t0 + Duration::from_secs(1)), None);
        assert_eq!(
            h.record(Ok(()), t0 + Duration::from_secs(2)),
            None,
            "recovered"
        );
        assert_eq!(h.record(full(), t0 + Duration::from_secs(3)), None);
        let w = h.record(full(), t0 + Duration::from_secs(6));
        assert!(w.is_some_and(|m| m.starts_with("The card has stopped transmitting")));
        assert_eq!(
            h.record(full(), t0 + Duration::from_secs(9)),
            None,
            "warned once"
        );
    }

    #[test]
    fn tag_goes_before_the_target() {
        let r = rule("filter", "INPUT", "-i alfaap0 -p udp --dport 67 -j ACCEPT");
        assert_eq!(
            tagged(&r.spec).join(" "),
            "-i alfaap0 -p udp --dport 67 -m comment --comment alfa-softap -j ACCEPT"
        );
    }

    #[test]
    fn leftover_rules_are_found_by_tag() {
        let line =
            "-A FORWARD -i alfaap0 -d 192.168.0.0/16 -m comment --comment alfa-softap -j DROP";
        assert_eq!(
            leftover_delete_args(line).unwrap().join(" "),
            "-D FORWARD -i alfaap0 -d 192.168.0.0/16 -m comment --comment alfa-softap -j DROP"
        );
        let quoted = "-A INPUT -i alfaap0 -p udp -m udp --dport 67 -m comment --comment \"alfa-softap\" -j ACCEPT";
        assert!(leftover_delete_args(quoted).is_some());
        assert_eq!(leftover_delete_args("-A INPUT -i lo -j ACCEPT"), None);
        assert_eq!(leftover_delete_args("-P FORWARD DROP"), None);
    }

    #[test]
    fn event_lines() {
        let m = [0x02, 0, 0, 0, 0, 1];
        assert_eq!(
            event_line(&Event::Joined {
                mac: m,
                dbm: Some(-50),
                aid: 3
            }),
            "joined 02:00:00:00:00:01 -50 3"
        );
        assert_eq!(
            event_line(&Event::Left {
                mac: m,
                why: "timed out"
            }),
            "left 02:00:00:00:00:01 timed out"
        );
        assert!(event_line(&Event::NameTaken { bssid: m }).starts_with("error "));
    }
}

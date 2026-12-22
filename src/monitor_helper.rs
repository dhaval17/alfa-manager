//! The privileged half of a monitor session (`--helper monitor-session <iface>`).
//!
//! Runs as root (via pkexec) or with CAP_NET_RAW + CAP_NET_ADMIN, and does
//! only what needs those privileges:
//! - reads raw frames from the monitor interface and writes them to stdout
//!   as a pcap stream,
//! - tunes the channel (fixed or hopping) on request,
//! - sends a few broadcast probe requests for the injection test.
//!
//! stdin carries commands, one per line (see [`Cmd`]); stderr carries status
//! lines for the app. When stdin closes (the app stopped or quit), it exits,
//! so it can never be left running on its own.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use crate::ap::channel_from_freq;
use crate::frames::{self, Kind, Mac};
use crate::nl80211::{IfType, Nl80211};

const PACKET_OUTGOING: u8 = 4;
const INJECT_PROBES: u32 = 5;
const INJECT_GAP: Duration = Duration::from_millis(100);
const INJECT_LISTEN: Duration = Duration::from_millis(1500);

/// Commands the app may send. Anything else is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// Stay on one channel (MHz).
    Channel(u32),
    /// Cycle through channels, `dwell_ms` on each.
    Hop {
        dwell_ms: u32,
        freqs: Vec<u32>,
    },
    /// Send a few probe requests and count the answers.
    Inject,
    Quit,
}

impl Cmd {
    pub fn to_line(&self) -> String {
        match self {
            Self::Channel(f) => format!("channel {f}\n"),
            Self::Hop { dwell_ms, freqs } => {
                let list: Vec<String> = freqs.iter().map(u32::to_string).collect();
                format!("hop {dwell_ms} {}\n", list.join(","))
            }
            Self::Inject => "inject\n".into(),
            Self::Quit => "quit\n".into(),
        }
    }

    pub fn parse(line: &str) -> Result<Self, String> {
        let valid = |f: &str| {
            f.parse::<u32>()
                .ok()
                .filter(|f| channel_from_freq(*f).is_some())
                .ok_or_else(|| format!("`{f}` is not a channel frequency"))
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["channel", f] => Ok(Self::Channel(valid(f)?)),
            ["hop", ms, list] => {
                let dwell_ms = ms
                    .parse::<u32>()
                    .ok()
                    .filter(|m| (100..=5000).contains(m))
                    .ok_or("dwell must be 100-5000 ms")?;
                let freqs = list.split(',').map(valid).collect::<Result<Vec<_>, _>>()?;
                if freqs.is_empty() || freqs.len() > 64 {
                    return Err("hop needs 1-64 channels".into());
                }
                Ok(Self::Hop { dwell_ms, freqs })
            }
            ["inject"] => Ok(Self::Inject),
            ["quit"] => Ok(Self::Quit),
            _ => Err(format!("unknown command `{line}`")),
        }
    }
}

struct Hop {
    freqs: Vec<u32>,
    dwell: Duration,
    next: usize,
    due: Instant,
}

struct Inject {
    started: Instant,
    sent: u32,
    next_send: Instant,
    responses: u32,
    aps: Vec<Mac>,
}

macro_rules! status {
    ($($arg:tt)*) => {{
        let mut e = io::stderr().lock();
        let _ = writeln!(e, $($arg)*);
        let _ = e.flush();
    }};
}

/// Entry point (already running privileged).
pub fn run(ifname: &str) -> ExitCode {
    match session(ifname) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            status!("error {e}");
            ExitCode::FAILURE
        }
    }
}

fn session(ifname: &str) -> io::Result<()> {
    let mut nl = Nl80211::connect()?;
    let iface = nl
        .interfaces()?
        .into_iter()
        .find(|i| i.name == ifname)
        .ok_or_else(|| io::Error::other(format!("{ifname} is not a wireless interface")))?;
    if iface.iftype != IfType::Monitor {
        return Err(io::Error::other(format!("{ifname} is not in monitor mode")));
    }
    let sock = packet_socket(iface.ifindex)?;
    set_nonblocking(0)?; // stdin

    let mut out = io::BufWriter::with_capacity(256 * 1024, io::stdout().lock());
    out.write_all(&frames::pcap_global_header())?;
    out.flush()?;
    status!("ready");
    if let Some(f) = iface.freq {
        status!("channel {f}");
    }

    let mut hop: Option<Hop> = None;
    let mut inject: Option<Inject> = None;
    let mut seq: u16 = 0;
    let mut line_buf = Vec::new();
    let mut pkt = vec![0u8; 65_536];

    loop {
        let now = Instant::now();
        let mut wait = Duration::from_millis(500);
        if let Some(h) = &hop {
            wait = wait.min(h.due.saturating_duration_since(now));
        }
        if let Some(i) = &inject {
            wait = wait.min(i.next_send.saturating_duration_since(now));
        }
        let (sock_ready, stdin_ready) = poll2(sock.as_raw_fd(), 0, wait)?;

        if sock_ready {
            // Drain everything queued, then flush once.
            while let Some((len, pkttype)) = recv_frame(&sock, &mut pkt)? {
                if pkttype == PACKET_OUTGOING {
                    continue; // our own injected probes
                }
                let frame = &pkt[..len];
                if let Some(i) = &mut inject {
                    count_probe_response(i, frame, &iface.mac);
                }
                out.write_all(&frames::pcap_record_header(SystemTime::now(), len))?;
                out.write_all(frame)?;
            }
            // The app has gone away if this fails (EPIPE): just stop.
            if out.flush().is_err() {
                return Ok(());
            }
        }

        if stdin_ready {
            match read_lines(&mut line_buf)? {
                None => return Ok(()), // stdin closed: the app stopped or quit
                Some(lines) => {
                    for line in lines {
                        match Cmd::parse(&line) {
                            Ok(Cmd::Quit) => return Ok(()),
                            Ok(Cmd::Channel(f)) => {
                                hop = None;
                                tune(&mut nl, iface.ifindex, f);
                                status!("hopping off");
                            }
                            Ok(Cmd::Hop { dwell_ms, freqs }) => {
                                hop = Some(Hop {
                                    freqs,
                                    dwell: Duration::from_millis(dwell_ms.into()),
                                    next: 0,
                                    due: Instant::now(),
                                });
                                status!("hopping on");
                            }
                            Ok(Cmd::Inject) if inject.is_none() => {
                                inject = Some(Inject {
                                    started: Instant::now(),
                                    sent: 0,
                                    next_send: Instant::now(),
                                    responses: 0,
                                    aps: Vec::new(),
                                });
                            }
                            Ok(Cmd::Inject) => {}
                            Err(e) => status!("error {e}"),
                        }
                    }
                }
            }
        }

        let now = Instant::now();
        // Hold the channel while the injection test runs.
        if inject.is_none()
            && let Some(h) = &mut hop
            && now >= h.due
        {
            let f = h.freqs[h.next % h.freqs.len()];
            h.next = (h.next + 1) % h.freqs.len();
            h.due = now + h.dwell;
            tune(&mut nl, iface.ifindex, f);
        }

        let mut inject_done = None;
        if let Some(i) = &mut inject {
            if i.sent < INJECT_PROBES && now >= i.next_send {
                seq = seq.wrapping_add(1);
                let probe = frames::probe_request(iface.mac, seq);
                match send_frame(&sock, &probe) {
                    Ok(()) => i.sent += 1,
                    Err(e) => inject_done = Some(format!("inject-error {e}")),
                }
                i.next_send = now + INJECT_GAP;
            }
            if inject_done.is_none() && now.duration_since(i.started) >= INJECT_LISTEN {
                inject_done = Some(format!("inject {} {} {}", i.sent, i.responses, i.aps.len()));
            }
        }
        if let Some(msg) = inject_done {
            status!("{msg}");
            inject = None;
        }
    }
}

fn tune(nl: &mut Nl80211, ifindex: u32, freq: u32) {
    match nl.set_channel(ifindex, freq) {
        Ok(()) => status!("channel {freq}"),
        Err(e) => status!("error channel {freq}: {e}"),
    }
}

fn count_probe_response(i: &mut Inject, pkt: &[u8], own: &Mac) {
    let Some(rt) = frames::parse_radiotap(pkt) else {
        return;
    };
    let Some(f) = pkt.get(rt.len..).and_then(frames::parse_80211) else {
        return;
    };
    if f.kind == Kind::ProbeResp && &f.addr1 == own {
        i.responses += 1;
        if let Some(ap) = f.addr3
            && !i.aps.contains(&ap)
        {
            i.aps.push(ap);
        }
    }
}

fn packet_socket(ifindex: u32) -> io::Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: plain syscall; the result is checked.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            proto.into(),
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid descriptor that we now own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_ll is plain data; all-zero is a valid value.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = proto;
    addr.sll_ifindex = ifindex as i32;
    // SAFETY: addr is a valid sockaddr_ll of the given size.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// One queued frame, or `None` when the socket is drained.
fn recv_frame(sock: &OwnedFd, buf: &mut [u8]) -> io::Result<Option<(usize, u8)>> {
    // SAFETY: sockaddr_ll is plain data; all-zero is a valid value.
    let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut from_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: buf and from are valid for the sizes given.
    let n = unsafe {
        libc::recvfrom(
            sock.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            (&mut from as *mut libc::sockaddr_ll).cast(),
            &mut from_len,
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::WouldBlock => Ok(None),
            io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e),
        };
    }
    Ok(Some((n as usize, from.sll_pkttype)))
}

fn send_frame(sock: &OwnedFd, frame: &[u8]) -> io::Result<()> {
    // SAFETY: frame is a valid buffer of frame.len() bytes.
    let n = unsafe { libc::send(sock.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblocking(fd: i32) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we were given; results checked.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait for either descriptor (or the timeout). A hang-up counts as ready.
fn poll2(a: i32, b: i32, timeout: Duration) -> io::Result<(bool, bool)> {
    let mut fds = [
        libc::pollfd {
            fd: a,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: b,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: fds is a valid array of 2 pollfd.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok((false, false))
        } else {
            Err(e)
        };
    }
    let ready = |p: &libc::pollfd| p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
    if fds[0].revents & libc::POLLERR != 0 {
        return Err(io::Error::other(
            "capture socket failed (interface gone or down?)",
        ));
    }
    Ok((ready(&fds[0]), ready(&fds[1])))
}

/// Read what's available on stdin; `None` at end of file.
fn read_lines(buf: &mut Vec<u8>) -> io::Result<Option<Vec<String>>> {
    let mut chunk = [0u8; 1024];
    loop {
        // SAFETY: chunk is a valid buffer of its length.
        let n = unsafe { libc::read(0, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n == 0 {
            return Ok(None);
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        buf.extend_from_slice(&chunk[..n as usize]);
        if buf.len() > 64 * 1024 {
            return Err(io::Error::other("command input too long"));
        }
    }
    let mut lines = Vec::new();
    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = buf.drain(..=pos).collect();
        lines.push(String::from_utf8_lossy(&line).trim().to_string());
    }
    Ok(Some(lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_roundtrip() {
        for c in [
            Cmd::Channel(2437),
            Cmd::Hop {
                dwell_ms: 250,
                freqs: vec![2412, 2437, 2462],
            },
            Cmd::Inject,
            Cmd::Quit,
        ] {
            assert_eq!(Cmd::parse(c.to_line().trim()), Ok(c.clone()));
        }
    }

    #[test]
    fn rejects_bad_commands() {
        for bad in [
            "channel 2413",
            "channel abc",
            "hop 50 2412",
            "hop 250 ",
            "hop 250 2412,9999",
            "rm -rf /",
            "channel 2412 extra",
            "",
        ] {
            assert!(Cmd::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}

//! Switching an interface between managed and monitor mode.
//!
//! Changing the interface type needs CAP_NET_ADMIN. If the app doesn't have
//! it, it runs itself as a tiny helper through `pkexec` (the desktop password
//! prompt) for just that step: `alfa-manager --set-mode <iface> <mode>`.
//!
//! NetworkManager would fight a card it manages, so it's told to let go
//! before monitor mode and to take the card back after managed mode.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, ExitCode};

use crate::nl80211::{IfType, Nl80211};

const CAP_NET_ADMIN: u32 = 12;

/// The two modes the UI offers, as helper arguments.
pub fn parse_mode(s: &str) -> Option<IfType> {
    match s {
        "monitor" => Some(IfType::Monitor),
        "managed" => Some(IfType::Station),
        _ => None,
    }
}

fn mode_arg(mode: IfType) -> &'static str {
    if mode == IfType::Monitor {
        "monitor"
    } else {
        "managed"
    }
}

/// Switch `ifname` to `mode`, handling NetworkManager and privileges.
/// Blocks while the password prompt is open. Returns a message for the UI.
pub fn switch(ifname: &str, mode: IfType) -> Result<String, String> {
    let to_monitor = mode == IfType::Monitor;
    let nm_was_managing = nm_manages(ifname);

    if to_monitor && nm_was_managing {
        // Best effort: if this fails NetworkManager may undo the switch, which
        // the UI will show, but it shouldn't block the attempt.
        let _ = nm_set_managed(ifname, false);
    }

    let result = if has_net_admin() {
        apply(ifname, mode).map_err(|e| describe(ifname, &e))
    } else {
        run_helper(ifname, mode)
    };

    match &result {
        // Back in managed mode: let NetworkManager look after the card again.
        Ok(()) if !to_monitor && nm_present() && !nm_manages(ifname) => {
            if let Err(e) = nm_set_managed(ifname, true) {
                return Ok(format!(
                    "{ifname} is in managed mode, but NetworkManager didn't take it back: {e}"
                ));
            }
        }
        // Didn't switch: undo the hand-off so the card keeps working as before.
        Err(_) if to_monitor && nm_was_managing => {
            let _ = nm_set_managed(ifname, true);
        }
        _ => {}
    }
    result.map(|()| format!("{ifname} switched to {} mode", mode.as_str()))
}

/// The privileged part: down, change type, up. Brings the link back up even
/// if the type change fails, so a failed attempt leaves the card usable.
pub fn apply(ifname: &str, mode: IfType) -> io::Result<()> {
    let mut nl = Nl80211::connect()?;
    let iface = nl
        .interfaces()?
        .into_iter()
        .find(|i| i.name == ifname)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{ifname} is not a wireless interface"),
            )
        })?;

    set_link_up(ifname, false)?;
    let changed = if iface.iftype == mode {
        Ok(())
    } else {
        nl.set_iftype(iface.ifindex, mode)
    };
    let up = set_link_up(ifname, true);
    changed?;
    up
}

/// Entry point for `--set-mode <iface> <monitor|managed>` (run via pkexec).
pub fn helper_main(ifname: &str, mode: &str) -> ExitCode {
    let Some(mode) = parse_mode(mode) else {
        eprintln!("mode must be `monitor` or `managed`, not `{mode}`");
        return ExitCode::from(2);
    };
    match apply(ifname, mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", describe(ifname, &e));
            ExitCode::FAILURE
        }
    }
}

fn run_helper(ifname: &str, mode: IfType) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Can't locate own binary: {e}"))?;
    let out = Command::new("pkexec")
        .arg(&exe)
        .args(["--set-mode", ifname, mode_arg(mode)])
        .output()
        .map_err(|e| format!("Could not run pkexec: {e} (install it, or see README for setcap)"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(match out.status.code() {
        Some(126) => "Cancelled: the password prompt was dismissed".into(),
        Some(127) if stderr.is_empty() => "Not authorised to change the interface mode".into(),
        _ if !stderr.is_empty() => stderr,
        code => format!("Mode change failed (exit code {code:?})"),
    })
}

fn describe(ifname: &str, e: &io::Error) -> String {
    let hint = match e.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => " (needs root or CAP_NET_ADMIN)",
        Some(libc::EBUSY) => " (device busy: is another tool such as airmon-ng using it?)",
        Some(libc::EOPNOTSUPP) => " (the driver doesn't support this mode)",
        Some(libc::ERFKILL) => " (blocked by rfkill: try `rfkill unblock wifi`)",
        Some(libc::ENODEV) => " (adapter was removed)",
        _ => "",
    };
    format!("Could not switch {ifname}: {e}{hint}")
}

/// Set or clear IFF_UP with the classic SIOC[GS]IFFLAGS ioctls.
fn set_link_up(ifname: &str, up: bool) -> io::Result<()> {
    let name = ifname.as_bytes();
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad interface name",
        ));
    }
    // SAFETY: plain syscall; the result is checked.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid descriptor that we now own.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: ifreq is plain data; all-zero is a valid value.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(name) {
        *dst = src as libc::c_char;
    }
    // SAFETY: ifr is a valid ifreq with a NUL-terminated name.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: SIOCGIFFLAGS filled in the flags member of the union.
    let mut flags = unsafe { ifr.ifr_ifru.ifru_flags };
    let iff_up = libc::IFF_UP as libc::c_short;
    if up {
        flags |= iff_up;
    } else {
        flags &= !iff_up;
    }
    ifr.ifr_ifru.ifru_flags = flags;
    // SAFETY: as above.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Does this process hold CAP_NET_ADMIN (root, or `setcap` on the binary)?
pub fn has_net_admin() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| cap_eff(&s))
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN) != 0)
}

fn cap_eff(status: &str) -> Option<u64> {
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

fn nm_present() -> bool {
    nm_state_output().is_some()
}

/// Is NetworkManager running and managing this device?
fn nm_manages(ifname: &str) -> bool {
    nm_state_output().is_some_and(|out| nm_device_managed(&out, ifname))
}

fn nm_state_output() -> Option<String> {
    let out = Command::new("nmcli")
        .args(["-t", "-f", "DEVICE,STATE", "device", "status"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse `nmcli -t -f DEVICE,STATE device status` output.
fn nm_device_managed(output: &str, ifname: &str) -> bool {
    output.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(dev, state)| dev == ifname && !state.starts_with("unmanaged"))
    })
}

/// Runtime-only (not saved): a reboot gives the card back to NetworkManager.
fn nm_set_managed(ifname: &str, managed: bool) -> Result<(), String> {
    let out = Command::new("nmcli")
        .args([
            "device",
            "set",
            ifname,
            "managed",
            if managed { "yes" } else { "no" },
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr)
            .trim()
            .trim_start_matches("Error: ")
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_effective_capabilities() {
        let status = "Name:\tx\nCapInh:\t0000000000000000\nCapEff:\t0000000000001000\n";
        assert_eq!(cap_eff(status), Some(1 << CAP_NET_ADMIN));
        assert_eq!(cap_eff("Name:\tx\n"), None);
    }

    #[test]
    fn parses_networkmanager_device_states() {
        let out = "wlan0:connected\nwlx001122334455:disconnected\nwlan9:unmanaged\nlo:connected (externally)\n";
        assert!(nm_device_managed(out, "wlx001122334455"));
        assert!(nm_device_managed(out, "wlan0"));
        assert!(!nm_device_managed(out, "wlan9"));
        assert!(!nm_device_managed(out, "wlx00112233445")); // no prefix matches
    }

    #[test]
    fn helper_accepts_only_known_modes() {
        assert_eq!(parse_mode("monitor"), Some(IfType::Monitor));
        assert_eq!(parse_mode("managed"), Some(IfType::Station));
        assert_eq!(parse_mode("ap"), None);
        assert_eq!(parse_mode("monitor; rm -rf /"), None);
    }
}

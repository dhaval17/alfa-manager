//! Everything that needs root, as a closed set of validated actions.
//!
//! Each action is first tried in-process (works as root or with
//! CAP_NET_ADMIN, and for rfkill usually as a desktop user). On a permission
//! error the app re-runs itself through `pkexec` (the desktop password
//! prompt) as `alfa-manager --helper <action> <args...>`. The helper parses
//! its arguments with the same strict rules, so the root side only ever does
//! one of these few things to a real wireless interface.

use std::fs;
use std::io;
use std::process::{Command, ExitCode};

use crate::ap::channel_from_freq;
use crate::netdev;
use crate::nl80211::{IfType, Interface, Nl80211};

const CAP_NET_ADMIN: u32 = 12;
/// Highest TX power the UI offers (the kernel still applies the country limit).
pub const MAX_TXPOWER_DBM: u32 = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    SetMode {
        iface: String,
        mode: IfType,
    },
    /// `dbm: None` = automatic.
    SetTxPower {
        iface: String,
        dbm: Option<u32>,
    },
    SetCountry {
        alpha2: String,
    },
    SetMac {
        iface: String,
        mac: [u8; 6],
    },
    JoinIbss {
        iface: String,
        ssid: String,
        freq: u32,
    },
    LeaveIbss {
        iface: String,
    },
    UnblockRfkill {
        iface: String,
    },
}

impl Action {
    /// Arguments for the helper (after `--helper`).
    pub fn to_args(&self) -> Vec<String> {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect();
        match self {
            Self::SetMode { iface, mode } => v(&["mode", iface, mode_name(*mode)]),
            Self::SetTxPower { iface, dbm } => {
                let level = dbm.map_or("auto".into(), |d| d.to_string());
                v(&["txpower", iface, &level])
            }
            Self::SetCountry { alpha2 } => v(&["country", alpha2]),
            Self::SetMac { iface, mac } => v(&["mac", iface, &crate::ap::format_mac(mac)]),
            Self::JoinIbss { iface, ssid, freq } => {
                v(&["ibss-join", iface, ssid, &freq.to_string()])
            }
            Self::LeaveIbss { iface } => v(&["ibss-leave", iface]),
            Self::UnblockRfkill { iface } => v(&["rfkill-unblock", iface]),
        }
    }

    /// Strict inverse of [`Self::to_args`]: anything else is rejected.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let action = match a.as_slice() {
            ["mode", iface, mode] => Self::SetMode {
                iface: check_iface(iface)?,
                mode: parse_mode(mode).ok_or("mode must be managed, monitor or ad-hoc")?,
            },
            ["txpower", iface, level] => Self::SetTxPower {
                iface: check_iface(iface)?,
                dbm: match *level {
                    "auto" => None,
                    n => Some(
                        n.parse::<u32>()
                            .ok()
                            .filter(|d| *d <= MAX_TXPOWER_DBM)
                            .ok_or(format!("TX power must be auto or 0-{MAX_TXPOWER_DBM} dBm"))?,
                    ),
                },
            },
            ["country", code] => Self::SetCountry {
                alpha2: check_country(code)?,
            },
            ["mac", iface, mac] => Self::SetMac {
                iface: check_iface(iface)?,
                mac: netdev::parse_mac(mac)
                    .filter(netdev::is_valid_unicast)
                    .ok_or("MAC must be a unicast address like 02:11:22:33:44:55")?,
            },
            ["ibss-join", iface, ssid, freq] => Self::JoinIbss {
                iface: check_iface(iface)?,
                ssid: check_ssid(ssid)?,
                freq: freq
                    .parse::<u32>()
                    .ok()
                    .filter(|f| channel_from_freq(*f).is_some())
                    .ok_or("frequency must be a Wi-Fi channel in MHz, e.g. 2412")?,
            },
            ["ibss-leave", iface] => Self::LeaveIbss {
                iface: check_iface(iface)?,
            },
            ["rfkill-unblock", iface] => Self::UnblockRfkill {
                iface: check_iface(iface)?,
            },
            _ => return Err(format!("unknown helper action: {}", args.join(" "))),
        };
        Ok(action)
    }

    /// Short description for "in progress" messages.
    pub fn describe(&self) -> String {
        match self {
            Self::SetMode { iface, mode } => format!("Switching {iface} to {} mode", mode.as_str()),
            Self::SetTxPower {
                iface,
                dbm: Some(d),
            } => format!("Setting {iface} TX power to {d} dBm"),
            Self::SetTxPower { iface, dbm: None } => {
                format!("Setting {iface} TX power to automatic")
            }
            Self::SetCountry { alpha2 } => format!("Setting country to {alpha2}"),
            Self::SetMac { iface, mac } => {
                format!("Changing {iface} MAC to {}", crate::ap::format_mac(mac))
            }
            Self::JoinIbss { iface, ssid, .. } => {
                format!("Joining ad-hoc network \"{ssid}\" on {iface}")
            }
            Self::LeaveIbss { iface } => format!("Leaving the ad-hoc network on {iface}"),
            Self::UnblockRfkill { iface } => format!("Unblocking the radio of {iface}"),
        }
    }

    /// Message once it worked.
    pub fn done(&self) -> String {
        match self {
            Self::SetMode { iface, mode } => format!("{iface} switched to {} mode", mode.as_str()),
            Self::SetTxPower { iface, .. } => format!("{iface} TX power updated"),
            Self::SetCountry { alpha2 } => format!("Country set to {alpha2}"),
            Self::SetMac { iface, mac } => {
                format!("{iface} MAC is now {}", crate::ap::format_mac(mac))
            }
            Self::JoinIbss { ssid, .. } => format!("Joined ad-hoc network \"{ssid}\""),
            Self::LeaveIbss { iface } => format!("{iface} left the ad-hoc network"),
            Self::UnblockRfkill { iface } => format!("{iface} radio unblocked"),
        }
    }
}

pub fn mode_name(mode: IfType) -> &'static str {
    match mode {
        IfType::Monitor => "monitor",
        IfType::AdHoc => "ad-hoc",
        _ => "managed",
    }
}

pub fn parse_mode(s: &str) -> Option<IfType> {
    match s {
        "managed" => Some(IfType::Station),
        "monitor" => Some(IfType::Monitor),
        "ad-hoc" => Some(IfType::AdHoc),
        _ => None,
    }
}

pub fn check_iface(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if ok {
        Ok(name.to_string())
    } else {
        Err(format!("`{name}` is not a valid interface name"))
    }
}

pub fn check_country(code: &str) -> Result<String, String> {
    let ok = code == "00" || (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()));
    if ok {
        Ok(code.to_string())
    } else {
        Err("country must be a two-letter code like IN or US (00 = world)".into())
    }
}

pub fn check_ssid(ssid: &str) -> Result<String, String> {
    if (1..=32).contains(&ssid.len()) {
        Ok(ssid.to_string())
    } else {
        Err("network name must be 1-32 bytes".into())
    }
}

/// Do the action in this process. Needs the privileges described above.
pub fn apply(action: &Action) -> io::Result<()> {
    let mut nl = Nl80211::connect()?;
    match action {
        Action::SetCountry { alpha2 } => nl.set_reg(alpha2),
        Action::SetMode { iface, mode } => {
            let info = lookup(&mut nl, iface)?;
            netdev::set_up(iface, false)?;
            let changed = if info.iftype == *mode {
                Ok(())
            } else {
                nl.set_iftype(info.ifindex, *mode)
            };
            // Always bring it back up, even if the type change failed.
            let up = netdev::set_up(iface, true);
            changed.and(up)
        }
        Action::SetMac { iface, mac } => {
            lookup(&mut nl, iface)?;
            let was_up = netdev::is_up(iface)?;
            if was_up {
                netdev::set_up(iface, false)?;
            }
            let changed = netdev::set_mac(iface, *mac);
            let up = if was_up {
                netdev::set_up(iface, true)
            } else {
                Ok(())
            };
            changed.and(up)
        }
        Action::SetTxPower { iface, dbm } => {
            let info = lookup(&mut nl, iface)?;
            nl.set_txpower(info.ifindex, dbm.map(|d| d * 100))
        }
        Action::JoinIbss { iface, ssid, freq } => {
            let info = lookup(&mut nl, iface)?;
            nl.join_ibss(info.ifindex, ssid.as_bytes(), *freq)
        }
        Action::LeaveIbss { iface } => {
            let info = lookup(&mut nl, iface)?;
            nl.leave_ibss(info.ifindex)
        }
        Action::UnblockRfkill { iface } => {
            let info = lookup(&mut nl, iface)?;
            let rf = netdev::rfkill(info.wiphy).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no rfkill switch for this card")
            })?;
            netdev::rfkill_unblock(rf.index)
        }
    }
}

/// Only real wireless interfaces are ever touched.
fn lookup(nl: &mut Nl80211, iface: &str) -> io::Result<Interface> {
    nl.interfaces()?
        .into_iter()
        .find(|i| i.name == iface)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{iface} is not a wireless interface"),
            )
        })
}

/// Try in-process; on a permission error ask for the password via pkexec.
/// Blocks while the prompt is open.
pub fn perform(action: &Action) -> Result<(), String> {
    match apply(action) {
        Ok(()) => Ok(()),
        Err(e) if is_permission_error(&e) => run_helper(action),
        Err(e) => Err(explain(action, &e)),
    }
}

fn is_permission_error(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

fn run_helper(action: &Action) -> Result<(), String> {
    let exe =
        crate::setup::pkexec_program().map_err(|e| format!("Can't locate own binary: {e}"))?;
    let out = Command::new("pkexec")
        .arg(&exe)
        .arg("--helper")
        .args(action.to_args())
        .output()
        .map_err(|e| format!("Could not run pkexec: {e} (install it, or see README for setcap)"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(match out.status.code() {
        Some(126) => "Cancelled: the password prompt was dismissed".into(),
        Some(127) if stderr.is_empty() => "Not authorised to change the card".into(),
        _ if !stderr.is_empty() => stderr,
        code => format!("{} failed (exit code {code:?})", action.describe()),
    })
}

fn explain(action: &Action, e: &io::Error) -> String {
    let hint = match e.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => " (needs root or CAP_NET_ADMIN)",
        Some(libc::EBUSY) => " (device busy: is another tool such as airmon-ng using it?)",
        Some(libc::EOPNOTSUPP) => " (the driver doesn't support this)",
        Some(libc::ERFKILL) => " (radio is blocked: unblock it in Card settings)",
        Some(libc::ENODEV) => " (adapter was removed)",
        Some(libc::ENOLINK) | Some(libc::ENETDOWN) => " (interface is down)",
        Some(libc::EALREADY) => " (already in that state)",
        Some(libc::EINVAL) => " (the kernel rejected the value)",
        _ => "",
    };
    format!("{} failed: {e}{hint}", action.describe())
}

/// Entry point for `--helper <action> <args...>` (run as root via pkexec).
pub fn helper_main(args: &[String]) -> ExitCode {
    let action = match Action::parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match apply(&action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", explain(&action, &e));
            ExitCode::FAILURE
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn every_action_roundtrips_through_helper_args() {
        let all = [
            Action::SetMode {
                iface: "wlan0".into(),
                mode: IfType::Monitor,
            },
            Action::SetMode {
                iface: "wlan0".into(),
                mode: IfType::AdHoc,
            },
            Action::SetMode {
                iface: "wlan0".into(),
                mode: IfType::Station,
            },
            Action::SetTxPower {
                iface: "wlan0".into(),
                dbm: Some(17),
            },
            Action::SetTxPower {
                iface: "wlan0".into(),
                dbm: None,
            },
            Action::SetCountry {
                alpha2: "IN".into(),
            },
            Action::SetCountry {
                alpha2: "00".into(),
            },
            Action::SetMac {
                iface: "wlan0".into(),
                mac: [0x02, 1, 2, 3, 4, 5],
            },
            Action::JoinIbss {
                iface: "wlan0".into(),
                ssid: "my mesh".into(),
                freq: 2437,
            },
            Action::LeaveIbss {
                iface: "wlan0".into(),
            },
            Action::UnblockRfkill {
                iface: "wlan0".into(),
            },
        ];
        for a in all {
            assert_eq!(Action::parse(&a.to_args()), Ok(a.clone()), "{a:?}");
        }
    }

    #[test]
    fn helper_rejects_anything_unexpected() {
        let bad = [
            &["mode", "wlan0", "ap"][..],
            &["mode", "wlan0; rm -rf /", "monitor"],
            &["mode", "../etc", "monitor"],
            &["mode", "wlan0"],
            &["txpower", "wlan0", "31"],
            &["txpower", "wlan0", "-5"],
            &["country", "in"],
            &["country", "IND"],
            &["mac", "wlan0", "01:00:5e:00:00:01"], // multicast
            &["mac", "wlan0", "00:00:00:00:00:00"],
            &["mac", "wlan0", "zz:00:00:00:00:01"],
            &["ibss-join", "wlan0", "", "2412"],
            &["ibss-join", "wlan0", "x", "2413"],
            &["ibss-join", "wlan0", &"a".repeat(33), "2412"],
            &["reboot"],
            &[],
        ];
        for b in bad {
            assert!(Action::parse(&args(b)).is_err(), "accepted {b:?}");
        }
    }

    #[test]
    fn reads_effective_capabilities() {
        let status = "Name:\tx\nCapInh:\t0000000000000000\nCapEff:\t0000000000001000\n";
        assert_eq!(cap_eff(status), Some(1 << CAP_NET_ADMIN));
        assert_eq!(cap_eff("Name:\tx\n"), None);
    }
}

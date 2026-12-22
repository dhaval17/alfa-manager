//! Card actions as the UI uses them: the privileged change plus the
//! NetworkManager hand-off around mode switches.

use std::process::Command;

use crate::nl80211::IfType;
use crate::privileged::{self, Action};

/// Run one action (blocks while a password prompt is open).
/// Returns a message for the status bar.
pub fn execute(action: &Action) -> Result<String, String> {
    match action {
        Action::SetMode { iface, mode } => switch_mode(action, iface, *mode),
        _ => privileged::perform(action).map(|()| action.done()),
    }
}

/// NetworkManager would fight a card it manages in monitor or ad-hoc mode,
/// so it's told to let go first and to take the card back in managed mode.
fn switch_mode(action: &Action, ifname: &str, mode: IfType) -> Result<String, String> {
    let leaving_nm = mode != IfType::Station;
    let nm_was_managing = nm_manages(ifname);

    if leaving_nm && nm_was_managing {
        // Best effort: if this fails NetworkManager may undo the switch,
        // which the UI will show, but it shouldn't block the attempt.
        let _ = nm_set_managed(ifname, false);
    }

    let result = privileged::perform(action);

    match &result {
        // Back in managed mode: let NetworkManager look after the card again.
        Ok(()) if !leaving_nm && nm_present() && !nm_manages(ifname) => {
            if let Err(e) = nm_set_managed(ifname, true) {
                return Ok(format!(
                    "{ifname} is in managed mode, but NetworkManager didn't take it back: {e}"
                ));
            }
        }
        // Didn't switch: undo the hand-off so the card keeps working as before.
        Err(_) if leaving_nm && nm_was_managing => {
            let _ = nm_set_managed(ifname, true);
        }
        _ => {}
    }
    result.map(|()| action.done())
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
    fn parses_networkmanager_device_states() {
        let out = "wlan0:connected\nwlx001122334455:disconnected\nwlan9:unmanaged\nlo:connected (externally)\n";
        assert!(nm_device_managed(out, "wlx001122334455"));
        assert!(nm_device_managed(out, "wlan0"));
        assert!(!nm_device_managed(out, "wlan9"));
        assert!(!nm_device_managed(out, "wlx00112233445")); // no prefix matches
    }
}

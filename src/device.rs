//! Wireless interface details: nl80211 data plus what sysfs knows about the
//! hardware (driver, USB ids), so the Alfa card can be recognised.

use std::fs;
use std::path::Path;

use crate::ap::format_mac;
use crate::netdev::{self, DriverInfo, Rfkill};
use crate::nl80211::{ChannelInfo, IfType, Interface};

/// USB id of the RTL8187L chip used by the Alfa AWUS036H.
const RTL8187_USB_ID: (u16, u16) = (0x0bda, 0x8187);
/// MAC prefix (OUI) registered to ALFA, Inc.
const ALFA_OUI: [u8; 3] = [0x00, 0xc0, 0xca];

#[derive(Clone, Debug)]
pub struct InterfaceInfo {
    pub name: String,
    pub ifindex: u32,
    pub phy: u32,
    pub mac: [u8; 6],
    pub mode: IfType,
    pub freq: Option<u32>,
    pub txpower_dbm: Option<f32>,
    pub driver: Option<String>,
    pub usb_id: Option<(u16, u16)>,
    pub product: Option<String>,
    /// "up", "down", "dormant", ... from /sys/class/net/<if>/operstate
    pub operstate: String,
    /// IFF_UP: the admin state, which is what matters for scanning.
    pub admin_up: bool,
    /// Modes the hardware supports (empty if unknown). Filled in by the scanner.
    pub supported_modes: Vec<IfType>,
    /// Channels the hardware knows, with the country's restrictions.
    pub channels: Vec<ChannelInfo>,
    /// Factory MAC address of the hardware.
    pub perm_mac: Option<[u8; 6]>,
    pub rfkill: Option<Rfkill>,
    pub driver_info: Option<DriverInfo>,
    /// Connected network (managed) or joined ad-hoc network.
    pub ssid: Option<String>,
}

impl InterfaceInfo {
    pub fn from_nl(iface: &Interface) -> Self {
        let net = Path::new("/sys/class/net").join(&iface.name);
        let driver = fs::read_link(net.join("device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));

        // For USB adapters, device/ is the USB interface (e.g. 1-1:1.0);
        // its parent is the USB device with idVendor/idProduct.
        let usb_dev = fs::canonicalize(net.join("device"))
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let read_hex = |file: &str| {
            let dir = usb_dev.as_ref()?;
            let s = fs::read_to_string(dir.join(file)).ok()?;
            u16::from_str_radix(s.trim(), 16).ok()
        };
        let usb_id = read_hex("idVendor").zip(read_hex("idProduct"));
        let product = usb_dev
            .as_ref()
            .and_then(|d| fs::read_to_string(d.join("product")).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let operstate = fs::read_to_string(net.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let admin_up = fs::read_to_string(net.join("flags"))
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
            .is_some_and(|flags| flags & 0x1 != 0);

        Self {
            name: iface.name.clone(),
            ifindex: iface.ifindex,
            phy: iface.wiphy,
            mac: iface.mac,
            mode: iface.iftype,
            freq: iface.freq,
            txpower_dbm: iface.txpower_mbm.map(|m| m as f32 / 100.0),
            driver,
            usb_id,
            product,
            operstate,
            admin_up,
            supported_modes: Vec::new(),
            channels: Vec::new(),
            perm_mac: netdev::permanent_mac(iface.wiphy),
            rfkill: netdev::rfkill(iface.wiphy),
            driver_info: netdev::driver_info(&iface.name).ok(),
            ssid: iface
                .ssid
                .as_ref()
                .map(|s| String::from_utf8_lossy(s).into_owned()),
        }
    }

    /// Running on a MAC other than the factory one?
    pub fn mac_changed(&self) -> bool {
        self.perm_mac.is_some_and(|p| p != self.mac)
    }

    /// Whether the hardware can do `mode` (true when unknown, so we still try).
    pub fn supports(&self, mode: IfType) -> bool {
        self.supported_modes.is_empty() || self.supported_modes.contains(&mode)
    }

    pub fn supported_modes_str(&self) -> String {
        self.supported_modes
            .iter()
            .filter(|m| !matches!(m, IfType::Other(_)))
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// A pretend Alfa AWUS036H in monitor mode, for `--demo`.
    pub fn demo() -> Self {
        InterfaceInfo {
            name: "wlan1".into(),
            ifindex: 0,
            phy: 9,
            mac: [0x00, 0xc0, 0xca, 0x00, 0x00, 0x01],
            mode: IfType::Monitor,
            freq: Some(2437),
            txpower_dbm: Some(20.0),
            driver: Some("rtl8187".into()),
            usb_id: Some(RTL8187_USB_ID),
            product: Some("RTL8187_Wireless".into()),
            operstate: "unknown".into(),
            admin_up: true,
            supported_modes: vec![IfType::Station, IfType::AdHoc, IfType::Monitor],
            channels: (1..=13)
                .map(|c| crate::nl80211::ChannelInfo {
                    freq: 2407 + 5 * c,
                    disabled: false,
                    no_ir: false,
                })
                .collect(),
            perm_mac: Some([0x00, 0xc0, 0xca, 0x00, 0x00, 0x01]),
            rfkill: None,
            driver_info: None,
            ssid: None,
        }
    }

    pub fn is_rtl8187(&self) -> bool {
        self.driver.as_deref() == Some("rtl8187") || self.usb_id == Some(RTL8187_USB_ID)
    }

    pub fn is_alfa_awus036h(&self) -> bool {
        // Factory MAC: the current one may have been randomised.
        let mac = self.perm_mac.unwrap_or(self.mac);
        self.usb_id == Some(RTL8187_USB_ID) && mac[..3] == ALFA_OUI
    }

    pub fn mac_str(&self) -> String {
        format_mac(&self.mac)
    }

    /// Short name for the interface picker.
    pub fn label(&self) -> String {
        let hw = if self.is_alfa_awus036h() {
            "Alfa AWUS036H".to_string()
        } else {
            self.driver
                .clone()
                .unwrap_or_else(|| "unknown driver".into())
        };
        format!("{}  ({hw})", self.name)
    }

    /// One-line hardware/state summary.
    pub fn details(&self) -> String {
        let mut parts = Vec::new();
        if let Some(d) = &self.driver {
            parts.push(format!("driver {d}"));
        }
        if let Some((v, p)) = self.usb_id {
            match &self.product {
                Some(name) => parts.push(format!("USB {v:04x}:{p:04x} {name}")),
                None => parts.push(format!("USB {v:04x}:{p:04x}")),
            }
        }
        parts.push(format!("MAC {}", self.mac_str()));
        parts.push(format!("phy#{}", self.phy));
        parts.push(format!("mode {}", self.mode.as_str()));
        let modes = self.supported_modes_str();
        if !modes.is_empty() {
            parts.push(format!("supports {modes}"));
        }
        if let Some(ch) = self.freq.and_then(crate::ap::channel_from_freq) {
            parts.push(format!("channel {ch}"));
        }
        if let Some(tx) = self.txpower_dbm {
            parts.push(format!("TX {tx:.0} dBm"));
        }
        parts.push(self.link_state().to_string());
        parts.join("  ·  ")
    }

    /// Associated with a network right now (switching mode would drop it).
    pub fn is_connected(&self) -> bool {
        self.admin_up && self.mode != IfType::Monitor && self.operstate == "up"
    }

    /// Wi-Fi reports operstate "down" whenever it isn't associated, even with
    /// the radio up and scanning, so combine it with the admin (IFF_UP) flag.
    pub fn link_state(&self) -> &str {
        if !self.admin_up {
            return "interface down";
        }
        if self.mode == IfType::Monitor {
            return "up";
        }
        match self.operstate.as_str() {
            "up" => "connected",
            "dormant" => "connecting",
            "down" | "lowerlayerdown" => "up, not connected",
            other => other,
        }
    }
}

/// The interface carrying the default route (your internet connection).
pub fn default_route_iface() -> Option<String> {
    default_route_in(&fs::read_to_string("/proc/net/route").ok()?)
}

/// Parse /proc/net/route: the default route has destination 00000000 and
/// the gateway flag (0x2) set.
fn default_route_in(table: &str) -> Option<String> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
        (f.get(1) == Some(&"00000000") && flags & 0x2 != 0).then(|| f[0].to_string())
    })
}

/// Default choice: the Alfa card, else any RTL8187, else the first interface.
pub fn pick_default(ifaces: &[InterfaceInfo]) -> Option<&InterfaceInfo> {
    ifaces
        .iter()
        .find(|i| i.is_alfa_awus036h())
        .or_else(|| ifaces.iter().find(|i| i.is_rtl8187()))
        .or_else(|| ifaces.first())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_internet_interface() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
            wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        assert_eq!(default_route_in(table).as_deref(), Some("wlan0"));
        assert_eq!(default_route_in("Iface\tDestination\n"), None);
    }
}

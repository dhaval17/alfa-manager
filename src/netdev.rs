//! Classic network-device operations (ioctls, ethtool, rfkill) and MAC
//! address helpers. Reads need no privileges; writes need CAP_NET_ADMIN,
//! except rfkill, which desktop users can usually change themselves.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

const ETHTOOL_GDRVINFO: u32 = 0x0000_0003;
const RFKILL_OP_CHANGE: u8 = 2;

/// Driver details as reported by ethtool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverInfo {
    pub driver: String,
    pub version: String,
    pub firmware: String,
    pub bus: String,
}

/// Radio kill-switch state of a phy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rfkill {
    pub index: u32,
    /// Blocked in software (rfkill block, airplane mode) - can be undone here.
    pub soft: bool,
    /// Blocked by a physical switch - can't be undone in software.
    pub hard: bool,
}

pub(crate) fn inet_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is checked.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid descriptor that we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub(crate) fn ifreq_for(ifname: &str) -> io::Result<libc::ifreq> {
    let name = ifname.as_bytes();
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad interface name",
        ));
    }
    // SAFETY: ifreq is plain data; all-zero is a valid value.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(name) {
        *dst = src as libc::c_char;
    }
    Ok(ifr)
}

pub(crate) fn ioctl(
    sock: &OwnedFd,
    request: libc::c_ulong,
    ifr: &mut libc::ifreq,
) -> io::Result<()> {
    // SAFETY: ifr is a valid ifreq with a NUL-terminated name; the request
    // types used here only read or write within the ifreq (or ifru_data).
    if unsafe { libc::ioctl(sock.as_raw_fd(), request, ifr as *mut libc::ifreq) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Is IFF_UP set?
pub fn is_up(ifname: &str) -> io::Result<bool> {
    let sock = inet_socket()?;
    let mut ifr = ifreq_for(ifname)?;
    ioctl(&sock, libc::SIOCGIFFLAGS, &mut ifr)?;
    // SAFETY: SIOCGIFFLAGS filled in the flags member of the union.
    let flags = unsafe { ifr.ifr_ifru.ifru_flags };
    Ok(flags & libc::IFF_UP as libc::c_short != 0)
}

/// Set or clear IFF_UP.
pub fn set_up(ifname: &str, up: bool) -> io::Result<()> {
    let sock = inet_socket()?;
    let mut ifr = ifreq_for(ifname)?;
    ioctl(&sock, libc::SIOCGIFFLAGS, &mut ifr)?;
    // SAFETY: SIOCGIFFLAGS filled in the flags member of the union.
    let mut flags = unsafe { ifr.ifr_ifru.ifru_flags };
    let iff_up = libc::IFF_UP as libc::c_short;
    if up {
        flags |= iff_up;
    } else {
        flags &= !iff_up;
    }
    ifr.ifr_ifru.ifru_flags = flags;
    ioctl(&sock, libc::SIOCSIFFLAGS, &mut ifr)
}

/// Change the interface's MAC address. Most drivers want it down first.
pub fn set_mac(ifname: &str, mac: [u8; 6]) -> io::Result<()> {
    let sock = inet_socket()?;
    let mut ifr = ifreq_for(ifname)?;
    // SAFETY: sockaddr is plain data; all-zero is a valid value.
    let mut addr: libc::sockaddr = unsafe { std::mem::zeroed() };
    addr.sa_family = libc::ARPHRD_ETHER;
    for (dst, &src) in addr.sa_data.iter_mut().zip(&mac) {
        *dst = src as libc::c_char;
    }
    ifr.ifr_ifru.ifru_hwaddr = addr;
    ioctl(&sock, libc::SIOCSIFHWADDR, &mut ifr)
}

/// Give an interface an IPv4 address and netmask (SIOCSIFADDR / SIOCSIFNETMASK).
pub fn set_ipv4(ifname: &str, addr: [u8; 4], mask: [u8; 4]) -> io::Result<()> {
    let sock = inet_socket()?;
    for (request, ip) in [(libc::SIOCSIFADDR, addr), (libc::SIOCSIFNETMASK, mask)] {
        let mut ifr = ifreq_for(ifname)?;
        // SAFETY: sockaddr_in is plain data; all-zero is a valid value.
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr.s_addr = u32::from_ne_bytes(ip); // bytes already in network order
        // SAFETY: sockaddr_in fits in the union's sockaddr member (both 16 bytes).
        ifr.ifr_ifru.ifru_addr =
            unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) };
        ioctl(&sock, request, &mut ifr)?;
    }
    Ok(())
}

/// The interface's current MAC address.
pub fn hw_addr(ifname: &str) -> io::Result<[u8; 6]> {
    let sock = inet_socket()?;
    let mut ifr = ifreq_for(ifname)?;
    ioctl(&sock, libc::SIOCGIFHWADDR, &mut ifr)?;
    // SAFETY: SIOCGIFHWADDR filled in the hwaddr member of the union.
    let data = unsafe { ifr.ifr_ifru.ifru_hwaddr.sa_data };
    let mut mac = [0u8; 6];
    for (dst, src) in mac.iter_mut().zip(data) {
        *dst = src as u8;
    }
    Ok(mac)
}

/// Driver name/version, firmware and bus via ETHTOOL_GDRVINFO.
pub fn driver_info(ifname: &str) -> io::Result<DriverInfo> {
    #[repr(C)]
    struct EthtoolDrvinfo {
        cmd: u32,
        driver: [u8; 32],
        version: [u8; 32],
        fw_version: [u8; 32],
        bus_info: [u8; 32],
        erom_version: [u8; 32],
        reserved2: [u8; 12],
        n_priv_flags: u32,
        n_stats: u32,
        testinfo_len: u32,
        eedump_len: u32,
        regdump_len: u32,
    }
    // SAFETY: plain data; all-zero is a valid value.
    let mut info: EthtoolDrvinfo = unsafe { std::mem::zeroed() };
    info.cmd = ETHTOOL_GDRVINFO;

    let sock = inet_socket()?;
    let mut ifr = ifreq_for(ifname)?;
    ifr.ifr_ifru.ifru_data = (&mut info as *mut EthtoolDrvinfo).cast();
    ioctl(&sock, libc::SIOCETHTOOL, &mut ifr)?;

    let text = |b: &[u8]| {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).trim().to_string()
    };
    Ok(DriverInfo {
        driver: text(&info.driver),
        version: text(&info.version),
        firmware: text(&info.fw_version),
        bus: text(&info.bus_info),
    })
}

fn phy_dir(phy: u32) -> PathBuf {
    PathBuf::from(format!("/sys/class/ieee80211/phy{phy}"))
}

/// The address burned into the hardware (what "restore" goes back to).
pub fn permanent_mac(phy: u32) -> Option<[u8; 6]> {
    let s = fs::read_to_string(phy_dir(phy).join("macaddress")).ok()?;
    parse_mac(s.trim())
}

/// rfkill state for a phy, from /sys/class/ieee80211/phyN/rfkillM/.
pub fn rfkill(phy: u32) -> Option<Rfkill> {
    let dir = fs::read_dir(phy_dir(phy)).ok()?;
    let entry = dir
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("rfkill"))?;
    let name = entry.file_name().to_string_lossy().into_owned();
    let index = name.trim_start_matches("rfkill").parse().ok()?;
    let flag = |file: &str| {
        fs::read_to_string(entry.path().join(file))
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
    };
    Some(Rfkill {
        index,
        soft: flag("soft"),
        hard: flag("hard"),
    })
}

/// Clear the software block on one rfkill device through /dev/rfkill.
/// Desktop sessions normally get write access to it, so no root needed.
pub fn rfkill_unblock(index: u32) -> io::Result<()> {
    // struct rfkill_event (v1, 8 bytes): idx u32, type u8, op u8, soft u8, hard u8
    let mut event = [0u8; 8];
    event[..4].copy_from_slice(&index.to_ne_bytes());
    event[5] = RFKILL_OP_CHANGE;
    event[6] = 0; // soft = unblocked
    OpenOptions::new()
        .write(true)
        .open("/dev/rfkill")?
        .write_all(&event)
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (dst, p) in mac.iter_mut().zip(parts) {
        if p.len() != 2 {
            return None;
        }
        *dst = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// Usable as an interface address: unicast and not all zeros.
pub fn is_valid_unicast(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 == 0 && mac.iter().any(|&b| b != 0)
}

/// A random MAC. With `vendor`, keep that 3-byte prefix (looks like the
/// same make of card); without, make a "locally administered" address.
pub fn random_mac(vendor: Option<[u8; 3]>) -> io::Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    fs::File::open("/dev/urandom")?.read_exact(&mut mac)?;
    match vendor {
        Some(oui) => mac[..3].copy_from_slice(&oui),
        // unicast (bit 0 clear) + locally administered (bit 1 set)
        None => mac[0] = (mac[0] & 0xfc) | 0x02,
    }
    if !is_valid_unicast(&mac) {
        mac[5] = 1;
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macs() {
        assert_eq!(
            parse_mac("00:c0:ca:01:02:0a"),
            Some([0, 0xc0, 0xca, 1, 2, 0x0a])
        );
        assert_eq!(
            parse_mac("00-C0-CA-01-02-0A"),
            Some([0, 0xc0, 0xca, 1, 2, 0x0a])
        );
        assert_eq!(parse_mac("00:c0:ca:01:02"), None);
        assert_eq!(parse_mac("00:c0:ca:01:02:0g"), None);
        assert_eq!(parse_mac("0:c0:ca:01:02:0a"), None);
    }

    #[test]
    fn random_macs_are_valid() {
        for _ in 0..50 {
            let m = random_mac(None).unwrap();
            assert!(is_valid_unicast(&m));
            assert_eq!(m[0] & 0x02, 0x02, "locally administered");
            let v = random_mac(Some([0x00, 0xc0, 0xca])).unwrap();
            assert_eq!(&v[..3], &[0x00, 0xc0, 0xca]);
        }
        assert!(!is_valid_unicast(&[0x01, 0, 0, 0, 0, 1]), "multicast");
        assert!(!is_valid_unicast(&[0; 6]));
    }

    #[test]
    fn rejects_bad_interface_names() {
        assert!(ifreq_for("").is_err());
        assert!(ifreq_for("a-name-way-too-long-for-linux").is_err());
        assert!(ifreq_for("wlan0").is_ok());
    }
}

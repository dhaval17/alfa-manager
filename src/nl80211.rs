//! A small nl80211 client over raw generic netlink.
//!
//! Only what the app needs: list wireless interfaces, read the kernel's scan
//! cache (works unprivileged) and trigger a scan (needs CAP_NET_ADMIN).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NETLINK_GENERIC: i32 = 16;

const NLMSG_HDR_LEN: usize = 16;
const GENL_HDR_LEN: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NL80211_CMD_GET_WIPHY: u8 = 1;
const NL80211_CMD_SET_WIPHY: u8 = 2;
const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_SET_INTERFACE: u8 = 6;
const NL80211_CMD_GET_SCAN: u8 = 32;
const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
const NL80211_CMD_REQ_SET_REG: u8 = 27;
const NL80211_CMD_GET_REG: u8 = 31;
const NL80211_CMD_JOIN_IBSS: u8 = 43;
const NL80211_CMD_LEAVE_IBSS: u8 = 44;
const NL80211_CMD_SET_CHANNEL: u8 = 65;

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_WIPHY_BANDS: u16 = 22;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_SUPPORTED_IFTYPES: u16 = 32;
const NL80211_ATTR_REG_ALPHA2: u16 = 33;
const NL80211_ATTR_REG_RULES: u16 = 34;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_WIPHY_CHANNEL_TYPE: u16 = 39;
const NL80211_ATTR_SCAN_FREQUENCIES: u16 = 44;
const NL80211_ATTR_SCAN_SSIDS: u16 = 45;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_SSID: u16 = 52;
const NL80211_ATTR_WIPHY_TX_POWER_SETTING: u16 = 97;
const NL80211_ATTR_WIPHY_TX_POWER_LEVEL: u16 = 98;
const NL80211_ATTR_SPLIT_WIPHY_DUMP: u16 = 174;

const NL80211_CHAN_NO_HT: u32 = 0;
const NL80211_BAND_ATTR_FREQS: u16 = 1;
const NL80211_FREQUENCY_ATTR_FREQ: u16 = 1;
const NL80211_FREQUENCY_ATTR_DISABLED: u16 = 2;
const NL80211_FREQUENCY_ATTR_NO_IR: u16 = 3;

// enum nl80211_tx_power_setting
const NL80211_TX_POWER_AUTOMATIC: u32 = 0;
const NL80211_TX_POWER_FIXED: u32 = 2;

// enum nl80211_reg_rule_attr
const NL80211_ATTR_REG_RULE_FLAGS: u16 = 1;
const NL80211_ATTR_FREQ_RANGE_START: u16 = 2;
const NL80211_ATTR_FREQ_RANGE_END: u16 = 3;
const NL80211_ATTR_FREQ_RANGE_MAX_BW: u16 = 4;
const NL80211_ATTR_POWER_RULE_MAX_EIRP: u16 = 6;

/// Regulatory rule flags (`enum nl80211_reg_rule_flags`).
pub const RRF_NO_OFDM: u32 = 1 << 0;
pub const RRF_DFS: u32 = 1 << 4;
pub const RRF_NO_IR: u32 = 1 << 7;

const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_BEACON_INTERVAL: u16 = 4;
const NL80211_BSS_CAPABILITY: u16 = 5;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_SIGNAL_MBM: u16 = 7;
const NL80211_BSS_SIGNAL_UNSPEC: u16 = 8;
const NL80211_BSS_STATUS: u16 = 9;
const NL80211_BSS_SEEN_MS_AGO: u16 = 10;
const NL80211_BSS_BEACON_IES: u16 = 11;

/// Interface mode (`enum nl80211_iftype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfType {
    AdHoc,
    Station,
    Ap,
    Monitor,
    Mesh,
    Other(u32),
}

impl IfType {
    fn from_raw(v: u32) -> Self {
        match v {
            1 => Self::AdHoc,
            2 => Self::Station,
            3 => Self::Ap,
            6 => Self::Monitor,
            7 => Self::Mesh,
            other => Self::Other(other),
        }
    }

    pub fn to_raw(self) -> u32 {
        match self {
            Self::AdHoc => 1,
            Self::Station => 2,
            Self::Ap => 3,
            Self::Monitor => 6,
            Self::Mesh => 7,
            Self::Other(v) => v,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AdHoc => "ad-hoc",
            Self::Station => "managed",
            Self::Ap => "AP",
            Self::Monitor => "monitor",
            Self::Mesh => "mesh",
            Self::Other(_) => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub ifindex: u32,
    pub name: String,
    pub wiphy: u32,
    pub iftype: IfType,
    pub mac: [u8; 6],
    pub freq: Option<u32>,
    pub txpower_mbm: Option<u32>,
    /// Network the interface is connected to / IBSS it joined.
    pub ssid: Option<Vec<u8>>,
}

/// A channel the hardware knows about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    pub freq: u32,
    /// Not usable under the current country rules.
    pub disabled: bool,
    /// Listen-only (no transmitting) under the current country rules.
    pub no_ir: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WiphyCaps {
    pub iftypes: Vec<IfType>,
    pub channels: Vec<ChannelInfo>,
}

/// One frequency range of a regulatory domain.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RegRule {
    pub start_khz: u32,
    pub end_khz: u32,
    pub max_bw_khz: u32,
    pub max_eirp_mbm: u32,
    pub flags: u32,
}

/// The kernel's current regulatory domain (country rules).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RegDomain {
    /// ISO country code, or "00" for the restrictive world domain.
    pub alpha2: String,
    pub rules: Vec<RegRule>,
}

/// One entry of the kernel's BSS (scan result) cache, undecoded.
#[derive(Clone, Debug, Default)]
pub struct RawBss {
    pub bssid: [u8; 6],
    pub freq: u32,
    pub beacon_interval: u16,
    pub capability: u16,
    pub ies: Vec<u8>,
    pub signal_mbm: Option<i32>,
    pub signal_unspec: Option<u8>,
    pub status: Option<u32>,
    pub seen_ms_ago: Option<u32>,
}

pub struct Nl80211 {
    fd: OwnedFd,
    family: u16,
    seq: u32,
    buf: Vec<u8>,
}

impl Nl80211 {
    pub fn connect() -> io::Result<Self> {
        // SAFETY: plain syscalls; every return value is checked.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, valid descriptor that we now own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: sockaddr_nl is plain data; all-zero is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: addr is a valid sockaddr_nl of the given size.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        // A lost reply must not wedge the scanner thread forever.
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        // SAFETY: tv is a valid timeval of the given size.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut nl = Self {
            fd,
            family: 0,
            seq: 0,
            buf: vec![0; 256 * 1024],
        };
        nl.family = nl.resolve_family("nl80211")?;
        Ok(nl)
    }

    fn resolve_family(&mut self, name: &str) -> io::Result<u16> {
        let mut attrs = Vec::new();
        let mut cname = name.as_bytes().to_vec();
        cname.push(0);
        put_attr(&mut attrs, CTRL_ATTR_FAMILY_NAME, &cname);
        let replies = self.request(GENL_ID_CTRL, 0, CTRL_CMD_GETFAMILY, 1, &attrs)?;
        replies
            .iter()
            .flat_map(|m| attrs_iter(m))
            .find(|(ty, _)| *ty == CTRL_ATTR_FAMILY_ID)
            .and_then(|(_, v)| read_u16(v))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "nl80211 not available"))
    }

    /// All wireless interfaces that have a netdev (skips P2P-device wdevs).
    pub fn interfaces(&mut self) -> io::Result<Vec<Interface>> {
        let replies = self.request(self.family, NLM_F_DUMP, NL80211_CMD_GET_INTERFACE, 0, &[])?;
        let mut out = Vec::new();
        for msg in &replies {
            let mut ifindex = None;
            let mut name = None;
            let mut iface = Interface {
                ifindex: 0,
                name: String::new(),
                wiphy: 0,
                iftype: IfType::Other(0),
                mac: [0; 6],
                freq: None,
                txpower_mbm: None,
                ssid: None,
            };
            for (ty, val) in attrs_iter(msg) {
                match ty {
                    NL80211_ATTR_IFINDEX => ifindex = read_u32(val),
                    NL80211_ATTR_IFNAME => name = Some(read_cstr(val)),
                    NL80211_ATTR_WIPHY => iface.wiphy = read_u32(val).unwrap_or(0),
                    NL80211_ATTR_IFTYPE => {
                        iface.iftype = IfType::from_raw(read_u32(val).unwrap_or(0))
                    }
                    NL80211_ATTR_MAC => iface.mac = read_mac(val).unwrap_or_default(),
                    NL80211_ATTR_WIPHY_FREQ => iface.freq = read_u32(val),
                    NL80211_ATTR_WIPHY_TX_POWER_LEVEL => iface.txpower_mbm = read_u32(val),
                    NL80211_ATTR_SSID if !val.is_empty() => iface.ssid = Some(val.to_vec()),
                    _ => {}
                }
            }
            if let (Some(idx), Some(n)) = (ifindex, name) {
                iface.ifindex = idx;
                iface.name = n;
                out.push(iface);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// What the hardware behind `wiphy` can do: interface modes and channels
    /// (needs no privileges).
    pub fn wiphy_caps(&mut self, wiphy: u32) -> io::Result<WiphyCaps> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
        // Split dumps keep big wiphys (many bands/channels) under the message size.
        put_attr(&mut attrs, NL80211_ATTR_SPLIT_WIPHY_DUMP, &[]);
        let replies = self.request(self.family, NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0, &attrs)?;
        Ok(parse_wiphy_caps(&replies, wiphy))
    }

    /// Tune the interface (monitor mode) to a channel. Needs CAP_NET_ADMIN.
    pub fn set_channel(&mut self, ifindex: u32, freq: u32) -> io::Result<()> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        put_attr(&mut attrs, NL80211_ATTR_WIPHY_FREQ, &freq.to_ne_bytes());
        put_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_CHANNEL_TYPE,
            &NL80211_CHAN_NO_HT.to_ne_bytes(),
        );
        self.request(self.family, 0, NL80211_CMD_SET_CHANNEL, 0, &attrs)?;
        Ok(())
    }

    /// Change an interface's type (e.g. managed -> monitor). Needs
    /// CAP_NET_ADMIN, and most drivers want the interface down first.
    pub fn set_iftype(&mut self, ifindex: u32, iftype: IfType) -> io::Result<()> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        put_attr(
            &mut attrs,
            NL80211_ATTR_IFTYPE,
            &iftype.to_raw().to_ne_bytes(),
        );
        self.request(self.family, 0, NL80211_CMD_SET_INTERFACE, 0, &attrs)?;
        Ok(())
    }

    /// Set transmit power in mBm (dBm x 100), or `None` for automatic.
    /// Needs CAP_NET_ADMIN; the kernel caps it at the regulatory limit.
    pub fn set_txpower(&mut self, ifindex: u32, mbm: Option<u32>) -> io::Result<()> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        match mbm {
            Some(level) => {
                put_attr(
                    &mut attrs,
                    NL80211_ATTR_WIPHY_TX_POWER_SETTING,
                    &NL80211_TX_POWER_FIXED.to_ne_bytes(),
                );
                put_attr(
                    &mut attrs,
                    NL80211_ATTR_WIPHY_TX_POWER_LEVEL,
                    &level.to_ne_bytes(),
                );
            }
            None => put_attr(
                &mut attrs,
                NL80211_ATTR_WIPHY_TX_POWER_SETTING,
                &NL80211_TX_POWER_AUTOMATIC.to_ne_bytes(),
            ),
        }
        self.request(self.family, 0, NL80211_CMD_SET_WIPHY, 0, &attrs)?;
        Ok(())
    }

    /// The global regulatory domain. Needs no privileges.
    pub fn get_reg(&mut self) -> io::Result<RegDomain> {
        let replies = self.request(self.family, 0, NL80211_CMD_GET_REG, 0, &[])?;
        Ok(parse_reg(&replies))
    }

    /// Ask the kernel to use a country's rules ("00" = world). Needs CAP_NET_ADMIN.
    pub fn set_reg(&mut self, alpha2: &str) -> io::Result<()> {
        let mut code = alpha2.as_bytes().to_vec();
        code.push(0);
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_REG_ALPHA2, &code);
        self.request(self.family, 0, NL80211_CMD_REQ_SET_REG, 0, &attrs)?;
        Ok(())
    }

    /// Join (or start) an open ad-hoc network. Interface must be in ad-hoc mode and up.
    pub fn join_ibss(&mut self, ifindex: u32, ssid: &[u8], freq: u32) -> io::Result<()> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        put_attr(&mut attrs, NL80211_ATTR_SSID, ssid);
        put_attr(&mut attrs, NL80211_ATTR_WIPHY_FREQ, &freq.to_ne_bytes());
        self.request(self.family, 0, NL80211_CMD_JOIN_IBSS, 0, &attrs)?;
        Ok(())
    }

    pub fn leave_ibss(&mut self, ifindex: u32) -> io::Result<()> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        self.request(self.family, 0, NL80211_CMD_LEAVE_IBSS, 0, &attrs)?;
        Ok(())
    }

    /// Read the kernel's cached scan results. Needs no privileges.
    pub fn scan_results(&mut self, ifindex: u32) -> io::Result<Vec<RawBss>> {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        let replies = self.request(self.family, NLM_F_DUMP, NL80211_CMD_GET_SCAN, 0, &attrs)?;

        let mut out = Vec::new();
        for msg in &replies {
            for (ty, val) in attrs_iter(msg) {
                if ty != NL80211_ATTR_BSS {
                    continue;
                }
                let mut bss = RawBss::default();
                let mut beacon_ies = Vec::new();
                for (bty, bval) in attrs_iter(val) {
                    match bty {
                        NL80211_BSS_BSSID => bss.bssid = read_mac(bval).unwrap_or_default(),
                        NL80211_BSS_FREQUENCY => bss.freq = read_u32(bval).unwrap_or(0),
                        NL80211_BSS_BEACON_INTERVAL => {
                            bss.beacon_interval = read_u16(bval).unwrap_or(0)
                        }
                        NL80211_BSS_CAPABILITY => bss.capability = read_u16(bval).unwrap_or(0),
                        NL80211_BSS_INFORMATION_ELEMENTS => bss.ies = bval.to_vec(),
                        NL80211_BSS_BEACON_IES => beacon_ies = bval.to_vec(),
                        NL80211_BSS_SIGNAL_MBM => bss.signal_mbm = read_u32(bval).map(|v| v as i32),
                        NL80211_BSS_SIGNAL_UNSPEC => bss.signal_unspec = bval.first().copied(),
                        NL80211_BSS_STATUS => bss.status = read_u32(bval),
                        NL80211_BSS_SEEN_MS_AGO => bss.seen_ms_ago = read_u32(bval),
                        _ => {}
                    }
                }
                if bss.ies.is_empty() {
                    bss.ies = beacon_ies;
                }
                out.push(bss);
            }
        }
        Ok(out)
    }

    /// Start an active scan (wildcard SSID), on `freqs` only if given (much
    /// faster). Needs CAP_NET_ADMIN, otherwise fails with EPERM. Results land
    /// in the cache shortly after.
    pub fn trigger_scan(&mut self, ifindex: u32, freqs: &[u32]) -> io::Result<()> {
        let mut ssids = Vec::new();
        put_attr(&mut ssids, 1, &[]); // one empty SSID = probe for everything
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        put_attr(&mut attrs, NL80211_ATTR_SCAN_SSIDS, &ssids);
        if !freqs.is_empty() {
            let mut list = Vec::new();
            for (i, f) in freqs.iter().enumerate() {
                put_attr(&mut list, i as u16, &f.to_ne_bytes());
            }
            put_attr(&mut attrs, NL80211_ATTR_SCAN_FREQUENCIES, &list);
        }
        self.request(self.family, 0, NL80211_CMD_TRIGGER_SCAN, 0, &attrs)?;
        Ok(())
    }

    /// Send one request and collect the generic-netlink payloads (attributes,
    /// past the genl header) of every reply until DONE or the ACK.
    fn request(
        &mut self,
        msg_type: u16,
        flags: u16,
        cmd: u8,
        version: u8,
        attrs: &[u8],
    ) -> io::Result<Vec<Vec<u8>>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        // Dumps end with NLMSG_DONE; everything else gets an explicit ACK.
        let flags = flags | NLM_F_REQUEST | if dump { 0 } else { NLM_F_ACK };

        let len = NLMSG_HDR_LEN + GENL_HDR_LEN + attrs.len();
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&(len as u32).to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes()); // port id: let the kernel fill it in
        msg.extend_from_slice(&[cmd, version, 0, 0]);
        msg.extend_from_slice(attrs);

        // SAFETY: msg is a valid buffer of msg.len() bytes.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut out = Vec::new();
        loop {
            // SAFETY: buf is a valid writable buffer of buf.len() bytes.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let data = &self.buf[..n as usize];
            let mut off = 0;
            while off + NLMSG_HDR_LEN <= data.len() {
                let mlen = read_u32(&data[off..off + 4]).unwrap_or(0) as usize;
                if mlen < NLMSG_HDR_LEN || off + mlen > data.len() {
                    break;
                }
                let mtype = read_u16(&data[off + 4..off + 6]).unwrap_or(0);
                let mseq = read_u32(&data[off + 8..off + 12]).unwrap_or(0);
                let body = &data[off + NLMSG_HDR_LEN..off + mlen];
                off += align4(mlen);
                if mseq != seq {
                    continue; // stale reply to an earlier, timed-out request
                }
                match mtype {
                    NLMSG_ERROR => {
                        let errno = read_u32(body).map(|v| v as i32).unwrap_or(0);
                        return if errno == 0 {
                            Ok(out)
                        } else {
                            Err(io::Error::from_raw_os_error(-errno))
                        };
                    }
                    NLMSG_DONE => {
                        let errno = read_u32(body).map(|v| v as i32).unwrap_or(0);
                        return if errno < 0 {
                            Err(io::Error::from_raw_os_error(-errno))
                        } else {
                            Ok(out)
                        };
                    }
                    _ if body.len() >= GENL_HDR_LEN => out.push(body[GENL_HDR_LEN..].to_vec()),
                    _ => {}
                }
            }
        }
    }
}

fn parse_wiphy_caps(replies: &[Vec<u8>], wiphy: u32) -> WiphyCaps {
    let mut caps = WiphyCaps::default();
    for msg in replies {
        if attrs_iter(msg)
            .find(|(ty, _)| *ty == NL80211_ATTR_WIPHY)
            .and_then(|(_, v)| read_u32(v))
            != Some(wiphy)
        {
            continue;
        }
        for (ty, val) in attrs_iter(msg) {
            match ty {
                // Nested flags: each attribute's type is an nl80211_iftype.
                NL80211_ATTR_SUPPORTED_IFTYPES => {
                    for (t, _) in attrs_iter(val) {
                        let t = IfType::from_raw(u32::from(t));
                        if !caps.iftypes.contains(&t) {
                            caps.iftypes.push(t);
                        }
                    }
                }
                // bands -> band -> FREQS -> freq entry -> FREQ/DISABLED/NO_IR
                NL80211_ATTR_WIPHY_BANDS => {
                    for (_, band) in attrs_iter(val) {
                        for (bt, freqs) in attrs_iter(band) {
                            if bt != NL80211_BAND_ATTR_FREQS {
                                continue;
                            }
                            for (_, entry) in attrs_iter(freqs) {
                                let mut ch = ChannelInfo {
                                    freq: 0,
                                    disabled: false,
                                    no_ir: false,
                                };
                                for (ft, fv) in attrs_iter(entry) {
                                    match ft {
                                        NL80211_FREQUENCY_ATTR_FREQ => {
                                            ch.freq = read_u32(fv).unwrap_or(0)
                                        }
                                        NL80211_FREQUENCY_ATTR_DISABLED => ch.disabled = true,
                                        NL80211_FREQUENCY_ATTR_NO_IR => ch.no_ir = true,
                                        _ => {}
                                    }
                                }
                                if ch.freq != 0 && !caps.channels.iter().any(|c| c.freq == ch.freq)
                                {
                                    caps.channels.push(ch);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    caps.channels.sort_by_key(|c| c.freq);
    caps
}

fn parse_reg(replies: &[Vec<u8>]) -> RegDomain {
    let mut reg = RegDomain::default();
    for msg in replies {
        for (ty, val) in attrs_iter(msg) {
            match ty {
                NL80211_ATTR_REG_ALPHA2 => reg.alpha2 = read_cstr(val),
                NL80211_ATTR_REG_RULES => {
                    for (_, rule_attrs) in attrs_iter(val) {
                        let mut rule = RegRule::default();
                        for (rt, rv) in attrs_iter(rule_attrs) {
                            let v = read_u32(rv).unwrap_or(0);
                            match rt {
                                NL80211_ATTR_REG_RULE_FLAGS => rule.flags = v,
                                NL80211_ATTR_FREQ_RANGE_START => rule.start_khz = v,
                                NL80211_ATTR_FREQ_RANGE_END => rule.end_khz = v,
                                NL80211_ATTR_FREQ_RANGE_MAX_BW => rule.max_bw_khz = v,
                                NL80211_ATTR_POWER_RULE_MAX_EIRP => rule.max_eirp_mbm = v,
                                _ => {}
                            }
                        }
                        reg.rules.push(rule);
                    }
                }
                _ => {}
            }
        }
    }
    reg
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn put_attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = (4 + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align4(buf.len()), 0);
}

/// Iterate netlink attributes as (type, payload), nested flag masked off.
pub fn attrs_iter(data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = 0;
    std::iter::from_fn(move || {
        if off + 4 > data.len() {
            return None;
        }
        let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([data[off + 2], data[off + 3]]) & 0x3fff;
        if len < 4 || off + len > data.len() {
            return None;
        }
        let val = &data[off + 4..off + len];
        off += align4(len);
        Some((ty, val))
    })
}

fn read_u16(v: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(v.get(..2)?.try_into().ok()?))
}

fn read_u32(v: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(v.get(..4)?.try_into().ok()?))
}

fn read_mac(v: &[u8]) -> Option<[u8; 6]> {
    v.get(..6)?.try_into().ok()
}

fn read_cstr(v: &[u8]) -> String {
    let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attrs_roundtrip_with_padding() {
        let mut buf = Vec::new();
        put_attr(&mut buf, 3, &7u32.to_ne_bytes());
        put_attr(&mut buf, 4, b"wlan0\0"); // 6 bytes -> padded to 8
        put_attr(&mut buf, 1, &[]);
        let got: Vec<_> = attrs_iter(&buf).collect();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], (3, &7u32.to_ne_bytes()[..]));
        assert_eq!(read_cstr(got[1].1), "wlan0");
        assert_eq!(got[2], (1, &[][..]));
    }

    #[test]
    fn iftype_raw_roundtrip() {
        for t in [
            IfType::AdHoc,
            IfType::Station,
            IfType::Ap,
            IfType::Monitor,
            IfType::Mesh,
        ] {
            assert_eq!(IfType::from_raw(t.to_raw()), t);
        }
        assert_eq!(IfType::Monitor.to_raw(), 6);
        assert_eq!(IfType::Station.to_raw(), 2);
    }

    #[test]
    fn parses_wiphy_modes_and_channels() {
        let freq = |f: u32, flags: &[u16]| {
            let mut e = Vec::new();
            put_attr(&mut e, NL80211_FREQUENCY_ATTR_FREQ, &f.to_ne_bytes());
            for &fl in flags {
                put_attr(&mut e, fl, &[]);
            }
            e
        };
        let mut freqs = Vec::new();
        put_attr(&mut freqs, 0, &freq(2412, &[]));
        put_attr(&mut freqs, 1, &freq(2467, &[NL80211_FREQUENCY_ATTR_NO_IR]));
        put_attr(
            &mut freqs,
            2,
            &freq(2484, &[NL80211_FREQUENCY_ATTR_DISABLED]),
        );
        let mut band = Vec::new();
        put_attr(&mut band, NL80211_BAND_ATTR_FREQS, &freqs);
        let mut bands = Vec::new();
        put_attr(&mut bands, 0, &band);
        let mut iftypes = Vec::new();
        put_attr(&mut iftypes, 2, &[]);
        put_attr(&mut iftypes, 6, &[]);

        let mut msg1 = Vec::new(); // split dump: modes in one message...
        put_attr(&mut msg1, NL80211_ATTR_WIPHY, &8u32.to_ne_bytes());
        put_attr(&mut msg1, NL80211_ATTR_SUPPORTED_IFTYPES, &iftypes);
        let mut msg2 = Vec::new(); // ...channels in another
        put_attr(&mut msg2, NL80211_ATTR_WIPHY, &8u32.to_ne_bytes());
        put_attr(&mut msg2, NL80211_ATTR_WIPHY_BANDS, &bands);
        let mut other = Vec::new(); // a different phy is ignored
        put_attr(&mut other, NL80211_ATTR_WIPHY, &4u32.to_ne_bytes());
        put_attr(&mut other, NL80211_ATTR_WIPHY_BANDS, &bands);

        let caps = parse_wiphy_caps(&[msg1, msg2, other], 8);
        assert_eq!(caps.iftypes, vec![IfType::Station, IfType::Monitor]);
        assert_eq!(caps.channels.len(), 3);
        assert!(!caps.channels[0].disabled && !caps.channels[0].no_ir);
        assert!(caps.channels[1].no_ir);
        assert!(caps.channels[2].disabled);
    }

    #[test]
    fn parses_regulatory_domain() {
        let rule = |start: u32, end: u32, eirp: u32, flags: u32| {
            let mut r = Vec::new();
            put_attr(&mut r, NL80211_ATTR_REG_RULE_FLAGS, &flags.to_ne_bytes());
            put_attr(&mut r, NL80211_ATTR_FREQ_RANGE_START, &start.to_ne_bytes());
            put_attr(&mut r, NL80211_ATTR_FREQ_RANGE_END, &end.to_ne_bytes());
            put_attr(
                &mut r,
                NL80211_ATTR_FREQ_RANGE_MAX_BW,
                &40_000u32.to_ne_bytes(),
            );
            put_attr(
                &mut r,
                NL80211_ATTR_POWER_RULE_MAX_EIRP,
                &eirp.to_ne_bytes(),
            );
            r
        };
        let mut rules = Vec::new();
        put_attr(&mut rules, 0, &rule(2_402_000, 2_472_000, 2000, 0));
        put_attr(&mut rules, 1, &rule(2_457_000, 2_482_000, 2000, RRF_NO_IR));
        let mut msg = Vec::new();
        put_attr(&mut msg, NL80211_ATTR_REG_ALPHA2, b"IN\0");
        put_attr(&mut msg, NL80211_ATTR_REG_RULES, &rules);

        let reg = parse_reg(&[msg]);
        assert_eq!(reg.alpha2, "IN");
        assert_eq!(reg.rules.len(), 2);
        assert_eq!(reg.rules[0].start_khz, 2_402_000);
        assert_eq!(reg.rules[0].max_eirp_mbm, 2000);
        assert_eq!(reg.rules[1].flags & RRF_NO_IR, RRF_NO_IR);
    }

    #[test]
    fn truncated_attr_stops_iteration() {
        let buf = [8u8, 0, 1, 0, 0xaa]; // claims 8 bytes, only 5 present
        assert_eq!(attrs_iter(&buf).count(), 0);
    }
}

//! Privacy mode, for screenshots and screen-sharing: network names and
//! device names become stable aliases ("Network 3", "Device 2") and MAC
//! addresses keep only the maker part (`00:11:22:••:••:••`). Interface names
//! that embed a MAC (`wlx…`) are masked too. Only what's *shown* changes:
//! exports and saved history stay real.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::frames::Mac;

static ON: AtomicBool = AtomicBool::new(false);
static ALIASES: OnceLock<Mutex<Aliases>> = OnceLock::new();

const MASK: &str = "••";

#[derive(Default)]
struct Aliases {
    /// real name -> alias, for networks and devices
    map: HashMap<String, String>,
    networks: u32,
    devices: u32,
}

fn aliases() -> MutexGuard<'static, Aliases> {
    ALIASES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

pub fn set(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

pub fn is_on() -> bool {
    ON.load(Ordering::Relaxed)
}

fn alias(real: &str, device: bool) -> String {
    let mut a = aliases();
    if let Some(v) = a.map.get(real) {
        return v.clone();
    }
    let v = if device {
        a.devices += 1;
        format!("Device {}", a.devices)
    } else {
        a.networks += 1;
        format!("Network {}", a.networks)
    };
    a.map.insert(real.to_string(), v.clone());
    v
}

/// A network name as it should be shown.
pub fn ssid(name: &str) -> String {
    if !is_on() || name == "<hidden>" || name.is_empty() {
        return name.to_string();
    }
    alias(name, false)
}

/// `None` = hidden network.
pub fn ssid_opt(name: Option<&str>) -> String {
    name.map_or_else(|| "<hidden>".to_string(), ssid)
}

/// A device name (e.g. a DHCP hostname) as it should be shown.
pub fn host(name: &str) -> String {
    if !is_on() || name.is_empty() {
        return name.to_string();
    }
    alias(name, true)
}

/// Remember names so free text mentioning them can be scrubbed.
pub fn learn<'a>(names: impl IntoIterator<Item = &'a str>) {
    if is_on() {
        for n in names {
            let _ = ssid(n);
        }
    }
}

pub fn mac(m: &Mac) -> String {
    if is_on() {
        format!(
            "{:02x}:{:02x}:{:02x}:{MASK}:{MASK}:{MASK}",
            m[0], m[1], m[2]
        )
    } else {
        crate::ap::format_mac(m)
    }
}

/// Mask names and addresses inside free text (status lines, logs, alerts).
pub fn scrub(text: &str) -> String {
    if !is_on() {
        return text.to_string();
    }
    let mut out = mask_macs(text);
    out = mask_wlx(&out);
    // Longest names first, so "Cafe Guest" wins over "Cafe".
    let mut known: Vec<(String, String)> = aliases()
        .map
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    known.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    for (real, alias) in known {
        if real.chars().count() >= 2 {
            out = replace_word(&out, &real, &alias);
        }
    }
    out
}

/// Replace `needle` where it isn't part of a longer word.
fn replace_word(hay: &str, needle: &str, with: &str) -> String {
    let is_word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut out = String::with_capacity(hay.len());
    let mut rest = hay;
    let mut prev: Option<char> = None;
    while let Some(pos) = rest.find(needle) {
        let before = rest[..pos]
            .chars()
            .last()
            .or(if pos == 0 { prev } else { None });
        let after = rest[pos + needle.len()..].chars().next();
        out.push_str(&rest[..pos]);
        if !is_word(before) && !is_word(after) {
            out.push_str(with);
        } else {
            out.push_str(needle);
        }
        prev = needle.chars().last();
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

/// `aa:bb:cc:dd:ee:ff` (either case) -> `aa:bb:cc:••:••:••`.
fn mask_macs(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        if i + 17 <= b.len()
            && looks_like_mac(&b[i..i + 17])
            && !hexish(i.checked_sub(1).map(|j| b[j]))
            && !hexish(b.get(i + 17).copied())
        {
            out.push_str(&text[i..i + 8]);
            out.push_str(&format!(":{MASK}:{MASK}:{MASK}"));
            i += 17;
        } else {
            let ch = text[i..].chars().next().expect("char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn hexish(c: Option<u8>) -> bool {
    c.is_some_and(|c| c.is_ascii_hexdigit() || c == b':')
}

fn looks_like_mac(s: &[u8]) -> bool {
    s.iter().enumerate().all(|(k, &c)| {
        if k % 3 == 2 {
            c == b':'
        } else {
            c.is_ascii_hexdigit()
        }
    })
}

/// `wlx` + 12 hex digits (MAC-based interface names) -> keep the maker part.
fn mask_wlx(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("wlx") {
        let tail = &rest[pos + 3..];
        let hex = tail.bytes().take(12).filter(u8::is_ascii_hexdigit).count();
        out.push_str(&rest[..pos]);
        if hex == 12 && tail.len() >= 12 && tail.is_char_boundary(12) {
            out.push_str("wlx");
            out.push_str(&tail[..6]);
            out.push_str("••••••");
            rest = &tail[12..];
        } else {
            out.push_str("wlx");
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Privacy mode is process-wide; keep its tests in one function.
    #[test]
    fn masks_names_and_addresses_only_when_on() {
        set(false);
        assert_eq!(ssid("HomeWiFi"), "HomeWiFi");
        assert_eq!(mac(&[0x00, 0x11, 0x22, 1, 2, 3]), "00:11:22:01:02:03");
        assert_eq!(
            scrub("wlx0242ac110002 00:11:22:01:02:03"),
            "wlx0242ac110002 00:11:22:01:02:03"
        );

        set(true);
        let a = ssid("HomeWiFi");
        assert!(a.starts_with("Network "));
        assert_eq!(ssid("HomeWiFi"), a, "stable alias");
        assert_ne!(ssid("CafeNet"), a);
        assert_eq!(ssid_opt(None), "<hidden>");
        assert!(host("Pixel-7").starts_with("Device "));
        assert_eq!(mac(&[0x00, 0x11, 0x22, 1, 2, 3]), "00:11:22:••:••:••");

        let t = scrub("\"HomeWiFi\" (00:11:22:AB:CD:EF) on wlx0242ac110002: Pixel-7 joined");
        assert!(!t.contains("HomeWiFi") && !t.contains("Pixel-7"));
        assert!(t.contains("00:11:22:••:••:••"));
        assert!(t.contains("wlx0242ac••••••"));
        // Whole words only: a name inside a longer word is left alone.
        let _ = ssid("Home");
        assert!(scrub("Homework").contains("Homework"));
        // Not MACs: times, longer hex runs.
        assert_eq!(scrub("13:05:41"), "13:05:41");
        assert_eq!(scrub("00:11:22:33:44:55:66"), "00:11:22:33:44:55:66");
        set(false);
    }
}

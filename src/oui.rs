//! Vendor names from the first three bytes of a MAC (the OUI), read from the
//! IEEE registry that most Linux systems already have installed (package
//! `ieee-data` on Debian/Ubuntu). Nothing is bundled or downloaded.

use std::collections::HashMap;
use std::fs;
use std::sync::OnceLock;
use std::thread;

static DB: OnceLock<HashMap<[u8; 3], String>> = OnceLock::new();

const PATHS: [&str; 7] = [
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
    "/usr/share/hwdata/oui.txt",
    "/usr/share/misc/oui.txt",
    "/usr/share/arp-scan/ieee-oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/wireshark/manuf",
];

/// Load the database in the background (it's a few MB of text).
pub fn preload() {
    let _ = thread::Builder::new()
        .name("oui".into())
        .spawn(|| DB.get_or_init(load));
}

/// Registered vendor of a MAC, if known. Randomised / virtual addresses
/// (locally administered) have no vendor.
pub fn vendor(mac: &[u8; 6]) -> Option<&'static str> {
    if mac[0] & 0x02 != 0 {
        return None;
    }
    vendor_of_oui([mac[0], mac[1], mac[2]])
}

pub fn vendor_of_oui(oui: [u8; 3]) -> Option<&'static str> {
    DB.get()?.get(&oui).map(String::as_str)
}

/// Is the database available (loaded and non-empty)?
pub fn available() -> bool {
    DB.get().is_some_and(|d| !d.is_empty())
}

fn load() -> HashMap<[u8; 3], String> {
    for path in PATHS {
        if let Ok(text) = fs::read_to_string(path) {
            let db = parse(&text);
            if !db.is_empty() {
                return db;
            }
        }
    }
    HashMap::new()
}

/// Accepts the common formats:
/// IEEE `00-C0-CA   (hex)\t\tALFA, INC.`, arp-scan `00C0CA\tALFA, INC.`,
/// nmap `00C0CA Alfa` and Wireshark `00:C0:CA\tAlfa\tALFA, INC.`.
fn parse(text: &str) -> HashMap<[u8; 3], String> {
    let mut db = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once(|c: char| c.is_whitespace()) else {
            continue;
        };
        let hex: String = key.chars().filter(|c| *c != '-' && *c != ':').collect();
        if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            continue; // also skips Wireshark's /28 and /36 sub-blocks
        }
        let Ok(n) = u32::from_str_radix(&hex, 16) else {
            continue;
        };
        let oui = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let rest = rest.trim();
        let name = match rest.split_once("(hex)") {
            Some((_, after)) => after.trim(),
            // Wireshark: short name, tab, long name; prefer the long one.
            None => rest.rsplit('\t').next().unwrap_or(rest).trim(),
        };
        if !name.is_empty() {
            db.entry(oui).or_insert_with(|| name.to_string());
        }
    }
    db
}

/// "TP-LINK TECHNOLOGIES CO.,LTD." -> "TP-LINK": drop legal suffixes for tables.
pub fn short(name: &str) -> String {
    const NOISE: [&str; 24] = [
        " CO.",
        " CO",
        " INC.",
        " INC",
        " LTD.",
        " LTD",
        " LIMITED",
        " CORPORATION",
        " CORP.",
        " CORP",
        " PTE.",
        " PTE",
        " LLC",
        " PLC",
        " GMBH",
        " AG",
        " S.A.",
        " B.V.",
        " TECHNOLOGIES",
        " TECHNOLOGY",
        " COMMUNICATIONS",
        " ELECTRONICS",
        " COMPUTER",
        " SYSTEMS",
    ];
    let mut s = name.split(',').next().unwrap_or(name).trim().to_string();
    loop {
        let upper = s.to_uppercase();
        match NOISE
            .iter()
            .find(|n| upper.ends_with(*n) && s.len() > n.len())
        {
            Some(n) => s.truncate(s.len() - n.len()),
            None => break,
        }
        s = s.trim_end().to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_formats() {
        let ieee = "00-C0-CA   (hex)\t\tALFA, INC.\n00C0CA     (base 16)\t\tALFA, INC.\n";
        let arp = "# comment\n50EBF6\tASUSTek COMPUTER INC.\n";
        let nmap = "C87F54 Asustek Computer\n";
        let ws = "20:E1:5D\tHuawei\tHuawei Technologies Co.,Ltd\n00:1B:C5:00:00/36\tX\tSub-block\n";
        assert_eq!(
            parse(ieee).get(&[0x00, 0xc0, 0xca]).map(String::as_str),
            Some("ALFA, INC.")
        );
        assert_eq!(
            parse(arp).get(&[0x50, 0xeb, 0xf6]).map(String::as_str),
            Some("ASUSTek COMPUTER INC.")
        );
        assert_eq!(
            parse(nmap).get(&[0xc8, 0x7f, 0x54]).map(String::as_str),
            Some("Asustek Computer")
        );
        let w = parse(ws);
        assert_eq!(
            w.get(&[0x20, 0xe1, 0x5d]).map(String::as_str),
            Some("Huawei Technologies Co.,Ltd")
        );
        assert_eq!(w.len(), 1, "sub-blocks are skipped");
    }

    #[test]
    fn short_names() {
        assert_eq!(short("TP-LINK TECHNOLOGIES CO.,LTD."), "TP-LINK");
        assert_eq!(short("ALFA, INC."), "ALFA");
        assert_eq!(short("Huawei Technologies Co.,Ltd"), "Huawei");
        assert_eq!(short("Apple, Inc."), "Apple");
        assert_eq!(short("Ubiquiti Inc"), "Ubiquiti");
        assert_eq!(short("ASUSTek COMPUTER INC."), "ASUSTek");
        assert_eq!(short("TP-LINK CORPORATION PTE. LTD."), "TP-LINK");
        assert_eq!(short("Cisco Systems, Inc"), "Cisco");
        assert_eq!(short("AG"), "AG", "never empties a name");
    }

    #[test]
    fn local_addresses_have_no_vendor() {
        assert_eq!(vendor(&[0x02, 0xc0, 0xca, 0, 0, 1]), None);
    }
}

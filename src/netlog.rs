//! All-time network log: every access point ever seen, remembered across
//! runs in `~/.local/share/alfa-manager/networks.json` (readable only by you).

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::ap::{AccessPoint, format_mac};
use crate::frames::Mac;
use crate::netdev;

const SAVE_EVERY: Duration = Duration::from_secs(60);
const FORMAT_VERSION: u32 = 1;

/// What we remember about one BSSID.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct KnownNet {
    pub bssid: String,
    pub ssid: Option<String>,
    pub channel: Option<u32>,
    pub freq: u32,
    pub security: String,
    pub standards: String,
    pub generation: Option<u8>,
    pub wps: bool,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    pub best_dbm: Option<f32>,
    pub last_dbm: Option<f32>,
    /// Number of app runs it was seen in.
    pub runs: u32,
}

impl KnownNet {
    pub fn mac(&self) -> Option<Mac> {
        netdev::parse_mac(&self.bssid)
    }

    pub fn first_seen_time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.first_seen)
    }

    pub fn last_seen_time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.last_seen)
    }

    pub fn ssid_display(&self) -> &str {
        self.ssid.as_deref().unwrap_or("<hidden>")
    }
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    networks: Vec<KnownNet>,
}

pub struct NetLog {
    nets: HashMap<Mac, KnownNet>,
    path: Option<PathBuf>,
    seen_this_run: HashSet<Mac>,
    dirty: bool,
    last_save: Instant,
    /// Problem reading or writing the file, for the UI.
    pub problem: Option<String>,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl NetLog {
    /// `$XDG_DATA_HOME/alfa-manager/networks.json`, else under `~/.local/share`.
    pub fn default_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
        Some(base.join("alfa-manager").join("networks.json"))
    }

    pub fn load_default() -> Self {
        match Self::default_path() {
            Some(p) => Self::load(&p),
            None => Self::in_memory(),
        }
    }

    /// Not backed by a file (tests, or no home directory).
    pub fn in_memory() -> Self {
        Self {
            nets: HashMap::new(),
            path: None,
            seen_this_run: HashSet::new(),
            dirty: false,
            last_save: Instant::now(),
            problem: None,
        }
    }

    pub fn load(path: &Path) -> Self {
        let mut log = Self::in_memory();
        log.path = Some(path.to_path_buf());
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return log,
            Err(e) => {
                log.problem = Some(format!("Couldn't read {}: {e}", path.display()));
                return log;
            }
        };
        match serde_json::from_str::<FileFormat>(&text) {
            Ok(f) => {
                for n in f.networks {
                    if let Some(mac) = n.mac() {
                        log.nets.insert(mac, n);
                    }
                }
            }
            Err(e) => {
                // Keep the damaged file for inspection; start afresh.
                let aside = path.with_extension(format!("json.broken-{}", unix(SystemTime::now())));
                let _ = fs::rename(path, &aside);
                log.problem = Some(format!(
                    "The saved history was damaged ({e}); it was moved to {}",
                    aside.display()
                ));
            }
        }
        log
    }

    /// Fold in the networks from one fresh scan.
    pub fn record(&mut self, aps: &[AccessPoint], now: SystemTime) {
        for ap in aps {
            // When it was actually heard, not when the cache was read.
            let heard = now
                .checked_sub(Duration::from_millis(ap.seen_ms_ago.unwrap_or(0).into()))
                .unwrap_or(now);
            let heard = unix(heard);
            let n = self.nets.entry(ap.bssid).or_insert_with(|| KnownNet {
                bssid: format_mac(&ap.bssid),
                ssid: None,
                channel: None,
                freq: ap.freq,
                security: String::new(),
                standards: String::new(),
                generation: None,
                wps: false,
                first_seen: heard,
                last_seen: heard,
                best_dbm: None,
                last_dbm: None,
                runs: 0,
            });
            if ap.ssid.is_some() {
                n.ssid = ap.ssid.clone(); // a hidden beacon doesn't erase a known name
            }
            n.channel = ap.channel.or(n.channel);
            n.freq = ap.freq;
            n.security = ap.security.clone();
            n.standards = ap.standards.clone();
            n.generation = ap.generation;
            n.wps = ap.wps;
            n.first_seen = n.first_seen.min(heard);
            n.last_seen = n.last_seen.max(heard);
            if let Some(d) = ap.signal_dbm {
                n.last_dbm = Some(d);
                n.best_dbm = Some(n.best_dbm.map_or(d, |b| b.max(d)));
            }
            if self.seen_this_run.insert(ap.bssid) {
                n.runs += 1;
            }
            self.dirty = true;
        }
    }

    pub fn save_if_due(&mut self, now: Instant) {
        if self.dirty && now.duration_since(self.last_save) >= SAVE_EVERY {
            self.save_now();
        }
    }

    /// Save (if anything changed), keeping any error for the UI.
    pub fn save_now(&mut self) {
        self.last_save = Instant::now();
        if !self.dirty {
            return;
        }
        match self.write() {
            Ok(()) => {
                self.dirty = false;
                self.problem = None;
            }
            Err(e) => self.problem = Some(format!("Couldn't save the network history: {e}")),
        }
    }

    fn write(&self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut networks: Vec<KnownNet> = self.nets.values().cloned().collect();
        networks.sort_by(|a, b| a.bssid.cmp(&b.bssid));
        let json = serde_json::to_vec_pretty(&FileFormat {
            version: FORMAT_VERSION,
            networks,
        })
        .map_err(io::Error::other)?;
        // Write a temporary file, then rename: never a half-written history.
        let tmp = path.with_extension("json.tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    }

    /// Forget everything, on disk too.
    pub fn forget_all(&mut self) {
        self.nets.clear();
        self.seen_this_run.clear();
        self.dirty = true;
        self.save_now();
    }

    pub fn nets(&self) -> impl Iterator<Item = &KnownNet> {
        self.nets.values()
    }

    pub fn len(&self) -> usize {
        self.nets.len()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ap(last: u8, ssid: &[u8], dbm: i32) -> AccessPoint {
        let mut ies = vec![0, ssid.len() as u8];
        ies.extend_from_slice(ssid);
        AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, last],
            freq: 2437,
            ies,
            signal_mbm: Some(dbm * 100),
            seen_ms_ago: Some(0),
            ..Default::default()
        })
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("alfa-netlog-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("networks.json")
    }

    #[test]
    fn remembers_networks_and_counts_runs() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut log = NetLog::in_memory();
        log.record(&[ap(1, b"home", -60)], t0);
        log.record(&[ap(1, b"", -50)], t0 + Duration::from_secs(10)); // hides its name
        let n = log.nets().next().unwrap();
        assert_eq!(n.ssid.as_deref(), Some("home"), "known name kept");
        assert_eq!((n.best_dbm, n.last_dbm), (Some(-50.0), Some(-50.0)));
        assert_eq!((n.first_seen, n.last_seen), (1_800_000_000, 1_800_000_010));
        assert_eq!(n.runs, 1, "same run counts once");
        assert_eq!(n.channel, Some(6));
    }

    #[test]
    fn survives_a_restart() {
        let path = temp_path("roundtrip");
        let t0 = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut log = NetLog::load(&path);
        assert_eq!(log.len(), 0);
        log.record(&[ap(1, b"home", -60), ap(2, b"cafe", -80)], t0);
        log.save_now();
        assert!(log.problem.is_none());
        let mode = fs::metadata(&path).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );

        // Next run: loaded back, seen again -> 2 runs.
        let mut again = NetLog::load(&path);
        assert_eq!(again.len(), 2);
        again.record(&[ap(1, b"home", -55)], t0 + Duration::from_secs(86_400));
        let home = again
            .nets()
            .find(|n| n.ssid.as_deref() == Some("home"))
            .unwrap();
        assert_eq!(home.runs, 2);
        assert_eq!(home.first_seen, 1_800_000_000);
        assert_eq!(home.best_dbm, Some(-55.0));

        again.forget_all();
        assert_eq!(NetLog::load(&path).len(), 0);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn damaged_file_is_set_aside() {
        let path = temp_path("damaged");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{ not json").unwrap();
        let log = NetLog::load(&path);
        assert_eq!(log.len(), 0);
        assert!(log.problem.as_deref().unwrap().contains("damaged"));
        assert!(!path.exists(), "moved aside, not overwritten silently");
        let kept = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains("broken"));
        assert!(kept);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

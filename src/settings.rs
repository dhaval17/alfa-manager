//! Remembered settings: `~/.config/alfa-manager/settings.json` (or under
//! `$XDG_CONFIG_HOME`). Generic over what's stored; the app defines that.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;

pub fn default_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("alfa-manager").join("settings.json"))
}

/// Load settings; missing file or fields fall back to defaults. A damaged
/// file is set aside (and reported) rather than silently overwritten.
pub fn load<T: DeserializeOwned + Default>(path: &Path) -> (T, Option<String>) {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (T::default(), None),
        Err(e) => {
            return (
                T::default(),
                Some(format!("Couldn't read {}: {e}", path.display())),
            );
        }
    };
    match serde_json::from_str(&text) {
        Ok(v) => (v, None),
        Err(e) => {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let aside = path.with_extension(format!("json.broken-{stamp}"));
            let _ = fs::rename(path, &aside);
            (
                T::default(),
                Some(format!(
                    "Settings were damaged ({e}); moved to {} and reset",
                    aside.display()
                )),
            )
        }
    }
}

/// Save atomically (temporary file, then rename), readable only by you.
pub fn save<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Demo {
        interval: u32,
        name: String,
        flag: bool,
    }

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("alfa-settings-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn roundtrip_partial_and_damaged() {
        let d = dir("all");
        let path = d.join("settings.json");
        let (missing, problem) = load::<Demo>(&path);
        assert_eq!((missing, problem), (Demo::default(), None));

        let v = Demo {
            interval: 15,
            name: "lab".into(),
            flag: true,
        };
        save(&path, &v).unwrap();
        assert_eq!(load::<Demo>(&path).0, v);

        // Older file with a field missing: the rest still loads.
        fs::write(&path, r#"{"interval": 30}"#).unwrap();
        assert_eq!(
            load::<Demo>(&path).0,
            Demo {
                interval: 30,
                ..Default::default()
            }
        );

        fs::write(&path, "{ nope").unwrap();
        let (v, problem) = load::<Demo>(&path);
        assert_eq!(v, Demo::default());
        assert!(problem.unwrap().contains("damaged"));
        assert!(!path.exists(), "set aside");
        let _ = fs::remove_dir_all(d);
    }
}

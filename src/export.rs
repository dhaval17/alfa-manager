//! Export the live list, the session history and the all-time networks as
//! CSV (spreadsheets) or JSON (scripts), into `~/alfa-exports/`.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

use serde::Serialize;

use crate::ap::{AccessPoint, band_label};
use crate::history::{self, Entry};
use crate::netlog::KnownNet;
use crate::oui;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
}

impl Format {
    fn ext(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

/// A table that can be written as CSV.
pub trait CsvRow {
    const HEADER: &'static [&'static str];
    fn fields(&self) -> Vec<String>;
}

#[derive(Serialize)]
pub struct ApRow {
    pub ssid: Option<String>,
    pub bssid: String,
    pub vendor: Option<String>,
    pub channel: Option<u32>,
    pub frequency_mhz: u32,
    pub band: &'static str,
    pub signal_dbm: Option<f32>,
    pub quality_pct: u8,
    pub security: String,
    pub wps: bool,
    pub standards: String,
    pub width_mhz: u16,
    pub seen_seconds_ago: Option<f32>,
    pub connected: bool,
}

#[derive(Serialize)]
pub struct Reading {
    /// Seconds since the session started.
    pub t: f32,
    pub dbm: f32,
}

#[derive(Serialize)]
pub struct HistoryRow {
    pub in_range: bool,
    pub ssid: Option<String>,
    pub bssid: String,
    pub vendor: Option<String>,
    pub channel: Option<u32>,
    pub security: String,
    pub best_dbm: Option<f32>,
    pub last_dbm: Option<f32>,
    pub average_dbm: Option<f32>,
    pub first_seen: String,
    pub last_seen: String,
    pub readings: usize,
    /// Every signal reading (JSON only).
    pub signal: Vec<Reading>,
}

#[derive(Serialize)]
pub struct AllTimeRow {
    pub ssid: Option<String>,
    pub bssid: String,
    pub vendor: Option<String>,
    pub channel: Option<u32>,
    pub frequency_mhz: u32,
    pub security: String,
    pub standards: String,
    pub wps: bool,
    pub best_dbm: Option<f32>,
    pub last_dbm: Option<f32>,
    pub first_seen: String,
    pub last_seen: String,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub runs: u32,
}

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map_or(String::new(), T::to_string)
}

fn dbm(v: Option<f32>) -> String {
    v.map_or(String::new(), |d| format!("{d:.0}"))
}

fn vendor(mac: &[u8; 6]) -> Option<String> {
    oui::vendor(mac).map(str::to_string)
}

impl CsvRow for ApRow {
    const HEADER: &'static [&'static str] = &[
        "ssid",
        "bssid",
        "vendor",
        "channel",
        "frequency_mhz",
        "band",
        "signal_dbm",
        "quality_pct",
        "security",
        "wps",
        "standards",
        "width_mhz",
        "seen_seconds_ago",
        "connected",
    ];
    fn fields(&self) -> Vec<String> {
        vec![
            opt(&self.ssid),
            self.bssid.clone(),
            opt(&self.vendor),
            opt(&self.channel),
            self.frequency_mhz.to_string(),
            self.band.to_string(),
            dbm(self.signal_dbm),
            self.quality_pct.to_string(),
            self.security.clone(),
            self.wps.to_string(),
            self.standards.clone(),
            self.width_mhz.to_string(),
            self.seen_seconds_ago
                .map_or(String::new(), |s| format!("{s:.1}")),
            self.connected.to_string(),
        ]
    }
}

impl CsvRow for HistoryRow {
    const HEADER: &'static [&'static str] = &[
        "in_range",
        "ssid",
        "bssid",
        "vendor",
        "channel",
        "security",
        "best_dbm",
        "last_dbm",
        "average_dbm",
        "first_seen",
        "last_seen",
        "readings",
    ];
    fn fields(&self) -> Vec<String> {
        vec![
            self.in_range.to_string(),
            opt(&self.ssid),
            self.bssid.clone(),
            opt(&self.vendor),
            opt(&self.channel),
            self.security.clone(),
            dbm(self.best_dbm),
            dbm(self.last_dbm),
            dbm(self.average_dbm),
            self.first_seen.clone(),
            self.last_seen.clone(),
            self.readings.to_string(),
        ]
    }
}

impl CsvRow for AllTimeRow {
    const HEADER: &'static [&'static str] = &[
        "ssid",
        "bssid",
        "vendor",
        "channel",
        "frequency_mhz",
        "security",
        "standards",
        "wps",
        "best_dbm",
        "last_dbm",
        "first_seen",
        "last_seen",
        "runs",
    ];
    fn fields(&self) -> Vec<String> {
        vec![
            opt(&self.ssid),
            self.bssid.clone(),
            opt(&self.vendor),
            opt(&self.channel),
            self.frequency_mhz.to_string(),
            self.security.clone(),
            self.standards.clone(),
            self.wps.to_string(),
            dbm(self.best_dbm),
            dbm(self.last_dbm),
            self.first_seen.clone(),
            self.last_seen.clone(),
            self.runs.to_string(),
        ]
    }
}

pub fn list_rows(aps: &[&AccessPoint]) -> Vec<ApRow> {
    aps.iter()
        .map(|a| ApRow {
            ssid: a.ssid.clone(),
            bssid: a.bssid_str(),
            vendor: vendor(&a.bssid),
            channel: a.channel,
            frequency_mhz: a.freq,
            band: band_label(a.freq),
            signal_dbm: a.signal_dbm,
            quality_pct: a.quality,
            security: a.security.clone(),
            wps: a.wps,
            standards: a.standards.clone(),
            width_mhz: a.width_mhz,
            seen_seconds_ago: a.seen_ms_ago.map(|ms| ms as f32 / 1000.0),
            connected: a.associated,
        })
        .collect()
}

pub fn history_rows(entries: &[&Entry], session_start: Instant) -> Vec<HistoryRow> {
    entries
        .iter()
        .map(|e| HistoryRow {
            in_range: e.in_range,
            ssid: e.ap.ssid.clone(),
            bssid: e.ap.bssid_str(),
            vendor: vendor(&e.ap.bssid),
            channel: e.ap.channel,
            security: e.ap.security.clone(),
            best_dbm: e.best_dbm,
            last_dbm: e.ap.signal_dbm,
            average_dbm: e.avg_dbm(),
            first_seen: history::date_time(e.first_seen),
            last_seen: history::date_time(e.last_seen),
            readings: e.samples.len(),
            signal: e
                .samples
                .iter()
                .map(|s| Reading {
                    t: s.at.saturating_duration_since(session_start).as_secs_f32(),
                    dbm: s.dbm,
                })
                .collect(),
        })
        .collect()
}

pub fn alltime_rows(nets: &[&KnownNet]) -> Vec<AllTimeRow> {
    nets.iter()
        .map(|n| AllTimeRow {
            ssid: n.ssid.clone(),
            bssid: n.bssid.clone(),
            vendor: n.mac().as_ref().and_then(vendor),
            channel: n.channel,
            frequency_mhz: n.freq,
            security: n.security.clone(),
            standards: n.standards.clone(),
            wps: n.wps,
            best_dbm: n.best_dbm,
            last_dbm: n.last_dbm,
            first_seen: history::date_time(n.first_seen_time()),
            last_seen: history::date_time(n.last_seen_time()),
            first_seen_unix: n.first_seen,
            last_seen_unix: n.last_seen,
            runs: n.runs,
        })
        .collect()
}

/// RFC 4180 quoting: wrap in quotes when needed, double inner quotes.
pub fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) || s.starts_with(' ') || s.ends_with(' ') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn to_csv<R: CsvRow>(rows: &[R]) -> String {
    let mut out = R::HEADER.join(",");
    out.push_str("\r\n");
    for r in rows {
        let line: Vec<String> = r.fields().iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

pub fn exports_dir() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME not set"))?;
    let dir = PathBuf::from(home).join("alfa-exports");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Write rows to `~/alfa-exports/alfa-<what>-<time>.<csv|json>`.
pub fn save<R: CsvRow + Serialize>(what: &str, format: Format, rows: &[R]) -> io::Result<PathBuf> {
    let path = exports_dir()?.join(format!(
        "alfa-{what}-{}.{}",
        crate::monitor::file_stamp(SystemTime::now()),
        format.ext()
    ));
    let bytes = match format {
        Format::Csv => to_csv(rows).into_bytes(),
        Format::Json => serde_json::to_vec_pretty(rows).map_err(io::Error::other)?,
    };
    fs::write(&path, bytes)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::RawBss;

    fn ap(ssid: &[u8], dbm: i32) -> AccessPoint {
        let mut ies = vec![0, ssid.len() as u8];
        ies.extend_from_slice(ssid);
        AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, 1],
            freq: 2437,
            ies,
            signal_mbm: Some(dbm * 100),
            seen_ms_ago: Some(1500),
            ..Default::default()
        })
    }

    #[test]
    fn csv_quotes_awkward_names() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("Cafe, upstairs"), "\"Cafe, upstairs\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("two\nlines"), "\"two\nlines\"");
        assert_eq!(csv_field(" padded"), "\" padded\"");
    }

    #[test]
    fn list_export_as_csv_and_json() {
        let a = ap(b"Cafe, upstairs", -61);
        let hidden = ap(b"", -80);
        let rows = list_rows(&[&a, &hidden]);
        let csv = to_csv(&rows);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines[0].split(',').count(), ApRow::HEADER.len());
        assert!(lines[1].starts_with(
            "\"Cafe, upstairs\",02:00:00:00:00:01,,6,2437,2.4 GHz,-61,65,Open,false,b,20,1.5,false"
        ));
        assert!(
            lines[2].starts_with(",02:00:00:00:00:01"),
            "hidden name is empty, not <hidden>"
        );

        let json: serde_json::Value =
            serde_json::from_slice(&serde_json::to_vec(&rows).unwrap()).unwrap();
        assert_eq!(json[0]["ssid"], "Cafe, upstairs");
        assert_eq!(json[1]["ssid"], serde_json::Value::Null);
        assert_eq!(json[0]["signal_dbm"], -61.0);
    }

    #[test]
    fn alltime_rows_carry_dates() {
        let n = KnownNet {
            bssid: "02:00:00:00:00:01".into(),
            ssid: Some("home".into()),
            channel: Some(6),
            freq: 2437,
            security: "WPA2".into(),
            standards: "b/g/n".into(),
            generation: Some(4),
            wps: true,
            first_seen: 1_800_000_000,
            last_seen: 1_800_000_060,
            best_dbm: Some(-50.0),
            last_dbm: Some(-60.0),
            runs: 3,
        };
        let rows = alltime_rows(&[&n]);
        assert_eq!(rows[0].runs, 3);
        assert_eq!(rows[0].first_seen.len(), 19, "YYYY-MM-DD HH:MM:SS");
        let csv = to_csv(&rows);
        assert!(csv.lines().nth(1).unwrap().ends_with(",3"));
    }
}

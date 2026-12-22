//! Websites tab of the soft AP view: which sites each device visited, by
//! name, with how they were seen and the data exchanged.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Align, Layout, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use serde::Serialize;

use crate::domains;
use crate::export::{self, CsvRow, Format};
use crate::frames::Mac;
use crate::history;
use crate::privacy;
use crate::sites::{VIA_DNS, VIA_HTTP, VIA_QUIC, VIA_TLS};
use crate::softap::Site;
use crate::theme::{self, GREEN, ORANGE};

/// Seen this recently counts as "now".
const ACTIVE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Last,
    First,
    Site,
    Device,
    Requests,
    Down,
    Up,
}

pub struct WebView {
    /// Only this device (None: every device).
    pub device: Option<Mac>,
    filter: String,
    /// One row per site rather than per host name.
    group: bool,
    sort: Sort,
    desc: bool,
    note: Option<(String, bool, Instant)>,
}

impl Default for WebView {
    fn default() -> Self {
        Self {
            device: None,
            filter: String::new(),
            group: true,
            sort: Sort::Last,
            desc: true,
            note: None,
        }
    }
}

/// What the caller should do after drawing.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Clear,
}

/// One site (or host name) for one device.
struct Row {
    mac: Mac,
    site: String,
    names: Vec<String>,
    via: u8,
    requests: u32,
    up: u64,
    down: u64,
    first: SystemTime,
    last: SystemTime,
    last_at: Instant,
}

fn rows(sites: &[Site], group: bool, device: Option<Mac>, filter: &str) -> Vec<Row> {
    let needle = filter.trim().to_lowercase();
    let mut by: BTreeMap<(Mac, String), Row> = BTreeMap::new();
    for s in sites {
        if device.is_some_and(|d| d != s.mac) {
            continue;
        }
        let site = if group {
            domains::site_of(&s.domain)
        } else {
            s.domain.clone()
        };
        let r = by.entry((s.mac, site.clone())).or_insert_with(|| Row {
            mac: s.mac,
            site,
            names: Vec::new(),
            via: 0,
            requests: 0,
            up: 0,
            down: 0,
            first: s.first,
            last: s.last,
            last_at: s.last_at,
        });
        r.names.push(s.domain.clone());
        r.via |= s.via;
        r.requests = r.requests.saturating_add(s.requests);
        r.up += s.up;
        r.down += s.down;
        r.first = r.first.min(s.first);
        if s.last_at > r.last_at {
            (r.last, r.last_at) = (s.last, s.last_at);
        }
    }
    by.into_values()
        .filter(|r| {
            needle.is_empty()
                || r.names.iter().any(|n| n.contains(&needle))
                || domains::service(&domains::site_of(&r.site))
                    .is_some_and(|s| s.to_lowercase().contains(&needle))
        })
        .map(|mut r| {
            r.names.sort();
            r
        })
        .collect()
}

/// How a name was seen, as coloured tags.
const VIA_TAGS: [(u8, &str, egui::Color32); 4] = [
    (VIA_DNS, "DNS", theme::GREY),
    (VIA_TLS, "HTTPS", theme::GREEN),
    (VIA_QUIC, "QUIC", theme::BLUE),
    (VIA_HTTP, "HTTP", theme::ORANGE),
];

/// The amount, over a bar scaled to the biggest in the table.
fn data_bar(ui: &mut Ui, bytes: u64, max: u64) {
    let width = ui.available_width().clamp(60.0, 160.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 20.0), egui::Sense::hover());
    let frac = (bytes as f32 / max as f32).clamp(0.0, 1.0);
    if rect.width() * frac >= 1.0 {
        let mut bar = rect;
        bar.set_width(rect.width() * frac);
        ui.painter()
            .rect_filled(bar, 4.0, theme::BLUE.gamma_multiply(0.35));
    }
    ui.painter().text(
        rect.left_center() + egui::vec2(6.0, 0.0),
        egui::Align2::LEFT_CENTER,
        size(bytes),
        egui::TextStyle::Body.resolve(ui.style()),
        ui.visuals().text_color(),
    );
}

fn via_text(via: u8) -> String {
    [
        (VIA_DNS, "DNS"),
        (VIA_TLS, "HTTPS"),
        (VIA_QUIC, "QUIC"),
        (VIA_HTTP, "HTTP"),
    ]
    .iter()
    .filter(|(b, _)| via & b != 0)
    .map(|(_, t)| *t)
    .collect::<Vec<_>>()
    .join(" ")
}

fn size(b: u64) -> String {
    match b {
        0 => "-".into(),
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

/// How a device is shown: its DHCP name or its address (privacy-aware).
fn device_label(mac: &Mac, hosts: &HashMap<Mac, Option<String>>) -> String {
    match hosts.get(mac) {
        Some(Some(h)) => privacy::host(h),
        _ => privacy::mac(mac),
    }
}

#[derive(Serialize)]
struct WebRow {
    device: Option<String>,
    mac: String,
    site: String,
    service: Option<String>,
    names: Vec<String>,
    seen_as: String,
    requests: u32,
    downloaded_bytes: u64,
    uploaded_bytes: u64,
    first_seen: String,
    last_seen: String,
}

impl CsvRow for WebRow {
    const HEADER: &'static [&'static str] = &[
        "device",
        "mac",
        "site",
        "service",
        "names",
        "seen_as",
        "requests",
        "downloaded_bytes",
        "uploaded_bytes",
        "first_seen",
        "last_seen",
    ];
    fn fields(&self) -> Vec<String> {
        vec![
            self.device.clone().unwrap_or_default(),
            self.mac.clone(),
            self.site.clone(),
            self.service.clone().unwrap_or_default(),
            self.names.join(" "),
            self.seen_as.clone(),
            self.requests.to_string(),
            self.downloaded_bytes.to_string(),
            self.uploaded_bytes.to_string(),
            self.first_seen.clone(),
            self.last_seen.clone(),
        ]
    }
}

pub fn show(
    ui: &mut Ui,
    web: &mut WebView,
    id: &str,
    sites: &[Site],
    hosts: &HashMap<Mac, Option<String>>,
    logging: Option<bool>,
) -> Option<Action> {
    let mut action = None;
    ui.label(
        RichText::new(
            "Site names only, never pages or anything inside HTTPS  ·  kept until you quit  ·  \
             only monitor devices you own or may monitor",
        )
        .weak(),
    )
    .on_hover_text(
        "Names of the sites each device looks up or connects to, and the data exchanged \
         with them. Pages, searches and everything inside HTTPS stay private; Private DNS, \
         VPNs and iCloud Private Relay hide even the names. Kept in memory until you quit; \
         written to disk only when you export.",
    );
    if logging == Some(false) {
        ui.label(
            RichText::new("The website log is off: turn it on with Website log above.")
                .color(ORANGE),
        );
    }

    // Devices that have sites, for the picker.
    let mut devices: Vec<Mac> = sites.iter().map(|s| s.mac).collect();
    // A device picked from the device list stays pickable before it browses.
    devices.extend(web.device);
    devices.sort();
    devices.dedup();
    let mut list = rows(sites, web.group, web.device, &web.filter);
    list.sort_by(|a, b| {
        let o = match web.sort {
            Sort::Last => a.last_at.cmp(&b.last_at),
            Sort::First => a.first.cmp(&b.first),
            Sort::Site => a.site.cmp(&b.site),
            Sort::Device => device_label(&a.mac, hosts).cmp(&device_label(&b.mac, hosts)),
            Sort::Requests => a.requests.cmp(&b.requests),
            Sort::Down => a.down.cmp(&b.down),
            Sort::Up => a.up.cmp(&b.up),
        };
        if web.desc { o.reverse() } else { o }
    });

    ui.horizontal(|ui| {
        ui.label("Device");
        let current = web
            .device
            .map_or("All devices".to_string(), |m| device_label(&m, hosts));
        egui::ComboBox::from_id_salt((id, "device"))
            .selected_text(current)
            .width(180.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut web.device, None, "All devices");
                for m in &devices {
                    ui.selectable_value(&mut web.device, Some(*m), device_label(m, hosts));
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut web.filter)
                .hint_text("Filter by name or service")
                .desired_width(180.0),
        );
        ui.checkbox(&mut web.group, "Group by site")
            .on_hover_text("One row per site (e.g. youtube.com) instead of each server name");
        ui.separator();
        let requests: u64 = list.iter().map(|r| u64::from(r.requests)).sum();
        ui.label(
            RichText::new(format!(
                "{} {}  ·  {requests} requests",
                list.len(),
                if web.group { "sites" } else { "names" }
            ))
            .weak(),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(!sites.is_empty(), egui::Button::new("Clear"))
                .on_hover_text("Forget the website log so far")
                .clicked()
            {
                action = Some(Action::Clear);
            }
            if ui
                .add_enabled(!list.is_empty(), egui::Button::new("Export CSV"))
                .on_hover_text("Save this table (as filtered) to ~/alfa-exports")
                .clicked()
            {
                let out: Vec<WebRow> = list
                    .iter()
                    .map(|r| WebRow {
                        device: hosts.get(&r.mac).cloned().flatten(),
                        mac: crate::ap::format_mac(&r.mac),
                        site: r.site.clone(),
                        service: domains::service(&domains::site_of(&r.site)).map(str::to_string),
                        names: r.names.clone(),
                        seen_as: via_text(r.via),
                        requests: r.requests,
                        downloaded_bytes: r.down,
                        uploaded_bytes: r.up,
                        first_seen: history::date_time(r.first),
                        last_seen: history::date_time(r.last),
                    })
                    .collect();
                web.note = Some(match export::save("websites", Format::Csv, &out) {
                    Ok(p) => (format!("Saved {}", p.display()), false, Instant::now()),
                    Err(e) => (format!("Export failed: {e}"), true, Instant::now()),
                });
            }
        });
    });
    if let Some((msg, is_err, at)) = &web.note {
        if at.elapsed() < Duration::from_secs(10) {
            let color = if *is_err {
                ui.visuals().error_fg_color
            } else {
                ui.visuals().weak_text_color()
            };
            ui.label(RichText::new(msg).small().color(color));
        } else {
            web.note = None;
        }
    }

    if list.is_empty() {
        ui.add_space(8.0);
        ui.label(
            RichText::new(if sites.is_empty() {
                "No websites yet. They appear here as devices browse."
            } else {
                "Nothing matches."
            })
            .weak(),
        );
        return action;
    }

    let weak = ui.visuals().weak_text_color();
    let max_down = list.iter().map(|r| r.down).max().unwrap_or(0).max(1);
    let header = |ui: &mut Ui, web: &mut WebView, title: &str, sort: Sort, tip: &str| {
        let arrow = match (web.sort == sort, web.desc) {
            (true, true) => " ⏷",
            (true, false) => " ⏶",
            _ => "",
        };
        let r = ui
            .add(
                egui::Label::new(crate::theme::strong(format!("{title}{arrow}")))
                    .sense(egui::Sense::click()),
            )
            .on_hover_text(tip);
        if r.clicked() {
            if web.sort == sort {
                web.desc = !web.desc;
            } else {
                web.sort = sort;
                web.desc = !matches!(sort, Sort::Site | Sort::Device);
            }
        }
    };
    TableBuilder::new(ui)
        .id_salt((id, "table"))
        .striped(true)
        .resizable(true)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::exact(14.0))
        .column(Column::initial(250.0).at_least(120.0).clip(true))
        .column(Column::initial(150.0).clip(true))
        .column(Column::initial(140.0).clip(true))
        .column(Column::initial(110.0).clip(true))
        .column(Column::initial(70.0))
        .column(Column::initial(80.0))
        .column(Column::initial(80.0))
        .column(Column::initial(70.0))
        .column(Column::remainder().at_least(70.0))
        .header(22.0, |mut h| {
            h.col(|_| {});
            h.col(|ui| header(ui, web, "Site", Sort::Site, "Sort by name"));
            h.col(|ui| {
                ui.label(crate::theme::strong("Service"));
            });
            h.col(|ui| header(ui, web, "Device", Sort::Device, "Sort by device"));
            h.col(|ui| {
                ui.label(crate::theme::strong("Seen as")).on_hover_text(
                    "DNS: looked up · HTTPS / QUIC: secure connection opened with this name · \
                     HTTP: unencrypted request",
                );
            });
            h.col(|ui| {
                header(
                    ui,
                    web,
                    "Requests",
                    Sort::Requests,
                    "DNS lookups plus connections opened",
                )
            });
            h.col(|ui| {
                header(
                    ui,
                    web,
                    "Down",
                    Sort::Down,
                    "Data the device downloaded from it",
                )
            });
            h.col(|ui| header(ui, web, "Up", Sort::Up, "Data the device sent to it"));
            h.col(|ui| header(ui, web, "First", Sort::First, "First seen"));
            h.col(|ui| header(ui, web, "Last", Sort::Last, "Last seen"));
        })
        .body(|body| {
            body.rows(28.0, list.len(), |mut row| {
                let r = &list[row.index()];
                let active = r.last_at.elapsed() < ACTIVE;
                row.col(|ui| {
                    if active {
                        ui.label(RichText::new("●").color(GREEN))
                            .on_hover_text("Active in the last 15 seconds");
                    }
                });
                row.col(|ui| {
                    let label = ui.label(&r.site);
                    if r.names.len() > 1 || r.names.first() != Some(&r.site) {
                        let mut tip: Vec<String> = r.names.iter().take(15).cloned().collect();
                        if r.names.len() > 15 {
                            tip.push(format!("and {} more", r.names.len() - 15));
                        }
                        label.on_hover_text(tip.join("\n"));
                    }
                });
                row.col(|ui| {
                    let s = domains::service(&domains::site_of(&r.site)).unwrap_or("");
                    ui.label(RichText::new(s).color(weak));
                });
                row.col(|ui| {
                    ui.label(device_label(&r.mac, hosts));
                });
                row.col(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for (bit, name, color) in VIA_TAGS {
                        if r.via & bit != 0 {
                            theme::pill(ui, name, color);
                        }
                    }
                });
                row.col(|ui| {
                    ui.label(r.requests.to_string());
                });
                row.col(|ui| data_bar(ui, r.down, max_down));
                row.col(|ui| {
                    ui.label(size(r.up));
                });
                row.col(|ui| {
                    ui.label(RichText::new(history::clock(r.first)).color(weak));
                });
                row.col(|ui| {
                    ui.label(history::clock(r.last));
                });
            });
        });
    action
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn site(mac: Mac, domain: &str, via: u8, down: u64, age_s: u64) -> Site {
        let now = Instant::now();
        let wall = SystemTime::now() - Duration::from_secs(age_s);
        Site {
            mac,
            domain: domain.into(),
            first: wall,
            last: wall,
            last_at: now.checked_sub(Duration::from_secs(age_s)).unwrap_or(now),
            via,
            requests: 1,
            up: down / 10,
            down,
        }
    }

    #[test]
    fn groups_filters_and_totals() {
        let a = [2, 0, 0, 0, 0, 1];
        let b = [2, 0, 0, 0, 0, 2];
        let sites = vec![
            site(a, "rr1.sn-x.googlevideo.com", VIA_QUIC, 5_000_000, 5),
            site(a, "rr2.sn-y.googlevideo.com", VIA_QUIC, 3_000_000, 60),
            site(a, "www.example.org", VIA_DNS | VIA_TLS, 20_000, 120),
            site(b, "www.example.org", VIA_DNS, 0, 30),
        ];
        let g = rows(&sites, true, None, "");
        assert_eq!(g.len(), 3);
        let yt = g.iter().find(|r| r.site == "googlevideo.com").unwrap();
        assert_eq!((yt.down, yt.requests, yt.names.len()), (8_000_000, 2, 2));
        assert_eq!(rows(&sites, false, None, "").len(), 4);
        assert_eq!(rows(&sites, true, Some(b), "").len(), 1);
        // Filter by service name as well as by host name.
        assert_eq!(rows(&sites, true, None, "youtube").len(), 1);
        assert_eq!(rows(&sites, true, None, "EXAMPLE").len(), 2);
        assert_eq!(via_text(VIA_DNS | VIA_QUIC), "DNS QUIC");
    }
}

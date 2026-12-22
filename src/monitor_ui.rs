//! The monitor-mode view: capture controls, frame counters, channel
//! activity and the access point / client / probe request tables.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, Ui, vec2};
use egui_extras::{Column, TableBuilder};

use crate::ap::{channel_from_freq, format_mac};
use crate::device::InterfaceInfo;
use crate::frames::{self, Mac};
use crate::monitor::{Client, Counters, InjectResult, MonAp, Session, State};
use crate::monitor_helper::Cmd;
use crate::privacy;
use crate::theme::{GREEN, ORANGE};

const COMMON_2G: [u32; 3] = [2412, 2437, 2462];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Aps,
    Clients,
    Probes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tuning {
    HopAll,
    HopCommon,
    Fixed(u32),
}

pub struct MonitorView {
    session: Option<Session>,
    for_iface: Option<String>,
    tab: Tab,
    tuning: Tuning,
    dwell_ms: u32,
    /// Tuning already sent for the current session.
    tuned: bool,
    note: Option<(String, bool)>,
    last_file: Option<PathBuf>,
}

impl Default for MonitorView {
    fn default() -> Self {
        Self {
            session: None,
            for_iface: None,
            tab: Tab::Aps,
            tuning: Tuning::HopAll,
            dwell_ms: 300,
            tuned: false,
            note: None,
            last_file: None,
        }
    }
}

/// Copy of what the view needs, so the lock isn't held while drawing.
struct View {
    state: State,
    elapsed: Duration,
    counters: Counters,
    rate: f32,
    per_channel: Vec<(u32, u64)>,
    aps: Vec<MonAp>,
    clients: Vec<Client>,
    freq: Option<u32>,
    hopping: bool,
    injecting: bool,
    inject: Option<Result<InjectResult, String>>,
    warning: Option<String>,
    recording: Option<(PathBuf, u64, u64)>,
}

impl MonitorView {
    pub fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(Session::is_live)
    }

    /// Stop capturing (closing the helper's input makes it exit).
    pub fn stop(&mut self) {
        if let Some(s) = self.session.take() {
            if let Some(p) = s.stop_recording() {
                self.last_file = Some(p);
            }
            drop(s);
        }
    }

    pub fn ui(&mut self, ui: &mut Ui, iface: &InterfaceInfo, filter: &str) {
        if self.for_iface.as_deref() != Some(&iface.name) {
            self.stop();
            self.for_iface = Some(iface.name.clone());
            self.note = None;
        }
        let channels = usable_freqs(iface);

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading(format!("Monitor mode on {}", privacy::scrub(&iface.name)));
            ui.separator();
            if self.session.is_none() {
                let start = ui
                    .add(
                        egui::Button::new(
                            RichText::new("▶  Start capture").color(egui::Color32::WHITE),
                        )
                        .fill(GREEN),
                    )
                    .on_hover_text(
                        "Read the card's raw frame stream. Asks for your password \
                     (unless the app has CAP_NET_RAW and CAP_NET_ADMIN).",
                    );
                if start.clicked() {
                    match Session::start(&iface.name) {
                        Ok(s) => {
                            self.session = Some(s);
                            self.tuned = false;
                            self.note = None;
                        }
                        Err(e) => self.note = Some((format!("Could not start: {e}"), true)),
                    }
                }
            } else if ui.button("■ Stop").clicked() {
                self.stop();
            }
        });

        let Some(session) = &mut self.session else {
            self.idle(ui);
            return;
        };
        let view = snapshot(session);
        if view.state == State::Capturing && !self.tuned {
            session.send(&tuning_cmd(self.tuning, self.dwell_ms, &channels));
            self.tuned = true;
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));

        match &view.state {
            State::Starting => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Starting... approve the password prompt if one appears.");
                });
                return;
            }
            State::Ended(reason) => {
                let reason = reason.clone();
                if let Some((p, _, _)) = &view.recording {
                    self.last_file = Some(p.clone());
                }
                self.session = None;
                self.note = Some((format!("Capture stopped: {reason}"), reason != "Stopped"));
                return;
            }
            State::Capturing => {}
        }

        self.controls(ui, &view, &channels);
        if let Some(w) = &view.warning {
            ui.label(RichText::new(privacy::scrub(w)).color(ORANGE));
        }
        ui.add_space(4.0);
        counters_row(ui, &view);
        channel_bars(ui, &view, &channels);
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            let probing = view.clients.iter().filter(|c| !c.probed.is_empty()).count();
            for (tab, label) in [
                (Tab::Aps, format!("Access points ({})", view.aps.len())),
                (Tab::Clients, format!("Clients ({})", view.clients.len())),
                (Tab::Probes, format!("Probe requests ({probing})")),
            ] {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
        });
        ui.separator();
        let needle = filter.trim().to_lowercase();
        match self.tab {
            Tab::Aps => ap_table(ui, &view, &needle),
            Tab::Clients => client_table(ui, &view, &needle, false),
            Tab::Probes => client_table(ui, &view, &needle, true),
        }
    }

    fn idle(&mut self, ui: &mut Ui) {
        ui.add_space(8.0);
        if let Some((msg, is_err)) = &self.note {
            let color = if *is_err {
                ui.visuals().error_fg_color
            } else {
                ui.visuals().text_color()
            };
            ui.label(RichText::new(privacy::scrub(msg)).color(color));
        }
        if let Some(p) = &self.last_file {
            ui.horizontal(|ui| {
                ui.label(format!("Last recording: {}", p.display()));
                open_folder_button(ui, p);
            });
        }
        ui.add_space(8.0);
        ui.label(
            "Start a capture to see live frame counts, channel activity, nearby access points, \
             the devices talking to them, and the networks devices are looking for.",
        );
        ui.label(
            RichText::new(
                "You can also capture with Wireshark, tcpdump or airodump-ng on this interface.",
            )
            .weak(),
        );
        footnote(ui);
    }

    fn controls(&mut self, ui: &mut Ui, view: &View, channels: &[u32]) {
        let Some(session) = &mut self.session else {
            return;
        };
        ui.horizontal(|ui| {
            ui.label("Channel");
            let label = |t: Tuning| match t {
                Tuning::HopAll => "Hop all channels".to_string(),
                Tuning::HopCommon => "Hop 1, 6, 11".to_string(),
                Tuning::Fixed(f) => {
                    channel_from_freq(f).map_or(format!("{f} MHz"), |c| format!("Channel {c}"))
                }
            };
            let before = self.tuning;
            egui::ComboBox::from_id_salt("mon_tuning")
                .selected_text(label(self.tuning))
                .width(150.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.tuning, Tuning::HopAll, label(Tuning::HopAll));
                    if COMMON_2G.iter().all(|f| channels.contains(f)) {
                        ui.selectable_value(
                            &mut self.tuning,
                            Tuning::HopCommon,
                            label(Tuning::HopCommon),
                        );
                    }
                    ui.separator();
                    for &f in channels {
                        ui.selectable_value(&mut self.tuning, Tuning::Fixed(f), label(Tuning::Fixed(f)));
                    }
                });
            let mut retime = false;
            if !matches!(self.tuning, Tuning::Fixed(_)) {
                ui.label("every");
                retime = ui
                    .add(
                        egui::DragValue::new(&mut self.dwell_ms)
                            .range(100..=5000)
                            .speed(10)
                            .suffix(" ms"),
                    )
                    .changed();
            }
            if self.tuning != before || retime {
                session.send(&tuning_cmd(self.tuning, self.dwell_ms, channels));
            }
            let now = view
                .freq
                .and_then(channel_from_freq)
                .map_or("?".to_string(), |c| c.to_string());
            ui.label(RichText::new(format!(
                "now on {now}{}",
                if view.hopping { " (hopping)" } else { "" }
            ))
            .weak());

            ui.separator();
            match &view.recording {
                None => {
                    if ui
                        .button("● Record")
                        .on_hover_text("Save frames to a .pcap file in ~/alfa-captures (opens in Wireshark)")
                        .clicked()
                    {
                        match session.start_recording() {
                            Ok(_) => self.note = None,
                            Err(e) => self.note = Some((format!("Can't record: {e}"), true)),
                        }
                    }
                }
                Some((path, frames, bytes)) => {
                    if ui.button("■ Stop recording").clicked() {
                        self.last_file = session.stop_recording();
                    }
                    ui.label(RichText::new(format!("{frames} frames, {}", size(*bytes))).color(ORANGE))
                        .on_hover_text(path.display().to_string());
                }
            }
            if let Some(p) = &self.last_file
                && view.recording.is_none()
            {
                open_folder_button(ui, p);
            }

            ui.separator();
            let test = ui
                .add_enabled(!view.injecting, egui::Button::new("Injection test"))
                .on_hover_text(
                    "Sends 5 broadcast probe requests (what any Wi-Fi device sends when looking \
                     for networks) on the current channel and counts the replies sent to this card.",
                );
            if test.clicked() {
                session.send(&Cmd::Inject);
            }
            if view.injecting {
                ui.spinner();
            } else if let Some(r) = &view.inject {
                inject_label(ui, r);
            }
        });
        if let Some((msg, is_err)) = &self.note {
            let color = if *is_err {
                ui.visuals().error_fg_color
            } else {
                ui.visuals().text_color()
            };
            ui.label(RichText::new(privacy::scrub(msg)).color(color));
        }
    }
}

fn snapshot(session: &Session) -> View {
    let g = session.shared();
    let mut aps: Vec<MonAp> = g.stats.aps.values().cloned().collect();
    aps.sort_by_key(|a| std::cmp::Reverse(a.dbm.unwrap_or(i8::MIN)));
    let mut clients: Vec<Client> = g.stats.clients.values().cloned().collect();
    clients.sort_by_key(|c| std::cmp::Reverse(c.last_seen));
    View {
        state: g.state.clone(),
        elapsed: g.started.elapsed(),
        counters: g.stats.counters.clone(),
        rate: g.stats.rate(),
        per_channel: g.stats.per_channel.iter().map(|(k, v)| (*k, *v)).collect(),
        aps,
        clients,
        freq: g.freq,
        hopping: g.hopping,
        injecting: g.injecting,
        inject: g.inject.clone(),
        warning: g.warning.clone(),
        recording: g
            .recording
            .as_ref()
            .map(|r| (r.path.clone(), r.frames, r.bytes)),
    }
}

/// Enabled channels of the card (2.4 GHz first), or 1-13 if unknown.
fn usable_freqs(iface: &InterfaceInfo) -> Vec<u32> {
    let mut f: Vec<u32> = iface
        .channels
        .iter()
        .filter(|c| !c.disabled && channel_from_freq(c.freq).is_some())
        .map(|c| c.freq)
        .collect();
    if f.is_empty() {
        f = (1..=13).map(|c| 2407 + 5 * c).collect();
    }
    f
}

fn tuning_cmd(t: Tuning, dwell_ms: u32, channels: &[u32]) -> Cmd {
    match t {
        Tuning::Fixed(f) => Cmd::Channel(f),
        Tuning::HopCommon => Cmd::Hop {
            dwell_ms,
            freqs: COMMON_2G.to_vec(),
        },
        Tuning::HopAll => Cmd::Hop {
            dwell_ms,
            freqs: channels.to_vec(),
        },
    }
}

fn counters_row(ui: &mut Ui, v: &View) {
    let c = &v.counters;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{:.0} frames/s", v.rate)).strong());
        let secs = v.elapsed.as_secs();
        ui.label(
            RichText::new(format!(
                "{} total in {}:{:02}",
                c.total,
                secs / 60,
                secs % 60
            ))
            .weak(),
        );
        ui.separator();
        for (name, n, tip) in [
            ("beacons", c.beacons, "Access points announcing themselves"),
            ("probe req", c.probe_req, "Devices looking for networks"),
            ("probe resp", c.probe_resp, "Access points answering them"),
            (
                "data",
                c.data,
                "Data frames (contents of protected networks stay encrypted)",
            ),
            ("control", c.control, "ACK, RTS, CTS and similar"),
            ("join", c.joins, "Authentication and (re)association"),
            (
                "other mgmt",
                c.other_mgmt,
                "Action frames and other management",
            ),
        ] {
            ui.label(format!("{name} {n}")).on_hover_text(tip);
        }
        let kicks = ui.label(
            RichText::new(format!("deauth {}", c.kicks)).color(if c.kicks > 50 {
                ORANGE
            } else {
                ui.visuals().text_color()
            }),
        );
        kicks.on_hover_text(
            "Deauthentication and disassociation frames. A few are normal; a flood can mean \
             someone is knocking devices off a network.",
        );
        ui.label(RichText::new(format!("corrupt {}", c.bad)).weak())
            .on_hover_text("Frames with a bad checksum or that couldn't be decoded");
    });
}

fn channel_bars(ui: &mut Ui, v: &View, channels: &[u32]) {
    let chans: Vec<u32> = channels
        .iter()
        .filter_map(|f| channel_from_freq(*f))
        .collect();
    if chans.is_empty() {
        return;
    }
    let max = v
        .per_channel
        .iter()
        .map(|(_, n)| *n)
        .max()
        .unwrap_or(0)
        .max(1);
    let current = v.freq.and_then(channel_from_freq);
    let width = (ui.available_width() - 8.0).min(chans.len() as f32 * 44.0);
    let (rect, _) = ui.allocate_exact_size(vec2(width, 54.0), Sense::hover());
    let painter = ui.painter();
    let slot = rect.width() / chans.len() as f32;
    for (i, ch) in chans.iter().enumerate() {
        let n = v
            .per_channel
            .iter()
            .find(|(c, _)| c == ch)
            .map_or(0, |(_, n)| *n);
        let x0 = rect.left() + i as f32 * slot + 3.0;
        let bar_h = 34.0 * (n as f32 / max as f32);
        let base = rect.top() + 36.0;
        let bar = egui::Rect::from_min_max(
            egui::pos2(x0, base - bar_h),
            egui::pos2(x0 + slot - 6.0, base),
        );
        let color = if Some(*ch) == current {
            GREEN
        } else {
            ui.visuals().widgets.inactive.bg_fill
        };
        painter.rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(x0, rect.top() + 2.0),
                egui::pos2(x0 + slot - 6.0, base),
            ),
            2.0,
            ui.visuals().extreme_bg_color,
        );
        painter.rect_filled(bar, 2.0, color);
        painter.text(
            egui::pos2(x0 + (slot - 6.0) / 2.0, base + 9.0),
            Align2::CENTER_CENTER,
            ch.to_string(),
            FontId::proportional(11.0),
            ui.visuals().text_color(),
        );
    }
    ui.label(
        RichText::new("Frames heard per channel this session (green = tuned now)")
            .small()
            .weak(),
    );
}

fn ap_table(ui: &mut Ui, v: &View, needle: &str) {
    let mut clients_of: std::collections::HashMap<Mac, usize> = Default::default();
    for c in &v.clients {
        if let Some(b) = c.bssid {
            *clients_of.entry(b).or_default() += 1;
        }
    }
    let rows: Vec<&MonAp> = v
        .aps
        .iter()
        .filter(|a| {
            needle.is_empty()
                || a.ssid
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(needle)
                || format_mac(&a.bssid).contains(needle)
        })
        .collect();
    let weak = ui.visuals().weak_text_color();
    TableBuilder::new(ui)
        .id_salt("mon_aps")
        .striped(true)
        .resizable(true)
        .auto_shrink(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::initial(200.0).at_least(80.0).clip(true))
        .column(Column::initial(135.0))
        .column(Column::initial(36.0))
        .column(Column::initial(70.0))
        .column(Column::initial(120.0).clip(true))
        .column(Column::initial(70.0))
        .column(Column::initial(70.0))
        .column(Column::initial(60.0))
        .column(Column::initial(60.0))
        .column(Column::remainder().at_least(60.0))
        .header(22.0, |mut h| {
            for (t, tip) in [
                ("SSID", ""),
                ("BSSID", ""),
                ("Ch", ""),
                ("Signal", ""),
                ("Security", ""),
                ("Beacons", ""),
                ("Data", "Data frames to or from this AP"),
                ("Clients", "Devices seen exchanging data with it"),
                ("Deauth", "Deauthentication / disassociation frames for this AP"),
                ("Last seen", ""),
            ] {
                h.col(|ui| {
                    let r = ui.label(crate::theme::strong(t));
                    if !tip.is_empty() {
                        r.on_hover_text(tip);
                    }
                });
            }
        })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let a = rows[row.index()];
                row.col(|ui| match &a.ssid {
                    Some(s) if a.revealed => {
                        ui.label(privacy::ssid(s));
                        ui.label(RichText::new("revealed").small().color(ORANGE)).on_hover_text(
                            "Hidden in beacons; learned from a probe response or a device joining it",
                        );
                    }
                    Some(s) => {
                        ui.label(privacy::ssid(s));
                    }
                    None => {
                        ui.label(RichText::new("<hidden>").italics().color(weak));
                    }
                });
                row.col(|ui| {
                    ui.monospace(privacy::mac(&a.bssid));
                });
                row.col(|ui| {
                    ui.label(a.channel.map_or(String::new(), |c| c.to_string()));
                });
                row.col(|ui| {
                    ui.monospace(dbm(a.dbm));
                });
                row.col(|ui| {
                    ui.label(&a.security);
                });
                row.col(|ui| {
                    ui.label(a.beacons.to_string());
                });
                row.col(|ui| {
                    ui.label(a.data.to_string());
                });
                row.col(|ui| {
                    ui.label(clients_of.get(&a.bssid).copied().unwrap_or(0).to_string());
                });
                row.col(|ui| {
                    let t = RichText::new(a.kicks.to_string());
                    ui.label(if a.kicks > 20 { t.color(ORANGE) } else { t });
                });
                row.col(|ui| {
                    ui.label(ago(a.last_seen));
                });
            });
        });
}

/// Client list, or (with `probes_only`) the devices looking for networks.
fn client_table(ui: &mut Ui, v: &View, needle: &str, probes_only: bool) {
    let ssid_of = |b: &Mac| {
        v.aps
            .iter()
            .find(|a| &a.bssid == b)
            .and_then(|a| a.ssid.clone())
    };
    let mut rows: Vec<&Client> = v
        .clients
        .iter()
        .filter(|c| !probes_only || !c.probed.is_empty())
        .filter(|c| {
            needle.is_empty()
                || format_mac(&c.mac).contains(needle)
                || c.probed.iter().any(|s| s.to_lowercase().contains(needle))
                || c.bssid
                    .and_then(|b| ssid_of(&b))
                    .is_some_and(|s| s.to_lowercase().contains(needle))
        })
        .collect();
    if probes_only {
        rows.sort_by_key(|c| std::cmp::Reverse(c.probes));
    }
    let weak = ui.visuals().weak_text_color();
    let mut tb = TableBuilder::new(ui)
        .id_salt(if probes_only {
            "mon_probes"
        } else {
            "mon_clients"
        })
        .striped(true)
        .resizable(true)
        .auto_shrink(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::initial(200.0));
    let titles: &[&str] = if probes_only {
        tb = tb
            .column(Column::initial(420.0).clip(true))
            .column(Column::initial(70.0))
            .column(Column::initial(70.0))
            .column(Column::remainder().at_least(60.0));
        &["Device", "Looking for", "Requests", "Signal", "Last seen"]
    } else {
        tb = tb
            .column(Column::initial(240.0).clip(true))
            .column(Column::initial(70.0))
            .column(Column::initial(70.0))
            .column(Column::initial(260.0).clip(true))
            .column(Column::remainder().at_least(60.0));
        &[
            "Device",
            "Connected to",
            "Signal",
            "Frames",
            "Looking for",
            "Last seen",
        ]
    };
    tb.header(22.0, |mut h| {
        for t in titles {
            h.col(|ui| {
                ui.label(crate::theme::strong(*t));
            });
        }
    })
    .body(|body| {
        body.rows(22.0, rows.len(), |mut row| {
            let c = rows[row.index()];
            row.col(|ui| {
                ui.monospace(privacy::mac(&c.mac));
                if frames::is_local(&c.mac) {
                    ui.label(RichText::new("random").small().color(weak))
                        .on_hover_text(
                            "Locally administered address: phones use random MACs like this while \
                         searching, so one device can show up several times.",
                        );
                }
            });
            let probed = c
                .probed
                .iter()
                .map(|s| privacy::ssid(s))
                .collect::<Vec<_>>()
                .join(", ");
            if probes_only {
                row.col(|ui| {
                    ui.label(&probed);
                });
                row.col(|ui| {
                    ui.label(c.probes.to_string());
                });
            } else {
                row.col(|ui| match c.bssid {
                    Some(b) => {
                        let name =
                            ssid_of(&b).map_or_else(|| privacy::mac(&b), |s| privacy::ssid(&s));
                        ui.label(name);
                    }
                    None => {
                        ui.label(RichText::new("not connected").color(weak));
                    }
                });
            }
            row.col(|ui| {
                ui.monospace(dbm(c.dbm));
            });
            if !probes_only {
                row.col(|ui| {
                    ui.label(c.frames.to_string());
                });
                row.col(|ui| {
                    ui.label(RichText::new(&probed).color(weak));
                });
            }
            row.col(|ui| {
                ui.label(ago(c.last_seen));
            });
        });
    });
}

fn inject_label(ui: &mut Ui, r: &Result<InjectResult, String>) {
    match r {
        Ok(r) if r.responses > 0 => {
            ui.label(
                RichText::new(format!(
                    "Injection works: {} replies from {} AP{}",
                    r.responses,
                    r.aps,
                    if r.aps == 1 { "" } else { "s" }
                ))
                .color(GREEN),
            );
        }
        Ok(r) => {
            ui.label(RichText::new(format!("{} probes sent, no replies", r.sent)).color(ORANGE))
                .on_hover_text(
                    "Either no access point is on this channel, or injection isn't working. \
                     Lock to a busy channel and try again.",
                );
        }
        Err(e) => {
            ui.label(
                RichText::new(format!("Injection failed: {e}")).color(ui.visuals().error_fg_color),
            );
        }
    }
}

fn open_folder_button(ui: &mut Ui, file: &std::path::Path) {
    if ui.small_button("Open folder").clicked()
        && let Some(dir) = file.parent()
    {
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

fn footnote(ui: &mut Ui) {
    ui.add_space(6.0);
    ui.label(
        RichText::new(
            "Only capture where you're allowed to. Contents of protected networks stay encrypted; \
             this app only reads frame headers and network names.",
        )
        .small()
        .weak(),
    );
}

fn dbm(d: Option<i8>) -> String {
    d.map_or(String::new(), |d| format!("{d} dBm"))
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

fn ago(t: Instant) -> String {
    match t.elapsed().as_secs() {
        0 => "now".into(),
        s @ 1..=119 => format!("{s} s ago"),
        s => format!("{} min ago", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::BROADCAST;
    use crate::frames::tests::{beacon_body, data, mgmt, radiotap};
    use crate::monitor::Stats;
    use crate::nl80211::{IfType, Interface};

    fn pkt(freq: u16, dbm: i8, frame: Vec<u8>) -> Vec<u8> {
        let mut p = radiotap(freq, dbm, false);
        p.extend(frame);
        p
    }

    #[test]
    fn draws_every_tab_and_the_idle_view() {
        let ap: Mac = [0x02, 0, 0, 0, 0, 1];
        let hidden: Mac = [0x02, 0, 0, 0, 0, 2];
        let sta: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let phone: Mac = [0xda, 0xa1, 0x19, 0, 0, 7];
        let now = Instant::now();
        let mut stats = Stats::default();
        stats.record(
            &pkt(2437, -50, mgmt(8, BROADCAST, ap, ap, &beacon_body(b"home"))),
            now,
        );
        stats.record(
            &pkt(
                2412,
                -70,
                mgmt(8, BROADCAST, hidden, hidden, &beacon_body(&[0; 4])),
            ),
            now,
        );
        stats.record(&pkt(2437, -60, data(true, false, ap, sta, BROADCAST)), now);
        let mut probe = vec![0, 4];
        probe.extend_from_slice(b"cafe");
        stats.record(
            &pkt(2462, -75, mgmt(4, BROADCAST, phone, BROADCAST, &probe)),
            now,
        );

        let iface = InterfaceInfo::from_nl(&Interface {
            ifindex: 1,
            name: "wlan0".into(),
            wiphy: 0,
            iftype: IfType::Monitor,
            mac: [0; 6],
            freq: Some(2437),
            txpower_mbm: None,
            ssid: None,
        });
        let mut view = MonitorView {
            session: Some(Session::fake(stats)),
            for_iface: Some("wlan0".into()),
            tuned: true,
            ..Default::default()
        };
        let ctx = egui::Context::default();
        for tab in [Tab::Aps, Tab::Clients, Tab::Probes] {
            view.tab = tab;
            for filter in ["", "cafe", "02:00"] {
                let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface, filter));
            }
        }
        assert!(view.is_running());
        view.stop();
        assert!(!view.is_running());
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface, ""));
    }
}

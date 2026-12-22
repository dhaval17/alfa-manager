//! The monitor-mode view: capture controls, frame counters, channel air
//! time, the access point / client / probe request tables, a frame viewer,
//! attack findings and roaming.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, Ui, vec2};
use egui_extras::{Column, TableBuilder};

use crate::ap::{channel_from_freq, format_mac};
use crate::device::InterfaceInfo;
use crate::frame_info::{self, Group};
use crate::frames::{self, Mac};
use crate::ids::{Finding, Severity, Threat};
use crate::monitor::{Captured, Client, Counters, InjectResult, MonAp, Roam, Session, State};
use crate::monitor_helper::Cmd;
use crate::privacy;
use crate::theme::{self, GREEN, ORANGE, RED};

const COMMON_2G: [u32; 3] = [2412, 2437, 2462];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Aps,
    Clients,
    Probes,
    Frames,
    Security,
    Roaming,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Show {
    All,
    Management,
    Control,
    Data,
}

/// Frame viewer state.
struct FramesView {
    show: Show,
    hide_beacons: bool,
    /// Frozen list while paused.
    paused: Option<Vec<Arc<Captured>>>,
    selected: Option<u64>,
    note: Option<(String, bool)>,
}

impl Default for FramesView {
    fn default() -> Self {
        Self {
            show: Show::All,
            hide_beacons: true,
            paused: None,
            selected: None,
            note: None,
        }
    }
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
    /// Filter for the tables (the top bar's filter is hidden in monitor mode).
    filter: String,
    fv: FramesView,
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
            filter: String::new(),
            fv: FramesView::default(),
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
    /// (channel, air time µs, time listened)
    airtime: Vec<(u32, u64, Duration)>,
    findings: Vec<Finding>,
    roams: Vec<Roam>,
    /// Filled only while the Frames tab is open.
    frames: Vec<Arc<Captured>>,
}

impl MonitorView {
    pub fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(Session::is_live)
    }

    /// Show a pretend capture with made-up data (`--demo capture|frames|roaming`).
    pub fn demo(&mut self, iface: &str, what: &str) {
        let s = Session::fake(crate::monitor::demo_stats());
        let deauth = {
            let mut g = s.shared();
            g.warning = None;
            g.inject = None;
            g.stats
                .frames
                .iter()
                .rev()
                .find(|c| frame_info::summarize(&c.pkt).kind == "Deauthentication")
                .map(|c| c.n)
        };
        self.session = Some(s);
        self.for_iface = Some(iface.to_string());
        self.tuned = true;
        self.tab = match what {
            "frames" => {
                self.fv.selected = deauth;
                Tab::Frames
            }
            "roaming" => Tab::Roaming,
            _ => Tab::Security,
        };
    }

    /// Attack findings raised since the last call, for the Alerts log.
    pub fn take_alerts(&self) -> Vec<String> {
        self.session
            .as_ref()
            .map(Session::take_alerts)
            .unwrap_or_default()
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

    pub fn ui(&mut self, ui: &mut Ui, iface: &InterfaceInfo) {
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
        let view = snapshot(session, self.tab == Tab::Frames && self.fv.paused.is_none());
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
            let danger = view.findings.iter().any(|f| f.severity == Severity::Danger);
            let security = RichText::new(format!("Security ({})", view.findings.len()));
            // Coloured only when not selected (red on the selection is hard to read).
            let security = match (
                view.findings.is_empty() || self.tab == Tab::Security,
                danger,
            ) {
                (true, _) => security,
                (false, true) => security.color(RED),
                (false, false) => security.color(ORANGE),
            };
            for (tab, label) in [
                (
                    Tab::Aps,
                    RichText::new(format!("Access points ({})", view.aps.len())),
                ),
                (
                    Tab::Clients,
                    RichText::new(format!("Clients ({})", view.clients.len())),
                ),
                (
                    Tab::Probes,
                    RichText::new(format!("Probe requests ({probing})")),
                ),
                (Tab::Frames, RichText::new("Frames")),
                (Tab::Security, security),
                (
                    Tab::Roaming,
                    RichText::new(format!("Roaming ({})", view.roams.len())),
                ),
            ] {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.filter.is_empty() && ui.small_button("✕").clicked() {
                    self.filter.clear();
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Filter by name or address")
                        .desired_width(220.0),
                );
            });
        });
        ui.separator();
        let needle = self.filter.trim().to_lowercase();
        match self.tab {
            Tab::Aps => ap_table(ui, &view, &needle),
            Tab::Clients => client_table(ui, &view, &needle, false),
            Tab::Probes => client_table(ui, &view, &needle, true),
            Tab::Frames => frames_tab(ui, &mut self.fv, &view, &needle),
            Tab::Security => security_tab(ui, &view, &needle),
            Tab::Roaming => roaming_tab(ui, &view, &needle),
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

fn snapshot(session: &Session, with_frames: bool) -> View {
    let g = session.shared();
    let now = Instant::now();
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
        airtime: (1..=14u32)
            .map(|ch| {
                let air = g.stats.airtime_us.get(&ch).copied().unwrap_or(0);
                (ch, air, g.stats.listen.time_on(ch, now))
            })
            .collect(),
        findings: g.stats.ids.findings(),
        roams: g.stats.roams.iter().rev().cloned().collect(),
        frames: if with_frames {
            g.stats.frames.iter().cloned().collect()
        } else {
            Vec::new()
        },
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

/// Share of air time used on each channel, from the frames heard there.
fn channel_bars(ui: &mut Ui, v: &View, channels: &[u32]) {
    let chans: Vec<u32> = channels
        .iter()
        .filter_map(|f| channel_from_freq(*f))
        .filter(|c| *c <= 14)
        .collect();
    if chans.is_empty() {
        return;
    }
    let current = v.freq.and_then(channel_from_freq);
    let width = (ui.available_width() - 8.0).min(chans.len() as f32 * 52.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 74.0), Sense::hover());
    let painter = ui.painter();
    let slot = rect.width() / chans.len() as f32;
    let mut hover_text = None;
    for (i, ch) in chans.iter().enumerate() {
        let (air, listened) = v
            .airtime
            .iter()
            .find(|(c, _, _)| c == ch)
            .map_or((0, Duration::ZERO), |(_, a, l)| (*a, *l));
        let frames_here = v
            .per_channel
            .iter()
            .find(|(c, _)| c == ch)
            .map_or(0, |(_, n)| *n);
        let known = listened >= Duration::from_millis(500);
        let pct = if known {
            (air as f64 / listened.as_micros().max(1) as f64 * 100.0).min(100.0) as f32
        } else {
            0.0
        };
        let x0 = rect.left() + i as f32 * slot + 3.0;
        let top = rect.top() + 18.0;
        let base = rect.top() + 56.0;
        let col = egui::Rect::from_min_max(egui::pos2(x0, top), egui::pos2(x0 + slot - 6.0, base));
        painter.rect_filled(col, 3.0, ui.visuals().extreme_bg_color);
        let h = (base - top) * pct / 100.0;
        let color = match pct {
            p if p >= 50.0 => RED,
            p if p >= 25.0 => ORANGE,
            _ => GREEN,
        };
        if h > 0.5 {
            painter.rect_filled(
                egui::Rect::from_min_max(
                    egui::pos2(x0, base - h),
                    egui::pos2(x0 + slot - 6.0, base),
                ),
                3.0,
                color,
            );
        }
        if Some(*ch) == current {
            painter.rect_stroke(
                col.expand(1.5),
                3.0,
                egui::Stroke::new(1.5, ui.visuals().strong_text_color()),
                egui::StrokeKind::Outside,
            );
        }
        painter.text(
            egui::pos2(col.center().x, rect.top() + 8.0),
            Align2::CENTER_CENTER,
            if known {
                format!("{pct:.0}%")
            } else {
                "–".into()
            },
            FontId::proportional(11.5),
            if known {
                ui.visuals().text_color()
            } else {
                ui.visuals().weak_text_color()
            },
        );
        painter.text(
            egui::pos2(col.center().x, base + 9.0),
            Align2::CENTER_CENTER,
            ch.to_string(),
            FontId::proportional(11.5),
            ui.visuals().text_color(),
        );
        if resp
            .hover_pos()
            .is_some_and(|p| p.x >= x0 - 3.0 && p.x < x0 + slot - 3.0)
        {
            hover_text = Some(if known {
                format!(
                    "Channel {ch}: {pct:.0}% of the time busy with frames this card decoded\n\
                     {frames_here} frames · listened {:.1} s",
                    listened.as_secs_f32()
                )
            } else {
                format!("Channel {ch}: not listened to long enough yet")
            });
        }
    }
    if let Some(t) = hover_text {
        resp.on_hover_text(t);
    }
    ui.label(
        RichText::new(
            "Air time used on each channel (outlined: tuned now). Counts frames this 802.11b/g \
             card can decode: 802.11n/ac traffic is invisible to it, so busy channels can be \
             busier than shown.",
        )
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

fn frames_tab(ui: &mut Ui, fv: &mut FramesView, v: &View, needle: &str) {
    // Cheap: the frames themselves are shared, only the pointers are copied.
    let source: Vec<Arc<Captured>> = fv.paused.clone().unwrap_or_else(|| v.frames.clone());
    // Newest first, with the filters applied.
    let rows: Vec<(Arc<Captured>, frame_info::Summary)> = source
        .iter()
        .rev()
        .map(|c| (c.clone(), frame_info::summarize(&c.pkt)))
        .filter(|(_, s)| match fv.show {
            Show::All => true,
            Show::Management => s.group == Group::Management,
            Show::Control => s.group == Group::Control,
            Show::Data => s.group == Group::Data,
        })
        .filter(|(_, s)| !(fv.hide_beacons && s.is_beacon()))
        .filter(|(_, s)| needle.is_empty() || frame_info::haystack(s).contains(needle))
        .collect();

    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("frames_show")
            .selected_text(match fv.show {
                Show::All => "All frames",
                Show::Management => "Management",
                Show::Control => "Control",
                Show::Data => "Data",
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut fv.show, Show::All, "All frames");
                ui.selectable_value(&mut fv.show, Show::Management, "Management")
                    .on_hover_text("Beacons, probes, joining, disconnects, actions");
                ui.selectable_value(&mut fv.show, Show::Control, "Control")
                    .on_hover_text("ACK, RTS, CTS, block acks");
                ui.selectable_value(&mut fv.show, Show::Data, "Data");
            });
        ui.checkbox(&mut fv.hide_beacons, "Hide beacons")
            .on_hover_text("Access points announce themselves ~10 times a second each");
        let paused = fv.paused.is_some();
        if ui
            .button(if paused { "Resume" } else { "Pause" })
            .on_hover_text("Freeze the list to read it; capture keeps running")
            .clicked()
        {
            fv.paused = if paused { None } else { Some(v.frames.clone()) };
        }
        ui.label(
            RichText::new(format!(
                "{} shown of the latest {} frames{}",
                rows.len(),
                source.len(),
                if paused { " (paused)" } else { "" }
            ))
            .weak(),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let wireshark = which("wireshark");
            let label = if wireshark.is_some() {
                "Open in Wireshark"
            } else {
                "Save as pcap"
            };
            if ui
                .add_enabled(!rows.is_empty(), egui::Button::new(label))
                .on_hover_text("Saves the frames shown (as filtered) to ~/alfa-captures")
                .clicked()
            {
                let mut list: Vec<&Arc<Captured>> = rows.iter().map(|(c, _)| c).collect();
                list.reverse(); // oldest first in the file
                fv.note = Some(match save_pcap(&list) {
                    Ok(path) => {
                        if let Some(w) = &wireshark {
                            open_with(w, &path);
                        }
                        (format!("Saved {}", path.display()), false)
                    }
                    Err(e) => (format!("Couldn't save: {e}"), true),
                });
            }
        });
    });
    if let Some((msg, err)) = &fv.note {
        let color = if *err {
            ui.visuals().error_fg_color
        } else {
            ui.visuals().weak_text_color()
        };
        ui.label(RichText::new(msg).small().color(color));
    }

    let selected = fv
        .selected
        .and_then(|n| source.iter().find(|c| c.n == n).cloned());
    let avail = ui.available_height();
    let details_h = if selected.is_some() {
        (avail * 0.5).clamp(200.0, 380.0)
    } else {
        0.0
    };
    // The table's header and spacing come on top of its rows.
    let table_h = (avail - details_h - 34.0).max(120.0);
    let weak = ui.visuals().weak_text_color();
    let text_color = ui.visuals().text_color();
    let mut clicked = None;
    ui.allocate_ui(vec2(ui.available_width(), table_h), |ui| {
        TableBuilder::new(ui)
            .id_salt("frames")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .min_scrolled_height(60.0)
            .max_scroll_height(table_h)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(56.0))
            .column(Column::initial(96.0))
            .column(Column::initial(34.0))
            .column(Column::initial(66.0))
            .column(Column::initial(150.0).clip(true))
            .column(Column::initial(150.0).clip(true))
            .column(Column::initial(150.0).clip(true))
            .column(Column::remainder().clip(true))
            .header(22.0, |mut h| {
                for t in [
                    "No.", "Time", "Ch", "Signal", "Type", "From", "To", "Details",
                ] {
                    h.col(|ui| {
                        ui.label(theme::strong(t));
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, rows.len(), |mut row| {
                    let (c, sm) = &rows[row.index()];
                    let is_sel = fv.selected == Some(c.n);
                    row.set_selected(is_sel);
                    let kind_color = match (sm.group, sm.kind) {
                        _ if is_sel => text_color,
                        (Group::Bad, _) => weak,
                        (_, "Deauthentication" | "Disassociation") => ORANGE,
                        (Group::Control, _) => weak,
                        _ => text_color,
                    };
                    row.col(|ui| {
                        ui.label(RichText::new(c.n.to_string()).weak());
                    });
                    row.col(|ui| {
                        ui.label(clock_ms(c.at));
                    });
                    row.col(|ui| {
                        ui.label(sm.channel.map_or("-".into(), |c| c.to_string()));
                    });
                    row.col(|ui| {
                        ui.label(dbm(sm.dbm));
                    });
                    row.col(|ui| {
                        let mut t = RichText::new(sm.kind).color(kind_color);
                        if sm.retry {
                            t = t.italics();
                        }
                        ui.label(t)
                            .on_hover_text(if sm.retry { "Retransmission" } else { "" });
                    });
                    row.col(|ui| {
                        ui.label(sm.from.map_or("-".into(), |m| privacy::mac(&m)));
                    });
                    row.col(|ui| {
                        ui.label(sm.to.map_or("-".into(), |m| privacy::mac(&m)));
                    });
                    row.col(|ui| {
                        ui.label(&sm.info);
                    });
                    if row.response().clicked() {
                        clicked = Some(c.n);
                    }
                });
            });
    });
    if let Some(n) = clicked {
        fv.selected = (fv.selected != Some(n)).then_some(n);
    }

    if let Some(c) = selected {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(theme::strong(format!("Frame {}", c.n)));
            ui.label(RichText::new(clock_ms(c.at)).weak());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("✕").on_hover_text("Close").clicked() {
                    fv.selected = None;
                }
            });
        });
        ui.columns(2, |cols| {
            egui::ScrollArea::vertical()
                .id_salt("frame_details")
                .max_height((details_h - 56.0).max(120.0))
                .show(&mut cols[0], |ui| {
                    ui.spacing_mut().interact_size.y = 0.0;
                    ui.spacing_mut().item_spacing.y = 3.0;
                    for (title, rows) in frame_info::details(&c.pkt) {
                        ui.label(theme::strong(title));
                        egui::Grid::new(("frame_section", c.n, ui.next_auto_id()))
                            .num_columns(2)
                            .spacing([14.0, 3.0])
                            .show(ui, |ui| {
                                for (k, v) in rows {
                                    ui.label(RichText::new(k).weak());
                                    ui.add(egui::Label::new(v).wrap());
                                    ui.end_row();
                                }
                            });
                        ui.add_space(4.0);
                    }
                });
            egui::ScrollArea::vertical()
                .id_salt("frame_hex")
                .max_height((details_h - 56.0).max(120.0))
                .show(&mut cols[1], |ui| {
                    let start = frames::parse_radiotap(&c.pkt).map_or(0, |r| r.len);
                    let body = c.pkt.get(start..).unwrap_or(&[]);
                    ui.label(
                        RichText::new(frame_info::hex_dump(body, 512))
                            .monospace()
                            .size(11.5),
                    );
                });
        });
    }
}

fn security_tab(ui: &mut Ui, v: &View, needle: &str) {
    let list: Vec<&Finding> = v
        .findings
        .iter()
        .filter(|f| {
            needle.is_empty()
                || f.detail.to_lowercase().contains(needle)
                || f.threat.title().to_lowercase().contains(needle)
                || f.bssid.is_some_and(|b| format_mac(&b).contains(needle))
                || f.ssid
                    .as_ref()
                    .is_some_and(|s| s.to_lowercase().contains(needle))
        })
        .collect();
    egui::ScrollArea::vertical()
        .id_salt("security")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if list.is_empty() {
                theme::card(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(if v.findings.is_empty() {
                            "✔  No attacks seen since the capture started"
                        } else {
                            "Nothing matches the filter"
                        })
                        .family(theme::bold())
                        .color(GREEN),
                    );
                    ui.add_space(4.0);
                    ui.label("Watching for:");
                    for t in [
                        Threat::DisconnectFlood,
                        Threat::FakeNetworkFlood,
                        Threat::JoinFlood,
                        Threat::EvilTwin,
                        Threat::ClonedAp,
                        Threat::ManyNames,
                    ] {
                        ui.label(format!("•  {}", t.title()))
                            .on_hover_text(t.explain());
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Listening only: nothing is transmitted. While hopping, the card \
                             hears each channel part of the time; fix it on one channel to \
                             watch a network closely.",
                        )
                        .weak(),
                    );
                });
                return;
            }
            for f in list {
                let color = match f.severity {
                    Severity::Danger => RED,
                    Severity::Warning => ORANGE,
                };
                theme::callout(ui, color, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        theme::pill(
                            ui,
                            match f.severity {
                                Severity::Danger => "Danger",
                                Severity::Warning => "Warning",
                            },
                            color,
                        );
                        ui.label(theme::strong(f.threat.title()).size(15.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let mut meta = vec![format!("last {}", crate::history::clock(f.last))];
                            if f.first != f.last {
                                meta.push(format!("since {}", crate::history::clock(f.first)));
                            }
                            if let Some(ch) = f.channel {
                                meta.push(format!("channel {ch}"));
                            }
                            ui.label(RichText::new(meta.join("  ·  ")).weak());
                        });
                    });
                    ui.label(privacy::scrub(&f.detail));
                    ui.label(RichText::new(f.threat.explain()).small().weak());
                });
                ui.add_space(6.0);
            }
        });
}

fn roaming_tab(ui: &mut Ui, v: &View, needle: &str) {
    let list: Vec<&Roam> = v
        .roams
        .iter()
        .filter(|r| {
            needle.is_empty()
                || format_mac(&r.client).contains(needle)
                || format_mac(&r.from).contains(needle)
                || format_mac(&r.to).contains(needle)
                || r.to_ssid
                    .as_ref()
                    .is_some_and(|s| s.to_lowercase().contains(needle))
        })
        .collect();
    if list.is_empty() {
        ui.add_space(8.0);
        ui.label(
            RichText::new(if v.roams.is_empty() {
                "No roaming seen yet. A device shows up here when it moves from one access point \
                 to another (for example between mesh nodes), as long as both are on channels \
                 this card listens to."
            } else {
                "Nothing matches the filter."
            })
            .weak(),
        );
        return;
    }
    let ap = |m: &Mac, ch: Option<u32>| {
        let mut s = privacy::mac(m);
        if let Some(c) = ch {
            s.push_str(&format!("  ·  ch {c}"));
        }
        s
    };
    TableBuilder::new(ui)
        .id_salt("roams")
        .striped(true)
        .resizable(true)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::initial(80.0))
        .column(Column::initial(200.0).clip(true))
        .column(Column::initial(200.0).clip(true))
        .column(Column::initial(200.0).clip(true))
        .column(Column::initial(200.0).clip(true))
        .column(Column::remainder())
        .header(22.0, |mut h| {
            for t in ["Time", "Device", "Network", "From", "To", "Signal"] {
                h.col(|ui| {
                    ui.label(theme::strong(t));
                });
            }
        })
        .body(|body| {
            body.rows(26.0, list.len(), |mut row| {
                let r = list[row.index()];
                row.col(|ui| {
                    ui.label(crate::history::clock(r.at));
                });
                row.col(|ui| {
                    let who = ui.label(privacy::mac(&r.client));
                    if let Some(v) = crate::oui::vendor(&r.client) {
                        who.on_hover_text(v);
                    }
                });
                row.col(|ui| {
                    let to = r.to_ssid.as_deref().map_or("hidden".into(), privacy::ssid);
                    if r.same_network() {
                        ui.label(to);
                    } else {
                        let from = r
                            .from_ssid
                            .as_deref()
                            .map_or("hidden".into(), privacy::ssid);
                        ui.label(RichText::new(format!("{from} → {to}")).color(ORANGE))
                            .on_hover_text("Switched to another network");
                    }
                });
                row.col(|ui| {
                    ui.label(ap(&r.from, r.from_ch));
                });
                row.col(|ui| {
                    ui.label(ap(&r.to, r.to_ch));
                });
                row.col(|ui| {
                    ui.label(dbm(r.dbm));
                });
            });
        });
}

/// Local time with milliseconds.
fn clock_ms(t: SystemTime) -> String {
    let ms = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_millis());
    format!("{}.{ms:03}", crate::history::clock(t))
}

fn which(cmd: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/local/bin", "/bin"]
        .iter()
        .map(|d| PathBuf::from(d).join(cmd))
        .find(|p| p.exists())
}

/// Write frames to ~/alfa-captures/frames-<time>.pcap.
fn save_pcap(list: &[&Arc<Captured>]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let home = std::env::var_os("HOME").ok_or_else(|| std::io::Error::other("HOME not set"))?;
    let dir = PathBuf::from(home).join("alfa-captures");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        "frames-{}.pcap",
        crate::monitor::file_stamp(SystemTime::now())
    ));
    let mut f = std::io::BufWriter::new(std::fs::File::create(&path)?);
    f.write_all(&frames::pcap_global_header())?;
    for c in list {
        f.write_all(&frames::pcap_record_header(c.at, c.pkt.len()))?;
        f.write_all(&c.pkt)?;
    }
    f.flush()?;
    Ok(path)
}

/// Start a program on a file without waiting for it.
fn open_with(program: &std::path::Path, file: &std::path::Path) {
    if let Ok(mut child) = std::process::Command::new(program).arg(file).spawn() {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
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
        for tab in [
            Tab::Aps,
            Tab::Clients,
            Tab::Probes,
            Tab::Frames,
            Tab::Security,
            Tab::Roaming,
        ] {
            view.tab = tab;
            for filter in ["", "cafe", "02:00"] {
                view.filter = filter.into();
                let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface));
            }
        }
        // The frame viewer with a frame selected, paused, filtered by kind.
        view.tab = Tab::Frames;
        view.filter.clear();
        view.fv.selected = Some(1);
        view.fv.show = Show::Management;
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface));
        view.fv.paused = Some(Vec::new());
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface));

        // The demo capture: findings, roams and frames all present.
        let mut demo = MonitorView::default();
        demo.demo("wlan0", "frames");
        let g = demo.session.as_ref().unwrap().shared();
        let threats: Vec<_> = g.stats.ids.findings().iter().map(|f| f.threat).collect();
        assert!(
            threats.contains(&crate::ids::Threat::DisconnectFlood),
            "{threats:?}"
        );
        assert!(
            threats.contains(&crate::ids::Threat::EvilTwin),
            "{threats:?}"
        );
        assert_eq!(g.stats.roams.len(), 1);
        drop(g);
        assert!(demo.fv.selected.is_some());
        let _ = ctx.run_ui(Default::default(), |ui| demo.ui(ui, &iface));
        assert!(view.is_running());
        view.stop();
        assert!(!view.is_running());
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &iface));
    }
}

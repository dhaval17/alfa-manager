//! The Soft AP view: set up and run the open lab network, switch internet
//! sharing on and off, and watch devices (connected, attempting, past,
//! blocked) with disconnect / block controls.

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use eframe::egui::{self, Align, Color32, Layout, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

use crate::ap::channel_from_freq;
use crate::device::InterfaceInfo;
use crate::frames;
use crate::history;
use crate::oui;
use crate::privacy;
use crate::softap::{DevState, Device, SoftAp, State, Tracker};
use crate::softap_helper::Cmd;

const GREEN: Color32 = Color32::from_rgb(0x3c, 0xb3, 0x71);
const ORANGE: Color32 = Color32::from_rgb(0xe8, 0x9a, 0x2c);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Connected,
    Attempting,
    Past,
    Blocked,
}

/// Soft AP setup, as remembered between runs.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SoftApPrefs {
    pub name: String,
    pub freq: u32,
    pub share: bool,
    pub approval: bool,
}

impl Default for SoftApPrefs {
    fn default() -> Self {
        SoftApView::default().prefs()
    }
}

pub struct SoftApView {
    ap: Option<SoftAp>,
    for_iface: Option<String>,
    name: String,
    freq: u32,
    share: bool,
    /// Save a troubleshooting capture + log of the next run.
    debug: bool,
    /// Ask before letting each device use the network.
    approval: bool,
    tab: Tab,
    /// Device history kept across runs (this app session).
    saved: Tracker,
    /// Internet state the user asked for, until the helper confirms it.
    internet_wanted: Option<bool>,
    /// Approval setting the user asked for, until the helper confirms it.
    approval_wanted: Option<bool>,
    note: Option<(String, bool)>,
}

impl Default for SoftApView {
    fn default() -> Self {
        Self {
            ap: None,
            for_iface: None,
            name: "alfa-lab".into(),
            freq: 2437,
            share: true,
            debug: false,
            approval: true,
            tab: Tab::Connected,
            saved: Tracker::default(),
            internet_wanted: None,
            approval_wanted: None,
            note: None,
        }
    }
}

/// Snapshot of the running AP, so the lock isn't held while drawing.
struct View {
    state: State,
    gateway: Option<String>,
    bssid: Option<frames::Mac>,
    internet: Option<bool>,
    approval: Option<bool>,
    pending: Vec<Device>,
    warning: Option<String>,
    up: Duration,
    connected: Vec<Device>,
    attempting: Vec<Device>,
    past: Vec<Device>,
    blocked: Vec<Device>,
    blocked_set: HashSet<frames::Mac>,
    log: Vec<(SystemTime, String)>,
    debug_files: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

impl SoftApView {
    pub fn is_running(&self) -> bool {
        self.ap.as_ref().is_some_and(SoftAp::is_live)
    }

    pub fn prefs(&self) -> SoftApPrefs {
        SoftApPrefs {
            name: self.name.clone(),
            freq: self.freq,
            share: self.share,
            approval: self.approval,
        }
    }

    pub fn apply_prefs(&mut self, p: &SoftApPrefs) {
        self.name = p.name.clone();
        self.freq = p.freq;
        self.share = p.share;
        self.approval = p.approval;
    }

    /// Stop broadcasting (the helper undoes its changes and exits).
    pub fn stop(&mut self) {
        if let Some(ap) = self.ap.take() {
            self.saved = std::mem::take(&mut ap.shared().tracker);
            drop(ap);
        }
        self.internet_wanted = None;
        self.approval_wanted = None;
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        nearby: &HashSet<String>,
        busy: Option<&str>,
    ) {
        if self.for_iface.as_deref() != Some(&iface.name) {
            self.stop();
            self.for_iface = Some(iface.name.clone());
            self.note = None;
        }
        ui.add_space(6.0);
        let Some(ap) = &mut self.ap else {
            self.setup(ui, iface, nearby, busy);
            return;
        };
        ui.ctx().request_repaint_after(Duration::from_millis(500));
        let v = snapshot(ap);
        match &v.state {
            State::Starting => {
                ui.heading(format!("Soft AP on {}", privacy::scrub(&iface.name)));
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Starting... approve the password prompt if one appears.");
                });
                if ui.button("Cancel").clicked() {
                    self.stop();
                }
            }
            State::Ended(reason) => {
                let reason = reason.clone();
                self.stop();
                self.note = Some((format!("Soft AP stopped: {reason}"), reason != "Stopped"));
            }
            State::Running => self.running(ui, &v),
        }
    }

    fn setup(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        nearby: &HashSet<String>,
        busy: Option<&str>,
    ) {
        ui.heading(format!("Soft AP on {}", privacy::scrub(&iface.name)));
        ui.label("Host an open Wi-Fi network from the Alfa card, for testing and labs.");
        ui.add_space(6.0);
        egui::Frame::new()
            .stroke(Stroke::new(1.0, ORANGE))
            .corner_radius(4.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Open network").strong().color(ORANGE));
                ui.label(
                    "Anyone nearby can join, and traffic over the air isn't encrypted. Devices get \
                     internet through this laptop while sharing is on, but can't reach your home \
                     network (router, NAS, other devices). The card supports only an unencrypted \
                     soft AP: expect a few Mb/s and the odd dropout.",
                );
            });
        ui.add_space(8.0);

        let channels: Vec<u32> = {
            let mut c: Vec<u32> = iface
                .channels
                .iter()
                .filter(|c| (2412..=2472).contains(&c.freq) && !c.disabled && !c.no_ir)
                .map(|c| c.freq)
                .collect();
            if c.is_empty() {
                c = (1..=11).map(|ch| 2407 + 5 * ch).collect();
            }
            c
        };
        if !channels.contains(&self.freq) {
            self.freq = channels[channels.len() / 2];
        }
        let name = self.name.trim().to_string();
        let problem = if name.is_empty() {
            Some("Give the network a name".to_string())
        } else if name.len() > 32 {
            Some("The name can be at most 32 bytes".to_string())
        } else if nearby.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            Some(format!(
                "\"{name}\" is already used by a network nearby. Pick another name, so this can't \
                 be mistaken for (or used to impersonate) it."
            ))
        } else {
            None
        };

        egui::Grid::new("softap_setup")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label("Network name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.name)
                        .desired_width(220.0)
                        .char_limit(32),
                );
                ui.end_row();
                ui.label("Channel");
                egui::ComboBox::from_id_salt("softap_channel")
                    .selected_text(
                        channel_from_freq(self.freq).map_or("?".into(), |c| c.to_string()),
                    )
                    .show_ui(ui, |ui| {
                        for f in &channels {
                            let ch = channel_from_freq(*f).unwrap_or(0);
                            ui.selectable_value(&mut self.freq, *f, format!("{ch}  ({f} MHz)"));
                        }
                    });
                ui.end_row();
                ui.label("Internet");
                ui.checkbox(
                    &mut self.share,
                    "Share this laptop's internet (can be switched later)",
                );
                ui.end_row();
                ui.label("Approval");
                ui.checkbox(
                    &mut self.approval,
                    "Ask me to approve every device before it can use the network",
                )
                .on_hover_text(
                    "Devices can associate but get no address or traffic until you click \
                     Approve. Each approval lasts until that device disconnects.",
                );
                ui.end_row();
            ui.label("Troubleshooting");
            ui.checkbox(&mut self.debug, "Save a capture of the handshakes and a log to ~/alfa-captures")
                .on_hover_text(
                    "Records frames to and from this soft AP (cut at 600 bytes), probe requests and \
                     what it sends, plus an event log. Useful when a device won't join.",
                );
            ui.end_row();
            });
        if let Some(p) = &problem {
            ui.label(RichText::new(p).color(ui.visuals().error_fg_color));
        }
        ui.add_space(6.0);
        let start = ui
            .add_enabled(
                problem.is_none() && busy.is_none(),
                egui::Button::new(RichText::new("▶ Start soft AP").strong()),
            )
            .on_hover_text(
                "Asks for your password: it creates a network interface and firewall rules",
            )
            .on_disabled_hover_text(busy.unwrap_or("Fix the settings above first"));
        if start.clicked() {
            match SoftAp::start(
                &iface.name,
                &name,
                self.freq,
                self.share,
                self.approval,
                std::mem::take(&mut self.saved),
                self.debug,
            ) {
                Ok(ap) => {
                    self.ap = Some(ap);
                    self.internet_wanted = Some(self.share);
                    self.approval_wanted = Some(self.approval);
                    self.note = None;
                }
                Err(e) => self.note = Some((format!("Could not start: {e}"), true)),
            }
        }
        if let Some((msg, is_err)) = &self.note {
            let color = if *is_err {
                ui.visuals().error_fg_color
            } else {
                ui.visuals().text_color()
            };
            ui.label(RichText::new(privacy::scrub(msg)).color(color));
        }

        let past = self.saved.past();
        if !past.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new(format!("Devices from earlier runs ({})", past.len())).strong());
            device_table(
                ui,
                "softap_saved",
                &past,
                Tab::Past,
                &HashSet::new(),
                &mut Vec::new(),
                false,
            );
        }
    }

    fn running(&mut self, ui: &mut Ui, v: &View) {
        let Some(ap) = &mut self.ap else { return };
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut stop = false;

        ui.horizontal(|ui| {
            ui.label(RichText::new("●").color(GREEN).size(18.0));
            ui.heading(format!("Broadcasting \"{}\"", privacy::ssid(&ap.ssid)));
            ui.separator();
            if ui.button("■ Stop").clicked() {
                stop = true;
            }
        });
        let secs = v.up.as_secs();
        ui.label(
            RichText::new(format!(
                "Channel {}  ·  gateway {}  ·  BSSID {}  ·  up {}:{:02}",
                channel_from_freq(ap.freq).unwrap_or(0),
                v.gateway.as_deref().unwrap_or("?"),
                v.bssid.map(|b| privacy::mac(&b)).unwrap_or_default(),
                secs / 60,
                secs % 60
            ))
            .weak(),
        );

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let confirmed = v.internet.unwrap_or(false);
            let (label, color) = if confirmed {
                ("Internet sharing: ON", GREEN)
            } else {
                ("Internet sharing: OFF", ui.visuals().weak_text_color())
            };
            let pending = self.internet_wanted.is_some_and(|w| Some(w) != v.internet);
            let btn = ui
                .add_enabled(
                    !pending,
                    egui::Button::new(RichText::new(label).strong().color(color)),
                )
                .on_hover_text(
                    "On: devices can reach the internet through this laptop (never your home \
                     network). Off: they stay connected but can only reach this laptop.",
                );
            if btn.clicked() {
                self.internet_wanted = Some(!confirmed);
                cmds.push(Cmd::Internet(!confirmed));
            }
            if pending {
                ui.spinner();
                ui.label(RichText::new("applying...").weak());
            }

            ui.separator();
            let asking = v.approval.unwrap_or(false);
            let (label, color) = if asking {
                ("Approval: ON", GREEN)
            } else {
                ("Approval: OFF", ui.visuals().weak_text_color())
            };
            let waiting = self.approval_wanted.is_some_and(|w| Some(w) != v.approval);
            let btn = ui
                .add_enabled(
                    !waiting,
                    egui::Button::new(RichText::new(label).strong().color(color)),
                )
                .on_hover_text(
                    "On: every device waits for your approval before it can use the network. \
                     Off: anyone can join (and anyone waiting is let in).",
                );
            if btn.clicked() {
                self.approval_wanted = Some(!asking);
                cmds.push(Cmd::Approval(!asking));
            }
            if waiting {
                ui.spinner();
            }
        });
        if let Some(w) = &v.warning {
            ui.label(RichText::new(privacy::scrub(w)).color(ORANGE));
        }
        if let Some((pcap, _)) = &v.debug_files {
            ui.label(
                RichText::new(format!(
                    "Recording troubleshooting capture: {}",
                    pcap.display()
                ))
                .small()
                .weak(),
            );
        }

        if !v.pending.is_empty() {
            ui.add_space(6.0);
            pending_panel(ui, &v.pending, &mut cmds);
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            for (tab, label, n) in [
                (Tab::Connected, "Connected", v.connected.len()),
                (Tab::Attempting, "Attempting", v.attempting.len()),
                (Tab::Past, "Past", v.past.len()),
                (Tab::Blocked, "Blocked", v.blocked.len()),
            ] {
                let tip = match tab {
                    Tab::Connected => "Devices on the network now",
                    Tab::Attempting => {
                        "Looking for this network by name, joining, or refused (last 10 min)"
                    }
                    Tab::Past => "Were connected, have left",
                    Tab::Blocked => "Refused whenever they try",
                };
                if ui
                    .selectable_label(self.tab == tab, format!("{label} ({n})"))
                    .on_hover_text(tip)
                    .clicked()
                {
                    self.tab = tab;
                }
            }
        });
        ui.separator();
        let list = match self.tab {
            Tab::Connected => &v.connected,
            Tab::Attempting => &v.attempting,
            Tab::Past => &v.past,
            Tab::Blocked => &v.blocked,
        };
        if list.is_empty() {
            ui.label(
                RichText::new(match self.tab {
                    Tab::Connected => {
                        "No devices connected yet. Look for the network on a phone or laptop."
                    }
                    Tab::Attempting => "Nobody is trying to join right now.",
                    Tab::Past => "No devices have left yet.",
                    Tab::Blocked => "Nothing blocked.",
                })
                .weak(),
            );
        } else {
            let height = (ui.available_height() - 170.0).max(120.0);
            ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                device_table(
                    ui,
                    "softap_devices",
                    list,
                    self.tab,
                    &v.blocked_set,
                    &mut cmds,
                    true,
                );
            });
        }

        ui.add_space(6.0);
        egui::CollapsingHeader::new(format!("Activity ({})", v.log.len()))
            .default_open(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(140.0)
                    .show(ui, |ui| {
                        if v.log.is_empty() {
                            ui.label(RichText::new("Nothing yet.").weak());
                        }
                        for (t, msg) in &v.log {
                            ui.label(format!("{}  {}", history::clock(*t), privacy::scrub(msg)));
                        }
                    });
            });

        for c in &cmds {
            ap.send(c);
        }
        if stop {
            self.stop();
            self.note = Some(("Soft AP stopped".into(), false));
        }
    }
}

fn snapshot(ap: &SoftAp) -> View {
    let g = ap.shared();
    View {
        state: g.state.clone(),
        gateway: g.gateway.clone(),
        bssid: g.bssid,
        internet: g.internet,
        approval: g.approval,
        pending: g.tracker.pending(),
        warning: g.warning.clone(),
        up: g.started.elapsed(),
        connected: g.tracker.connected(),
        attempting: g.tracker.attempting(),
        past: g.tracker.past(),
        blocked: g.tracker.blocked_devices(),
        blocked_set: g.tracker.blocked.clone(),
        log: g.tracker.log.iter().take(50).cloned().collect(),
        debug_files: g.debug_files.clone(),
    }
}

fn device_table(
    ui: &mut Ui,
    id: &str,
    list: &[Device],
    tab: Tab,
    blocked: &HashSet<frames::Mac>,
    cmds: &mut Vec<Cmd>,
    actions: bool,
) {
    let weak = ui.visuals().weak_text_color();
    let mut tb = TableBuilder::new(ui)
        .id_salt(id)
        .striped(true)
        .resizable(true)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::initial(230.0).at_least(120.0).clip(true))
        .column(Column::initial(105.0))
        .column(Column::initial(70.0))
        .column(Column::initial(80.0))
        .column(Column::initial(80.0))
        .column(Column::initial(230.0).clip(true));
    if actions {
        tb = tb.column(Column::remainder().at_least(150.0));
    }
    tb.header(22.0, |mut h| {
        let titles: &[&str] = if actions {
            &[
                "Device", "IP", "Signal", "Download", "Upload", "Status", "Actions",
            ]
        } else {
            &["Device", "IP", "Signal", "Download", "Upload", "Status"]
        };
        for t in titles {
            h.col(|ui| {
                ui.strong(*t);
            });
        }
    })
    .body(|body| {
        body.rows(24.0, list.len(), |mut row| {
            let d = &list[row.index()];
            row.col(|ui| {
                let name = ui.label(shown_name(d));
                let mut tip = privacy::mac(&d.mac);
                if let Some(v) = oui::vendor(&d.mac) {
                    tip.push_str(&format!("\n{v}"));
                }
                tip.push_str(&format!("\nFirst seen {}", history::clock(d.first_seen)));
                if d.connections > 0 || d.attempts > 0 {
                    tip.push_str(&format!(
                        "\n{} connection(s), {} attempt(s)",
                        d.connections, d.attempts
                    ));
                }
                if frames::is_local(&d.mac) {
                    tip.push_str("\nRandomised (private) MAC: phones use these per network");
                }
                name.on_hover_text(tip);
                ui.label(
                    RichText::new(privacy::mac(&d.mac))
                        .monospace()
                        .small()
                        .color(weak),
                );
            });
            row.col(|ui| {
                ui.label(d.ip.as_deref().unwrap_or("-"));
            });
            row.col(|ui| {
                ui.monospace(d.dbm.map_or("-".into(), |x| format!("{x} dBm")));
            });
            row.col(|ui| {
                ui.label(size(d.down_bytes));
            });
            row.col(|ui| {
                ui.label(size(d.up_bytes));
            });
            row.col(|ui| {
                let s = status_text(d, tab);
                ui.label(s);
            });
            if actions {
                row.col(|ui| {
                    let is_blocked = blocked.contains(&d.mac);
                    if d.state == DevState::Connected
                        && ui
                            .small_button("Disconnect")
                            .on_hover_text("It may rejoin")
                            .clicked()
                    {
                        cmds.push(Cmd::Kick(d.mac));
                    }
                    if is_blocked {
                        if ui.small_button("Unblock").clicked() {
                            cmds.push(Cmd::Unblock(d.mac));
                        }
                    } else if ui
                        .small_button("Block")
                        .on_hover_text("Disconnect it and refuse it from now on")
                        .clicked()
                    {
                        cmds.push(Cmd::Block(d.mac));
                    }
                });
            }
        });
    });
}

/// Devices waiting at the door, with Approve / Deny / Block.
fn pending_panel(ui: &mut Ui, list: &[Device], cmds: &mut Vec<Cmd>) {
    egui::Frame::new()
        .stroke(Stroke::new(1.5, ORANGE))
        .corner_radius(4.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("Waiting for your approval ({})", list.len()))
                    .strong()
                    .color(ORANGE),
            );
            egui::Grid::new("softap_pending")
                .num_columns(4)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    for d in list {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(shown_name(d)).strong());
                            let mut sub = privacy::mac(&d.mac);
                            if frames::is_local(&d.mac) {
                                sub.push_str("  (private MAC)");
                            }
                            ui.label(RichText::new(sub).monospace().small().weak());
                        });
                        ui.label(d.dbm.map_or("-".into(), |x| format!("{x} dBm")));
                        let status = match (d.state, d.waiting_since, d.preapproved) {
                            (DevState::Pending, Some(t), _) => {
                                let s = t.elapsed().as_secs();
                                format!("waiting {}:{:02}", s / 60, s % 60)
                            }
                            (_, _, true) => "approved: it gets in on its next try".into(),
                            _ => {
                                "gave up waiting: approve it and it gets in on its next try".into()
                            }
                        };
                        ui.label(status);
                        ui.horizontal(|ui| {
                            if !d.preapproved
                                && ui
                                    .button(RichText::new("✔ Approve").color(GREEN))
                                    .on_hover_text("Let it use the network until it disconnects")
                                    .clicked()
                            {
                                cmds.push(Cmd::Approve(d.mac));
                            }
                            if ui
                                .button("Deny")
                                .on_hover_text("Turn it away this time")
                                .clicked()
                            {
                                cmds.push(Cmd::Deny(d.mac));
                            }
                            if ui
                                .button("Block")
                                .on_hover_text("Turn it away, now and every time")
                                .clicked()
                            {
                                cmds.push(Cmd::Block(d.mac));
                            }
                        });
                        ui.end_row();
                    }
                });
        });
}

/// A device's name as shown (aliased in privacy mode).
fn shown_name(d: &Device) -> String {
    match &d.hostname {
        Some(h) => privacy::host(h),
        None => privacy::scrub(&d.name()),
    }
}

fn status_text(d: &Device, tab: Tab) -> String {
    let since = |t: SystemTime| {
        let mins = t.elapsed().unwrap_or_default().as_secs() / 60;
        format!("{} ({mins} min)", history::clock(t))
    };
    match (tab, d.state) {
        (_, DevState::Connected) => match d.connected_at {
            Some(t) => format!("connected since {}", since(t)),
            None => "connected".into(),
        },
        (_, DevState::Looking) => "looking for this network".into(),
        (_, DevState::Pending) => "waiting for your approval".into(),
        (_, DevState::Joining) => format!("joining (attempt {})", d.attempts),
        (_, DevState::Refused) => format!("refused: {}", d.note.as_deref().unwrap_or("?")),
        (_, DevState::Left) => format!(
            "left: {} · {} connection{}",
            d.note.as_deref().unwrap_or("?"),
            d.connections,
            if d.connections == 1 { "" } else { "s" }
        ),
    }
}

fn size(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::{IfType, Interface};
    use crate::softap::tests::sample;

    fn iface() -> InterfaceInfo {
        InterfaceInfo::from_nl(&Interface {
            ifindex: 1,
            name: "wlan0".into(),
            wiphy: 0,
            iftype: IfType::Monitor,
            mac: [0; 6],
            freq: Some(2437),
            txpower_mbm: None,
            ssid: None,
        })
    }

    #[test]
    fn draws_setup_and_every_tab() {
        let ctx = egui::Context::default();
        let nearby: HashSet<String> = ["HomeWiFi".to_string()].into();
        let mut view = SoftApView {
            for_iface: Some("wlan0".into()),
            saved: sample(),
            ..Default::default()
        };
        // Setup, with a clashing name and with a busy card.
        view.name = "homewifi".into();
        let _ = ctx.run_ui(Default::default(), |ui| {
            view.ui(ui, &iface(), &nearby, None)
        });
        view.name = "alfa-lab".into();
        let _ = ctx.run_ui(Default::default(), |ui| {
            view.ui(ui, &iface(), &nearby, Some("Stop the capture first"))
        });

        view.ap = Some(SoftAp::fake(sample()));
        for tab in [Tab::Connected, Tab::Attempting, Tab::Past, Tab::Blocked] {
            view.tab = tab;
            let _ = ctx.run_ui(Default::default(), |ui| {
                view.ui(ui, &iface(), &nearby, None)
            });
        }
        assert!(view.is_running());
        view.stop();
        assert!(!view.is_running());
        assert_eq!(
            view.saved.past().len(),
            1,
            "device history kept after stopping"
        );
    }

    #[test]
    fn status_wording() {
        let t = sample();
        let past = &t.past()[0];
        assert_eq!(
            status_text(past, Tab::Past),
            "left: timed out · 1 connection"
        );
        let refused = &t.attempting()[0];
        assert_eq!(status_text(refused, Tab::Attempting), "refused: blocked");
        assert_eq!(size(34000), "33 KB");
        assert_eq!(size(5 << 20), "5.0 MB");
    }
}

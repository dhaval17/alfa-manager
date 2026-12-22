//! The Soft AP view: set up and run the open lab network, switch internet
//! sharing on and off, and watch devices (connected, attempting, past,
//! blocked) with disconnect / block controls.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use eframe::egui::{self, Align, Layout, RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::ap::channel_from_freq;
use crate::device::InterfaceInfo;
use crate::frames;
use crate::history;
use crate::oui;
use crate::privacy;
use crate::sites_ui::{self, WebView};
use crate::softap::{DevState, Device, Site, SoftAp, StartOptions, State, Tracker};
use crate::softap_helper::Cmd;
use crate::theme::{self, GREEN, ORANGE, RED};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Connected,
    Attempting,
    Past,
    Blocked,
    Websites,
}

/// Soft AP setup, as remembered between runs.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SoftApPrefs {
    pub name: String,
    pub freq: u32,
    pub share: bool,
    pub approval: bool,
    /// Log the websites devices visit.
    pub sites: bool,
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
    /// Log the websites devices visit.
    sites: bool,
    tab: Tab,
    /// Device history kept across runs (this app session).
    saved: Tracker,
    /// Internet state the user asked for, until the helper confirms it.
    internet_wanted: Option<bool>,
    /// Approval setting the user asked for, until the helper confirms it.
    approval_wanted: Option<bool>,
    sites_wanted: Option<bool>,
    web: WebView,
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
            sites: true,
            tab: Tab::Connected,
            saved: Tracker::default(),
            internet_wanted: None,
            approval_wanted: None,
            sites_wanted: None,
            web: WebView::default(),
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
    sites_on: Option<bool>,
    site_count: usize,
    /// Filled only while the Websites tab is open.
    sites: Vec<Site>,
    hosts: HashMap<frames::Mac, Option<String>>,
    debug_files: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

impl SoftApView {
    /// Show a pretend running soft AP with made-up devices (`--demo`).
    pub fn demo(&mut self, iface: &str, what: &str) {
        self.for_iface = Some(iface.to_string());
        if what == "setup" {
            // Not running: the setup form, with "earlier runs" underneath.
            self.saved = crate::softap::demo_tracker();
            return;
        }
        self.ap = Some(SoftAp::fake(crate::softap::demo_tracker()));
        if what == "websites" {
            self.tab = Tab::Websites;
        }
    }

    pub fn is_running(&self) -> bool {
        self.ap.as_ref().is_some_and(SoftAp::is_live)
    }

    pub fn prefs(&self) -> SoftApPrefs {
        SoftApPrefs {
            name: self.name.clone(),
            freq: self.freq,
            share: self.share,
            approval: self.approval,
            sites: self.sites,
        }
    }

    pub fn apply_prefs(&mut self, p: &SoftApPrefs) {
        self.name = p.name.clone();
        self.freq = p.freq;
        self.share = p.share;
        self.approval = p.approval;
        self.sites = p.sites;
    }

    /// Stop broadcasting (the helper undoes its changes and exits).
    pub fn stop(&mut self) {
        if let Some(ap) = self.ap.take() {
            self.saved = std::mem::take(&mut ap.shared().tracker);
            drop(ap);
        }
        self.internet_wanted = None;
        self.approval_wanted = None;
        self.sites_wanted = None;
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
        let v = snapshot(ap, self.tab == Tab::Websites);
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
        theme::callout(ui, ORANGE, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Open network")
                    .family(theme::bold())
                    .color(ORANGE),
            );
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
                ui.label("Websites");
                ui.checkbox(
                    &mut self.sites,
                    "Log the names of websites devices visit (kept until you quit)",
                )
                .on_hover_text(
                    "Site names from lookups and connection set-ups, and data per site: see the \
                     Websites tab. Not page contents. Only for devices you own or may monitor.",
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
                egui::Button::new(RichText::new("▶  Start soft AP").color(egui::Color32::WHITE))
                    .fill(GREEN)
                    .min_size(egui::vec2(150.0, 32.0)),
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
                StartOptions {
                    internet: self.share,
                    approval: self.approval,
                    sites: self.sites,
                    debug: self.debug,
                },
                std::mem::take(&mut self.saved),
            ) {
                Ok(ap) => {
                    self.ap = Some(ap);
                    self.internet_wanted = Some(self.share);
                    self.approval_wanted = Some(self.approval);
                    self.sites_wanted = Some(self.sites);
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
            theme::heading(ui, format!("Devices from earlier runs ({})", past.len()));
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
        if !self.saved.sites.is_empty() {
            ui.add_space(10.0);
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "Websites from earlier runs ({} names)",
                    self.saved.sites.len()
                ))
                .strong(),
            )
            .id_salt("softap_saved_sites")
            .show(ui, |ui| {
                let sites: Vec<Site> = self.saved.sites.values().cloned().collect();
                let hosts = hosts_of(&self.saved);
                if sites_ui::show(
                    ui,
                    &mut self.web,
                    "softap_saved_sites",
                    &sites,
                    &hosts,
                    None,
                ) == Some(sites_ui::Action::Clear)
                {
                    self.saved.sites.clear();
                }
            });
        }
    }

    fn running(&mut self, ui: &mut Ui, v: &View) {
        let Some(ap) = &mut self.ap else { return };
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut stop = false;

        let secs = v.up.as_secs();
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").color(GREEN).size(18.0));
                ui.label(
                    RichText::new(format!("Broadcasting \"{}\"", privacy::ssid(&ap.ssid)))
                        .family(theme::bold())
                        .size(18.0),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("■  Stop").color(egui::Color32::WHITE))
                                .fill(RED),
                        )
                        .on_hover_text("Stop broadcasting; every device is disconnected")
                        .clicked()
                    {
                        stop = true;
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                theme::fact(
                    ui,
                    "Channel",
                    channel_from_freq(ap.freq).map_or("?".into(), |c| c.to_string()),
                );
                theme::fact(
                    ui,
                    "Gateway",
                    v.gateway.clone().unwrap_or_else(|| "?".into()),
                );
                theme::fact(
                    ui,
                    "BSSID",
                    v.bssid.map(|b| privacy::mac(&b)).unwrap_or_default(),
                );
                theme::fact(ui, "Up", format!("{}:{:02}", secs / 60, secs % 60));
                theme::fact(ui, "Devices", v.connected.len().to_string());
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                // Each switch shows what the helper confirmed; while a change
                // is being applied it's greyed out with a spinner.
                let on = v.internet.unwrap_or(false);
                let busy = self.internet_wanted.is_some_and(|w| Some(w) != v.internet);
                let r = ui
                    .add_enabled_ui(!busy, |ui| theme::switch(ui, on, "Internet sharing"))
                    .inner
                    .on_hover_text(
                        "On: devices can reach the internet through this laptop (never your \
                         home network). Off: they stay connected but can only reach this laptop.",
                    );
                if r.clicked() {
                    self.internet_wanted = Some(!on);
                    cmds.push(Cmd::Internet(!on));
                }
                if busy {
                    ui.spinner();
                }
                ui.add_space(18.0);

                let on = v.approval.unwrap_or(false);
                let busy = self.approval_wanted.is_some_and(|w| Some(w) != v.approval);
                let r = ui
                    .add_enabled_ui(!busy, |ui| theme::switch(ui, on, "Approve each device"))
                    .inner
                    .on_hover_text(
                        "On: every device waits for your approval before it can use the \
                         network. Off: anyone can join (and anyone waiting is let in).",
                    );
                if r.clicked() {
                    self.approval_wanted = Some(!on);
                    cmds.push(Cmd::Approval(!on));
                }
                if busy {
                    ui.spinner();
                }
                ui.add_space(18.0);

                let on = v.sites_on.unwrap_or(false);
                let busy = self.sites_wanted.is_some_and(|w| Some(w) != v.sites_on);
                let r = ui
                    .add_enabled_ui(!busy, |ui| theme::switch(ui, on, "Website log"))
                    .inner
                    .on_hover_text(
                        "On: records the names of sites each device visits (Websites tab). \
                         Off: stops recording; what's listed so far stays until you clear it.",
                    );
                if r.clicked() {
                    self.sites_wanted = Some(!on);
                    self.sites = !on;
                    cmds.push(Cmd::Sites(!on));
                }
                if busy {
                    ui.spinner();
                }
            });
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
                (Tab::Websites, "Websites", v.site_count),
            ] {
                let tip = match tab {
                    Tab::Connected => "Devices on the network now",
                    Tab::Attempting => {
                        "Looking for this network by name, joining, or refused (last 10 min)"
                    }
                    Tab::Past => "Were connected, have left",
                    Tab::Blocked => "Refused whenever they try",
                    Tab::Websites => "Sites each device visited, by name",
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
        let mut show_sites: Option<frames::Mac> = None;
        let list = match self.tab {
            Tab::Connected => &v.connected,
            Tab::Attempting => &v.attempting,
            Tab::Past => &v.past,
            Tab::Blocked => &v.blocked,
            Tab::Websites => &Vec::new(),
        };
        if self.tab == Tab::Websites {
            let height = ui.available_height().max(160.0);
            let mut clear = false;
            ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                clear = sites_ui::show(
                    ui,
                    &mut self.web,
                    "softap_sites",
                    &v.sites,
                    &v.hosts,
                    v.sites_on,
                ) == Some(sites_ui::Action::Clear);
            });
            if clear {
                ap.shared().tracker.sites.clear();
            }
        } else if list.is_empty() {
            ui.label(
                RichText::new(match self.tab {
                    Tab::Connected => {
                        "No devices connected yet. Look for the network on a phone or laptop."
                    }
                    Tab::Attempting => "Nobody is trying to join right now.",
                    Tab::Past => "No devices have left yet.",
                    Tab::Blocked => "Nothing blocked.",
                    Tab::Websites => "",
                })
                .weak(),
            );
        } else {
            let height = (ui.available_height() - 170.0).max(120.0);
            ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                show_sites = device_table(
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
        if let Some(mac) = show_sites {
            self.tab = Tab::Websites;
            self.web.device = Some(mac);
        }

        ui.add_space(6.0);
        if self.tab != Tab::Websites {
            egui::CollapsingHeader::new(format!("Activity ({})", v.log.len()))
                .default_open(true)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height((ui.available_height() - 8.0).max(120.0))
                        .show(ui, |ui| {
                            if v.log.is_empty() {
                                ui.label(RichText::new("Nothing yet.").weak());
                            }
                            ui.spacing_mut().interact_size.y = 0.0;
                            ui.spacing_mut().item_spacing.y = 3.0;
                            for (t, msg) in &v.log {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(history::clock(*t)).weak());
                                    ui.label(privacy::scrub(msg));
                                });
                            }
                        });
                });
        }

        for c in &cmds {
            ap.send(c);
        }
        if stop {
            self.stop();
            self.note = Some(("Soft AP stopped".into(), false));
        }
    }
}

fn hosts_of(t: &Tracker) -> HashMap<frames::Mac, Option<String>> {
    t.devices
        .iter()
        .map(|(m, d)| (*m, d.hostname.clone()))
        .collect()
}

fn snapshot(ap: &SoftAp, with_sites: bool) -> View {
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
        sites_on: g.sites,
        site_count: g.tracker.sites.len(),
        sites: if with_sites {
            g.tracker.sites.values().cloned().collect()
        } else {
            Vec::new()
        },
        hosts: if with_sites {
            hosts_of(&g.tracker)
        } else {
            HashMap::new()
        },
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
) -> Option<frames::Mac> {
    let mut show_sites = None;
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
        tb = tb.column(Column::remainder().at_least(220.0));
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
                ui.label(crate::theme::strong(*t));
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
                ui.label(d.dbm.map_or("-".into(), |x| format!("{x} dBm")));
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
                    if ui
                        .small_button("Websites")
                        .on_hover_text("Sites this device visited")
                        .clicked()
                    {
                        show_sites = Some(d.mac);
                    }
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
    show_sites
}

/// Devices waiting at the door, with Approve / Deny / Block.
fn pending_panel(ui: &mut Ui, list: &[Device], cmds: &mut Vec<Cmd>) {
    theme::callout(ui, ORANGE, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(format!("Waiting for your approval ({})", list.len()))
                .family(theme::bold())
                .color(ORANGE),
        );
        ui.add_space(2.0);
        egui::Grid::new("softap_pending")
            .num_columns(4)
            .min_col_width(80.0)
            .spacing([22.0, 10.0])
            .show(ui, |ui| {
                for d in list {
                    ui.vertical(|ui| {
                        ui.set_min_width(230.0);
                        let name = shown_name(d);
                        let mac = privacy::mac(&d.mac);
                        let mut sub = if name == mac {
                            "Unknown device".to_string()
                        } else {
                            mac
                        };
                        if frames::is_local(&d.mac) {
                            sub.push_str("  ·  private MAC");
                        }
                        ui.add(egui::Label::new(theme::strong(name)).extend());
                        ui.add(egui::Label::new(RichText::new(sub).small().weak()).extend());
                    });
                    ui.label(d.dbm.map_or("-".into(), |x| format!("{x} dBm")));
                    let status = match (d.state, d.waiting_since, d.preapproved) {
                        (DevState::Pending, Some(t), _) => {
                            let s = t.elapsed().as_secs();
                            format!("waiting {}:{:02}", s / 60, s % 60)
                        }
                        (_, _, true) => "approved: it gets in on its next try".into(),
                        _ => "gave up waiting: approve it and it gets in on its next try".into(),
                    };
                    ui.label(status);
                    ui.horizontal(|ui| {
                        if !d.preapproved
                            && ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Approve").color(egui::Color32::WHITE),
                                    )
                                    .fill(GREEN),
                                )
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
                            .button(RichText::new("Block").color(RED))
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
    use std::time::Instant;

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

        let mut t = sample();
        for l in [
            "site 5e:10:20:30:40:50 dq 2 1000 5000000 rr1.sn-x.googlevideo.com",
            "site 5e:10:20:30:40:50 ds 3 900 40000 www.example.org",
        ] {
            t.apply(&crate::softap::parse_line(l).unwrap(), Instant::now());
        }
        view.ap = Some(SoftAp::fake(t));
        for tab in [
            Tab::Connected,
            Tab::Attempting,
            Tab::Past,
            Tab::Blocked,
            Tab::Websites,
        ] {
            view.tab = tab;
            for group in [true, false] {
                view.web = WebView::default();
                if !group {
                    let _ = ctx.run_ui(Default::default(), |ui| {
                        view.ui(ui, &iface(), &nearby, None)
                    });
                }
                let _ = ctx.run_ui(Default::default(), |ui| {
                    view.ui(ui, &iface(), &nearby, None)
                });
            }
        }
        assert!(view.is_running());
        view.stop();
        assert!(!view.is_running());
        assert_eq!(
            view.saved.past().len(),
            1,
            "device history kept after stopping"
        );
        assert_eq!(view.saved.sites.len(), 2, "website log kept after stopping");
        // Setup again, now with the earlier runs' websites underneath.
        let _ = ctx.run_ui(Default::default(), |ui| {
            view.ui(ui, &iface(), &nearby, None)
        });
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

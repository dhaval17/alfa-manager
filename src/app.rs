//! The egui window: interface picker, scan controls and the AP table.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{
    self, Align, Align2, Color32, FontId, Layout, Pos2, RichText, Sense, Stroke, Ui,
    ViewportCommand, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};

use serde::{Deserialize, Serialize};

use crate::alerts::{AlertPrefs, Alerts};
use crate::analysis::{self, TwinFlag, TwinLevel};
use crate::analysis_ui::ChannelsView;
use crate::ap::{self, AccessPoint, SecLevel};
use crate::card_ui::CardForm;
use crate::details_ui::{DetailsAction, DetailsView};
use crate::device::InterfaceInfo;
use crate::export;
use crate::history::{self, Entry, History};
use crate::monitor_ui::MonitorView;
use crate::netlog::{KnownNet, NetLog};
use crate::nl80211::IfType;
use crate::oui;
use crate::privacy;
use crate::privileged::{self, Action};
use crate::scanner::{self, Command, Level, Snapshot};
use crate::setup::{self, Step};
use crate::softap_ui::{SoftApPrefs, SoftApView};
use crate::stats::Facts;
use crate::stats_ui::{Scope as StatsScope, StatsView};
use crate::theme::{self, ORANGE, RED};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SortKey {
    Ssid,
    Bssid,
    Vendor,
    Channel,
    Signal,
    Quality,
    Security,
    Standard,
    Seen,
}

const COLUMNS: [(&str, Option<SortKey>); 10] = [
    ("SSID", Some(SortKey::Ssid)),
    ("BSSID", Some(SortKey::Bssid)),
    ("Vendor", Some(SortKey::Vendor)),
    ("Ch", Some(SortKey::Channel)),
    ("Signal", Some(SortKey::Signal)),
    ("Quality", Some(SortKey::Quality)),
    ("Security", Some(SortKey::Security)),
    ("Standard", Some(SortKey::Standard)),
    ("Width", None),
    ("Seen", Some(SortKey::Seen)),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HistSort {
    Status,
    Ssid,
    Bssid,
    Channel,
    Security,
    Best,
    Last,
    FirstSeen,
    LastSeen,
}

const HIST_COLUMNS: [(&str, Option<HistSort>); 10] = [
    ("Status", Some(HistSort::Status)),
    ("SSID", Some(HistSort::Ssid)),
    ("BSSID", Some(HistSort::Bssid)),
    ("Ch", Some(HistSort::Channel)),
    ("Security", Some(HistSort::Security)),
    ("Best", Some(HistSort::Best)),
    ("Last", Some(HistSort::Last)),
    ("Signal over session", None),
    ("First seen", Some(HistSort::FirstSeen)),
    ("Last seen", Some(HistSort::LastSeen)),
];

/// Entries the kernel has not heard from for this long are shown dimmed.
const STALE_MS: u32 = 10_000;

/// Everything remembered between runs (`~/.config/alfa-manager/settings.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub window: Option<[f32; 2]>,
    pub iface: Option<String>,
    tab: MainTab,
    sort: SortKey,
    sort_desc: bool,
    hsort: HistSort,
    hsort_desc: bool,
    asort: AllSort,
    asort_desc: bool,
    history_open: bool,
    history_gone_only: bool,
    hist_scope: HistScope,
    show_hidden: bool,
    auto_scan: bool,
    interval_s: u32,
    card_open: bool,
    stats_scope: StatsScope,
    alerts: AlertPrefs,
    softap: SoftApPrefs,
    pub privacy: bool,
    /// Appearance: follow the system, or always dark / light.
    appearance: Appearance,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Appearance {
    #[default]
    System,
    Dark,
    Light,
}

impl Appearance {
    fn apply(self, ctx: &egui::Context) {
        ctx.set_theme(match self {
            Appearance::System => egui::ThemePreference::System,
            Appearance::Dark => egui::ThemePreference::Dark,
            Appearance::Light => egui::ThemePreference::Light,
        });
    }
}

impl Default for Saved {
    fn default() -> Self {
        Self {
            window: None,
            iface: None,
            tab: MainTab::Networks,
            sort: SortKey::Signal,
            sort_desc: true,
            hsort: HistSort::LastSeen,
            hsort_desc: true,
            asort: AllSort::LastSeen,
            asort_desc: true,
            history_open: true,
            history_gone_only: true,
            hist_scope: HistScope::Session,
            show_hidden: true,
            auto_scan: true,
            interval_s: 10,
            card_open: false,
            stats_scope: StatsScope::Now,
            alerts: AlertPrefs::default(),
            softap: SoftApPrefs::default(),
            privacy: false,
            appearance: Appearance::System,
        }
    }
}

/// Load the remembered settings (and any problem reading them).
pub fn load_saved() -> (Saved, Option<String>) {
    match crate::settings::default_path() {
        Some(p) => crate::settings::load(&p),
        None => (Saved::default(), None),
    }
}

pub struct Options {
    /// Remembered settings; the command-line options below override them.
    pub saved: Saved,
    pub settings_problem: Option<String>,
    pub iface: Option<String>,
    pub screenshot: Option<PathBuf>,
    pub screenshot_delay: Duration,
    /// Open the Card settings panel at start.
    pub card_open: bool,
    /// "networks", "channels" or "stats".
    pub tab: Option<String>,
    pub history_all: bool,
    pub select: Option<[u8; 6]>,
    /// `--demo devices|websites`: a pretend Alfa running the soft AP.
    pub demo: Option<String>,
}

pub struct AlfaApp {
    scanner: scanner::Handle,
    snap: Snapshot,
    filter: String,
    show_hidden: bool,
    auto_scan: bool,
    interval_s: u32,
    sort: SortKey,
    sort_desc: bool,
    history: History,
    history_open: bool,
    history_gone_only: bool,
    hsort: HistSort,
    hsort_desc: bool,
    /// Card change in flight: what it is and when it was requested.
    pending: Option<(String, Instant)>,
    /// Waiting for the user to confirm a change that would disconnect.
    confirm: Option<Confirm>,
    card_open: bool,
    card_form: CardForm,
    /// Live capture view and session (monitor mode).
    monitor: MonitorView,
    /// Open lab network hosted in monitor mode.
    softap: SoftApView,
    /// What monitor mode is used for: capturing or the soft AP.
    mon_activity: MonActivity,
    main_tab: MainTab,
    /// AP shown in the detail panel.
    selected: Option<[u8; 6]>,
    details: DetailsView,
    channels: ChannelsView,
    alerts: Alerts,
    /// Possible evil twins in the current list.
    twins: HashMap<[u8; 6], TwinFlag>,
    /// Latest alert, shown in the status bar for a while.
    alert_flash: Option<(String, Instant)>,
    /// Every network ever seen, kept across runs.
    netlog: NetLog,
    stats_view: StatsView,
    hist_scope: HistScope,
    asort: AllSort,
    asort_desc: bool,
    /// Result of the last export (message, is error), for the status bar.
    export_note: Option<(String, bool, Instant)>,
    /// Changes apply without a password prompt (root or CAP_NET_ADMIN).
    direct: bool,
    /// Last settings written to disk, and when we last compared.
    saved_last: Saved,
    saved_checked: Instant,
    window_size: Option<[f32; 2]>,
    privacy: bool,
    appearance: Appearance,
    settings_problem: Option<String>,
    /// Password-prompt setup in flight (a pkexec prompt may be open).
    setup_job: Option<(Step, mpsc::Receiver<Result<(), String>>)>,
    setup_status: Option<setup::Status>,
    /// Showing made-up data: ignore the scanner, save nothing.
    demo: bool,
    shot: Option<Screenshot>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MonActivity {
    Capture,
    SoftAp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum MainTab {
    Networks,
    Channels,
    Stats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HistScope {
    Session,
    AllTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AllSort {
    Ssid,
    Bssid,
    Vendor,
    Channel,
    Security,
    Best,
    Last,
    FirstSeen,
    LastSeen,
    Runs,
}

const ALL_COLUMNS: [(&str, Option<AllSort>); 10] = [
    ("SSID", Some(AllSort::Ssid)),
    ("BSSID", Some(AllSort::Bssid)),
    ("Vendor", Some(AllSort::Vendor)),
    ("Ch", Some(AllSort::Channel)),
    ("Security", Some(AllSort::Security)),
    ("Best", Some(AllSort::Best)),
    ("Last", Some(AllSort::Last)),
    ("First seen", Some(AllSort::FirstSeen)),
    ("Last seen", Some(AllSort::LastSeen)),
    ("Runs", Some(AllSort::Runs)),
];

fn vendor_short(ap: &AccessPoint) -> String {
    oui::vendor(&ap.bssid).map(oui::short).unwrap_or_default()
}

struct Confirm {
    action: Action,
    title: String,
    body: String,
}

/// `--screenshot FILE`: save a PNG of the window once data is in, then quit.
struct Screenshot {
    path: PathBuf,
    started: Instant,
    delay: Duration,
    /// 0 waiting, 1 requested, 2 saved
    state: Arc<AtomicU8>,
}

impl AlfaApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: Options) -> Self {
        let sv = opts.saved.clone();
        let interval_s = sv.interval_s.clamp(5, 300);
        let ctx = cc.egui_ctx.clone();
        let scanner = scanner::spawn(
            opts.iface.clone().or(sv.iface.clone()),
            sv.auto_scan.then(|| Duration::from_secs(interval_s.into())),
            move || ctx.request_repaint(),
        );
        let mut app = Self {
            scanner,
            snap: Snapshot::default(),
            filter: String::new(),
            show_hidden: true,
            auto_scan: true,
            interval_s,
            sort: SortKey::Signal,
            sort_desc: true,
            history: History::default(),
            history_open: true,
            history_gone_only: true,
            hsort: HistSort::LastSeen,
            hsort_desc: true,
            pending: None,
            confirm: None,
            card_open: opts.card_open || sv.card_open,
            card_form: CardForm::default(),
            monitor: MonitorView::default(),
            softap: SoftApView::default(),
            mon_activity: MonActivity::Capture,
            main_tab: match opts.tab.as_deref() {
                Some("channels") => MainTab::Channels,
                Some("stats") => MainTab::Stats,
                Some(_) => MainTab::Networks,
                None => sv.tab,
            },
            selected: opts.select,
            details: DetailsView::default(),
            channels: ChannelsView::default(),
            alerts: Alerts::default(),
            twins: HashMap::new(),
            alert_flash: None,
            netlog: NetLog::load_default(),
            stats_view: StatsView::default(),
            hist_scope: if opts.history_all {
                HistScope::AllTime
            } else {
                sv.hist_scope
            },
            asort: sv.asort,
            asort_desc: sv.asort_desc,
            export_note: None,
            direct: privileged::has_net_admin(),
            saved_last: sv.clone(),
            saved_checked: Instant::now(),
            window_size: sv.window,
            privacy: sv.privacy,
            appearance: sv.appearance,
            settings_problem: opts.settings_problem.clone(),
            setup_job: None,
            setup_status: None,
            demo: opts.demo.is_some(),
            shot: opts.screenshot.map(|path| Screenshot {
                path,
                started: Instant::now(),
                delay: opts.screenshot_delay,
                state: Arc::new(AtomicU8::new(0)),
            }),
        };
        app.show_hidden = sv.show_hidden;
        app.auto_scan = sv.auto_scan;
        app.interval_s = interval_s;
        app.sort = sv.sort;
        app.sort_desc = sv.sort_desc;
        app.hsort = sv.hsort;
        app.hsort_desc = sv.hsort_desc;
        app.history_open = sv.history_open;
        app.history_gone_only = sv.history_gone_only;
        app.stats_view.scope = sv.stats_scope;
        app.alerts.apply_prefs(&sv.alerts);
        app.softap.apply_prefs(&sv.softap);
        app.appearance.apply(&cc.egui_ctx);
        if let Some(p) = &app.settings_problem {
            app.export_note = Some((p.clone(), true, Instant::now()));
        }
        if let Some(what) = &opts.demo {
            let iface = InterfaceInfo::demo();
            if matches!(what.as_str(), "capture" | "frames" | "roaming") {
                app.monitor.demo(&iface.name, what);
            } else {
                app.softap.demo(&iface.name, what);
            }
            app.snap = Snapshot {
                selected: Some(iface.name.clone()),
                interfaces: vec![iface],
                refreshed: Some(Instant::now()),
                ..Snapshot::default()
            };
            app.mon_activity = if matches!(what.as_str(), "capture" | "frames" | "roaming") {
                MonActivity::Capture
            } else {
                MonActivity::SoftAp
            };
            app.card_open = false;
        }
        app
    }

    /// The settings as they stand now.
    fn current_saved(&self) -> Saved {
        Saved {
            window: self.window_size,
            // While the chosen card is missing, remember it, not the stand-in.
            iface: self.snap.waiting_for.clone().or(self.snap.selected.clone()),
            tab: self.main_tab,
            sort: self.sort,
            sort_desc: self.sort_desc,
            hsort: self.hsort,
            hsort_desc: self.hsort_desc,
            asort: self.asort,
            asort_desc: self.asort_desc,
            history_open: self.history_open,
            history_gone_only: self.history_gone_only,
            hist_scope: self.hist_scope,
            show_hidden: self.show_hidden,
            auto_scan: self.auto_scan,
            interval_s: self.interval_s,
            card_open: self.card_open,
            stats_scope: self.stats_view.scope,
            alerts: self.alerts.prefs(),
            softap: self.softap.prefs(),
            privacy: self.privacy,
            appearance: self.appearance,
        }
    }

    /// Write settings when they changed (checked every couple of seconds).
    fn save_settings(&mut self, force: bool) {
        if !force && self.saved_checked.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.saved_checked = Instant::now();
        let now = self.current_saved();
        if now == self.saved_last {
            return;
        }
        if let Some(path) = crate::settings::default_path() {
            match crate::settings::save(&path, &now) {
                Ok(()) => self.settings_problem = None,
                Err(e) => self.settings_problem = Some(format!("Couldn't save settings: {e}")),
            }
        }
        self.saved_last = now;
    }

    fn send(&self, cmd: Command) {
        let _ = self.scanner.commands.send(cmd);
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.add_space(8.0);
        let iface = self.snap.selected_iface().cloned();
        // Row 1: what you're managing, and how.
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Alfa Manager")
                    .family(theme::bold())
                    .size(19.0),
            );
            ui.add_space(10.0);
            self.card_picker(ui);
            if let Some(iface) = &iface {
                ui.add_space(10.0);
                self.mode_buttons(ui, iface);
            }
        });
        ui.add_space(2.0);

        // Row 2: the card at a glance; the app's panels and menus.
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                self.app_menu(ui);
                if ui
                    .add(egui::Button::new("Card settings").selected(self.card_open))
                    .on_hover_text("TX power, country, MAC address, ad-hoc network, radio status")
                    .clicked()
                {
                    self.card_open = !self.card_open;
                }
                self.alerts_menu(ui);
                self.export_menu(ui);
                if ui
                    .add(egui::Button::new("Privacy").selected(self.privacy))
                    .on_hover_text(
                        "Hide network names and addresses on screen, for screenshots and \
                         screen-sharing. Exports and saved history stay real.",
                    )
                    .clicked()
                {
                    self.privacy = !self.privacy;
                }
                // The facts get whatever room the buttons leave.
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                    if let Some(missing) = &self.snap.waiting_for {
                        ui.label(
                            RichText::new(format!(
                                "⚠ {} disconnected (unplugged or USB reset): showing another card until it's back",
                                privacy::scrub(missing)
                            ))
                            .color(ORANGE),
                        );
                    } else if let Some(iface) = &iface {
                        card_facts(ui, iface);
                    }
                });
            });
        });

        // Row 3: scanning and the list filter, where there is a list.
        let managed = iface.as_ref().is_none_or(|i| i.mode == IfType::Station);
        if managed {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Scan now").clicked() {
                    self.send(Command::ScanNow);
                }
                let toggled = ui
                    .checkbox(&mut self.auto_scan, "Auto-scan every")
                    .changed();
                let retimed = ui
                    .add_enabled(
                        self.auto_scan,
                        egui::DragValue::new(&mut self.interval_s)
                            .range(5..=300)
                            .suffix(" s"),
                    )
                    .changed();
                if toggled || retimed {
                    let interval = self
                        .auto_scan
                        .then(|| Duration::from_secs(self.interval_s.into()));
                    self.send(Command::SetAutoScan(interval));
                }
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Filter by name, BSSID or security")
                        .desired_width(280.0),
                );
                if !self.filter.is_empty()
                    && ui
                        .small_button("✕")
                        .on_hover_text("Clear the filter")
                        .clicked()
                {
                    self.filter.clear();
                }
                ui.checkbox(&mut self.show_hidden, "Show hidden networks");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let total = self.snap.aps.len();
                    let hidden = self.snap.aps.iter().filter(|a| a.ssid.is_none()).count();
                    ui.label(
                        RichText::new(format!("{total} access points  ·  {hidden} hidden")).weak(),
                    );
                });
            });
        }
        ui.add_space(6.0);
    }

    /// Which Wi-Fi card the app manages.
    fn card_picker(&mut self, ui: &mut Ui) {
        let current = self
            .snap
            .selected_iface()
            .map(|i| privacy::scrub(&i.label()))
            .unwrap_or_else(|| "No Wi-Fi card".into());
        let mut chosen = None;
        egui::ComboBox::from_id_salt("iface")
            .selected_text(current)
            .width(250.0)
            .show_ui(ui, |ui| {
                for iface in &self.snap.interfaces {
                    let selected = self.snap.selected.as_ref() == Some(&iface.name);
                    if ui
                        .selectable_label(selected, privacy::scrub(&iface.label()))
                        .clicked()
                        && !selected
                    {
                        chosen = Some(iface.name.clone());
                    }
                }
            })
            .response
            .on_hover_text("The Wi-Fi card to manage");
        if let Some(name) = chosen {
            self.select(None);
            self.snap.aps.clear();
            self.send(Command::SelectInterface(name));
        }
    }

    /// Managed | Monitor | Ad-hoc toggle for the selected interface.
    fn mode_buttons(&mut self, ui: &mut Ui, iface: &InterfaceInfo) {
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(8)
            .inner_margin(egui::Margin::same(3))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                self.mode_segments(ui, iface);
            });
        if self.pending.is_some() {
            ui.spinner();
        }
    }

    fn mode_segments(&mut self, ui: &mut Ui, iface: &InterfaceInfo) {
        const MODES: [(IfType, &str, &str); 3] = [
            (
                IfType::Station,
                "Managed",
                "Normal Wi-Fi client mode, needed to list access points.\n\
                 Hands the card back to NetworkManager.",
            ),
            (
                IfType::Monitor,
                "Monitor",
                "Passively capture raw 802.11 frames (Wireshark, tcpdump, airodump-ng).\n\
                 Disconnects the card and takes it away from NetworkManager.\n\
                 Asks for your password unless the app has CAP_NET_ADMIN.",
            ),
            (
                IfType::AdHoc,
                "Ad-hoc",
                "Device-to-device network without an access point (IBSS).\n\
                 Join or create one in Card settings. Takes the card away from NetworkManager.",
            ),
        ];
        let busy = self.pending.is_some();
        for (mode, label, tip) in MODES {
            let current = iface.mode == mode
                && (mode != IfType::Monitor || self.mon_activity == MonActivity::Capture);
            let supported = iface.supports(mode);
            let resp = ui
                .add_enabled_ui(!busy && supported, |ui| ui.selectable_label(current, label))
                .inner;
            let resp = if supported {
                resp.on_hover_text(tip)
            } else {
                resp.on_disabled_hover_text(format!(
                    "{} doesn't support {} mode",
                    iface.name,
                    mode.as_str()
                ))
            };
            if resp.clicked() && !current {
                if mode == IfType::Monitor {
                    self.mon_activity = MonActivity::Capture;
                }
                if iface.mode != mode {
                    self.request_action(
                        iface,
                        Action::SetMode {
                            iface: iface.name.clone(),
                            mode,
                        },
                    );
                }
            }
        }
        // The soft AP runs in monitor mode: one click switches and opens it.
        let soft_on = iface.mode == IfType::Monitor && self.mon_activity == MonActivity::SoftAp;
        // Built for the Alfa (rtl8187): other drivers can't run it.
        let supported = iface.supports(IfType::Monitor) && iface.is_rtl8187();
        let resp = ui
            .add_enabled_ui(!busy && supported, |ui| {
                ui.selectable_label(soft_on, "Soft AP")
            })
            .inner
            .on_hover_text(
                "Host an open Wi-Fi network from this card (lab use), with internet sharing \
                 and a device monitor. Switches the card to monitor mode.",
            )
            .on_disabled_hover_text("The soft AP runs only on the Alfa AWUS036H (rtl8187 driver)");
        if resp.clicked() && !soft_on {
            self.mon_activity = MonActivity::SoftAp;
            if iface.mode != IfType::Monitor {
                self.request_action(
                    iface,
                    Action::SetMode {
                        iface: iface.name.clone(),
                        mode: IfType::Monitor,
                    },
                );
            }
        }
    }

    /// Run a card change, first asking if it would drop a live connection
    /// (mode and MAC changes take the card down).
    fn request_action(&mut self, iface: &InterfaceInfo, action: Action) {
        let disconnects = matches!(action, Action::SetMode { .. } | Action::SetMac { .. });
        let internet = crate::device::default_route_iface().as_deref() == Some(iface.name.as_str());
        if disconnects && (iface.is_connected() || internet) {
            let to = iface
                .ssid
                .as_ref()
                .map(|n| format!(" to \"{n}\""))
                .unwrap_or_default();
            let title = match &action {
                Action::SetMode { mode, .. } => {
                    format!("Switch {} to {} mode?", iface.name, mode.as_str())
                }
                _ => format!("Change the MAC address of {}?", iface.name),
            };
            let body = if internet {
                format!(
                    "⚠ {} ({}) carries this laptop's internet connection{to}. Changing it \
                     will cut your internet until you switch it back. Is this the card you meant?",
                    iface.name,
                    iface.label()
                )
            } else {
                format!(
                    "{} is connected{to}. This will disconnect it until it reconnects or you \
                     switch back.",
                    iface.name
                )
            };
            self.confirm = Some(Confirm {
                action,
                title,
                body,
            });
        } else {
            self.start_action(action);
        }
    }

    fn start_action(&mut self, action: Action) {
        // Mode and MAC changes take the card down: end any capture / soft AP first.
        if matches!(action, Action::SetMode { .. } | Action::SetMac { .. }) {
            self.monitor.stop();
            self.softap.stop();
        }
        self.pending = Some((action.describe(), Instant::now()));
        self.send(Command::Card(action));
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.confirm else { return };
        let (title, body) = (c.title.clone(), c.body.clone());
        let resp = egui::Modal::new(egui::Id::unique("confirm_action")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(privacy::scrub(&title));
            ui.add_space(8.0);
            ui.label(privacy::scrub(&body));
            ui.add_space(12.0);
            let mut choice = None;
            ui.horizontal(|ui| {
                if ui.button("Continue").clicked() {
                    choice = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    choice = Some(false);
                }
            });
            choice
        });
        match resp.inner {
            Some(true) => {
                if let Some(c) = self.confirm.take() {
                    self.start_action(c.action);
                }
            }
            Some(false) => self.confirm = None,
            None if resp.should_close() => self.confirm = None,
            None => {}
        }
    }

    /// Right-hand panel; returns nothing, but may start a card change.
    fn card_panel(&mut self, ui: &mut Ui) {
        let Some(iface) = self.snap.selected_iface().cloned() else {
            ui.label("No wireless interface selected.");
            return;
        };
        let requested = egui::ScrollArea::vertical()
            .show(ui, |ui| {
                self.card_form.ui(
                    ui,
                    &iface,
                    self.snap.reg.as_ref(),
                    self.pending.is_some(),
                    self.direct,
                )
            })
            .inner;
        if let Some(action) = requested {
            self.request_action(&iface, action);
        }
    }

    fn status_bar(&self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some((what, _)) = &self.pending {
                ui.spinner();
                ui.label(format!(
                    "{what}... approve the password prompt if one appears"
                ));
            } else if let Some((msg, is_err, at)) = &self.export_note
                && at.elapsed() < Duration::from_secs(10)
            {
                let color = if *is_err {
                    ui.visuals().error_fg_color
                } else {
                    ui.visuals().text_color()
                };
                ui.label(RichText::new(msg).color(color));
            } else if let Some((msg, at)) = &self.alert_flash
                && at.elapsed() < Duration::from_secs(10)
            {
                ui.label(RichText::new(format!("🔔 {}", privacy::scrub(msg))).color(ORANGE));
            } else if let Some(st) = [self.snap.scan.as_ref(), self.snap.card.as_ref()]
                .into_iter()
                .flatten()
                .max_by_key(|s| s.at)
            {
                // Whichever happened last: a scan request or a card change.
                let color = level_color(ui, st.level);
                ui.label(RichText::new(privacy::scrub(&st.text)).color(color));
                ui.label(RichText::new(format!("({} ago)", ago(st.at.elapsed()))).weak());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(t) = self.snap.refreshed {
                    ui.label(
                        RichText::new(format!("List refreshed {} ago", ago(t.elapsed()))).weak(),
                    );
                }
            });
        });
    }

    /// The toolbar's filter box and hidden-network toggle; applies to both tables.
    fn passes_filter(&self, a: &AccessPoint, needle: &str) -> bool {
        (self.show_hidden || a.ssid.is_some())
            && (needle.is_empty()
                || a.ssid_display().to_lowercase().contains(needle)
                || a.bssid_str().contains(needle)
                || a.security.to_lowercase().contains(needle))
    }

    fn visible_rows(&self) -> Vec<&AccessPoint> {
        let needle = self.filter.trim().to_lowercase();
        let mut rows: Vec<&AccessPoint> = self
            .snap
            .aps
            .iter()
            .filter(|a| self.passes_filter(a, &needle))
            .collect();

        let dbm = |a: &AccessPoint| a.signal_dbm.unwrap_or(f32::MIN);
        rows.sort_by(|a, b| {
            let ord = match self.sort {
                SortKey::Ssid => a
                    .ssid_display()
                    .to_lowercase()
                    .cmp(&b.ssid_display().to_lowercase()),
                SortKey::Bssid => a.bssid.cmp(&b.bssid),
                SortKey::Channel => a.channel.cmp(&b.channel),
                SortKey::Signal => dbm(a).total_cmp(&dbm(b)),
                SortKey::Quality => a.quality.cmp(&b.quality),
                SortKey::Security => a.sec_level.cmp(&b.sec_level),
                SortKey::Standard => a.generation.cmp(&b.generation),
                SortKey::Seen => a.seen_ms_ago.cmp(&b.seen_ms_ago),
                SortKey::Vendor => vendor_short(a).cmp(&vendor_short(b)),
            };
            // Ties: strongest first, so equal groups stay readable.
            let ord = if self.sort_desc { ord.reverse() } else { ord };
            ord.then_with(|| dbm(b).total_cmp(&dbm(a)))
        });
        rows
    }

    fn table(&mut self, ui: &mut Ui) {
        if let Some(err) = &self.snap.error {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(err).color(ui.visuals().error_fg_color));
            });
            return;
        }
        if let Some(iface) = self.snap.selected_iface().cloned()
            && iface.mode != IfType::Station
        {
            if iface.mode == IfType::Monitor {
                match self.mon_activity {
                    MonActivity::Capture if self.softap.is_running() => {
                        ui.add_space(20.0);
                        ui.label("The soft AP is using the card. Stop it (Soft AP, top bar) before capturing.");
                    }
                    MonActivity::Capture => self.monitor.ui(ui, &iface),
                    MonActivity::SoftAp if !iface.is_rtl8187() => {
                        ui.add_space(20.0);
                        ui.label("The soft AP runs only on the Alfa AWUS036H. Pick it in the interface list.");
                    }
                    MonActivity::SoftAp => {
                        let mut nearby = self.history.all_ssids();
                        nearby.extend(self.snap.aps.iter().filter_map(|a| a.ssid.clone()));
                        let busy = self
                            .monitor
                            .is_running()
                            .then_some("A capture is running: stop it first (Monitor, top bar)");
                        self.softap.ui(ui, &iface, &nearby, busy);
                    }
                }
            } else {
                mode_notice(ui, &iface);
            }
            return;
        }
        if self.snap.refreshed.is_none() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.spinner();
                ui.label("Reading scan results...");
            });
            return;
        }

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.main_tab, MainTab::Networks, "Networks");
            ui.selectable_value(&mut self.main_tab, MainTab::Channels, "Channels")
                .on_hover_text(
                    "Who uses which frequencies, and the quietest channel for your router",
                );
            ui.selectable_value(&mut self.main_tab, MainTab::Stats, "Stats")
                .on_hover_text(
                    "Totals and breakdowns: security, Wi-Fi generation, channels, makers",
                );
            let warn = self
                .twins
                .values()
                .filter(|t| t.level == TwinLevel::Warn)
                .count();
            if warn > 0 {
                ui.label(
                    RichText::new(format!(
                        "⚠ {warn} possible evil twin{}",
                        if warn == 1 { "" } else { "s" }
                    ))
                    .color(RED),
                )
                .on_hover_text(
                    "A network copies another's name with weaker security. See the ⚠ rows.",
                );
            }
            if self.selected.is_none() {
                ui.label(RichText::new("Click a network for details").small().weak());
            }
        });
        if self.main_tab == MainTab::Stats {
            let facts = self.stats_facts();
            let session = self
                .snap
                .selected
                .as_deref()
                .map_or(0, |i| self.history.for_iface(i).count());
            let counts = [self.snap.aps.len(), session, self.netlog.len()];
            self.stats_view.ui(ui, &facts, counts);
            return;
        }
        if self.main_tab == MainTab::Channels {
            if let Some(iface) = self.snap.selected_iface().cloned() {
                let selected = self.selected_ap();
                self.channels
                    .ui(ui, &self.snap.aps, &iface, selected.as_ref());
            }
            return;
        }

        let (mut sort, mut sort_desc) = (self.sort, self.sort_desc);
        let rows = self.visible_rows();
        let weak = ui.visuals().weak_text_color();
        let ok_green = Color32::from_rgb(0x3c, 0xb3, 0x71);
        let selected = self.selected;
        let twins = &self.twins;
        let mut clicked = None;

        TableBuilder::new(ui)
            .id_salt("current")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(220.0).at_least(100.0).clip(true))
            .column(Column::initial(135.0))
            .column(Column::initial(100.0).clip(true))
            .column(Column::initial(36.0))
            .column(Column::initial(72.0))
            .column(Column::initial(150.0))
            .column(Column::initial(150.0).clip(true))
            .column(Column::initial(80.0))
            .column(Column::initial(60.0))
            .column(Column::remainder().at_least(50.0))
            .header(24.0, |mut header| {
                for (title, key) in COLUMNS {
                    header.col(|ui| {
                        // Strongest / most secure / newest standard first by default.
                        sort_header(ui, title, key, &mut sort, &mut sort_desc, |k| {
                            matches!(
                                k,
                                SortKey::Signal
                                    | SortKey::Quality
                                    | SortKey::Security
                                    | SortKey::Standard
                            )
                        });
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let ap = rows[row.index()];
                    row.set_selected(selected == Some(ap.bssid));
                    let stale = ap.seen_ms_ago.is_some_and(|ms| ms > STALE_MS);
                    let text = |s: String| {
                        let t = RichText::new(s);
                        if stale { t.color(weak) } else { t }
                    };

                    row.col(|ui| {
                        if ap.associated {
                            ui.label(RichText::new("●").color(ok_green))
                                .on_hover_text("Connected");
                        }
                        let name = match &ap.ssid {
                            Some(s) => text(privacy::ssid(s)),
                            None => RichText::new("<hidden>").italics().color(weak),
                        };
                        let name = if ap.associated { name.strong() } else { name };
                        ui.label(name);
                        if let Some(t) = twins.get(&ap.bssid) {
                            let (sym, color) = match t.level {
                                TwinLevel::Warn => ("⚠", RED),
                                TwinLevel::Note => ("ℹ", weak),
                            };
                            ui.label(RichText::new(sym).color(color))
                                .on_hover_text(privacy::scrub(&t.reason));
                        }
                    });
                    row.col(|ui| {
                        ui.label(text(privacy::mac(&ap.bssid)).monospace());
                    });
                    row.col(|ui| {
                        let v = vendor_short(ap);
                        let resp = ui.label(text(v));
                        if let Some(full) = oui::vendor(&ap.bssid) {
                            resp.on_hover_text(full);
                        }
                    });
                    row.col(|ui| {
                        let ch = ap.channel.map(|c| c.to_string()).unwrap_or_default();
                        ui.label(text(ch)).on_hover_text(format!(
                            "{} MHz ({})  ·  beacon every {} TU",
                            ap.freq,
                            ap::band_label(ap.freq),
                            ap.beacon_interval
                        ));
                    });
                    row.col(|ui| match ap.signal_dbm {
                        Some(dbm) => {
                            ui.label(text(format!("{dbm:.0} dBm")).monospace());
                        }
                        None => {
                            ui.label(text("n/a".into()));
                        }
                    });
                    row.col(|ui| {
                        quality_bar(ui, ap, stale);
                    });
                    row.col(|ui| {
                        let color = if stale {
                            weak
                        } else {
                            security_color(ap.sec_level)
                        };
                        ui.label(RichText::new(&ap.security).color(color));
                        if ap.wps {
                            ui.label(RichText::new("WPS").small().color(weak))
                                .on_hover_text("Wi-Fi Protected Setup is enabled on this AP");
                        }
                    });
                    row.col(|ui| {
                        let resp = ui.label(text(ap.standards.clone()));
                        let mut tip = format!("Max legacy rate {} Mb/s", ap.max_legacy_rate);
                        if let Some(g) = ap.generation {
                            tip = format!("Wi-Fi {g}  ·  {tip}");
                        }
                        resp.on_hover_text(tip);
                    });
                    row.col(|ui| {
                        ui.label(text(format!("{} MHz", ap.width_mhz)));
                    });
                    row.col(|ui| {
                        let s = ap
                            .seen_ms_ago
                            .map(|ms| ago(Duration::from_millis(ms.into())))
                            .unwrap_or_default();
                        ui.label(text(s));
                    });
                    if row.response().clicked() {
                        clicked = Some(ap.bssid);
                    }
                });
            });

        self.sort = sort;
        self.sort_desc = sort_desc;
        if let Some(b) = clicked {
            self.select((self.selected != Some(b)).then_some(b));
        }
    }

    /// The selected AP: from the live list, or its last state in the history.
    fn selected_ap(&self) -> Option<AccessPoint> {
        let bssid = self.selected?;
        self.snap
            .aps
            .iter()
            .find(|a| a.bssid == bssid)
            .cloned()
            .or_else(|| {
                let iface = self.snap.selected.as_deref()?;
                self.history.entry(iface, &bssid).map(|e| e.ap.clone())
            })
    }

    fn select(&mut self, bssid: Option<[u8; 6]>) {
        if bssid != self.selected && self.details.finding {
            self.details.finding = false;
            self.send(Command::Focus(None));
        }
        self.selected = bssid;
    }

    /// Networks for the Stats view's current scope.
    fn stats_facts(&self) -> Vec<Facts> {
        match self.stats_view.scope {
            StatsScope::Now => self.snap.aps.iter().map(Facts::from).collect(),
            StatsScope::Session => self
                .snap
                .selected
                .as_deref()
                .map(|i| self.history.for_iface(i).map(Facts::from).collect())
                .unwrap_or_default(),
            StatsScope::AllTime => self.netlog.nets().map(Facts::from).collect(),
        }
    }

    fn alltime_rows(&self) -> Vec<&KnownNet> {
        let needle = self.filter.trim().to_lowercase();
        let mut rows: Vec<&KnownNet> = self
            .netlog
            .nets()
            .filter(|n| self.show_hidden || n.ssid.is_some())
            .filter(|n| {
                needle.is_empty()
                    || n.ssid_display().to_lowercase().contains(&needle)
                    || n.bssid.contains(&needle)
                    || n.security.to_lowercase().contains(&needle)
            })
            .collect();
        let vendor = |n: &KnownNet| {
            n.mac()
                .and_then(|m| oui::vendor(&m))
                .map(oui::short)
                .unwrap_or_default()
        };
        let best = |n: &KnownNet| n.best_dbm.unwrap_or(f32::MIN);
        let last = |n: &KnownNet| n.last_dbm.unwrap_or(f32::MIN);
        rows.sort_by(|a, b| {
            let ord = match self.asort {
                AllSort::Ssid => a
                    .ssid_display()
                    .to_lowercase()
                    .cmp(&b.ssid_display().to_lowercase()),
                AllSort::Bssid => a.bssid.cmp(&b.bssid),
                AllSort::Vendor => vendor(a).cmp(&vendor(b)),
                AllSort::Channel => a.channel.cmp(&b.channel),
                AllSort::Security => a.security.cmp(&b.security),
                AllSort::Best => best(a).total_cmp(&best(b)),
                AllSort::Last => last(a).total_cmp(&last(b)),
                AllSort::FirstSeen => a.first_seen.cmp(&b.first_seen),
                AllSort::LastSeen => a.last_seen.cmp(&b.last_seen),
                AllSort::Runs => a.runs.cmp(&b.runs),
            };
            let ord = if self.asort_desc { ord.reverse() } else { ord };
            ord.then_with(|| best(b).total_cmp(&best(a)))
        });
        rows
    }

    fn alltime_table(&mut self, ui: &mut Ui) {
        let rows = self.alltime_rows();
        if rows.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("Nothing remembered yet: networks appear here as they're seen.")
                    .weak(),
            );
            return;
        }
        let (mut sort, mut sort_desc) = (self.asort, self.asort_desc);
        let weak = ui.visuals().weak_text_color();
        let here: std::collections::HashSet<[u8; 6]> =
            self.snap.aps.iter().map(|a| a.bssid).collect();
        TableBuilder::new(ui)
            .id_salt("alltime")
            .striped(true)
            .resizable(true)
            .auto_shrink(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(170.0).at_least(80.0).clip(true))
            .column(Column::initial(135.0))
            .column(Column::initial(90.0).clip(true))
            .column(Column::initial(36.0))
            .column(Column::initial(110.0).clip(true))
            .column(Column::initial(62.0))
            .column(Column::initial(62.0))
            .column(Column::initial(140.0))
            .column(Column::initial(140.0))
            .column(Column::remainder().at_least(40.0))
            .header(24.0, |mut header| {
                for (title, key) in ALL_COLUMNS {
                    header.col(|ui| {
                        sort_header(ui, title, key, &mut sort, &mut sort_desc, |k| {
                            matches!(
                                k,
                                AllSort::Best
                                    | AllSort::Last
                                    | AllSort::FirstSeen
                                    | AllSort::LastSeen
                                    | AllSort::Runs
                            )
                        });
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let n = rows[row.index()];
                    let now = n.mac().is_some_and(|m| here.contains(&m));
                    let text = |s: String| {
                        let t = RichText::new(s);
                        if now { t } else { t.color(weak) }
                    };
                    let dbm = |d: Option<f32>| d.map(|d| format!("{d:.0} dBm")).unwrap_or_default();
                    row.col(|ui| {
                        match &n.ssid {
                            Some(s) => ui.label(text(privacy::ssid(s))),
                            None => ui.label(RichText::new("<hidden>").italics().color(weak)),
                        };
                    });
                    row.col(|ui| {
                        let shown = n
                            .mac()
                            .map_or_else(|| n.bssid.clone(), |m| privacy::mac(&m));
                        ui.label(text(shown).monospace());
                    });
                    row.col(|ui| {
                        let v = n
                            .mac()
                            .and_then(|m| oui::vendor(&m))
                            .map(oui::short)
                            .unwrap_or_default();
                        ui.label(text(v));
                    });
                    row.col(|ui| {
                        ui.label(text(n.channel.map_or(String::new(), |c| c.to_string())));
                    });
                    row.col(|ui| {
                        ui.label(text(n.security.clone()));
                    });
                    row.col(|ui| {
                        ui.label(text(dbm(n.best_dbm)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(text(dbm(n.last_dbm)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(text(history::date_time(n.first_seen_time())));
                    });
                    row.col(|ui| {
                        if now {
                            ui.label(
                                RichText::new("in range now")
                                    .color(Color32::from_rgb(0x3c, 0xb3, 0x71)),
                            );
                        } else {
                            ui.label(text(history::date_time(n.last_seen_time())));
                        }
                    });
                    row.col(|ui| {
                        ui.label(text(n.runs.to_string()))
                            .on_hover_text("Number of app runs it was seen in");
                    });
                });
            });
        self.asort = sort;
        self.asort_desc = sort_desc;
    }

    /// App menu: password prompts, privacy mode, where settings live.
    fn app_menu(&mut self, ui: &mut Ui) {
        let r = ui.menu_button("⚙ App", |ui| {
            ui.set_min_width(380.0);
            ui.set_max_width(420.0);
            let st = *self.setup_status.get_or_insert_with(setup::status);
            let busy = self.setup_job.as_ref().map(|(s, _)| *s);
            let mut run: Option<Step> = None;
            let green = Color32::from_rgb(60, 170, 90);

            ui.label(RichText::new("Password prompt").strong());
            if st.is_root {
                ui.label("Running as root: nothing asks for a password.");
            } else {
                match st.prompt {
                    setup::Prompt::Standard => {
                        ui.label("Standard prompt: shows a raw command and asks every time.");
                    }
                    setup::Prompt::Installed => {
                        ui.label(
                            RichText::new(
                                "✔ Says what Alfa Manager wants and remembers your \
                                 password for a few minutes.",
                            )
                            .color(green),
                        );
                    }
                    setup::Prompt::Outdated => {
                        ui.label(
                            RichText::new(
                                "Set up for a different build (rebuilt?): using the \
                                 standard prompt until you update it.",
                            )
                            .color(ORANGE),
                        );
                    }
                }
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(busy.is_none(), |ui| {
                        let install_tip = format!(
                            "Installs a root-owned copy of this program at {} and a \
                             polkit policy for it. Asks for your password once.",
                            setup::HELPER_PATH
                        );
                        match st.prompt {
                            setup::Prompt::Standard => {
                                if ui
                                    .button("Set up nicer prompt")
                                    .on_hover_text(install_tip)
                                    .clicked()
                                {
                                    run = Some(Step::InstallPrompt);
                                }
                            }
                            setup::Prompt::Installed | setup::Prompt::Outdated => {
                                if st.prompt == setup::Prompt::Outdated
                                    && ui.button("Update").on_hover_text(install_tip).clicked()
                                {
                                    run = Some(Step::InstallPrompt);
                                }
                                if ui
                                    .button("Remove")
                                    .on_hover_text("Back to the standard prompt")
                                    .clicked()
                                {
                                    run = Some(Step::RemovePrompt);
                                }
                            }
                        }
                    });
                });

                ui.separator();
                ui.label(RichText::new("Skip the prompt for card changes and captures").strong());
                let (text, color) = match st.caps {
                    setup::Caps::None => (
                        "Not set up: they ask for your password.",
                        ui.visuals().text_color(),
                    ),
                    setup::Caps::NeedsRestart => {
                        ("Granted: restart Alfa Manager to use it.", ORANGE)
                    }
                    setup::Caps::Active => (
                        "✔ No password needed. The soft AP still asks: it needs full root.",
                        green,
                    ),
                    setup::Caps::Partial => (
                        "Granted, but not working here (is the folder mounted nosuid?).",
                        ORANGE,
                    ),
                };
                ui.label(RichText::new(text).color(color));
                ui.add_enabled_ui(busy.is_none(), |ui| {
                    if st.caps == setup::Caps::None {
                        if ui
                            .button("Grant capabilities")
                            .on_hover_text(
                                "Gives this program CAP_NET_ADMIN and CAP_NET_RAW (setcap). \
                                 Anyone who can run it can then change Wi-Fi cards and \
                                 capture without a password. Rebuilding removes it.",
                            )
                            .clicked()
                        {
                            run = Some(Step::GrantCaps);
                        }
                    } else if ui.button("Remove capabilities").clicked() {
                        run = Some(Step::RemoveCaps);
                    }
                });
            }
            if let Some(step) = busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(match step {
                        Step::InstallPrompt | Step::GrantCaps => {
                            "Waiting for your password in the system prompt…"
                        }
                        _ => "Removing… (the system prompt may ask for your password)",
                    });
                });
            }

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Appearance");
                let before = self.appearance;
                ui.selectable_value(&mut self.appearance, Appearance::System, "System");
                ui.selectable_value(&mut self.appearance, Appearance::Dark, "Dark");
                ui.selectable_value(&mut self.appearance, Appearance::Light, "Light");
                if self.appearance != before {
                    self.appearance.apply(ui.ctx());
                }
            });
            ui.checkbox(&mut self.privacy, "Privacy mode").on_hover_text(
                "Hide network names and addresses on screen. Exports and saved history stay real.",
            );
            if let Some(p) = &self.settings_problem {
                ui.label(RichText::new(p).color(ORANGE).small());
            }
            ui.label(
                RichText::new("Settings are remembered in ~/.config/alfa-manager/settings.json")
                    .small()
                    .weak(),
            );
            if let Some(step) = run {
                let (tx, rx) = mpsc::channel();
                let ctx = ui.ctx().clone();
                thread::spawn(move || {
                    let _ = tx.send(setup::run(step));
                    ctx.request_repaint();
                });
                self.setup_job = Some((step, rx));
            }
        });
        r.response.on_hover_text("Password prompts, privacy mode");
        // Look again next time the menu opens.
        if r.inner.is_none() && self.setup_job.is_none() {
            self.setup_status = None;
        }
    }

    fn poll_setup(&mut self) {
        let Some((step, rx)) = &self.setup_job else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err("Setup stopped unexpectedly".into()),
        };
        let note = match result {
            Ok(()) => (step.done_message().to_string(), false),
            Err(e) => (e, true),
        };
        self.export_note = Some((note.0, note.1, Instant::now()));
        self.setup_job = None;
        self.setup_status = None;
    }

    fn export_menu(&mut self, ui: &mut Ui) {
        ui.menu_button("Export", |ui| {
            ui.set_min_width(320.0);
            let mut job: Option<(&str, export::Format)> = None;
            for (what, title, tip) in [
                (
                    "list",
                    "Networks list (as shown)",
                    "The live list with the current filter and sort",
                ),
                (
                    "session",
                    "Session history",
                    "Everything heard this session; JSON includes every signal reading",
                ),
                (
                    "alltime",
                    "All-time networks",
                    "Every network remembered between runs",
                ),
            ] {
                ui.label(RichText::new(title).strong()).on_hover_text(tip);
                ui.horizontal(|ui| {
                    if ui.button("CSV").on_hover_text("For spreadsheets").clicked() {
                        job = Some((what, export::Format::Csv));
                    }
                    if ui.button("JSON").on_hover_text("For scripts").clicked() {
                        job = Some((what, export::Format::Json));
                    }
                });
                ui.add_space(4.0);
            }
            ui.separator();
            if ui.button("Open the exports folder").clicked()
                && let Ok(dir) = export::exports_dir()
            {
                let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
                ui.close();
            }
            if let Some((what, format)) = job {
                self.run_export(what, format);
                ui.close();
            }
        });
    }

    fn run_export(&mut self, what: &str, format: export::Format) {
        let result = match what {
            "list" => {
                let rows = export::list_rows(&self.visible_rows());
                export::save("list", format, &rows).map(|p| (rows.len(), p))
            }
            "session" => {
                let entries: Vec<&Entry> = self
                    .snap
                    .selected
                    .as_deref()
                    .map(|i| self.history.for_iface(i).collect())
                    .unwrap_or_default();
                let start = self
                    .history
                    .started()
                    .map_or_else(Instant::now, |(at, _)| at);
                let rows = export::history_rows(&entries, start);
                export::save("session", format, &rows).map(|p| (rows.len(), p))
            }
            _ => {
                let nets: Vec<&KnownNet> = self.netlog.nets().collect();
                let rows = export::alltime_rows(&nets);
                export::save("alltime", format, &rows).map(|p| (rows.len(), p))
            }
        };
        self.export_note = Some(match result {
            Ok((n, path)) => (
                format!("Saved {n} networks to {}", path.display()),
                false,
                Instant::now(),
            ),
            Err(e) => (format!("Export failed: {e}"), true, Instant::now()),
        });
    }

    fn alerts_menu(&mut self, ui: &mut Ui) {
        let n = self.alerts.log.len();
        let label = if n > 0 {
            format!("Alerts ({n})")
        } else {
            "Alerts".to_string()
        };
        ui.menu_button(label, |ui| {
            ui.set_min_width(400.0);
            ui.label(RichText::new("Tell me about").strong());
            ui.checkbox(&mut self.alerts.twins, "Possible evil twins");
            ui.checkbox(
                &mut self.alerts.new_networks,
                "New networks (after the first 30 s)",
            );
            ui.checkbox(&mut self.alerts.desktop, "Also show desktop notifications");
            ui.separator();
            ui.label(RichText::new("Watched networks").strong());
            if self.alerts.watched.is_empty() {
                ui.label(
                    RichText::new("None yet: open a network's details and tick Watch.").weak(),
                );
            }
            let mut remove = None;
            for (bssid, w) in &self.alerts.watched {
                ui.horizontal(|ui| {
                    ui.label(privacy::ssid(&w.name));
                    ui.label(RichText::new(privacy::mac(bssid)).monospace().weak());
                    if let Some(m) = w.min_dbm {
                        ui.label(RichText::new(format!("alert below {m} dBm")).weak());
                    }
                    if ui
                        .small_button("✕")
                        .on_hover_text("Stop watching")
                        .clicked()
                    {
                        remove = Some(*bssid);
                    }
                });
            }
            if let Some(b) = remove {
                self.alerts.unwatch(&b);
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(RichText::new("Recent").strong());
                if !self.alerts.log.is_empty() && ui.small_button("Clear").clicked() {
                    self.alerts.log.clear();
                }
            });
            egui::ScrollArea::vertical()
                .max_height(240.0)
                .show(ui, |ui| {
                    if self.alerts.log.is_empty() {
                        ui.label(RichText::new("Nothing yet.").weak());
                    }
                    for (t, msg) in &self.alerts.log {
                        ui.label(format!("{}  {}", history::clock(*t), privacy::scrub(msg)));
                    }
                });
        });
    }

    /// Title row of the history pane; also the whole pane when collapsed.
    fn history_header(&mut self, ui: &mut Ui) {
        let iface = self.snap.selected.clone();
        let (total, in_range) = iface.as_deref().map_or((0, 0), |i| {
            self.history
                .for_iface(i)
                .fold((0, 0), |(t, r), e| (t + 1, r + usize::from(e.in_range)))
        });

        ui.horizontal(|ui| {
            let icon = if self.history_open { "⏷" } else { "⏵" };
            let toggle = ui
                .add(
                    egui::Button::new(
                        RichText::new(format!("{icon}  Session history"))
                            .strong()
                            .size(15.0),
                    )
                    .frame(false),
                )
                .on_hover_text(if self.history_open { "Hide" } else { "Show" });
            if toggle.clicked() {
                self.history_open = !self.history_open;
            }
            ui.selectable_value(&mut self.hist_scope, HistScope::Session, "This session");
            ui.selectable_value(
                &mut self.hist_scope,
                HistScope::AllTime,
                format!("All time ({})", self.netlog.len()),
            )
            .on_hover_text("Every network ever seen, remembered between runs");
            ui.separator();
            if self.hist_scope == HistScope::AllTime {
                self.alltime_header(ui);
                return;
            }
            ui.label(
                RichText::new(format!(
                    "{total} APs seen  ·  {in_range} in range  ·  {} out of range",
                    total - in_range
                ))
                .weak(),
            );
            if let Some(i) = iface.as_deref()
                && self.history.is_paused(i)
            {
                ui.label(
                    RichText::new("paused while in monitor mode").color(ui.visuals().warn_fg_color),
                );
            }
            if self.history_open {
                ui.separator();
                ui.checkbox(&mut self.history_gone_only, "Only out of range");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let clear = ui
                    .button("Clear")
                    .on_hover_text("Forget everything recorded for this interface");
                if clear.clicked()
                    && let Some(i) = &iface
                {
                    self.history.clear(i);
                }
                if let Some((_, wall)) = self.history.started() {
                    ui.label(
                        RichText::new(format!("recording since {}", history::clock(wall))).weak(),
                    );
                }
            });
        });
    }

    fn history_rows(&self) -> Vec<&Entry> {
        let Some(iface) = self.snap.selected.as_deref() else {
            return Vec::new();
        };
        let needle = self.filter.trim().to_lowercase();
        let mut rows: Vec<&Entry> = self
            .history
            .for_iface(iface)
            .filter(|e| !self.history_gone_only || !e.in_range)
            .filter(|e| self.passes_filter(&e.ap, &needle))
            .collect();

        let best = |e: &Entry| e.best_dbm.unwrap_or(f32::MIN);
        let last = |e: &Entry| e.ap.signal_dbm.unwrap_or(f32::MIN);
        rows.sort_by(|a, b| {
            let ord = match self.hsort {
                HistSort::Status => a
                    .in_range
                    .cmp(&b.in_range)
                    .then(a.last_seen_at.cmp(&b.last_seen_at)),
                HistSort::Ssid => {
                    a.ap.ssid_display()
                        .to_lowercase()
                        .cmp(&b.ap.ssid_display().to_lowercase())
                }
                HistSort::Bssid => a.ap.bssid.cmp(&b.ap.bssid),
                HistSort::Channel => a.ap.channel.cmp(&b.ap.channel),
                HistSort::Security => a.ap.sec_level.cmp(&b.ap.sec_level),
                HistSort::Best => best(a).total_cmp(&best(b)),
                HistSort::Last => last(a).total_cmp(&last(b)),
                HistSort::FirstSeen => a.first_seen.cmp(&b.first_seen),
                HistSort::LastSeen => a.last_seen_at.cmp(&b.last_seen_at),
            };
            let ord = if self.hsort_desc { ord.reverse() } else { ord };
            ord.then_with(|| best(b).total_cmp(&best(a)))
        });
        rows
    }

    /// The rest of the history title row in "All time" mode.
    fn alltime_header(&mut self, ui: &mut Ui) {
        let where_ = self
            .netlog
            .path()
            .map_or("memory only".to_string(), |p| p.display().to_string());
        ui.label(RichText::new(format!("{} networks remembered", self.netlog.len())).weak())
            .on_hover_text(format!("Saved in {where_} (every minute and on exit)"));
        if let Some(p) = &self.netlog.problem {
            ui.label(RichText::new(p).color(ORANGE));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let n = self.netlog.len();
            ui.add_enabled_ui(n > 0, |ui| {
                ui.menu_button("Forget all...", |ui| {
                    ui.label(format!("Forget all {n} remembered networks, on disk too?"));
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Forget all").color(RED)).clicked() {
                            self.netlog.forget_all();
                            ui.close();
                        }
                        if ui.button("Cancel").clicked() {
                            ui.close();
                        }
                    });
                });
            });
        });
    }

    fn history_table(&mut self, ui: &mut Ui) {
        if self.hist_scope == HistScope::AllTime {
            self.alltime_table(ui);
            return;
        }
        let rows = self.history_rows();
        if rows.is_empty() {
            ui.add_space(8.0);
            let msg = if self.history_gone_only {
                "No access point has gone out of range yet."
            } else {
                "Nothing recorded yet."
            };
            ui.label(RichText::new(msg).weak());
            return;
        }

        let (mut sort, mut sort_desc) = (self.hsort, self.hsort_desc);
        let weak = ui.visuals().weak_text_color();
        let ok_green = Color32::from_rgb(0x3c, 0xb3, 0x71);
        let now = Instant::now();
        let start = self.history.started().map_or(now, |(at, _)| at);

        let selected = self.selected;
        let mut clicked = None;
        TableBuilder::new(ui)
            .id_salt("history")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .auto_shrink(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(82.0))
            .column(Column::initial(170.0).at_least(80.0).clip(true))
            .column(Column::initial(135.0))
            .column(Column::initial(36.0))
            .column(Column::initial(110.0).clip(true))
            .column(Column::initial(66.0))
            .column(Column::initial(66.0))
            .column(Column::initial(170.0).at_least(60.0))
            .column(Column::initial(76.0))
            .column(Column::remainder().at_least(80.0))
            .header(24.0, |mut header| {
                for (title, key) in HIST_COLUMNS {
                    header.col(|ui| {
                        sort_header(ui, title, key, &mut sort, &mut sort_desc, |k| {
                            matches!(
                                k,
                                HistSort::Status
                                    | HistSort::Best
                                    | HistSort::Last
                                    | HistSort::Security
                                    | HistSort::FirstSeen
                                    | HistSort::LastSeen
                            )
                        });
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let e = rows[row.index()];
                    row.set_selected(selected == Some(e.ap.bssid));
                    let gone = !e.in_range;
                    let text = |s: String| {
                        let t = RichText::new(s);
                        if gone { t.color(weak) } else { t }
                    };
                    let dbm = |d: Option<f32>| d.map(|d| format!("{d:.0} dBm")).unwrap_or_default();

                    row.col(|ui| {
                        if gone {
                            ui.label(RichText::new("○ Gone").color(weak));
                        } else {
                            ui.label(RichText::new("● In range").color(ok_green));
                        }
                    });
                    row.col(|ui| {
                        let name = match &e.ap.ssid {
                            Some(s) => text(privacy::ssid(s)),
                            None => RichText::new("<hidden>").italics().color(weak),
                        };
                        ui.label(name);
                    });
                    row.col(|ui| {
                        ui.label(text(privacy::mac(&e.ap.bssid)).monospace());
                    });
                    row.col(|ui| {
                        let ch = e.ap.channel.map(|c| c.to_string()).unwrap_or_default();
                        ui.label(text(ch));
                    });
                    row.col(|ui| {
                        let color = if gone {
                            weak
                        } else {
                            security_color(e.ap.sec_level)
                        };
                        ui.label(RichText::new(&e.ap.security).color(color));
                        if e.ap.wps {
                            ui.label(RichText::new("WPS").small().color(weak));
                        }
                    });
                    row.col(|ui| {
                        ui.label(text(dbm(e.best_dbm)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(text(dbm(e.ap.signal_dbm)).monospace());
                    });
                    row.col(|ui| {
                        sparkline(ui, e, start, now);
                    });
                    row.col(|ui| {
                        ui.label(text(history::clock(e.first_seen)));
                    });
                    row.col(|ui| {
                        ui.label(text(format!(
                            "{}  ({} ago)",
                            history::clock(e.last_seen),
                            ago(e.last_seen_at.elapsed())
                        )));
                    });
                    if row.response().clicked() {
                        clicked = Some(e.ap.bssid);
                    }
                });
            });

        self.hsort = sort;
        self.hsort_desc = sort_desc;
        if let Some(b) = clicked {
            self.select((self.selected != Some(b)).then_some(b));
        }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &self.shot else { return };
        match shot.state.load(Ordering::Acquire) {
            0 if (!self.snap.aps.is_empty() || self.demo)
                && shot.started.elapsed() > shot.delay =>
            {
                shot.state.store(1, Ordering::Release);
                let (path, state, ctx2) = (shot.path.clone(), shot.state.clone(), ctx.clone());
                ctx.send_viewport_cmd(ViewportCommand::Screenshot(egui::ScreenshotCallback::new(
                    move |img| {
                        let rgba: Vec<u8> =
                            img.pixels().iter().flat_map(|p| p.to_array()).collect();
                        let [w, h] = img.resolution();
                        match crate::png::write_rgba(&path, w as u32, h as u32, &rgba) {
                            Ok(()) => eprintln!("saved screenshot to {}", path.display()),
                            Err(e) => eprintln!("could not save screenshot: {e}"),
                        }
                        state.store(2, Ordering::Release);
                        ctx2.request_repaint();
                    },
                )));
            }
            2 => ctx.send_viewport_cmd(ViewportCommand::Close),
            _ => {}
        }
        ctx.request_repaint_after(Duration::from_millis(200));
    }
}

impl Drop for AlfaApp {
    /// Closing the window saves the all-time history and the settings.
    fn drop(&mut self) {
        self.netlog.save_now();
        // Screenshot runs are throwaway: don't let them change your settings.
        if self.shot.is_none() && !self.demo {
            self.save_settings(true);
        }
    }
}

impl eframe::App for AlfaApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        // Fold in every snapshot (not just the newest), so nothing heard
        // while the window was hidden is lost from the history.
        let mut fresh = false;
        while let Ok(snap) = self.scanner.snapshots.try_recv() {
            if self.demo {
                continue; // made-up data stays on screen
            }
            self.history.record(&snap);
            self.snap = snap;
            fresh = true;
            // The worker reports back once the switch (and any prompt) is done.
            if let (Some((_, asked)), Some(done)) = (&self.pending, self.snap.card.as_ref())
                && done.at >= *asked
            {
                self.pending = None;
            }
        }

        // New AP list: re-check for evil twins and raise alerts (managed mode only).
        if fresh
            && self.snap.error.is_none()
            && self.snap.refreshed.is_some()
            && let Some(iface) = self.snap.selected_iface().cloned()
            && iface.mode == IfType::Station
        {
            self.twins = analysis::twin_flags(&self.snap.aps);
            self.netlog.record(&self.snap.aps, SystemTime::now());
            privacy::learn(self.snap.aps.iter().filter_map(|a| a.ssid.as_deref()));
            let msgs = self
                .alerts
                .check(&iface.name, &self.snap.aps, &self.twins, Instant::now());
            if let Some(last) = msgs.last() {
                let text = match msgs.len() {
                    1 => last.clone(),
                    n => format!("{last} (+{} more in Alerts)", n - 1),
                };
                self.alert_flash = Some((text, Instant::now()));
            }
        }

        // Attack findings from a capture go to the Alerts log like any alert.
        let found = self.monitor.take_alerts();
        if !found.is_empty() {
            let msgs = self.alerts.external(found);
            if let Some(last) = msgs.last() {
                self.alert_flash = Some((last.clone(), Instant::now()));
            }
        }

        self.netlog.save_if_due(Instant::now());
        privacy::set(self.privacy);
        self.poll_setup();
        // In points, like the size the window is opened with. (The window's
        // position isn't known on Wayland, so only the size is kept.)
        let size = ui.ctx().input(|i| i.viewport_rect().size());
        if size.x >= 100.0 && size.y >= 100.0 {
            self.window_size = Some([size.x.round(), size.y.round()]);
        }
        if self.shot.is_none() && !self.demo {
            self.save_settings(false);
        }

        // A capture only makes sense on the selected card while it's in monitor mode.
        if self.monitor.is_running()
            && self
                .snap
                .selected_iface()
                .is_none_or(|i| i.mode != IfType::Monitor)
        {
            self.monitor.stop();
        }
        if self.softap.is_running()
            && self
                .snap
                .selected_iface()
                .is_none_or(|i| i.mode != IfType::Monitor)
        {
            self.softap.stop();
        }

        egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        if self.card_open {
            egui::Panel::right("card")
                .resizable(true)
                .default_size(360.0)
                .min_size(300.0)
                .show(ui, |ui| self.card_panel(ui));
        }
        let managed = self
            .snap
            .selected_iface()
            .is_some_and(|i| i.mode == IfType::Station);
        if managed && let Some(ap) = self.selected_ap() {
            let in_range = self.snap.aps.iter().any(|a| a.bssid == ap.bssid);
            let mut actions = Vec::new();
            egui::Panel::right("details")
                .resizable(true)
                .default_size(400.0)
                .min_size(320.0)
                .show(ui, |ui| {
                    let entry = self
                        .snap
                        .selected
                        .as_deref()
                        .and_then(|i| self.history.entry(i, &ap.bssid));
                    actions = self.details.ui(
                        ui,
                        &ap,
                        in_range,
                        entry,
                        self.twins.get(&ap.bssid),
                        &mut self.alerts,
                    );
                });
            for a in actions {
                match a {
                    DetailsAction::Close => self.select(None),
                    DetailsAction::Find(freq) => self.send(Command::Focus(freq)),
                }
            }
        }
        if !managed {
            // Monitor, ad-hoc, soft AP: the history is paused; give the room back.
        } else if self.history_open {
            egui::Panel::bottom("history")
                .resizable(true)
                .default_size(300.0)
                .min_size(140.0)
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    self.history_header(ui);
                    ui.separator();
                    self.history_table(ui);
                });
        } else {
            egui::Panel::bottom("history_collapsed").show(ui, |ui| {
                ui.add_space(2.0);
                self.history_header(ui);
            });
        }
        egui::CentralPanel::default().show(ui, |ui| self.table(ui));

        let ctx = ui.ctx().clone();
        self.confirm_dialog(&ctx);
        self.handle_screenshot(&ctx);
    }
}

/// The selected card at a glance; everything else on hover.
fn card_facts(ui: &mut Ui, iface: &InterfaceInfo) {
    ui.spacing_mut().item_spacing.x = 14.0;
    if iface.is_alfa_awus036h() {
        theme::pill(ui, "Alfa AWUS036H", theme::BLUE);
    } else if let Some(d) = &iface.driver {
        theme::pill(ui, d, theme::GREY);
    }
    let mode = match iface.mode {
        IfType::Station => "managed",
        IfType::Monitor => "monitor",
        IfType::AdHoc => "ad-hoc",
        _ => iface.mode.as_str(),
    };
    theme::fact(ui, "Mode", mode);
    if let Some(ch) = iface.freq.and_then(ap::channel_from_freq) {
        theme::fact(ui, "Channel", ch.to_string());
    }
    if let Some(tx) = iface.txpower_dbm {
        theme::fact(ui, "TX", format!("{tx:.0} dBm"));
    }
    match &iface.ssid {
        Some(s) if iface.mode == IfType::AdHoc => theme::fact(ui, "Joined", privacy::ssid(s)),
        Some(s) => theme::fact(ui, "Connected to", privacy::ssid(s)),
        None => theme::fact(ui, "Link", iface.link_state()),
    };
    ui.label(RichText::new("Details").weak().underline())
        .on_hover_text(privacy::scrub(&iface.details()).replace("  ·  ", "\n"));
}

fn quality_bar(ui: &mut Ui, ap: &AccessPoint, stale: bool) {
    let width = ui.available_width().clamp(60.0, 140.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 14.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 3.0, ui.visuals().extreme_bg_color);

    let mut fill = rect;
    fill.set_width(rect.width() * f32::from(ap.quality) / 100.0);
    let mut color = quality_color(ap.quality);
    if stale {
        color = color.gamma_multiply(0.4);
    }
    painter.rect_filled(fill, 3.0, color);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        format!("{}%", ap.quality),
        FontId::proportional(11.0),
        ui.visuals().strong_text_color(),
    );

    if let Some(dbm) = ap.signal_dbm {
        resp.on_hover_text(format!("{} ({dbm:.0} dBm)", ap::signal_label(dbm)));
    }
}

/// A clickable column title that sets (or flips) the sort order.
fn sort_header<K: Copy + PartialEq>(
    ui: &mut Ui,
    title: &str,
    key: Option<K>,
    sort: &mut K,
    desc: &mut bool,
    desc_by_default: impl Fn(K) -> bool,
) {
    let Some(key) = key else {
        ui.label(theme::strong(title));
        return;
    };
    let arrow = match (*sort == key, *desc) {
        (true, true) => " ⏷",
        (true, false) => " ⏶",
        _ => "",
    };
    let resp = ui.add(egui::Button::new(theme::strong(format!("{title}{arrow}"))).frame(false));
    if resp.clicked() {
        if *sort == key {
            *desc = !*desc;
        } else {
            *sort = key;
            *desc = desc_by_default(key);
        }
    }
}

/// Signal (as quality %) over the whole session on a shared time axis, so
/// rows line up: a line breaks where the AP was out of range.
fn sparkline(ui: &mut Ui, e: &Entry, start: Instant, now: Instant) {
    let width = ui.available_width().max(40.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 16.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);

    let span = now.saturating_duration_since(start).as_secs_f32().max(1.0);
    let x = |t: Instant| {
        let f = t.saturating_duration_since(start).as_secs_f32() / span;
        rect.left() + 2.0 + (rect.width() - 4.0) * f.clamp(0.0, 1.0)
    };
    let y = |dbm: f32| {
        let q = f32::from(ap::quality_from_dbm(dbm)) / 100.0;
        rect.bottom() - 2.0 - (rect.height() - 4.0) * q
    };

    let latest = e.samples.back().map_or(0, |s| ap::quality_from_dbm(s.dbm));
    let mut color = quality_color(latest);
    if !e.in_range {
        color = color.gamma_multiply(0.45);
    }
    let draw = |run: &mut Vec<Pos2>| {
        match run.len() {
            0 => {}
            1 => {
                painter.circle_filled(run[0], 1.8, color);
            }
            _ => {
                painter.add(egui::Shape::line(
                    std::mem::take(run),
                    Stroke::new(1.5, color),
                ));
            }
        }
        run.clear();
    };
    let mut run = Vec::new();
    for s in &e.samples {
        if s.new_run {
            draw(&mut run);
        }
        run.push(pos2(x(s.at), y(s.dbm)));
    }
    draw(&mut run);

    if let (Some(best), Some(avg), Some(worst)) = (e.best_dbm, e.avg_dbm(), e.worst_dbm()) {
        resp.on_hover_text(format!(
            "{} readings\nbest {best:.0} dBm  ·  avg {avg:.0} dBm  ·  worst {worst:.0} dBm",
            e.samples.len()
        ));
    }
}

fn quality_color(q: u8) -> Color32 {
    match q {
        75.. => Color32::from_rgb(0x3c, 0xb3, 0x71),
        50.. => Color32::from_rgb(0x9a, 0xc4, 0x3a),
        30.. => Color32::from_rgb(0xe8, 0x9a, 0x2c),
        _ => Color32::from_rgb(0xd9, 0x4c, 0x4c),
    }
}

fn security_color(level: SecLevel) -> Color32 {
    match level {
        SecLevel::Open => theme::RED,
        SecLevel::Weak => theme::ORANGE,
        SecLevel::Good => theme::BLUE,
        SecLevel::Strong => theme::GREEN,
    }
}

/// Shown instead of the AP table when the card isn't in managed mode.
fn mode_notice(ui: &mut Ui, iface: &InterfaceInfo) {
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.heading(format!(
            "{} is in {} mode",
            privacy::scrub(&iface.name),
            iface.mode.as_str()
        ));
        ui.add_space(8.0);
        if iface.mode == IfType::AdHoc {
            ui.label("Join or create an ad-hoc network in Card settings (top right).");
        }
        ui.label(
            RichText::new(
                "Listing access points needs managed mode: switch back in the top bar. \
                 The session history is paused meanwhile.",
            )
            .weak(),
        );
    });
}

fn level_color(ui: &Ui, level: Level) -> Color32 {
    match level {
        Level::Info => ui.visuals().text_color(),
        Level::Warn => ui.visuals().warn_fg_color,
        Level::Error => ui.visuals().error_fg_color,
    }
}

fn ago(d: Duration) -> String {
    match d.as_secs() {
        0 => "<1 s".into(),
        s @ 1..=119 => format!("{s} s"),
        s => format!("{} min", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_settings_roundtrip_and_tolerate_old_files() {
        let mut s = Saved {
            tab: MainTab::Stats,
            sort: SortKey::Channel,
            interval_s: 30,
            privacy: true,
            ..Saved::default()
        };
        s.softap.name = "lab".into();
        s.alerts.watched.push(crate::alerts::WatchPref {
            bssid: "02:00:00:00:00:01".into(),
            name: "test".into(),
            min_dbm: Some(-70),
        });
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<Saved>(&json).unwrap(), s);

        // Older or hand-edited file: missing fields take defaults, unknown
        // ones are ignored.
        let old: Saved =
            serde_json::from_str(r#"{"interval_s": 20, "from_the_future": 1}"#).unwrap();
        assert_eq!(old.interval_s, 20);
        assert_eq!(old.tab, MainTab::Networks);
        assert!(old.history_gone_only);
        assert!(old.softap.approval, "approval stays on by default");
    }
}

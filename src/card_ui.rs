//! The "Card settings" side panel: status, TX power, country, MAC address and
//! ad-hoc network. It only collects input; it returns the [`Action`] the user
//! asked for and the app decides how to run it.

use eframe::egui::{self, Color32, RichText, Ui};

use crate::ap::channel_from_freq;
use crate::device::InterfaceInfo;
use crate::netdev;
use crate::nl80211::{IfType, RRF_DFS, RRF_NO_IR, RRF_NO_OFDM, RegDomain, RegRule};
use crate::privacy;
use crate::privileged::{self, Action, MAX_TXPOWER_DBM};

const GREEN: Color32 = Color32::from_rgb(0x3c, 0xb3, 0x71);
const ORANGE: Color32 = Color32::from_rgb(0xe8, 0x9a, 0x2c);
const RED: Color32 = Color32::from_rgb(0xd9, 0x4c, 0x4c);

pub struct CardForm {
    /// Inputs are re-filled from the card when another interface is picked.
    for_iface: Option<String>,
    tx_auto: bool,
    tx_dbm: u32,
    country: String,
    mac_input: String,
    keep_vendor: bool,
    ibss_ssid: String,
    ibss_channel: u32,
    /// Problem with what was typed (shown under the section).
    input_error: Option<(&'static str, String)>,
}

impl Default for CardForm {
    fn default() -> Self {
        Self {
            for_iface: None,
            tx_auto: true,
            tx_dbm: 20,
            country: String::new(),
            mac_input: String::new(),
            keep_vendor: false,
            ibss_ssid: "alfa-adhoc".into(),
            ibss_channel: 6,
            input_error: None,
        }
    }
}

impl CardForm {
    /// Draw the panel. `busy`: a change is being applied (buttons disabled).
    /// `direct`: changes apply without a password prompt.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        reg: Option<&RegDomain>,
        busy: bool,
        direct: bool,
    ) -> Option<Action> {
        if self.for_iface.as_deref() != Some(&iface.name) {
            self.for_iface = Some(iface.name.clone());
            self.tx_dbm = iface.txpower_dbm.map_or(20, |d| d.round().max(0.0) as u32);
            self.mac_input = iface.mac_str();
            self.input_error = None;
        }
        let mut action = None;

        ui.add_space(6.0);
        ui.heading("Card settings");
        ui.label(RichText::new(privacy::scrub(&iface.label())).weak());
        ui.add_space(4.0);

        egui::CollapsingHeader::new("Status")
            .default_open(true)
            .show(ui, |ui| self.status(ui, iface, busy, direct, &mut action));
        egui::CollapsingHeader::new("TX power")
            .default_open(true)
            .show(ui, |ui| self.tx_power(ui, iface, reg, busy, &mut action));
        egui::CollapsingHeader::new("Country (regulatory domain)")
            .default_open(true)
            .show(ui, |ui| self.country(ui, reg, busy, &mut action));
        egui::CollapsingHeader::new("MAC address")
            .default_open(true)
            .show(ui, |ui| self.mac(ui, iface, busy, &mut action));
        if iface.supports(IfType::AdHoc) {
            egui::CollapsingHeader::new("Ad-hoc network")
                .default_open(iface.mode == IfType::AdHoc)
                .show(ui, |ui| self.adhoc(ui, iface, busy, &mut action));
        }
        action
    }

    fn status(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        busy: bool,
        direct: bool,
        action: &mut Option<Action>,
    ) {
        egui::Grid::new("card_status")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                if let Some(d) = &iface.driver_info {
                    row(ui, "Driver", format!("{} (kernel {})", d.driver, d.version));
                    let fw = match d.firmware.as_str() {
                        "" | "N/A" => "none needed".to_string(),
                        f => f.to_string(),
                    };
                    row(ui, "Firmware", fw);
                }
                let mut bus = Vec::new();
                if let Some((v, p)) = iface.usb_id {
                    bus.push(format!("USB {v:04x}:{p:04x}"));
                }
                if let Some(name) = &iface.product {
                    bus.push(name.clone());
                }
                if let Some(d) = &iface.driver_info
                    && !d.bus.is_empty()
                {
                    bus.push(format!("port {}", d.bus));
                }
                if !bus.is_empty() {
                    row(ui, "Hardware", bus.join("  ·  "));
                }

                ui.label("Radio");
                ui.horizontal(|ui| match iface.rfkill {
                    None => {
                        ui.label("on (no kill switch)");
                    }
                    Some(rf) if rf.hard => {
                        ui.label(RichText::new("blocked by a hardware switch").color(RED))
                            .on_hover_text(
                                "Flip the physical Wi-Fi switch; software can't undo this.",
                            );
                    }
                    Some(rf) if rf.soft => {
                        ui.label(RichText::new("blocked (rfkill / airplane mode)").color(ORANGE));
                        if ui
                            .add_enabled(!busy, egui::Button::new("Unblock"))
                            .clicked()
                        {
                            *action = Some(Action::UnblockRfkill {
                                iface: iface.name.clone(),
                            });
                        }
                    }
                    Some(_) => {
                        ui.label(RichText::new("on").color(GREEN));
                    }
                });
                ui.end_row();

                let modes = iface.supported_modes_str();
                let mode = if modes.is_empty() {
                    iface.mode.as_str().to_string()
                } else {
                    format!("{}  (supports {modes})", iface.mode.as_str())
                };
                row(ui, "Mode", mode);
                let network = match (&iface.ssid, iface.mode) {
                    (Some(s), IfType::AdHoc) => format!("ad-hoc \"{}\"", privacy::ssid(s)),
                    (Some(s), _) => format!("connected to \"{}\"", privacy::ssid(s)),
                    (None, _) => "not connected".into(),
                };
                row(ui, "Network", network);
                if let Some(f) = iface.freq {
                    let ch = channel_from_freq(f).map_or(String::new(), |c| format!("{c}  "));
                    row(ui, "Channel", format!("{ch}({f} MHz)"));
                }
                row(
                    ui,
                    "Changes",
                    if direct {
                        "apply directly (app has CAP_NET_ADMIN)".into()
                    } else if crate::setup::pkexec_program()
                        .is_ok_and(|p| p.as_os_str() == crate::setup::HELPER_PATH)
                    {
                        "ask for your password (remembered for a few minutes)".into()
                    } else {
                        "ask for your password (pkexec)".to_string()
                    },
                );
            });
    }

    fn tx_power(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        reg: Option<&RegDomain>,
        busy: bool,
        action: &mut Option<Action>,
    ) {
        let current = iface
            .txpower_dbm
            .map_or("unknown".to_string(), |d| format!("{d:.0} dBm"));
        let freq = iface.freq.unwrap_or(2437);
        let limit = reg
            .and_then(|r| rule_for(r, freq))
            .map(|r| r.max_eirp_mbm / 100);
        ui.label(match limit {
            Some(l) => format!("Now {current}  ·  country limit {l} dBm"),
            None => format!("Now {current}"),
        });

        ui.horizontal(|ui| {
            ui.radio_value(&mut self.tx_auto, true, "Automatic");
            ui.radio_value(&mut self.tx_auto, false, "Fixed");
            ui.add_enabled(
                !self.tx_auto,
                egui::Slider::new(&mut self.tx_dbm, 0..=MAX_TXPOWER_DBM).suffix(" dBm"),
            );
        });
        if ui
            .add_enabled(!busy, egui::Button::new("Apply TX power"))
            .clicked()
        {
            *action = Some(Action::SetTxPower {
                iface: iface.name.clone(),
                dbm: (!self.tx_auto).then_some(self.tx_dbm),
            });
        }
        if limit.is_some_and(|l| !self.tx_auto && self.tx_dbm > l) {
            note(ui, "Above the country limit: the kernel will cap it.");
        }
        if iface.is_rtl8187() {
            note(
                ui,
                "The rtl8187 driver sets power from the card's factory calibration and ignores \
                 this limit, so on the AWUS036H it only changes the value the kernel reports.",
            );
        }
    }

    fn country(
        &mut self,
        ui: &mut Ui,
        reg: Option<&RegDomain>,
        busy: bool,
        action: &mut Option<Action>,
    ) {
        match reg {
            Some(r) => {
                let what = if r.alpha2 == "00" {
                    "00 (world: the most restrictive rules)".to_string()
                } else {
                    r.alpha2.clone()
                };
                ui.label(format!("Now {what}"));
                for rule in r.rules.iter().filter(|r| is_wifi_band(r)) {
                    ui.label(RichText::new(describe_rule(rule)).small().weak());
                }
            }
            None => {
                ui.label("Now unknown");
            }
        }

        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.country)
                    .hint_text("e.g. IN")
                    .char_limit(2)
                    .desired_width(64.0),
            );
            if edit.changed() {
                self.country = self.country.to_ascii_uppercase();
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Set country"))
                .clicked()
            {
                match privileged::check_country(&self.country) {
                    Ok(alpha2) => {
                        self.clear_error("country");
                        *action = Some(Action::SetCountry { alpha2 });
                    }
                    Err(e) => self.input_error = Some(("country", e)),
                }
            }
        });
        self.show_error(ui, "country");
        note(
            ui,
            "Use the country you're in: it decides which channels and power are legal. \
             Applies to all Wi-Fi cards and resets at reboot.",
        );
    }

    fn mac(&mut self, ui: &mut Ui, iface: &InterfaceInfo, busy: bool, action: &mut Option<Action>) {
        let tag = if iface.mac_changed() {
            "changed"
        } else {
            "factory"
        };
        ui.label(format!("Now {}  ({tag})", privacy::mac(&iface.mac)));
        if let Some(p) = iface.perm_mac
            && iface.mac_changed()
        {
            ui.label(RichText::new(format!("Factory {}", privacy::mac(&p))).weak());
        }

        ui.horizontal(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Randomize"))
                .clicked()
            {
                let vendor = self
                    .keep_vendor
                    .then(|| iface.perm_mac.unwrap_or(iface.mac))
                    .map(|m| [m[0], m[1], m[2]]);
                match netdev::random_mac(vendor) {
                    Ok(mac) => {
                        *action = Some(Action::SetMac {
                            iface: iface.name.clone(),
                            mac,
                        });
                    }
                    Err(e) => self.input_error = Some(("mac", format!("No randomness: {e}"))),
                }
            }
            ui.checkbox(&mut self.keep_vendor, "keep vendor prefix")
                .on_hover_text(
                    "Keep the first three bytes (the maker's ID), so it still looks like the \
                     same make of card. Otherwise a 'locally administered' address is used.",
                );
        });
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.mac_input)
                    .password(privacy::is_on())
                    .hint_text("02:11:22:33:44:55")
                    .desired_width(172.0)
                    .font(egui::TextStyle::Monospace),
            );
            if ui.add_enabled(!busy, egui::Button::new("Set")).clicked() {
                match netdev::parse_mac(self.mac_input.trim()).filter(netdev::is_valid_unicast) {
                    Some(mac) => {
                        self.clear_error("mac");
                        *action = Some(Action::SetMac {
                            iface: iface.name.clone(),
                            mac,
                        });
                    }
                    None => {
                        self.input_error = Some((
                            "mac",
                            "Enter a unicast address like 02:11:22:33:44:55".into(),
                        ))
                    }
                }
            }
            let restore = ui.add_enabled(
                !busy && iface.mac_changed(),
                egui::Button::new("Restore factory"),
            );
            if restore.clicked()
                && let Some(mac) = iface.perm_mac
            {
                *action = Some(Action::SetMac {
                    iface: iface.name.clone(),
                    mac,
                });
            }
        });
        self.show_error(ui, "mac");
        note(
            ui,
            "The card is briefly taken down to change it. Not saved: replugging or rebooting \
             restores the factory address, and NetworkManager may set its own when connecting.",
        );
    }

    fn adhoc(
        &mut self,
        ui: &mut Ui,
        iface: &InterfaceInfo,
        busy: bool,
        action: &mut Option<Action>,
    ) {
        if iface.mode != IfType::AdHoc {
            ui.label(
                "Switch the mode to Ad-hoc in the top bar to create or join an ad-hoc network.",
            );
            return;
        }
        match &iface.ssid {
            Some(s) => {
                ui.label(RichText::new(format!("Joined \"{}\"", privacy::ssid(s))).color(GREEN));
            }
            None => {
                ui.label("Not in an ad-hoc network yet.");
            }
        }
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(&mut self.ibss_ssid).desired_width(140.0));
        });
        ui.horizontal(|ui| {
            ui.label("Channel");
            egui::ComboBox::from_id_salt("ibss_channel")
                .selected_text(self.ibss_channel.to_string())
                .width(50.0)
                .show_ui(ui, |ui| {
                    for ch in 1..=13 {
                        ui.selectable_value(&mut self.ibss_channel, ch, ch.to_string());
                    }
                });
            if ui
                .add_enabled(!busy, egui::Button::new("Join / create"))
                .clicked()
            {
                match privileged::check_ssid(&self.ibss_ssid) {
                    Ok(ssid) => {
                        self.clear_error("ibss");
                        *action = Some(Action::JoinIbss {
                            iface: iface.name.clone(),
                            ssid,
                            freq: 2407 + 5 * self.ibss_channel,
                        });
                    }
                    Err(e) => self.input_error = Some(("ibss", e)),
                }
            }
            if ui
                .add_enabled(!busy && iface.ssid.is_some(), egui::Button::new("Leave"))
                .clicked()
            {
                *action = Some(Action::LeaveIbss {
                    iface: iface.name.clone(),
                });
            }
        });
        self.show_error(ui, "ibss");
        note(
            ui,
            &format!(
                "Open network, no encryption. Other devices join with the same name and channel. \
                 Give each an IP address yourself, e.g. `sudo ip addr add 10.42.0.1/24 dev {}`.",
                iface.name
            ),
        );
    }

    fn show_error(&self, ui: &mut Ui, section: &str) {
        if let Some((s, msg)) = &self.input_error
            && *s == section
        {
            ui.label(RichText::new(msg).color(ui.visuals().error_fg_color));
        }
    }

    fn clear_error(&mut self, section: &str) {
        if self
            .input_error
            .as_ref()
            .is_some_and(|(s, _)| *s == section)
        {
            self.input_error = None;
        }
    }
}

fn row(ui: &mut Ui, key: &str, value: String) {
    ui.label(key);
    ui.label(value);
    ui.end_row();
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().weak());
}

/// The rule covering a frequency (MHz).
fn rule_for(reg: &RegDomain, freq_mhz: u32) -> Option<&RegRule> {
    let khz = freq_mhz * 1000;
    reg.rules
        .iter()
        .find(|r| r.start_khz <= khz && khz <= r.end_khz)
}

/// Only 2.4 / 5 / 6 GHz rules matter for this app.
fn is_wifi_band(rule: &RegRule) -> bool {
    rule.start_khz >= 2_400_000 && rule.end_khz <= 7_125_000
}

fn describe_rule(rule: &RegRule) -> String {
    let mut s = format!(
        "{}–{} MHz: up to {} dBm, {} MHz wide",
        rule.start_khz / 1000,
        rule.end_khz / 1000,
        rule.max_eirp_mbm / 100,
        rule.max_bw_khz / 1000
    );
    if rule.flags & RRF_NO_IR != 0 {
        s.push_str(", passive only");
    }
    if rule.flags & RRF_DFS != 0 {
        s.push_str(", DFS (radar check)");
    }
    if rule.flags & RRF_NO_OFDM != 0 {
        s.push_str(", 802.11b only");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(start: u32, end: u32, flags: u32) -> RegRule {
        RegRule {
            start_khz: start * 1000,
            end_khz: end * 1000,
            max_bw_khz: 20_000,
            max_eirp_mbm: 2000,
            flags,
        }
    }

    #[test]
    fn finds_the_rule_for_a_channel() {
        let reg = RegDomain {
            alpha2: "00".into(),
            rules: vec![
                rule(2402, 2472, 0),
                rule(2474, 2494, RRF_NO_OFDM | RRF_NO_IR),
            ],
        };
        assert_eq!(rule_for(&reg, 2437).map(|r| r.start_khz), Some(2_402_000));
        assert_eq!(
            rule_for(&reg, 2484).map(|r| r.flags & RRF_NO_OFDM),
            Some(RRF_NO_OFDM)
        );
        assert!(rule_for(&reg, 5180).is_none());
    }

    #[test]
    fn describes_rules_in_plain_words() {
        let r = rule(2474, 2494, RRF_NO_OFDM | RRF_NO_IR);
        assert_eq!(
            describe_rule(&r),
            "2474–2494 MHz: up to 20 dBm, 20 MHz wide, passive only, 802.11b only"
        );
        assert!(!is_wifi_band(&rule(755, 928, 0)));
        assert!(!is_wifi_band(&rule(57240, 63720, 0)));
        assert!(is_wifi_band(&rule(5170, 5250, 0)));
    }
}

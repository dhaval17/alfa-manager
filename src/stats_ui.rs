//! The "Stats" view: totals and breakdowns for the networks around now, this
//! session, or all time.

use eframe::egui::{self, Align2, Color32, FontId, RichText, Sense, Ui, pos2, vec2};

use crate::stats::{self, Facts, Stats};

const ACCENT: Color32 = Color32::from_rgb(0x6f, 0xa8, 0xdc);

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    Now,
    Session,
    AllTime,
}

pub struct StatsView {
    pub scope: Scope,
}

impl Default for StatsView {
    fn default() -> Self {
        Self { scope: Scope::Now }
    }
}

impl StatsView {
    /// `facts` is for the selected scope (the caller builds it on demand).
    pub fn ui(&mut self, ui: &mut Ui, facts: &[Facts], counts: [usize; 3]) {
        ui.horizontal(|ui| {
            for (scope, label, n) in [
                (Scope::Now, "Around now", counts[0]),
                (Scope::Session, "This session", counts[1]),
                (Scope::AllTime, "All time", counts[2]),
            ] {
                ui.selectable_value(&mut self.scope, scope, format!("{label} ({n})"));
            }
        });
        ui.add_space(6.0);
        let s = stats::compute(facts);
        if s.bssids == 0 {
            ui.label(RichText::new("No networks in this view yet.").weak());
            return;
        }
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                tiles(ui, &s);
                ui.add_space(10.0);
                ui.columns(2, |cols| {
                    section(&mut cols[0], "Security", &s.security, s.bssids);
                    section(&mut cols[0], "Wi-Fi generation", &s.generation, s.bssids);
                    section(&mut cols[0], "Band", &s.bands, s.bssids);
                    section(&mut cols[1], "Signal (best seen)", &s.signal, s.bssids);
                    section(&mut cols[1], "Top makers", &s.vendors, s.bssids);
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Networks per 2.4 GHz channel").strong());
                channel_bars(ui, &s.channels_24);
                if !s.channels_high.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Networks per 5/6 GHz channel").strong());
                    channel_bars(ui, &s.channels_high);
                }
            });
    }
}

fn tiles(ui: &mut Ui, s: &Stats) {
    ui.horizontal_wrapped(|ui| {
        for (n, label, tip) in [
            (s.bssids, "access points", "Distinct BSSIDs (radios)"),
            (
                s.names,
                "network names",
                "Distinct SSIDs; one name often has several access points",
            ),
            (
                s.hidden,
                "hidden",
                "Networks that don't broadcast their name",
            ),
            (s.open, "open", "No encryption at all"),
            (s.wps, "with WPS", "Wi-Fi Protected Setup enabled"),
        ] {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .corner_radius(6.0)
                .inner_margin(egui::Margin::symmetric(14, 8))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(n.to_string()).size(26.0).strong());
                        ui.label(RichText::new(label).weak());
                    });
                })
                .response
                .on_hover_text(tip);
        }
    });
}

/// A titled list of label / bar / count rows.
fn section(ui: &mut Ui, title: &str, rows: &[(String, usize)], total: usize) {
    ui.label(RichText::new(title).strong());
    let max = rows.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1);
    egui::Grid::new(("stats", title))
        .num_columns(3)
        .spacing([8.0, 3.0])
        .show(ui, |ui| {
            for (label, n) in rows {
                ui.label(label);
                let width = 140.0;
                let (rect, _) = ui.allocate_exact_size(vec2(width, 12.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);
                let mut bar = rect;
                bar.set_width(width * *n as f32 / max as f32);
                ui.painter().rect_filled(bar, 2.0, ACCENT);
                let pct = 100.0 * *n as f32 / total.max(1) as f32;
                ui.label(RichText::new(format!("{n}  ({pct:.0}%)")).weak());
                ui.end_row();
            }
        });
    ui.add_space(8.0);
}

fn channel_bars(ui: &mut Ui, rows: &[(u32, usize)]) {
    let max = rows.iter().map(|(_, n)| *n).max().unwrap_or(0).max(1);
    let slot = 40.0;
    // Room above the tallest bar for its count, and below for the channel.
    let (rect, _) = ui.allocate_exact_size(vec2(slot * rows.len() as f32, 100.0), Sense::hover());
    let painter = ui.painter_at(rect);
    for (i, (ch, n)) in rows.iter().enumerate() {
        let x0 = rect.left() + i as f32 * slot + 4.0;
        let base = rect.top() + 78.0;
        let h = 58.0 * *n as f32 / max as f32;
        painter.rect_filled(
            egui::Rect::from_min_max(pos2(x0, base - h), pos2(x0 + slot - 8.0, base)),
            2.0,
            ACCENT,
        );
        if *n > 0 {
            painter.text(
                pos2(x0 + (slot - 8.0) / 2.0, base - h - 2.0),
                Align2::CENTER_BOTTOM,
                n.to_string(),
                FontId::proportional(10.0),
                ui.visuals().text_color(),
            );
        }
        painter.text(
            pos2(x0 + (slot - 8.0) / 2.0, base + 4.0),
            Align2::CENTER_TOP,
            ch.to_string(),
            FontId::proportional(11.0),
            ui.visuals().weak_text_color(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_every_scope() {
        let facts: Vec<Facts> = (0..20u8)
            .map(|i| Facts {
                bssid: [0x02, 0, 0, 0, 0, i],
                ssid: (i % 4 != 0).then(|| format!("net{}", i % 7)),
                security: if i % 5 == 0 {
                    "Open".into()
                } else {
                    "WPA2".into()
                },
                generation: Some(4 + i % 3),
                freq: if i % 6 == 0 {
                    5180
                } else {
                    2412 + 5 * u32::from(i % 13)
                },
                dbm: Some(-40.0 - f32::from(i) * 3.0),
                wps: i % 2 == 0,
            })
            .collect();
        let ctx = egui::Context::default();
        let mut view = StatsView::default();
        for scope in [Scope::Now, Scope::Session, Scope::AllTime] {
            view.scope = scope;
            let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &facts, [20, 20, 20]));
        }
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &[], [0, 0, 0]));
    }
}

//! The access-point detail panel: everything the AP advertises, its signal
//! over the session, "Find this AP" with an optional beeper, and watching.

use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, RichText, Sense, Stroke, Ui, pos2, vec2};

use crate::alerts::Alerts;
use crate::analysis::{TwinFlag, TwinLevel};
use crate::ap::{AccessPoint, quality_from_dbm, signal_label};
use crate::ap_details;
use crate::history::Entry;
use crate::oui;
use crate::privacy;

const GREEN: Color32 = Color32::from_rgb(0x3c, 0xb3, 0x71);
const ORANGE: Color32 = Color32::from_rgb(0xe8, 0x9a, 0x2c);
const RED: Color32 = Color32::from_rgb(0xd9, 0x4c, 0x4c);
const BEEP_SOUND: &str = "/usr/share/sounds/freedesktop/stereo/audio-volume-change.oga";

pub enum DetailsAction {
    Close,
    /// Start (`Some(freq)`) or stop finding.
    Find(Option<u32>),
}

pub struct DetailsView {
    pub finding: bool,
    beeps: bool,
    last_beep: Option<Instant>,
    threshold: i32,
}

impl Default for DetailsView {
    fn default() -> Self {
        Self {
            finding: false,
            beeps: false,
            last_beep: None,
            threshold: -75,
        }
    }
}

impl DetailsView {
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        ap: &AccessPoint,
        in_range: bool,
        entry: Option<&Entry>,
        twin: Option<&TwinFlag>,
        alerts: &mut Alerts,
    ) -> Vec<DetailsAction> {
        let mut actions = Vec::new();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading(privacy::ssid_opt(ap.ssid.as_deref()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("✕").on_hover_text("Close").clicked() {
                    actions.push(DetailsAction::Close);
                }
            });
        });
        let maker = oui::vendor(&ap.bssid).map(oui::short).unwrap_or_default();
        ui.label(
            RichText::new(format!("{}  {maker}", privacy::mac(&ap.bssid)))
                .monospace()
                .weak(),
        );
        if !in_range {
            ui.label(RichText::new("Out of range: showing what it advertised last").color(ORANGE));
        }

        if let Some(t) = twin {
            let (color, head) = match t.level {
                TwinLevel::Warn => (RED, "Possible evil twin"),
                TwinLevel::Note => (ORANGE, "Same name, different maker"),
            };
            egui::Frame::new()
                .stroke(Stroke::new(1.0, color))
                .corner_radius(4.0)
                .inner_margin(6.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(head).color(color).strong());
                    ui.label(privacy::scrub(&t.reason));
                });
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let find = ui
                .add_enabled(
                    in_range,
                    egui::Button::selectable(self.finding, "Find this AP"),
                )
                .on_hover_text("Big live signal meter; scans this AP's channel every 2 s");
            if find.clicked() {
                self.finding = !self.finding;
                actions.push(DetailsAction::Find(self.finding.then_some(ap.freq)));
            }
            let mut watched = alerts.is_watched(&ap.bssid);
            if ui
                .checkbox(&mut watched, "Watch")
                .on_hover_text("Alert when it goes out of range, comes back, or gets weak")
                .changed()
            {
                if watched {
                    alerts.watch(ap);
                } else {
                    alerts.unwatch(&ap.bssid);
                }
            }
            if let Some(w) = alerts.watched.get_mut(&ap.bssid) {
                let mut on = w.min_dbm.is_some();
                if ui.checkbox(&mut on, "alert below").changed() {
                    w.min_dbm = on.then_some(self.threshold);
                }
                if ui
                    .add(
                        egui::DragValue::new(&mut self.threshold)
                            .range(-95..=-30)
                            .suffix(" dBm"),
                    )
                    .changed()
                    && w.min_dbm.is_some()
                {
                    w.min_dbm = Some(self.threshold);
                }
            }
        });
        if self.finding && !in_range {
            self.finding = false;
            actions.push(DetailsAction::Find(None));
        }

        if self.finding {
            self.finder(ui, ap, entry);
        }

        ui.add_space(6.0);
        ui.label(RichText::new("Signal this session").strong());
        signal_chart(ui, entry, if self.finding { 150.0 } else { 110.0 });

        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, section) in ap_details::describe(ap).into_iter().enumerate() {
                    egui::CollapsingHeader::new(section.title)
                        .id_salt(("ap_section", i))
                        .default_open(i < 3)
                        .show(ui, |ui| {
                            egui::Grid::new(("ap_grid", i))
                                .num_columns(2)
                                .spacing([10.0, 3.0])
                                .striped(true)
                                .show(ui, |ui| {
                                    for (k, v) in &section.rows {
                                        ui.label(RichText::new(k).weak());
                                        ui.add(egui::Label::new(privacy::scrub(v)).wrap());
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
        actions
    }

    fn finder(&mut self, ui: &mut Ui, ap: &AccessPoint, entry: Option<&Entry>) {
        let Some(dbm) = ap.signal_dbm else { return };
        let q = quality_from_dbm(dbm);
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{dbm:.0}")).size(46.0).strong());
                    ui.vertical(|ui| {
                        ui.label(RichText::new("dBm").size(16.0));
                        ui.label(
                            RichText::new(signal_label(dbm))
                                .size(16.0)
                                .color(meter_color(q)),
                        );
                    });
                    ui.add_space(12.0);
                    if let Some(delta) = trend(entry) {
                        let (arrow, color, words) = match delta {
                            d if d >= 3.0 => ("▲", GREEN, "getting closer"),
                            d if d <= -3.0 => ("▼", RED, "getting further"),
                            _ => ("■", ui.visuals().weak_text_color(), "steady"),
                        };
                        ui.label(
                            RichText::new(format!("{arrow} {delta:+.0} dB"))
                                .size(20.0)
                                .color(color),
                        );
                        ui.label(RichText::new(words).color(color));
                    }
                });
                let w = ui.available_width();
                let (rect, _) = ui.allocate_exact_size(vec2(w, 18.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, 4.0, ui.visuals().widgets.inactive.bg_fill);
                let mut fill = rect;
                fill.set_width(rect.width() * f32::from(q) / 100.0);
                ui.painter().rect_filled(fill, 4.0, meter_color(q));

                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.beeps, "Beep")
                        .on_hover_text("Faster beeps = stronger signal");
                    ui.label(
                        RichText::new(
                            "Updates every ~2 s. The AWUS036H's antenna hears all around, so walk \
                             and watch the number rather than turning on the spot.",
                        )
                        .small()
                        .weak(),
                    );
                });
            });

        if self.beeps {
            // 1.5 s between beeps at 0 %, down to 0.2 s at 100 %.
            let gap = Duration::from_millis(1500 - 13 * u64::from(q));
            if self.last_beep.is_none_or(|t| t.elapsed() >= gap) {
                self.last_beep = Some(Instant::now());
                beep();
            }
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
    }
}

fn meter_color(q: u8) -> Color32 {
    match q {
        75.. => GREEN,
        50.. => Color32::from_rgb(0x9a, 0xc4, 0x3a),
        30.. => ORANGE,
        _ => RED,
    }
}

/// Change in dBm between the latest reading and one ~6 s earlier.
fn trend(entry: Option<&Entry>) -> Option<f32> {
    let e = entry?;
    let last = e.samples.back()?;
    let before = e
        .samples
        .iter()
        .rev()
        .find(|s| last.at.duration_since(s.at) >= Duration::from_secs(5))?;
    Some(last.dbm - before.dbm)
}

/// Play a short click without blocking (and without leaving zombies).
fn beep() {
    let _ = thread::Builder::new().name("beep".into()).spawn(|| {
        if !Path::new(BEEP_SOUND).exists() {
            return;
        }
        let played = Command::new("canberra-gtk-play")
            .args(["-f", BEEP_SOUND])
            .status()
            .is_ok_and(|s| s.success());
        if !played {
            let _ = Command::new("pw-play").arg(BEEP_SOUND).status();
        }
    });
}

/// dBm over the whole session, oldest left, newest right.
fn signal_chart(ui: &mut Ui, entry: Option<&Entry>, height: f32) {
    let width = ui.available_width().max(200.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let plot = egui::Rect::from_min_max(rect.min + vec2(34.0, 4.0), rect.max - vec2(4.0, 16.0));
    let painter = ui.painter_at(rect);
    let weak = ui.visuals().weak_text_color();
    let grid = ui.visuals().widgets.noninteractive.bg_stroke.color;
    painter.rect_filled(plot, 2.0, ui.visuals().extreme_bg_color);
    let y = |d: f32| plot.bottom() - plot.height() * ((d + 100.0) / 80.0).clamp(0.0, 1.0);
    for d in [-30.0, -50.0, -70.0, -90.0] {
        painter.line_segment(
            [pos2(plot.left(), y(d)), pos2(plot.right(), y(d))],
            Stroke::new(0.5, grid),
        );
        painter.text(
            pos2(plot.left() - 3.0, y(d)),
            Align2::RIGHT_CENTER,
            format!("{d:.0}"),
            FontId::proportional(9.0),
            weak,
        );
    }
    let Some(e) = entry.filter(|e| !e.samples.is_empty()) else {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "no readings yet",
            FontId::proportional(11.0),
            weak,
        );
        return;
    };
    let t0 = e.samples.front().map(|s| s.at).unwrap_or_else(Instant::now);
    let span = Instant::now()
        .saturating_duration_since(t0)
        .as_secs_f32()
        .max(10.0);
    let x = |t: Instant| {
        plot.left() + plot.width() * (t.saturating_duration_since(t0).as_secs_f32() / span)
    };
    let color = Color32::from_rgb(0x6f, 0xa8, 0xdc);
    let mut run: Vec<egui::Pos2> = Vec::new();
    let flush = |run: &mut Vec<egui::Pos2>| {
        if run.len() == 1 {
            painter.circle_filled(run[0], 2.0, color);
        } else if run.len() > 1 {
            painter.add(egui::Shape::line(
                std::mem::take(run),
                Stroke::new(1.8, color),
            ));
        }
        run.clear();
    };
    for s in &e.samples {
        if s.new_run {
            flush(&mut run);
        }
        run.push(pos2(x(s.at), y(s.dbm)));
    }
    flush(&mut run);
    let mins = span / 60.0;
    painter.text(
        pos2(plot.left(), plot.bottom() + 2.0),
        Align2::LEFT_TOP,
        if mins >= 1.0 {
            format!("{mins:.0} min ago")
        } else {
            format!("{span:.0} s ago")
        },
        FontId::proportional(9.0),
        weak,
    );
    painter.text(
        pos2(plot.right(), plot.bottom() + 2.0),
        Align2::RIGHT_TOP,
        "now",
        FontId::proportional(9.0),
        weak,
    );
    if let (Some(best), Some(avg), Some(worst)) = (e.best_dbm, e.avg_dbm(), e.worst_dbm()) {
        resp.on_hover_text(format!(
            "{} readings · best {best:.0} · avg {avg:.0} · worst {worst:.0} dBm",
            e.samples.len()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::History;
    use crate::nl80211::RawBss;
    use crate::scanner::Snapshot;

    fn ap(dbm: i32) -> AccessPoint {
        AccessPoint::from_raw(&RawBss {
            bssid: [0x02, 0, 0, 0, 0, 1],
            freq: 2437,
            ies: vec![0, 4, b'h', b'o', b'm', b'e', 7, 3, b'A', b'A', b' '],
            signal_mbm: Some(dbm * 100),
            seen_ms_ago: Some(0),
            ..Default::default()
        })
    }

    #[test]
    fn draws_in_every_state() {
        let t0 = Instant::now();
        let mut history = History::default();
        for (i, d) in [-70, -65, -60, -55].iter().enumerate() {
            history.record(&Snapshot {
                selected: Some("wlan0".into()),
                refreshed: Some(t0 + Duration::from_secs(3 * i as u64)),
                aps: vec![ap(*d)],
                ..Default::default()
            });
        }
        let entry = history.entry("wlan0", &[0x02, 0, 0, 0, 0, 1]);
        assert_eq!(entry.map(|e| e.samples.len()), Some(4));
        assert_eq!(
            trend(entry),
            Some(10.0),
            "-55 now vs -65 from the newest reading at least 5 s older (6 s)"
        );

        let twin = TwinFlag {
            level: TwinLevel::Warn,
            reason: "test".into(),
        };
        let mut alerts = Alerts::default();
        alerts.watch(&ap(-55));
        alerts
            .watched
            .values_mut()
            .for_each(|w| w.min_dbm = Some(-75));
        let ctx = egui::Context::default();
        let mut view = DetailsView::default();
        for (finding, in_range, with_entry, with_twin) in [
            (false, true, true, false),
            (true, true, true, true),
            (true, true, false, false),
            (false, false, false, true),
        ] {
            view.finding = finding;
            let _ = ctx.run_ui(Default::default(), |ui| {
                view.ui(
                    ui,
                    &ap(-55),
                    in_range,
                    if with_entry { entry } else { None },
                    with_twin.then_some(&twin),
                    &mut alerts,
                );
            });
        }
        assert!(!view.finding, "finding stops when the AP is out of range");
    }
}

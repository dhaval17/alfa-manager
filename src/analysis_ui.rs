//! The "Channels" view: who occupies which frequencies, and the quietest
//! channel to put your own network on.

use eframe::egui::{
    self, Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};

use crate::analysis::{self, ChannelScore};
use crate::ap::{AccessPoint, channel_from_freq};
use crate::device::InterfaceInfo;
use crate::privacy;

const DBM_TOP: f32 = -20.0;
const DBM_BOTTOM: f32 = -100.0;

#[derive(Default)]
pub struct ChannelsView {
    /// Leave the selected network (and others with its name) out of the advice.
    pub ignore_selected: bool,
}

impl ChannelsView {
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        aps: &[AccessPoint],
        iface: &InterfaceInfo,
        selected: Option<&AccessPoint>,
    ) {
        let band = |lo: u32, hi: u32| -> Vec<&AccessPoint> {
            aps.iter().filter(|a| (lo..hi).contains(&a.freq)).collect()
        };
        let g24 = band(2400, 2500);
        let g5 = band(4900, 5900);
        let sel = selected.map(|a| a.bssid);

        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.add_space(4.0);
            ui.heading("2.4 GHz");
            chart(ui, &g24, 2400, 2495, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], sel);
            ui.add_space(8.0);

            if let Some(own) = selected.and_then(|a| a.ssid.clone()) {
                ui.checkbox(
                    &mut self.ignore_selected,
                    format!(
                        "Advise for my network \"{}\" (leave it out of the count)",
                        privacy::ssid(&own)
                    ),
                );
            } else {
                ui.label(
                    RichText::new("Tip: select your own network in the Networks tab to leave it out of the advice.")
                        .small()
                        .weak(),
                );
            }
            let own_name = self
                .ignore_selected
                .then(|| selected.and_then(|a| a.ssid.clone()))
                .flatten();

            let allowed = |f: u32| {
                iface.channels.is_empty()
                    || iface.channels.iter().any(|c| c.freq == f && !c.disabled && !c.no_ir)
            };
            let cand24: Vec<u32> = [2412, 2437, 2462].into_iter().filter(|f| allowed(*f)).collect();
            let scores = analysis::score_channels(&without(&g24, &own_name), &cand24);
            advice(ui, "2.4 GHz: best of the non-overlapping channels 1, 6 and 11", &scores, 1);

            let cand5: Vec<u32> = iface
                .channels
                .iter()
                .filter(|c| (5000..5900).contains(&c.freq) && !c.disabled && !c.no_ir)
                .map(|c| c.freq)
                .collect();
            if !g5.is_empty() || !cand5.is_empty() {
                ui.add_space(12.0);
                ui.heading("5 GHz");
                if g5.is_empty() {
                    ui.label(RichText::new("No 5 GHz networks heard by this card.").weak());
                } else {
                    let ticks: Vec<u32> = (36..=177).step_by(4).collect();
                    chart(ui, &g5, 5150, 5895, &ticks, sel);
                }
                if !cand5.is_empty() {
                    let scores = analysis::score_channels(&without(&g5, &own_name), &cand5);
                    advice(ui, "5 GHz: least crowded channels this card may transmit on", &scores, 3);
                }
            } else if iface.is_rtl8187() {
                ui.add_space(8.0);
                ui.label(RichText::new("The AWUS036H is 2.4 GHz only.").weak());
            }
        });
    }
}

/// The list minus networks called `name` (the user's own).
fn without<'a>(list: &[&'a AccessPoint], name: &Option<String>) -> Vec<&'a AccessPoint> {
    list.iter()
        .copied()
        .filter(|a| name.is_none() || &a.ssid != name)
        .collect()
}

/// Stable per-network colour.
fn color_for(bssid: &[u8; 6]) -> Color32 {
    let h = bssid.iter().fold(2166136261u32, |h, b| {
        (h ^ u32::from(*b)).wrapping_mul(16777619)
    });
    egui::ecolor::Hsva::new((h % 360) as f32 / 360.0, 0.65, 0.9, 1.0).into()
}

fn chart(
    ui: &mut Ui,
    aps: &[&AccessPoint],
    f_lo: u32,
    f_hi: u32,
    ticks: &[u32],
    selected: Option<[u8; 6]>,
) {
    let width = ui.available_width().max(300.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 240.0), Sense::hover());
    let plot = Rect::from_min_max(rect.min + vec2(44.0, 8.0), rect.max - vec2(8.0, 22.0));
    let painter = ui.painter_at(rect);
    let weak = ui.visuals().weak_text_color();
    let grid = ui.visuals().widgets.noninteractive.bg_stroke.color;
    painter.rect_filled(plot, 2.0, ui.visuals().extreme_bg_color);

    let x = |f: f32| plot.left() + plot.width() * (f - f_lo as f32) / (f_hi - f_lo) as f32;
    let y = |dbm: f32| {
        let t = ((dbm - DBM_BOTTOM) / (DBM_TOP - DBM_BOTTOM)).clamp(0.0, 1.0);
        plot.bottom() - plot.height() * t
    };

    for d in [-30.0, -50.0, -70.0, -90.0] {
        painter.line_segment(
            [pos2(plot.left(), y(d)), pos2(plot.right(), y(d))],
            Stroke::new(0.5, grid),
        );
        painter.text(
            pos2(plot.left() - 4.0, y(d)),
            Align2::RIGHT_CENTER,
            format!("{d:.0}"),
            FontId::proportional(10.0),
            weak,
        );
    }
    painter.text(
        pos2(rect.left() + 2.0, plot.top()),
        Align2::LEFT_TOP,
        "dBm",
        FontId::proportional(10.0),
        weak,
    );
    for &ch in ticks {
        let f = if f_lo < 3000 {
            if ch == 14 { 2484 } else { 2407 + 5 * ch }
        } else {
            5000 + 5 * ch
        };
        if !(f_lo..=f_hi).contains(&f) {
            continue;
        }
        painter.line_segment(
            [
                pos2(x(f as f32), plot.bottom()),
                pos2(x(f as f32), plot.bottom() + 4.0),
            ],
            Stroke::new(1.0, weak),
        );
        painter.text(
            pos2(x(f as f32), plot.bottom() + 6.0),
            Align2::CENTER_TOP,
            ch.to_string(),
            FontId::proportional(10.0),
            weak,
        );
    }

    // Draw weakest first so strong networks stay on top; selected last.
    let mut order: Vec<&&AccessPoint> = aps.iter().collect();
    order.sort_by(|a, b| {
        let key = |ap: &AccessPoint| {
            (
                Some(ap.bssid) == selected,
                ap.signal_dbm.unwrap_or(DBM_BOTTOM),
            )
        };
        let (ka, kb) = (key(a), key(b));
        ka.0.cmp(&kb.0).then(ka.1.total_cmp(&kb.1))
    });
    // Names are placed after the curves, most important first, so they
    // never pile up on each other: (anchor, name, colour, selected, dBm).
    let mut labels: Vec<(Pos2, String, Color32, bool, f32)> = Vec::new();
    for ap in order {
        let Some(dbm) = ap.signal_dbm else { continue };
        let (lo, hi) = (ap.span_mhz.0 as f32, ap.span_mhz.1 as f32);
        let (mid, half) = ((lo + hi) / 2.0, (hi - lo) / 2.0);
        let is_sel = Some(ap.bssid) == selected;
        let color = color_for(&ap.bssid);
        let mut pts: Vec<Pos2> = (0..=24)
            .map(|i| {
                let f = lo + (hi - lo) * i as f32 / 24.0;
                let shape = 1.0 - ((f - mid) / half).powi(2);
                pos2(x(f), y(DBM_BOTTOM + (dbm - DBM_BOTTOM) * shape))
            })
            .collect();
        pts.push(pos2(x(hi), plot.bottom()));
        pts.push(pos2(x(lo), plot.bottom()));
        let fill = color.gamma_multiply(if is_sel { 0.35 } else { 0.12 });
        let stroke = Stroke::new(if is_sel { 2.5 } else { 1.2 }, color);
        painter.add(egui::Shape::convex_polygon(pts, fill, stroke));
        // Hidden networks stay unlabelled (they'd pile up as "<hidden>");
        // hovering still lists them.
        if ap.ssid.is_none() && !is_sel {
            continue;
        }
        labels.push((
            pos2(x(mid), y(dbm) - 3.0),
            privacy::ssid_opt(ap.ssid.as_deref()),
            color,
            is_sel,
            dbm,
        ));
    }
    labels.sort_by(|a, b| b.3.cmp(&a.3).then(b.4.total_cmp(&a.4)));
    let backing = ui.visuals().extreme_bg_color.gamma_multiply(0.85);
    let mut placed: Vec<Rect> = Vec::new();
    for (anchor, name, color, is_sel, _) in labels {
        let font = FontId::proportional(if is_sel { 13.0 } else { 11.5 });
        let galley = painter.layout_no_wrap(name, font, color);
        let size = galley.size();
        let at = |dy: f32| {
            Rect::from_min_size(pos2(anchor.x - size.x / 2.0, anchor.y - size.y - dy), size)
                .expand2(vec2(3.0, 1.0))
        };
        let free = |r: &Rect| r.top() >= plot.top() && !placed.iter().any(|p| p.intersects(*r));
        // Its own spot, or one line up; otherwise leave it to the hover list.
        let Some(r) = [at(0.0), at(size.y + 3.0)]
            .into_iter()
            .find(|r| free(r))
            .or(is_sel.then(|| at(0.0)))
        else {
            continue;
        };
        painter.rect_filled(r, 3.0, backing);
        painter.galley(r.min + vec2(3.0, 1.0), galley, color);
        placed.push(r);
    }

    if let Some(p) = resp.hover_pos()
        && plot.contains(p)
    {
        let f = f_lo as f32 + (p.x - plot.left()) / plot.width() * (f_hi - f_lo) as f32;
        let mut here: Vec<&&AccessPoint> = aps
            .iter()
            .filter(|a| (a.span_mhz.0 as f32..=a.span_mhz.1 as f32).contains(&f))
            .collect();
        here.sort_by(|a, b| {
            b.signal_dbm
                .unwrap_or(-200.0)
                .total_cmp(&a.signal_dbm.unwrap_or(-200.0))
        });
        let ch = channel_from_freq(f.round() as u32)
            .map_or(String::new(), |c| format!(" (channel {c})"));
        resp.on_hover_ui(|ui| {
            ui.label(RichText::new(format!("{f:.0} MHz{ch}")).strong());
            if here.is_empty() {
                ui.label("free");
            }
            for a in here.iter().take(12) {
                ui.label(format!(
                    "{}  {}  ch {}  {} MHz wide",
                    a.signal_dbm.map_or("?".into(), |d| format!("{d:.0} dBm")),
                    privacy::ssid_opt(a.ssid.as_deref()),
                    a.channel.unwrap_or(0),
                    a.width_mhz
                ));
            }
        });
    }
}

fn advice(ui: &mut Ui, title: &str, scores: &[ChannelScore], show_best: usize) {
    ui.label(RichText::new(title).strong());
    if scores.is_empty() {
        ui.label(RichText::new("No channels this card may transmit on here.").weak());
        return;
    }
    let mut ranked: Vec<&ChannelScore> = scores.iter().collect();
    ranked.sort_by(|a, b| a.score.total_cmp(&b.score));
    let best: Vec<String> = ranked
        .iter()
        .take(show_best)
        .map(|s| s.channel.to_string())
        .collect();
    ui.label(
        RichText::new(format!("Recommended: channel {}", best.join(", ")))
            .color(Color32::from_rgb(0x3c, 0xb3, 0x71))
            .size(15.0),
    );
    if show_best > 1 {
        ranked.truncate(12);
    }
    TableBuilder::new(ui)
        .id_salt(title)
        .striped(true)
        .vscroll(false)
        .column(Column::exact(70.0))
        .column(Column::exact(120.0))
        .column(Column::exact(120.0))
        .column(Column::exact(110.0))
        .column(Column::remainder().at_least(80.0))
        .header(20.0, |mut h| {
            for t in [
                "Channel",
                "Same channel",
                "Overlapping",
                "Strongest",
                "Crowding",
            ] {
                h.col(|ui| {
                    ui.label(crate::theme::strong(t));
                });
            }
        })
        .body(|body| {
            body.rows(20.0, ranked.len(), |mut row| {
                let s = ranked[row.index()];
                row.col(|ui| {
                    ui.label(s.channel.to_string());
                });
                row.col(|ui| {
                    ui.label(s.same.to_string());
                });
                row.col(|ui| {
                    ui.label(s.overlapping.to_string());
                });
                row.col(|ui| {
                    ui.label(
                        s.strongest_dbm
                            .map_or("-".into(), |d| format!("{d:.0} dBm")),
                    );
                });
                row.col(|ui| {
                    ui.label(format!("{:.2}", s.score)).on_hover_text(
                        "Overlap with neighbouring networks, weighted by their signal. Partial \
                         overlap counts 1.5x: it interferes, while networks on the very same \
                         channel take turns.",
                    );
                });
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl80211::{ChannelInfo, IfType, Interface, RawBss};

    #[test]
    fn draws_both_bands() {
        let mk = |last: u8, freq: u32, dbm: i32, ssid: &[u8], ht: Option<u8>| {
            let mut ies = vec![0, ssid.len() as u8];
            ies.extend_from_slice(ssid);
            if let Some(off) = ht {
                ies.extend_from_slice(&[61, 5, 6, 0x04 | off, 0, 0, 0]);
            }
            AccessPoint::from_raw(&RawBss {
                bssid: [0x02, 0, 0, 0, 0, last],
                freq,
                ies,
                signal_mbm: Some(dbm * 100),
                ..Default::default()
            })
        };
        let aps = vec![
            mk(1, 2412, -40, b"one", None),
            mk(2, 2437, -60, b"", Some(1)),
            mk(3, 2484, -90, b"far", None),
            mk(4, 5180, -50, b"five", None),
        ];
        let mut iface = InterfaceInfo::from_nl(&Interface {
            ifindex: 1,
            name: "wlan0".into(),
            wiphy: 0,
            iftype: IfType::Station,
            mac: [0; 6],
            freq: None,
            txpower_mbm: None,
            ssid: None,
        });
        iface.channels = [2412, 2437, 2462, 5180, 5200]
            .into_iter()
            .map(|freq| ChannelInfo {
                freq,
                disabled: false,
                no_ir: false,
            })
            .collect();
        let mut view = ChannelsView {
            ignore_selected: true,
        };
        let ctx = egui::Context::default();
        for sel in [None, Some(&aps[0]), Some(&aps[1])] {
            let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &aps, &iface, sel));
        }
        let _ = ctx.run_ui(Default::default(), |ui| view.ui(ui, &[], &iface, None));
    }
}

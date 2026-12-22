//! Look and feel, chosen for readability: a regular-weight UI font, larger
//! text, clear contrast for normal and secondary text, roomier spacing, one
//! colour palette, and a few small widgets the screens share.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Response,
    RichText, Role, Sense, Stroke, StrokeKind, TextStyle, Theme, Ui, Vec2, Visuals, WidgetInfo,
};

/// Status colours, readable on both the dark and the light background.
pub const GREEN: Color32 = Color32::from_rgb(0x2d, 0xa4, 0x4e);
pub const ORANGE: Color32 = Color32::from_rgb(0xd1, 0x86, 0x16);
pub const RED: Color32 = Color32::from_rgb(0xe5, 0x53, 0x4b);
pub const BLUE: Color32 = Color32::from_rgb(0x3f, 0x83, 0xe6);
pub const GREY: Color32 = Color32::from_rgb(0x8b, 0x94, 0x9e);

const FONTS_REGULAR: [&str; 2] = [
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
];
const FONTS_BOLD: [&str; 2] = [
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
];
const FONTS_MONO: [&str; 2] = [
    "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
];

/// Bold text for headings and table headers.
pub fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_visuals_of(Theme::Dark, dark());
    ctx.set_visuals_of(Theme::Light, light());
    ctx.all_styles_mut(|s| {
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(11.5)),
            (TextStyle::Body, FontId::proportional(13.5)),
            (TextStyle::Button, FontId::proportional(13.5)),
            (TextStyle::Monospace, FontId::monospace(12.5)),
            (TextStyle::Heading, FontId::new(18.0, bold())),
        ]
        .into();
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 4.0);
        s.spacing.interact_size.y = 26.0;
        s.spacing.menu_margin = Margin::same(8);
        s.spacing.window_margin = Margin::same(12);
        s.spacing.indent = 18.0;
    });
}

/// The system's Noto Sans (or DejaVu) in front of egui's own fonts, which
/// stay as fallbacks for symbols and emoji.
fn install_fonts(ctx: &egui::Context) {
    let first = |paths: &[&str]| paths.iter().find_map(|p| std::fs::read(p).ok());
    let mut fonts = FontDefinitions::default();
    let add = |fonts: &mut FontDefinitions, name: &str, data: Option<Vec<u8>>, family| {
        if let Some(d) = data {
            fonts
                .font_data
                .insert(name.into(), Arc::new(FontData::from_owned(d)));
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, name.into());
        }
    };
    add(
        &mut fonts,
        "ui",
        first(&FONTS_REGULAR),
        FontFamily::Proportional,
    );
    add(
        &mut fonts,
        "ui-mono",
        first(&FONTS_MONO),
        FontFamily::Monospace,
    );
    let fallbacks = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    fonts.families.insert(bold(), fallbacks);
    add(&mut fonts, "ui-bold", first(&FONTS_BOLD), bold());
    ctx.set_fonts(fonts);
}

fn dark() -> Visuals {
    let mut v = Visuals::dark();
    let bg = Color32::from_rgb(0x1b, 0x1d, 0x21);
    v.panel_fill = bg;
    v.window_fill = Color32::from_rgb(0x23, 0x26, 0x2b);
    v.extreme_bg_color = Color32::from_rgb(0x12, 0x14, 0x17);
    v.faint_bg_color = Color32::from_rgb(0x22, 0x25, 0x2a);
    v.weak_text_color = Some(Color32::from_rgb(0xa2, 0xa8, 0xb0));
    v.hyperlink_color = Color32::from_rgb(0x6c, 0xb6, 0xff);
    v.warn_fg_color = ORANGE;
    v.error_fg_color = Color32::from_rgb(0xf8, 0x6b, 0x63);
    v.selection.bg_fill = Color32::from_rgb(0x2a, 0x5a, 0xb0);
    v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(8);
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0xdf, 0xe2, 0xe6));
    w.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0x34, 0x38, 0x3f));
    w.noninteractive.bg_fill = bg;
    w.noninteractive.weak_bg_fill = bg;
    w.inactive.weak_bg_fill = Color32::from_rgb(0x2c, 0x30, 0x37);
    w.inactive.bg_fill = Color32::from_rgb(0x3a, 0x3f, 0x47);
    w.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0xe6, 0xe8, 0xeb));
    w.hovered.weak_bg_fill = Color32::from_rgb(0x37, 0x3c, 0x44);
    w.hovered.bg_fill = Color32::from_rgb(0x45, 0x4b, 0x54);
    w.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0x58, 0x5f, 0x69));
    w.active.weak_bg_fill = Color32::from_rgb(0x42, 0x48, 0x51);
    w.open.weak_bg_fill = Color32::from_rgb(0x2c, 0x30, 0x37);
    for x in [&mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        x.corner_radius = CornerRadius::same(6);
    }
    v
}

fn light() -> Visuals {
    let mut v = Visuals::light();
    let bg = Color32::from_rgb(0xf6, 0xf7, 0xf9);
    v.panel_fill = bg;
    v.window_fill = Color32::WHITE;
    v.extreme_bg_color = Color32::WHITE;
    v.faint_bg_color = Color32::from_rgb(0xee, 0xf0, 0xf3);
    v.weak_text_color = Some(Color32::from_rgb(0x57, 0x60, 0x6a));
    v.warn_fg_color = Color32::from_rgb(0x9a, 0x67, 0x00);
    v.hyperlink_color = Color32::from_rgb(0x09, 0x69, 0xda);
    v.error_fg_color = Color32::from_rgb(0xcf, 0x22, 0x2e);
    v.selection.bg_fill = Color32::from_rgb(0xcf, 0xe2, 0xff);
    v.selection.stroke = Stroke::new(1.0, Color32::from_rgb(0x0b, 0x3d, 0x91));
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(8);
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0x1f, 0x23, 0x28));
    w.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0xd5, 0xd9, 0xde));
    w.noninteractive.bg_fill = bg;
    w.noninteractive.weak_bg_fill = bg;
    w.inactive.weak_bg_fill = Color32::from_rgb(0xe8, 0xeb, 0xef);
    w.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(0x1f, 0x23, 0x28));
    for x in [&mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        x.corner_radius = CornerRadius::same(6);
    }
    v
}

/// A bold section heading.
pub fn heading(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text).family(bold()).size(15.0))
}

/// Bold text at body size (table headers, names).
pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold())
}

/// A rounded panel that groups related things.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8)
        .inner_margin(Margin::same(12))
        .show(ui, add)
        .inner
}

/// A card with a coloured edge, for things that need attention.
pub fn callout<R>(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.5, color))
        .corner_radius(8)
        .inner_margin(Margin::same(12))
        .show(ui, add)
        .inner
}

/// A small rounded tag with a tinted background ("HTTPS", "Monitor").
pub fn pill(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), FontId::proportional(11.5), color);
    let pad = Vec2::new(7.0, 2.0);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + pad * 2.0, Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(9), color.gamma_multiply(0.16));
        ui.painter().galley(rect.min + pad, galley, color);
    }
    resp
}

/// "Label value" with the label in the secondary colour (card facts).
pub fn fact(ui: &mut Ui, label: &str, value: impl Into<String>) -> Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(RichText::new(label).weak());
        ui.label(value.into());
    })
    .response
}

/// An on/off switch with its label; clicking either toggles. The caller
/// decides what a click does (the soft AP's switches wait for the helper).
pub fn switch(ui: &mut Ui, on: bool, label: &str) -> Response {
    let enabled = ui.is_enabled();
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        TextStyle::Body.resolve(ui.style()),
        ui.visuals().text_color(),
    );
    let track = Vec2::new(34.0, 18.0);
    let gap = 8.0;
    let size = Vec2::new(
        track.x + gap + galley.size().x,
        track
            .y
            .max(galley.size().y)
            .max(ui.spacing().interact_size.y),
    );
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    resp.widget_info(|| WidgetInfo::selected(Role::Switch, enabled, on, label));
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(resp.id, on);
        let r = egui::Rect::from_min_size(
            egui::pos2(rect.left(), rect.center().y - track.y / 2.0),
            track,
        );
        let off_fill = ui.visuals().widgets.inactive.bg_fill;
        let mut fill = if on { GREEN } else { off_fill };
        if !enabled {
            fill = fill.gamma_multiply(0.5);
        }
        let stroke = if resp.hovered() {
            ui.visuals().widgets.hovered.bg_stroke
        } else {
            Stroke::NONE
        };
        ui.painter()
            .rect(r, CornerRadius::same(9), fill, stroke, StrokeKind::Inside);
        let radius = track.y / 2.0 - 2.5;
        let x = egui::lerp((r.left() + track.y / 2.0)..=(r.right() - track.y / 2.0), t);
        ui.painter()
            .circle_filled(egui::pos2(x, r.center().y), radius, Color32::WHITE);
        let text_pos = egui::pos2(r.right() + gap, rect.center().y - galley.size().y / 2.0);
        let color = if enabled {
            ui.visuals().text_color()
        } else {
            ui.visuals().weak_text_color()
        };
        ui.painter().galley(text_pos, galley, color);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_and_draws_widgets() {
        let ctx = egui::Context::default();
        install(&ctx);
        let _ = ctx.run_ui(Default::default(), |ui| {
            heading(ui, "Section");
            card(ui, |ui| {
                fact(ui, "Channel", "6");
                pill(ui, "HTTPS", GREEN);
                let _ = switch(ui, true, "Internet sharing");
                ui.add_enabled_ui(false, |ui| switch(ui, false, "Approval"));
            });
            callout(ui, ORANGE, |ui| ui.label(strong("Waiting")));
        });
    }
}

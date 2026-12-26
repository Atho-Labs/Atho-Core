// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Font and theme installation for the desktop client.

use super::widgets;
use eframe::egui;

/// Installs the custom font overrides used by the Atho UI.
pub(crate) fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "atho_terminal".to_string(),
        egui::FontData::from_static(include_bytes!("../../assets/fonts/RobotoMono-Bold.ttf")),
    );
    if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
        family.insert(0, "atho_terminal".to_string());
    }
    ctx.set_fonts(fonts);
}

/// Applies Atho's desktop color palette and spacing defaults.
pub(crate) fn apply_theme(
    ctx: &egui::Context,
    dark_mode: bool,
    high_contrast: bool,
    text_scale_percent: u16,
) {
    widgets::set_dark_mode(dark_mode);
    widgets::set_high_contrast(high_contrast);
    let mut visuals = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = widgets::shell_bg();
    visuals.window_fill = widgets::panel_bg();
    visuals.extreme_bg_color = widgets::shell_bg();
    visuals.faint_bg_color = widgets::status_bg();
    visuals.widgets.noninteractive.bg_fill = widgets::panel_bg();
    visuals.widgets.noninteractive.fg_stroke.color = widgets::text();
    visuals.widgets.noninteractive.bg_stroke.color = widgets::panel_stroke();
    visuals.widgets.inactive.bg_fill = widgets::panel_bg();
    visuals.widgets.inactive.fg_stroke.color = widgets::text();
    visuals.widgets.inactive.bg_stroke.color = widgets::panel_stroke();
    visuals.widgets.hovered.bg_fill = widgets::toolbar_active();
    visuals.widgets.hovered.fg_stroke.color = widgets::text();
    visuals.widgets.active.bg_fill = widgets::accent_soft();
    visuals.widgets.active.fg_stroke.color = widgets::accent();
    visuals.widgets.open.bg_fill = widgets::accent_soft();
    visuals.widgets.open.fg_stroke.color = widgets::accent();
    if dark_mode {
        // Neutral-black controls keep cobalt reserved for interaction and
        // focus. Hover lifts the surface; press becomes a decisive blue state.
        visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(24, 25, 29);
        visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(33, 35, 41);
        visuals.widgets.hovered.bg_stroke.color = widgets::accent();
        visuals.widgets.hovered.bg_stroke.width = 1.0;
        visuals.widgets.active.weak_bg_fill = widgets::primary_button_bg();
        visuals.widgets.active.bg_fill = widgets::primary_button_bg();
        visuals.widgets.active.fg_stroke.color = egui::Color32::WHITE;
        visuals.widgets.active.bg_stroke.color = widgets::accent();
        visuals.widgets.active.bg_stroke.width = 1.25;
    } else {
        visuals.extreme_bg_color = egui::Color32::from_rgb(231, 237, 247);
        visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(224, 232, 243);
        visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(207, 223, 247);
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, widgets::panel_stroke());
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.25, widgets::accent());
    }
    visuals.selection.bg_fill = widgets::accent_soft();
    visuals.selection.stroke.color = widgets::accent();
    visuals.hyperlink_color = widgets::accent();
    visuals.override_text_color = Some(widgets::text());
    visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
    visuals.window_rounding = egui::Rounding::same(8.0);
    visuals.menu_rounding = egui::Rounding::same(8.0);
    visuals.window_stroke = egui::Stroke::new(1.0, widgets::panel_stroke());
    visuals.widgets.noninteractive.rounding = egui::Rounding::same(7.0);
    visuals.widgets.inactive.rounding = egui::Rounding::same(7.0);
    visuals.widgets.hovered.rounding = egui::Rounding::same(7.0);
    visuals.widgets.active.rounding = egui::Rounding::same(7.0);
    visuals.widgets.open.rounding = egui::Rounding::same(7.0);
    visuals.widgets.hovered.expansion = 0.75;
    visuals.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: egui::Color32::from_black_alpha(if dark_mode { 75 } else { 34 }),
    };
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.menu_margin = egui::Margin::same(6.0);
    style.spacing.interact_size = egui::vec2(34.0, 34.0);
    let scale = f32::from(text_scale_percent.clamp(100, 140)) / 100.0;
    // Scale the whole interface, including explicitly sized financial values and
    // controls, rather than only TextStyle-based labels.
    ctx.set_zoom_factor(scale);
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(19.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(13.5, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::new(12.5, egui::FontFamily::Monospace),
    );
    ctx.set_style(style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_typography_preserves_accessibility_zoom() {
        let ctx = egui::Context::default();
        for dark in [false, true] {
            for scale in [100, 120, 140] {
                apply_theme(&ctx, dark, false, scale);
                let _ = ctx.run(egui::RawInput::default(), |_| {});
                assert_eq!(ctx.style().text_styles[&egui::TextStyle::Body].size, 14.0);
                assert_eq!(ctx.style().text_styles[&egui::TextStyle::Small].size, 12.0);
                assert!((ctx.zoom_factor() - f32::from(scale) / 100.0).abs() < 0.001);
                assert!(ctx.style().spacing.interact_size.y >= 34.0);
            }
        }
    }
}

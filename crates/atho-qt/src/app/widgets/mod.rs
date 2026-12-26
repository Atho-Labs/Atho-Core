// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Reusable visual primitives and small UI widgets for the desktop client.

use super::amounts::{format_amount_atoms, DisplayUnit};
use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};

static DARK_MODE: AtomicBool = AtomicBool::new(false);
static HIGH_CONTRAST: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_dark_mode(enabled: bool) {
    DARK_MODE.store(enabled, Ordering::Relaxed);
}

pub(crate) fn set_high_contrast(enabled: bool) {
    HIGH_CONTRAST.store(enabled, Ordering::Relaxed);
}

pub(crate) fn is_high_contrast() -> bool {
    HIGH_CONTRAST.load(Ordering::Relaxed)
}

pub(crate) fn is_dark_mode() -> bool {
    DARK_MODE.load(Ordering::Relaxed)
}

fn themed(light: egui::Color32, dark: egui::Color32) -> egui::Color32 {
    if is_dark_mode() {
        dark
    } else {
        light
    }
}

pub(crate) const SHELL_BG: egui::Color32 = egui::Color32::from_rgb(244, 247, 252);
pub(crate) const PANEL_BG: egui::Color32 = egui::Color32::from_rgb(255, 255, 255);
pub(crate) const PANEL_STROKE: egui::Color32 = egui::Color32::from_rgb(150, 164, 184);
pub(crate) const MENU_BG: egui::Color32 = egui::Color32::from_rgb(250, 252, 255);
pub(crate) const TOOLBAR_BG: egui::Color32 = egui::Color32::from_rgb(246, 249, 254);
pub(crate) const TOOLBAR_ACTIVE: egui::Color32 = egui::Color32::from_rgb(230, 239, 255);
pub(crate) const STATUS_BG: egui::Color32 = egui::Color32::from_rgb(240, 245, 252);
pub(crate) const MUTED: egui::Color32 = egui::Color32::from_rgb(65, 78, 98);
pub(crate) const TEXT: egui::Color32 = egui::Color32::from_rgb(24, 34, 51);
pub(crate) const ACCENT: egui::Color32 = egui::Color32::from_rgb(10, 87, 214);
pub(crate) const ACCENT_SOFT: egui::Color32 = egui::Color32::from_rgb(231, 240, 255);
pub(crate) const SYNC_PROGRESS_FILL: egui::Color32 = egui::Color32::from_rgb(18, 104, 243);
pub(crate) const SUCCESS: egui::Color32 = egui::Color32::from_rgb(18, 111, 73);
pub(crate) const SUCCESS_SOFT: egui::Color32 = egui::Color32::from_rgb(232, 246, 238);
pub(crate) const ERROR: egui::Color32 = egui::Color32::from_rgb(164, 61, 50);
pub(crate) const ERROR_SOFT: egui::Color32 = egui::Color32::from_rgb(253, 239, 237);
pub(crate) const INFO: egui::Color32 = egui::Color32::from_rgb(10, 87, 214);
pub(crate) const INFO_SOFT: egui::Color32 = egui::Color32::from_rgb(231, 240, 255);
pub(crate) const DARK_SHELL_BG: egui::Color32 = egui::Color32::from_rgb(7, 7, 9);
pub(crate) const DARK_PANEL_BG: egui::Color32 = egui::Color32::from_rgb(14, 14, 17);
pub(crate) const DARK_TEXT: egui::Color32 = egui::Color32::from_rgb(242, 243, 246);
pub(crate) const DARK_MUTED: egui::Color32 = egui::Color32::from_rgb(170, 173, 181);
pub(crate) const DARK_ACCENT: egui::Color32 = egui::Color32::from_rgb(132, 184, 255);
pub(crate) const DARK_PRIMARY_BUTTON: egui::Color32 = egui::Color32::from_rgb(18, 104, 243);

pub(crate) fn shell_bg() -> egui::Color32 {
    themed(SHELL_BG, DARK_SHELL_BG)
}
pub(crate) fn panel_bg() -> egui::Color32 {
    themed(PANEL_BG, DARK_PANEL_BG)
}
pub(crate) fn panel_stroke() -> egui::Color32 {
    if is_high_contrast() {
        themed(
            egui::Color32::from_rgb(70, 86, 109),
            egui::Color32::from_rgb(200, 202, 208),
        )
    } else {
        themed(PANEL_STROKE, egui::Color32::from_rgb(46, 47, 53))
    }
}
pub(crate) fn menu_bg() -> egui::Color32 {
    themed(MENU_BG, egui::Color32::from_rgb(10, 10, 12))
}
pub(crate) fn toolbar_bg() -> egui::Color32 {
    themed(TOOLBAR_BG, egui::Color32::from_rgb(12, 12, 15))
}
pub(crate) fn toolbar_active() -> egui::Color32 {
    themed(TOOLBAR_ACTIVE, egui::Color32::from_rgb(20, 22, 27))
}
pub(crate) fn status_bg() -> egui::Color32 {
    themed(STATUS_BG, egui::Color32::from_rgb(10, 10, 13))
}
pub(crate) fn muted() -> egui::Color32 {
    if is_high_contrast() {
        themed(
            egui::Color32::from_rgb(62, 74, 92),
            egui::Color32::from_rgb(218, 220, 226),
        )
    } else {
        themed(MUTED, DARK_MUTED)
    }
}
pub(crate) fn text() -> egui::Color32 {
    themed(TEXT, DARK_TEXT)
}
pub(crate) fn accent() -> egui::Color32 {
    if is_high_contrast() {
        themed(
            egui::Color32::from_rgb(0, 70, 184),
            egui::Color32::from_rgb(166, 205, 255),
        )
    } else {
        themed(ACCENT, DARK_ACCENT)
    }
}
pub(crate) fn accent_soft() -> egui::Color32 {
    themed(ACCENT_SOFT, egui::Color32::from_rgb(16, 34, 63))
}
pub(crate) fn sync_progress_fill() -> egui::Color32 {
    themed(SYNC_PROGRESS_FILL, egui::Color32::from_rgb(72, 148, 255))
}
pub(crate) fn success() -> egui::Color32 {
    themed(SUCCESS, egui::Color32::from_rgb(95, 212, 152))
}
pub(crate) fn success_soft() -> egui::Color32 {
    themed(SUCCESS_SOFT, egui::Color32::from_rgb(34, 66, 49))
}
pub(crate) fn error() -> egui::Color32 {
    themed(ERROR, egui::Color32::from_rgb(240, 122, 109))
}
pub(crate) fn error_soft() -> egui::Color32 {
    themed(ERROR_SOFT, egui::Color32::from_rgb(77, 44, 45))
}
pub(crate) fn info() -> egui::Color32 {
    themed(INFO, DARK_ACCENT)
}
pub(crate) fn info_soft() -> egui::Color32 {
    themed(INFO_SOFT, egui::Color32::from_rgb(15, 31, 57))
}
pub(crate) fn warning() -> egui::Color32 {
    themed(
        egui::Color32::from_rgb(150, 86, 30),
        egui::Color32::from_rgb(231, 179, 95),
    )
}
pub(crate) fn primary_button_bg() -> egui::Color32 {
    themed(ACCENT, DARK_PRIMARY_BUTTON)
}
pub(crate) fn traffic_received() -> egui::Color32 {
    themed(egui::Color32::from_rgb(10, 87, 214), DARK_ACCENT)
}
pub(crate) fn traffic_sent() -> egui::Color32 {
    themed(
        egui::Color32::from_rgb(178, 72, 72),
        egui::Color32::from_rgb(240, 122, 109),
    )
}

pub(crate) fn shell_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(shell_bg())
        .inner_margin(egui::Margin::same(14.0))
}

pub(crate) fn finite_layout_space(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        fallback.max(0.0)
    }
}

pub(crate) fn finite_widget_layout_space(value: f32, fallback: f32, minimum: f32) -> f32 {
    finite_layout_space(value, fallback).max(minimum.max(1.0))
}

pub(crate) fn finite_available_width(ui: &egui::Ui, fallback: f32) -> f32 {
    finite_layout_space(ui.available_width(), fallback)
}

pub(crate) fn finite_available_height(ui: &egui::Ui, fallback: f32) -> f32 {
    finite_layout_space(ui.available_height(), fallback)
}

pub(crate) fn finite_widget_width(ui: &egui::Ui, fallback: f32, minimum: f32) -> f32 {
    finite_widget_layout_space(ui.available_width(), fallback, minimum)
}

pub(crate) fn finite_widget_height(ui: &egui::Ui, fallback: f32, minimum: f32) -> f32 {
    finite_widget_layout_space(ui.available_height(), fallback, minimum)
}

pub(crate) fn clamped_available_width(ui: &egui::Ui, min: f32, max: f32, fallback: f32) -> f32 {
    finite_available_width(ui, fallback).clamp(min, max)
}

pub(crate) fn reserved_width(available: f32, reserve: f32, minimum: f32, fallback: f32) -> f32 {
    (finite_layout_space(available, fallback) - reserve).max(minimum)
}

pub(crate) fn panel_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(panel_bg())
        .stroke(egui::Stroke::new(1.0, panel_stroke()))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::same(18.0))
}

pub(crate) fn dialog_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(panel_bg())
        .stroke(egui::Stroke::new(1.0, panel_stroke()))
        .rounding(egui::Rounding::same(12.0))
        .inner_margin(egui::Margin::same(20.0))
}

pub(crate) fn toolbar_tab(
    ui: &mut egui::Ui,
    selected: bool,
    label: &str,
    icon: egui::Image<'static>,
) -> egui::Response {
    let fill = if selected {
        toolbar_active()
    } else {
        toolbar_bg()
    };
    let stroke = if selected {
        egui::Stroke::new(1.0, accent())
    } else {
        egui::Stroke::new(1.0, panel_stroke())
    };

    ui.add_sized(
        [126.0, 52.0],
        egui::Button::image_and_text(icon, egui::RichText::new(label).size(14.0).color(text()))
            .fill(fill)
            .stroke(stroke)
            .rounding(egui::Rounding::same(8.0))
            .frame(true),
    )
}

pub(crate) fn compact_tab(
    ui: &mut egui::Ui,
    selected: bool,
    label: &str,
    width: f32,
) -> egui::Response {
    let fill = if selected {
        toolbar_active()
    } else {
        panel_bg()
    };
    let stroke = if selected {
        egui::Stroke::new(1.0, accent())
    } else {
        egui::Stroke::new(1.0, panel_stroke())
    };

    ui.add_sized(
        [width, 28.0],
        egui::Button::new(egui::RichText::new(label).size(13.0).color(text()))
            .fill(fill)
            .stroke(stroke)
            .rounding(egui::Rounding::same(7.0))
            .frame(true),
    )
}

pub(crate) fn icon_button(
    ui: &mut egui::Ui,
    icon: egui::Image<'static>,
    tooltip: &str,
) -> egui::Response {
    ui.add(
        egui::Button::image(icon)
            .frame(true)
            .fill(panel_bg())
            .stroke(egui::Stroke::new(1.0, panel_stroke())),
    )
    .on_hover_text(tooltip)
}

/// Requests a platform paste event for the given text edit.
pub(crate) fn request_text_paste(response: &egui::Response) {
    response.request_focus();
    response
        .ctx
        .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
}

/// Adds native cut/copy/paste and selection actions to an editable text field.
pub(crate) fn text_edit_context_menu(response: &egui::Response, char_count: usize) {
    let _ = response.context_menu(|ui| {
        if ui.button("Cut").clicked() {
            response.request_focus();
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestCut);
            ui.close_menu();
        }
        if ui.button("Copy").clicked() {
            response.request_focus();
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestCopy);
            ui.close_menu();
        }
        if ui.button("Paste").clicked() {
            request_text_paste(response);
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Select all").clicked() {
            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), response.id) {
                use egui::text::{CCursor, CCursorRange};
                state.cursor.set_char_range(Some(CCursorRange::two(
                    CCursor::new(0),
                    CCursor::new(char_count),
                )));
                egui::TextEdit::store_state(ui.ctx(), response.id, state);
            }
            response.request_focus();
            ui.close_menu();
        }
    });
}

pub(crate) fn section_header(ui: &mut egui::Ui, title: &str) {
    ui.label(egui::RichText::new(title).size(15.5).strong().color(text()));
}

/// Drawn rather than a Unicode symbol so every installed font can display it.
pub(crate) fn info_icon(ui: &mut egui::Ui) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
    ui.painter()
        .circle_stroke(rect.center(), 7.0, egui::Stroke::new(1.25, muted()));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "i",
        egui::FontId::proportional(12.0),
        text(),
    );
    response
}

pub(crate) fn page_header(ui: &mut egui::Ui, title: &str, description: &str) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(egui::RichText::new(title).size(22.0).strong().color(text()));
            ui.add_space(3.0);
            muted_label(ui, description);
        });
    });
    ui.add_space(16.0);
}

pub(crate) fn error_banner(ui: &mut egui::Ui, message: &str, code: &str) {
    egui::Frame::none()
        .fill(error_soft())
        .stroke(egui::Stroke::new(1.0, error()))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(message).size(12.0).color(error()));
                ui.separator();
                ui.label(
                    egui::RichText::new(code)
                        .monospace()
                        .size(10.5)
                        .color(muted()),
                );
            });
        });
}

pub(crate) fn loading_row(ui: &mut egui::Ui, message: &str) {
    egui::Frame::none()
        .fill(info_soft())
        .stroke(egui::Stroke::new(1.0, info()))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(15.0));
                ui.label(egui::RichText::new(message).size(12.0).color(text()));
            });
        });
}

pub(crate) fn row_label(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(14.0).color(self::text()));
}

pub(crate) fn row_value(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(14.0)
            .strong()
            .color(accent()),
    );
}

/// Renders monetary values with stable digit widths and stronger hierarchy.
pub(crate) fn amount_value(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.label(
        egui::RichText::new(text)
            .size(16.0)
            .monospace()
            .strong()
            .color(if text.trim_start().starts_with('-') {
                error()
            } else {
                success()
            }),
    )
}

pub(crate) fn muted_label(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.label(egui::RichText::new(text).size(14.0).color(muted()))
}

pub(crate) fn elided_label(ui: &mut egui::Ui, text: &str, max_chars: usize) -> egui::Response {
    let display = elide_text(text, max_chars);
    let response = ui.label(
        egui::RichText::new(display.clone())
            .size(12.5)
            .color(self::text()),
    );
    if display != text {
        response.on_hover_text(text)
    } else {
        response
    }
}

pub(crate) fn text_input(ui: &mut egui::Ui, text: &mut String, hint: &str) {
    let width = finite_widget_width(ui, 420.0, 160.0);
    ui.add(
        egui::TextEdit::singleline(text)
            .desired_width(width)
            .hint_text(hint),
    );
}

pub(crate) fn format_atoms(atoms: u64, display_unit: DisplayUnit) -> String {
    format_amount_atoms(atoms, display_unit)
}

pub(crate) fn format_signed_atoms(atoms: i128, display_unit: DisplayUnit) -> String {
    if atoms < 0 {
        format!(
            "-{}",
            format_atoms(atoms.unsigned_abs() as u64, display_unit)
        )
    } else if atoms > 0 {
        format!("+{}", format_atoms(atoms as u64, display_unit))
    } else {
        format_atoms(0, display_unit)
    }
}

pub(crate) fn short_hash(bytes: &[u8]) -> String {
    let hex = hex::encode(bytes);
    if hex.len() <= 16 {
        hex
    } else {
        format!("{}…{}", &hex[..8], &hex[hex.len() - 8..])
    }
}

pub(crate) fn elide_text(text: &str, max_chars: usize) -> String {
    let chars = text.chars().collect::<Vec<_>>();
    if chars.len() <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 1 {
        return String::from("…");
    }
    if max_chars == 2 {
        return String::from("…");
    }

    let front = (max_chars - 1) / 2;
    let back = max_chars.saturating_sub(front + 1);
    let mut out = String::with_capacity(max_chars);
    for ch in chars.iter().take(front) {
        out.push(*ch);
    }
    out.push('…');
    for ch in chars.iter().skip(chars.len().saturating_sub(back)) {
        out.push(*ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_layout_space_replaces_non_finite_values() {
        assert_eq!(finite_layout_space(f32::NAN, 320.0), 320.0);
        assert_eq!(finite_layout_space(f32::INFINITY, 320.0), 320.0);
        assert_eq!(finite_layout_space(f32::NEG_INFINITY, 320.0), 320.0);
        assert_eq!(finite_layout_space(-12.0, 320.0), 0.0);
        assert_eq!(finite_layout_space(48.0, 320.0), 48.0);
    }

    #[test]
    fn reserved_width_clamps_to_minimum_when_available_is_invalid() {
        assert_eq!(reserved_width(f32::NAN, 112.0, 160.0, 420.0), 308.0);
        assert_eq!(reserved_width(200.0, 112.0, 160.0, 420.0), 160.0);
        assert_eq!(reserved_width(600.0, 112.0, 160.0, 420.0), 488.0);
    }

    #[test]
    fn finite_widget_dimensions_keep_positive_geometry() {
        assert_eq!(finite_widget_layout_space(f32::NAN, 0.0, 1.0), 1.0);
        assert_eq!(finite_widget_layout_space(0.0, 420.0, 1.0), 1.0);
        assert_eq!(
            finite_widget_layout_space(f32::INFINITY, 420.0, 160.0),
            420.0
        );
        assert_eq!(finite_widget_layout_space(80.0, 420.0, 160.0), 160.0);
    }
    fn relative_luminance(color: egui::Color32) -> f32 {
        let channel = |value: u8| {
            let value = f32::from(value) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    }

    fn contrast_ratio(left: egui::Color32, right: egui::Color32) -> f32 {
        let left = relative_luminance(left);
        let right = relative_luminance(right);
        (left.max(right) + 0.05) / (left.min(right) + 0.05)
    }

    #[test]
    fn positive_history_values_have_plus_and_debits_have_minus() {
        assert!(format_signed_atoms(1, DisplayUnit::Atom).starts_with('+'));
        assert!(format_signed_atoms(-1, DisplayUnit::Atom).starts_with('-'));
        assert!(!format_signed_atoms(0, DisplayUnit::Atom).starts_with('+'));
    }

    #[test]
    fn cobalt_theme_meets_normal_text_contrast_targets() {
        for (foreground, background) in [
            (TEXT, PANEL_BG),
            (MUTED, PANEL_BG),
            (ACCENT, PANEL_BG),
            (DARK_TEXT, DARK_PANEL_BG),
            (DARK_MUTED, DARK_PANEL_BG),
            (DARK_ACCENT, DARK_PANEL_BG),
            (SUCCESS, PANEL_BG),
            (ERROR, PANEL_BG),
            (egui::Color32::WHITE, DARK_PRIMARY_BUTTON),
        ] {
            assert!(contrast_ratio(foreground, background) >= 4.5);
        }
    }

    #[test]
    fn dark_foundation_is_neutral_black_not_blue_tinted() {
        for color in [DARK_SHELL_BG, DARK_PANEL_BG] {
            let channels = [color.r(), color.g(), color.b()];
            let spread = channels.iter().max().unwrap() - channels.iter().min().unwrap();
            assert!(spread <= 3, "base dark surfaces must stay neutral");
            assert!(color.r() <= 16 && color.g() <= 16 && color.b() <= 18);
        }
    }
}

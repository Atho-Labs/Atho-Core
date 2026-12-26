// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Shared image and icon helpers for the desktop client.

use eframe::egui::{self, IconData, Image};
use image::{imageops, RgbaImage};
use std::io::Cursor;
use std::sync::OnceLock;

/// Builds a fixed-size icon image with a UI tint applied.
fn sized_tinted_icon(
    source: egui::ImageSource<'static>,
    size: f32,
    tint: egui::Color32,
) -> Image<'static> {
    Image::new(source)
        .fit_to_exact_size(egui::vec2(size, size))
        .tint(tint)
}

// The bundled icons contain black RGB pixels. Tinting black cannot produce a
// light icon, so build an alpha-identical white mask once for each dark icon.
fn white_icon_png(source: &[u8]) -> Vec<u8> {
    let mut icon = image::load_from_memory(source)
        .expect("bundled icon must be a valid image")
        .to_rgba8();
    for pixel in icon.pixels_mut() {
        pixel.0[..3].fill(255);
    }
    let mut output = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(icon)
        .write_to(&mut output, image::ImageFormat::Png)
        .expect("bundled icon mask must encode");
    output.into_inner()
}

macro_rules! themed_icon {
    ($path:literal, $name:literal, $size:expr, $tint:expr) => {{
        static WHITE_MASK: OnceLock<Vec<u8>> = OnceLock::new();
        if crate::app::dark_mode_enabled() {
            Image::from_bytes(
                concat!("bytes://atho/icons/white/", $name),
                WHITE_MASK
                    .get_or_init(|| white_icon_png(include_bytes!($path)))
                    .as_slice(),
            )
            .fit_to_exact_size(egui::vec2($size, $size))
            .tint($tint)
        } else {
            sized_tinted_icon(egui::include_image!($path), $size, $tint)
        }
    }};
}

/// Fits the visible mark tightly into a square transparent canvas. Generated
/// brand artwork intentionally includes breathing room, but OS launchers add
/// their own padding; keeping both would make the installed icon look small.
fn fitted_brand_image(source: &[u8], canvas_size: u32) -> RgbaImage {
    let source = image::load_from_memory(source)
        .expect("bundled brand artwork must be a valid image")
        .to_rgba8();
    let (width, height) = source.dimensions();
    let column_threshold = (height / 100).max(2);
    let row_threshold = (width / 100).max(2);

    // Requiring several visible pixels per row/column ignores isolated export
    // specks without clipping the three intentionally separate logo pieces.
    let visible_columns = (0..width).filter(|&x| {
        (0..height)
            .filter(|&y| source.get_pixel(x, y)[3] >= 32)
            .count()
            >= column_threshold as usize
    });
    let visible_rows = (0..height).filter(|&y| {
        (0..width)
            .filter(|&x| source.get_pixel(x, y)[3] >= 32)
            .count()
            >= row_threshold as usize
    });
    let columns: Vec<u32> = visible_columns.collect();
    let rows: Vec<u32> = visible_rows.collect();
    let (left, right, top, bottom) =
        match (columns.first(), columns.last(), rows.first(), rows.last()) {
            (Some(&left), Some(&right), Some(&top), Some(&bottom)) => (left, right, top, bottom),
            _ => return source,
        };

    let cropped = imageops::crop_imm(
        &source,
        left,
        top,
        right.saturating_sub(left) + 1,
        bottom.saturating_sub(top) + 1,
    )
    .to_image();
    let usable = canvas_size.saturating_mul(88) / 100;
    let scale =
        (usable as f32 / cropped.width() as f32).min(usable as f32 / cropped.height() as f32);
    let target_width = ((cropped.width() as f32 * scale).round() as u32).max(1);
    let target_height = ((cropped.height() as f32 * scale).round() as u32).max(1);
    let resized = imageops::resize(
        &cropped,
        target_width,
        target_height,
        imageops::FilterType::Lanczos3,
    );
    let mut output = RgbaImage::new(canvas_size, canvas_size);
    imageops::overlay(
        &mut output,
        &resized,
        i64::from((canvas_size - target_width) / 2),
        i64::from((canvas_size - target_height) / 2),
    );
    output
}

fn fitted_brand_png(source: &[u8]) -> Vec<u8> {
    let mut output = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(fitted_brand_image(source, 512))
        .write_to(&mut output, image::ImageFormat::Png)
        .expect("fitted brand artwork must encode");
    output.into_inner()
}

/// Returns the operating-system window icon for the Atho desktop client.
pub fn app_icon() -> IconData {
    let source = fitted_brand_image(include_bytes!("../assets/branding/atho-icon.png"), 256);
    let (width, height) = source.dimensions();

    IconData {
        rgba: source.into_raw(),
        width,
        height,
    }
}

/// Returns the square brand badge used in small UI surfaces.
pub fn logo_badge(size: f32) -> Image<'static> {
    static BADGE: OnceLock<Vec<u8>> = OnceLock::new();
    Image::from_bytes(
        "bytes://atho/branding/fitted-icon.png",
        BADGE
            .get_or_init(|| fitted_brand_png(include_bytes!("../assets/branding/atho-icon.png")))
            .as_slice(),
    )
    .fit_to_exact_size(egui::vec2(size, size))
}

/// Returns the primary brand mark used on splash and welcome surfaces.
pub fn logo_mark(width: f32) -> Image<'static> {
    static MARK: OnceLock<Vec<u8>> = OnceLock::new();
    Image::from_bytes(
        "bytes://atho/branding/fitted-mark.png",
        MARK.get_or_init(|| fitted_brand_png(include_bytes!("../assets/branding/atho-mark.png")))
            .as_slice(),
    )
    .fit_to_exact_size(egui::vec2(width, width))
}

pub fn overview_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/overview.png",
        "overview.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn send_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/send.png",
        "send.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn receive_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/receive.png",
        "receive.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn history_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/history.png",
        "history.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn warning_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/warning.png",
        "warning.png",
        size,
        crate::app::warning_icon_tint()
    )
}

pub fn export_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/export.png",
        "export.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn copy_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/editcopy.png",
        "editcopy.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn paste_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/editpaste.png",
        "editpaste.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn clear_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/remove.png",
        "remove.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn add_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/add.png",
        "add.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn address_book_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/address-book.png",
        "address-book.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn hd_enabled_icon(size: f32) -> Image<'static> {
    themed_icon!(
        "../assets/icons/hd_enabled.png",
        "hd_enabled.png",
        size,
        crate::app::icon_tint()
    )
}

pub fn network_icon(size: f32, connected: bool) -> Image<'static> {
    if connected {
        themed_icon!(
            "../assets/icons/connect4.png",
            "connect4.png",
            size,
            crate::app::icon_tint()
        )
    } else {
        themed_icon!(
            "../assets/icons/network_disabled.png",
            "network_disabled.png",
            size,
            crate::app::disconnected_icon_tint()
        )
    }
}

pub fn sync_icon(size: f32, synced: bool) -> Image<'static> {
    if synced {
        themed_icon!(
            "../assets/icons/synced.png",
            "synced.png",
            size,
            crate::app::icon_tint()
        )
    } else {
        themed_icon!(
            "../assets/icons/connect0.png",
            "connect0.png",
            size,
            crate::app::disconnected_icon_tint()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn white_icon_preserves_source_size_and_alpha() {
        let source = include_bytes!("../assets/icons/send.png");
        let original = image::load_from_memory(source).unwrap().to_rgba8();
        let white = image::load_from_memory(&white_icon_png(source))
            .unwrap()
            .to_rgba8();
        assert_eq!(original.dimensions(), white.dimensions());
        for (before, after) in original.pixels().zip(white.pixels()) {
            assert_eq!(before.0[3], after.0[3]);
            assert_eq!(&after.0[..3], &[255, 255, 255]);
        }
    }

    #[test]
    fn brand_assets_are_square_transparent_and_blue_dominant() {
        for source in [
            include_bytes!("../assets/branding/atho-icon.png").as_slice(),
            include_bytes!("../assets/branding/atho-mark.png").as_slice(),
        ] {
            let image = image::load_from_memory(source).unwrap().to_rgba8();
            assert_eq!(image.width(), image.height());
            assert!(image.pixels().any(|pixel| pixel[3] == 0));
            assert!(image
                .pixels()
                .filter(|pixel| pixel[3] > 200)
                .any(|pixel| pixel[2] > pixel[1] && pixel[2] > pixel[0]));
        }
    }

    #[test]
    fn fitted_app_icon_uses_the_available_canvas() {
        let icon = app_icon();
        assert_eq!((icon.width, icon.height), (256, 256));
        let visible = icon
            .rgba
            .chunks_exact(4)
            .enumerate()
            .filter(|(_, pixel)| pixel[3] >= 32)
            .map(|(index, _)| ((index as u32) % icon.width, (index as u32) / icon.width))
            .collect::<Vec<_>>();
        let left = visible.iter().map(|(x, _)| *x).min().unwrap();
        let right = visible.iter().map(|(x, _)| *x).max().unwrap();
        let top = visible.iter().map(|(_, y)| *y).min().unwrap();
        let bottom = visible.iter().map(|(_, y)| *y).max().unwrap();
        assert!(right - left >= 210, "brand mark should fill the icon width");
        assert!(
            bottom - top >= 160,
            "brand mark should fill the icon height"
        );
    }
}

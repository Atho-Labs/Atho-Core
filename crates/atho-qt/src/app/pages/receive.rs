// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Receive page for payment requests and receive-address management.

use crate::app::{widgets, AddressPoolFilter, DesktopApp, ReceivePageTab};
use crate::resources;
use atho_wallet::hd::AddressKind;
use eframe::egui;
use qrcodegen::{QrCode, QrCodeEcc};
use rfd::FileDialog;
use std::sync::Arc;

/// Renders the receive page and whichever sub-tab is currently active.
pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    if let Some(wallet) = app.wallet_ref().filter(|wallet| wallet.is_single_profile()) {
        widgets::muted_label(
            ui,
            &format!(
                "Single-profile wallet · {} addresses",
                wallet.profile.display_name()
            ),
        );
    }
    if let Some(profile) = app
        .wallet_ref()
        .filter(|wallet| !wallet.is_single_profile())
        .map(|wallet| wallet.profile)
    {
        let mut selected = profile;
        ui.horizontal_wrapped(|ui| {
            ui.label("Receive profile");
            ui.add_enabled_ui(
                app.wallet_ref().is_some_and(|w| {
                    w.supports_profile(atho_wallet::wallet::WalletProfile::StandardFalcon512)
                }),
                |ui| {
                    ui.selectable_value(
                        &mut selected,
                        atho_wallet::wallet::WalletProfile::StandardFalcon512,
                        "Lattice",
                    );
                },
            );
            ui.add_enabled_ui(
                app.wallet_ref().is_some_and(|w| {
                    w.supports_profile(atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s)
                }),
                |ui| {
                    ui.selectable_value(
                        &mut selected,
                        atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s,
                        "Hash",
                    );
                },
            );
        });
        if selected != profile {
            app.select_wallet_profile(selected);
        }
        ui.add_space(10.0);
    }
    widgets::panel_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            if widgets::compact_tab(
                ui,
                app.receive_page_tab == ReceivePageTab::RequestPayment,
                ReceivePageTab::RequestPayment.label(),
                136.0,
            )
            .clicked()
            {
                app.receive_page_tab = ReceivePageTab::RequestPayment;
            }
            if widgets::compact_tab(
                ui,
                app.receive_page_tab == ReceivePageTab::AddressPool,
                ReceivePageTab::AddressPool.label(),
                124.0,
            )
            .clicked()
            {
                app.receive_page_tab = ReceivePageTab::AddressPool;
            }
        });

        ui.add_space(10.0);
        match app.receive_page_tab {
            ReceivePageTab::RequestPayment => render_request_payment_tab(app, ui),
            ReceivePageTab::AddressPool => render_address_pool_tab(app, ui),
        }
    });
}

/// Renders the request-payment tab with request history and QR details.
fn render_request_payment_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let selected_request = app.selected_receive_request().cloned();
    let current_address = app.current_receive_address_text();
    let detail_address = selected_request
        .as_ref()
        .map(|request| request.address.clone())
        .or_else(|| (!current_address.is_empty()).then_some(current_address.clone()));

    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(300.0);
        if widgets::finite_available_width(ui, 820.0) > 820.0 {
            ui.columns(2, |columns| {
                render_request_form(app, &mut columns[0]);
                render_receive_detail_card(
                    app,
                    &mut columns[1],
                    selected_request.as_ref(),
                    detail_address.as_deref(),
                );
            });
        } else {
            render_request_form(app, ui);
            ui.add_space(10.0);
            render_receive_detail_card(
                app,
                ui,
                selected_request.as_ref(),
                detail_address.as_deref(),
            );
        }
    });

    ui.add_space(10.0);
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(260.0);
        widgets::section_header(ui, "Requested payments history");
        ui.add_space(12.0);

        egui::Grid::new("requested_payments_header")
            .num_columns(4)
            .spacing([12.0, 8.0])
            .min_col_width(80.0)
            .show(ui, |ui| {
                ui.strong("Date");
                ui.strong("Label");
                ui.strong("Message");
                ui.strong("Requested");
                ui.end_row();
            });
        ui.separator();
        ui.add_space(8.0);

        if app.requested_payments.is_empty() {
            widgets::muted_label(ui, "No payment requests yet.");
        } else {
            let mut clicked_sequence = None;
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(210.0)
                .show(ui, |ui| {
                    for request in app.requested_payments.iter().rev() {
                        egui::Grid::new(ui.id().with(request.sequence))
                            .num_columns(4)
                            .spacing([12.0, 6.0])
                            .min_col_width(80.0)
                            .show(ui, |ui| {
                                ui.label(format!("#{}", request.sequence));
                                let label = if request.label.is_empty() {
                                    String::from("(no label)")
                                } else {
                                    request.label.clone()
                                };
                                let selected =
                                    app.selected_receive_request == Some(request.sequence);
                                if ui.selectable_label(selected, label).clicked() {
                                    clicked_sequence = Some(request.sequence);
                                }
                                ui.label(if request.message.is_empty() {
                                    String::from("(no message)")
                                } else {
                                    request.message.clone()
                                });
                                ui.label(
                                    egui::RichText::new(
                                        request
                                            .amount_atoms
                                            .map(|atoms| app.format_amount(atoms))
                                            .unwrap_or_else(|| {
                                                String::from("(no amount requested)")
                                            }),
                                    )
                                    .monospace(),
                                );
                                ui.end_row();
                            });
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(6.0);
                    }
                });
            if let Some(sequence) = clicked_sequence {
                app.select_receive_request(sequence);
            }
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled_ui(selected_request.is_some(), |ui| {
                    widgets::icon_button(ui, resources::copy_icon(15.0), "Copy selected address")
                })
                .inner
                .clicked()
            {
                if let Some(request) = &selected_request {
                    DesktopApp::copy_text(ui, request.address.clone());
                }
            }
            if ui
                .add_enabled(selected_request.is_some(), egui::Button::new("Remove"))
                .clicked()
            {
                app.remove_selected_receive_request();
            }
        });
        if let Some(request) = selected_request {
            ui.add_space(8.0);
            widgets::muted_label(ui, "Selected base56 receiving address");
            let mut selected_address = request.address;
            let selected_width = widgets::finite_widget_width(ui, 520.0, 220.0);
            let response = ui.add(
                egui::TextEdit::singleline(&mut selected_address)
                    .desired_width(selected_width)
                    .interactive(false),
            );
            response.context_menu(|ui| {
                if ui.button("Copy address").clicked() {
                    DesktopApp::copy_text(ui, selected_address.clone());
                    ui.close_menu();
                }
            });
        }
    });
}

fn render_request_form(app: &mut DesktopApp, ui: &mut egui::Ui) {
    ui.vertical(|ui| {
        ui.label(
            egui::RichText::new("Use this form to request Atho payments. All fields are optional.")
                .size(13.0),
        );
        ui.add_space(10.0);
        let field_width = (widgets::finite_available_width(ui, 620.0) - 140.0).clamp(220.0, 480.0);

        egui::Grid::new("receive_form")
            .num_columns(2)
            .spacing([12.0, 9.0])
            .min_col_width(120.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new("Label:").size(13.0).strong());
                ui.add_sized(
                    [field_width, 30.0],
                    egui::TextEdit::singleline(&mut app.receive_label)
                        .hint_text("Optional internal label"),
                );
                ui.end_row();

                ui.label(egui::RichText::new("Amount:").size(13.0).strong());
                ui.add_sized(
                    [field_width, 30.0],
                    egui::TextEdit::singleline(&mut app.receive_amount)
                        .hint_text("Amount in atoms, for example 100000000"),
                );
                ui.end_row();

                ui.label(egui::RichText::new("Message:").size(13.0).strong());
                ui.add_sized(
                    [field_width, 30.0],
                    egui::TextEdit::singleline(&mut app.receive_message)
                        .hint_text("Optional payment note"),
                );
                ui.end_row();
            });

        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_sized(
                    [190.0, 30.0],
                    egui::Button::image_and_text(
                        resources::receive_icon(14.0),
                        "Create new receiving address",
                    ),
                )
                .clicked()
            {
                app.create_receive_request();
            }
            if ui
                .add_sized(
                    [84.0, 30.0],
                    egui::Button::image_and_text(resources::clear_icon(14.0), "Clear"),
                )
                .clicked()
            {
                app.receive_label.clear();
                app.receive_amount.clear();
                app.receive_message.clear();
            }
            if !app.current_receive_address_text().is_empty()
                && widgets::icon_button(ui, resources::copy_icon(15.0), "Copy current address")
                    .clicked()
            {
                DesktopApp::copy_text(ui, app.current_receive_address_text());
            }
        });
        if !app.current_receive_address_text().is_empty() {
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(ui, "Current receiving address");
                if let Some(index) = app.wallet_current_receive_index() {
                    ui.label(
                        egui::RichText::new(format!("Wallet index R{index:04}"))
                            .monospace()
                            .color(widgets::accent()),
                    );
                }
                if let Some(row) = app.current_receive_address_row() {
                    let status = if row.used {
                        let suffix = if row.utxo_count == 1 { "UTXO" } else { "UTXOs" };
                        format!("Used - {} {}", row.utxo_count, suffix)
                    } else {
                        String::from("Unused")
                    };
                    ui.colored_label(
                        if row.used {
                            widgets::accent()
                        } else {
                            widgets::muted()
                        },
                        status,
                    );
                }
            });
            let mut address_text = app.current_receive_address_text();
            let current_address_width = widgets::finite_widget_width(ui, 520.0, 220.0);
            let response = ui.add(
                egui::TextEdit::singleline(&mut address_text)
                    .desired_width(current_address_width)
                    .interactive(false),
            );
            response.context_menu(|ui| {
                if ui.button("Copy address").clicked() {
                    DesktopApp::copy_text(ui, address_text.clone());
                    ui.close_menu();
                }
            });
        }
    });
}

fn render_receive_detail_card(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    selected_request: Option<&crate::app::ReceiveRequestRecord>,
    detail_address: Option<&str>,
) {
    widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Address request");
        ui.add_space(10.0);

        let Some(address) = detail_address else {
            widgets::muted_label(
                ui,
                "Create a receiving address or select a requested payment to show the address and QR code here.",
            );
            return;
        };

        let title = if selected_request.is_some() {
            "Selected request"
        } else {
            "Current receiving address"
        };
        ui.label(egui::RichText::new(title).strong().color(widgets::accent()));
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            if let Some(request) = selected_request {
                ui.label(
                    egui::RichText::new(format!("#{}", request.sequence))
                        .monospace()
                        .color(widgets::text()),
                );
                if !request.label.is_empty() {
                    ui.separator();
                    widgets::muted_label(ui, &request.label);
                }
                if let Some(amount_atoms) = request.amount_atoms {
                    ui.separator();
                    ui.label(
                        egui::RichText::new(app.format_amount(amount_atoms))
                            .monospace()
                            .color(widgets::muted()),
                    );
                }
            } else if let Some(index) = app.wallet_current_receive_index() {
                ui.label(
                    egui::RichText::new(format!("Wallet index R{index:04}"))
                        .monospace()
                        .color(widgets::text()),
                );
            }
        });
        if let Some(request) = selected_request {
            if !request.message.is_empty() {
                ui.add_space(4.0);
                widgets::muted_label(ui, &request.message);
            }
        }

        ui.add_space(12.0);
        let payment_uri = app.receive_payment_uri(address, selected_request);
        let typo_check = atho_core::address::address_typo_check(address).ok();
        ui.vertical_centered(|ui| {
            paint_qr_code(ui, &payment_uri, 176.0);
            ui.add_space(8.0);
            ui.label(egui::RichText::new(address).monospace());
            if let Some(check) = typo_check.as_deref() {
                ui.label(
                    egui::RichText::new(format!("Typo check: {check}"))
                        .monospace()
                        .strong(),
                );
            }
        });
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            if widgets::icon_button(ui, resources::copy_icon(15.0), "Copy address").clicked() {
                DesktopApp::copy_text(ui, address.to_owned());
            }
            if let Some(check) = typo_check.as_deref() {
                if ui.button("Copy address check").clicked() {
                    DesktopApp::copy_text(ui, check.to_owned());
                }
            }
            if ui.button("Copy payment request").clicked() {
                DesktopApp::copy_text(ui, payment_uri.clone());
            }
            if ui.button("Save QR PNG").clicked() {
                let suggested_path = app.suggested_receive_qr_export_path(address, selected_request);
                let mut dialog = FileDialog::new().add_filter("PNG", &["png"]);
                if let Some(file_name) = std::path::Path::new(&suggested_path)
                    .file_name()
                    .and_then(|name| name.to_str())
                {
                    dialog = dialog.set_file_name(file_name);
                }
                if let Some(parent) = std::path::Path::new(&suggested_path).parent() {
                    dialog = dialog.set_directory(parent);
                }
                if let Some(path) = dialog.save_file() {
                    let export_path = crate::app::normalize_png_export_path(&path.to_string_lossy())
                        .to_string_lossy()
                        .into_owned();
                    match app.export_receive_address_qr(&export_path, &payment_uri) {
                        Ok(()) => {
                            app.last_error = None;
                            app.send_status = String::from("Receive QR exported");
                        }
                        Err(err) => app.last_error = Some(err),
                    }
                }
            }
        });
    });
}

fn paint_qr_code(ui: &mut egui::Ui, payload: &str, size: f32) {
    let Ok(code) = QrCode::encode_text(payload, QrCodeEcc::Medium) else {
        widgets::muted_label(ui, "QR unavailable");
        return;
    };
    paint_encoded_qr_code(ui, &code, size);
}

fn paint_encoded_qr_code(ui: &mut egui::Ui, code: &QrCode, size: f32) {
    let module_count = code.size();
    if module_count <= 0 {
        widgets::muted_label(ui, "QR unavailable");
        return;
    }

    let quiet_zone = 2;
    let total_modules = module_count + quiet_zone * 2;
    let (response, painter) = ui.allocate_painter(egui::vec2(size, size), egui::Sense::hover());
    painter.rect_filled(response.rect, 4.0, egui::Color32::WHITE);
    let module_size = response.rect.width() / total_modules as f32;

    for y in 0..module_count {
        for x in 0..module_count {
            if !code.get_module(x, y) {
                continue;
            }
            let left = response.rect.left() + (x + quiet_zone) as f32 * module_size;
            let top = response.rect.top() + (y + quiet_zone) as f32 * module_size;
            let rect = egui::Rect::from_min_size(
                egui::pos2(left, top),
                egui::vec2(module_size, module_size),
            );
            painter.rect_filled(rect, 0.0, egui::Color32::BLACK);
        }
    }
    painter.rect_stroke(
        response.rect,
        4.0,
        egui::Stroke::new(1.0, widgets::panel_stroke()),
    );
}

fn render_address_pool_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let selected_id = egui::Id::new("address_pool_selected_address");
    let mut selected_address = ui.ctx().data(|data| data.get_temp::<String>(selected_id));
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(420.0);
        widgets::section_header(ui, "Address pool");
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            "This page shows the receive indexes currently loaded into the wallet discovery window. It is not the full keypool size.",
        );
        ui.add_space(10.0);

        let (receive_keypool_queued, change_keypool_queued) = app.wallet_keypool_depths();
        let (highest_generated_receive_index, highest_generated_change_index) =
            app.wallet_highest_generated_indices();
        let (highest_reserved_receive_index, highest_reserved_change_index) =
            app.wallet_highest_reserved_indices();
        let (next_receive_index, next_change_index) = app.wallet_next_indices();

        widgets::muted_label(
            ui,
            &format!(
                "Active scan window: {} receive indexes | Configured recovery window: {}",
                app.wallet_discovery_scan_limit,
                app.wallet_configured_recovery_window()
            ),
        );
        widgets::muted_label(
            ui,
            &format!(
                "Keypool queued: {} receive / {} change | Next derivation tips: R{:04} / C{:04}",
                receive_keypool_queued,
                change_keypool_queued,
                next_receive_index,
                next_change_index
            ),
        );
        widgets::muted_label(
            ui,
            &format!(
                "Highest generated: {} / {} | Highest reserved: {} / {}",
                highest_generated_receive_index
                    .map(|index| format!("R{index:04}"))
                    .unwrap_or_else(|| String::from("none")),
                highest_generated_change_index
                    .map(|index| format!("C{index:04}"))
                    .unwrap_or_else(|| String::from("none")),
                highest_reserved_receive_index
                    .map(|index| format!("R{index:04}"))
                    .unwrap_or_else(|| String::from("none")),
                highest_reserved_change_index
                    .map(|index| format!("C{index:04}"))
                    .unwrap_or_else(|| String::from("none")),
            ),
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app.wallet_scan_job.is_none(),
                    egui::Button::new("Scan farther"),
                )
                .clicked()
            {
                if app.advance_wallet_discovery_scan_limit() {
                    app.send_status = format!(
                        "Address window expanded to {}. Background scan queued.",
                        app.wallet_discovery_scan_limit
                    );
                    app.last_error = None;
                } else {
                    app.send_status = String::from(
                        "Address window is already at the largest built-in quick step.",
                    );
                }
            }
            widgets::muted_label(
                ui,
                "Use Settings -> Wallet Index Recovery for a custom higher index range.",
            );
        });
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            for filter in AddressPoolFilter::variants() {
                if widgets::compact_tab(
                    ui,
                    app.address_pool_filter == filter,
                    filter.label(),
                    84.0,
                )
                .clicked()
                {
                    app.address_pool_filter = filter;
                }
            }
        });

        ui.add_space(8.0);
        let total = app.receive_address_rows.len();
        let used = app.receive_address_rows.iter().filter(|row| row.used).count();
        let unused = total.saturating_sub(used);
        widgets::muted_label(
            ui,
            &format!("{total} wallet address(es) loaded, {unused} unused, {used} used"),
        );
        ui.add_space(10.0);

        let rows: Vec<usize> = app
            .receive_address_rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| app.address_pool_filter.matches(row.used).then_some(index))
            .collect();

        if rows.is_empty() {
            widgets::muted_label(ui, "No addresses match the current filter.");
            return;
        }

        let compact_rows = widgets::finite_available_width(ui, 900.0) < 600.0;
        let row_height = if compact_rows { 94.0 } else { 76.0 };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height(300.0)
            .show_rows(ui, row_height, rows.len(), |ui, visible| {
                for visible_index in visible {
                    let row = &app.receive_address_rows[rows[visible_index]];
                    let address_check = atho_core::address::address_typo_check(
                        &row.address.address,
                    )
                    .unwrap_or_else(|_| String::from("invalid-address"));
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            egui::Frame::none()
                                .fill(widgets::status_bg())
                                .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
                                .rounding(egui::Rounding::same(4.0))
                                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new(address_pool_path_label(row)).monospace().strong());
                                        ui.colored_label(widgets::muted(), address_pool_role_label(row));
                                        ui.colored_label(widgets::accent(), row.address.profile.display_name());
                                        if row.is_current {
                                            ui.colored_label(widgets::accent(), "Current");
                                        }
                                        ui.colored_label(
                                            if row.used { widgets::accent() } else { widgets::muted() },
                                            if row.used { "Used" } else { "Unused" },
                                        );
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if widgets::icon_button(ui, resources::copy_icon(15.0), "Copy address").clicked() {
                                                DesktopApp::copy_text(ui, row.address.address.clone());
                                            }
                                            if widgets::icon_button(ui, resources::copy_icon(13.0), "Copy address check").clicked() {
                                                DesktopApp::copy_text(ui, address_check.clone());
                                            }
                                        });
                                    });
                                    let address_text = if ui.available_width() < 680.0 {
                                        let address = row.address.address.as_str();
                                        match (
                                            address.get(..12),
                                            address.get(address.len().saturating_sub(10)..),
                                        ) {
                                            (Some(start), Some(end)) => format!("{start}…{end}"),
                                            _ => address.to_owned(),
                                        }
                                    } else {
                                        row.address.address.clone()
                                    };
                                    let mut open_address = false;
                                    if compact_rows {
                                        open_address = address_pool_open_button(ui, &address_text);
                                        ui.colored_label(
                                            widgets::accent(),
                                            egui::RichText::new(&address_check).monospace(),
                                        );
                                    } else {
                                        ui.horizontal(|ui| {
                                            open_address = address_pool_open_button(ui, &address_text);
                                            ui.label(
                                                egui::RichText::new(&address_check)
                                                    .monospace()
                                                    .color(widgets::accent()),
                                            )
                                            .on_hover_text("Address typo check");
                                            ui.colored_label(widgets::accent(), "›");
                                        });
                                    }
                                    if open_address {
                                        selected_address = Some(row.address.address.clone());
                                    }
                                });
                        },
                    );
                }
            });
    });
    if let Some(address) = selected_address.as_deref() {
        if let Some(row) = app
            .receive_address_rows
            .iter()
            .find(|row| row.address.address == address)
            .cloned()
        {
            render_address_pool_detail(app, ui.ctx(), &row, &mut selected_address);
        } else {
            selected_address = None;
        }
    }
    ui.ctx().data_mut(|data| {
        if let Some(address) = selected_address {
            data.insert_temp(selected_id, address);
        } else {
            data.remove::<String>(selected_id);
            data.remove::<(String, Arc<QrCode>)>(egui::Id::new("address_pool_selected_qr"));
        }
    });
}

fn address_pool_open_button(ui: &mut egui::Ui, address_text: &str) -> bool {
    ui.add(
        egui::Button::new(
            egui::RichText::new(address_text)
                .monospace()
                .color(widgets::text()),
        )
        .frame(false),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .on_hover_text("Open address details and QR code")
    .clicked()
}

fn render_address_pool_detail(
    app: &DesktopApp,
    ctx: &egui::Context,
    row: &crate::app::ReceiveAddressRow,
    selected_address: &mut Option<String>,
) {
    let address = &row.address.address;
    let qr_id = egui::Id::new("address_pool_selected_qr");
    let cached = ctx.data(|data| data.get_temp::<(String, Arc<QrCode>)>(qr_id));
    let qr = match cached {
        Some((cached_address, code)) if cached_address == *address => Some(code),
        _ => QrCode::encode_text(address, QrCodeEcc::Medium)
            .ok()
            .map(|code| {
                let code = Arc::new(code);
                ctx.data_mut(|data| data.insert_temp(qr_id, (address.clone(), Arc::clone(&code))));
                code
            }),
    };
    let check = atho_core::address::address_typo_check(&row.address.address)
        .unwrap_or_else(|_| String::from("invalid-address"));
    let mut open = true;
    egui::Window::new("Address details")
        .open(&mut open)
        .resizable(true)
        .default_width(430.0)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(format!(
                    "{} · {}",
                    address_pool_path_label(row),
                    address_pool_role_label(row)
                ))
                .strong(),
            );
            ui.label(if row.used {
                "Used address"
            } else {
                "Unused address"
            });
            if row.is_current {
                ui.colored_label(widgets::accent(), "Current receiving address");
            }
            ui.label(format!("Network: {}", app.view_model.network_label));
            ui.add_space(8.0);
            ui.label("Address");
            ui.add(egui::Label::new(egui::RichText::new(address).monospace()).wrap());
            ui.add_space(4.0);
            ui.label(format!("Typo check: {check}"));
            ui.horizontal(|ui| {
                if ui.button("Copy address").clicked() {
                    DesktopApp::copy_text(ui, address.clone());
                }
                if ui.button("Copy address check").clicked() {
                    DesktopApp::copy_text(ui, check.clone());
                }
            });
            ui.separator();
            ui.label(format!("Unspent outputs: {}", row.utxo_count));
            ui.label(format!(
                "Unspent amount: {}",
                app.format_amount(row.total_atoms)
            ));
            ui.label(format!("{} atoms", row.total_atoms));
            ui.add_space(10.0);
            if let Some(qr) = qr.as_deref() {
                ui.vertical_centered(|ui| paint_encoded_qr_code(ui, qr, 190.0));
            } else {
                widgets::muted_label(ui, "QR unavailable");
            }
        });
    if !open {
        *selected_address = None;
    }
}

fn address_pool_path_label(row: &crate::app::ReceiveAddressRow) -> String {
    let prefix = match row.address.path.kind {
        AddressKind::Receive => 'R',
        AddressKind::Change => 'C',
    };
    format!("{prefix}{:04}", row.address.path.index)
}

fn address_pool_role_label(row: &crate::app::ReceiveAddressRow) -> &'static str {
    match row.address.path.kind {
        AddressKind::Receive => "Receive",
        AddressKind::Change => "Change",
    }
}

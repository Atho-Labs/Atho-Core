// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Transaction history page with filters for wallet activity.

use crate::app::amounts::{parse_amount_to_atoms, DisplayUnit, InputUnit};
use crate::app::{widgets, DesktopApp, WalletActivityKind, WalletActivityStatus};
use eframe::egui;

const STATUS_FILTERS: &[&str] = &["All", "Pending", "Confirmed", "Reorged", "Conflicted"];
const TYPE_FILTERS: &[&str] = &["All", "Mined", "Received", "Sent"];

/// Renders the wallet transaction history page.
pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(480.0);
        let chain_synced = app.view_model.chain_synced();

        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_source("tx_date_filter")
                .selected_text(
                    STATUS_FILTERS[app.transaction_date_filter.min(STATUS_FILTERS.len() - 1)],
                )
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (index, label) in STATUS_FILTERS.iter().enumerate() {
                        ui.selectable_value(&mut app.transaction_date_filter, index, *label);
                    }
                });

            egui::ComboBox::from_id_source("tx_type_filter")
                .selected_text(
                    TYPE_FILTERS[app.transaction_type_filter.min(TYPE_FILTERS.len() - 1)],
                )
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (index, label) in TYPE_FILTERS.iter().enumerate() {
                        ui.selectable_value(&mut app.transaction_type_filter, index, *label);
                    }
                });

            ui.add_sized(
                [280.0, 28.0],
                egui::TextEdit::singleline(&mut app.transaction_search)
                    .hint_text("Enter address, transaction id, or label to search"),
            );
            let amount_unit = transaction_filter_input_unit(app.display_unit());
            let minimum_valid = app.transaction_min_amount.trim().is_empty()
                || parse_amount_to_atoms(&app.transaction_min_amount, amount_unit).is_ok();
            let minimum = ui.add_sized(
                [110.0, 28.0],
                egui::TextEdit::singleline(&mut app.transaction_min_amount)
                    .hint_text(format!("Min ({})", amount_unit.label())),
            );
            if !minimum_valid {
                minimum.on_hover_text(format!(
                    "Enter an exact positive amount in {}.",
                    amount_unit.label()
                ));
                ui.label(egui::RichText::new("⚠").strong().color(widgets::error()))
                    .on_hover_text("The minimum amount filter is not valid.");
            }
        });
        ui.add_space(8.0);
        let table_width = widgets::finite_available_width(ui, 680.0).max(680.0);
        let date_width = 142.0;
        let type_width = 82.0;
        let amount_width = 188.0;
        let label_width = (table_width - date_width - type_width - amount_width - 30.0).max(140.0);
        let rows = filtered_rows(app);
        egui::ScrollArea::horizontal()
            .id_source("transaction_history_horizontal_scroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.set_min_width(table_width);
                render_transaction_table(
                    app,
                    ui,
                    chain_synced,
                    &rows,
                    date_width,
                    type_width,
                    label_width,
                    amount_width,
                );
            });

        render_selected_transaction(app, ui);
    });
}

#[allow(clippy::too_many_arguments)]
fn render_transaction_table(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    chain_synced: bool,
    rows: &[usize],
    date_width: f32,
    type_width: f32,
    label_width: f32,
    amount_width: f32,
) {
    ui.horizontal(|ui| {
        transaction_header_cell(ui, date_width, "Date / time (UTC)");
        transaction_header_cell(ui, type_width, "Type");
        transaction_header_cell(ui, label_width, "Label");
        transaction_header_cell(ui, amount_width, "Amount");
    });
    ui.separator();
    ui.add_space(6.0);

    if rows.is_empty() {
        if !app.ui_state.connected {
            widgets::muted_label(
                ui,
                "Wallet transactions are unavailable while the node is disconnected.",
            );
        } else if !chain_synced {
            widgets::muted_label(
                ui,
                "Wallet transactions are still synchronizing with the network tip.",
            );
            widgets::muted_label(ui, "Recent mined, received, and spent entries may appear once Atho finishes synchronizing.");
        } else {
            widgets::muted_label(ui, "No wallet transactions to display.");
        }
        return;
    }

    egui::ScrollArea::vertical()
        .id_source("transaction_history_vertical_scroll")
        .auto_shrink([false, false])
        .max_height(420.0)
        .show_rows(ui, 35.0, rows.len(), |ui, visible_rows| {
            for index in visible_rows {
                let row = app.wallet_activity_rows()[rows[index]].clone();
                let selected = app
                    .selected_transaction_reference
                    .as_deref()
                    .is_some_and(|reference| reference == row.reference);
                let mut clicked = false;
                egui::Frame::none()
                    .fill(if selected {
                        widgets::toolbar_active()
                    } else {
                        egui::Color32::TRANSPARENT
                    })
                    .stroke(if selected {
                        egui::Stroke::new(1.0, widgets::accent())
                    } else {
                        egui::Stroke::NONE
                    })
                    .inner_margin(egui::Margin::symmetric(4.0, 5.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            clicked |= transaction_cell(ui, date_width, &row.when).clicked();
                            let kind_label = if matches!(
                                row.status,
                                WalletActivityStatus::Reorged | WalletActivityStatus::Conflicted
                            ) {
                                row.status.label()
                            } else {
                                row.kind.label()
                            };
                            clicked |= transaction_cell(ui, type_width, kind_label).clicked();
                            clicked |= transaction_cell(
                                ui,
                                label_width,
                                &widgets::elide_text(&row.label, 58),
                            )
                            .on_hover_text(&row.label)
                            .clicked();
                            let amount =
                                widgets::format_signed_atoms(row.amount_atoms, app.display_unit());
                            let amount_color = if row.amount_atoms < 0 {
                                widgets::error()
                            } else {
                                widgets::success()
                            };
                            clicked |= ui
                                .add_sized(
                                    [amount_width, 22.0],
                                    egui::Label::new(
                                        egui::RichText::new(amount)
                                            .monospace()
                                            .strong()
                                            .color(amount_color),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked();
                        });
                    });
                if clicked {
                    app.select_wallet_transaction(row.reference.clone());
                }
                ui.add_space(3.0);
            }
        });
}

fn transaction_header_cell(ui: &mut egui::Ui, width: f32, label: &str) {
    ui.add_sized(
        [width, 20.0],
        egui::Label::new(egui::RichText::new(label).strong().color(widgets::text())),
    );
}

fn transaction_cell(ui: &mut egui::Ui, width: f32, value: &str) -> egui::Response {
    ui.add_sized(
        [width, 22.0],
        egui::Label::new(value).sense(egui::Sense::click()),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn render_selected_transaction(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let selected = app
        .selected_transaction_reference
        .as_deref()
        .and_then(|reference| {
            app.wallet_activity_rows()
                .iter()
                .find(|row| row.reference == reference)
        })
        .cloned();
    let Some(row) = selected else {
        return;
    };

    let mut open = true;
    egui::Window::new("Transaction details")
        .id(egui::Id::new("wallet_transaction_details"))
        .open(&mut open)
        .resizable(true)
        .default_width(620.0)
        .show(ui.ctx(), |ui| {
        egui::ScrollArea::vertical().max_height(560.0).show(ui, |ui| {
    widgets::panel_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Transaction Details");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close details").clicked() {
                    app.selected_transaction_reference = None;
                }
            });
        });
        ui.add_space(8.0);
        egui::Grid::new("transaction_detail_grid")
            .num_columns(2)
            .spacing([18.0, 7.0])
            .show(ui, |ui| {
                widgets::muted_label(ui, "Status");
                ui.label(row.status.label());
                ui.end_row();
                widgets::muted_label(ui, match row.status {
                    WalletActivityStatus::Confirmed => "Block time (local)",
                    WalletActivityStatus::Pending => "First seen (local)",
                    _ => "Reorg observed (local)",
                });
                ui.label(row.timestamp_unix.map(crate::app::recent_blocks::local_timestamp)
                    .unwrap_or_else(|| String::from("Unavailable for older history")));
                ui.end_row();
                widgets::muted_label(ui, "Confirmations");
                ui.label(row.confirmations.to_string());
                ui.end_row();
                widgets::muted_label(ui, "Settlement");
                ui.label(if row.settlement_eligible {
                    String::from("Ready")
                } else if row.settlement_quarantined {
                    format!(
                        "Quarantined ({} of {} confirmations)",
                        row.confirmations, row.settlement_confirmations_required
                    )
                } else {
                    String::from("Not ready")
                });
                ui.end_row();
                if let Some(reason) = row.settlement_quarantine_reason.as_deref() {
                    widgets::muted_label(ui, "Settlement reason");
                    ui.label(settlement_quarantine_reason_label(reason));
                    ui.end_row();
                }
                if let Some(status) = row.fast_settlement_status.as_deref() {
                    widgets::muted_label(ui, "Fast assurance");
                    ui.label(if row.fast_settlement_eligible {
                        String::from("Eligible (advisory)")
                    } else {
                        fast_settlement_status_label(status).to_string()
                    });
                    ui.end_row();
                }
                widgets::muted_label(ui, "Block height");
                ui.label(if row.height == 0 {
                    String::from("Not mined")
                } else {
                    row.height.to_string()
                });
                ui.end_row();
                widgets::muted_label(ui, "Type");
                ui.label(row.kind.label());
                ui.end_row();
                widgets::muted_label(ui, "Amount");
                widgets::amount_value(
                    ui,
                    &widgets::format_signed_atoms(row.amount_atoms, app.display_unit()),
                );
                ui.end_row();
                if let Some(fee_atoms) = row.fee_atoms {
                    widgets::muted_label(ui, "Network fee");
                    ui.monospace(app.format_fee_amount(fee_atoms));
                    ui.end_row();
                }
                widgets::muted_label(ui, "Label");
                ui.label(if row.label.trim().is_empty() {
                    "-"
                } else {
                    &row.label
                });
                ui.end_row();
                if let Some(details) = row.reorg_details.as_deref() {
                    widgets::muted_label(ui, "Reorg details");
                    ui.label(details);
                    ui.end_row();
                }
            });
        ui.add_space(14.0);
        widgets::section_header(ui, "Payment route");
        widgets::muted_label(
            ui,
            "UTXO payments can use several input sources. These are previous-output addresses, not a cryptographically authenticated personal identity.",
        );
        ui.add_space(8.0);
        if row.kind == WalletActivityKind::Mined {
            render_address_group(ui, "From · protocol issuance", &[], "Newly mined coins have no sender address.");
        } else {
            let empty_message = if app.selected_transaction_unresolved_inputs > 0 {
                "Source unavailable because one or more previous transactions were not retained by this node."
            } else {
                "No address-encoded input source was found."
            };
            render_address_group(
                ui,
                "From · input sources",
                &app.selected_transaction_input_addresses,
                empty_message,
            );
            if app.selected_transaction_unresolved_inputs > 0
                && !app.selected_transaction_input_addresses.is_empty()
            {
                widgets::muted_label(
                    ui,
                    &format!(
                        "{} additional input source(s) could not be resolved from retained history.",
                        app.selected_transaction_unresolved_inputs
                    ),
                );
            }
        }
        ui.add_space(8.0);
        let destination_addresses = row
            .outputs
            .iter()
            .map(|output| output.address.clone())
            .collect::<Vec<_>>();
        render_address_group(
            ui,
            "To · transaction outputs",
            &destination_addresses,
            "No address-encoded outputs were recorded.",
        );
        if !row.outputs.is_empty() {
            ui.add_space(12.0);
            widgets::section_header(ui, "Transaction outputs");
            widgets::muted_label(ui, "These are outputs recorded by the transaction. Wallet-owned outputs may include change.");
            ui.add_space(6.0);
            for (index, output) in row.outputs.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("#{}", index));
                    ui.label(if output.wallet_owned { "Wallet" } else { "External" });
                    ui.monospace(&output.address);
                    ui.monospace(widgets::format_signed_atoms(
                        output.amount_atoms as i128,
                        app.display_unit(),
                    ));
                });
            }
        }
        ui.add_space(10.0);
        ui.label(egui::RichText::new("Transaction ID").strong());
        let mut reference = row.reference.clone();
        ui.add(
            egui::TextEdit::multiline(&mut reference)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace)
                .interactive(false),
        );
        if ui.button("Copy transaction ID").clicked() {
            DesktopApp::copy_text(ui, row.reference.clone());
        }
    });
        });
    });
    if !open {
        app.selected_transaction_reference = None;
    }
}

fn render_address_group(ui: &mut egui::Ui, title: &str, addresses: &[String], empty: &str) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(title).strong());
                if !addresses.is_empty() && ui.small_button("Copy all").clicked() {
                    DesktopApp::copy_text(ui, addresses.join("\n"));
                }
            });
            ui.add_space(6.0);
            if addresses.is_empty() {
                widgets::muted_label(ui, empty);
                return;
            }
            for (index, address) in addresses.iter().enumerate() {
                if index > 0 {
                    ui.add_space(4.0);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(egui::RichText::new(address).monospace()).wrap());
                    if ui.small_button("Copy").clicked() {
                        DesktopApp::copy_text(ui, address.clone());
                    }
                });
            }
        });
}

fn settlement_quarantine_reason_label(reason: &str) -> &str {
    match reason {
        "unconfirmed" => "Awaiting first confirmation",
        "awaiting_confirmations" => "Awaiting settlement confirmations",
        "immature_coinbase" => "Mining reward is not mature",
        "reorg_reconfirmation" => "Reconfirming after a reorg",
        "reorged" => "Disconnected by a reorg",
        "conflicted" => "Conflicted with another spend",
        _ => "Settlement review required",
    }
}

fn fast_settlement_status_label(status: &str) -> &str {
    match status {
        "fast_settlement_disabled" => "Disabled by local policy",
        "transaction_not_canonical" | "transaction_unconfirmed" => "Not confirmed",
        "active_competing_fork_observed" => "Competing fork observed",
        "validated_conflicting_transaction_observed" => "Conflicting spend observed",
        "independent_observer_quorum_not_met" => "Observer quorum not met",
        "tip_convergence_window_incomplete" => "Waiting for network convergence",
        "insufficient_peer_network_diversity" => "Peer diversity below policy",
        "network_hashrate_below_policy_minimum" => "Hashrate below policy",
        "observed_mining_concentration_above_limit" => "Mining concentration above policy",
        "recent_reorg_within_policy_window" | "reorg_settlement_guard_active" => {
            "Reorg review active"
        }
        _ => "Conservative confirmations required",
    }
}

/// Applies the current filter/search state to wallet activity rows.
fn filtered_rows(app: &DesktopApp) -> Vec<usize> {
    let search = app.transaction_search.trim().to_ascii_lowercase();
    let min_amount = parse_amount_to_atoms(
        app.transaction_min_amount.trim(),
        transaction_filter_input_unit(app.display_unit()),
    )
    .ok();

    app.wallet_activity_rows()
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            (app.transaction_date_filter == 0
                || matches!(
                    (app.transaction_date_filter, row.status),
                    (1, WalletActivityStatus::Pending)
                        | (2, WalletActivityStatus::Confirmed)
                        | (3, WalletActivityStatus::Reorged)
                        | (4, WalletActivityStatus::Conflicted)
                ))
                && (app.transaction_type_filter == 0
                    || matches!(
                        (app.transaction_type_filter, row.kind),
                        (1, WalletActivityKind::Mined)
                            | (2, WalletActivityKind::Received)
                            | (3, WalletActivityKind::Sent)
                    ))
                && min_amount
                    .map(|min| row.amount_atoms.unsigned_abs() >= min as u128)
                    .unwrap_or(true)
                && (search.is_empty()
                    || row.label.to_ascii_lowercase().contains(&search)
                    || row
                        .wallet_addresses
                        .iter()
                        .any(|address| address.to_ascii_lowercase().contains(&search))
                    || row
                        .external_output_addresses
                        .iter()
                        .any(|address| address.to_ascii_lowercase().contains(&search))
                    || row.reference.to_ascii_lowercase().contains(&search))
        })
        .map(|(index, _)| index)
        .collect()
}

fn transaction_filter_input_unit(display_unit: DisplayUnit) -> InputUnit {
    match display_unit {
        DisplayUnit::Auto | DisplayUnit::Atho => InputUnit::Atho,
        DisplayUnit::MilliAtho => InputUnit::MilliAtho,
        DisplayUnit::MicroAtho => InputUnit::MicroAtho,
        DisplayUnit::NanoAtho | DisplayUnit::Atom => InputUnit::Atom,
    }
}

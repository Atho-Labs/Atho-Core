// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Wallet summary page showing balances, sync hints, and recent activity.

use crate::app::amounts::DisplayUnit;
use crate::app::{widgets, DesktopApp, NavTab, WalletActivityStatus};
use crate::resources;
use eframe::egui;
use std::time::{SystemTime, UNIX_EPOCH};

/// Renders the overview page for the active wallet.
pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let summary = app.wallet_balance_summary().clone();
    // The overview only renders six entries. Cloning the complete wallet
    // history here made every UI frame proportional to account age and caused
    // visible stalls for high-activity mining wallets.
    let mut rows = app
        .wallet_activity_rows()
        .iter()
        .take(128)
        .filter(|row| {
            !matches!(
                row.status,
                WalletActivityStatus::Reorged | WalletActivityStatus::Conflicted
            )
        })
        .take(5)
        .cloned()
        .collect::<Vec<_>>();
    if let Some(reorg) = app.wallet_activity_rows().iter().take(128).find(|row| {
        matches!(
            row.status,
            WalletActivityStatus::Reorged | WalletActivityStatus::Conflicted
        )
    }) {
        rows.push(reorg.clone());
    }
    if rows.is_empty() {
        rows = app.wallet_activity_rows().iter().take(6).cloned().collect();
    }
    rows.sort_by(|left, right| {
        right
            .timestamp_unix
            .cmp(&left.timestamp_unix)
            .then_with(|| right.height.cmp(&left.height))
    });
    let stacked = widgets::finite_available_width(ui, 760.0) < 760.0;
    let chain_synced = app.view_model.chain_synced();
    let wallet_loaded = app.wallet_public_view_available();

    let selected = if stacked {
        render_balances_panel(app, ui, &summary);
        ui.add_space(8.0);
        render_recent_transactions(
            ui,
            app.ui_state.connected,
            chain_synced,
            wallet_loaded,
            app.display_unit(),
            &rows,
        )
    } else {
        let mut selected = None;
        ui.columns(2, |columns| {
            render_balances_panel(app, &mut columns[0], &summary);
            selected = render_recent_transactions(
                &mut columns[1],
                app.ui_state.connected,
                chain_synced,
                wallet_loaded,
                app.display_unit(),
                &rows,
            );
        });
        selected
    };
    if let Some(reference) = selected {
        app.select_wallet_transaction(reference);
        app.active_tab = NavTab::Transactions;
    }
}

fn render_balances_panel(
    app: &DesktopApp,
    ui: &mut egui::Ui,
    summary: &crate::app::WalletBalanceSummary,
) {
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(252.0);
        let chain_synced = app.view_model.chain_synced();
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Balances");
            widgets::info_icon(ui).on_hover_ui(|ui| {
                ui.label("Combined balances across this wallet's enabled profiles. Automatic Send chooses the lowest-estimated-fee profile that covers a payment. Each transaction uses one input profile; switching profiles does not move coins.");
                for profile in [atho_wallet::wallet::WalletProfile::StandardFalcon512, atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s] {
                    if !app.wallet_ref().is_some_and(|wallet| wallet.supports_profile(profile)) { continue; }
                    let owned = app.wallet_owned_utxos_cache.iter().filter(|utxo| {
                        atho_core::address::authorization_profile_from_locking_script(&utxo.locking_script) == Some(profile.authorization_profile())
                    }).cloned().collect::<Vec<_>>();
                    let balance = super::super::wallet_ledger::summarize_wallet_utxos(&owned, app.view_model.block_count, app.wallet_min_confirmations());
                    ui.label(format!("{}: {} available · {} pending", profile.display_name(), app.format_amount(balance.available_atoms), app.format_amount(balance.pending_atoms)));
                }
                ui.small("Confirmed UTXO breakdown from the last scan; pending transaction effects may differ. Wait for scan completion after recovery.");
            });
            if !app.ui_state.connected || !chain_synced {
                ui.add_space(8.0);
                let _ = ui.add(resources::warning_icon(20.0));
            }
        });
        ui.add_space(10.0);

        if let Some(wallet) = app.wallet_ref() {
            ui.horizontal_wrapped(|ui| {
                for profile in [atho_wallet::wallet::WalletProfile::StandardFalcon512, atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s] {
                    if !wallet.supports_profile(profile) { continue; }
                    let amount = app.wallet_utxos_cache.iter().filter(|utxo| atho_core::address::authorization_profile_from_locking_script(&utxo.locking_script) == Some(profile.authorization_profile())).fold(0u64, |sum, utxo| sum.saturating_add(utxo.value_atoms));
                    ui.label(format!("{} available: {}", profile.display_name(), app.format_amount(amount)));
                }
            });
            ui.add_space(8.0);
        }

        egui::Grid::new("overview_balances")
            .num_columns(2)
            .spacing([18.0, 16.0])
            .min_col_width(160.0)
            .show(ui, |ui| {
                widgets::row_label(ui, "Available:");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if app.wallet_public_view_available() {
                        widgets::amount_value(ui, &app.format_amount(summary.available_atoms));
                    } else {
                        widgets::row_value(ui, "Open wallet");
                    }
                });
                ui.end_row();

                widgets::row_label(ui, "Pending:");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if app.wallet_public_view_available() {
                        widgets::amount_value(ui, &app.format_amount(summary.pending_atoms));
                    } else {
                        widgets::row_value(ui, "Open wallet");
                    }
                });
                ui.end_row();

                widgets::row_label(ui, "Total:");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if app.wallet_public_view_available() {
                        widgets::amount_value(ui, &app.format_amount(summary.total_atoms));
                    } else {
                        widgets::row_value(ui, "Open wallet");
                    }
                });
                ui.end_row();
            });

        if !app.wallet_public_view_available() {
            ui.add_space(12.0);
            widgets::muted_label(ui, "Open or unlock a wallet to display balances.");
        } else if !app.ui_state.connected {
            ui.add_space(12.0);
            widgets::muted_label(
                ui,
                "Wallet balances are unavailable until the local node reconnects.",
            );
        } else if !chain_synced {
            ui.add_space(12.0);
            widgets::muted_label(
                ui,
                "Wallet balances may still change while Atho is synchronizing to the network tip.",
            );
        } else if app.wallet_scan_job.is_some() {
            ui.add_space(12.0);
            widgets::loading_row(ui, "Refreshing wallet balances and history...");
        }

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(12.0);
        render_miner_feedback(app, ui);
    });
}

fn render_miner_feedback(app: &DesktopApp, ui: &mut egui::Ui) {
    widgets::section_header(ui, "Miner feedback");
    ui.add_space(8.0);

    let runtime = app
        .mining_job
        .as_ref()
        .map(|job| {
            format!(
                "Running ({})",
                format_duration(job.started_at.elapsed().as_secs())
            )
        })
        .unwrap_or_else(|| String::from("Idle"));
    let last_mined = match (app.last_mined_height, app.last_mined_at_unix) {
        (Some(height), Some(at_unix)) => format!("#{} • {}", height, format_age(at_unix)),
        (Some(height), None) => format!("#{height}"),
        _ => String::from("No blocks yet"),
    };
    let last_hash = app
        .last_mined_block_hash
        .map(|hash| widgets::short_hash(&hash))
        .unwrap_or_else(|| String::from("Unavailable"));
    let hashes_per_second = format_hashrate(app.view_model.estimated_hashrate_hps);

    egui::Grid::new("overview_miner_feedback")
        .num_columns(2)
        .spacing([18.0, 10.0])
        .min_col_width(150.0)
        .show(ui, |ui| {
            widgets::row_label(ui, "Local miner:");
            widgets::row_value(ui, &runtime);
            ui.end_row();

            widgets::row_label(ui, "Last local block:");
            ui.label(
                egui::RichText::new(last_mined)
                    .size(12.0)
                    .color(widgets::text()),
            );
            ui.end_row();

            widgets::row_label(ui, "Local block hash:");
            ui.label(
                egui::RichText::new(last_hash)
                    .size(12.0)
                    .monospace()
                    .color(widgets::accent()),
            );
            ui.end_row();

            widgets::row_label(ui, "Network estimate:");
            widgets::row_value(ui, &hashes_per_second);
            ui.end_row();
        });
}

fn format_duration(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds}s");
    }
    if seconds < 3600 {
        return format!("{}m {}s", seconds / 60, seconds % 60);
    }
    format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
}

fn format_age(recorded_at_unix: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(recorded_at_unix);
    let age = now.saturating_sub(recorded_at_unix);
    if age < 60 {
        format!("{age}s ago")
    } else if age < 3600 {
        format!("{}m ago", age / 60)
    } else {
        format!("{}h ago", age / 3600)
    }
}

fn format_hashrate(hps: u64) -> String {
    const UNITS: [&str; 5] = ["H/s", "KH/s", "MH/s", "GH/s", "TH/s"];
    if hps == 0 {
        return String::from("0 H/s");
    }

    let mut value = hps as f64;
    let mut unit = 0usize;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{} {}", value.round() as u64, UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn render_recent_transactions(
    ui: &mut egui::Ui,
    connected: bool,
    chain_synced: bool,
    wallet_loaded: bool,
    display_unit: DisplayUnit,
    rows: &[crate::app::WalletActivityRow],
) -> Option<String> {
    let mut selected = None;
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_height(252.0);
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Recent transactions");
            if !connected || !chain_synced {
                ui.add_space(8.0);
                let _ = ui.add(resources::warning_icon(20.0));
            }
        });
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            ui.add_sized([136.0, 18.0], egui::Label::new(egui::RichText::new("Date / time").strong()));
            ui.add_sized([86.0, 18.0], egui::Label::new(egui::RichText::new("Type").strong()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.strong("Amount");
            });
        });
        ui.separator();
        ui.add_space(8.0);

        if rows.is_empty() {
            if !wallet_loaded {
                widgets::muted_label(ui, "Open or unlock a wallet to display recent activity.");
            } else if !connected {
                widgets::muted_label(ui, "Wallet history is unavailable while the node is disconnected.");
                widgets::muted_label(ui, "Reconnect to Atho Core to refresh recent activity.");
            } else if !chain_synced {
                widgets::muted_label(ui, "Wallet history is still synchronizing.");
                widgets::muted_label(
                    ui,
                    "Recent transactions and balances may still change until Atho reaches the network tip.",
                );
            } else {
                widgets::muted_label(ui, "No transactions to show");
                widgets::muted_label(
                    ui,
                    "Mine, receive, or spend coins to populate wallet activity.",
                );
            }
            return;
        }

        for (index, row) in rows.iter().take(6).enumerate() {
            ui.horizontal(|ui| {
                let when = ui.add_sized(
                    [136.0, 18.0],
                    egui::Label::new(
                        egui::RichText::new(&row.when)
                            .size(12.5)
                            .color(widgets::muted()),
                    ).sense(egui::Sense::click()),
                ).on_hover_cursor(egui::CursorIcon::PointingHand);
                let kind_label = if matches!(row.status, WalletActivityStatus::Reorged | WalletActivityStatus::Conflicted) {
                    row.status.label()
                } else {
                    row.kind.label()
                };
                let kind = ui.add_sized([86.0, 18.0], egui::Label::new(kind_label).sense(egui::Sense::click()))
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if when.clicked() || kind.clicked() {
                    selected = Some(row.reference.clone());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let amount_color = if row.amount_atoms < 0 {
                        widgets::error()
                    } else {
                        widgets::success()
                    };
                    if ui.add(egui::Label::new(
                        egui::RichText::new(widgets::format_signed_atoms(row.amount_atoms, display_unit))
                            .size(13.0).monospace().strong().color(amount_color)
                    ).sense(egui::Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        selected = Some(row.reference.clone());
                    }
                });
            });
            let label_width = widgets::finite_widget_width(ui, 420.0, 120.0);
            let response = ui.add_sized(
                [label_width, 18.0],
                egui::Label::new(
                    egui::RichText::new(&row.label)
                        .size(12.5)
                        .color(widgets::text()),
                )
                .truncate().sense(egui::Sense::click()),
            ).on_hover_cursor(egui::CursorIcon::PointingHand);
            if response.clicked() {
                selected = Some(row.reference.clone());
            }
            if response.hovered() {
                response.on_hover_text(&row.label);
            }
            if index + 1 < rows.len().min(6) {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
            }
        }
    });
    selected
}

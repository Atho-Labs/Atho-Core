// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Settings page for wallet metadata, node controls, and diagnostics.

use crate::app::{
    mnemonic_ui, widgets, CreateWalletForm, DebugWindowTab, DesktopApp, ImportWalletForm,
    LaunchPage, NodeResourceProfile, SettingsSection,
};
use atho_core::constants::{
    DEFAULT_SAFE_CONFIRMATIONS, DEFAULT_WALLET_MIN_CONFIRMATIONS, HIGH_VALUE_CONFIRMATIONS,
};
use atho_node::mining_backend::MiningBackendKind;
use atho_rpc::response::{NetworkPeerDiagnostics, NetworkPeerDirection};
use atho_wallet::hd::AddressKind;
use atho_wallet::wallet::WalletAddress;
use eframe::egui;
use rfd::FileDialog;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Renders the settings page for the active wallet and node session.
fn render_mining_payout_controls(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::section_header(ui, "Reward destination");
    widgets::muted_label(ui, "Choose a prepared wallet address without deriving a new key. Changes apply to the next mining template; stop mining before editing payout settings.");
    let editable = !app.ui_state.generate_coins
        && app.mining_job.is_none()
        && app.wallet_preparation_job.is_none()
        && !app.authorization_pending();
    ui.add_enabled_ui(editable, |ui| {
        if let Some(wallet) = app.wallet_ref() {
            let selector = egui::Id::new("mining_payout_profile");
            let mut profile = ui.ctx().data_mut(|data| data.get_temp::<atho_wallet::wallet::WalletProfile>(selector)).unwrap_or(wallet.profile);
            if !wallet.supports_profile(profile) { profile = wallet.profile; }
            ui.horizontal_wrapped(|ui| {
                ui.label("Reward profile");
                for candidate in [atho_wallet::wallet::WalletProfile::StandardFalcon512, atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s] {
                    if wallet.supports_profile(candidate) { ui.selectable_value(&mut profile, candidate, candidate.display_name()); }
                }
            });
            ui.ctx().data_mut(|data| data.insert_temp(selector, profile));
            let choices = app.wallet_addresses_cache.iter()
                .filter(|address| address.path.kind == AddressKind::Receive && address.profile == profile)
                .take(128).cloned().collect::<Vec<_>>();
            egui::ComboBox::from_id_source("mining_prepared_reward_address")
                .selected_text("Choose a prepared address…")
                .width(340.0_f32.min(ui.available_width()))
                .show_ui(ui, |ui| {
                    for address in choices {
                        let label = format!("{} · R{} · {}", address.profile.display_name(), address.path.index, widgets::elide_text(&address.address, 32));
                        if ui.selectable_label(app.mining_payout_draft.address == address.address, label).on_hover_text(&address.address).clicked() {
                            app.mining_payout_draft.address = address.address;
                        }
                    }
                });
        } else { widgets::muted_label(ui, "Unlock your wallet to choose its prepared profile addresses."); }
        widgets::text_input(ui, &mut app.mining_payout_draft.address, "Same-network reward address");
        if let Ok(check) = atho_core::address::address_typo_check(app.mining_payout_draft.address.trim()) {
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(ui, "Reward address check");
                ui.label(egui::RichText::new(check).monospace().strong());
            });
        }
        let mut external = app.mining_payout_draft.external;
        if ui.checkbox(&mut external, "Advanced: allow external reward addresses").changed() {
            app.mining_payout_draft.external = external;
            if external { app.mining_payout_draft.rotate = false; }
        }
        if external { ui.colored_label(widgets::warning(), "External payout enabled: rewards may not belong to this wallet and cannot be recovered by its phrase. Check the full address and network independently. External payout requires rotation off."); }
        let mut rotate = app.mining_payout_draft.rotate;
        if ui.checkbox(&mut rotate, "Rotate reward address after every accepted local block").changed() {
            app.mining_payout_draft.rotate = rotate;
        }
        let mut mode = app.mining_payout_draft.profile;
        egui::ComboBox::from_id_source("mining_rotation_profile")
            .selected_text(mode.label())
            .show_ui(ui, |ui| {
                use super::super::amounts::MiningRotationProfile;
                for candidate in [MiningRotationProfile::Current, MiningRotationProfile::Lattice, MiningRotationProfile::Hash, MiningRotationProfile::Mixed] {
                    let supported = app.wallet_ref().is_some_and(|wallet| {
                        use atho_wallet::wallet::WalletProfile::{StandardFalcon512 as Lattice, HashSlhDsaShake128s as Hash};
                        match candidate { MiningRotationProfile::Current => true, MiningRotationProfile::Lattice => wallet.supports_profile(Lattice), MiningRotationProfile::Hash => wallet.supports_profile(Hash), MiningRotationProfile::Mixed => wallet.supports_profile(Lattice) && wallet.supports_profile(Hash) }
                    });
                    if supported { ui.selectable_value(&mut mode, candidate, candidate.label()); }
                }
            });
        app.mining_payout_draft.profile = mode;
        widgets::muted_label(ui, "Edits are a draft only. Current mining settings do not change until you authorize this exact address and rotation policy with your wallet password.");
        if ui.button("Review and authorize payout settings...").clicked() {
            let mut settings = app.mining_payout_draft.clone();
            settings.address = settings.address.trim().to_owned();
            match app.validate_payout_settings(&settings) {
                Ok(()) => app.request_authorization(super::super::authorization::Action::Payout(settings)),
                Err(error) => app.last_error = Some(error),
            }
        }
        widgets::muted_label(ui, "The first reward uses the address above. Rotation mode applies after each accepted local block without changing the spending profile. Fresh addresses are reserved and saved in a background worker before mining resumes. Locked/background mining cycles its bounded prepared pool and may reuse addresses; mixed mode there means both prepared profiles, not fresh alternation. A fixed owner lets multiple inputs share a signature. This is address hygiene, not transaction privacy.");
    });
}

pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    render_settings_navigation(app, ui);
    ui.add_space(14.0);

    if app.settings_section == SettingsSection::Appearance {
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Appearance");
            ui.add_space(8.0);
            widgets::muted_label(ui, "Choose the same Atho layout in a light or dark palette. This setting is saved on this device and does not affect your wallet or node.");
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if widgets::compact_tab(ui, !app.dark_mode(), "Light", 110.0).clicked() {
                    app.set_dark_mode(false);
                }
                if widgets::compact_tab(ui, app.dark_mode(), "Dark", 110.0).clicked() {
                    app.set_dark_mode(true);
                }
            });
            ui.add_space(16.0);
            ui.separator();
            ui.add_space(12.0);
            widgets::section_header(ui, "Accessibility");
            ui.add_space(8.0);
            let mut high_contrast = app.high_contrast();
            if ui
                .checkbox(&mut high_contrast, "Increase interface contrast")
                .changed()
            {
                app.set_high_contrast(high_contrast);
            }
            widgets::muted_label(
                ui,
                "Strengthens borders, secondary text, and focus colors in both themes.",
            );
            ui.add_space(8.0);
            let mut reduce_motion = app.reduce_motion();
            if ui
                .checkbox(&mut reduce_motion, "Reduce nonessential motion")
                .changed()
            {
                app.set_reduce_motion(reduce_motion);
            }
            widgets::muted_label(
                ui,
                "Uses static progress indicators while preserving live status updates.",
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Text size");
                let current = app.text_scale_percent();
                for (label, percent) in [("Default", 100), ("Large", 115), ("Larger", 130)] {
                    if widgets::compact_tab(ui, current == percent, label, 92.0).clicked() {
                        app.set_text_scale_percent(percent);
                    }
                }
            });
        });
    }

    if app.settings_section == SettingsSection::Wallet {
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Wallet");
        ui.add_space(12.0);
        egui::Grid::new("settings_wallet_summary")
            .num_columns(2)
            .spacing([22.0, 8.0])
            .min_col_width(130.0)
            .show(ui, |ui| {
                wallet_summary_row(ui, "Wallet name", &app.wallet_display_name());
                wallet_summary_row(ui, "Network", &app.view_model.network_label);
                widgets::muted_label(ui, "Wallet file");
                widgets::elided_label(ui, &app.wallet_file_label(), 72);
                ui.end_row();
                wallet_summary_row(ui, "Receive addresses", &app.ui_state.wallet_snapshot.receive_count.to_string());
                wallet_summary_row(ui, "Change addresses", &app.ui_state.wallet_snapshot.change_count.to_string());
                wallet_summary_row(ui, "Recovery window", &app.wallet_configured_recovery_window().to_string());
                wallet_summary_row(ui, "Active scan window", &app.wallet_discovery_scan_limit.to_string());
            });
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(12.0);
        if app.wallet_path.is_some() {
            ui.label("Wallet name");
            if app.current_wallet_name.is_none() {
                app.current_wallet_name = Some(app.wallet_display_name());
            }
            if let Some(wallet_name) = app.current_wallet_name.as_mut() {
                widgets::text_input(ui, wallet_name, "Wallet 1");
            }
            ui.add_space(8.0);
            if ui
                .add_enabled(app.wallet.is_some(), egui::Button::new("Save Wallet Name"))
                .clicked()
            {
                match app.rename_current_wallet() {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = String::from("Wallet name saved");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            ui.add_space(12.0);
        }
        widgets::section_header(ui, "Wallet actions");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Create Wallet").clicked() {
                app.create_form = CreateWalletForm::new(app.connection.network());
                let _ = app.generate_create_mnemonic();
                app.launch_page = LaunchPage::CreateWallet;
                app.clear_wallet_state();
            }
            if ui.button("Import Wallet").clicked() {
                app.import_form = ImportWalletForm::new(app.connection.network());
                app.launch_page = LaunchPage::ImportWallet;
                app.clear_wallet_state();
            }
        });
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(12.0);
        widgets::section_header(ui, "Spending policy");
        ui.add_space(8.0);
        ui.label(format!("Reward rotation: {}", if app.ui_state.rotate_coinbase_address { "enabled" } else { "off" }));
        if ui.button("Configure and authorize reward rotation...").clicked() {
            app.settings_section = SettingsSection::Mining;
        }
        widgets::muted_label(
            ui,
            "Off by default. Each fresh reward address creates a distinct owner group when spending. Hash address generation is slower, and rotation increases signing work, transaction size, and recovery scan requirements.",
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Spendable confirmations");
            let current_confirmations = app.wallet_min_confirmations();
            let mut selected_confirmations = current_confirmations;
            egui::ComboBox::from_id_source("wallet_min_confirmations_preset")
                .selected_text(confirmation_count_label(current_confirmations))
                .show_ui(ui, |ui| {
                    let mut presets = vec![
                        1,
                        DEFAULT_WALLET_MIN_CONFIRMATIONS,
                        DEFAULT_SAFE_CONFIRMATIONS,
                        HIGH_VALUE_CONFIRMATIONS,
                        100,
                    ];
                    presets.sort_unstable();
                    presets.dedup();
                    for confirmations in presets {
                        ui.selectable_value(
                            &mut selected_confirmations,
                            confirmations,
                            confirmation_count_label(confirmations),
                        );
                    }
                });
            if selected_confirmations != current_confirmations {
                app.set_wallet_min_confirmations(selected_confirmations);
            }
            let mut custom_confirmations = app.wallet_min_confirmations();
            if ui
                .add(
                    egui::DragValue::new(&mut custom_confirmations)
                        .range(1..=10_000)
                        .speed(1.0),
                )
                .changed()
            {
                app.set_wallet_min_confirmations(custom_confirmations);
            }
        });
        widgets::muted_label(
            ui,
            "Normal transactions remain consensus-valid at 1 confirmation. This wallet setting controls when received outputs are shown as available and selected for spending.",
        );
    });

        ui.add_space(14.0);
        render_message_signatures(app, ui);

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Known Wallets");
            ui.add_space(12.0);
            let entries = app.wallet_registry_entries();
            if entries.is_empty() {
                widgets::muted_label(ui, "No saved wallets are registered yet.");
            } else {
                for entry in entries {
                    let is_current = app.wallet_path_matches(&entry.wallet_path);
                    let is_available = app.wallet_path_is_available(&entry.wallet_path);
                    egui::Frame::none()
                        .fill(widgets::shell_bg())
                        .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
                        .inner_margin(egui::Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new(&entry.wallet_name)
                                            .size(14.0)
                                            .strong()
                                            .color(widgets::text()),
                                    );
                                    widgets::muted_label(
                                        ui,
                                        &format!(
                                            "{} words · updated {}",
                                            if entry.word_count > 0 {
                                                entry.word_count.to_string()
                                            } else {
                                                String::from("unknown")
                                            },
                                            format_recent(Some(entry.updated_at_unix))
                                        ),
                                    );
                                    if !is_available {
                                        ui.colored_label(
                                            widgets::warning(),
                                            "Wallet file currently unavailable",
                                        );
                                    }
                                    widgets::muted_label(ui, &entry.wallet_path);
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Copy Path").clicked() {
                                            DesktopApp::copy_text(ui, entry.wallet_path.clone());
                                        }
                                        if ui
                                            .add_enabled(
                                                is_available && !is_current,
                                                egui::Button::new("Switch"),
                                            )
                                            .clicked()
                                        {
                                            if let Err(err) =
                                                app.begin_wallet_switch(&entry.wallet_path)
                                            {
                                                app.last_error = Some(err);
                                            }
                                        }
                                        if ui
                                            .add_enabled(
                                                is_available,
                                                egui::Button::new(
                                                    egui::RichText::new("Delete")
                                                        .color(widgets::error()),
                                                ),
                                            )
                                            .on_hover_text(
                                                "Permanently remove this wallet after password verification",
                                            )
                                            .clicked()
                                        {
                                            app.open_wallet_delete_dialog(&entry);
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(8.0);
                }
            }
        });

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Wallet Index Recovery");
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "The address-pool page starts with the first discovery window for responsiveness. Raise the recovery window here when a restored wallet may have activity farther out on the derivation index.",
        );
        ui.add_space(12.0);
        let (receive_keypool_queued, change_keypool_queued) = app.wallet_keypool_depths();
        let (highest_generated_receive_index, highest_generated_change_index) =
            app.wallet_highest_generated_indices();
        let (highest_reserved_receive_index, highest_reserved_change_index) =
            app.wallet_highest_reserved_indices();
        ui.label(format!(
            "Queued keypool: {} receive / {} change",
            receive_keypool_queued, change_keypool_queued
        ));
        ui.label(format!(
            "Highest generated indexes: {} / {}",
            highest_generated_receive_index
                .map(|index| format!("R{index:04}"))
                .unwrap_or_else(|| String::from("none")),
            highest_generated_change_index
                .map(|index| format!("C{index:04}"))
                .unwrap_or_else(|| String::from("none")),
        ));
        ui.label(format!(
            "Highest reserved indexes: {} / {}",
            highest_reserved_receive_index
                .map(|index| format!("R{index:04}"))
                .unwrap_or_else(|| String::from("none")),
            highest_reserved_change_index
                .map(|index| format!("C{index:04}"))
                .unwrap_or_else(|| String::from("none")),
        ));
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Recovery window");
            ui.add_sized(
                [120.0, 28.0],
                egui::TextEdit::singleline(
                    &mut app.wallet_management_form.restore_gap_limit_input,
                ),
            );
            if ui
                .add_enabled(app.wallet.is_some(), egui::Button::new("Apply & Rescan"))
                .clicked()
            {
                match app.apply_wallet_recovery_window_setting() {
                    Ok(message) => {
                        app.last_error = None;
                        app.send_status = message;
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
        });
        widgets::muted_label(
            ui,
            "This updates the active scan immediately in memory. Export a backup or rewrite the wallet file if you want the new recovery window preserved outside this session.",
        );
    });
    }

    if app.settings_section == SettingsSection::Security {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Backup & Passphrase");
        ui.add_space(12.0);
        match app.active_wallet_file_encrypted() {
            Some(true) => {
                ui.colored_label(
                    widgets::accent(),
                    "Active wallet: encrypted at rest with authenticated AES-256-GCM",
                );
                widgets::muted_label(
                    ui,
                    "The wallet datafile is written atomically with owner-only permissions on Unix.",
                );
            }
            Some(false) => {
                ui.colored_label(
                    widgets::warning(),
                    "Active wallet: plaintext legacy/test wallet",
                );
                widgets::muted_label(
                    ui,
                    "Set a non-empty passphrase below now to encrypt this wallet file.",
                );
            }
            None => {
                widgets::muted_label(ui, "No active wallet file is available to inspect.");
            }
        }
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "Create a verified encrypted wallet backup. Recovery JSON, TXT, and QR exports below are unencrypted and contain sensitive recovery material.",
        );
        ui.add_space(12.0);
        ui.label("Current wallet password");
        let current_password_width = widgets::finite_widget_width(ui, 520.0, 180.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.wallet_management_form.current_password)
                .desired_width(current_password_width)
                .password(!app.wallet_management_form.show_passwords),
        );
        widgets::muted_label(
            ui,
            "Required before recovery material or recovery exports are made available.",
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    app.wallet.is_some(),
                    egui::Button::new("Export Encrypted Wallet Backup"),
                )
                .clicked()
            {
                let suggested = std::path::Path::new(&app.wallet_management_form.backup_path);
                let mut dialog = FileDialog::new()
                    .add_filter("Atho encrypted wallet", &["backup", "datafile"])
                    .set_file_name(
                        suggested
                            .file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or("atho-wallet.backup"),
                    );
                if let Some(parent) = suggested.parent() {
                    dialog = dialog.set_directory(parent);
                }
                if let Some(path) = dialog.save_file() {
                    let destination = crate::app::normalize_export_path(
                        path.to_string_lossy().as_ref(),
                        "backup",
                    )
                    .to_string_lossy()
                    .into_owned();
                    app.wallet_management_form.backup_path = destination.clone();
                    app.open_encrypted_backup_dialog(destination);
                }
            }
            widgets::muted_label(
                ui,
                "Choose the destination, authenticate, and export. The default keeps the current wallet password.",
            );
        });
        ui.add_space(8.0);
        ui.label(egui::RichText::new("Unencrypted recovery exports").strong());
        widgets::muted_label(
            ui,
            "These files expose the recovery phrase. Store them offline with the same care as the wallet itself.",
        );
        ui.add_space(8.0);
        ui.label("Recovery JSON path");
        render_browse_save_row(
            ui,
            &mut app.wallet_management_form.backup_json_path,
            "Save JSON as",
            Some(("JSON", &["json"])),
        );
        ui.add_space(8.0);
        ui.label("Recovery TXT path");
        render_browse_save_row(
            ui,
            &mut app.wallet_management_form.backup_text_path,
            "Save TXT as",
            Some(("Text", &["txt"])),
        );
        ui.add_space(8.0);
        ui.label("Recovery QR PNG path");
        render_browse_save_row(
            ui,
            &mut app.wallet_management_form.backup_phrase_qr_path,
            "Save PNG as",
            Some(("PNG", &["png"])),
        );
        ui.add_space(8.0);
        ui.label("New wallet passphrase");
        let backup_password_width = widgets::finite_widget_width(ui, 520.0, 180.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.wallet_management_form.backup_password)
                .desired_width(backup_password_width)
                .password(!app.wallet_management_form.show_passwords),
        );
        ui.add_space(8.0);
        ui.label("Confirm passphrase");
        let backup_confirm_width = widgets::finite_widget_width(ui, 520.0, 180.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.wallet_management_form.backup_password_confirm)
                .desired_width(backup_confirm_width)
                .password(!app.wallet_management_form.show_passwords),
        );
        ui.checkbox(
            &mut app.wallet_management_form.show_passwords,
            "Show passphrases",
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            let recovery_authenticated = app.recovery_phrase_is_revealed();
            if ui
                .add_enabled(recovery_authenticated, egui::Button::new("Export JSON"))
                .clicked()
            {
                match app.export_wallet_recovery_json(&app.wallet_management_form.backup_json_path) {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = String::from("Wallet recovery JSON exported");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            if ui
                .add_enabled(recovery_authenticated, egui::Button::new("Export TXT"))
                .clicked()
            {
                match app.export_wallet_recovery_text(&app.wallet_management_form.backup_text_path) {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = String::from("Wallet recovery TXT exported");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            if ui
                .add_enabled(recovery_authenticated, egui::Button::new("Export Phrase QR"))
                .clicked()
            {
                match app.export_wallet_recovery_phrase_qr(
                    &app.wallet_management_form.backup_phrase_qr_path,
                ) {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = String::from("Wallet recovery QR exported");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            let passphrase_action = if app.active_wallet_file_encrypted() == Some(false) {
                "Encrypt Wallet"
            } else {
                "Change Passphrase"
            };
            let plaintext_wallet = app.active_wallet_file_encrypted() == Some(false);
            if ui
                .add_enabled(
                    app.wallet.is_some()
                        && (plaintext_wallet
                            || !app.wallet_management_form.current_password.is_empty())
                        && !app.wallet_management_form.backup_password.is_empty()
                        && app.wallet_management_form.backup_password
                            == app.wallet_management_form.backup_password_confirm,
                    egui::Button::new(passphrase_action),
                )
                .clicked()
            {
                let current_password =
                    Zeroizing::new(app.wallet_management_form.current_password.clone());
                let password =
                    Zeroizing::new(app.wallet_management_form.backup_password.clone());
                let result = if plaintext_wallet {
                    app.change_wallet_passphrase(&password)
                } else {
                    // Authentication for a password change must not also
                    // enable the separate recovery-phrase reveal window.
                    app.authenticate_active_wallet_password(&current_password)
                        .and_then(|()| app.change_wallet_passphrase(&password))
                };
                match result {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = String::from("Wallet passphrase updated");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            if ui
                .add_enabled(
                    app.wallet.is_some()
                        && !app.wallet_management_form.backup_password.is_empty(),
                    egui::Button::new("Verify Backup"),
                )
                .clicked()
            {
                match app.verify_wallet_backup(
                    &app.wallet_management_form.backup_path,
                    &app.wallet_management_form.backup_password,
                ) {
                    Ok(fingerprint) => {
                        app.last_error = None;
                        app.send_status = format!(
                            "Backup verified for wallet {}",
                            &fingerprint[..12.min(fingerprint.len())]
                        );
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
        });
        widgets::muted_label(
            ui,
            "Backup export also writes a .meta.json companion file with the wallet's generated and reserved derivation index tips. Recovery phrase QR exports use a red label band so sensitive HD wallet material is easy to identify later.",
        );
    });

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Recovery Phrase");
            ui.add_space(12.0);
            if !app.recovery_phrase_is_revealed() {
                widgets::muted_label(
                    ui,
                    "Recovery material is hidden. Enter the current wallet password above, then authenticate.",
                );
                ui.add_space(10.0);
                if ui
                    .add_enabled(
                        app.wallet.is_some()
                            && !app.wallet_management_form.current_password.is_empty(),
                        egui::Button::new("Authenticate & Reveal"),
                    )
                    .clicked()
                {
                    let password =
                        Zeroizing::new(app.wallet_management_form.current_password.clone());
                    match app.reveal_recovery_phrase(&password) {
                        Ok(()) => {
                            app.wallet_management_form.current_password.zeroize();
                            app.last_error = None;
                        }
                        Err(err) => app.last_error = Some(err),
                    }
                }
            } else if let Some(phrase) = app.wallet_mnemonic_sentence() {
                let (next_receive_index, next_change_index) = app.wallet_next_indices();
                let (highest_generated_receive_index, highest_generated_change_index) =
                    app.wallet_highest_generated_indices();
                let (highest_reserved_receive_index, highest_reserved_change_index) =
                    app.wallet_highest_reserved_indices();
                widgets::muted_label(
                    ui,
                    "This wallet is unlocked. The recovery phrase is available for review.",
                );
                ui.add_space(10.0);
                if let Some(mnemonic) = app.wallet_ref().and_then(|wallet| wallet.mnemonic_phrase())
                {
                    ui.label(format!("Mnemonic words: {}", mnemonic.word_count()));
                }
                ui.label(format!(
                    "Current receive index: {}",
                    app.wallet_current_receive_index()
                        .map(|index| format!("R{index:04}"))
                        .unwrap_or_else(|| String::from("Unavailable"))
                ));
                ui.label(format!("Next receive index: R{next_receive_index:04}"));
                ui.label(format!("Next change index: C{next_change_index:04}"));
                ui.label(format!(
                    "Highest generated: {} / {}",
                    highest_generated_receive_index
                        .map(|index| format!("R{index:04}"))
                        .unwrap_or_else(|| String::from("Unavailable")),
                    highest_generated_change_index
                        .map(|index| format!("C{index:04}"))
                        .unwrap_or_else(|| String::from("Unavailable")),
                ));
                ui.label(format!(
                    "Highest reserved: {} / {}",
                    highest_reserved_receive_index
                        .map(|index| format!("R{index:04}"))
                        .unwrap_or_else(|| String::from("Unavailable")),
                    highest_reserved_change_index
                        .map(|index| format!("C{index:04}"))
                        .unwrap_or_else(|| String::from("Unavailable")),
                ));
                ui.add_space(10.0);
                let mut phrase_words = mnemonic_ui::words_from_sentence(&phrase);
                mnemonic_ui::render_word_grid(
                    ui,
                    &mut phrase_words,
                    false,
                    "settings_recovery_phrase_grid",
                    false,
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Copy recovery phrase").clicked() {
                        DesktopApp::copy_text(ui, phrase.clone());
                    }
                    if ui.button("Save recovery QR").clicked() {
                        let mut dialog = FileDialog::new().add_filter("PNG", &["png"]);
                        if let Some(file_name) =
                            std::path::Path::new(&app.wallet_management_form.backup_phrase_qr_path)
                                .file_name()
                                .and_then(|name| name.to_str())
                        {
                            dialog = dialog.set_file_name(file_name);
                        }
                        if let Some(parent) =
                            std::path::Path::new(&app.wallet_management_form.backup_phrase_qr_path)
                                .parent()
                        {
                            dialog = dialog.set_directory(parent);
                        }
                        if let Some(path) = dialog.save_file() {
                            let selected =
                                crate::app::normalize_png_export_path(&path.to_string_lossy())
                                    .to_string_lossy()
                                    .into_owned();
                            app.wallet_management_form.backup_phrase_qr_path = selected.clone();
                            match app.export_wallet_recovery_phrase_qr(&selected) {
                                Ok(()) => {
                                    app.last_error = None;
                                    app.send_status = String::from("Wallet recovery QR exported");
                                }
                                Err(err) => app.last_error = Some(err),
                            }
                        }
                    }
                    if ui.button("Hide phrase").clicked() {
                        app.hide_recovery_phrase();
                    }
                });
            } else {
                widgets::muted_label(
                    ui,
                    "No recovery phrase is loaded. Open or import a wallet to unlock it first.",
                );
            }
        });

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Automatic Wallet Lock");
            ui.add_space(10.0);
            ui.checkbox(
                &mut app.wallet_management_form.keep_unlocked,
                "Keep wallet unlocked until I lock it manually or close the client",
            );
            widgets::muted_label(
                ui,
                "The node continues syncing and relaying whether the wallet is locked or unlocked.",
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Lock after");
                ui.add(
                    egui::TextEdit::singleline(
                        &mut app.wallet_management_form.idle_timeout_minutes_input,
                    )
                    .desired_width(72.0),
                );
                ui.label("minutes of inactivity");
                if ui
                    .add_enabled(
                        !app.wallet_management_form.keep_unlocked,
                        egui::Button::new("Apply"),
                    )
                    .clicked()
                {
                    match app.apply_wallet_idle_timeout() {
                        Ok(()) => {
                            app.last_error = None;
                            app.send_status = String::from("Wallet idle timeout updated");
                        }
                        Err(err) => app.last_error = Some(err),
                    }
                }
                if ui.button("Lock Now").clicked() {
                    app.lock_active_wallet("Wallet locked");
                }
            });
        });

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Offline Receive Address List");
            ui.add_space(8.0);
            widgets::muted_label(
                ui,
                "Reserve public receive addresses for printed lists, offline operations, or company address rotation. No private keys or recovery material are exported.",
            );
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Addresses to reserve");
                let count_response = ui.add(
                    egui::TextEdit::singleline(
                        &mut app.offline_address_export_form.address_count,
                    )
                    .desired_width(100.0),
                );
                if count_response.changed() {
                    app.offline_address_export_form.acknowledge_recovery_gap = false;
                }
                widgets::muted_label(ui, "1 to 10,000 per list");
            });

            let parsed_count = app.offline_address_export_count();
            if let Ok(count) = parsed_count {
                if let Ok((first, last)) = app.offline_address_export_range(count) {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Next reserved range: R{first:04} through R{last:04}"
                        ))
                        .strong()
                        .color(widgets::accent()),
                    );
                }
                if app.offline_address_export_requires_warning(count) {
                    ui.add_space(10.0);
                    widgets::error_banner(
                        ui,
                        "This list is larger than the configured mnemonic recovery window. Using a high-index address after a long unused gap can require an expanded recovery scan. Create and verify a fresh encrypted wallet backup after this export.",
                        "ATHO-UI-421",
                    );
                    ui.checkbox(
                        &mut app.offline_address_export_form.acknowledge_recovery_gap,
                        "I understand the recovery-gap warning",
                    );
                }
            } else if let Err(err) = parsed_count {
                ui.add_space(6.0);
                ui.colored_label(widgets::error(), err);
            }

            if app.offline_address_export_job.is_some() {
                ui.add_space(12.0);
                let total = app.offline_address_export_total.max(1);
                let progress = app.offline_address_export_completed as f32 / total as f32;
                widgets::loading_row(ui, "Reserving and validating receive addresses...");
                ui.add_space(6.0);
                ui.add(
                    egui::ProgressBar::new(progress.clamp(0.0, 1.0))
                        .animate(!app.reduce_motion())
                        .show_percentage()
                        .desired_width(widgets::finite_widget_width(ui, 620.0, 240.0)),
                );
                widgets::muted_label(
                    ui,
                    &format!(
                        "{} of {} addresses",
                        app.offline_address_export_completed, app.offline_address_export_total
                    ),
                );
            } else {
                ui.add_space(12.0);
                if ui
                    .add_enabled(
                        app.wallet.is_some()
                            && app.offline_address_export_count().is_ok()
                            && (!app
                                .offline_address_export_count()
                                .is_ok_and(|count| app.offline_address_export_requires_warning(count))
                                || app
                                    .offline_address_export_form
                                    .acknowledge_recovery_gap),
                        egui::Button::new("Export Read-Only Address List"),
                    )
                    .clicked()
                {
                    let suggested = std::path::Path::new(
                        &app.offline_address_export_form.destination_path,
                    );
                    let mut dialog = FileDialog::new()
                        .add_filter("Text", &["txt"])
                        .set_file_name(
                            suggested
                                .file_name()
                                .and_then(|name| name.to_str())
                                .unwrap_or("atho-receive-addresses.txt"),
                        );
                    if let Some(parent) = suggested.parent().filter(|path| !path.as_os_str().is_empty()) {
                        dialog = dialog.set_directory(parent);
                    }
                    if let Some(path) = dialog.save_file() {
                        let destination = path.to_string_lossy().into_owned();
                        if let Err(err) = app.start_offline_receive_address_export(destination) {
                            app.last_error = Some(err);
                        } else {
                            app.last_error = None;
                            app.send_status = String::from("Preparing public receive address list...");
                        }
                    }
                }
            }
            ui.add_space(8.0);
            widgets::muted_label(
                ui,
                "The numbered text file is owner-readable and read-only. Every entry includes matching START and END markers, its receive index, and a list checksum.",
            );
        });
    }

    if app.settings_section == SettingsSection::Node {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Storage & Paths");
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "These paths are network-specific. Raw block files live under the block-storage root, while LMDB metadata, indexes, and chainstate live under the network data root.",
        );
        ui.add_space(12.0);
        render_copyable_path_row(ui, "Operator root", &app.operator_root_label());
        render_copyable_path_row(ui, "Network data root", &app.network_data_root_label());
        render_copyable_path_row(ui, "Block storage root", &app.block_storage_root_label());
        render_copyable_path_row(ui, "Chain recovery root", &app.chain_recovery_root_label());
        render_copyable_path_row(ui, "Quarantine root", &app.quarantine_root_label());
    });
    }

    if app.settings_section == SettingsSection::Security {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Network Privacy");
            ui.add_space(12.0);
            let privacy = app.view_model.network_privacy.clone();
            egui::Grid::new("network_privacy_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Status");
                    ui.label(&privacy.status);
                    ui.end_row();

                    ui.label("PQC transport");
                    ui.label(settings_bool_label(privacy.transport_encryption_required));
                    ui.end_row();

                    ui.label("Node identity auth");
                    ui.label(settings_bool_label(privacy.node_identity_auth_enabled));
                    ui.end_row();

                    ui.label("Directional rekey");
                    ui.label(settings_bool_label(privacy.directional_rekey_enabled));
                    ui.end_row();

                    ui.label("Encrypted features");
                    ui.label(settings_bool_label(privacy.encrypted_feature_negotiation));
                    ui.end_row();

                    ui.label("Tx batching");
                    ui.label(format!("{} ms", privacy.tx_relay_jitter_ms));
                    ui.end_row();

                    ui.label("Authenticated peers");
                    ui.label(format!(
                        "{} / {} known",
                        privacy.authenticated_peer_count, privacy.known_peer_identity_count
                    ));
                    ui.end_row();
                });
            ui.add_space(10.0);
            render_copyable_value_row(ui, "Node ID", &privacy.node_id_hex, 24);
            render_copyable_value_row(ui, "Public key", &privacy.node_public_key_hex, 24);
            render_copyable_path_row(ui, "Identity file", &privacy.node_identity_path);
            ui.label(format!(
                "Rekey after: {} records or {} bytes",
                privacy.rekey_after_records, privacy.rekey_after_bytes
            ));
            if let Some(warning) = &privacy.warning {
                ui.colored_label(widgets::warning(), warning);
            }
            ui.add_space(10.0);
            ui.label("TXT report");
            render_browse_save_row(
                ui,
                &mut app.node_settings_form.node_privacy_report_path,
                "Choose",
                Some(("Text", &["txt"])),
            );
            if ui.button("Export TXT").clicked() {
                let report_path = app.node_settings_form.node_privacy_report_path.clone();
                match app.export_node_privacy_report(&report_path) {
                    Ok(()) => {
                        app.last_error = None;
                        app.send_status = format!("Node privacy report exported to {report_path}");
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
        });
    }

    if app.settings_section == SettingsSection::Node {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Node Settings");
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "These settings are written to atho.conf and are also editable by hand. Restart a managed local node after saving runtime settings.",
        );
        ui.add_space(12.0);
        render_copyable_path_row(
            ui,
            "Config file",
            &atho_node::config::NodeConfig::config_file_path()
                .to_string_lossy(),
        );
        ui.add_space(10.0);
        ui.label("Default miner address");
        ui.label(widgets::elide_text(&app.node_settings_form.mining_reward_address, 48))
            .on_hover_text(&app.node_settings_form.mining_reward_address);
        if ui.button("Configure reward address and rotation...").clicked() {
            app.settings_section = SettingsSection::Mining;
        }
        if let Ok(check) = atho_core::address::address_typo_check(
            app.node_settings_form.mining_reward_address.trim(),
        ) {
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(ui, "Miner address check");
                ui.label(egui::RichText::new(check).monospace().strong());
            });
        }
        widgets::muted_label(
            ui,
            "Saved into atho.conf as miningrewardaddress. Mining updates the running local node before requesting a block template.",
        );
        ui.add_space(10.0);
        ui.checkbox(&mut app.node_settings_form.rpc_auth_enabled, "Enable RPC auth");
        ui.checkbox(
            &mut app.node_settings_form.rpc_cookie_auth,
            "Enable local .cookie auth",
        );
        ui.horizontal(|ui| {
            ui.label("RPC user");
            ui.add_sized(
                [180.0, 26.0],
                egui::TextEdit::singleline(&mut app.node_settings_form.rpc_user),
            );
            ui.label("RPC password");
            ui.add_sized(
                [220.0, 26.0],
                egui::TextEdit::singleline(&mut app.node_settings_form.rpc_password)
                    .password(true),
            );
        });
        widgets::muted_label(
            ui,
            "Atho now keeps plaintext RPC passwords out of atho.conf. Leave the password blank to preserve the current hashed rpcauth entry, or enter a new password to rotate it. Local tools prefer the .cookie token when enabled.",
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut app.node_settings_form.wallet_enabled, "Wallet enabled");
            let require_passphrase_response = ui.checkbox(
                &mut app.node_settings_form.wallet_require_encryption,
                "Require wallet passphrase",
            );
            if require_passphrase_response.changed()
                && app.node_settings_form.wallet_require_encryption
            {
                app.show_wallet_encryption_notice_dialog = true;
            }
        });
        if app.node_settings_form.wallet_enabled && app.node_settings_form.wallet_require_encryption
        {
            widgets::muted_label(
                ui,
                "Wallet mode requires encrypted wallet files. If the active wallet is plaintext, set a passphrase in Backup & Passphrase before saving.",
            );
        }
        ui.add_space(10.0);
        ui.label("Resource profile");
        ui.horizontal_wrapped(|ui| {
            if ui.button("Lightweight").clicked() {
                app.node_settings_form
                    .apply_resource_profile(NodeResourceProfile::Lightweight);
            }
            if ui.button("Balanced").clicked() {
                app.node_settings_form
                    .apply_resource_profile(NodeResourceProfile::Balanced);
            }
            if ui.button("High throughput").clicked() {
                app.node_settings_form
                    .apply_resource_profile(NodeResourceProfile::HighThroughput);
            }
        });
        widgets::muted_label(
            ui,
            "Profiles stage safe mempool, database, reader, and peer limits. Lightweight is intended for small systems; every value remains editable below. Save and restart the local node to apply them.",
        );
        ui.add_space(10.0);
        egui::Grid::new("node_settings_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Max mempool MiB");
                ui.add_sized(
                    [120.0, 26.0],
                    egui::TextEdit::singleline(&mut app.node_settings_form.max_mempool_mib),
                );
                ui.end_row();

                ui.label("Max mempool transactions");
                ui.add_sized(
                    [120.0, 26.0],
                    egui::TextEdit::singleline(
                        &mut app.node_settings_form.max_mempool_transactions,
                    ),
                );
                ui.end_row();

                ui.label("Archive full block history");
                ui.checkbox(&mut app.node_settings_form.archive_mode, "Enabled");
                ui.end_row();

                ui.label("Prune target MiB");
                ui.add_enabled_ui(!app.node_settings_form.archive_mode, |ui| {
                    ui.add_sized(
                        [120.0, 26.0],
                        egui::TextEdit::singleline(&mut app.node_settings_form.prune_mib),
                    );
                });
                ui.end_row();

                ui.label("Database cache MiB");
                ui.add_sized(
                    [120.0, 26.0],
                    egui::TextEdit::singleline(&mut app.node_settings_form.db_cache_mib),
                );
                ui.end_row();

                ui.label("Database readers");
                ui.add_sized(
                    [120.0, 26.0],
                    egui::TextEdit::singleline(&mut app.node_settings_form.db_max_readers),
                );
                ui.end_row();

                ui.label("Max peer connections");
                ui.add_sized(
                    [120.0, 26.0],
                    egui::TextEdit::singleline(&mut app.node_settings_form.max_peer_connections),
                );
                ui.end_row();
            });
        ui.add_space(12.0);
        ui.separator();
        ui.add_space(8.0);
        ui.strong("P2P connectivity");
        ui.collapsing("Peer connection wizard", |ui| {
            widgets::muted_label(
                ui,
                "Enter an IPv4 address, [IPv6]:port, or DNS hostname. If the port is omitted, Atho uses this network's default P2P port.",
            );
            ui.add_sized(
                [widgets::finite_widget_width(ui, 520.0, 220.0), 26.0],
                egui::TextEdit::singleline(
                    &mut app.node_settings_form.peer_wizard_address,
                )
                .hint_text("node.example.org or 203.0.113.10:56000"),
            );
            let mut wizard_action = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Add & Connect").clicked() {
                    wizard_action = Some(true);
                }
                if ui.button("Try Once").clicked() {
                    wizard_action = Some(false);
                }
            });
            if let Some(retain) = wizard_action {
                app.connect_peer_from_wizard(retain);
            }
            widgets::muted_label(
                ui,
                "Add & Connect retains the peer in the running node and adds it below. Save Node Settings to make it persistent across restarts.",
            );
        });
        ui.add_space(8.0);
        ui.label("Persistent direct peers (one IP or DNS endpoint per line)");
        ui.add_sized(
            [widgets::finite_widget_width(ui, 620.0, 260.0), 72.0],
            egui::TextEdit::multiline(&mut app.node_settings_form.manual_peer_addresses)
                .hint_text("node1.example.org\n203.0.113.10:56000"),
        );
        ui.checkbox(
            &mut app.node_settings_form.peer_only,
            "Use only these peers (isolated mode; disables public discovery fallbacks)",
        );
        ui.label("Additional DNS seed hosts (one hostname per line)");
        ui.add_sized(
            [widgets::finite_widget_width(ui, 620.0, 260.0), 56.0],
            egui::TextEdit::multiline(&mut app.node_settings_form.dns_seed_hosts)
                .hint_text("seed.community.example"),
        );
        ui.label("Advertised public endpoints (optional, one per line)");
        egui::ComboBox::from_label("Endpoint advertisement")
            .selected_text(match app.node_settings_form.advertise_mode.as_str() {
                "explicit" => "Explicit endpoint",
                "auto" => "Automatic public node",
                _ => "Off (private/client)",
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut app.node_settings_form.advertise_mode,
                    String::from("off"),
                    "Off (private/client)",
                );
                ui.selectable_value(
                    &mut app.node_settings_form.advertise_mode,
                    String::from("explicit"),
                    "Explicit static endpoint",
                );
                ui.selectable_value(
                    &mut app.node_settings_form.advertise_mode,
                    String::from("auto"),
                    "Automatic verified endpoint",
                );
            });
        ui.add_sized(
            [widgets::finite_widget_width(ui, 620.0, 260.0), 56.0],
            egui::TextEdit::multiline(&mut app.node_settings_form.advertise_addresses)
                .hint_text("node.example.org:56000"),
        );
        widgets::muted_label(
            ui,
            "Direct peers replace Atho's built-in bootstrap sources. Your additional DNS seeds remain active so independently operated discovery can be combined with direct peers. Advertised endpoints are shared only after Atho resolves and validates them as routable addresses.",
        );
        ui.add_space(8.0);
        let inbound = &app.view_model.network_privacy.inbound_connectivity;
        let node_online = app.ui_state.connected && app.view_model.running;
        let listen = if inbound.listen_address.is_empty() {
            String::from("Not reported by this node")
        } else {
            inbound.listen_address.clone()
        };
        ui.label(format!("Listening: {}", if node_online { &listen } else { "Node offline" }));
        ui.label(format!(
            "Connected: {} outbound / {} inbound",
            app.view_model.outbound_peer_count, app.view_model.inbound_peer_count
        ));
        ui.label(if !node_online {
            "Inbound reachability: unknown while the node is offline"
        } else if inbound.observed_public_inbound {
            "Inbound reachability: observed from a public peer"
        } else {
            "Inbound reachability: not yet verified by a public peer"
        });
        ui.checkbox(
            &mut app.node_settings_form.auto_port_mapping,
            "Request router port mapping (PCP/NAT-PMP)",
        )
        .on_hover_text("Opt in to asking your router to expose Atho's TCP P2P port. Save and restart the local node to apply.");
        let mapping = match inbound.mapping_state.as_str() {
            "disabled" => "Off",
            "pending" => "Requesting mapping",
            "mapped" => "Router mapping obtained; external access not yet proven",
            "unavailable" => "No mapping obtained; outbound connections still work",
            "not_applicable" => "Not applicable to this local-only or IPv6 listener",
            _ => "Waiting for node status",
        };
        ui.label(format!("Router mapping: {}", if node_online { mapping } else { "Node offline" }));
        if node_online {
            if let Some(address) = &inbound.mapped_external_address {
                ui.label(format!("Router-reported endpoint: {address}"));
            }
            ui.label(format!("Advertisement mode: {}", inbound.advertise_mode));
            if let Some(endpoint) = &inbound.advertised_endpoint {
                let source = inbound.endpoint_source.as_deref().unwrap_or("unknown");
                ui.label(format!(
                    "Advertised endpoint: {endpoint} · source {source} · {} · {} observer(s)",
                    if inbound.endpoint_verified { "verified" } else { "pending verification" },
                    inbound.endpoint_observers,
                ));
                if let Some(last_verified) = inbound.last_verified_unix {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    ui.label(format!(
                        "Last endpoint verification: {}s ago",
                        now.saturating_sub(last_verified)
                    ));
                }
            }
        }
        ui.collapsing("Manual inbound setup", |ui| {
            let listen_port = listen
                .parse::<std::net::SocketAddr>()
                .ok()
                .map(|address| address.port())
                .unwrap_or_else(|| app.connection.network().p2p_port());
            ui.label(format!(
                "Forward TCP port {} on your router to this computer, then allow that port through the computer firewall.",
                listen_port
            ));
            ui.label("Ask a node outside your home network to connect to your public IP or DNS name. If mapping reported an endpoint above, use its external port. An inbound public peer will confirm reachability here.");
            ui.label("If your internet provider uses CGNAT or your node listens only on 127.0.0.1, router forwarding alone will not work. Outbound syncing and mining remain available.");
        });
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut app.node_settings_form.fast_sync_enabled,
                "Fast body download",
            );
            ui.checkbox(
                &mut app.node_settings_form.background_validation_enabled,
                "Background validation",
            );
            ui.checkbox(
                &mut app.node_settings_form.checkpoint_sync_enabled,
                "Checkpoint-anchored sync",
            );
        });
        widgets::muted_label(
            ui,
            "These sync controls only tune download and validation scheduling. Consensus rules stay unchanged, and the node still rejects invalid blocks and transactions.",
        );
        ui.add_space(10.0);
        ui.label("Release-pinned audited snapshot bundle");
        let snapshot_input_width = widgets::finite_widget_width(ui, 520.0, 220.0);
        ui.add_sized(
            [snapshot_input_width, 26.0],
            egui::TextEdit::singleline(&mut app.node_settings_form.bootstrap_snapshot_path),
        );
        ui.label("Trusted snapshot SHA3-384");
        let snapshot_hash_width = widgets::finite_widget_width(ui, 520.0, 220.0);
        ui.add_sized(
            [snapshot_hash_width, 26.0],
            egui::TextEdit::singleline(&mut app.node_settings_form.bootstrap_snapshot_hash),
        );
        widgets::muted_label(
            ui,
            "Optional on a fresh node. Public networks require both this exact release-file hash and a compiled audited height, tip, and UTXO commitment. A file hash alone is never trusted. Regnet permits local reproducible test snapshots.",
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut app.node_settings_form.desktop_notifications_enabled,
                "Desktop system notifications",
            );
            if ui
                .button("Send Test Notification")
                .clicked()
            {
                app.send_test_desktop_notification();
            }
            if ui.button("Manage Notifications").clicked() {
                app.open_debug_window(DebugWindowTab::Notifications);
            }
        });
        ui.add_enabled_ui(
            app.node_settings_form.desktop_notifications_enabled,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut app.node_settings_form.notify_node_events,
                        "Node lifecycle",
                    );
                    ui.checkbox(
                        &mut app.node_settings_form.notify_sync_events,
                        "Sync complete",
                    );
                    ui.checkbox(
                        &mut app.node_settings_form.notify_block_events,
                        "New blocks",
                    );
                    ui.checkbox(
                        &mut app.node_settings_form.notify_peer_events,
                        "Peer connectivity",
                    );
                    ui.checkbox(
                        &mut app.node_settings_form.notify_mining_events,
                        "Mining",
                    );
                    ui.checkbox(
                        &mut app.node_settings_form.notify_transaction_events,
                        "Transactions",
                    );
                });
            },
        );
        widgets::muted_label(
            ui,
            "Notification choices saved in the Notifications manager apply immediately to the client, background node, and command-line miner.",
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui.button("Save Node Settings").clicked() {
                match app.save_node_settings() {
                    Ok(message) => {
                        app.last_error = None;
                        app.send_status = message;
                    }
                    Err(err) => app.last_error = Some(err),
                }
            }
            if ui.button("Reload").clicked() {
                app.node_settings_form =
                    crate::app::NodeSettingsForm::load(app.connection.network());
                app.send_status = String::from("Node settings reloaded");
            }
        });
    });
    }

    if app.settings_section == SettingsSection::Mining {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Mining");
        ui.add_space(12.0);
        render_mining_payout_controls(app, ui);
        ui.separator();
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "Atho prefers GPU when available and falls back to CPU when GPU probing, initialization, or execution fails. CPU-only mode skips accelerator checks entirely.",
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Backend");
            let mut selected_backend = app.ui_state.mining_backend;
            egui::ComboBox::from_id_source("settings_mining_backend")
                .selected_text(mining_backend_label(selected_backend))
                .show_ui(ui, |ui: &mut egui::Ui| {
                    for backend in MiningBackendKind::variants() {
                        ui.selectable_value(
                            &mut selected_backend,
                            backend,
                            mining_backend_label(backend),
                        );
                    }
                });
            if selected_backend != app.ui_state.mining_backend {
                app.ui_state.set_mining_backend(selected_backend);
                app.refresh_mining_accelerator_info();
                if app.mining_job.is_some() {
                    app.restart_mining_job();
                } else {
                    app.mining_status = String::from("Idle");
                }
            }
        })
        .response
        .on_hover_text(
            "Auto prefers GPU and safely falls back to CPU. CPU-only skips accelerator probing. GPU mode now also falls back to CPU if GPU probing or execution fails.",
        );
        ui.add_space(8.0);
        if matches!(app.ui_state.mining_backend, MiningBackendKind::Cpu) {
            widgets::muted_label(
                ui,
                "CPU-only mode is active. The miner will skip GPU probing and run on CPU threads only.",
            );
        } else {
            widgets::muted_label(
                ui,
                &format!(
                    "Detected accelerator: {}",
                    app.mining_accelerator_info.summary()
                ),
            );
            if let Some(device) = app.mining_accelerator_info.device_name.as_deref() {
                ui.label(format!("Device: {device}"));
            }
            if let Some(vendor) = app.mining_accelerator_info.vendor.as_deref() {
                ui.label(format!("Vendor: {vendor}"));
            }
            if let Some(driver) = app.mining_accelerator_info.driver.as_deref() {
                ui.label(format!("Driver: {driver}"));
            }
            ui.label(format!(
                "Device type: {}",
                app.mining_accelerator_info.device_type.label()
            ));
            if let Some(compute_units) = app.mining_accelerator_info.compute_units {
                ui.label(format!("Compute units: {compute_units}"));
            }
            if let Some(global_mem_mb) = app.mining_accelerator_info.global_mem_mb {
                ui.label(format!("Global memory: {global_mem_mb} MiB"));
            }
            if let Some(local_mem_kb) = app.mining_accelerator_info.local_mem_kb {
                ui.label(format!("Local memory: {local_mem_kb} KiB"));
            }
            if let Some(clock_mhz) = app.mining_accelerator_info.clock_mhz {
                ui.label(format!("Clock: {clock_mhz} MHz"));
            }
            if let Some(code) = app.mining_accelerator_info.reason_code.as_deref() {
                ui.label(format!("Probe code: {code}"));
            }
            if let Some(reason) = app.mining_accelerator_info.reason_if_not.as_deref() {
                widgets::muted_label(ui, &format!("Probe note: {reason}"));
            }
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Loop blocks");
            let loop_response = ui.checkbox(&mut app.ui_state.generate_coins, "");
            if loop_response.changed() && !app.ui_state.generate_coins {
                app.stop_mining_job();
            }
            ui.add_space(18.0);
            ui.label("Threads");
            let max_cores = app.max_mining_cores();
            let response = ui.add(
                egui::Slider::new(&mut app.ui_state.mining_cores, 1..=max_cores).show_value(true),
            );
            if response.changed() {
                app.ui_state.mining_cores = app.clamp_mining_cores(app.ui_state.mining_cores);
                if app.mining_job.is_some() && app.ui_state.generate_coins {
                    app.restart_mining_job();
                }
            }
        });
        let recommended_cores = app.recommended_mining_cores();
        if app.max_mining_cores() > 1 && app.ui_state.mining_cores > recommended_cores {
            ui.colored_label(
                widgets::warning(),
                format!(
                    "Selected mining threads exceed the recommended {} thread{}; node, sync, and wallet work may respond more slowly.",
                    recommended_cores,
                    if recommended_cores == 1 { "" } else { "s" }
                ),
            );
        }
        ui.add_space(12.0);
        let mining_block_reason = app.wallet_mining_block_reason();
        let mining_ready = mining_block_reason.is_none();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(mining_ready, egui::Button::new("Mine Once"))
                .on_hover_text(
                    mining_block_reason
                        .as_deref()
                        .unwrap_or("Mine one block with the selected backend and current thread count."),
                )
                .clicked()
            {
                app.ui_state.generate_coins = false;
                if app.mining_job.is_some() {
                    app.restart_mining_job();
                } else {
                    app.start_mining_job();
                }
            }
            if ui
                .add_enabled(mining_ready, egui::Button::new("Mine Loop"))
                .on_hover_text(
                    mining_block_reason
                        .as_deref()
                        .unwrap_or("Keep mining blocks until you stop the miner or change settings."),
                )
                .clicked()
            {
                app.ui_state.generate_coins = true;
                if app.mining_job.is_some() {
                    app.restart_mining_job();
                } else {
                    app.start_mining_job();
                }
            }
            if ui
                .button("Stop Miner")
                .on_hover_text("Stop the active miner loop and return the miner to Idle.")
                .clicked()
            {
                app.stop_mining_job();
            }
        });
        ui.add_space(8.0);
        widgets::muted_label(ui, &format!("Miner status: {}", app.mining_status));
        if let Some(job) = &app.mining_job {
            widgets::muted_label(
                ui,
                &format!("Elapsed: {}s", job.started_at.elapsed().as_secs()),
            );
        }
        widgets::muted_label(ui, &format!("System max cores: {}", app.max_mining_cores()));
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Mining Pool Gateway");
            if ui.small_button("ⓘ")
                .on_hover_text("How to configure the gateway, connect workers, and find the operator guide")
                .clicked()
            {
                ui.ctx().data_mut(|data| data.insert_temp(egui::Id::new("pool_gateway_help_open"), true));
            }
        });
        widgets::muted_label(
            ui,
            "The atho-pool gateway distributes encrypted authenticated jobs from this node. Pool operators choose per-worker credentials, share difficulty, an accounting ledger, and one or more miner failover endpoints.",
        );
        ui.add_space(8.0);
        egui::Grid::new("pool_gateway_settings_grid")
            .num_columns(2)
            .spacing([14.0, 8.0])
            .show(ui, |ui| {
                ui.label("Listen address");
                ui.text_edit_singleline(&mut app.node_settings_form.pool_listen_addr);
                ui.end_row();
                ui.label("Pool master token");
                ui.add(
                    egui::TextEdit::singleline(&mut app.node_settings_form.pool_worker_token)
                        .password(true),
                );
                ui.end_row();
                ui.label("Share zero bits");
                ui.text_edit_singleline(
                    &mut app.node_settings_form.pool_share_leading_zero_bits,
                );
                ui.end_row();
                ui.label("Accounting ledger");
                ui.text_edit_singleline(&mut app.node_settings_form.pool_ledger_path);
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    app.pool_gateway_pid.is_none(),
                    egui::Button::new("Start Gateway"),
                )
                .clicked()
            {
                app.start_pool_gateway();
            }
            if ui
                .add_enabled(
                    app.pool_gateway_pid.is_some(),
                    egui::Button::new("Stop Gateway"),
                )
                .clicked()
            {
                app.stop_pool_gateway();
            }
            widgets::muted_label(ui, &app.pool_gateway_status);
        });
        ui.add_space(8.0);
        egui::Grid::new("pool_capabilities_grid")
            .num_columns(2)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                ui.label("Transport");
                ui.label("Hybrid PQ encrypted records");
                ui.end_row();
                ui.label("Template source");
                ui.label("Local authenticated getblocktemplate RPC");
                ui.end_row();
                ui.label("Candidate validation");
                ui.label("Pool CPU check plus full node submitblock validation");
                ui.end_row();
                ui.label("Accounting");
                ui.label("Atomic per-worker share ledger");
                ui.end_row();
            });
        widgets::muted_label(
            ui,
            "Operator commands and deployment boundaries are in docs/mining-pools.md. The pool gateway is intentionally separate from the wallet and can run beside this client or a headless athod node.",
        );
    });
        render_pool_gateway_help(ui.ctx());
    }

    if app.settings_section == SettingsSection::Diagnostics {
        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        ui.set_min_width(widgets::finite_available_width(ui, 900.0));
        widgets::section_header(ui, "Client");
        ui.add_space(12.0);
        let supports_background_node = app.supports_background_node();
        let mut keep_local_node_running = app.keep_local_node_running();
        let background_toggle = egui::Frame::none()
            .fill(if keep_local_node_running { widgets::accent_soft() } else { widgets::status_bg() })
            .stroke(egui::Stroke::new(1.0, if keep_local_node_running { widgets::accent() } else { widgets::panel_stroke() }))
            .rounding(egui::Rounding::same(4.0))
            .inner_margin(egui::Margin::same(8.0))
            .show(ui, |ui| {
                let width = widgets::finite_available_width(ui, 620.0).min(620.0);
                ui.add_enabled_ui(supports_background_node, |ui| {
                    ui.add_sized(
                        [width, 30.0],
                        egui::Checkbox::new(
                            &mut keep_local_node_running,
                            egui::RichText::new("Keep local node running after closing Atho").strong(),
                        ),
                    )
                }).inner.on_hover_cursor(egui::CursorIcon::PointingHand)
            }).inner;
        if background_toggle.changed() {
            app.set_keep_local_node_running(keep_local_node_running);
        }
        if supports_background_node {
            widgets::muted_label(
                ui,
                "Sync, relay, RPC, and API services continue in athod. An active Mine Loop is handed to atho-mine; wallet access closes with this window.",
            );
        } else {
            widgets::muted_label(
                ui,
                "Available when Atho manages the local athod process. External nodes keep their own lifecycle.",
            );
        }
        ui.add_space(12.0);
        render_client_diagnostic_summary(app, ui);
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(egui::RichText::new("Sync performance").strong());
        let sync = &app.view_model.sync_performance;
        egui::Grid::new("sync_performance_diagnostics_grid")
            .num_columns(2)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                ui.label("Block download");
                ui.label(format!(
                    "{:.1} blocks/s",
                    sync.downloaded_blocks_per_second_milli as f64 / 1_000.0
                ));
                ui.end_row();
                ui.label("Validated + connected");
                ui.label(format!(
                    "{:.1} blocks/s",
                    sync.connected_blocks_per_second_milli as f64 / 1_000.0
                ));
                ui.end_row();
                ui.label("Commit latency");
                ui.label(format!(
                    "{} ms EWMA",
                    sync.chainstate_commit_latency_ewma_ms
                ));
                ui.end_row();
                ui.label("Queues");
                ui.label(format!(
                    "download {} pending / {} in flight · validation {} · headers {}",
                    sync.pending_download_blocks,
                    sync.inflight_download_blocks,
                    sync.pending_validation_blocks,
                    sync.pending_header_heights
                ));
                ui.end_row();
            });
    });

        ui.add_space(14.0);
        widgets::panel_frame().show(ui, |ui| {
        ui.set_min_width(widgets::finite_available_width(ui, 900.0));
        widgets::section_header(ui, "Peer Diagnostics");
        ui.add_space(12.0);
        widgets::muted_label(
            ui,
            "Peer details are shown only in this local diagnostics view. Raw RPC remains loopback-only.",
        );
        ui.add_space(12.0);
        if app.view_model.peers.is_empty() {
            widgets::muted_label(ui, "No connected peers.");
            if app.view_model.connecting_peers.is_empty() {
                return;
            }
        }

        egui::ScrollArea::horizontal()
            .id_source("settings_peer_diagnostics_horizontal")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("peer_diagnostics_grid")
                    .num_columns(10)
                    .spacing([12.0, 8.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Dir");
                        ui.strong("Endpoint");
                        ui.strong("State");
                        ui.strong("Height");
                        ui.strong("Proto");
                        ui.strong("Agent");
                        ui.strong("Sent");
                        ui.strong("Recv");
                        ui.strong("Last Rx");
                        ui.strong("Quality");
                        ui.end_row();

                        for peer in &app.view_model.peers {
                            ui.label(peer_direction_label(peer.direction));
                            widgets::elided_label(ui, &peer.remote_addr, 24);
                            ui.label(if peer.handshake_ready {
                                "Ready"
                            } else {
                                "Handshake"
                            });
                            ui.label(
                                peer.best_height
                                    .map(|height| height.to_string())
                                    .unwrap_or_else(|| String::from("-")),
                            );
                            ui.label(
                                peer.protocol_version
                                    .map(|version| version.to_string())
                                    .unwrap_or_else(|| String::from("-")),
                            );
                            widgets::elided_label(
                                ui,
                                peer.user_agent
                                    .as_deref()
                                    .unwrap_or("-"),
                                20,
                            );
                            ui.label(format_bytes(peer.bytes_sent));
                            ui.label(format_bytes(peer.bytes_received));
                            ui.label(format_recent(peer.last_receive_unix));
                            ui.label(format_quality(peer));
                            ui.end_row();
                        }
                    });

                if !app.view_model.connecting_peers.is_empty() {
                    ui.add_space(12.0);
                    widgets::muted_label(
                        ui,
                        "Pending outbound connection attempts",
                    );
                    ui.add_space(6.0);
                    for peer in &app.view_model.connecting_peers {
                        ui.horizontal(|ui| {
                            ui.label(peer_direction_label(peer.direction));
                            widgets::elided_label(ui, &peer.remote_addr, 28);
                            ui.label("Handshake pending");
                        });
                    }
                }
            });
    });
    }
}

fn render_settings_navigation(app: &mut DesktopApp, ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        for section in SettingsSection::variants() {
            let width = match section {
                SettingsSection::Security | SettingsSection::Diagnostics => 154.0,
                _ => 108.0,
            };
            if widgets::compact_tab(ui, app.settings_section == section, section.label(), width)
                .clicked()
            {
                app.settings_section = section;
            }
        }
    });
    ui.add_space(8.0);
    widgets::muted_label(ui, app.settings_section.description());
    ui.add_space(8.0);
    ui.separator();
}

fn wallet_summary_row(ui: &mut egui::Ui, label: &str, value: &str) {
    widgets::muted_label(ui, label);
    ui.label(value);
    ui.end_row();
}

fn render_client_diagnostic_summary(app: &DesktopApp, ui: &mut egui::Ui) {
    let render_node = |ui: &mut egui::Ui| {
        widgets::section_header(ui, "Node");
        ui.add_space(6.0);
        diagnostic_value(ui, "RPC address", app.connection.rpc_address());
        diagnostic_value(
            ui,
            "Connected",
            if app.ui_state.connected { "Yes" } else { "No" },
        );
        diagnostic_value(
            ui,
            "Running",
            if app.view_model.running { "Yes" } else { "No" },
        );
        diagnostic_value(
            ui,
            "Peers",
            &format!(
                "{} ({} inbound / {} outbound)",
                app.view_model.peer_count,
                app.view_model.inbound_peer_count,
                app.view_model.outbound_peer_count
            ),
        );
        diagnostic_value(
            ui,
            "Connecting",
            &app.view_model.connecting_peer_count.to_string(),
        );
    };
    let render_chain = |ui: &mut egui::Ui| {
        widgets::section_header(ui, "Chain");
        ui.add_space(6.0);
        diagnostic_value(
            ui,
            "Headers",
            if app.view_model.headers_synced {
                "Synced"
            } else {
                "Syncing"
            },
        );
        diagnostic_value(
            ui,
            "Blocks",
            if app.view_model.chain_synced() {
                "Synced"
            } else {
                "Syncing"
            },
        );
        diagnostic_value(ui, "Stage", &app.view_model.sync_stage);
        diagnostic_value(ui, "Height", &app.view_model.block_count.to_string());
        diagnostic_value(
            ui,
            "Target",
            &app.view_model.sync_target_height().to_string(),
        );
    };
    let render_traffic = |ui: &mut egui::Ui| {
        widgets::section_header(ui, "Traffic");
        ui.add_space(6.0);
        diagnostic_value(
            ui,
            "Mempool",
            &format!("{} transaction(s)", app.view_model.mempool_count),
        );
        diagnostic_value(
            ui,
            "Fees",
            &format!("{} atoms", app.view_model.mempool_total_fee_atoms),
        );
        diagnostic_value(ui, "Sent", &format_bytes(app.view_model.bytes_sent));
        diagnostic_value(ui, "Received", &format_bytes(app.view_model.bytes_received));
    };

    if widgets::finite_available_width(ui, 900.0) < 980.0 {
        render_node(ui);
        ui.add_space(12.0);
        render_chain(ui);
        ui.add_space(12.0);
        render_traffic(ui);
    } else {
        ui.columns(3, |columns| {
            render_node(&mut columns[0]);
            render_chain(&mut columns[1]);
            render_traffic(&mut columns[2]);
        });
    }
}

fn diagnostic_value(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.add_sized(
            [104.0, 18.0],
            egui::Label::new(egui::RichText::new(label).color(widgets::muted())),
        );
        ui.label(value);
    });
}

fn render_pool_gateway_help(ctx: &egui::Context) {
    let id = egui::Id::new("pool_gateway_help_open");
    let mut open = ctx.data(|data| data.get_temp::<bool>(id).unwrap_or(false));
    if !open {
        return;
    }
    egui::Window::new("Mining pool gateway setup")
        .open(&mut open)
        .resizable(true)
        .default_width(600.0)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical().max_height(500.0).show(ui, |ui| {
                widgets::section_header(ui, "Run an Atho mining pool");
                widgets::muted_label(ui, "This gateway serves authenticated miner jobs. It is not a payout wallet and does not expose node RPC to miners.");
                ui.add_space(10.0);
                for (number, title, detail) in [
                    ("1", "Prepare the node", "Sync the local Atho node, enable RPC authentication, and keep RPC bound to localhost."),
                    ("2", "Configure the listener", "Use 127.0.0.1:29951 for local tests. For remote miners, choose a reachable address and firewall the pool port; do not expose the node RPC port."),
                    ("3", "Set the pool master token", "Enter a private 16–256-byte master token. Never send it to a miner. Keep a matching copy in a permission-restricted file to derive individual worker credentials with atho-pool credential."),
                    ("4", "Set share difficulty and ledger", "Share zero bits controls worker share frequency; the ledger path stores accounting data. Payouts require a separate reviewed wallet process."),
                    ("5", "Start and connect workers", "Start Gateway here. Obtain the gateway's persistent Falcon identity pin with atho-pool identity, derive each worker's token, and configure miners with the pool address, identity pin, and their own token."),
                ] {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(format!("{number}. {title}")).strong());
                    });
                    widgets::muted_label(ui, detail);
                    ui.add_space(10.0);
                }
                ui.separator();
                ui.add_space(8.0);
                ui.label("Full operator guide: docs/mining-pools.md");
                ui.hyperlink_to("Open mining-pool guide", "https://github.com/Atho-Labs/Atho-Alpha/blob/main/docs/mining-pools.md");
            });
        });
    ctx.data_mut(|data| data.insert_temp(id, open));
}

fn render_message_signatures(app: &mut DesktopApp, ui: &mut egui::Ui) {
    app.ensure_message_sign_address_selected();
    let mut signing_addresses = app.message_signing_addresses();
    widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Message Signatures");
        let filter_id = egui::Id::new("message_sign_profile_filter");
        let mut filter = ui.ctx().data_mut(|data| data.get_temp::<Option<atho_wallet::wallet::WalletProfile>>(filter_id)).flatten();
        if filter.is_some_and(|profile| !app.wallet_ref().is_some_and(|wallet| wallet.supports_profile(profile))) {
            filter = None;
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Signing profile");
            ui.selectable_value(&mut filter, None, "All enabled profiles");
            for profile in [atho_wallet::wallet::WalletProfile::StandardFalcon512, atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s] {
                if app.wallet_ref().is_some_and(|wallet| wallet.supports_profile(profile)) { ui.selectable_value(&mut filter, Some(profile), profile.display_name()); }
            }
        });
        ui.ctx().data_mut(|data| data.insert_temp(filter_id, filter));
        signing_addresses.retain(|address| filter.is_none_or(|profile| address.profile == profile));
        if !signing_addresses.iter().any(|address| address.address == app.message_sign_form.selected_address) {
            app.message_sign_form.selected_address = signing_addresses.first().map(|address| address.address.clone()).unwrap_or_default();
        }
        ui.add_space(10.0);
        widgets::muted_label(
            ui,
            "Lattice (Falcon-512) and Hash (FIPS 205 SLH-DSA) use the same Sign and Verify workflow. Verification selects the algorithm from the authenticated address, not a manual override. Address control proof only; not a payment authorization.",
        );
        ui.add_space(12.0);
        if widgets::finite_available_width(ui, 820.0) < 780.0 {
            render_sign_message_panel(app, ui, &signing_addresses);
            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);
            render_verify_message_panel(app, ui);
        } else {
            ui.columns(2, |columns| {
                render_sign_message_panel(app, &mut columns[0], &signing_addresses);
                render_verify_message_panel(app, &mut columns[1]);
            });
        }
    });
}

fn render_sign_message_panel(app: &mut DesktopApp, ui: &mut egui::Ui, addresses: &[WalletAddress]) {
    widgets::section_header(ui, "Sign");
    ui.add_space(8.0);
    ui.label("Address");
    if addresses.is_empty() {
        widgets::muted_label(ui, "No wallet addresses available.");
    } else {
        egui::ComboBox::from_id_source("message_sign_address")
            .selected_text(selected_signing_address_label(
                addresses,
                &app.message_sign_form.selected_address,
            ))
            .show_ui(ui, |ui| {
                for address in addresses {
                    ui.selectable_value(
                        &mut app.message_sign_form.selected_address,
                        address.address.clone(),
                        signing_address_label(address),
                    );
                }
            });
        if let Ok(check) =
            atho_core::address::address_typo_check(&app.message_sign_form.selected_address)
        {
            ui.label(
                egui::RichText::new(format!("Address check: {check}"))
                    .monospace()
                    .strong(),
            );
        }
    }
    ui.add_space(8.0);
    ui.label("Message");
    ui.add(
        egui::TextEdit::multiline(&mut app.message_sign_form.message)
            .desired_rows(5)
            .desired_width(f32::INFINITY),
    );
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                !addresses.is_empty() && !app.authorization_pending(),
                egui::Button::new("Sign with password..."),
            )
            .clicked()
        {
            app.sign_settings_message();
        }
        if ui
            .add_enabled(
                !app.message_sign_form.proof.trim().is_empty(),
                egui::Button::new("Copy Proof"),
            )
            .clicked()
        {
            DesktopApp::copy_text(ui, app.message_sign_form.proof.clone());
        }
    });
    if !app.message_sign_form.status.is_empty() {
        widgets::muted_label(ui, &app.message_sign_form.status);
    }
    ui.add_space(8.0);
    ui.label("Proof");
    ui.add(
        egui::TextEdit::multiline(&mut app.message_sign_form.proof)
            .desired_rows(8)
            .desired_width(f32::INFINITY),
    );
}

fn render_verify_message_panel(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::section_header(ui, "Verify");
    ui.add_space(8.0);
    ui.label("Proof");
    ui.add(
        egui::TextEdit::multiline(&mut app.message_verify_form.proof)
            .desired_rows(8)
            .desired_width(f32::INFINITY),
    );
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui.button("Verify").clicked() {
            app.verify_settings_message();
        }
        if ui
            .add_enabled(
                !app.message_verify_form.verified_message.is_empty(),
                egui::Button::new("Copy Message"),
            )
            .clicked()
        {
            DesktopApp::copy_text(ui, app.message_verify_form.verified_message.clone());
        }
    });
    if !app.message_verify_form.status.is_empty() {
        widgets::muted_label(ui, &app.message_verify_form.status);
    }
    if !app.message_verify_form.verified_address.is_empty() {
        ui.add_space(8.0);
        render_copyable_value_row(ui, "Address", &app.message_verify_form.verified_address, 38);
        if let Ok(check) =
            atho_core::address::address_typo_check(&app.message_verify_form.verified_address)
        {
            render_copyable_value_row(ui, "Address check", &check, 20);
        }
        render_copyable_value_row(ui, "Network", &app.message_verify_form.verified_network, 22);
        if let Ok(decoded) = atho_core::address::decode_payment_address_auto(
            &app.message_verify_form.verified_address,
        ) {
            let algorithm = match decoded.profile {
                atho_core::address::AuthorizationProfile::StandardFalcon512 => {
                    "Lattice / Falcon-512"
                }
                atho_core::address::AuthorizationProfile::HashSlhDsaShake128s => {
                    "Hash / SLH-DSA-SHAKE-128s"
                }
            };
            render_copyable_value_row(ui, "Signature profile", algorithm, 36);
        }
        ui.label("Message");
        let mut verified_message = app.message_verify_form.verified_message.clone();
        ui.add(
            egui::TextEdit::multiline(&mut verified_message)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .interactive(false),
        );
    }
}

fn signing_address_label(address: &WalletAddress) -> String {
    let kind = match address.path.kind {
        AddressKind::Receive => "receive",
        AddressKind::Change => "change",
    };
    format!(
        "{} | {} {}{}",
        address.profile.display_name(),
        shorten_value(&address.address, 18),
        kind,
        address.path.index
    )
}

fn selected_signing_address_label(addresses: &[WalletAddress], selected: &str) -> String {
    addresses
        .iter()
        .find(|address| address.address == selected)
        .map(signing_address_label)
        .unwrap_or_else(|| String::from("Choose address"))
}

fn render_copyable_value_row(ui: &mut egui::Ui, label: &str, value: &str, max_chars: usize) {
    ui.horizontal(|ui| {
        ui.label(format!("{label}:"));
        widgets::elided_label(ui, value, max_chars);
        if ui.button("Copy").clicked() {
            DesktopApp::copy_text(ui, value.to_string());
        }
    });
}

fn peer_direction_label(direction: NetworkPeerDirection) -> &'static str {
    match direction {
        NetworkPeerDirection::Inbound => "In",
        NetworkPeerDirection::Outbound => "Out",
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;

    if bytes >= MIB as u64 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= KIB as u64 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn shorten_value(value: &str, edge_chars: usize) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    if chars.len() <= edge_chars.saturating_mul(2).saturating_add(3) {
        return value.to_string();
    }
    let left = chars.iter().take(edge_chars).collect::<String>();
    let right = chars
        .iter()
        .rev()
        .take(edge_chars)
        .copied()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>();
    format!("{left}...{right}")
}

fn format_recent(last_unix: Option<u64>) -> String {
    let Some(last_unix) = last_unix else {
        return String::from("-");
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let age = now_unix.saturating_sub(last_unix);
    if age < 60 {
        format!("{age}s ago")
    } else if age < 3600 {
        format!("{}m ago", age / 60)
    } else {
        format!("{}h ago", age / 3600)
    }
}

fn confirmation_count_label(confirmations: u64) -> String {
    format!(
        "{} confirmation{}",
        confirmations,
        if confirmations == 1 { "" } else { "s" }
    )
}

fn format_quality(peer: &NetworkPeerDiagnostics) -> String {
    match (peer.quality_score, peer.consecutive_failures) {
        (Some(score), Some(failures)) => format!("{score} / fail {failures}"),
        (Some(score), None) => score.to_string(),
        _ => String::from("-"),
    }
}

fn settings_bool_label(value: bool) -> &'static str {
    if value {
        "On"
    } else {
        "Off"
    }
}

fn render_copyable_path_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(format!("{label}:"));
        widgets::elided_label(ui, value, 44);
        if ui
            .button("Copy")
            .on_hover_text("Copy this path to the clipboard.")
            .clicked()
        {
            DesktopApp::copy_text(ui, value.to_string());
        }
    });
}

fn render_browse_save_row(
    ui: &mut egui::Ui,
    value: &mut String,
    button_label: &str,
    filter: Option<(&str, &[&str])>,
) {
    ui.horizontal(|ui| {
        let input_width = widgets::reserved_width(
            widgets::finite_available_width(ui, 420.0),
            112.0,
            160.0,
            420.0,
        );
        ui.add(egui::TextEdit::singleline(value).desired_width(input_width));
        if ui
            .add_sized([96.0, 28.0], egui::Button::new(button_label))
            .clicked()
        {
            let mut dialog = FileDialog::new();
            if let Some((name, extensions)) = filter {
                dialog = dialog.add_filter(name, extensions);
            }
            if let Some(path) = dialog.save_file() {
                *value = path.to_string_lossy().into_owned();
            }
        }
    });
}

fn mining_backend_label(backend: MiningBackendKind) -> &'static str {
    match backend {
        MiningBackendKind::Auto => "Auto (prefer GPU)",
        MiningBackendKind::Gpu => "GPU (fallback to CPU)",
        MiningBackendKind::Cpu => "CPU only",
    }
}

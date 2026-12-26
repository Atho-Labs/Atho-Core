// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Startup and first-run screens for the desktop client.
use super::{dialogs, widgets, DesktopApp, ImportWalletFileForm, LaunchPage};
use crate::resources;
use eframe::egui;

pub(crate) fn render_startup_screen(app: &mut DesktopApp, ctx: &egui::Context) {
    egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(widgets::shell_bg()))
        .show(ctx, |ui| {
            widgets::shell_frame()
                .inner_margin(egui::Margin::symmetric(12.0, 12.0))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(8.0);

                                if !matches!(app.launch_page, LaunchPage::Welcome) {
                                    dialogs::render(app, ui);
                                } else {
                                    render_welcome_actions(app, ui);
                                }

                                if let Some(error) = &app.last_error {
                                    ui.add_space(10.0);
                                    widgets::error_banner(
                                        ui,
                                        &super::friendly_client_error(error),
                                        super::client_error_code(error),
                                    );
                                }
                                ui.add_space(10.0);
                            });
                        });
                });
        });
}

pub(crate) fn render_wallet_preparation_screen(app: &mut DesktopApp, ctx: &egui::Context) {
    let progress = app.wallet_preparation_progress.clamp(0.0, 1.0);
    let (title, stage, show_progress) = if app.wallet_preparation_job.is_some() {
        (
            String::from("Preparing wallet"),
            if app.wallet_preparation_stage.is_empty() {
                String::from("Preparing wallet")
            } else {
                app.wallet_preparation_stage.clone()
            },
            app.wallet_preparation_total > 0,
        )
    } else if !app.ui_state.connected || !app.view_model.running {
        (
            String::from("Starting local node"),
            app.view_model.sync_stage.clone(),
            false,
        )
    } else {
        (
            String::from("Refreshing wallet"),
            String::from("Scanning balances, history, and receive state"),
            false,
        )
    };
    let subtitle = if app.wallet.is_none() {
        "The client stays on this screen until the wallet is ready."
    } else {
        "The client stays on this screen until the wallet state is synchronized."
    };

    egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(widgets::shell_bg()))
        .show(ctx, |ui| {
            widgets::shell_frame()
                .inner_margin(egui::Margin::symmetric(24.0, 22.0))
                .show(ui, |ui| {
                    let card_width = widgets::finite_available_width(ui, 560.0).min(560.0);
                    let top_padding =
                        ((widgets::finite_available_height(ui, 320.0) - 260.0) * 0.38).max(18.0);
                    ui.add_space(top_padding);
                    ui.vertical_centered(|ui| {
                        egui::Frame::none()
                            .fill(widgets::panel_bg())
                            .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
                            .inner_margin(egui::Margin::symmetric(28.0, 24.0))
                            .show(ui, |ui| {
                                ui.set_width(card_width);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        egui::RichText::new("Atho")
                                            .size(18.0)
                                            .strong()
                                            .color(widgets::accent()),
                                    );
                                    ui.add_space(10.0);
                                    ui.add(egui::Spinner::new().size(26.0));
                                    ui.add_space(12.0);
                                    ui.label(
                                        egui::RichText::new(title)
                                            .size(24.0)
                                            .strong()
                                            .color(widgets::text()),
                                    );
                                    ui.add_space(8.0);
                                    widgets::muted_label(ui, subtitle);
                                    ui.add_space(16.0);
                                    ui.label(
                                        egui::RichText::new(stage)
                                            .size(13.0)
                                            .strong()
                                            .color(widgets::text()),
                                    );
                                    ui.add_space(6.0);
                                    widgets::muted_label(
                                        ui,
                                        &format!(
                                            "Blockchain data: {}",
                                            format_storage_size(
                                                app.view_model.blockchain_size_bytes
                                            )
                                        ),
                                    );
                                    if show_progress && app.wallet_preparation_total > 0 {
                                        ui.add_space(6.0);
                                        widgets::muted_label(
                                            ui,
                                            &format!(
                                                "{} / {} steps",
                                                app.wallet_preparation_completed,
                                                app.wallet_preparation_total
                                            ),
                                        );
                                    }
                                    ui.add_space(14.0);
                                    if show_progress {
                                        ui.add(
                                            egui::ProgressBar::new(progress)
                                                .desired_width(widgets::reserved_width(
                                                    card_width, 56.0, 240.0, 320.0,
                                                ))
                                                .animate(!app.reduce_motion()),
                                        );
                                    } else {
                                        ui.add(egui::Spinner::new().size(20.0));
                                    }
                                });
                            });
                    });
                });
        });
}

pub(super) fn format_storage_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else {
        format!("{} B", bytes as u64)
    }
}

fn render_welcome_actions(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let available_width = widgets::finite_available_width(ui, 960.0);
    let available_height = widgets::finite_available_height(ui, 640.0);
    let content_width = (available_width - 88.0).clamp(280.0, 1120.0);
    let compact = content_width < 760.0;
    let card_width = content_width;
    let action_width = if compact {
        (card_width - 48.0).max(240.0)
    } else {
        ((card_width - 250.0) / 2.0).clamp(220.0, 390.0)
    };

    let top_padding = ((available_height - 570.0) * 0.34).clamp(12.0, 96.0);
    ui.add_space(top_padding);
    egui::Frame::none()
        .fill(widgets::panel_bg())
        .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
        .rounding(egui::Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(28.0, 26.0))
        .show(ui, |ui| {
            ui.set_width(card_width);
            ui.set_min_width(card_width);
            if compact {
                ui.vertical_centered(|ui| {
                    let _ = ui.add(resources::logo_badge(60.0));
                    ui.add_space(8.0);
                    render_welcome_copy(app, ui, true);
                    ui.add_space(14.0);
                    render_action_buttons(app, ui, action_width, true);
                });
            } else {
                ui.allocate_ui_with_layout(
                    egui::vec2(card_width, 270.0),
                    egui::Layout::left_to_right(egui::Align::TOP),
                    |ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(190.0, 270.0),
                            egui::Layout::top_down(egui::Align::Center),
                            |ui| {
                                let _ = ui.add(resources::logo_badge(112.0));
                                ui.add_space(12.0);
                                ui.label(
                                    egui::RichText::new("Atho Core")
                                        .size(17.0)
                                        .strong()
                                        .color(widgets::accent()),
                                );
                            },
                        );
                        ui.separator();
                        ui.add_space(24.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2((card_width - 240.0).max(400.0), 270.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                render_welcome_copy(app, ui, false);
                                ui.add_space(20.0);
                                render_action_buttons(app, ui, action_width, false);
                            },
                        );
                    },
                );
            }
            ui.add_space(20.0);
            ui.separator();
            ui.add_space(14.0);
            render_saved_wallet_picker(app, ui, card_width - 56.0);
        });

    ui.add_space(14.0);
    ui.allocate_ui_with_layout(
        egui::vec2(card_width, 42.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(card_width);
            widgets::muted_label(ui, &format!("Network  {}", app.connection.network().id()));
            ui.separator();
            widgets::muted_label(
                ui,
                &format!(
                    "Chain {}",
                    format_storage_size(app.view_model.blockchain_size_bytes)
                ),
            );
            ui.separator();
            widgets::muted_label(ui, "Encrypted wallets required");
            ui.separator();
            widgets::muted_label(ui, "Node stays active while a wallet is locked");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new("ATHO CORE")
                        .monospace()
                        .size(10.5)
                        .color(widgets::accent()),
                );
            });
        },
    );
}

fn render_saved_wallet_picker(app: &mut DesktopApp, ui: &mut egui::Ui, width: f32) {
    let entries = app
        .wallet_registry_entries()
        .into_iter()
        .filter(|entry| app.wallet_path_is_available(&entry.wallet_path))
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return;
    }
    if app.startup_selected_wallet_path.is_empty()
        || !entries
            .iter()
            .any(|entry| entry.wallet_path == app.startup_selected_wallet_path)
    {
        app.startup_selected_wallet_path = entries[0].wallet_path.clone();
    }
    let selected_name = entries
        .iter()
        .find(|entry| entry.wallet_path == app.startup_selected_wallet_path)
        .map(|entry| entry.wallet_name.as_str())
        .unwrap_or("Select wallet");

    ui.set_min_width(width);
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Open saved wallet").strong());
        egui::ComboBox::from_id_source("startup_saved_wallet")
            .selected_text(selected_name)
            .width((width * 0.38).clamp(210.0, 360.0))
            .show_ui(ui, |ui| {
                for entry in &entries {
                    ui.selectable_value(
                        &mut app.startup_selected_wallet_path,
                        entry.wallet_path.clone(),
                        &entry.wallet_name,
                    )
                    .on_hover_text(&entry.wallet_path);
                }
            });
        if ui
            .add_sized([112.0, 30.0], egui::Button::new("Open"))
            .clicked()
        {
            let selected = app.startup_selected_wallet_path.clone();
            if let Err(err) = app.begin_wallet_switch(&selected) {
                app.last_error = Some(err);
            }
        }
    });
    widgets::muted_label(
        ui,
        "Encrypted wallets ask for their password before loading.",
    );
}

fn render_welcome_copy(app: &DesktopApp, ui: &mut egui::Ui, centered: bool) {
    let network = app.connection.network().id();
    if centered {
        ui.vertical_centered(|ui| {
            ui.label(
                egui::RichText::new("Welcome to Atho Core")
                    .size(28.0)
                    .strong()
                    .color(widgets::accent()),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new("A production-focused Atho node, wallet, and miner client.")
                    .size(17.0)
                    .color(widgets::text()),
            );
            ui.add_space(10.0);
            widgets::muted_label(
                ui,
                &format!(
                    "Current network target: {}. You can create a wallet or restore from a recovery phrase below and move straight into the full desktop client.",
                    network
                ),
            );
            ui.add_space(6.0);
            widgets::muted_label(
                ui,
                &format!(
                    "Blockchain data: {}",
                    format_storage_size(app.view_model.blockchain_size_bytes)
                ),
            );
        });
    } else {
        ui.label(
            egui::RichText::new("Welcome to Atho Core")
                .size(34.0)
                .strong()
                .color(widgets::accent()),
        );
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new("A production-focused Atho node, wallet, and miner client.")
                .size(17.0)
                .color(widgets::text()),
        );
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            &format!(
                "Current network target: {}. Create a new HD wallet or restore from a recovery phrase.",
                network
            ),
        );
        ui.add_space(6.0);
        widgets::muted_label(
            ui,
            &format!(
                "Blockchain data: {}",
                format_storage_size(app.view_model.blockchain_size_bytes)
            ),
        );
    }
}

fn render_action_buttons(app: &mut DesktopApp, ui: &mut egui::Ui, width: f32, compact: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Connection mode").strong());
        if ui
            .selectable_label(!app.offline_mode(), "Online")
            .on_hover_text("Run or connect to an Atho node for syncing and broadcasting.")
            .clicked()
        {
            app.set_offline_mode(false);
        }
        if ui
            .selectable_label(app.offline_mode(), "Offline")
            .on_hover_text("Stop network access and use this client for PSAT review and signing.")
            .clicked()
        {
            app.set_offline_mode(true);
        }
    });
    widgets::muted_label(
        ui,
        if app.offline_mode() {
            "Offline signing is active. Wallet keys remain usable, while sync, mining, and broadcast are disabled."
        } else {
            "Online mode syncs wallet activity and can prepare or broadcast a PSAT. Start with --offline on an air-gapped signer."
        },
    );
    ui.add_space(10.0);

    let render_button = |ui: &mut egui::Ui, label: &str, hint: &str| {
        ui.vertical(|ui| {
            ui.add_sized(
                [width, 36.0],
                egui::Button::new(egui::RichText::new(label).size(16.0).strong()),
            )
            .on_hover_text(hint)
        })
        .inner
    };

    if compact {
        if render_button(
            ui,
            "Create Wallet",
            "Create a new Atho HD wallet and show the recovery phrase once.",
        )
        .clicked()
        {
            app.create_form = super::CreateWalletForm::new(app.connection.network());
            let _ = app.generate_create_mnemonic();
            app.launch_page = LaunchPage::CreateWallet;
        }
        ui.add_space(6.0);
        if render_button(
            ui,
            "Recover from Phrase",
            "Restore a wallet from an existing recovery phrase.",
        )
        .clicked()
        {
            app.import_form = super::ImportWalletForm::new(app.connection.network());
            app.launch_page = LaunchPage::ImportWallet;
        }
        ui.add_space(6.0);
        if render_button(
            ui,
            "Open Existing Wallet",
            "Browse to an installed Atho wallet folder.",
        )
        .clicked()
        {
            app.launch_page = LaunchPage::OpenWallet;
        }
        ui.add_space(6.0);
        if render_button(
            ui,
            "Restore Encrypted Backup",
            "Authenticate an encrypted backup and install a protected local copy.",
        )
        .clicked()
        {
            app.import_file_form = ImportWalletFileForm::new(app.connection.network());
            app.launch_page = LaunchPage::ImportWalletFile;
        }
    } else {
        ui.horizontal(|ui| {
            if render_button(
                ui,
                "Create Wallet",
                "Create a new Atho HD wallet and show the recovery phrase once.",
            )
            .clicked()
            {
                app.create_form = super::CreateWalletForm::new(app.connection.network());
                let _ = app.generate_create_mnemonic();
                app.launch_page = LaunchPage::CreateWallet;
            }
            if render_button(
                ui,
                "Recover from Phrase",
                "Restore a wallet from an existing recovery phrase.",
            )
            .clicked()
            {
                app.import_form = super::ImportWalletForm::new(app.connection.network());
                app.launch_page = LaunchPage::ImportWallet;
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if render_button(
                ui,
                "Restore Encrypted Backup",
                "Authenticate an encrypted backup and install a protected local copy.",
            )
            .clicked()
            {
                app.import_file_form = ImportWalletFileForm::new(app.connection.network());
                app.launch_page = LaunchPage::ImportWalletFile;
            }
            if render_button(
                ui,
                "Open Existing Wallet",
                "Browse to an installed Atho wallet folder.",
            )
            .clicked()
            {
                app.launch_page = LaunchPage::OpenWallet;
            }
        });
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Desktop shell layout and high-level chrome for the Qt/egui client.

use super::{
    pages, widgets, ClientNoticeKind, CreateWalletForm, DebugWindowTab, DesktopApp,
    ImportWalletFileForm, ImportWalletForm, LaunchPage, NavTab, SettingsSection,
    MEMPOOL_CLIENT_PAGE_SIZE,
};
use crate::resources;
use eframe::egui;
use zeroize::Zeroize;

/// Renders the main application shell once a wallet is loaded.
pub(crate) fn render_main_shell(app: &mut DesktopApp, ctx: &egui::Context) {
    render_menu_bar(app, ctx);
    render_toolbar(app, ctx);
    render_status_bar(app, ctx);
    if app.wallet_preparation_job.is_none() && !app.authorization_pending() {
        render_mempool_window(app, ctx);
        super::recent_blocks::render(app, ctx);
        render_sync_status_window(app, ctx);
        render_storage_recovery_notice_window(app, ctx);
        render_about_window(app, ctx);
        render_help_window(app, ctx);
        render_guided_tour(app, ctx);
        pages::console::render_window(app, ctx);
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(widgets::shell_bg()))
        .show(ctx, |ui| {
            if app.background_reward_rotation() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Saving the next mining address… Viewing remains available.");
                });
                ui.separator();
            }
            if app.authorization_pending()
                || (app.wallet_preparation_job.is_some()
                    && (!app.background_reward_rotation()
                        || !matches!(app.active_tab, NavTab::Overview | NavTab::Transactions)))
            {
                ui.disable();
            }
            widgets::shell_frame().show(ui, |ui| {
                ui.set_min_width(widgets::finite_available_width(ui, 900.0));
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| pages::render_active_page(app, ui));
            });
        });
}

/// Renders the top menu bar that exposes wallet, settings, and window actions.
fn render_menu_bar(app: &mut DesktopApp, ctx: &egui::Context) {
    egui::TopBottomPanel::top("menu_bar")
        .exact_height(28.0)
        .frame(
            egui::Frame::none()
                .fill(widgets::menu_bg())
                .stroke(egui::Stroke::new(1.0, widgets::panel_stroke())),
        )
        .show(ctx, |ui| {
            if app.wallet_preparation_job.is_some() || app.authorization_pending() {
                ui.disable();
            }
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Create Wallet").clicked() {
                        app.create_form = CreateWalletForm::new(app.connection.network());
                        let _ = app.generate_create_mnemonic();
                        app.launch_page = LaunchPage::CreateWallet;
                        app.clear_wallet_state();
                        ui.close_menu();
                    }
                    if ui.button("Import Wallet").clicked() {
                        app.import_form = ImportWalletForm::new(app.connection.network());
                        app.launch_page = LaunchPage::ImportWallet;
                        app.clear_wallet_state();
                        ui.close_menu();
                    }
                    if ui.button("Restore Encrypted Wallet File").clicked() {
                        app.import_file_form = ImportWalletFileForm::new(app.connection.network());
                        app.launch_page = LaunchPage::ImportWalletFile;
                        app.clear_wallet_state();
                        ui.close_menu();
                    }
                    let known_wallets = app.wallet_registry_entries();
                    if !known_wallets.is_empty() {
                        ui.separator();
                        ui.menu_button("Switch Wallet", |ui| {
                            for entry in known_wallets {
                                let is_current = app.wallet_path_matches(&entry.wallet_path);
                                let is_available = app.wallet_path_is_available(&entry.wallet_path);
                                let label = if is_current {
                                    format!("{}  [current]", entry.wallet_name)
                                } else if !is_available {
                                    format!("{}  [unavailable]", entry.wallet_name)
                                } else {
                                    entry.wallet_name.clone()
                                };
                                let response = ui
                                    .add_enabled(
                                        !is_current && is_available,
                                        egui::Button::new(label),
                                    )
                                    .on_hover_text(entry.wallet_path.clone());
                                if response.clicked() {
                                    if let Err(err) = app.begin_wallet_switch(&entry.wallet_path) {
                                        app.last_error = Some(err);
                                    }
                                    ui.close_menu();
                                }
                            }
                        });
                    }
                    ui.separator();
                    if app.wallet_is_locked() {
                        if ui.button("Unlock Wallet").clicked() {
                            app.open_active_wallet_unlock_dialog();
                            ui.close_menu();
                        }
                    } else if app.wallet_path.is_some() && ui.button("Lock Wallet").clicked() {
                        app.lock_active_wallet("Wallet locked");
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                ui.menu_button("Settings", |ui| {
                    for section in SettingsSection::variants() {
                        if ui.button(section.label()).clicked() {
                            app.active_tab = NavTab::Settings;
                            app.settings_section = section;
                            ui.close_menu();
                        }
                    }
                    ui.separator();
                    ui.menu_button("Mining Actions", |ui| {
                        if ui.button("Mine Once").clicked() {
                            app.active_tab = NavTab::Settings;
                            app.settings_section = SettingsSection::Mining;
                            app.ui_state.generate_coins = false;
                            if app.ui_state.connected && app.wallet_public_view_available() {
                                if app.mining_job.is_some() {
                                    app.restart_mining_job();
                                } else {
                                    app.start_mining_job();
                                }
                            }
                            ui.close_menu();
                        }
                        if ui.button("Mine Continuously").clicked() {
                            app.active_tab = NavTab::Settings;
                            app.settings_section = SettingsSection::Mining;
                            app.ui_state.generate_coins = true;
                            if app.ui_state.connected && app.wallet_public_view_available() {
                                if app.mining_job.is_some() {
                                    app.restart_mining_job();
                                } else {
                                    app.start_mining_job();
                                }
                            }
                            ui.close_menu();
                        }
                        if ui.button("Stop Miner").clicked() {
                            app.stop_mining_job();
                            ui.close_menu();
                        }
                    });
                });

                ui.menu_button("Window", |ui| {
                    if ui.button("Main Window").clicked() {
                        app.close_debug_window();
                        ui.close_menu();
                    }
                    ui.separator();
                    for tab in DebugWindowTab::variants() {
                        if ui.button(tab.label()).clicked() {
                            app.open_debug_window(tab);
                            ui.close_menu();
                        }
                    }
                });

                ui.menu_button("Help", |ui| {
                    if ui.button("How To & FAQ").clicked() {
                        app.show_help_dialog = true;
                        ui.close_menu();
                    }
                    if ui.button("Guided Walkthrough").clicked() {
                        app.open_guided_tour();
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Node Window").clicked() {
                        app.open_debug_window(DebugWindowTab::Console);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Keyboard Shortcuts    F1").clicked() {
                        app.show_keyboard_shortcuts_dialog = true;
                        ui.close_menu();
                    }
                    if ui.button("About Atho").clicked() {
                        app.show_about_dialog = true;
                        ui.close_menu();
                    }
                });
            });
        });
}

fn render_toolbar(app: &mut DesktopApp, ctx: &egui::Context) {
    egui::TopBottomPanel::top("toolbar")
        .exact_height(66.0)
        .frame(
            egui::Frame::none()
                .fill(widgets::toolbar_bg())
                .stroke(egui::Stroke::new(1.0, widgets::panel_stroke())),
        )
        .show(ctx, |ui| {
            if (app.wallet_preparation_job.is_some() && !app.background_reward_rotation()) || app.authorization_pending() { ui.disable(); }
            let compact = widgets::finite_available_width(ui, 960.0) < 850.0;
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.x = 4.0;
                for tab in NavTab::toolbar_tabs() {
                    let response = if compact {
                        widgets::compact_tab(ui, app.active_tab == tab, tab.label(), 82.0)
                    } else {
                        match tab {
                        NavTab::Overview => widgets::toolbar_tab(
                            ui,
                            app.active_tab == tab,
                            tab.label(),
                            resources::overview_icon(26.0),
                        ),
                        NavTab::Send => widgets::toolbar_tab(
                            ui,
                            app.active_tab == tab,
                            tab.label(),
                            resources::send_icon(26.0),
                        ),
                        NavTab::Receive => widgets::toolbar_tab(
                            ui,
                            app.active_tab == tab,
                            tab.label(),
                            resources::receive_icon(26.0),
                        ),
                        NavTab::Transactions => widgets::toolbar_tab(
                            ui,
                            app.active_tab == tab,
                            tab.label(),
                            resources::history_icon(26.0),
                        ),
                        NavTab::DebugConsole => continue,
                        NavTab::Settings => continue,
                        }
                    };
                    let response = response.on_hover_text(nav_tab_tooltip(tab));
                    if response.clicked() {
                        app.active_tab = tab;
                    }
                }

                ui.add_space(4.0);
                if ui
                    .add_sized(
                        [if compact { 76.0 } else { 90.0 }, 30.0],
                        egui::Button::new("Settings"),
                    )
                    .on_hover_text("Open wallet, security, node, mining, and client settings.")
                    .clicked()
                {
                    app.active_tab = NavTab::Settings;
                }
                if ui
                    .add_sized(
                        [if compact { 76.0 } else { 90.0 }, 30.0],
                        egui::Button::new("Console"),
                    )
                    .on_hover_text(
                        "Open the Atho node window with console, peers, and network diagnostics.",
                    )
                    .clicked()
                {
                    app.open_debug_window(DebugWindowTab::Console);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let label = if app.wallet_is_locked() {
                        "Unlock"
                    } else {
                        "Lock"
                    };
                    if ui
                        .add_enabled(app.wallet_preparation_job.is_none(), egui::Button::new(label).min_size(egui::vec2(if compact { 68.0 } else { 78.0 }, 30.0)))
                        .on_hover_text(if app.wallet_is_locked() {
                            "Unlock the active wallet. The node continues running while locked."
                        } else {
                            "Remove private wallet material from memory while keeping the node running."
                        })
                        .clicked()
                    {
                        if app.wallet_is_locked() {
                            app.open_active_wallet_unlock_dialog();
                        } else {
                            app.lock_active_wallet("Wallet locked");
                        }
                    }
                });
            });
        });
}

fn render_status_bar(app: &mut DesktopApp, ctx: &egui::Context) {
    egui::TopBottomPanel::bottom("status_bar")
        .exact_height(38.0)
        .frame(
            egui::Frame::none()
                .fill(widgets::status_bg())
                .stroke(egui::Stroke::new(1.0, widgets::panel_stroke())),
        )
        .show(ctx, |ui| {
            if app.wallet_preparation_job.is_some() || app.authorization_pending() { ui.disable(); }
            let status_text = if app.ui_state.connected && app.view_model.chain_synced() {
                String::from("Synced")
            } else if (app.ui_state.connected && app.view_model.running)
                || app.connection.has_local_node()
            {
                String::from("Synchronizing with network...")
            } else {
                String::from("Disconnected")
            };
            let show_sync_bar =
                app.ui_state.connected && app.view_model.running && !app.view_model.chain_synced();
            let progress = if show_sync_bar {
                app.view_model.sync_progress_display()
            } else {
                0.0
            };
            let blocks_left = app
                .view_model
                .sync_target_height()
                .saturating_sub(app.view_model.block_count);
            let sync_tooltip = sync_tooltip_text(app, blocks_left, progress);

            ui.horizontal(|ui| {
                let available = widgets::finite_available_width(ui, 760.0);
                let right_width = (available * 0.40).clamp(280.0, 340.0);
                let left_width = (available - right_width - 6.0).max(140.0);
                let status_height = widgets::finite_widget_height(ui, 24.0, 1.0);

                ui.allocate_ui_with_layout(
                    egui::vec2(left_width, status_height),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let status_response = ui.add(
                            egui::Button::new(
                                egui::RichText::new(format!("{status_text}  ›"))
                                    .size(14.0)
                                    .color(widgets::text()),
                            )
                            .fill(if app.ui_state.connected && app.view_model.chain_synced() {
                                widgets::toolbar_active()
                            } else {
                                widgets::panel_bg()
                            })
                            .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
                            .rounding(egui::Rounding::same(4.0))
                            .min_size(egui::vec2(0.0, 23.0)),
                        );
                        status_response.clone().on_hover_text(sync_tooltip.clone());
                        if status_response.clicked() {
                            app.show_sync_status_dialog = true;
                        }
                        if show_sync_bar {
                            let progress_width = (left_width * 0.32).clamp(110.0, 220.0);
                            let progress_text = if app.view_model.headers_synced {
                                format!("{:.2}%", progress * 100.0)
                            } else {
                                String::from("Syncing headers")
                            };
                            let progress_response = ui.add(
                                egui::ProgressBar::new(progress)
                                    .desired_width(progress_width)
                                    .fill(widgets::sync_progress_fill())
                                    .text(progress_text),
                            ).interact(egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            progress_response
                                .clone()
                                .on_hover_text(sync_tooltip.clone());
                            if progress_response.clicked() {
                                app.show_sync_status_dialog = true;
                            }
                            ui.separator();
                        }
                        if ui.button(format!("Height {}  ›", app.view_model.block_count))
                            .on_hover_text("Preview the latest 10 blocks without downloading transaction bodies.").clicked() {
                            app.open_recent_blocks();
                        }
                        ui.separator();
                        widgets::muted_label(
                            ui,
                            &format!("Target {}", app.view_model.sync_target_height()),
                        )
                        .on_hover_text(
                            "Best known sync target advertised by the current peer set.",
                        );
                        ui.separator();
                        let mempool_response = ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new(format!(
                                        "Mempool {}  ›",
                                        app.view_model.mempool_count
                                    ))
                                    .size(14.0)
                                    .color(widgets::muted()),
                                )
                                .frame(false),
                            )
                            .on_hover_text(
                                "Open a bounded, lightweight list of local mempool transactions.",
                            );
                        if mempool_response.clicked() {
                            app.open_mempool_dialog();
                        }
                        ui.separator();
                        widgets::muted_label(
                            ui,
                            &format!(
                                "Chain data {}",
                                super::startup::format_storage_size(
                                    app.view_model.blockchain_size_bytes
                                )
                            ),
                        )
                        .on_hover_text(
                            "Total current on-disk size for this network, including the block archive, chain database, and indexes.",
                        );
                        if let Some(error) = &app.last_error {
                            ui.separator();
                            ui.colored_label(widgets::warning(), "!")
                                .on_hover_text(error);
                        }
                    },
                );

                ui.add_space(6.0);
                let right_available = widgets::finite_widget_width(ui, right_width, 120.0);
                let right_height = widgets::finite_widget_height(ui, 24.0, 1.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(right_available, right_height),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.add_space(6.0);
                        ui.add(resources::sync_icon(16.0, app.view_model.chain_synced()))
                            .on_hover_text(sync_tooltip);
                        ui.add(resources::network_icon(16.0, app.ui_state.connected))
                            .on_hover_text(if app.ui_state.connected {
                                "RPC connected to the expected Atho network."
                            } else {
                                "RPC is disconnected or the managed local node is still starting."
                            });
                        ui.separator();
                        ui.add(resources::hd_enabled_icon(16.0))
                            .on_hover_text(if app.wallet_is_locked() {
                                "Wallet locked. Node networking and synchronization remain active."
                            } else {
                                "HD wallet loaded and unlocked."
                            });
                        widgets::muted_label(
                            ui,
                            if app.wallet_is_locked() {
                                "Wallet locked"
                            } else {
                                "Wallet unlocked"
                            },
                        );
                        egui::ComboBox::from_id_source("shell_display_unit")
                            .selected_text(app.display_unit().label())
                            .width(138.0)
                            .show_ui(ui, |ui| {
                                for unit in crate::app::amounts::DisplayUnit::variants() {
                                    if ui
                                        .selectable_label(app.display_unit() == unit, unit.label())
                                        .clicked()
                                    {
                                        app.set_display_unit(unit);
                                    }
                                }
                            })
                            .response
                            .on_hover_text(
                                "Display unit for balances, history, and wallet amounts. This only changes UI formatting; consensus remains integer atoms.",
                            );
                        ui.separator();
                        widgets::muted_label(ui, &app.view_model.network_label);
                    },
                );
            });
        });
}

pub(crate) fn render_wallet_unlock_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.wallet_unlock_form.open {
        return;
    }
    let mut open = true;
    let mut unlock = false;
    let mut cancel = false;
    egui::Window::new("Unlock Wallet")
        .id(egui::Id::new("wallet_unlock_modal"))
        .collapsible(false)
        .resizable(false)
        .default_width(420.0)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(&app.wallet_unlock_form.wallet_name)
                    .size(18.0)
                    .strong(),
            );
            widgets::muted_label(
                ui,
                "The node keeps syncing and relaying while the wallet is locked.",
            );
            ui.add_space(12.0);
            ui.label("Wallet password");
            let response = ui.add(
                egui::TextEdit::singleline(&mut app.wallet_unlock_form.password)
                    .desired_width(380.0)
                    .password(!app.wallet_unlock_form.show_password),
            );
            ui.checkbox(&mut app.wallet_unlock_form.show_password, "Show password");
            if !app.wallet_unlock_form.error_message.is_empty() {
                ui.add_space(8.0);
                widgets::error_banner(ui, &app.wallet_unlock_form.error_message, "ATHO-UI-401");
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !app.wallet_unlock_form.password.is_empty(),
                        egui::Button::new("Unlock"),
                    )
                    .clicked()
                    || (response.lost_focus()
                        && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                {
                    unlock = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    if unlock {
        if let Err(err) = app.submit_wallet_unlock() {
            app.wallet_unlock_form.error_message = super::friendly_client_error(&err);
            app.last_error = Some(err);
            app.wallet_unlock_form.open = true;
        }
    } else if cancel || !open {
        app.wallet_unlock_form.password.zeroize();
        app.wallet_unlock_form.open = false;
    }
}

pub(crate) fn render_wallet_delete_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.wallet_delete_form.open {
        return;
    }
    let mut open = true;
    let mut delete = false;
    let mut cancel = false;
    egui::Window::new("Delete Wallet")
        .id(egui::Id::new("wallet_delete_modal"))
        .collapsible(false)
        .resizable(false)
        .default_width(480.0)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(&app.wallet_delete_form.wallet_name)
                    .size(18.0)
                    .strong(),
            );
            ui.add_space(6.0);
            ui.colored_label(
                widgets::error(),
                "This permanently removes the local wallet and its recovery copy.",
            );
            widgets::muted_label(ui, "Back up the wallet before continuing.");
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(&app.wallet_delete_form.wallet_path)
                    .monospace()
                    .size(11.5),
            );
            ui.add_space(12.0);
            ui.label("Wallet password");
            let response = ui.add(
                egui::TextEdit::singleline(&mut app.wallet_delete_form.password)
                    .desired_width(440.0)
                    .password(!app.wallet_delete_form.show_password),
            );
            ui.checkbox(&mut app.wallet_delete_form.show_password, "Show password");
            if !app.wallet_delete_form.error_message.is_empty() {
                ui.add_space(8.0);
                widgets::error_banner(ui, &app.wallet_delete_form.error_message, "ATHO-UI-421");
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !app.wallet_delete_form.password.is_empty(),
                        egui::Button::new(
                            egui::RichText::new("Delete Wallet").color(widgets::error()),
                        ),
                    )
                    .clicked()
                    || (response.lost_focus()
                        && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                {
                    delete = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if delete {
        if let Err(err) = app.submit_wallet_delete() {
            app.wallet_delete_form.password.zeroize();
            app.wallet_delete_form.error_message = super::friendly_client_error(&err);
            app.last_error = Some(err);
            app.wallet_delete_form.open = true;
        }
    } else if cancel || !open {
        app.wallet_delete_form = super::WalletDeleteForm::default();
    }
}

pub(crate) fn render_encrypted_backup_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.encrypted_backup_form.open {
        return;
    }
    let mut open = true;
    let mut export = false;
    let mut cancel = false;
    egui::Window::new("Export Encrypted Wallet Backup")
        .id(egui::Id::new("encrypted_wallet_backup_modal"))
        .collapsible(false)
        .resizable(false)
        .default_width(460.0)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            widgets::muted_label(ui, "Destination");
            ui.label(
                egui::RichText::new(&app.encrypted_backup_form.destination_path)
                    .monospace()
                    .size(12.0),
            );
            ui.add_space(12.0);
            ui.label("Current wallet password");
            ui.add(
                egui::TextEdit::singleline(&mut app.encrypted_backup_form.current_password)
                    .desired_width(420.0)
                    .password(!app.encrypted_backup_form.show_passwords),
            );
            ui.add_space(8.0);
            ui.checkbox(
                &mut app.encrypted_backup_form.use_separate_password,
                "Protect this backup with a different password",
            );
            if app.encrypted_backup_form.use_separate_password {
                ui.add_space(8.0);
                ui.label("Backup password");
                ui.add(
                    egui::TextEdit::singleline(&mut app.encrypted_backup_form.backup_password)
                        .desired_width(420.0)
                        .password(!app.encrypted_backup_form.show_passwords),
                );
                ui.add_space(8.0);
                ui.label("Confirm backup password");
                ui.add(
                    egui::TextEdit::singleline(
                        &mut app.encrypted_backup_form.backup_password_confirm,
                    )
                    .desired_width(420.0)
                    .password(!app.encrypted_backup_form.show_passwords),
                );
            } else {
                widgets::muted_label(ui, "The backup will use the current wallet password.");
            }
            ui.checkbox(
                &mut app.encrypted_backup_form.show_passwords,
                "Show passwords",
            );
            if !app.encrypted_backup_form.error_message.is_empty() {
                ui.add_space(8.0);
                widgets::error_banner(
                    ui,
                    &app.encrypted_backup_form.error_message,
                    super::client_error_code(&app.encrypted_backup_form.error_message),
                );
            }
            if app.encrypted_backup_job.is_some() {
                ui.add_space(8.0);
                widgets::loading_row(
                    ui,
                    "Authenticating, encrypting, and verifying the backup...",
                );
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let ready = !app.encrypted_backup_form.current_password.is_empty()
                    && (!app.encrypted_backup_form.use_separate_password
                        || (!app.encrypted_backup_form.backup_password.is_empty()
                            && app.encrypted_backup_form.backup_password
                                == app.encrypted_backup_form.backup_password_confirm));
                if ui
                    .add_enabled(
                        ready && app.encrypted_backup_job.is_none(),
                        egui::Button::new("Export Backup"),
                    )
                    .clicked()
                {
                    export = true;
                }
                if ui
                    .add_enabled(
                        app.encrypted_backup_job.is_none(),
                        egui::Button::new("Cancel"),
                    )
                    .clicked()
                {
                    cancel = true;
                }
            });
            widgets::muted_label(
                ui,
                "The backup is authenticated, encrypted, and written with restricted permissions.",
            );
        });
    if export {
        match app.submit_encrypted_backup_export() {
            Ok(()) => {
                app.last_error = None;
                app.send_status = String::from("Creating encrypted wallet backup...");
            }
            Err(err) => {
                app.encrypted_backup_form.error_message = super::friendly_client_error(&err);
                app.last_error = Some(err);
                app.encrypted_backup_form.open = true;
            }
        }
    } else if (cancel || !open) && app.encrypted_backup_job.is_none() {
        app.encrypted_backup_form = Default::default();
    }
}

pub(crate) fn render_client_notice(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some(notice) = app.client_notice.clone() else {
        return;
    };
    let (fill, stroke, title_color) = match notice.kind {
        ClientNoticeKind::Success => (
            widgets::success_soft(),
            egui::Stroke::new(1.0, widgets::success()),
            widgets::success(),
        ),
        ClientNoticeKind::Error => (
            widgets::error_soft(),
            egui::Stroke::new(1.0, widgets::error()),
            widgets::error(),
        ),
    };
    let mut dismiss = false;
    let mut reveal = false;
    let mut open_diagnostics = false;
    egui::Area::new(egui::Id::new("client_feedback_notice"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-16.0, 104.0))
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(fill)
                .stroke(stroke)
                .rounding(egui::Rounding::same(5.0))
                .shadow(egui::epaint::Shadow {
                    offset: egui::vec2(0.0, 3.0),
                    blur: 12.0,
                    spread: 0.0,
                    color: egui::Color32::from_black_alpha(28),
                })
                .inner_margin(egui::Margin::symmetric(14.0, 11.0))
                .show(ui, |ui| {
                    ui.set_max_width(390.0);
                    ui.set_min_width(280.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(&notice.title)
                                .size(13.5)
                                .strong()
                                .color(title_color),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Close").clicked() {
                                dismiss = true;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(&notice.message)
                            .size(12.0)
                            .color(widgets::text()),
                    );
                    ui.horizontal(|ui| {
                        if let Some(code) = notice.code {
                            ui.label(
                                egui::RichText::new(code)
                                    .monospace()
                                    .size(10.5)
                                    .color(widgets::muted()),
                            );
                        }
                        if notice.reveal_path.is_some() && ui.button("Show saved file").clicked() {
                            reveal = true;
                        }
                        if notice.kind == ClientNoticeKind::Error {
                            let mut report = notice.code.unwrap_or("ATHO-UI-500").to_string();
                            report.push('\n');
                            report.push_str(
                                notice.details.as_deref().unwrap_or(notice.message.as_str()),
                            );
                            if ui.button("Copy details").clicked() {
                                DesktopApp::copy_text(ui, report);
                            }
                            if ui.button("Open diagnostics").clicked() {
                                open_diagnostics = true;
                            }
                        }
                    });
                });
        });
    if reveal {
        app.reveal_client_notice_path();
    }
    if dismiss {
        app.dismiss_client_notice();
    }
    if open_diagnostics {
        app.open_debug_window(DebugWindowTab::Logs);
        app.dismiss_client_notice();
    }
}

fn render_help_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_help_dialog {
        return;
    }

    let mut open = true;
    let mut restart_tour = false;
    egui::Window::new("Atho Help — How To & FAQ")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(700.0, 620.0))
        .max_size(shell_dialog_max_size(ctx, 820.0, 760.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::overview_icon(20.0));
                ui.label(
                    egui::RichText::new("Wallet guide")
                        .size(18.0)
                        .strong()
                        .color(widgets::text()),
                );
                if ui.button("Start guided walkthrough").clicked() {
                    restart_tour = true;
                }
            });
            widgets::muted_label(
                ui,
                "Search short, task-focused instructions. Your recovery phrase and private keys should never be shared.",
            );
            ui.add_space(10.0);
            ui.add_sized(
                [widgets::finite_widget_width(ui, 620.0, 260.0), 30.0],
                egui::TextEdit::singleline(&mut app.help_search)
                    .hint_text("Search help, for example: send, backup, sync"),
            );
            let query = app.help_search.trim().to_ascii_lowercase();
            ui.add_space(12.0);

            widgets::section_header(ui, "How to");
            for (title, body) in [
                ("Get synchronized", "Keep Atho open until the status bar reports that the node is synchronized. Sending is intentionally unavailable while the wallet or chain is still preparing."),
                ("Send ATHO", "Open Send, enter or paste a network-matching address and amount, then press Enter or choose Review payment. Check the fee review and the separate final broadcast review."),
                ("Receive ATHO", "Open Receive, add an optional label and amount, create the request, then share the displayed address or QR code. Confirm the address on the screen before sharing it."),
                ("Back up and restore", "Open Settings → Wallet to create an encrypted backup. Store recovery words offline. During restore, type three letters to see a word suggestion; Enter or Tab accepts it and advances."),
                ("Use Hash", "Choose the Hash wallet profile when stronger SLH-DSA-SHAKE-128s authorization is required. Keep its recovery material separate and verify the wallet type before receiving funds."),
                ("Review activity", "Open Transactions to search history. Click a transaction for confirmations and details; use the mempool view for transactions waiting to be mined."),
                ("Protect the wallet", "Encrypt the wallet, lock it when unattended, verify destinations, and never paste a recovery phrase into a website or support chat."),
            ] {
                if help_matches(&query, title, body) {
                    egui::CollapsingHeader::new(title)
                        .default_open(query.is_empty() && title == "Get synchronized")
                        .show(ui, |ui| {
                            ui.label(body);
                        });
                }
            }

            ui.add_space(14.0);
            widgets::section_header(ui, "Frequently asked questions");
            for (title, body) in [
                ("Why can’t I send yet?", "The wallet may be locked, offline, scanning, or behind the network tip. Read the status bar and sync details; the client blocks unsafe sends and provides a specific reason."),
                ("Can Enter broadcast by accident?", "No. Enter can move through the send workflow, but the fee review and final broadcast review remain separate. The final page clearly states that broadcast cannot be undone."),
                ("What fee should I choose?", "Normal is appropriate for most payments. The required serialized-byte fee floor always applies; an extra tip can improve selection during mempool pressure."),
                ("Why is a payment pending?", "A broadcast payment remains pending until a miner includes it. Confirm that the node is connected and synchronized, then inspect the mempool or transaction details."),
                ("What if I lose this computer?", "Restore from the offline recovery phrase or an encrypted wallet backup. A password alone cannot recover a missing wallet file or phrase."),
                ("Where are advanced controls?", "Open Send → Advanced Send for multiple recipients, custom change, coin control, labels, fee details, and offline PSAT workflows."),
            ] {
                if help_matches(&query, title, body) {
                    egui::CollapsingHeader::new(title).show(ui, |ui| {
                        ui.label(body);
                    });
                }
            }
        });
    if restart_tour {
        app.show_help_dialog = false;
        app.open_guided_tour();
    } else if !open {
        app.show_help_dialog = false;
    }
}

fn help_matches(query: &str, title: &str, body: &str) -> bool {
    query.is_empty()
        || title.to_ascii_lowercase().contains(query)
        || body.to_ascii_lowercase().contains(query)
}

fn render_guided_tour(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_guided_tour {
        return;
    }

    let steps = [
        ("Welcome to Atho", "The toolbar across the top is the fastest way to move through the wallet. The status bar always shows connection, synchronization, and wallet state.", "Start at Overview to check balance and readiness.", NavTab::Overview),
        ("Know when you are ready", "Overview summarizes balances and recent activity. Wait for synchronization to finish before trusting a balance or sending.", "Look at the sync and connection indicators around Overview.", NavTab::Overview),
        ("Send with two reviews", "Enter a destination and amount, then review the fee. A separate final screen shows every recipient and the exact wallet debit before broadcast.", "The Send tab is highlighted and ready to explore.", NavTab::Send),
        ("Receive and verify", "Create a labeled receive request, then share its address or QR code. Always verify the visible address before sharing it.", "Use Receive for a fresh payment request.", NavTab::Receive),
        ("Follow payments", "Transactions contains confirmed history, pending payments, search, transaction details, and the lightweight mempool view.", "Use Transactions to investigate payment status.", NavTab::Transactions),
        ("Make it yours", "Settings controls wallet security, display, network, mining, and diagnostics. This guide and the searchable How To & FAQ remain in the Help menu.", "Open Help → How To & FAQ whenever you need a refresher.", NavTab::Settings),
    ];
    app.guided_tour_step = app.guided_tour_step.min(steps.len() - 1);
    let (title, body, pointer, target_tab) = steps[app.guided_tour_step];
    app.active_tab = target_tab;
    let mut open = true;
    let mut back = false;
    let mut next = false;
    let mut finish = false;
    egui::Window::new("Guided Walkthrough")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-22.0, 106.0))
        .default_width(390.0)
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} / {}", app.guided_tour_step + 1, steps.len()))
                        .monospace()
                        .color(widgets::accent()),
                );
                ui.add(
                    egui::ProgressBar::new((app.guided_tour_step + 1) as f32 / steps.len() as f32)
                        .desired_width(250.0)
                        .show_percentage(),
                );
            });
            ui.add_space(10.0);
            ui.label(egui::RichText::new(title).size(19.0).strong());
            ui.add_space(6.0);
            ui.label(body);
            ui.add_space(10.0);
            egui::Frame::none()
                .fill(widgets::accent_soft())
                .stroke(egui::Stroke::new(1.0, widgets::accent()))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("→").strong().color(widgets::accent()));
                        ui.label(pointer);
                    });
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(app.guided_tour_step > 0, egui::Button::new("Back"))
                    .clicked()
                {
                    back = true;
                }
                if app.guided_tour_step + 1 == steps.len() {
                    if ui.button("Finish").clicked() {
                        finish = true;
                    }
                } else if ui.button("Next").clicked() {
                    next = true;
                }
                if ui.button("Skip tour").clicked() {
                    finish = true;
                }
            });
        });

    if back {
        app.guided_tour_step = app.guided_tour_step.saturating_sub(1);
    } else if next {
        app.guided_tour_step = (app.guided_tour_step + 1).min(steps.len() - 1);
    } else if finish || !open {
        app.finish_guided_tour();
    }
}

pub(crate) fn render_keyboard_shortcuts_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_keyboard_shortcuts_dialog {
        return;
    }
    let mut open = true;
    egui::Window::new("Keyboard Shortcuts")
        .collapsible(false)
        .resizable(false)
        .default_width(430.0)
        .open(&mut open)
        .show(ctx, |ui| {
            widgets::muted_label(
                ui,
                "Use Ctrl on Windows/Linux or Command on macOS. Shortcuts never bypass wallet confirmation dialogs.",
            );
            ui.add_space(12.0);
            egui::Grid::new("keyboard_shortcuts_grid")
                .num_columns(2)
                .spacing([24.0, 9.0])
                .striped(true)
                .show(ui, |ui| {
                    for (keys, action) in [
                        ("Ctrl/⌘ + 1", "Open Overview"),
                        ("Ctrl/⌘ + 2", "Open Send"),
                        ("Ctrl/⌘ + 3", "Open Receive"),
                        ("Ctrl/⌘ + 4", "Open Transactions"),
                        ("Ctrl/⌘ + ,", "Open Settings"),
                        ("Ctrl/⌘ + Shift + C", "Open Node Console"),
                        ("Ctrl/⌘ + Shift + L", "Lock or unlock wallet"),
                        ("Tab", "Move to the next form field"),
                        ("Enter", "Accept a recovery suggestion or advance Send"),
                        ("Esc", "Back out of the active Send review"),
                        ("F1", "Show this reference"),
                    ] {
                        ui.label(egui::RichText::new(keys).monospace().strong());
                        ui.label(action);
                        ui.end_row();
                    }
                });
            ui.add_space(12.0);
            if ui.button("Close").clicked() {
                app.show_keyboard_shortcuts_dialog = false;
            }
        });
    if !open {
        app.show_keyboard_shortcuts_dialog = false;
    }
}

fn render_storage_recovery_notice_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_storage_recovery_notice_dialog {
        return;
    }
    let Some(notice) = app.storage_recovery_notice.clone() else {
        app.show_storage_recovery_notice_dialog = false;
        return;
    };

    let mut open = true;
    egui::Window::new("Storage Recovered")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(480.0, 240.0))
        .max_size(shell_dialog_max_size(ctx, 620.0, 480.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(&notice)
                    .color(widgets::text())
                    .size(14.0),
            );
            ui.add_space(12.0);
            if ui.button("OK").clicked() {
                app.dismiss_storage_recovery_notice();
            }
        });

    if !open {
        app.dismiss_storage_recovery_notice();
    }
}

fn render_sync_status_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_sync_status_dialog {
        return;
    }

    let target = app.view_model.sync_target_height();
    let blocks_left = target.saturating_sub(app.view_model.block_count);
    let progress = app.view_model.sync_progress_display();
    let estimated_time_left = estimate_sync_time_left(app);
    let progress_per_hour = estimated_progress_per_hour(app);
    let last_block_time = if app.view_model.tip_timestamp == 0 {
        String::from("Unknown")
    } else {
        format!("{} ago", age_label(app.view_model.tip_timestamp))
    };
    let blocks_left_label = if app.view_model.headers_synced {
        blocks_left.to_string()
    } else if target > app.view_model.block_count {
        format!("{blocks_left} (known target; syncing headers)")
    } else {
        String::from("Unknown. Discovering network tip")
    };

    let mut open = app.show_sync_status_dialog;
    let mut hide_requested = false;

    egui::Window::new("Synchronization status")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(580.0, 430.0))
        .max_size(shell_dialog_max_size(ctx, 720.0, 620.0))
        .open(&mut open)
        .show(ctx, |ui| {
            widgets::dialog_frame().show(ui, |ui| {
                let warning = if app.view_model.chain_synced() {
                    "The local Atho chain is caught up with the advertised network target."
                } else {
                    "The local Atho chain is still synchronizing to the network tip. Sending transactions and mining stay blocked until sync completes because balances, history, and spendability may still change."
                };
                ui.horizontal_top(|ui| {
                    ui.add(resources::warning_icon(22.0));
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(warning)
                            .size(13.0)
                            .color(widgets::text()),
                    );
                });
                ui.add_space(14.0);

                egui::Grid::new("sync_status_grid")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        ui.strong("Number of blocks left");
                        ui.label(blocks_left_label);
                        ui.end_row();

                        ui.strong("Last local block time");
                        ui.label(last_block_time);
                        ui.end_row();

                        ui.strong("Progress");
                        ui.label(format!("{:.2}%", progress * 100.0));
                        ui.end_row();

                        ui.strong("Progress increase per hour");
                        ui.label(progress_per_hour.unwrap_or_else(|| String::from("Unknown")));
                        ui.end_row();

                        ui.strong("Estimated time left");
                        ui.label(
                            estimated_time_left
                                .map(format_duration_human)
                                .unwrap_or_else(|| String::from("Unknown")),
                        );
                        ui.end_row();

                        ui.strong("Connected peers");
                        ui.label(app.view_model.peer_count.to_string());
                        ui.end_row();

                        ui.strong("Connecting peers");
                        ui.label(app.view_model.connecting_peer_count.to_string());
                        ui.end_row();

                        let sync = &app.view_model.sync_performance;
                        ui.strong("Block download rate");
                        ui.label(format!(
                            "{:.1} blocks/s",
                            sync.downloaded_blocks_per_second_milli as f64 / 1_000.0
                        ));
                        ui.end_row();

                        ui.strong("Validated + connected rate");
                        ui.label(format!(
                            "{:.1} blocks/s",
                            sync.connected_blocks_per_second_milli as f64 / 1_000.0
                        ));
                        ui.end_row();

                        ui.strong("Chain commit latency");
                        ui.label(format!(
                            "{} ms EWMA",
                            sync.chainstate_commit_latency_ewma_ms
                        ));
                        ui.end_row();

                        ui.strong("Sync queues");
                        ui.label(format!(
                            "download {} pending / {} in flight · validation {} · headers {}",
                            sync.pending_download_blocks,
                            sync.inflight_download_blocks,
                            sync.pending_validation_blocks,
                            sync.pending_header_heights
                        ));
                        ui.end_row();
                    });

                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Hide").clicked() {
                        hide_requested = true;
                    }
                });
            });
        });

    if !app.view_model.chain_synced() && (hide_requested || !open) {
        app.sync_status_hidden_until_synced = true;
    }
    if app.view_model.chain_synced() {
        app.sync_status_hidden_until_synced = false;
    }
    app.show_sync_status_dialog = open && !hide_requested;
}

fn render_mempool_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_mempool_dialog {
        return;
    }

    let mut open = app.show_mempool_dialog;
    let mut requested_cursor = None;
    let mut refresh_requested = false;
    egui::Window::new("Mempool transactions")
        // Use a versioned ID so clients that previously persisted the overly
        // tall window start with the compact layout below.
        .id(egui::Id::new("mempool_transactions_v2"))
        .collapsible(false)
        .resizable(true)
        .default_size(egui::vec2(820.0, 330.0))
        .max_size(shell_dialog_max_size(ctx, 1_020.0, 540.0))
        .open(&mut open)
        .show(ctx, |ui| {
            widgets::muted_label(
                ui,
                "Lightweight metadata only. Total outputs includes every recipient and change output; it is not the sender's net spend. Click a transaction ID to copy it. Bodies and witnesses are not loaded.",
            );
            ui.add_space(8.0);

            if let Some(error) = app.mempool_page_error.as_deref() {
                ui.colored_label(widgets::warning(), error);
                ui.add_space(8.0);
            }

            let Some(page) = app.mempool_page.as_ref() else {
                ui.label("No mempool page is available.");
                if ui.button("Retry").clicked() {
                    refresh_requested = true;
                }
                return;
            };

            let first = page.cursor.saturating_add(1).min(page.total_transactions);
            let last = page.cursor.saturating_add(page.entries.len());
            ui.horizontal(|ui| {
                ui.strong(format!("{} transaction(s)", page.total_transactions));
                ui.separator();
                if page.total_transactions == 0 {
                    ui.label("The local mempool is empty");
                } else {
                    ui.label(format!("Showing {first}–{last}"));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        refresh_requested = true;
                    }
                });
            });
            ui.add_space(8.0);

            egui::Grid::new("mempool_header")
                .num_columns(4)
                .spacing([18.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Transaction");
                    ui.strong("Total outputs");
                    ui.strong("Fee");
                    ui.strong("Size / fee rate");
                    ui.end_row();
                });
            ui.separator();
            egui::ScrollArea::vertical()
                .max_height(mempool_rows_height(page.entries.len()))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    egui::Grid::new("mempool_rows")
                        .num_columns(4)
                        .striped(true)
                        .spacing([18.0, 6.0])
                        .show(ui, |ui| {
                            for entry in &page.entries {
                                let full_txid = hex::encode(entry.txid);
                                let short_txid = compact_txid(&full_txid);
                                let txid_response = ui
                                    .add(egui::Label::new(
                                        egui::RichText::new(short_txid).monospace(),
                                    ).sense(egui::Sense::click()))
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(format!("{full_txid}\nClick to copy"));
                                if txid_response.clicked() {
                                    ui.output_mut(|output| output.copied_text = full_txid);
                                }
                                ui.label(app.format_amount(entry.output_amount_atoms));
                                ui.label(app.format_fee_amount(entry.fee_atoms));
                                ui.label(format!(
                                    "{} vB · {}",
                                    format_grouped_u64(entry.vsize_bytes),
                                    format_fee_rate(entry.fee_atoms, entry.vsize_bytes)
                                ));
                                ui.end_row();
                            }
                        });
                });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let previous = page.cursor.saturating_sub(MEMPOOL_CLIENT_PAGE_SIZE);
                if ui
                    .add_enabled(page.cursor > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    requested_cursor = Some(previous);
                }
                if ui
                    .add_enabled(page.next_cursor.is_some(), egui::Button::new("Next"))
                    .clicked()
                {
                    requested_cursor = page.next_cursor;
                }
            });
        });

    app.show_mempool_dialog = open;
    if refresh_requested {
        requested_cursor = Some(app.mempool_page.as_ref().map_or(0, |page| page.cursor));
    }
    if let Some(cursor) = requested_cursor {
        app.refresh_mempool_page(cursor);
    }
}

fn compact_txid(txid: &str) -> String {
    const EDGE_CHARS: usize = 10;
    if txid.len() <= EDGE_CHARS * 2 + 1 {
        return txid.to_string();
    }
    format!(
        "{}…{}",
        &txid[..EDGE_CHARS],
        &txid[txid.len() - EDGE_CHARS..]
    )
}

fn mempool_rows_height(entry_count: usize) -> f32 {
    // Keep short pages compact while bounding large pages inside a scrollbar.
    (entry_count.max(1) as f32 * 28.0).clamp(48.0, 330.0)
}

fn format_grouped_u64(value: u64) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    let first_group = digits.len() % 3;
    for (index, digit) in digits.chars().enumerate() {
        if index != 0
            && (index == first_group
                || (index > first_group && (index - first_group).is_multiple_of(3)))
        {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

fn format_fee_rate(fee_atoms: u64, vsize_bytes: u64) -> String {
    if vsize_bytes == 0 {
        return String::from("n/a");
    }
    let scaled_hundredths =
        (u128::from(fee_atoms) * 100 + u128::from(vsize_bytes) / 2) / u128::from(vsize_bytes);
    format!(
        "{}.{:02} atoms/vB",
        scaled_hundredths / 100,
        scaled_hundredths % 100
    )
}

fn nav_tab_tooltip(tab: NavTab) -> &'static str {
    match tab {
        NavTab::Overview => "Wallet balances, recent activity, and high-level node status.",
        NavTab::Send => "Create and submit outgoing Atho transactions.",
        NavTab::Receive => "Generate receiving addresses, payment requests, and QR codes.",
        NavTab::Transactions => "Review wallet transaction history and filters.",
        NavTab::DebugConsole => "Open the Atho node window.",
        NavTab::Settings => "Wallet, mining, and diagnostics settings.",
    }
}

fn sync_tooltip_text(app: &DesktopApp, blocks_left: u64, progress: f32) -> String {
    if app.view_model.chain_synced() {
        return format!(
            "Local height: {}\nSync target: {}\nChain is synced to the known Atho network tip.",
            app.view_model.block_count,
            app.view_model.sync_target_height(),
        );
    }

    let sync_mode = if app.view_model.headers_synced {
        "Synchronizing blocks"
    } else {
        "Synchronizing headers"
    };
    format!(
        "{sync_mode}\nLocal height: {}\nSync target: {}\nBlocks left: {}\nProgress: {:.2}%\nClick for detailed Atho sync status.",
        app.view_model.block_count,
        app.view_model.sync_target_height(),
        blocks_left,
        progress * 100.0
    )
}

fn estimated_progress_per_hour(app: &DesktopApp) -> Option<String> {
    let first = app.sync_progress_samples.first()?;
    let last = app.sync_progress_samples.last()?;
    let elapsed_secs = last
        .recorded_at
        .saturating_duration_since(first.recorded_at)
        .as_secs_f64();
    if elapsed_secs <= f64::EPSILON || last.progress < first.progress {
        return None;
    }
    let delta_percent = (last.progress - first.progress) as f64 * 100.0;
    let per_hour = delta_percent * (3600.0 / elapsed_secs);
    Some(format!("{per_hour:.2}%"))
}

fn estimate_sync_time_left(app: &DesktopApp) -> Option<u64> {
    let first = app.sync_progress_samples.first()?;
    let last = app.sync_progress_samples.last()?;
    let elapsed_secs = last
        .recorded_at
        .saturating_duration_since(first.recorded_at)
        .as_secs_f64();
    let height_delta = last.local_height.saturating_sub(first.local_height) as f64;
    if elapsed_secs <= f64::EPSILON || height_delta <= f64::EPSILON {
        return None;
    }
    let blocks_per_second = height_delta / elapsed_secs;
    if blocks_per_second <= f64::EPSILON {
        return None;
    }
    let remaining = app
        .view_model
        .sync_target_height()
        .saturating_sub(app.view_model.block_count) as f64;
    Some((remaining / blocks_per_second).max(0.0) as u64)
}

fn age_label(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(unix);
    if now <= unix {
        return String::from("just now");
    }
    format_duration_human(now - unix)
}

fn format_duration_human(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    if hours < 48 {
        return format!("{}h {}m", hours, minutes % 60);
    }
    let days = hours / 24;
    if days < 21 {
        return format!("{}d {}h", days, hours % 24);
    }
    let weeks = days / 7;
    format!("{}w {}d", weeks, days % 7)
}

fn render_about_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_about_dialog {
        return;
    }

    let mut open = app.show_about_dialog;
    egui::Window::new("About Atho")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(700.0, 560.0))
        .min_size(egui::vec2(480.0, 360.0))
        .max_size(shell_dialog_max_size(ctx, 820.0, 760.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal_top(|ui| {
                let _ = ui.add(resources::logo_badge(108.0));
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("Atho Core")
                            .size(30.0)
                            .strong()
                            .color(widgets::text()),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "Version v{} | Atho Core",
                            atho_core::version::VERSION
                        ))
                        .size(14.0)
                        .color(widgets::muted()),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("Post-quantum-aware proof-of-work digital money")
                            .size(16.0)
                            .strong()
                            .color(widgets::accent()),
                    );
                });
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(12.0);
            ui.label(
                "Atho is a public UTXO payment network built for independently verified settlement. Full nodes validate chain state locally, wallets construct and sign transactions with Falcon-512, and SHA3-384 proof of work orders blocks without a central transaction approver.",
            );
            ui.add_space(8.0);
            ui.label(
                "The Rust codebase separates consensus, storage, cryptography, wallet, peer networking, mining, RPC, and desktop-client responsibilities so operators and developers can inspect each boundary directly.",
            );

            ui.add_space(16.0);
            widgets::section_header(ui, "Current Project Status");
            ui.add_space(6.0);
            egui::Frame::none()
                .fill(if widgets::is_dark_mode() {
                    egui::Color32::from_rgb(70, 55, 34)
                } else {
                    egui::Color32::from_rgb(255, 247, 230)
                })
                .stroke(egui::Stroke::new(
                    1.0,
                    if widgets::is_dark_mode() {
                        egui::Color32::from_rgb(195, 151, 78)
                    } else {
                        egui::Color32::from_rgb(205, 159, 72)
                    },
                ))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.label(
                        "Atho Launch V1 is experimental software.",
                    );
                });

            ui.add_space(16.0);
            widgets::section_header(ui, "Developers & Project Resources");
            ui.add_space(8.0);
            egui::Grid::new("about_project_links")
                .num_columns(2)
                .spacing([18.0, 9.0])
                .show(ui, |ui| {
                    widgets::muted_label(ui, "Website");
                    ui.hyperlink_to("atho.io", "https://atho.io");
                    ui.end_row();
                    widgets::muted_label(ui, "Source & issues");
                    ui.hyperlink_to("github.com/Atho-Labs", "https://github.com/Atho-Labs");
                    ui.end_row();
                    widgets::muted_label(ui, "Developer contact");
                    ui.hyperlink_to("genull@proton.me", "mailto:genull@proton.me");
                    ui.end_row();
                });

            ui.add_space(16.0);
            widgets::section_header(ui, "License");
            ui.add_space(6.0);
            ui.label(
                "Atho Core is open-source software licensed under the Apache License 2.0. The license grants broad use, modification, and distribution rights subject to its notice and attribution terms.",
            );
            ui.hyperlink_to(
                "Read the Apache License 2.0",
                "https://www.apache.org/licenses/LICENSE-2.0",
            );
            ui.add_space(12.0);
            widgets::muted_label(ui, "(c) 2024-2026 The Atho Core developers");
        });
    app.show_about_dialog = open;
}

fn shell_dialog_max_size(
    ctx: &egui::Context,
    preferred_width: f32,
    preferred_height: f32,
) -> egui::Vec2 {
    let screen = ctx.screen_rect().shrink(24.0);
    egui::vec2(
        preferred_width.min(screen.width()).max(320.0),
        preferred_height.min(screen.height()).max(260.0),
    )
}

#[cfg(test)]
mod tests {
    use super::{compact_txid, format_fee_rate, format_grouped_u64, mempool_rows_height};

    #[test]
    fn compact_txid_preserves_both_identity_edges() {
        let txid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(compact_txid(txid), "0123456789…6789abcdef");
        assert_eq!(compact_txid("short-id"), "short-id");
    }

    #[test]
    fn mempool_metadata_formatting_is_compact_and_unambiguous() {
        assert_eq!(format_grouped_u64(67_588), "67,588");
        assert_eq!(format_fee_rate(80_623, 67_588), "1.19 atoms/vB");
        assert_eq!(format_fee_rate(1, 0), "n/a");
        assert_eq!(mempool_rows_height(0), 48.0);
        assert_eq!(mempool_rows_height(1), 48.0);
        assert_eq!(mempool_rows_height(100), 330.0);
    }
}

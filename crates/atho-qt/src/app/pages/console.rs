// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Node/debug window entrypoint and tabbed diagnostics surfaces.

use crate::app::{widgets, DebugWindowTab, DesktopApp, NetworkTrafficRange, NetworkTrafficSample};
use atho_node::notifications::OperatorEventCategory;
use atho_rpc::response::{NetworkPeerDiagnostics, NetworkPeerDirection};
use eframe::egui;
use egui_extras::{Column, TableBuilder};

/// Renders the placeholder page shown when the debug console lives in a separate window.
pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    app.open_debug_window(DebugWindowTab::Console);
    widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Node Window");
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            "The debug console moved into a separate node window. Use the Console button or Window menu to reopen it.",
        );
    });
}

/// Renders the detached node/debug window when it is open.
pub(crate) fn render_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.show_debug_window {
        return;
    }

    let viewport_id = egui::ViewportId::from_hash_of("atho_node_window");
    let builder = egui::ViewportBuilder::default()
        .with_title("Node Window")
        .with_inner_size([960.0, 620.0])
        .with_min_inner_size([780.0, 500.0]);

    ctx.show_viewport_immediate(viewport_id, builder, |ctx, class| {
        if ctx.input(|input| input.viewport().close_requested())
            || ctx.input(|input| input.key_pressed(egui::Key::Escape))
        {
            app.close_debug_window();
            return;
        }

        if matches!(class, egui::ViewportClass::Embedded) {
            let mut open = app.show_debug_window;
            egui::Window::new("Node Window")
                .default_size(egui::vec2(900.0, 560.0))
                .min_size(egui::vec2(760.0, 460.0))
                .open(&mut open)
                .show(ctx, |ui| render_window_contents(app, ui));
            app.show_debug_window = open;
            return;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(widgets::shell_bg()))
            .show(ctx, |ui| {
                widgets::shell_frame().show(ui, |ui| {
                    render_window_contents(app, ui);
                });
            });
    });
}

/// Renders the body of the detached node/debug window.
fn render_window_contents(app: &mut DesktopApp, ui: &mut egui::Ui) {
    render_tab_bar(app, ui);
    ui.add_space(10.0);
    egui::ScrollArea::vertical()
        .id_source("node_window_content_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| match app.debug_window_tab {
            DebugWindowTab::Information => render_information_tab(app, ui),
            DebugWindowTab::Console => render_console_tab(app, ui),
            DebugWindowTab::Notifications => render_notifications_tab(app, ui),
            DebugWindowTab::Logs => render_logs_tab(app, ui),
            DebugWindowTab::NetworkTraffic => render_network_traffic_tab(app, ui),
            DebugWindowTab::Peers => render_peers_tab(app, ui),
        });
}

fn render_tab_bar(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let available_width = widgets::finite_available_width(ui, 900.0);
    let tab_width =
        ((available_width - 142.0) / DebugWindowTab::variants().len() as f32).clamp(82.0, 118.0);
    ui.horizontal_wrapped(|ui| {
        for tab in DebugWindowTab::variants() {
            if widgets::compact_tab(ui, app.debug_window_tab == tab, tab.label(), tab_width)
                .clicked()
            {
                app.debug_window_tab = tab;
            }
        }
        if ui.button("Close Window").clicked() {
            app.close_debug_window();
        }
    });
}

fn render_information_tab(app: &DesktopApp, ui: &mut egui::Ui) {
    widgets::panel_frame().show(ui, |ui| {
        widgets::section_header(ui, "Information");
        ui.add_space(10.0);
        info_row(ui, "Network", &app.view_model.network_label);
        info_row(
            ui,
            "Node",
            if app.view_model.running {
                "Running"
            } else {
                "Stopped"
            },
        );
        info_row(ui, "Local Height", &app.view_model.block_count.to_string());
        info_row(
            ui,
            "Sync Target",
            &app.view_model.sync_target_height().to_string(),
        );
        info_row(
            ui,
            "Headers",
            if app.view_model.headers_synced {
                "Synced"
            } else {
                "Syncing"
            },
        );
        info_row(
            ui,
            "Chain Sync",
            if app.view_model.chain_synced() {
                "Caught up"
            } else {
                "Behind target"
            },
        );
        info_row(ui, "Peers", &app.view_model.peer_count.to_string());
        info_row(
            ui,
            "Connecting Peers",
            &app.view_model.connecting_peer_count.to_string(),
        );
        info_row(
            ui,
            "Inbound Peers",
            &app.view_model.inbound_peer_count.to_string(),
        );
        info_row(
            ui,
            "Outbound Peers",
            &app.view_model.outbound_peer_count.to_string(),
        );
        info_row(
            ui,
            "Mempool",
            &format!(
                "{} tx / {}",
                app.view_model.mempool_count,
                app.format_fee_amount(app.view_model.mempool_total_fee_atoms)
            ),
        );
        info_row(
            ui,
            "Bytes Received",
            &format_bytes(app.view_model.bytes_received),
        );
        info_row(ui, "Bytes Sent", &format_bytes(app.view_model.bytes_sent));
        info_row(ui, "Sync Stage", &app.view_model.sync_stage);
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(egui::RichText::new("Sync performance").strong());
        let sync = &app.view_model.sync_performance;
        info_row(
            ui,
            "Block Download",
            &format_block_rate(sync.downloaded_blocks_per_second_milli),
        );
        info_row(
            ui,
            "Validated + Connected",
            &format_block_rate(sync.connected_blocks_per_second_milli),
        );
        info_row(
            ui,
            "Commit Latency",
            &format!("{} ms EWMA", sync.chainstate_commit_latency_ewma_ms),
        );
        info_row(
            ui,
            "Download Queue",
            &format!(
                "{} pending / {} in flight",
                sync.pending_download_blocks, sync.inflight_download_blocks
            ),
        );
        info_row(
            ui,
            "Validation Queue",
            &format!("{} blocks", sync.pending_validation_blocks),
        );
        info_row(
            ui,
            "Header Queue",
            &format!("{} heights", sync.pending_header_heights),
        );
        if let Some(error) = app.last_error.as_ref() {
            ui.add_space(12.0);
            ui.colored_label(widgets::warning(), format!("Latest error: {error}"));
        }
    });
}

fn format_block_rate(milli_blocks_per_second: u64) -> String {
    format!("{:.1} blocks/s", milli_blocks_per_second as f64 / 1_000.0)
}

fn render_console_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::panel_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Console");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy Last").clicked() {
                    app.copy_latest_debug_console_output(ui);
                }
                if ui.button("Clear").clicked() {
                    app.clear_debug_console();
                }
                if ui.button("A+").clicked() {
                    app.debug_console_font_size = (app.debug_console_font_size + 1.0).min(18.0);
                }
                if ui.button("A-").clicked() {
                    app.debug_console_font_size = (app.debug_console_font_size - 1.0).max(11.0);
                }
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Network: {}", app.view_model.network_label));
            ui.separator();
            ui.label(format!("Peers: {}", app.view_model.peer_count));
            if app.view_model.connecting_peer_count > 0 {
                ui.separator();
                ui.label(format!(
                    "Connecting: {}",
                    app.view_model.connecting_peer_count
                ));
            }
            ui.separator();
            ui.label(format!(
                "Node: {}",
                if app.view_model.running {
                    "running"
                } else {
                    "stopped"
                }
            ));
            ui.separator();
            for mode in [
                super::super::DebugConsoleOutputMode::Pretty,
                super::super::DebugConsoleOutputMode::Json,
                super::super::DebugConsoleOutputMode::Table,
            ] {
                ui.selectable_value(&mut app.debug_console_output_mode, mode, mode.label());
            }
            ui.separator();
            ui.checkbox(
                &mut app.debug_console_confirmed,
                "Confirm dangerous commands",
            );
        });
        if !app.debug_console_status.is_empty() {
            ui.add_space(6.0);
            widgets::muted_label(ui, &app.debug_console_status);
        }

        ui.add_space(8.0);
        let output_height = (widgets::finite_available_height(ui, 320.0) - 92.0).max(220.0);
        let output_width = widgets::finite_available_width(ui, 640.0);
        ui.allocate_ui_with_layout(
            egui::vec2(output_width, output_height),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                widgets::panel_frame()
                    .fill(widgets::panel_bg())
                    .show(ui, |ui| {
                        ui.set_min_height(output_height - 18.0);
                        egui::ScrollArea::both()
                            .id_source("node_window_console_output")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                render_console_welcome(app, ui);
                                for entry in &app.debug_console_entries {
                                    render_console_entry(app, ui, entry);
                                    ui.add_space(6.0);
                                }
                            });
                    });
            },
        );

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let prompt = ui.label(
                egui::RichText::new(">")
                    .monospace()
                    .size(app.debug_console_font_size + 2.0)
                    .strong(),
            );
            prompt.on_hover_text("Enter a local Atho RPC command.");
            let run_width = 68.0;
            let input_width = widgets::reserved_width(
                widgets::finite_available_width(ui, 420.0),
                run_width + 8.0,
                220.0,
                420.0,
            );
            let response = ui.add_sized(
                [input_width, 28.0],
                egui::TextEdit::singleline(&mut app.debug_console_input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Type help for grouped commands"),
            );
            widgets::text_edit_context_menu(&response, app.debug_console_input.chars().count());

            if response.has_focus() {
                let up = ui.input(|input| input.key_pressed(egui::Key::ArrowUp));
                let down = ui.input(|input| input.key_pressed(egui::Key::ArrowDown));
                let clear =
                    ui.input(|input| input.modifiers.command && input.key_pressed(egui::Key::L));
                if up {
                    app.debug_console_previous_history();
                } else if down {
                    app.debug_console_next_history();
                } else if clear {
                    app.clear_debug_console();
                }
            }

            let enter_pressed =
                response.has_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if enter_pressed
                || ui
                    .add_sized([run_width, 28.0], egui::Button::new("Run"))
                    .clicked()
            {
                app.run_debug_console_command();
            }
        });
        let suggestions = app.debug_console_suggestions(&app.debug_console_input);
        if !suggestions.is_empty() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(ui, "Suggestions:");
                for suggestion in suggestions {
                    if ui.small_button(&suggestion).clicked() {
                        app.debug_console_input = suggestion;
                    }
                }
            });
        }
    });
}

fn render_console_welcome(app: &DesktopApp, ui: &mut egui::Ui) {
    let font_size = app.debug_console_font_size;
    ui.label(
        egui::RichText::new("Welcome to the Atho RPC console.")
            .monospace()
            .size(font_size)
            .strong()
            .color(widgets::text()),
    );
    ui.label(
        egui::RichText::new(
            "Use up and down arrows to navigate history, and Ctrl-L to clear the console.",
        )
        .monospace()
        .size(font_size)
        .color(widgets::text()),
    );
    ui.label(
        egui::RichText::new("Type help for an overview of available commands.")
            .monospace()
            .size(font_size)
            .color(widgets::text()),
    );
    ui.label(
        egui::RichText::new("Type help <command> for command-specific usage.")
            .monospace()
            .size(font_size)
            .color(widgets::text()),
    );
    ui.label(
        egui::RichText::new(
            "WARNING: Do not paste secrets here unless a future explicit wallet-secret command requires it.",
        )
        .monospace()
        .size(font_size)
        .color(widgets::warning()),
    );
    ui.add_space(10.0);
}

fn render_console_entry(
    app: &DesktopApp,
    ui: &mut egui::Ui,
    entry: &super::super::DebugConsoleEntry,
) {
    let font_size = app.debug_console_font_size;
    ui.horizontal_top(|ui| {
        ui.add_sized(
            [64.0, 0.0],
            egui::Label::new(
                egui::RichText::new(format_clock(entry.timestamp_unix))
                    .monospace()
                    .size(font_size - 1.0)
                    .color(widgets::muted()),
            ),
        );
        ui.vertical(|ui| {
            ui.label(
                egui::RichText::new(format!("> {}", entry.command_line))
                    .monospace()
                    .size(font_size)
                    .strong()
                    .color(widgets::text()),
            );
            let color = if entry.success {
                widgets::text()
            } else {
                widgets::warning()
            };
            let output_response = ui.add(
                egui::Label::new(
                    egui::RichText::new(&entry.output)
                        .monospace()
                        .size(font_size)
                        .color(color),
                )
                .wrap(),
            );
            output_response.context_menu(|ui| {
                if ui.button("Copy output").clicked() {
                    DesktopApp::copy_text(ui, entry.output.clone());
                    ui.close_menu();
                }
                if ui.button("Copy command").clicked() {
                    DesktopApp::copy_text(ui, entry.command_line.clone());
                    ui.close_menu();
                }
            });
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(
                    ui,
                    &format!(
                        "{}  {}  {}",
                        entry.group.label(),
                        entry.permission.label(),
                        entry.network_label
                    ),
                );
                if let Some(code) = entry.error_code.as_ref() {
                    ui.separator();
                    ui.colored_label(widgets::warning(), code);
                }
            });
        });
    });
}

fn render_notifications_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    app.refresh_operator_events_if_due();
    let visible_events = app
        .operator_events
        .iter()
        .filter(|event| app.operator_event_visible(event))
        .cloned()
        .rev()
        .collect::<Vec<_>>();
    let mut selected_command = None;
    let preferences_before = (
        app.node_settings_form.desktop_notifications_enabled,
        app.node_settings_form.notify_node_events,
        app.node_settings_form.notify_sync_events,
        app.node_settings_form.notify_peer_events,
        app.node_settings_form.notify_mining_events,
        app.node_settings_form.notify_block_events,
        app.node_settings_form.notify_transaction_events,
    );

    widgets::panel_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Notifications");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Refresh").clicked() {
                    app.refresh_operator_events();
                }
                if ui.button("Clear History").clicked() {
                    app.clear_operator_event_history();
                }
                if ui.button("Test Alert").clicked() {
                    app.send_test_desktop_notification();
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut app.node_settings_form.desktop_notifications_enabled,
                "Desktop alerts",
            );
            ui.separator();
            ui.label(egui::RichText::new("Alert categories").strong());
            ui.checkbox(&mut app.node_settings_form.notify_node_events, "Node");
            ui.checkbox(&mut app.node_settings_form.notify_sync_events, "Sync");
            ui.checkbox(&mut app.node_settings_form.notify_peer_events, "Peers");
            ui.checkbox(&mut app.node_settings_form.notify_mining_events, "Mining");
            ui.checkbox(&mut app.node_settings_form.notify_block_events, "Blocks");
            ui.checkbox(
                &mut app.node_settings_form.notify_transaction_events,
                "Transactions",
            );
            if ui.small_button("All").clicked() {
                app.node_settings_form.notify_node_events = true;
                app.node_settings_form.notify_sync_events = true;
                app.node_settings_form.notify_peer_events = true;
                app.node_settings_form.notify_mining_events = true;
                app.node_settings_form.notify_block_events = true;
                app.node_settings_form.notify_transaction_events = true;
            }
            if ui.small_button("None").clicked() {
                app.node_settings_form.notify_node_events = false;
                app.node_settings_form.notify_sync_events = false;
                app.node_settings_form.notify_peer_events = false;
                app.node_settings_form.notify_mining_events = false;
                app.node_settings_form.notify_block_events = false;
                app.node_settings_form.notify_transaction_events = false;
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("History").strong());
            egui::ComboBox::from_id_source("notification_history_filter")
                .selected_text(
                    app.operator_event_filter
                        .map(OperatorEventCategory::label)
                        .unwrap_or("All events"),
                )
                .width(130.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut app.operator_event_filter, None, "All events");
                    for category in [
                        OperatorEventCategory::Node,
                        OperatorEventCategory::Sync,
                        OperatorEventCategory::Peers,
                        OperatorEventCategory::Mining,
                        OperatorEventCategory::Blocks,
                        OperatorEventCategory::Transactions,
                    ] {
                        ui.selectable_value(
                            &mut app.operator_event_filter,
                            Some(category),
                            category.label(),
                        );
                    }
                });
            widgets::muted_label(ui, &app.operator_event_status);
        });
        ui.add_space(8.0);

        let event_height = (widgets::finite_available_height(ui, 390.0) - 18.0).max(290.0);
        if visible_events.is_empty() {
            widgets::muted_label(ui, "No matching notifications.");
            ui.allocate_space(egui::vec2(1.0, event_height - 20.0));
        } else {
            ui.push_id("node_window_operator_events_table", |ui| {
                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .vscroll(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .max_scroll_height(event_height)
                    .column(Column::exact(116.0).clip(true))
                    .column(Column::initial(130.0).at_least(105.0).clip(true))
                    .column(Column::exact(92.0).clip(true))
                    .column(Column::remainder().at_least(180.0).clip(true))
                    .column(Column::exact(54.0).clip(true))
                    .header(28.0, |mut header| {
                        for label in ["Date / Time", "Event", "Category", "Details", ""] {
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new(label).strong().color(widgets::text()),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(30.0, visible_events.len(), |mut row| {
                            let event = &visible_events[row.index()];
                            let mut open_details = false;
                            let (_, response) = row.col(|ui| {
                                let display = notification_time_label(&event.timestamp);
                                ui.label(display).on_hover_text(&event.timestamp);
                            });
                            open_details |= response
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked();
                            let (_, response) = row.col(|ui| {
                                widgets::elided_label(ui, &event.title, 28);
                            });
                            open_details |= response
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked();
                            let (_, response) = row.col(|ui| {
                                widgets::muted_label(ui, event.kind.category().label());
                            });
                            open_details |= response
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked();
                            let (_, response) = row.col(|ui| {
                                widgets::elided_label(ui, &event.body, 96);
                            });
                            open_details |= response
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked();
                            row.col(|ui| {
                                if event.detail_command.is_some()
                                    && ui.small_button("Open").clicked()
                                {
                                    open_details = true;
                                }
                            });
                            if open_details {
                                selected_command = event.detail_command.clone();
                            }
                        });
                    });
            });
        }
    });

    let preferences_after = (
        app.node_settings_form.desktop_notifications_enabled,
        app.node_settings_form.notify_node_events,
        app.node_settings_form.notify_sync_events,
        app.node_settings_form.notify_peer_events,
        app.node_settings_form.notify_mining_events,
        app.node_settings_form.notify_block_events,
        app.node_settings_form.notify_transaction_events,
    );
    if preferences_before != preferences_after {
        app.save_notification_preferences();
    }

    if let Some(command) = selected_command {
        app.open_operator_event_details(&command);
    }
}

fn notification_time_label(timestamp: &str) -> String {
    timestamp.get(5..19).unwrap_or(timestamp).replace('T', " ")
}

fn render_logs_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    app.refresh_debug_logs_if_due();
    widgets::panel_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::section_header(ui, "Client and Node Activity Log");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Open Terminal").clicked() {
                    app.open_debug_log_terminal();
                }
                if ui.button("Open Folder").clicked() {
                    app.open_debug_log_folder();
                }
                if ui.button("Copy").clicked() {
                    app.copy_debug_logs(ui);
                }
                if ui.button("Refresh").clicked() {
                    app.refresh_debug_logs();
                }
            });
        });
        ui.add_space(8.0);

        let previous_component = app.debug_log_component.clone();
        ui.horizontal_wrapped(|ui| {
            ui.label("Component");
            egui::ComboBox::from_id_source("node_log_component")
                .selected_text(if app.debug_log_component.is_empty() {
                    "All"
                } else {
                    app.debug_log_component.as_str()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut app.debug_log_component, String::new(), "All");
                    for component in [
                        "client", "atho-qt", "athod", "p2p", "api", "chain", "mempool", "miner",
                        "notify",
                    ] {
                        ui.selectable_value(
                            &mut app.debug_log_component,
                            component.to_string(),
                            component,
                        );
                    }
                });
            ui.separator();
            ui.checkbox(&mut app.debug_log_auto_refresh, "Auto refresh (7s)");
            ui.separator();
            widgets::muted_label(ui, &app.debug_log_status);
        });
        if app.debug_log_component != previous_component {
            app.refresh_debug_logs();
        }

        ui.add_space(8.0);
        let log_height = (widgets::finite_available_height(ui, 380.0) - 18.0).max(280.0);
        egui::ScrollArea::both()
            .id_source("node_window_activity_log")
            .auto_shrink([false, false])
            .stick_to_bottom(app.debug_log_auto_refresh)
            .max_height(log_height)
            .show(ui, |ui| {
                ui.set_min_height(log_height);
                if app.debug_log_lines.is_empty() {
                    widgets::muted_label(ui, "No matching activity records.");
                    return;
                }
                for line in &app.debug_log_lines {
                    ui.horizontal_top(|ui| {
                        ui.add_sized(
                            [190.0, 18.0],
                            egui::Label::new(
                                egui::RichText::new(&line.timestamp)
                                    .monospace()
                                    .size(12.0)
                                    .color(widgets::muted()),
                            ),
                        );
                        ui.add_sized(
                            [82.0, 18.0],
                            egui::Label::new(
                                egui::RichText::new(&line.component)
                                    .monospace()
                                    .size(12.0)
                                    .strong()
                                    .color(widgets::text()),
                            ),
                        );
                        ui.label(
                            egui::RichText::new(&line.line)
                                .monospace()
                                .size(12.0)
                                .color(widgets::text()),
                        );
                    });
                }
            });
    });
}

fn render_network_traffic_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Time range").strong());
        for range in NetworkTrafficRange::variants() {
            if widgets::compact_tab(ui, app.network_traffic_range == range, range.label(), 82.0)
                .clicked()
            {
                app.network_traffic_range = range;
                app.reset_network_traffic_view();
            }
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::Slider::new(&mut app.network_traffic_zoom, 1.0..=64.0)
                .logarithmic(true)
                .text("Zoom"),
        );
        ui.add_enabled(
            app.network_traffic_zoom > 1.0,
            egui::Slider::new(&mut app.network_traffic_pan, 0.0..=1.0)
                .show_value(false)
                .text("Timeline"),
        );
        if ui.button("Latest").clicked() {
            app.network_traffic_pan = 1.0;
        }
    });
    let (window_start, window_end) = app.network_traffic_window_bounds();
    widgets::muted_label(
        ui,
        &format!(
            "{} to {}",
            format_utc_timestamp(window_start),
            format_utc_timestamp(window_end)
        ),
    );
    ui.add_space(10.0);

    let visible_samples = downsample_traffic_samples(app.visible_network_traffic_samples(), 900);
    let render_graph = |app: &DesktopApp, ui: &mut egui::Ui| {
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Network Traffic");
            ui.add_space(10.0);
            let desired = egui::vec2(
                widgets::reserved_width(
                    widgets::finite_available_width(ui, 420.0),
                    8.0,
                    320.0,
                    420.0,
                ),
                280.0,
            );
            let (response, painter) = ui.allocate_painter(desired, egui::Sense::hover());
            paint_traffic_graph(
                &visible_samples,
                window_start,
                window_end,
                response.rect,
                &painter,
            );
            let hover_sample = response.hover_pos().and_then(|position| {
                nearest_traffic_sample(&visible_samples, response.rect, position.x)
            });
            response.on_hover_ui(|ui| {
                if let Some(sample) = hover_sample {
                    ui.label(format_utc_timestamp(sample.timestamp_unix));
                    ui.label(format!(
                        "Received  {}",
                        format_rate(sample.bytes_received_per_second)
                    ));
                    ui.label(format!(
                        "Sent  {}",
                        format_rate(sample.bytes_sent_per_second)
                    ));
                } else {
                    ui.label(format!(
                        "{} saved sample(s) in this window",
                        visible_samples.len()
                    ));
                }
            });
            ui.add_space(8.0);
            widgets::muted_label(
                ui,
                &format!(
                    "Showing {} | collected {}",
                    app.network_traffic_range.label(),
                    traffic_window_label(app.visible_network_traffic_samples())
                ),
            );
        });
    };
    let render_totals = |app: &mut DesktopApp, ui: &mut egui::Ui| {
        widgets::panel_frame().show(ui, |ui| {
            widgets::section_header(ui, "Totals");
            ui.add_space(10.0);
            let latest = app.network_traffic_samples.last();
            info_row(ui, "Received", &format_bytes(app.view_model.bytes_received));
            info_row(ui, "Sent", &format_bytes(app.view_model.bytes_sent));
            info_row(
                ui,
                "Current Receive Rate",
                &latest
                    .map(|sample| format_rate(sample.bytes_received_per_second))
                    .unwrap_or_else(|| String::from("0 B/s")),
            );
            info_row(
                ui,
                "Current Send Rate",
                &latest
                    .map(|sample| format_rate(sample.bytes_sent_per_second))
                    .unwrap_or_else(|| String::from("0 B/s")),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.colored_label(widgets::traffic_received(), "Received");
                ui.separator();
                ui.colored_label(widgets::traffic_sent(), "Sent");
            });
            ui.add_space(12.0);
            if ui.button("Clear History").clicked() {
                app.clear_network_traffic_samples();
            }
        });
    };
    if widgets::finite_available_width(ui, 900.0) < 980.0 {
        render_graph(app, ui);
        ui.add_space(10.0);
        render_totals(app, ui);
    } else {
        ui.columns(2, |columns| {
            render_graph(app, &mut columns[0]);
            render_totals(app, &mut columns[1]);
        });
    }
}

fn render_peers_tab(app: &mut DesktopApp, ui: &mut egui::Ui) {
    if widgets::finite_available_width(ui, 900.0) < 1040.0 {
        render_peer_list_panel(app, ui, 220.0);
        ui.add_space(10.0);
        render_peer_details_panel(app, ui, 190.0);
    } else {
        ui.columns(2, |columns| {
            render_peer_list_panel(app, &mut columns[0], 420.0);
            render_peer_details_panel(app, &mut columns[1], 420.0);
        });
    }
}

fn render_peer_list_panel(app: &mut DesktopApp, ui: &mut egui::Ui, max_height: f32) {
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_width(widgets::finite_available_width(ui, 420.0));
        widgets::section_header(ui, "Peers");
        ui.add_space(10.0);
        if app.view_model.connecting_peer_count > 0 {
            widgets::muted_label(
                ui,
                &format!(
                    "{} outbound connection attempt(s) in progress. Pending handshakes are shown below the connected peer list and no longer count as established peers.",
                    app.view_model.connecting_peer_count
                ),
            );
            ui.add_space(10.0);
        }
        ui.horizontal(|ui| {
            ui.add_sized(
                [48.0, 18.0],
                egui::Label::new(egui::RichText::new("Node").strong()),
            );
            ui.add_sized(
                [220.0, 18.0],
                egui::Label::new(egui::RichText::new("Peer / Service").strong()),
            );
            ui.add_sized(
                [90.0, 18.0],
                egui::Label::new(egui::RichText::new("Type").strong()),
            );
            ui.add_sized(
                [70.0, 18.0],
                egui::Label::new(egui::RichText::new("Height").strong()),
            );
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .id_source("node_window_peers_list")
            .max_height(max_height)
            .auto_shrink([false, false])
            .show(ui, |ui: &mut egui::Ui| {
                if app.view_model.peers.is_empty() {
                    widgets::muted_label(ui, "No connected peers.");
                    ui.add_space(8.0);
                }
                for (index, peer) in app.view_model.peers.iter().enumerate() {
                    let selected = app
                        .debug_selected_peer
                        .as_deref()
                        .is_some_and(|selected| selected == peer.remote_addr);
                    let button = egui::Button::new(
                        egui::RichText::new(format!(
                            "{index:<3}  {:<28}  {:<9}  {}",
                            widgets::elide_text(&peer.remote_addr, 28),
                            connection_type_label(peer.direction),
                            peer.best_height.map(|height| height.to_string()).unwrap_or_else(|| String::from("-"))
                        )).monospace(),
                    )
                        .fill(if selected {
                            widgets::toolbar_active()
                        } else {
                            widgets::panel_bg()
                        })
                        .stroke(egui::Stroke::new(
                            1.0,
                            if selected {
                                widgets::accent()
                            } else {
                                widgets::panel_stroke()
                            },
                        ));
                    let row_width = widgets::finite_widget_width(ui, 420.0, 300.0);
                    let response = ui.add_sized([row_width, 30.0], button);
                    if response.clicked() {
                        app.debug_selected_peer = Some(peer.remote_addr.clone());
                    }
                }
                if !app.view_model.connecting_peers.is_empty() {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);
                    widgets::muted_label(ui, "Connecting");
                    ui.add_space(6.0);
                    for peer in &app.view_model.connecting_peers {
                        widgets::panel_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [220.0, 18.0],
                                    egui::Label::new(widgets::elide_text(&peer.remote_addr, 28)),
                                );
                                ui.add_sized(
                                    [90.0, 18.0],
                                    egui::Label::new(connection_type_label(peer.direction)),
                                );
                                widgets::muted_label(ui, "Handshake pending");
                            });
                        });
                        ui.add_space(4.0);
                    }
                }
            });
    });
}

fn render_peer_details_panel(app: &DesktopApp, ui: &mut egui::Ui, max_height: f32) {
    widgets::panel_frame().show(ui, |ui| {
        ui.set_min_width(widgets::finite_available_width(ui, 420.0));
        widgets::section_header(ui, "Peer Details");
        ui.add_space(10.0);
        let selected = app.debug_selected_peer.as_ref().and_then(|remote_addr| {
            app.view_model
                .peers
                .iter()
                .find(|peer| &peer.remote_addr == remote_addr)
        });
        if let Some(peer) = selected {
            egui::ScrollArea::vertical()
                .id_source("node_window_peer_details_scroll")
                .max_height(max_height)
                .auto_shrink([false, false])
                .show(ui, |ui| render_peer_details(ui, peer));
        } else {
            widgets::muted_label(ui, "No peer selected.");
        }
    });
}

fn render_peer_details(ui: &mut egui::Ui, peer: &NetworkPeerDiagnostics) {
    ui.horizontal_wrapped(|ui| {
        if ui.button("Copy endpoint").clicked() {
            ui.output_mut(|output| output.copied_text = peer.remote_addr.clone());
        }
        widgets::muted_label(ui, "Traffic totals are for this peer connection.");
    });
    ui.add_space(8.0);
    info_row(ui, "Address", &peer.remote_addr);
    info_row(ui, "Connection Type", connection_type_label(peer.direction));
    info_row(
        ui,
        "Handshake",
        if peer.handshake_ready {
            "Ready"
        } else {
            "Pending"
        },
    );
    info_row(
        ui,
        "Version",
        &peer
            .protocol_version
            .map(|version| version.to_string())
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "User Agent",
        peer.user_agent.as_deref().unwrap_or("N/A"),
    );
    info_row(
        ui,
        "Services",
        &peer
            .services
            .map(|services| format!("0x{services:x}"))
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "Ruleset Version",
        &peer
            .ruleset_version
            .map(|version| version.to_string())
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "Peer Best Height",
        &peer
            .best_height
            .map(|height| height.to_string())
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(ui, "Received", &format_bytes(peer.bytes_received));
    info_row(ui, "Sent", &format_bytes(peer.bytes_sent));
    info_row(
        ui,
        "Last Receive",
        &peer
            .last_receive_unix
            .map(age_label)
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "Last Send",
        &peer
            .last_send_unix
            .map(age_label)
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "Quality Score",
        &peer
            .quality_score
            .map(|score| score.to_string())
            .unwrap_or_else(|| String::from("N/A")),
    );
    info_row(
        ui,
        "Consecutive Failures",
        &peer
            .consecutive_failures
            .map(|count| count.to_string())
            .unwrap_or_else(|| String::from("N/A")),
    );
}

fn info_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [160.0, 0.0],
            egui::Label::new(egui::RichText::new(label).color(widgets::muted())),
        );
        ui.label(egui::RichText::new(value).color(widgets::text()));
    });
    ui.add_space(4.0);
}

fn connection_type_label(direction: NetworkPeerDirection) -> &'static str {
    match direction {
        NetworkPeerDirection::Inbound => "Inbound",
        NetworkPeerDirection::Outbound => "Outbound",
    }
}

fn format_clock(unix: u64) -> String {
    let seconds = unix % 86_400;
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{hour:02}:{minute:02}:{second:02}")
}

fn age_label(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(unix);
    if now <= unix {
        return String::from("just now");
    }
    let delta = now - unix;
    if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3_600 {
        format!("{}m ago", delta / 60)
    } else {
        format!("{}h ago", delta / 3_600)
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.2} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_rate(bytes_per_second: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    if bytes_per_second >= MB {
        format!("{:.2} MB/s", bytes_per_second / MB)
    } else if bytes_per_second >= KB {
        format!("{:.2} KB/s", bytes_per_second / KB)
    } else {
        format!("{:.0} B/s", bytes_per_second)
    }
}

fn traffic_window_label(samples: &[super::super::NetworkTrafficSample]) -> String {
    let Some(first) = samples.first() else {
        return String::from("No samples yet");
    };
    let Some(last) = samples.last() else {
        return String::from("No samples yet");
    };
    let delta = last.timestamp_unix.saturating_sub(first.timestamp_unix);
    if delta < 60 {
        format!("{delta}s")
    } else if delta < 60 * 60 {
        format!("{}m {}s", delta / 60, delta % 60)
    } else if delta < 24 * 60 * 60 {
        format!("{}h {}m", delta / 3600, (delta % 3600) / 60)
    } else {
        format!("{}d {}h", delta / 86_400, (delta % 86_400) / 3600)
    }
}

fn downsample_traffic_samples(
    samples: &[NetworkTrafficSample],
    max_points: usize,
) -> Vec<NetworkTrafficSample> {
    if samples.len() <= max_points || max_points < 2 {
        return samples.to_vec();
    }

    let chunk_size = samples.len().div_ceil(max_points);
    samples
        .chunks(chunk_size)
        .map(|chunk| {
            let mut sample = chunk.last().cloned().unwrap_or_else(|| samples[0].clone());
            sample.bytes_sent_per_second = chunk
                .iter()
                .map(|entry| entry.bytes_sent_per_second)
                .fold(0.0_f64, f64::max);
            sample.bytes_received_per_second = chunk
                .iter()
                .map(|entry| entry.bytes_received_per_second)
                .fold(0.0_f64, f64::max);
            sample
        })
        .collect()
}

fn paint_traffic_graph(
    samples: &[super::super::NetworkTrafficSample],
    window_start: u64,
    window_end: u64,
    rect: egui::Rect,
    painter: &egui::Painter,
) {
    let outer_rect = rect.shrink(8.0);
    let graph_rect = egui::Rect::from_min_max(
        outer_rect.min,
        egui::pos2(outer_rect.right(), outer_rect.bottom() - 24.0),
    );
    painter.rect_filled(outer_rect, 0.0, widgets::panel_bg());
    painter.rect_stroke(
        outer_rect,
        0.0,
        egui::Stroke::new(1.0, widgets::panel_stroke()),
    );

    for step in 1..5 {
        let y = egui::lerp(graph_rect.bottom()..=graph_rect.top(), step as f32 / 5.0);
        painter.line_segment(
            [
                egui::pos2(graph_rect.left(), y),
                egui::pos2(graph_rect.right(), y),
            ],
            egui::Stroke::new(1.0, widgets::panel_stroke()),
        );
    }

    let max_rate = samples
        .iter()
        .fold(0.0_f64, |acc, sample| {
            acc.max(sample.bytes_received_per_second)
                .max(sample.bytes_sent_per_second)
        })
        .max(1024.0);

    if samples.len() < 2 {
        painter.text(
            graph_rect.center(),
            egui::Align2::CENTER_CENTER,
            "Waiting for traffic samples",
            egui::TextStyle::Body.resolve(&painter.ctx().style()),
            widgets::muted(),
        );
        return;
    }

    let first_timestamp = samples
        .first()
        .map(|sample| sample.timestamp_unix)
        .unwrap_or(0);
    let last_timestamp = samples
        .last()
        .map(|sample| sample.timestamp_unix)
        .unwrap_or(first_timestamp);
    let timestamp_span = last_timestamp.saturating_sub(first_timestamp).max(1);
    let point_for = |sample: &NetworkTrafficSample, value: f64| -> egui::Pos2 {
        let elapsed = sample.timestamp_unix.saturating_sub(first_timestamp);
        let x = graph_rect.left() + (elapsed as f32 / timestamp_span as f32) * graph_rect.width();
        let normalized = (value / max_rate).clamp(0.0, 1.0) as f32;
        let y = graph_rect.bottom() - normalized * graph_rect.height();
        egui::pos2(x, y)
    };

    let received_points = samples
        .iter()
        .map(|sample| point_for(sample, sample.bytes_received_per_second))
        .collect::<Vec<_>>();
    let sent_points = samples
        .iter()
        .map(|sample| point_for(sample, sample.bytes_sent_per_second))
        .collect::<Vec<_>>();

    painter.add(egui::Shape::line(
        received_points,
        egui::Stroke::new(1.8, widgets::traffic_received()),
    ));
    painter.add(egui::Shape::line(
        sent_points,
        egui::Stroke::new(1.8, widgets::traffic_sent()),
    ));
    painter.text(
        egui::pos2(graph_rect.left() + 8.0, graph_rect.top() + 8.0),
        egui::Align2::LEFT_TOP,
        format_rate(max_rate),
        egui::TextStyle::Small.resolve(&painter.ctx().style()),
        widgets::muted(),
    );
    painter.text(
        egui::pos2(graph_rect.left(), outer_rect.bottom() - 4.0),
        egui::Align2::LEFT_BOTTOM,
        format_utc_axis_timestamp(window_start),
        egui::TextStyle::Small.resolve(&painter.ctx().style()),
        widgets::muted(),
    );
    painter.text(
        egui::pos2(graph_rect.right(), outer_rect.bottom() - 4.0),
        egui::Align2::RIGHT_BOTTOM,
        format_utc_axis_timestamp(window_end),
        egui::TextStyle::Small.resolve(&painter.ctx().style()),
        widgets::muted(),
    );
}

fn nearest_traffic_sample(
    samples: &[NetworkTrafficSample],
    rect: egui::Rect,
    pointer_x: f32,
) -> Option<&NetworkTrafficSample> {
    let first = samples.first()?;
    let last = samples.last()?;
    let graph_rect = egui::Rect::from_min_max(
        rect.shrink(8.0).min,
        egui::pos2(rect.shrink(8.0).right(), rect.shrink(8.0).bottom() - 24.0),
    );
    let fraction = ((pointer_x - graph_rect.left()) / graph_rect.width()).clamp(0.0, 1.0);
    let span = last.timestamp_unix.saturating_sub(first.timestamp_unix);
    let target = first
        .timestamp_unix
        .saturating_add((span as f32 * fraction).round() as u64);
    samples
        .iter()
        .min_by_key(|sample| sample.timestamp_unix.abs_diff(target))
}

fn format_utc_axis_timestamp(timestamp_unix: u64) -> String {
    let full = format_utc_timestamp(timestamp_unix);
    full.strip_suffix(":00 UTC").unwrap_or(&full).to_string()
}

pub(crate) fn format_utc_timestamp(timestamp_unix: u64) -> String {
    let days = (timestamp_unix / 86_400) as i64;
    let seconds = timestamp_unix % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::{
        downsample_traffic_samples, format_utc_timestamp, notification_time_label,
        traffic_window_label,
    };
    use crate::app::NetworkTrafficSample;

    #[test]
    fn notification_time_label_is_compact_and_keeps_invalid_input() {
        assert_eq!(
            notification_time_label("2026-07-25T04:44:30.415Z"),
            "07-25 04:44:30"
        );
        assert_eq!(notification_time_label("unknown"), "unknown");
    }

    #[test]
    fn network_traffic_timestamps_render_as_utc_dates() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_utc_timestamp(1_777_416_445),
            "2026-04-28 22:47:25 UTC"
        );
    }

    #[test]
    fn traffic_window_label_formats_multi_day_ranges() {
        let samples = vec![
            traffic_sample(100, 1.0, 1.0),
            traffic_sample(183_700, 2.0, 2.0),
        ];
        assert_eq!(traffic_window_label(&samples), "2d 3h");
    }

    #[test]
    fn traffic_downsampling_is_bounded_and_keeps_rate_peaks() {
        let mut samples = (0..100)
            .map(|index| traffic_sample(index, index as f64, (index * 2) as f64))
            .collect::<Vec<_>>();
        samples[47].bytes_sent_per_second = 5_000.0;
        let reduced = downsample_traffic_samples(&samples, 10);
        assert!(reduced.len() <= 10);
        assert!(reduced
            .iter()
            .any(|sample| sample.bytes_sent_per_second == 5_000.0));
        assert_eq!(reduced.last().map(|sample| sample.timestamp_unix), Some(99));
    }

    fn traffic_sample(
        timestamp_unix: u64,
        bytes_sent_per_second: f64,
        bytes_received_per_second: f64,
    ) -> NetworkTrafficSample {
        NetworkTrafficSample {
            timestamp_unix,
            bytes_sent_per_second,
            bytes_received_per_second,
            total_bytes_sent: 0,
            total_bytes_received: 0,
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Send page for building, validating, and submitting wallet transactions.

use crate::app::{widgets, DesktopApp, SendChangeMode};
use crate::resources;
use eframe::egui;
use rfd::FileDialog;

const COIN_LABEL_FILTERS: &[(&str, &str)] = &[
    ("all", "All labels"),
    ("fresh", "Fresh receive"),
    ("change", "Change"),
    ("mining", "Mining"),
    ("prepared", "Prepared"),
    ("private-prepared", "Private prepared"),
    ("split", "Split"),
    ("known-source", "Exchange/source"),
    ("weak-change", "Weak change"),
    ("linked", "Linked"),
    ("do-not-merge", "Do-not-merge"),
    ("frozen", "Frozen"),
];

fn enter_pressed_for(ui: &mut egui::Ui, response: &egui::Response) -> bool {
    response.has_focus()
        && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter))
}

fn advance_on_tab(ui: &mut egui::Ui, response: &egui::Response, next_id: egui::Id) {
    if response.has_focus()
        && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Tab))
    {
        ui.memory_mut(|memory| memory.request_focus(next_id));
    }
}

/// Renders the send page and its validation/mempool feedback panels.
fn render_source_controls(app: &mut DesktopApp, ui: &mut egui::Ui) {
    if let Some(wallet) = app.wallet_ref().filter(|wallet| wallet.is_single_profile()) {
        widgets::muted_label(
            ui,
            &format!(
                "Single-profile wallet · {} inputs; either recipient address type is supported",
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
        ui.add_enabled_ui(app.send_job.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Spend from");
                ui.selectable_value(
                    &mut app.send_auto_profiles,
                    true,
                    "Automatic · lowest estimated fee",
                );
                ui.add_enabled_ui(
                    app.wallet_ref().is_some_and(|w| {
                        w.supports_profile(atho_wallet::wallet::WalletProfile::StandardFalcon512)
                    }),
                    |ui| {
                        if ui
                            .selectable_label(
                                !app.send_auto_profiles
                                    && selected
                                        == atho_wallet::wallet::WalletProfile::StandardFalcon512,
                                "Lattice",
                            )
                            .clicked()
                        {
                            app.send_auto_profiles = false;
                            selected = atho_wallet::wallet::WalletProfile::StandardFalcon512;
                        }
                    },
                );
                ui.add_enabled_ui(
                    app.wallet_ref().is_some_and(|w| {
                        w.supports_profile(atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s)
                    }),
                    |ui| {
                        if ui
                            .selectable_label(
                                !app.send_auto_profiles
                                    && selected
                                        == atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s,
                                "Hash",
                            )
                            .clicked()
                        {
                            app.send_auto_profiles = false;
                            selected = atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s;
                        }
                    },
                );
            });
        });
        if selected != profile {
            app.select_wallet_profile(selected);
        }
        if app.send_auto_profiles {
            widgets::muted_label(ui, &format!("Combined available: {}. Automatic builds the required transactions as one reviewed payment; each transaction uses one profile.", app.format_amount(app.wallet_balance_summary().available_atoms)));
        }
        let active = app
            .wallet_ref()
            .map(|wallet| wallet.profile)
            .unwrap_or(profile);
        widgets::muted_label(
            ui,
            &format!(
                "{} available: {}. Automatic compares both enabled profiles; each transaction uses one profile.",
                active.display_name(),
                app.format_amount(app.active_profile_balance_atoms())
            ),
        );
        ui.add_space(8.0);
    }
    ui.horizontal_wrapped(|ui| {
        if ui.add_enabled(app.send_job.is_none(), egui::Button::new("Optimize inputs")).on_hover_text("Use automatic fee-aware selection instead of manual coin control. Frozen coins stay excluded. Review is still required; this does not send anything.").clicked() {
            app.send_auto_profiles = true;
            app.coin_control_enabled = false;
            app.coin_control_selected_outpoints.clear();
            app.send_fee_confirmation = None;
            app.send_final_confirmation = None;
            app.pending_send_batch_plan = None;
        }
        if app.coin_control_enabled { widgets::muted_label(ui, "Manual coin control overrides Automatic: selected inputs only."); }
        else { widgets::muted_label(ui, "Fee-aware selection · fresh wallet change · review before sending"); }
    });
    ui.add_space(8.0);
}

pub(crate) fn render(app: &mut DesktopApp, ui: &mut egui::Ui) {
    if app.send_auto_profiles && !app.coin_control_enabled {
        widgets::muted_label(ui, &format!("Available across this wallet: {}. Funds are selected automatically from either or both profiles. Max includes fees; every payment has a final review.", app.format_amount(app.wallet_balance_summary().available_atoms)));
    } else {
        ui.horizontal_wrapped(|ui| {
            widgets::muted_label(ui, "Advanced source selection is active.");
            if ui.button("Use automatic selection").clicked() {
                app.send_auto_profiles = true;
                app.coin_control_enabled = false;
                app.coin_control_selected_outpoints.clear();
            }
        });
    }
    ui.add_space(8.0);
    // This is a source balance, not a claim that mixed inputs are spendable.
    let available_balance = if app.send_auto_profiles && !app.coin_control_enabled {
        app.wallet_balance_summary().available_atoms
    } else {
        app.active_profile_balance_atoms()
    };
    let send_block_reason = app.wallet_send_block_reason();
    let send_in_progress = app.send_job.is_some();

    egui::Frame::none()
        .fill(widgets::accent_soft())
        .stroke(egui::Stroke::new(1.0, widgets::accent()))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(14.0, 11.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::send_icon(22.0));
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("Send ATHO").size(18.0).strong());
                    widgets::muted_label(
                        ui,
                        "Enter reviews the payment · Tab moves between fields · broadcast always has a final review",
                    );
                });
            });
        });
    ui.add_space(10.0);

    widgets::panel_frame().show(ui, |ui| {
        let width = widgets::finite_available_width(ui, 900.0);
        ui.set_min_width(width);
        if width >= 1060.0 {
            ui.columns(2, |columns| {
                widgets::section_header(&mut columns[0], "Payment details");
                columns[0].add_space(12.0);
                render_send_form(app, &mut columns[0], available_balance, send_in_progress);
                render_send_review(
                    app,
                    &mut columns[1],
                    available_balance,
                    send_block_reason.as_deref(),
                    send_in_progress,
                );
            });
        } else {
            widgets::section_header(ui, "Payment details");
            ui.add_space(12.0);
            render_send_form(app, ui, available_balance, send_in_progress);
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(12.0);
            render_send_review(
                app,
                ui,
                available_balance,
                send_block_reason.as_deref(),
                send_in_progress,
            );
        }
    });
    ui.add_space(12.0);
    if app.recipient_address_book_open || app.recipient_address_editor_open {
        render_recipient_address_book_panel(app, ui);
    } else {
        widgets::panel_frame().show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 900.0));
            ui.horizontal_wrapped(|ui| {
                widgets::section_header(ui, "Address book");
                widgets::muted_label(ui, "Reuse a saved recipient without retyping its address.");
                if ui.button("Browse recipients").clicked() {
                    app.open_recipient_address_book();
                }
            });
        });
    }
    render_advanced_send_window(
        app,
        ui.ctx(),
        available_balance,
        send_block_reason.as_deref(),
        send_in_progress,
    );
    render_coin_control_window(app, ui.ctx());
    render_advanced_send_intro_dialog(app, ui.ctx());
    render_fee_confirmation_dialog(app, ui.ctx());
    render_final_send_confirmation_dialog(app, ui.ctx());
    render_send_completion_dialog(app, ui.ctx());
    render_psat_window(app, ui.ctx());
    render_online_psat_sign_warning(app, ui.ctx());
}

fn render_send_review(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    available_balance: u64,
    send_block_reason: Option<&str>,
    send_in_progress: bool,
) {
    widgets::section_header(ui, "Review and send");
    ui.add_space(12.0);
    if let Some(reason) = send_block_reason {
        ui.horizontal_wrapped(|ui| {
            ui.add(resources::warning_icon(18.0));
            ui.colored_label(widgets::warning(), reason);
        });
        ui.add_space(12.0);
    }
    render_fee_panel(app, ui);
    ui.add_space(12.0);
    ui.horizontal_wrapped(|ui| {
        if send_in_progress {
            ui.add(egui::Spinner::new().size(14.0));
        }
        widgets::muted_label(ui, &app.send_status);
    });
    if let Some(job) = &app.send_job {
        if let Some((part, parts, progress)) = job.detail {
            let fraction = if progress.total == 0 {
                0.0
            } else {
                progress.completed as f32 / progress.total as f32
            };
            ui.add(egui::ProgressBar::new(fraction.clamp(0.0, 1.0)).text(format!("Transaction {part}/{parts} · {} / {} signing groups", progress.completed, progress.total)))
                .on_hover_text(format!("Aggregate worker time: key derivation {:.2}s; signing {:.2}s. Derived keys: {}; operation-local reuse: {}. Worker durations overlap and are not elapsed wall time.", progress.derivation_time.as_secs_f64(), progress.signing_time.as_secs_f64(), progress.derived_keys, progress.reused_keys));
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Elapsed: {}s", job.started_at.elapsed().as_secs()));
            if ui
                .add_enabled(
                    job.control.can_cancel(),
                    egui::Button::new("Cancel before broadcast"),
                )
                .clicked()
                && job.control.cancel()
            {
                app.send_status =
                    "Cancelling safely; waiting for active cryptographic work to finish…".into();
            }
            if !job.control.can_cancel() && !job.control.is_cancelled() {
                widgets::muted_label(
                    ui,
                    "Broadcast has started; submitted transactions cannot be cancelled here.",
                );
            }
        });
    }
    ui.add_space(12.0);
    render_send_actions(
        app,
        ui,
        available_balance,
        send_block_reason,
        send_in_progress,
    );
}

/// Renders the main send form and its field-level affordances.
fn render_pay_to_editor(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    id_source: &'static str,
    field_id: &'static str,
    next_focus_id: &'static str,
    field_width: f32,
) -> bool {
    ui.push_id(id_source, |ui| {
        let mut trigger_send = false;
        ui.vertical(|ui| {
            let address_response = ui.add_sized(
                [field_width, 28.0],
                egui::TextEdit::singleline(&mut app.send_to)
                    .id(egui::Id::new(field_id))
                    .hint_text("Enter a base56 Atho address"),
            );
            if enter_pressed_for(ui, &address_response) {
                trigger_send = true;
            }
            advance_on_tab(ui, &address_response, egui::Id::new(next_focus_id));
            address_response.clone().on_hover_text(
                "Paste or type the recipient address. Wrong-network addresses are rejected before send.",
            );
            widgets::text_edit_context_menu(&address_response, app.send_to.chars().count());

            if let Some(typo_check) = app.send_destination_typo_check() {
                ui.horizontal_wrapped(|ui| {
                    widgets::muted_label(ui, "Address check");
                    ui.label(egui::RichText::new(&typo_check).monospace().strong());
                    if widgets::icon_button(
                        ui,
                        resources::copy_icon(14.0),
                        "Copy address check",
                    )
                    .clicked()
                    {
                        DesktopApp::copy_text(ui, typo_check.clone());
                    }
                });
                match app.send_supplied_typo_check_matches() {
                    Some(true) => {
                        ui.colored_label(
                            widgets::success(),
                            "Payment request check matches.",
                        );
                    }
                    Some(false) => {
                        widgets::panel_frame().show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.add(resources::warning_icon(16.0));
                                ui.colored_label(
                                    widgets::error(),
                                    format!(
                                        "WARNING: Typo check mismatch. Provided: {}. Computed: {}. Do not send until you verify the full address with the recipient.",
                                        app.send_uri_typo_check.as_deref().unwrap_or("an invalid check"),
                                        typo_check
                                    ),
                                );
                            });
                            ui.checkbox(
                                &mut app.send_typo_check_mismatch_confirmed,
                                "I independently verified the full address and want to continue",
                            );
                        });
                    }
                    None => {}
                }
            }

            ui.horizontal_wrapped(|ui| {
                if widgets::icon_button(
                    ui,
                    resources::address_book_icon(14.0),
                    "Open recipient address book",
                )
                .clicked()
                {
                    app.open_recipient_address_book();
                }
                if widgets::icon_button(
                    ui,
                    resources::receive_icon(14.0),
                    "Use current receiving address",
                )
                .clicked()
                {
                    let address = app.current_receive_address_text();
                    if address.is_empty() {
                        app.send_status = String::from("No receiving address available");
                    } else {
                        app.send_to = address;
                    }
                }
                if widgets::icon_button(ui, resources::copy_icon(15.0), "Copy address").clicked()
                    && !app.send_to.is_empty()
                {
                    DesktopApp::copy_text(ui, app.send_to.clone());
                }
                if widgets::icon_button(ui, resources::paste_icon(15.0), "Paste address").clicked()
                {
                    widgets::request_text_paste(&address_response);
                }
                if widgets::icon_button(ui, resources::clear_icon(15.0), "Clear address").clicked()
                {
                    app.send_to.clear();
                }
            });
        });
        trigger_send
    })
    .inner
}

fn render_send_form(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    _available_balance: u64,
    send_in_progress: bool,
) {
    ui.vertical(|ui| {
            app.normalize_send_address_fields();
            let mut trigger_send = false;
            let field_width = (widgets::finite_available_width(ui, 700.0) - 130.0)
                .clamp(220.0, 560.0);
            egui::Grid::new("send_form")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .min_col_width(96.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("Pay To:").size(13.0).strong())
                        .on_hover_text(
                            "Enter a base56 Atho address for the active network. Example: R... on regnet.",
                        );
                    trigger_send |= render_pay_to_editor(
                        app,
                        ui,
                        "standard_send_pay_to",
                        "standard_send_address",
                        "standard_send_label",
                        field_width,
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Label:").size(13.0).strong())
                        .on_hover_text("Optional local note for this payment.");
                    let label_response = ui.add_sized(
                        [field_width, 28.0],
                        egui::TextEdit::singleline(&mut app.send_label)
                            .id(egui::Id::new("standard_send_label"))
                            .hint_text("Optional payment label"),
                    );
                    trigger_send |= enter_pressed_for(ui, &label_response);
                    advance_on_tab(
                        ui,
                        &label_response,
                        egui::Id::new("standard_send_amount"),
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Amount:").size(13.0).strong())
                        .on_hover_text(
                            format!(
                                "Up to {} decimal places are supported for {} input. Spendable outputs must be at least 1 μATHO / 100 atoms.",
                                app.send_input_unit().max_decimals(),
                                app.send_input_unit().label(),
                            ),
                        );
                    ui.horizontal(|ui| {
                        let amount_response = ui.add_sized(
                            [150.0, 28.0],
                            egui::TextEdit::singleline(&mut app.send_amount)
                                .id(egui::Id::new("standard_send_amount"))
                                .hint_text("Enter amount"),
                        );
                        trigger_send |= enter_pressed_for(ui, &amount_response);
                        egui::ComboBox::from_id_source("send_input_unit")
                            .selected_text(app.send_input_unit().label())
                            .width(84.0)
                            .show_ui(ui, |ui| {
                                for unit in crate::app::amounts::InputUnit::variants() {
                                    if ui
                                        .selectable_label(
                                            app.send_input_unit() == unit,
                                            unit.label(),
                                        )
                                        .clicked()
                                    {
                                        app.set_send_input_unit(unit);
                                    }
                                }
                            });
                        ui.checkbox(
                            &mut app.send_include_fee_in_total,
                            "Include fee in total amount",
                        )
                        .on_hover_text(
                            "If enabled, the required fee plus any extra tip is deducted from the typed amount instead of added on top.",
                        );
                        let fill_response = ui.button("Use max spendable");
                        if fill_response.clicked() {
                            if let Err(err) = app.use_max_sendable_amount() {
                                app.last_error = Some(err.clone());
                                app.send_status = err;
                            }
                        }
                        fill_response.on_hover_text(
                            "Use all selectable wallet coins. Fees are deducted from the total; large wallets may require several separate transactions.",
                        );
                    });
                    ui.end_row();

                });

            ui.add_space(6.0);

            if trigger_send && !send_in_progress {
                if let Err(err) = app.begin_send_fee_confirmation() {
                    app.last_error = Some(err.clone());
                    app.send_status = err;
                }
            }
        });
}

fn render_advanced_send_intro_dialog(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.advanced_send_intro_open {
        return;
    }

    let mut open = app.advanced_send_intro_open;
    let mut dismiss = false;
    egui::Window::new("Advanced Send overview")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(560.0, 390.0))
        .max_size(dialog_max_size(ctx, 680.0, 620.0))
        .open(&mut open)
        .show(ctx, |ui| {
            widgets::section_header(ui, "Advanced Send");
            ui.add_space(4.0);
            ui.label(
                "Advanced Send exposes the full transaction builder: extra recipient outputs, wallet change control, manual UTXO selection, labels, frozen coins, and detailed fee review.",
            );
            ui.add_space(8.0);
            egui::Grid::new("advanced_send_intro_terms")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    widgets::muted_label(ui, "UTXO");
                    ui.label("One spendable wallet output. Choosing UTXOs controls which coins are merged.");
                    ui.end_row();

                    widgets::muted_label(ui, "Coin control");
                    ui.label("Manual selection for privacy planning, consolidation, or avoiding mining rewards.");
                    ui.end_row();

                    widgets::muted_label(ui, "Change");
                    ui.label("The wallet-owned return output created when inputs exceed recipients plus the required fee and any selected extra tip.");
                    ui.end_row();

                    widgets::muted_label(ui, "Not anonymity");
                    ui.label("These tools reduce accidental linkage, but every transaction is still public on-chain.");
                    ui.end_row();
                });
            ui.add_space(8.0);
            ui.checkbox(
                &mut app.advanced_send_intro_never_show,
                "Never show this again",
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(egui::Button::image_and_text(
                        resources::send_icon(13.0),
                        "Continue",
                    ))
                    .clicked()
                {
                    dismiss = true;
                }
            });
        });

    if dismiss || !open {
        app.dismiss_advanced_send_intro();
    } else {
        app.advanced_send_intro_open = open;
    }
}

fn render_advanced_send_window(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    available_balance: u64,
    send_block_reason: Option<&str>,
    send_in_progress: bool,
) {
    if !app.advanced_send_window_open {
        return;
    }

    let mut open = app.advanced_send_window_open;
    let mut close_requested = false;
    let window_rect = advanced_send_window_rect(ctx);
    egui::Window::new("Advanced Send")
        .collapsible(false)
        .resizable(true)
        .fixed_rect(window_rect)
        .constrain_to(ctx.screen_rect().shrink(8.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.set_width((window_rect.width() - 32.0).max(320.0));
            ui.set_height((window_rect.height() - 84.0).max(300.0));

            render_advanced_header(app, ui, available_balance);
            ui.add_space(10.0);

            let body_height = advanced_send_body_scroll_height(ui);
            egui::ScrollArea::both()
                .id_source("advanced_send_main_scroll")
                .max_height(body_height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    render_advanced_primary_and_summary(
                        app,
                        ui,
                        available_balance,
                        send_in_progress,
                    );
                    ui.add_space(10.0);
                    if app.recipient_address_book_open || app.recipient_address_editor_open {
                        render_recipient_address_book_panel(app, ui);
                        ui.add_space(10.0);
                    }

                    render_advanced_setup_sections(app, ui);
                    ui.add_space(10.0);

                    render_advanced_section_header(
                        ui,
                        "Coin Control",
                        "Filter, label, freeze, and select UTXOs. Manual mode spends only the checked inputs.",
                    );
                    render_coin_control_launcher(app, ui);
                    ui.add_space(8.0);
                });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);
            render_advanced_send_actions(
                app,
                ui,
                send_block_reason,
                send_in_progress,
                &mut close_requested,
            );
        });

    app.advanced_send_window_open = open && !close_requested;
    if !app.advanced_send_window_open {
        app.coin_control_window_open = false;
    }
}

fn advanced_send_body_scroll_height(ui: &egui::Ui) -> f32 {
    let remaining = widgets::finite_available_height(ui, 520.0);
    let footer_reserve = 62.0;
    if remaining > 360.0 {
        remaining - footer_reserve
    } else {
        (remaining * 0.78).max(220.0)
    }
}

fn advanced_send_window_rect(ctx: &egui::Context) -> egui::Rect {
    let screen = ctx.screen_rect().shrink(16.0);
    let wide = screen.width() >= 1180.0;
    let tall = screen.height() >= 760.0;
    let width = if wide {
        (screen.width() * 0.9).clamp(1120.0, 1680.0)
    } else {
        (screen.width() - 8.0).max(420.0)
    };
    let height = if tall {
        (screen.height() * 0.86).clamp(720.0, 940.0)
    } else {
        (screen.height() - 8.0).max(360.0)
    };
    let size = egui::vec2(width, height);
    let pos = egui::pos2(
        screen.center().x - size.x / 2.0,
        screen.center().y - size.y / 2.0,
    );
    egui::Rect::from_min_size(pos, size)
}

fn dialog_max_size(ctx: &egui::Context, preferred_width: f32, preferred_height: f32) -> egui::Vec2 {
    let screen = ctx.screen_rect().shrink(24.0);
    egui::vec2(
        preferred_width.min(screen.width()).max(320.0),
        preferred_height.min(screen.height()).max(260.0),
    )
}

fn render_coin_control_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.coin_control_window_open {
        return;
    }

    let mut open = app.coin_control_window_open;
    let mut close_requested = false;
    let window_rect = coin_control_window_rect(ctx);
    egui::Window::new("Coin Control")
        .collapsible(false)
        .resizable(true)
        .fixed_rect(window_rect)
        .constrain_to(ctx.screen_rect().shrink(8.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.set_width((window_rect.width() - 32.0).max(320.0));
            ui.set_height((window_rect.height() - 78.0).max(300.0));

            ui.horizontal_wrapped(|ui| {
                widgets::section_header(ui, "Coin Control");
                help_marker(
                    ui,
                    "Select exact UTXOs, label coins, freeze outputs, and review privacy signals before sending.",
                );
            });
            widgets::muted_label(
                ui,
                "Selections apply immediately to Advanced Send. Close this window when the input set is ready.",
            );
            ui.add_space(10.0);

            if app.coin_control_window_warmup_frames > 0 {
                app.coin_control_window_warmup_frames =
                    app.coin_control_window_warmup_frames.saturating_sub(1);
                ctx.request_repaint();
                render_coin_control_loading(ui);
            } else {
                let scroll_height = (ui.available_height() - 58.0).clamp(220.0, 640.0);
                render_coin_control_panel(app, ui, scroll_height);
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Use selection and close").clicked() {
                    close_requested = true;
                }
                if ui.button("Close").clicked() {
                    close_requested = true;
                }
            });
        });

    app.coin_control_window_open = open && !close_requested;
}

fn render_coin_control_loading(ui: &mut egui::Ui) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(18.0))
        .show(ui, |ui| {
            ui.set_min_height(260.0);
            ui.vertical_centered(|ui| {
                ui.add_space(72.0);
                ui.add(egui::Spinner::new().size(22.0));
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Preparing UTXO table")
                        .size(14.0)
                        .strong(),
                );
                widgets::muted_label(
                    ui,
                    "Large wallets are loaded in a virtualized table so scrolling stays smooth.",
                );
            });
        });
}

fn coin_control_window_rect(ctx: &egui::Context) -> egui::Rect {
    let screen = ctx.screen_rect().shrink(18.0);
    let width = if screen.width() >= 1180.0 {
        (screen.width() * 0.86).clamp(1040.0, 1560.0)
    } else {
        (screen.width() - 8.0).max(420.0)
    };
    let height = if screen.height() >= 760.0 {
        (screen.height() * 0.82).clamp(680.0, 900.0)
    } else {
        (screen.height() - 8.0).max(360.0)
    };
    let size = egui::vec2(width, height);
    let pos = egui::pos2(
        screen.center().x - size.x / 2.0,
        screen.center().y - size.y / 2.0,
    );
    egui::Rect::from_min_size(pos, size)
}

fn render_advanced_header(app: &mut DesktopApp, ui: &mut egui::Ui, available_balance: u64) {
    render_source_controls(app, ui);
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 1040.0));
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::send_icon(18.0));
                widgets::section_header(ui, "Advanced Send");
                help_marker(
                    ui,
                    "Use this workspace when the transaction shape matters: multiple recipients, change handling, or exact input selection.",
                );
            });
            ui.add_space(6.0);
            widgets::muted_label(
                ui,
                "Advanced Send keeps the normal confirmation flow, but gives you control over recipients, change, coin selection, labels, and fee review before broadcast.",
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                summary_pill(
                    ui,
                    "Wallet available",
                    &app.format_amount(available_balance),
                    "Total wallet balance currently visible to the client.",
                );
                summary_pill(
                    ui,
                    "Recipients",
                    &(app.send_recipient_rows.len() + 1).to_string(),
                    "Primary recipient plus any extra recipient rows.",
                );
                summary_pill(
                    ui,
                    "Change",
                    app.send_change_mode.label(),
                    "Where wallet change will be returned if the transaction creates change.",
                );
                let coin_mode = if app.coin_control_enabled {
                    "Manual"
                } else {
                    "Automatic"
                };
                summary_pill(
                    ui,
                    "Coin selection",
                    coin_mode,
                    "Automatic uses wallet policy; manual spends only selected UTXOs.",
                );
            });
        });
}

fn render_advanced_primary_and_summary(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    available_balance: u64,
    send_in_progress: bool,
) {
    let available_width = widgets::finite_available_width(ui, 1160.0);
    if available_width >= 1040.0 {
        let form_width = (available_width * 0.64).clamp(640.0, 900.0);
        let summary_width = (available_width - form_width - 16.0).max(360.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width(form_width);
                render_advanced_primary_send_form(app, ui, send_in_progress);
            });
            ui.add_space(14.0);
            ui.vertical(|ui| {
                ui.set_width(summary_width);
                render_advanced_transaction_summary(app, ui, available_balance);
            });
        });
    } else {
        render_advanced_primary_send_form(app, ui, send_in_progress);
        ui.add_space(10.0);
        render_advanced_transaction_summary(app, ui, available_balance);
    }
}

fn render_advanced_primary_send_form(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    send_in_progress: bool,
) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 620.0));
            render_advanced_section_header(
                ui,
                "Payment",
                "The normal Send fields live here too. Advanced Send adds detailed controls below without changing the confirmation flow.",
            );
            ui.add_space(8.0);

            app.normalize_send_address_fields();
            let mut trigger_send = false;
            let address_width = widgets::finite_widget_width(ui, 620.0, 220.0).min(620.0);
            egui::Grid::new("advanced_send_payment_form")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .min_col_width(82.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("Pay To:").size(13.0).strong())
                        .on_hover_text("Enter a base56 Atho address for the active network.");
                    trigger_send |= render_pay_to_editor(
                        app,
                        ui,
                        "advanced_send_pay_to",
                        "advanced_send_address",
                        "advanced_send_label",
                        address_width,
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Label:").size(13.0).strong())
                        .on_hover_text("Optional local note for this payment.");
                    let label_response = ui.add_sized(
                        [widgets::finite_widget_width(ui, 560.0, 280.0), 28.0],
                        egui::TextEdit::singleline(&mut app.send_label)
                            .id(egui::Id::new("advanced_send_label"))
                            .hint_text("Optional payment label"),
                    );
                    trigger_send |= enter_pressed_for(ui, &label_response);
                    advance_on_tab(
                        ui,
                        &label_response,
                        egui::Id::new("advanced_send_amount"),
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Amount:").size(13.0).strong())
                        .on_hover_text(format!(
                            "Up to {} decimal places are supported for {} input.",
                            app.send_input_unit().max_decimals(),
                            app.send_input_unit().label(),
                        ));
                    ui.horizontal_wrapped(|ui| {
                        let amount_response = ui.add_sized(
                            [160.0, 28.0],
                            egui::TextEdit::singleline(&mut app.send_amount)
                                .id(egui::Id::new("advanced_send_amount"))
                                .hint_text("Enter amount"),
                        );
                        trigger_send |= enter_pressed_for(ui, &amount_response);
                        egui::ComboBox::from_id_source("advanced_send_input_unit")
                            .selected_text(app.send_input_unit().label())
                            .width(84.0)
                            .show_ui(ui, |ui| {
                                for unit in crate::app::amounts::InputUnit::variants() {
                                    if ui
                                        .selectable_label(
                                            app.send_input_unit() == unit,
                                            unit.label(),
                                        )
                                        .clicked()
                                    {
                                        app.set_send_input_unit(unit);
                                    }
                                }
                            });
                        ui.checkbox(
                            &mut app.send_include_fee_in_total,
                            "Include fee in total amount",
                        )
                        .on_hover_text(
                            "If enabled, the required fee plus any extra tip is deducted from the typed amount instead of added on top.",
                        );
                        let fill_response = ui.button("Use max spendable");
                        if fill_response.clicked() {
                            if let Err(err) = app.use_max_sendable_amount() {
                                app.last_error = Some(err.clone());
                                app.send_status = err;
                            }
                        }
                        fill_response.on_hover_text(
                            "Use all selectable wallet coins. Fees are deducted from the total; large wallets may require several separate transactions.",
                        );
                    });
                    ui.end_row();
                });

            if trigger_send && !send_in_progress {
                if let Err(err) = app.begin_send_fee_confirmation() {
                    app.last_error = Some(err.clone());
                    app.send_status = err;
                }
            }
        });
}

fn summary_pill(ui: &mut egui::Ui, label: &str, value: &str, help: &str) {
    egui::Frame::none()
        .fill(widgets::status_bg())
        .stroke(egui::Stroke::new(1.0, widgets::panel_stroke()))
        .inner_margin(egui::Margin::symmetric(10.0, 7.0))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                widgets::muted_label(ui, label);
                ui.label(egui::RichText::new(value).size(13.0).strong());
            });
        })
        .response
        .on_hover_text(help);
}

fn render_advanced_setup_sections(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let available_width = widgets::finite_available_width(ui, 1160.0);
    if available_width >= 980.0 {
        let left_width = (available_width * 0.56).clamp(560.0, 840.0);
        let right_width = (available_width - left_width - 18.0).max(390.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width(left_width);
                render_advanced_section_header(
                    ui,
                    "Recipients",
                    "Add recipient outputs. Extra rows are included in the same transaction as the primary recipient.",
                );
                render_recipient_rows(app, ui);
            });
            ui.add_space(14.0);
            ui.vertical(|ui| {
                ui.set_width(right_width);
                render_advanced_section_header(
                    ui,
                    "Change Output",
                    "Choose where wallet change returns. Rotating change uses fresh HD change addresses.",
                );
                render_change_output_controls(app, ui);
                ui.add_space(12.0);
                render_advanced_section_header(
                    ui,
                    "Fee",
                    "The wallet always enforces the required fee floor, then lets you add an extra tip for priority. More inputs and outputs normally increase size.",
                );
                render_fee_panel(app, ui);
            });
        });
    } else {
        render_advanced_section_header(
            ui,
            "Recipients",
            "Add recipient outputs. Extra rows are included in the same transaction as the primary recipient.",
        );
        render_recipient_rows(app, ui);
        ui.add_space(12.0);
        render_advanced_section_header(
            ui,
            "Change Output",
            "Choose where wallet change returns. Rotating change uses fresh HD change addresses.",
        );
        render_change_output_controls(app, ui);
        ui.add_space(12.0);
        render_advanced_section_header(
            ui,
            "Fee",
            "The wallet always enforces the required fee floor, then lets you add an extra tip for priority. More inputs and outputs normally increase size.",
        );
        render_fee_panel(app, ui);
    }
}

fn render_advanced_transaction_summary(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    available_balance: u64,
) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 1040.0));
            render_advanced_section_header(
                ui,
                "Transaction Summary",
                "Preview updates when you click Review fee and send. The final broadcast still requires the confirmation dialog.",
            );
            ui.add_space(6.0);

            if let Some(confirm) = app.send_fee_confirmation.clone() {
                render_advanced_fee_preview(app, ui, &confirm);
            } else if let Some(confirm) = app.send_final_confirmation.clone() {
                render_advanced_final_preview(app, ui, &confirm);
            } else {
                render_advanced_draft_summary(app, ui, available_balance);
            }
        });
}

fn render_advanced_draft_summary(app: &mut DesktopApp, ui: &mut egui::Ui, available_balance: u64) {
    let selected_count = app.coin_control_selected_outpoints.len();
    let selected_total = app.selected_coin_control_total_atoms();
    let primary_address = if app.send_to.trim().is_empty() {
        String::from("not set")
    } else {
        short_middle(app.send_to.trim(), 18, 18)
    };
    let primary_amount = if app.send_amount.trim().is_empty() {
        String::from("not set")
    } else {
        format!(
            "{} {}",
            app.send_amount.trim(),
            app.send_input_unit().label()
        )
    };
    let change_outputs =
        app.requested_wallet_change_output_count(app.send_recipient_rows.len() + 1);
    let coin_mode = if app.coin_control_enabled {
        format!(
            "Manual, {} selected / {}",
            selected_count,
            app.format_amount(selected_total)
        )
    } else {
        String::from("Automatic wallet selection")
    };

    egui::Grid::new("advanced_send_draft_summary_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            widgets::muted_label(ui, "Primary recipient");
            ui.label(egui::RichText::new(primary_address).monospace())
                .on_hover_text(app.send_to.trim());
            ui.end_row();

            widgets::muted_label(ui, "Primary amount");
            ui.label(primary_amount);
            ui.end_row();

            widgets::muted_label(ui, "Extra recipients");
            ui.label(app.send_recipient_rows.len().to_string());
            ui.end_row();

            widgets::muted_label(ui, "Change plan");
            ui.label(format!(
                "{} / {} requested output(s)",
                app.send_change_mode.label(),
                change_outputs
            ));
            ui.end_row();

            widgets::muted_label(ui, "Coin selection");
            ui.label(coin_mode);
            ui.end_row();

            widgets::muted_label(ui, "Wallet available");
            ui.label(app.format_amount(available_balance));
            ui.end_row();
        });
    widgets::muted_label(
        ui,
        "No fee preview yet. Click Review fee and send to validate the transaction and open the fee confirmation.",
    );
}

fn render_advanced_fee_preview(
    app: &DesktopApp,
    ui: &mut egui::Ui,
    confirm: &crate::app::SendFeeConfirmation,
) {
    let selected_rate = app
        .parse_custom_send_fee_rate()
        .unwrap_or(confirm.suggested_fee_rate_atoms_per_vbyte)
        .max(confirm.minimum_fee_rate_atoms_per_vbyte);
    let selected_fee_atoms = confirm
        .minimum_fee_atoms
        .max(selected_rate.saturating_mul(confirm.estimated_vsize_bytes.max(1) as u64));
    let final_wallet_debit = if confirm.include_fee_in_total {
        confirm.amount_atoms
    } else {
        confirm.amount_atoms.saturating_add(selected_fee_atoms)
    };
    let fee_math = if confirm.include_fee_in_total {
        format!(
            "{} typed total includes {} total fee",
            app.format_amount(final_wallet_debit),
            app.format_fee_amount(selected_fee_atoms)
        )
    } else {
        format!(
            "{} = {} sent + {} total fee",
            app.format_amount(final_wallet_debit),
            app.format_amount(confirm.amount_atoms),
            app.format_fee_amount(selected_fee_atoms)
        )
    };

    egui::Grid::new("advanced_send_fee_preview_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            widgets::muted_label(ui, "Recipients");
            ui.label(if confirm.recipient_count == 1 {
                short_middle(&confirm.recipient_address, 18, 18)
            } else {
                format!(
                    "{} outputs, primary {}",
                    confirm.recipient_count,
                    short_middle(&confirm.recipient_address, 12, 12)
                )
            })
            .on_hover_text(&confirm.recipient_address);
            ui.end_row();

            widgets::muted_label(ui, "Total sent");
            ui.label(app.format_amount(confirm.amount_atoms));
            ui.end_row();

            widgets::muted_label(ui, "Selected total fee");
            if selected_rate == 0 {
                ui.label(format!(
                    "{} (required floor only)",
                    app.format_fee_amount(selected_fee_atoms)
                ));
            } else {
                ui.label(format!(
                    "{} with {} atoms/vbyte extra tip",
                    app.format_fee_amount(selected_fee_atoms),
                    selected_rate
                ));
            }
            ui.end_row();

            widgets::muted_label(ui, "Wallet debit");
            ui.label(app.format_amount(final_wallet_debit));
            ui.end_row();

            widgets::muted_label(ui, "Debit math");
            ui.label(fee_math);
            ui.end_row();

            widgets::muted_label(ui, "Size / outputs");
            ui.label(format!(
                "{} vbytes / {} outputs",
                confirm.estimated_vsize_bytes, confirm.output_count
            ));
            ui.end_row();

            widgets::muted_label(ui, "Transactions");
            ui.label(confirm.transaction_count.to_string());
            ui.end_row();

            widgets::muted_label(ui, "Change");
            ui.label(format!(
                "{} ({})",
                confirm.change_mode_label, confirm.change_output_count
            ));
            ui.end_row();

            widgets::muted_label(ui, "Coin selection");
            ui.label(&confirm.coin_selection_label);
            ui.end_row();

            widgets::muted_label(ui, "Network pressure");
            ui.label(confirm.network_pressure.to_ascii_uppercase());
            ui.end_row();
        });
    ui.add_space(8.0);
    render_review_address_list(ui, "Spending from", &confirm.source_addresses);
    ui.add_space(8.0);
    render_transaction_warnings(ui, &confirm.warnings);
}

fn render_advanced_final_preview(
    app: &DesktopApp,
    ui: &mut egui::Ui,
    confirm: &crate::app::SendFinalConfirmation,
) {
    egui::Grid::new("advanced_send_final_preview_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            widgets::muted_label(ui, "Total sent");
            ui.label(app.format_amount(confirm.total_sent_atoms));
            ui.end_row();

            widgets::muted_label(ui, "Total fee");
            if confirm.fee_rate_atoms_per_vbyte == 0 {
                ui.label(format!(
                    "{} (required floor only)",
                    app.format_fee_amount(confirm.fee_atoms)
                ));
            } else {
                ui.label(format!(
                    "{} with {} atoms/vbyte extra tip",
                    app.format_fee_amount(confirm.fee_atoms),
                    confirm.fee_rate_atoms_per_vbyte
                ));
            }
            ui.end_row();

            widgets::muted_label(ui, "Wallet debit");
            ui.label(app.format_amount(confirm.final_wallet_debit_atoms));
            ui.end_row();

            widgets::muted_label(ui, "Debit math");
            ui.label(format!(
                "{} = {} sent + {} total fee",
                app.format_amount(confirm.final_wallet_debit_atoms),
                app.format_amount(confirm.total_sent_atoms),
                app.format_fee_amount(confirm.fee_atoms)
            ));
            ui.end_row();

            widgets::muted_label(ui, "Size / outputs");
            ui.label(format!(
                "{} vbytes / {} outputs",
                confirm.estimated_vsize_bytes, confirm.output_count
            ));
            ui.end_row();

            widgets::muted_label(ui, "Change");
            ui.label(format!(
                "{} ({})",
                confirm.change_mode_label, confirm.change_output_count
            ));
            ui.end_row();

            widgets::muted_label(ui, "Coin selection");
            ui.label(&confirm.coin_selection_label);
            ui.end_row();
        });
    ui.add_space(8.0);
    let source_addresses = confirm
        .source_addresses
        .iter()
        .map(|source| source.address.clone())
        .collect::<Vec<_>>();
    render_review_address_list(ui, "Spending from", &source_addresses);
    ui.add_space(8.0);
    render_transaction_warnings(ui, &confirm.warnings);
}

fn render_coin_control_launcher(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let selected_count = app.coin_control_selected_outpoints.len();
    let selected_total = app.selected_coin_control_total_atoms();
    let mut enable_manual = app.coin_control_enabled;

    widgets::panel_frame()
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 780.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Coin control").size(13.0).strong());
                if ui
                    .checkbox(&mut enable_manual, "Manual")
                    .on_hover_text("When enabled, only selected UTXOs are used for this send.")
                    .changed()
                {
                    app.set_coin_control_enabled(enable_manual);
                }
                ui.label(format!("{} selected", selected_count));
                ui.label(format!(
                    "Selected total: {}",
                    app.format_amount(selected_total)
                ));
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_sized([176.0, 30.0], egui::Button::new("Open Coin Control"))
                    .on_hover_text("Open the full UTXO table in a larger dedicated window.")
                    .clicked()
                {
                    if !app.coin_control_window_open {
                        app.coin_control_window_warmup_frames = 1;
                    }
                    app.coin_control_window_open = true;
                }
                if ui
                    .add_enabled(selected_count > 0, egui::Button::new("Clear selection"))
                    .clicked()
                {
                    app.clear_coin_control_selection();
                    app.send_status = String::from("Coin control selection cleared.");
                }
                widgets::muted_label(
                    ui,
                    "The full table is kept in its own window so Advanced Send stays responsive.",
                );
            });
        });
}

fn render_advanced_send_actions(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    send_block_reason: Option<&str>,
    send_in_progress: bool,
    close_requested: &mut bool,
) {
    let send_enabled = send_block_reason.is_none() && !send_in_progress;
    let send_hover_reason = if send_in_progress {
        Some("A transaction is already being finalized")
    } else {
        send_block_reason
    };

    ui.horizontal_wrapped(|ui| {
        let review_response = ui
            .add_enabled_ui(send_enabled, |ui| {
                ui.add_sized(
                    [158.0, 28.0],
                    egui::Button::image_and_text(resources::send_icon(13.0), "Review fee and send"),
                )
            })
            .inner;
        if review_response.clicked() {
            if let Err(err) = app.begin_send_fee_confirmation() {
                app.last_error = Some(err.clone());
                app.send_status = err;
            }
        }
        if let Some(reason) = send_hover_reason {
            review_response.on_hover_text(reason);
        } else {
            review_response.on_hover_text(
                "Validate recipients, calculate the required fee and any extra tip, and open the confirmation dialog.",
            );
        }

        if ui
            .add_sized(
                [104.0, 28.0],
                egui::Button::image_and_text(resources::clear_icon(13.0), "Clear All"),
            )
            .clicked()
        {
            clear_send_draft(app);
        }

        if ui.button("Close").clicked() {
            *close_requested = true;
        }
    });
}

fn render_advanced_section_header(ui: &mut egui::Ui, title: &str, help: &str) {
    ui.horizontal_wrapped(|ui| {
        widgets::section_header(ui, title);
        help_marker(ui, help);
    });
}

fn help_marker(ui: &mut egui::Ui, help: &str) {
    ui.add(
        egui::Label::new(
            egui::RichText::new("?")
                .size(12.0)
                .strong()
                .color(widgets::accent()),
        )
        .sense(egui::Sense::hover()),
    )
    .on_hover_text(help);
}

fn coin_label_filter_text(value: &str) -> &'static str {
    COIN_LABEL_FILTERS
        .iter()
        .find_map(|(filter_value, label)| (*filter_value == value).then_some(*label))
        .unwrap_or("All labels")
}

fn render_recipient_rows(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(8.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 620.0));
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Extra recipients").size(13.0).strong())
                    .on_hover_text("Add optional recipient outputs one row at a time.");
                let can_add =
                    app.send_recipient_rows.len() + 1 < atho_core::constants::MAX_STANDARD_OUTPUTS;
                if ui
                    .add_enabled_ui(can_add, |ui| {
                        widgets::icon_button(ui, resources::add_icon(14.0), "Add recipient")
                    })
                    .inner
                    .clicked()
                {
                    app.add_send_recipient_row();
                }
                if ui
                    .add_enabled(
                        !app.send_recipient_rows.is_empty(),
                        egui::Button::image_and_text(resources::clear_icon(13.0), "Clear"),
                    )
                    .clicked()
                {
                    app.clear_send_recipient_rows();
                }
                widgets::muted_label(ui, "Each row subtracts from the main amount above.");
            });

            ui.add_space(6.0);
            let row_count = app.send_recipient_rows.len();
            if row_count == 0 {
                widgets::muted_label(ui, "No extra recipients added.");
                return;
            }

            let available = widgets::finite_available_width(ui, 760.0);
            let amount_width = 150.0;
            let remove_width = 28.0;
            let address_width = (available - amount_width - remove_width - 30.0).max(260.0);

            ui.horizontal(|ui| {
                ui.add_sized(
                    [address_width, 18.0],
                    egui::Label::new(egui::RichText::new("Address").size(12.0)),
                );
                ui.add_sized(
                    [amount_width, 18.0],
                    egui::Label::new(egui::RichText::new("Amount").size(12.0)),
                );
            });

            if row_count > 4 {
                egui::ScrollArea::vertical()
                    .id_source("send_recipient_rows_scroll")
                    .max_height(132.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        render_recipient_row_entries(app, ui, address_width, amount_width);
                    });
            } else {
                render_recipient_row_entries(app, ui, address_width, amount_width);
            }
        });
}

fn render_recipient_row_entries(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    address_width: f32,
    amount_width: f32,
) {
    let row_count = app.send_recipient_rows.len();
    let mut remove_index = None;
    let mut trigger_send = false;
    for index in 0..row_count {
        let mut amount_change = None;
        ui.horizontal(|ui| {
            {
                let row = &mut app.send_recipient_rows[index];
                let address_response = ui.add_sized(
                    [address_width, 28.0],
                    egui::TextEdit::singleline(&mut row.address).hint_text("Recipient address"),
                );
                if address_response.changed() {
                    row.address = DesktopApp::sanitize_address_input(&row.address);
                }
                trigger_send |= enter_pressed_for(ui, &address_response);
                address_response
                    .clone()
                    .on_hover_text("Whitespace is removed from Atho addresses.");
                widgets::text_edit_context_menu(&address_response, row.address.chars().count());

                let old_amount = row.amount.clone();
                let amount_response = ui.add_sized(
                    [amount_width, 28.0],
                    egui::TextEdit::singleline(&mut row.amount).hint_text("Amount"),
                );
                if amount_response.changed() {
                    amount_change = Some((old_amount, row.amount.clone()));
                }
                trigger_send |= enter_pressed_for(ui, &amount_response);
            }
            if widgets::icon_button(ui, resources::clear_icon(13.0), "Remove recipient").clicked() {
                remove_index = Some(index);
            }
        });
        if let Ok(check) =
            atho_core::address::address_typo_check(&app.send_recipient_rows[index].address)
        {
            ui.horizontal_wrapped(|ui| {
                widgets::muted_label(ui, &format!("Recipient {} address check", index + 2));
                ui.label(egui::RichText::new(check).monospace().strong());
            });
        }
        if let Some((old_amount, new_amount)) = amount_change {
            app.apply_recipient_amount_edit(&old_amount, &new_amount);
        }
    }

    if let Some(index) = remove_index {
        app.remove_send_recipient_row(index);
    }
    if trigger_send && app.send_job.is_none() {
        if let Err(err) = app.begin_send_fee_confirmation() {
            app.last_error = Some(err.clone());
            app.send_status = err;
        }
    }
}

fn render_change_output_controls(app: &mut DesktopApp, ui: &mut egui::Ui) {
    app.clamp_send_change_output_count();
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 390.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Change output").size(13.0).strong());
                egui::ComboBox::from_id_source("send_change_mode")
                    .selected_text(app.send_change_mode.label())
                    .width(230.0)
                    .show_ui(ui, |ui| {
                        for mode in [
                            SendChangeMode::WalletDefault,
                            SendChangeMode::Rotate,
                            SendChangeMode::Custom,
                        ] {
                            ui.selectable_value(&mut app.send_change_mode, mode, mode.label());
                        }
                    });
            });
            match app.send_change_mode {
                SendChangeMode::WalletDefault => {
                    render_wallet_change_count_control(app, ui);
                    widgets::muted_label(ui, "Change returns to wallet change addresses.");
                }
                SendChangeMode::Rotate => {
                    render_wallet_change_count_control(app, ui);
                    widgets::muted_label(
                        ui,
                        "Fresh unused wallet change addresses are selected when the transaction is sent.",
                    );
                }
                SendChangeMode::Custom => {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Custom address");
                        let change_response = ui.add_sized(
                            [widgets::finite_widget_width(ui, 460.0, 240.0), 28.0],
                            egui::TextEdit::singleline(&mut app.send_custom_change_address)
                                .hint_text("Paste a change address"),
                        );
                        widgets::text_edit_context_menu(
                            &change_response,
                            app.send_custom_change_address.chars().count(),
                        );
                    });
                    let custom_change = DesktopApp::sanitize_address_input(
                        &app.send_custom_change_address,
                    );
                    if let Ok(check) = atho_core::address::address_typo_check(&custom_change) {
                        ui.horizontal_wrapped(|ui| {
                            widgets::muted_label(ui, "Change address check");
                            ui.label(egui::RichText::new(check).monospace().strong());
                        });
                    }
                    ui.add_space(4.0);
                    ui.colored_label(
                        widgets::warning(),
                        "Only use a custom change address if you control it.",
                    );
                }
            }
        });
}

fn render_wallet_change_count_control(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let recipient_count = app.send_recipient_rows.len() + 1;
    let max_count = app.max_wallet_change_outputs_for_recipient_count(recipient_count);
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.label("Change outputs");
        let enabled = max_count > 0;
        let mut count = app.send_change_output_count.min(max_count.max(1));
        let response = ui.add_enabled(
            enabled,
            egui::DragValue::new(&mut count)
                .range(1..=max_count.max(1))
                .speed(1.0),
        );
        if response.changed() {
            app.send_change_output_count = count;
        }
        ui.label(format!("max {}", max_count));
    });
    widgets::muted_label(
        ui,
        "If change is created, Atho splits it as evenly as possible across the selected HD change outputs.",
    );
}

fn render_coin_control_panel(app: &mut DesktopApp, ui: &mut egui::Ui, scroll_height: f32) {
    let rows = app.coin_control_rows();
    let selected_count = rows.iter().filter(|row| row.selected).count();
    let selected_total = app.selected_coin_control_total_atoms();
    let spendable_count = rows.iter().filter(|row| row.selectable).count();
    let panel_width = widgets::finite_available_width(ui, 1040.0);
    let mut enable_manual = app.coin_control_enabled;
    let mut selection_changes = Vec::<(String, bool)>::new();
    let mut freeze_changes = Vec::<(String, bool)>::new();

    widgets::panel_frame()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(panel_width);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Coin control").size(13.0).strong());
                if ui
                    .checkbox(&mut enable_manual, "Manual")
                    .on_hover_text("When enabled, only selected UTXOs are used for this send.")
                    .changed()
                {
                    app.set_coin_control_enabled(enable_manual);
                }
                ui.label(format!(
                    "{} selected / {} spendable",
                    selected_count, spendable_count
                ));
                ui.label(format!(
                    "Selected total: {}",
                    app.format_amount(selected_total)
                ));
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add_sized(
                    [280.0, 28.0],
                    egui::TextEdit::singleline(&mut app.coin_control_filter)
                        .hint_text("Search address, txid, path, label"),
                );
                egui::ComboBox::from_id_source("coin_control_label_filter")
                    .selected_text(coin_label_filter_text(&app.coin_control_label_filter))
                    .width(178.0)
                    .show_ui(ui, |ui| {
                        for (value, label) in COIN_LABEL_FILTERS {
                            ui.selectable_value(
                                &mut app.coin_control_label_filter,
                                (*value).to_owned(),
                                *label,
                            );
                        }
                    });
                ui.add_sized(
                    [180.0, 28.0],
                    egui::TextEdit::singleline(&mut app.coin_control_label_editor)
                        .hint_text("Label selected"),
                );
                if ui.button("Apply label").clicked() {
                    if let Err(err) = app.apply_coin_control_label_to_selected() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Do-not-merge").clicked() {
                    if let Err(err) = app.set_do_not_merge_for_selected(true) {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Allow merge").clicked() {
                    if let Err(err) = app.set_do_not_merge_for_selected(false) {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Exact").clicked() {
                    if let Err(err) = app.coin_control_select_exact_match() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Minimize change").clicked() {
                    if let Err(err) = app.coin_control_select_minimize_change() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Spend one").clicked() {
                    if let Err(err) = app.coin_control_select_spend_one_coin() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Prepared only").clicked() {
                    if let Err(err) = app.coin_control_select_prepared_only() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Avoid mining").clicked() {
                    if let Err(err) = app.coin_control_avoid_mining_rewards() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui.button("Clear").clicked() {
                    app.clear_coin_control_selection();
                    app.send_status = String::from("Coin control selection cleared.");
                }
            });

            ui.add_space(10.0);
            if rows.is_empty() {
                widgets::muted_label(ui, "No wallet UTXOs match the current coin-control view.");
                return;
            }

            egui::ScrollArea::horizontal()
                .id_source("coin_control_table_horizontal_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_min_width(940.0);
                    render_coin_control_table_header(ui);
                    ui.separator();
                    ui.add_space(4.0);

                    egui::ScrollArea::vertical()
                        .id_source("coin_control_rows_scroll")
                        .max_height(scroll_height)
                        .auto_shrink([false, false])
                        .show_rows(ui, 28.0, rows.len(), |ui, row_range| {
                            egui::Grid::new("coin_control_rows")
                                .num_columns(10)
                                .spacing([8.0, 7.0])
                                .start_row(row_range.start)
                                .striped(true)
                                .show(ui, |ui| {
                                    for row in &rows[row_range] {
                                        let mut selected = row.selected;
                                        let select_response = ui
                                            .add_enabled_ui(row.selectable, |ui| {
                                                ui.add_sized(
                                                    [24.0, 22.0],
                                                    egui::Checkbox::new(&mut selected, ""),
                                                )
                                            })
                                            .inner;
                                        if select_response.changed() {
                                            selection_changes.push((row.key.clone(), selected));
                                        }
                                        select_response.on_hover_text(&row.address);

                                        table_cell(
                                            ui,
                                            74.0,
                                            &app.format_amount(row.amount_atoms),
                                            None,
                                        );
                                        table_cell(ui, 56.0, &row.path_label, Some(&row.address));
                                        table_cell_mono(
                                            ui,
                                            136.0,
                                            &short_middle(&row.address, 8, 8),
                                            Some(&row.address),
                                        );
                                        table_cell(
                                            ui,
                                            88.0,
                                            &short_middle(&row.label, 10, 7),
                                            Some(&row.label),
                                        );
                                        table_cell(ui, 68.0, &row.coin_type, None);
                                        table_cell(ui, 42.0, &row.confirmations.to_string(), None);
                                        table_cell(ui, 72.0, &row.status, None);
                                        let privacy_label = if row.do_not_merge
                                            && row.privacy_status != "do-not-merge"
                                        {
                                            format!("{}/no-merge", row.privacy_status)
                                        } else {
                                            row.privacy_status.clone()
                                        };
                                        table_cell(
                                            ui,
                                            96.0,
                                            &short_middle(&privacy_label, 12, 5),
                                            Some(&privacy_label),
                                        );
                                        let freeze_label =
                                            if row.frozen { "Unfreeze" } else { "Freeze" };
                                        if ui
                                            .add_sized(
                                                [68.0, 24.0],
                                                egui::Button::new(freeze_label),
                                            )
                                            .clicked()
                                        {
                                            freeze_changes.push((row.key.clone(), !row.frozen));
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                });
        });

    for (key, selected) in selection_changes {
        app.set_coin_control_selected(&key, selected);
    }
    for (key, frozen) in freeze_changes {
        if let Err(err) = app.set_coin_control_frozen(&key, frozen) {
            app.last_error = Some(err.clone());
            app.send_status = err;
        }
    }
}

fn render_coin_control_table_header(ui: &mut egui::Ui) {
    egui::Grid::new("coin_control_rows_header")
        .num_columns(10)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            table_header_cell(ui, 24.0, "");
            table_header_cell(ui, 74.0, "Amount");
            table_header_cell(ui, 56.0, "Path");
            table_header_cell(ui, 136.0, "Address");
            table_header_cell(ui, 88.0, "Label");
            table_header_cell(ui, 68.0, "Type");
            table_header_cell(ui, 42.0, "Conf");
            table_header_cell(ui, 72.0, "Status");
            table_header_cell(ui, 96.0, "Privacy");
            table_header_cell(ui, 68.0, "Hold");
            ui.end_row();
        });
}

fn table_header_cell(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.add_sized(
        [width, 18.0],
        egui::Label::new(egui::RichText::new(text).strong().size(12.0)),
    );
}

fn table_cell(ui: &mut egui::Ui, width: f32, text: &str, hover: Option<&str>) {
    let response = ui.add_sized([width, 22.0], egui::Label::new(text));
    if let Some(hover) = hover {
        response.on_hover_text(hover);
    }
}

fn table_cell_mono(ui: &mut egui::Ui, width: f32, text: &str, hover: Option<&str>) {
    let response = ui.add_sized(
        [width, 22.0],
        egui::Label::new(egui::RichText::new(text).monospace()),
    );
    if let Some(hover) = hover {
        response.on_hover_text(hover);
    }
}

fn render_fee_panel(app: &DesktopApp, ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        widgets::muted_label(ui, "Total network fee");
        let fee_text = if app.send_fee.is_empty() {
            String::from("0 atoms")
        } else {
            app.send_fee.clone()
        };
        ui.label(
            egui::RichText::new(fee_text)
                .size(13.0)
                .strong()
                .color(widgets::accent()),
        );
    });
    widgets::muted_label(
        ui,
        "Lattice fees use serialized bytes; Hash fees use virtual bytes. More inputs and signer groups increase the fee; any optional priority tip is included.",
    );
}

fn render_send_actions(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    available_balance: u64,
    send_block_reason: Option<&str>,
    send_in_progress: bool,
) {
    if ui
        .add_sized(
            [178.0, 30.0],
            egui::Button::image_and_text(resources::send_icon(14.0), "Offline Transaction"),
        )
        .on_hover_text("Prepare, review, sign, or broadcast a portable PSAT file.")
        .clicked()
    {
        app.open_psat_window();
    }
    ui.add_space(7.0);
    let send_enabled = send_block_reason.is_none() && !send_in_progress;
    let compact = widgets::finite_available_width(ui, 760.0) < 760.0;
    let send_hover_reason = if send_in_progress {
        Some("A transaction is already being finalized")
    } else {
        send_block_reason
    };
    if compact {
        ui.vertical(|ui| {
            ui.horizontal_wrapped(|ui| {
                let send_response = ui
                    .add_enabled_ui(send_enabled, |ui| {
                        ui.add_sized(
                            [104.0, 28.0],
                            egui::Button::new(egui::RichText::new("Send").strong().color(egui::Color32::WHITE))
                                .fill(widgets::primary_button_bg()),
                        )
                    })
                    .inner;
                if send_response.clicked() {
                    if let Err(err) = app.begin_send_fee_confirmation() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if let Some(reason) = send_hover_reason {
                    send_response.on_hover_text(reason);
                }
                if ui
                    .add_sized(
                        [132.0, 28.0],
                        egui::Button::image_and_text(
                            resources::send_icon(13.0),
                            "Advanced Send",
                        ),
                    )
                    .on_hover_text(
                        "Open extra recipients, change outputs, coin control, and detailed fee review.",
                    )
                    .clicked()
                {
                    app.open_advanced_send();
                }
                if ui
                    .add_sized(
                        [104.0, 28.0],
                        egui::Button::image_and_text(resources::clear_icon(13.0), "Clear All"),
                    )
                    .clicked()
                {
                    clear_send_draft(app);
                }
                if ui
                    .add_sized(
                        [138.0, 28.0],
                        egui::Button::image_and_text(
                            resources::add_icon(14.0),
                            "Add to Address Book",
                        ),
                    )
                    .clicked()
                {
                    app.start_add_current_recipient_to_address_book();
                }
            });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(format!(
                    "Wallet total available: {}",
                    app.format_amount(available_balance)
                ))
                .size(13.0)
                .strong(),
            )
            .on_hover_text(
                "Total available wallet balance. A large spend may need several independent transactions because each transaction has size and input limits.",
            );
        });
        return;
    }

    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            let send_response = ui
                .add_enabled_ui(send_enabled, |ui| {
                    ui.add_sized(
                        [104.0, 28.0],
                        egui::Button::new(egui::RichText::new("Send").strong().color(egui::Color32::WHITE))
                            .fill(widgets::primary_button_bg()),
                    )
                })
                .inner;
            if send_response.clicked() {
                if let Err(err) = app.begin_send_fee_confirmation() {
                    app.last_error = Some(err.clone());
                    app.send_status = err;
                }
            }
            if let Some(reason) = send_hover_reason {
                send_response.on_hover_text(reason);
            }
            if ui
                .add_sized(
                    [132.0, 28.0],
                    egui::Button::image_and_text(resources::send_icon(13.0), "Advanced Send"),
                )
                .on_hover_text(
                    "Open extra recipients, change outputs, coin control, and detailed fee review.",
                )
                .clicked()
            {
                app.open_advanced_send();
            }
            if ui
                .add_sized(
                    [104.0, 28.0],
                    egui::Button::image_and_text(resources::clear_icon(13.0), "Clear All"),
                )
                .clicked()
            {
                clear_send_draft(app);
            }
            if ui
                .add_sized(
                    [138.0, 28.0],
                    egui::Button::image_and_text(
                        resources::add_icon(14.0),
                        "Add to Address Book",
                    ),
                )
                .clicked()
            {
                app.start_add_current_recipient_to_address_book();
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(format!(
                "Wallet total available: {}",
                app.format_amount(available_balance)
            ))
            .size(13.0)
            .strong(),
        )
        .on_hover_text(
            "Total available wallet balance. A large spend may need several independent transactions because each transaction has size and input limits.",
        );
    });
}

fn render_psat_window(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.psat_window_open {
        return;
    }
    let mut open = app.psat_window_open;
    egui::Window::new("Offline Transaction")
        .collapsible(false)
        .resizable(true)
        .default_size([620.0, 540.0])
        .min_size([440.0, 360.0])
        .constrain_to(ctx.screen_rect().shrink(8.0))
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Mode").strong());
                ui.label(if app.offline_mode() { "Offline signer" } else { "Online coordinator" });
                if app.psat_busy() {
                    ui.add(egui::Spinner::new().size(15.0));
                    if let Some(stage) = app.psat_job_stage() {
                        ui.label(stage);
                    }
                }
            });
            ui.add_space(8.0);
            widgets::panel_frame().show(ui, |ui| {
                if app.offline_mode() {
                    ui.label(egui::RichText::new("1. Import and review").strong());
                    widgets::muted_label(ui, "Open the unsigned PSAT from removable media. Confirm its network, transaction ID, outputs, amounts, and fee before signing.");
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("2. Sign and return").strong());
                    widgets::muted_label(ui, "Save a new signed PSAT to the removable drive. The original unsigned file remains unchanged.");
                } else {
                    ui.label(egui::RichText::new("1. Prepare unsigned file").strong());
                    widgets::muted_label(ui, "Complete the Send form, then export the exact transaction for offline review.");
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("2. Review and sign").strong());
                    widgets::muted_label(ui, "Offline signing is recommended. You may also sign with this wallet after accepting the network-enabled signing warning.");
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("3. Broadcast").strong());
                    widgets::muted_label(ui, "Import the returned signed file, or broadcast the file signed here.");
                }
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if !app.offline_mode()
                    && ui
                        .add_enabled(!app.psat_busy(), egui::Button::new("Export Unsigned PSAT"))
                        .clicked()
                {
                    if let Some(path) = FileDialog::new()
                        .add_filter("Atho PSAT", &["psat"])
                        .set_file_name("unsigned-transaction.psat")
                        .save_file()
                    {
                        let fee_rate = app.send_custom_fee_rate.trim().parse::<u64>().unwrap_or(0);
                        if let Err(err) = app.export_current_send_psat(path, fee_rate) {
                            app.last_error = Some(err.clone());
                            app.psat_status = err;
                        }
                    }
                }
                if ui
                    .add_enabled(!app.psat_busy(), egui::Button::new("Import PSAT"))
                    .clicked()
                {
                    if let Some(path) = FileDialog::new()
                        .add_filter("Atho PSAT", &["psat"])
                        .pick_file()
                    {
                        if let Err(err) = app.import_psat(path) {
                            app.last_error = Some(err.clone());
                            app.psat_status = err;
                        }
                    }
                }
                if ui
                    .add_enabled(!app.psat_busy(), egui::Button::new("Sign Reviewed PSAT"))
                    .clicked()
                {
                    match app.request_loaded_psat_signing() {
                        Ok(true) => choose_signed_psat_destination(app),
                        Ok(false) => {}
                        Err(err) => {
                            app.last_error = Some(err.clone());
                            app.psat_status = err;
                        }
                    }
                }
                if !app.offline_mode()
                    && ui
                        .add_enabled(!app.psat_busy(), egui::Button::new("Broadcast Signed PSAT"))
                        .clicked()
                {
                    if let Err(err) = app.broadcast_loaded_psat() {
                        app.last_error = Some(err.clone());
                        app.psat_status = err;
                    }
                }
                if !app.offline_mode()
                    && ui
                        .add_enabled(
                            !app.psat_busy(),
                            egui::Button::new("Export Hardware Request"),
                        )
                        .clicked()
                {
                    if let Some(path) = FileDialog::new()
                        .add_filter("Atho hardware request", &["ahwr"])
                        .set_file_name("transaction-signing-request.ahwr")
                        .save_file()
                    {
                        if let Err(err) = app.export_hardware_signing_request(path) {
                            app.last_error = Some(err.clone());
                            app.psat_status = err;
                        }
                    }
                }
                if !app.offline_mode()
                    && ui
                        .add_enabled(
                            !app.psat_busy(),
                            egui::Button::new("Import Hardware Response"),
                        )
                        .clicked()
                {
                    if let Some(path) = FileDialog::new()
                        .add_filter("Atho hardware response", &["ahws"])
                        .pick_file()
                    {
                        if let Err(err) = app.import_hardware_signing_response(path) {
                            app.last_error = Some(err.clone());
                            app.psat_status = err;
                        }
                    }
                }
            });
            ui.add_space(8.0);
            widgets::muted_label(ui, &app.psat_status);
            let path = app.psat_path_text();
            if !path.is_empty() {
                ui.label(egui::RichText::new(path).monospace().size(11.5));
            }
            ui.add_space(8.0);
            match app.psat_summary() {
                Ok(Some(summary)) => {
                    widgets::section_header(ui, "Transaction Review");
                    egui::Grid::new("psat_review_summary")
                        .num_columns(2)
                        .spacing([14.0, 5.0])
                        .show(ui, |ui| {
                            ui.label("Network"); ui.label(summary.network.id()); ui.end_row();
                            ui.label("Transaction ID"); ui.label(egui::RichText::new(hex::encode(summary.txid)).monospace().size(10.5)); ui.end_row();
                            ui.label("Inputs"); ui.label(summary.input_count.to_string()); ui.end_row();
                            ui.label("Verified prevouts"); ui.label(format!("{} of {}", summary.authenticated_input_count, summary.input_count)); ui.end_row();
                            ui.label("Fee"); ui.label(app.format_fee_amount(summary.fee_atoms)); ui.end_row();
                            ui.label("Signatures"); ui.label(format!("{} of {} inputs", summary.signed_input_count, summary.input_count)); ui.end_row();
                            ui.label("Ready"); ui.label(if summary.complete { "Fully signed" } else { "Needs signatures" }); ui.end_row();
                        });
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical()
                        .id_source("psat_outputs")
                        .max_height(170.0)
                        .show(ui, |ui| {
                            for (index, (address, amount)) in summary.output_addresses.iter().zip(&summary.output_amounts).enumerate() {
                                widgets::panel_frame().show(ui, |ui| {
                                    ui.label(egui::RichText::new(format!("Output {}", index + 1)).strong());
                                    ui.label(egui::RichText::new(address).monospace().size(11.0));
                                    if let Ok(check) = atho_core::address::address_typo_check(address) {
                                        ui.label(
                                            egui::RichText::new(format!("Address check: {check}"))
                                                .monospace()
                                                .strong(),
                                        );
                                    }
                                    ui.label(app.format_amount(*amount));
                                });
                                ui.add_space(4.0);
                            }
                        });
                }
                Ok(None) => {
                    widgets::muted_label(ui, "No PSAT loaded.");
                }
                Err(err) => {
                    ui.colored_label(widgets::error(), err);
                }
            }
        });
    app.psat_window_open = open;
    if !open {
        app.psat_online_sign_warning_open = false;
    }
}

fn choose_signed_psat_destination(app: &mut DesktopApp) {
    if let Some(path) = FileDialog::new()
        .add_filter("Atho PSAT", &["psat"])
        .set_file_name("signed-transaction.psat")
        .save_file()
    {
        if let Err(err) = app.sign_loaded_psat(path) {
            app.last_error = Some(err.clone());
            app.psat_status = err;
        }
    }
}

fn render_online_psat_sign_warning(app: &mut DesktopApp, ctx: &egui::Context) {
    if !app.psat_online_sign_warning_open {
        return;
    }
    let mut open = true;
    let mut proceed = false;
    let mut cancel = false;
    egui::Window::new("Sign While Online?")
        .id(egui::Id::new("online_psat_sign_warning"))
        .collapsible(false)
        .resizable(false)
        .default_width(480.0)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::warning_icon(20.0));
                ui.label(
                    egui::RichText::new("This computer is connected to the network")
                        .strong()
                        .color(widgets::warning()),
                );
            });
            ui.add_space(8.0);
            ui.label(
                "Atho recommends signing on an offline device so private keys are not exposed to a network-enabled operating system.",
            );
            ui.add_space(6.0);
            widgets::muted_label(
                ui,
                "Continue only if you trust this computer and have independently checked the network, transaction ID, every output address and amount, and the fee.",
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if ui.button("Sign on This Computer").clicked() {
                    proceed = true;
                }
            });
        });
    if proceed {
        app.psat_online_sign_warning_open = false;
        choose_signed_psat_destination(app);
    } else if cancel || !open {
        app.psat_online_sign_warning_open = false;
    }
}

fn clear_send_draft(app: &mut DesktopApp) {
    app.send_auto_profiles = true;
    app.pending_send_batch_plan = None;
    app.send_to.clear();
    app.send_uri_typo_check = None;
    app.send_uri_typo_check_address = None;
    app.send_typo_check_mismatch_confirmed = false;
    app.send_label.clear();
    app.send_amount.clear();
    app.send_recipient_rows.clear();
    app.send_fee.clear();
    app.send_fee_confirmation = None;
    app.send_final_confirmation = None;
    app.send_completion = None;
    app.send_include_fee_in_total = false;
    app.send_change_mode = SendChangeMode::WalletDefault;
    app.send_change_output_count = 1;
    app.send_custom_change_address.clear();
    app.coin_control_filter.clear();
    app.coin_control_label_filter = String::from("all");
    app.coin_control_label_editor.clear();
    app.coin_control_window_open = false;
    app.coin_control_window_warmup_frames = 0;
    app.set_coin_control_enabled(false);
    app.send_status = String::from("Enter a destination address and amount.");
}

fn render_fee_confirmation_dialog(app: &mut DesktopApp, ctx: &egui::Context) {
    if app.send_final_confirmation.is_some() {
        return;
    }
    let Some(confirm) = app.send_fee_confirmation.clone() else {
        return;
    };

    egui::Window::new("Confirm Transaction")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(560.0, 560.0))
        .max_size(dialog_max_size(ctx, 700.0, 760.0))
        .show(ctx, |ui| {
            let selected_rate = app
                .parse_custom_send_fee_rate()
                .unwrap_or(confirm.suggested_fee_rate_atoms_per_vbyte)
                .max(confirm.minimum_fee_rate_atoms_per_vbyte);
            let selected_fee_atoms = confirm
                .minimum_fee_atoms
                .max(selected_rate.saturating_mul(confirm.estimated_vsize_bytes.max(1) as u64));
            let final_wallet_debit = if confirm.include_fee_in_total {
                confirm.amount_atoms
            } else {
                confirm.amount_atoms.saturating_add(selected_fee_atoms)
            };

            widgets::section_header(ui, "1. Review payment and fee");
            widgets::muted_label(ui, "Nothing is broadcast at this step. Check the destination and wallet debit, then choose a fee.");
            ui.add_space(12.0);
            widgets::panel_frame().show(ui, |ui| {
                widgets::muted_label(
                    ui,
                    if confirm.recipient_count == 1 {
                        "Recipient address"
                    } else {
                        "Primary recipient address — all recipients appear in final review"
                    },
                );
                ui.add(egui::Label::new(
                    egui::RichText::new(&confirm.recipient_address).monospace(),
                ).wrap());
                if ui.small_button("Copy recipient address").clicked() {
                    DesktopApp::copy_text(ui, confirm.recipient_address.clone());
                }
                ui.add_space(8.0);
                render_review_address_list(ui, "Spending from", &confirm.source_addresses);
                ui.add_space(10.0);
                egui::Grid::new("send_fee_essentials")
                    .num_columns(2)
                    .spacing([16.0, 9.0])
                    .show(ui, |ui| {
                        widgets::muted_label(ui, "Amount sent");
                        ui.label(app.format_amount(confirm.amount_atoms));
                        ui.end_row();
                        widgets::muted_label(ui, "Selected total fee");
                        ui.label(app.format_fee_amount(selected_fee_atoms));
                        ui.end_row();
                        widgets::muted_label(ui, "Total wallet debit");
                        ui.label(egui::RichText::new(app.format_amount(final_wallet_debit)).strong().color(widgets::accent()));
                        ui.end_row();
                    });
            });
            ui.add_space(10.0);
            egui::CollapsingHeader::new("More fee and transaction details")
                .default_open(false)
                .show(ui, |ui| {
            egui::Grid::new("send_fee_confirmation_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    widgets::muted_label(ui, "Recipients");
                    let recipient_text = if confirm.recipient_count == 1 {
                        short_middle(&confirm.recipient_address, 18, 18)
                    } else {
                        format!(
                            "{} outputs, primary {}",
                            confirm.recipient_count,
                            short_middle(&confirm.recipient_address, 12, 12)
                        )
                    };
                    ui.label(egui::RichText::new(recipient_text).monospace())
                        .on_hover_text(&confirm.recipient_address);
                    ui.end_row();

                    widgets::muted_label(ui, "Total sent");
                    ui.label(app.format_amount(confirm.amount_atoms));
                    ui.end_row();

                    widgets::muted_label(ui, "Fee mode");
                    ui.label(if confirm.include_fee_in_total {
                        "Fee deducted from typed amount"
                    } else {
                        "Fee added on top"
                    });
                    ui.end_row();

                    widgets::muted_label(ui, "Estimated size");
                    ui.label(format!(
                        "{} serialized bytes / {} vbytes",
                        confirm.estimated_raw_size_bytes, confirm.estimated_vsize_bytes
                    ));
                    ui.end_row();

                    widgets::muted_label(ui, "Outputs");
                    ui.label(confirm.output_count.to_string());
                    ui.end_row();

                    widgets::muted_label(ui, "Change output");
                    ui.label(format!(
                        "{} ({})",
                        confirm.change_mode_label, confirm.change_output_count
                    ));
                    ui.end_row();

                    widgets::muted_label(ui, "Coin selection");
                    ui.label(&confirm.coin_selection_label);
                    ui.end_row();

                    widgets::muted_label(ui, "Network pressure");
                    ui.label(confirm.network_pressure.to_ascii_uppercase());
                    ui.end_row();

                    widgets::muted_label(ui, "Required fee floor");
                    ui.label(format!(
                        "{} (no extra tip required)",
                        app.format_fee_amount(confirm.minimum_fee_atoms)
                    ))
                    .on_hover_text(
                        "Consensus enforces at least 600 atoms, or 1 atom per raw Lattice byte / virtual Hash byte, before any extra tip.",
                    );
                    ui.end_row();

                    widgets::muted_label(ui, "Suggested total fee");
                    if confirm.suggested_fee_rate_atoms_per_vbyte == 0 {
                        ui.label(format!(
                            "{} (required floor only)",
                            app.format_fee_amount(confirm.suggested_fee_atoms)
                        ));
                    } else {
                        ui.label(format!(
                            "{} with {} atoms/vbyte extra tip",
                            app.format_fee_amount(confirm.suggested_fee_atoms),
                            confirm.suggested_fee_rate_atoms_per_vbyte
                        ));
                    }
                    ui.end_row();

                    widgets::muted_label(ui, "Selected total fee");
                    if selected_rate == 0 {
                        ui.label(format!(
                            "{} (required floor only)",
                            app.format_fee_amount(selected_fee_atoms)
                        ));
                    } else {
                        ui.label(format!(
                            "{} with {} atoms/vbyte extra tip",
                            app.format_fee_amount(selected_fee_atoms),
                            selected_rate
                        ));
                    }
                    ui.end_row();

                    widgets::muted_label(ui, "Final wallet debit");
                    ui.label(app.format_amount(final_wallet_debit));
                    ui.end_row();
                });
            });

            ui.add_space(10.0);
            render_transaction_warnings(ui, &confirm.warnings);
            ui.add_space(14.0);
            widgets::section_header(ui, "2. Choose fee priority");
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Priority target");
                egui::ComboBox::from_id_source("send_fee_priority")
                    .selected_text(fee_priority_label(&confirm, selected_rate))
                    .show_ui(ui, |ui| {
                        let options = [
                            &confirm.suggestions.minimum,
                            &confirm.suggestions.economy,
                            &confirm.suggestions.normal,
                            &confirm.suggestions.priority,
                            &confirm.suggestions.fast,
                        ];
                        for option in options {
                            let option_fee_atoms =
                                confirm.minimum_fee_atoms.max(option.total_fee_atoms);
                            let label = format!(
                                "{} - {} atoms/vbyte - {} - {}",
                                option.label,
                                option.fee_rate_atoms_per_vbyte,
                                app.format_fee_amount(option_fee_atoms),
                                option.estimated_target
                            );
                            if ui
                                .selectable_label(
                                    selected_rate == option.fee_rate_atoms_per_vbyte,
                                    label,
                                )
                                .clicked()
                            {
                                app.send_custom_fee_rate =
                                    option.fee_rate_atoms_per_vbyte.to_string();
                            }
                        }
                    });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Custom extra-tip atoms/vbyte");
                ui.add_sized(
                    [132.0, 26.0],
                    egui::TextEdit::singleline(&mut app.send_custom_fee_rate),
                );
            });
            ui.add_space(12.0);
            widgets::muted_label(ui, "Press Enter to continue · Esc cancels");
            let continue_with_keyboard = ui.input_mut(|input| {
                input.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
            });
            let cancel_with_keyboard = ui.input_mut(|input| {
                input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Refresh Fee").clicked() {
                    if let Err(err) = app.begin_send_fee_confirmation() {
                        app.last_error = Some(err.clone());
                        app.send_status = err;
                    }
                }
                if ui
                    .add(egui::Button::new(
                        egui::RichText::new("Continue to final review")
                            .strong()
                            .color(egui::Color32::WHITE),
                    ).fill(widgets::primary_button_bg()))
                    .clicked()
                    || continue_with_keyboard
                {
                    match app.parse_custom_send_fee_rate() {
                        Ok(rate) => {
                            if let Err(err) = app.prepare_final_send_confirmation(rate) {
                                app.last_error = Some(err.clone());
                                app.send_status = err;
                            }
                        }
                        Err(err) => {
                            app.last_error = Some(err.clone());
                            app.send_status = err;
                        }
                    }
                }
                if ui
                    .add(egui::Button::image_and_text(
                        resources::clear_icon(13.0),
                        "Cancel",
                    ))
                    .clicked()
                {
                    app.send_fee_confirmation = None;
                    app.send_status = String::from("Send cancelled.");
                }
            });
            if cancel_with_keyboard {
                app.send_fee_confirmation = None;
                app.send_status = String::from("Send cancelled.");
            }
        });
}

fn render_final_send_confirmation_dialog(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some(confirm) = app.send_final_confirmation.clone() else {
        return;
    };

    egui::Window::new("Final Send Confirmation")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(620.0, 520.0))
        .max_size(dialog_max_size(ctx, 760.0, 720.0))
        .show(ctx, |ui| {
            widgets::section_header(ui, "3. Final review before broadcast");
            widgets::muted_label(
                ui,
                "Verify each recipient and the total wallet debit. Broadcasting cannot be undone.",
            );
            ui.add_space(12.0);
            widgets::panel_frame().show(ui, |ui| {
                egui::Grid::new("send_final_summary_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        widgets::muted_label(ui, "Total sent");
                        ui.label(app.format_amount(confirm.total_sent_atoms));
                        ui.end_row();

                        widgets::muted_label(ui, "Total network fee");
                        if confirm.fee_rate_atoms_per_vbyte == 0 {
                            ui.label(format!(
                                "{} (required serialized-byte floor)",
                                app.format_fee_amount(confirm.fee_atoms)
                            ));
                        } else {
                            ui.label(format!(
                                "{} including {} atoms/vbyte extra tip",
                                app.format_fee_amount(confirm.fee_atoms),
                                confirm.fee_rate_atoms_per_vbyte
                            ));
                        }
                        ui.end_row();

                        widgets::muted_label(ui, "Wallet debit");
                        ui.label(
                            egui::RichText::new(
                                app.format_amount(confirm.final_wallet_debit_atoms),
                            )
                            .strong()
                            .color(widgets::accent()),
                        );
                        ui.end_row();

                        widgets::muted_label(ui, "Size / outputs");
                        ui.label(format!(
                            "{} serialized bytes / {} vbytes / {} outputs",
                            confirm.estimated_raw_size_bytes,
                            confirm.estimated_vsize_bytes,
                            confirm.output_count
                        ));
                        ui.end_row();

                        widgets::muted_label(ui, "Transactions");
                        ui.label(confirm.transaction_count.to_string());
                        ui.end_row();

                        widgets::muted_label(ui, "Change");
                        ui.label(format!(
                            "{} ({})",
                            confirm.change_mode_label, confirm.change_output_count
                        ));
                        ui.end_row();

                        for (index, destination) in confirm.change_destinations.iter().enumerate() {
                            let label = if confirm.change_destinations.len() == 1 {
                                "Change destination".to_string()
                            } else {
                                format!("Change destination {}", index + 1)
                            };
                            widgets::muted_label(ui, &label);
                            ui.vertical(|ui| {
                                ui.label(egui::RichText::new(&destination.address).monospace())
                                    .on_hover_text(&destination.address);
                                if ui.small_button("Copy").clicked() {
                                    DesktopApp::copy_text(ui, destination.address.clone());
                                }
                                ui.label(
                                    egui::RichText::new(&destination.typo_check)
                                        .monospace()
                                        .strong(),
                                );
                            });
                            ui.end_row();
                        }

                        widgets::muted_label(ui, "Coin selection");
                        ui.label(&confirm.coin_selection_label);
                        ui.end_row();
                    });
            });

            ui.add_space(10.0);
            render_transaction_warnings(ui, &confirm.warnings);
            ui.add_space(14.0);
            let source_addresses = confirm
                .source_addresses
                .iter()
                .map(|source| source.address.clone())
                .collect::<Vec<_>>();
            render_review_address_list(ui, "Spending from", &source_addresses);
            ui.add_space(14.0);
            widgets::section_header(ui, "Recipients — verify addresses and amounts");
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .max_height(210.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (index, recipient) in confirm.recipients.iter().enumerate() {
                        if index > 0 {
                            ui.separator();
                            ui.add_space(6.0);
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(format!("Recipient {}", index + 1));
                            ui.label(
                                egui::RichText::new(app.format_amount(recipient.amount_atoms))
                                    .strong()
                                    .color(widgets::accent()),
                            );
                        });
                        ui.add(
                            egui::Label::new(egui::RichText::new(&recipient.address).monospace())
                                .wrap(),
                        );
                        if ui.small_button("Copy recipient").clicked() {
                            DesktopApp::copy_text(ui, recipient.address.clone());
                        }
                        ui.horizontal_wrapped(|ui| {
                            widgets::muted_label(ui, "Address check");
                            ui.label(
                                egui::RichText::new(&recipient.typo_check)
                                    .monospace()
                                    .strong(),
                            );
                        });
                        ui.add_space(6.0);
                    }
                });

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::warning_icon(16.0));
                ui.colored_label(
                    widgets::warning(),
                    "Transactions cannot be cancelled once broadcast.",
                );
            });

            ui.add_space(12.0);
            widgets::muted_label(ui, "Press Enter to broadcast · Esc returns to fee review");
            let broadcast_with_keyboard =
                ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            let back_with_keyboard =
                ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new(if confirm.transaction_count > 1 {
                                "Broadcast transactions"
                            } else {
                                "Broadcast transaction"
                            })
                            .strong()
                            .color(egui::Color32::WHITE),
                        )
                        .fill(widgets::primary_button_bg()),
                    )
                    .clicked()
                    || broadcast_with_keyboard
                {
                    start_confirmed_send(app, confirm.fee_rate_atoms_per_vbyte);
                }
                if ui.button("Back to fee").clicked() {
                    app.send_final_confirmation = None;
                    app.send_status = String::from("Review the fee choice before broadcasting.");
                }
                if ui
                    .add(egui::Button::image_and_text(
                        resources::clear_icon(13.0),
                        "Cancel",
                    ))
                    .clicked()
                {
                    app.send_final_confirmation = None;
                    app.send_fee_confirmation = None;
                    app.send_status = String::from("Send cancelled.");
                }
            });
            if back_with_keyboard {
                app.send_final_confirmation = None;
                app.send_status = String::from("Review the fee choice before broadcasting.");
            }
        });
}

fn render_review_address_list(ui: &mut egui::Ui, title: &str, addresses: &[String]) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(title).strong());
        if addresses.len() > 1 && ui.small_button("Copy all").clicked() {
            DesktopApp::copy_text(ui, addresses.join("\n"));
        }
    });
    if addresses.is_empty() {
        widgets::muted_label(ui, "Source address preview is unavailable.");
        return;
    }
    for address in addresses {
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::Label::new(egui::RichText::new(address).monospace()).wrap());
            if ui.small_button("Copy").clicked() {
                DesktopApp::copy_text(ui, address.clone());
            }
        });
    }
}

fn render_send_completion_dialog(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some(completion) = app.send_completion.clone() else {
        return;
    };

    let mut open = true;
    let mut dismiss = false;
    egui::Window::new("Transaction Submitted")
        .collapsible(false)
        .resizable(true)
        .vscroll(true)
        .default_size(egui::vec2(620.0, 360.0))
        .max_size(dialog_max_size(ctx, 720.0, 560.0))
        .open(&mut open)
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(widgets::accent_soft())
                .stroke(egui::Stroke::new(1.0, widgets::accent()))
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("Accepted by the local node")
                            .size(18.0)
                            .strong()
                            .color(widgets::accent()),
                    );
                    widgets::muted_label(
                        ui,
                        "The transaction is awaiting relay and confirmation. Its ID is ready to track in Transactions.",
                    );
                });
            ui.add_space(12.0);
            let batch = completion.txid_hexes.len() > 1;
            ui.label(
                egui::RichText::new(if batch {
                    "Transaction IDs"
                } else {
                    "Transaction ID"
                })
                .strong(),
            );
            let mut txid = completion.txid_hexes.join("\n");
            let txid_response = ui.add(
                egui::TextEdit::multiline(&mut txid)
                    .desired_rows(completion.txid_hexes.len().clamp(2, 8))
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace)
                    .interactive(false),
            );
            txid_response.on_hover_text("Select the transaction ID or use Copy transaction ID.");
            ui.add_space(10.0);
            egui::Grid::new("send_completion_details")
                .num_columns(2)
                .spacing([14.0, 7.0])
                .show(ui, |ui| {
                    widgets::muted_label(ui, "Total network fee");
                    ui.label(app.format_fee_amount(completion.fee_atoms));
                    ui.end_row();
                });
            ui.add_space(14.0);
            let close_with_keyboard = ui.input_mut(|input| {
                input.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
                    || input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(egui::Button::image_and_text(
                        resources::copy_icon(14.0),
                        if batch {
                            "Copy transaction IDs"
                        } else {
                            "Copy transaction ID"
                        },
                    ))
                    .clicked()
                {
                    DesktopApp::copy_text(ui, completion.txid_hexes.join("\n"));
                }
                if ui.button("View Transactions").clicked() {
                    app.active_tab = crate::app::NavTab::Transactions;
                    app.advanced_send_window_open = false;
                    dismiss = true;
                }
                if ui.button("Send Another").clicked() {
                    app.send_status = String::from("Enter a destination address and amount.");
                    dismiss = true;
                }
                if ui.button("Close").clicked() {
                    dismiss = true;
                }
            });
            dismiss |= close_with_keyboard;
        });

    if dismiss || !open {
        app.send_completion = None;
    }
}

fn fee_priority_label(confirm: &crate::app::SendFeeConfirmation, selected_rate: u64) -> String {
    for option in [
        &confirm.suggestions.minimum,
        &confirm.suggestions.economy,
        &confirm.suggestions.normal,
        &confirm.suggestions.priority,
        &confirm.suggestions.fast,
    ] {
        if option.fee_rate_atoms_per_vbyte == selected_rate {
            return option.label.clone();
        }
    }
    String::from("Custom")
}

fn start_confirmed_send(app: &mut DesktopApp, fee_rate_atoms_per_vbyte: u64) {
    let result = app.submit_send_transaction_with_fee_rate(fee_rate_atoms_per_vbyte);
    app.send_fee_confirmation = None;
    app.send_final_confirmation = None;
    if let Err(err) = result {
        app.last_error = Some(err.clone());
        app.send_status = err;
    }
}

fn render_transaction_warnings(ui: &mut egui::Ui, warnings: &[String]) {
    if warnings.is_empty() {
        widgets::muted_label(ui, "Transaction warnings: none.");
        return;
    }
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(8.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(resources::warning_icon(16.0));
                ui.colored_label(widgets::warning(), "Transaction warnings");
            });
            for warning in warnings {
                ui.label(egui::RichText::new(warning).size(12.0));
            }
        });
}

fn short_middle(value: &str, prefix: usize, suffix: usize) -> String {
    let char_count = value.chars().count();
    if char_count <= prefix + suffix + 3 {
        return value.to_string();
    }
    let start = value.chars().take(prefix).collect::<String>();
    let end = value
        .chars()
        .skip(char_count.saturating_sub(suffix))
        .collect::<String>();
    format!("{start}...{end}")
}

fn render_recipient_address_book_panel(app: &mut DesktopApp, ui: &mut egui::Ui) {
    widgets::panel_frame()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(widgets::finite_available_width(ui, 900.0));
            ui.horizontal_wrapped(|ui| {
                widgets::section_header(ui, "Recipient Address Book");
                ui.add_space(8.0);
                ui.add_sized(
                    [220.0, 28.0],
                    egui::TextEdit::singleline(&mut app.recipient_address_book_filter)
                        .hint_text("Search label or address"),
                );
                if ui.button("Save Current Recipient").clicked() {
                    app.start_add_current_recipient_to_address_book();
                }
                if ui.button("Close").clicked() {
                    app.recipient_address_book_open = false;
                    app.recipient_address_editor_open = false;
                }
            });
            ui.add_space(8.0);

            if app.recipient_address_editor_open {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Label");
                    ui.add_sized(
                        [200.0, 28.0],
                        egui::TextEdit::singleline(&mut app.recipient_address_editor_label)
                            .hint_text("Recipient label"),
                    );
                    ui.label("Address");
                    ui.add_sized(
                        [360.0, 28.0],
                        egui::TextEdit::singleline(&mut app.recipient_address_editor_address)
                            .hint_text("Recipient address"),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label("Notes");
                    let notes_width = widgets::finite_available_width(ui, 640.0).clamp(220.0, 640.0);
                    ui.add_sized(
                        [notes_width, 28.0],
                        egui::TextEdit::singleline(&mut app.recipient_address_editor_notes)
                            .hint_text("Optional notes"),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        if let Err(err) = app.save_recipient_address_book_entry() {
                            app.last_error = Some(err.clone());
                            app.send_status = err;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        app.recipient_address_editor_open = false;
                        app.recipient_address_editor_id = None;
                        app.recipient_address_editor_label.clear();
                        app.recipient_address_editor_address.clear();
                        app.recipient_address_editor_notes.clear();
                    }
                });
                ui.add_space(10.0);
            }

            let filter = app
                .recipient_address_book_filter
                .trim()
                .to_ascii_lowercase();
            let mut filtered_entries = app
                .recipient_address_book
                .iter()
                .filter(|entry| {
                    filter.is_empty()
                        || entry.label.to_ascii_lowercase().contains(&filter)
                        || entry.address.to_ascii_lowercase().contains(&filter)
                })
                .cloned()
                .collect::<Vec<_>>();
            filtered_entries.sort_by(|left, right| {
                right
                    .last_used_at_unix
                    .cmp(&left.last_used_at_unix)
                    .then(
                        left.label
                            .to_ascii_lowercase()
                            .cmp(&right.label.to_ascii_lowercase()),
                    )
                    .then(left.address.cmp(&right.address))
            });

            if filtered_entries.is_empty() {
                widgets::muted_label(
                    ui,
                    "No saved recipients yet. Save a destination here for one-click reuse.",
                );
                return;
            }

            let mut select_id = None::<String>;
            let mut edit_id = None::<String>;
            let mut delete_id = None::<String>;

            egui::ScrollArea::vertical()
                .max_height(180.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for entry in &filtered_entries {
                        widgets::panel_frame()
                            .inner_margin(egui::Margin::same(8.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new(&entry.label).size(13.0).strong(),
                                        );
                                        widgets::muted_label(ui, &entry.address);
                                        match atho_core::address::address_typo_check(&entry.address)
                                        {
                                            Ok(check)
                                                if entry.typo_check.is_empty()
                                                    || entry.typo_check == check =>
                                            {
                                                widgets::muted_label(
                                                    ui,
                                                    &format!("Address check {check}"),
                                                )
                                            }
                                            Ok(check) => ui.colored_label(
                                                widgets::warning(),
                                                format!(
                                                    "WARNING: saved check {} does not match computed {check}",
                                                    entry.typo_check
                                                ),
                                            ),
                                            Err(_) => ui.colored_label(
                                                widgets::warning(),
                                                "Saved address is no longer valid",
                                            ),
                                        };
                                        if !entry.notes.trim().is_empty() {
                                            widgets::muted_label(ui, &entry.notes);
                                        }
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.button("Delete").clicked() {
                                                delete_id = Some(entry.id.clone());
                                            }
                                            if ui.button("Edit").clicked() {
                                                edit_id = Some(entry.id.clone());
                                            }
                                            if ui.button("Use").clicked() {
                                                select_id = Some(entry.id.clone());
                                            }
                                        },
                                    );
                                });
                            });
                        ui.add_space(4.0);
                    }
                });

            if let Some(id) = select_id {
                if let Err(err) = app.select_recipient_address_book_entry(&id) {
                    app.last_error = Some(err.clone());
                    app.send_status = err;
                }
            }
            if let Some(id) = edit_id {
                app.edit_recipient_address_book_entry(&id);
            }
            if let Some(id) = delete_id {
                if let Err(err) = app.delete_recipient_address_book_entry(&id) {
                    app.last_error = Some(err.clone());
                    app.send_status = err;
                }
            }
        });
}

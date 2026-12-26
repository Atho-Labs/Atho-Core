// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Wallet creation, import, and recovery dialogs.
use crate::app::{mnemonic_ui, widgets, DesktopApp, LaunchPage, MnemonicWalletPreparationRequest};
use atho_wallet::mnemonic::MnemonicPhrase;
use atho_wallet::wallet::WalletProfile;
use eframe::egui;
use rfd::FileDialog;
use zeroize::Zeroize;

pub(crate) fn render_create(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let previous_scope = app.create_form.profile_scope();
    let mut create_clicked = false;
    let mut cancel_clicked = false;
    let mut wallet_folder_browse_clicked = false;

    widgets::dialog_frame().show(ui, |ui| {
        let card_width = widgets::clamped_available_width(ui, 320.0, 700.0, 520.0);
        ui.set_width(card_width);
        ui.set_max_width(card_width);
        ui.label(egui::RichText::new("Create Wallet").size(22.0).strong());
        ui.add_space(6.0);
        widgets::muted_label(
            ui,
            "Create a new Atho HD wallet. Desktop wallet files require encryption.",
        );
        ui.add_space(12.0);

        ui.label(egui::RichText::new(if app.create_form.advanced_profile_selection {
            "Single-profile wallet"
        } else { "Both profiles. One recovery phrase." }).strong());
        widgets::muted_label(
            ui,
            "Simple setup creates Lattice (Falcon-512) and Hash (SLH-DSA-SHAKE-128s) profiles with one recovery phrase and separate addresses. Prefer just one? Use Advanced below.",
        );
        ui.add_space(8.0);
        ui.checkbox(
            &mut app.create_form.advanced_profile_selection,
            "Advanced: create a single-profile wallet",
        );
        if app.create_form.advanced_profile_selection {
            form_label(ui, "Create only this profile");
            ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut app.create_form.profile,
                WalletProfile::StandardFalcon512,
                "Lattice (Falcon-512)",
            );
            ui.selectable_value(
                &mut app.create_form.profile,
                WalletProfile::HashSlhDsaShake128s,
                "Hash (SLH-DSA-SHAKE-128s)",
            );
            });
            widgets::muted_label(
                ui,
                "Only the selected profile is enabled in this wallet. Record Lattice or Hash with your recovery backup, and choose Single profile on recovery. Both algorithms are post-quantum options with different transaction sizes, fees, and signing costs.",
            );
        } else {
            widgets::muted_label(
                ui,
                "Simple setup: both profiles are included; Lattice opens first. No separate recovery phrase or second wallet is needed.",
            );
        }
        widgets::muted_label(ui, "Keep your wallet mode and any seed passphrase with your recovery instructions. The words do not encode the mode; single-profile mode is a wallet restriction, not a cryptographic limit on what a recovery phrase can derive.");
        app.create_form.invalidate_backup_for_scope_change(previous_scope);
        ui.add_space(12.0);

        form_label(ui, "Wallet name");
        widgets::text_input(ui, &mut app.create_form.wallet_name, "Wallet 1");
        ui.add_space(10.0);
        form_label(ui, "Wallet location");
        render_browse_row(
            ui,
            &mut app.create_form.wallet_path,
            "Choose wallet folder",
            &mut wallet_folder_browse_clicked,
        );
        widgets::muted_label(
            ui,
            "Each wallet is stored in its own folder and uses a local .datafile inside it.",
        );
        ui.add_space(10.0);
        app.create_form.encrypt_wallet = true;
        ui.add_enabled(
            false,
            egui::Checkbox::new(
                &mut app.create_form.encrypt_wallet,
                "Encrypt wallet with passphrase",
            ),
        );
        widgets::muted_label(ui, "Required by the Atho desktop wallet.");
        if app.create_form.encrypt_wallet {
            ui.add_space(8.0);
            form_label(ui, "Wallet passphrase");
            let password_width = widgets::finite_widget_width(ui, 520.0, 180.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.create_form.wallet_password)
                    .desired_width(password_width)
                    .password(!app.create_form.show_passwords),
            );
            ui.add_space(8.0);
            form_label(ui, "Confirm passphrase");
            let confirm_width = widgets::finite_widget_width(ui, 520.0, 180.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.create_form.wallet_password_confirm)
                    .desired_width(confirm_width)
                    .password(!app.create_form.show_passwords),
            );
        } else {
            app.create_form.wallet_password.zeroize();
            app.create_form.wallet_password_confirm.zeroize();
        }
        ui.add_space(8.0);
        form_label(ui, "Seed passphrase (optional)");
        let seed_width = widgets::finite_widget_width(ui, 520.0, 180.0);
        let seed_passphrase_response = ui.add(
            egui::TextEdit::singleline(&mut app.create_form.mnemonic_passphrase)
                .desired_width(seed_width)
                .password(!app.create_form.show_passwords),
        );
        if seed_passphrase_response.changed() {
            app.create_form.acknowledged_backup = false;
        }
        ui.checkbox(&mut app.create_form.show_passwords, "Show passphrases");
        ui.add_space(14.0);

        let mut selected_word_count = app.create_form.mnemonic_word_count;
        if let Some(changed_to) =
            mnemonic_ui::render_word_count_picker(ui, &mut selected_word_count)
        {
            app.create_form.set_mnemonic_word_count(changed_to);
            if let Err(err) = app.generate_create_mnemonic() {
                app.last_error = Some(err);
            }
        }
        ui.add_space(8.0);

        let create_mnemonic_sentence =
            mnemonic_ui::mnemonic_sentence_from_words(&app.create_form.mnemonic_words).ok();
        if create_mnemonic_sentence.is_some() {
            ui.colored_label(
                widgets::accent(),
                "Write this recovery phrase down now. It is shown once.",
            );
            ui.add_space(8.0);
            mnemonic_ui::render_word_grid(
                ui,
                &mut app.create_form.mnemonic_words,
                false,
                "create_mnemonic_grid",
                false,
            );
            ui.horizontal(|ui| {
                if ui.button("Copy phrase").clicked() {
                    DesktopApp::copy_text(ui, create_mnemonic_sentence.clone().unwrap_or_default());
                }
                ui.checkbox(
                    &mut app.create_form.acknowledged_backup,
                    "I have backed up the phrase, wallet mode, and seed passphrase (if used)",
                );
            });
        }

        ui.add_space(18.0);
        ui.horizontal_wrapped(|ui| {
            let wallet_password_ready = !app.create_form.wallet_password.is_empty()
                && app.create_form.wallet_password == app.create_form.wallet_password_confirm;
            let ready = create_mnemonic_sentence.is_some()
                && app.create_form.acknowledged_backup
                && wallet_password_ready;
            if ui.add_enabled(ready, egui::Button::new("Create")).clicked() {
                create_clicked = true;
            }
            if ui.button("Back").clicked() {
                cancel_clicked = true;
            }
        });
    });

    if wallet_folder_browse_clicked {
        if let Some(path) = pick_wallet_folder() {
            app.create_form.wallet_path = path;
        }
    }

    if create_clicked {
        if app.wallet_preparation_job.is_some() {
            app.last_error = Some(String::from("wallet preparation already in progress"));
            return;
        }

        if app.create_form.wallet_name.trim().is_empty() {
            app.last_error = Some(String::from("Enter a wallet name"));
            return;
        }

        if !app.create_form.encrypt_wallet || app.create_form.wallet_password.is_empty() {
            app.last_error = Some(String::from(
                "A non-empty wallet passphrase is required by the desktop wallet",
            ));
            return;
        }

        if app.create_form.encrypt_wallet
            && app.create_form.wallet_password != app.create_form.wallet_password_confirm
        {
            app.last_error = Some(String::from("wallet passwords do not match"));
            return;
        }

        let mnemonic_sentence =
            match mnemonic_ui::mnemonic_sentence_from_words(&app.create_form.mnemonic_words) {
                Ok(sentence) => sentence,
                Err(err) => {
                    app.last_error = Some(err);
                    return;
                }
            };

        if let Err(err) = MnemonicPhrase::parse(&mnemonic_sentence) {
            app.last_error = Some(err.to_string());
            return;
        }

        let wallet_password = app.create_form.wallet_password.clone();
        app.start_wallet_from_mnemonic_preparation(MnemonicWalletPreparationRequest {
            profile: app.create_form.starting_profile(),
            single_profile: app.create_form.advanced_profile_selection,
            mnemonic_text: mnemonic_sentence,
            mnemonic_passphrase: app.create_form.mnemonic_passphrase.clone(),
            wallet_path: app.create_form.wallet_path.clone(),
            wallet_password,
            wallet_name: app.create_form.wallet_name.trim().to_owned(),
            wallet_word_count: app.create_form.mnemonic_word_count,
            stage: "Preparing wallet",
        });
        app.create_form.wallet_password.zeroize();
        app.create_form.wallet_password_confirm.zeroize();
    }

    if cancel_clicked {
        app.create_form.reset_phrase();
        app.launch_page = LaunchPage::Welcome;
    }
}

pub(crate) fn render_import(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let mut import_clicked = false;
    let mut cancel_clicked = false;
    let mut wallet_folder_browse_clicked = false;

    widgets::dialog_frame().show(ui, |ui| {
        let card_width = widgets::clamped_available_width(ui, 320.0, 700.0, 520.0);
        ui.set_width(card_width);
        ui.set_max_width(card_width);
        ui.label(egui::RichText::new("Import Wallet").size(22.0).strong());
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            "Restore an Atho HD wallet from an existing recovery phrase.",
        );
        ui.add_space(16.0);

        form_label(ui, "How was this wallet created?");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut app.import_form.single_profile, false, "Both profiles (simple setup)");
            ui.selectable_value(&mut app.import_form.single_profile, true, "Single profile (advanced setup)");
        });
        if app.import_form.single_profile {
            form_label(ui, "Restore the profile recorded in your backup");
            ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut app.import_form.profile,
                WalletProfile::StandardFalcon512,
                "Lattice (Falcon-512)",
            );
            ui.selectable_value(
                &mut app.import_form.profile,
                WalletProfile::HashSlhDsaShake128s,
                "Hash (SLH-DSA-SHAKE-128s)",
            );
            });
        }
        widgets::muted_label(
            ui,
            if app.import_form.single_profile {
                "Restore only the selected profile. Choosing the wrong profile can show an empty wallet; it does not move or delete funds. If you are unsure, choose Both profiles and check both address pools."
            } else {
                "Restore both profiles from one phrase, including wallets created with the earlier starting-profile selector. Lattice opens first; check Hash in Send or Receive too. This is the safest recovery choice if you are unsure of the original mode."
            },
        );
        widgets::muted_label(ui, "Use the exact original seed passphrase, if any. A different seed passphrase produces different valid addresses with no password error. Your wallet-encryption password is separate. An empty balance alone does not prove recovery is complete; check the network, sync status, both relevant branches, and address scan coverage.");
        ui.add_space(12.0);

        form_label(ui, "Wallet name");
        widgets::text_input(ui, &mut app.import_form.wallet_name, "Wallet 1");
        ui.add_space(8.0);
        form_label(ui, "Wallet location");
        render_browse_row(
            ui,
            &mut app.import_form.wallet_path,
            "Choose wallet folder",
            &mut wallet_folder_browse_clicked,
        );
        ui.add_space(8.0);
        form_label(ui, "Mnemonic phrase");
        let mut selected_word_count = app.import_form.mnemonic_word_count;
        if let Some(changed_to) =
            mnemonic_ui::render_word_count_picker(ui, &mut selected_word_count)
        {
            app.import_form.set_mnemonic_word_count(changed_to);
        }
        ui.add_space(8.0);
        mnemonic_ui::render_word_grid(
            ui,
            &mut app.import_form.mnemonic_words,
            true,
            "import_mnemonic_grid",
            true,
        );
        ui.add_space(8.0);
        form_label(ui, "Seed passphrase (optional)");
        let seed_width = widgets::finite_widget_width(ui, 520.0, 180.0);
        ui.add(egui::TextEdit::singleline(&mut app.import_form.mnemonic_passphrase)
            .desired_width(seed_width).password(!app.import_form.show_passwords));
        ui.add_space(8.0);
        app.import_form.encrypt_wallet = true;
        ui.add_enabled(
            false,
            egui::Checkbox::new(
                &mut app.import_form.encrypt_wallet,
                "Encrypt wallet with passphrase",
            ),
        );
        widgets::muted_label(ui, "Required by the Atho desktop wallet.");
        if app.import_form.encrypt_wallet {
            ui.add_space(8.0);
            form_label(ui, "Wallet passphrase");
            let password_width = widgets::finite_widget_width(ui, 520.0, 180.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.import_form.wallet_password)
                    .desired_width(password_width)
                    .password(!app.import_form.show_passwords),
            );
            ui.add_space(8.0);
            form_label(ui, "Confirm passphrase");
            let confirm_width = widgets::finite_widget_width(ui, 520.0, 180.0);
            ui.add(
                egui::TextEdit::singleline(&mut app.import_form.wallet_password_confirm)
                    .desired_width(confirm_width)
                    .password(!app.import_form.show_passwords),
            );
        } else {
            app.import_form.wallet_password.zeroize();
            app.import_form.wallet_password_confirm.zeroize();
        }
        ui.checkbox(&mut app.import_form.show_passwords, "Show passphrases");
        ui.add_space(18.0);
        ui.horizontal_wrapped(|ui| {
            let import_mnemonic_ready =
                mnemonic_ui::mnemonic_sentence_from_words(&app.import_form.mnemonic_words).is_ok();
            let wallet_password_ready = !app.import_form.wallet_password.is_empty()
                && app.import_form.wallet_password == app.import_form.wallet_password_confirm;
            let ready = wallet_password_ready && import_mnemonic_ready;
            if ui.add_enabled(ready, egui::Button::new("Import")).clicked() {
                import_clicked = true;
            }
            if ui.button("Back").clicked() {
                cancel_clicked = true;
            }
        });
    });

    if wallet_folder_browse_clicked {
        if let Some(path) = pick_wallet_folder() {
            app.import_form.wallet_path = path;
        }
    }

    if import_clicked {
        if app.wallet_preparation_job.is_some() {
            app.last_error = Some(String::from("wallet preparation already in progress"));
            return;
        }

        if app.import_form.wallet_name.trim().is_empty() {
            app.last_error = Some(String::from("Enter a wallet name"));
            return;
        }

        if !app.import_form.encrypt_wallet || app.import_form.wallet_password.is_empty() {
            app.last_error = Some(String::from(
                "A non-empty wallet passphrase is required by the desktop wallet",
            ));
            return;
        }

        if app.import_form.encrypt_wallet
            && app.import_form.wallet_password != app.import_form.wallet_password_confirm
        {
            app.last_error = Some(String::from("wallet passwords do not match"));
            return;
        }
        let mnemonic_sentence =
            match mnemonic_ui::mnemonic_sentence_from_words(&app.import_form.mnemonic_words) {
                Ok(sentence) => sentence,
                Err(err) => {
                    app.last_error = Some(err);
                    return;
                }
            };
        let mnemonic = match MnemonicPhrase::parse(&mnemonic_sentence) {
            Ok(mnemonic) => mnemonic,
            Err(err) => {
                app.last_error = Some(err.to_string());
                return;
            }
        };
        let wallet_password = app.import_form.wallet_password.clone();
        app.start_wallet_from_mnemonic_preparation(MnemonicWalletPreparationRequest {
            profile: app.import_form.starting_profile(),
            single_profile: app.import_form.single_profile,
            mnemonic_text: mnemonic.as_sentence(),
            mnemonic_passphrase: app.import_form.mnemonic_passphrase.clone(),
            wallet_path: app.import_form.wallet_path.clone(),
            wallet_password,
            wallet_name: app.import_form.wallet_name.trim().to_owned(),
            wallet_word_count: app.import_form.mnemonic_word_count,
            stage: "Preparing wallet",
        });
        app.import_form.wallet_password.zeroize();
        app.import_form.wallet_password_confirm.zeroize();
    }

    if cancel_clicked {
        app.launch_page = LaunchPage::Welcome;
    }
}

pub(crate) fn render_open(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let mut open_clicked = false;
    let mut cancel_clicked = false;
    let mut wallet_folder_browse_clicked = false;

    widgets::dialog_frame().show(ui, |ui| {
        let card_width = widgets::clamped_available_width(ui, 320.0, 580.0, 460.0);
        ui.set_width(card_width);
        ui.set_max_width(card_width);
        ui.label(egui::RichText::new("Open Wallet").size(22.0).strong());
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            "Enter wallet passphrase if encrypted. Leave blank otherwise.",
        );
        ui.add_space(16.0);

        form_label(ui, "Wallet folder");
        render_browse_row(
            ui,
            &mut app.open_form.wallet_path,
            "Choose wallet folder",
            &mut wallet_folder_browse_clicked,
        );
        widgets::muted_label(
            ui,
            "Select the wallet folder. The wallet datafile inside it is opened automatically.",
        );
        ui.add_space(8.0);
        form_label(ui, "Wallet password");
        let password_width = widgets::finite_widget_width(ui, 460.0, 180.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.open_form.wallet_password)
                .desired_width(password_width)
                .password(!app.open_form.show_password),
        );
        ui.checkbox(&mut app.open_form.show_password, "Show passphrase");
        ui.add_space(18.0);

        ui.horizontal_wrapped(|ui| {
            if ui.button("Open").clicked() {
                open_clicked = true;
            }
            if ui.button("Back").clicked() {
                cancel_clicked = true;
            }
        });
    });

    if wallet_folder_browse_clicked {
        if let Some(path) = pick_wallet_folder() {
            app.open_form.wallet_path = path;
        }
    }

    if open_clicked {
        if app.wallet_preparation_job.is_some() {
            app.last_error = Some(String::from("wallet preparation already in progress"));
            return;
        }
        app.start_open_wallet_preparation(
            app.open_form.wallet_path.clone(),
            app.open_form.wallet_password.clone(),
        );
        app.open_form.wallet_password.zeroize();
    }

    if cancel_clicked {
        app.launch_page = LaunchPage::Welcome;
    }
}

pub(crate) fn render_import_file(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let mut import_clicked = false;
    let mut cancel_clicked = false;
    let mut browse_clicked = false;

    widgets::dialog_frame().show(ui, |ui| {
        let card_width = widgets::clamped_available_width(ui, 320.0, 620.0, 500.0);
        ui.set_width(card_width);
        ui.set_max_width(card_width);
        ui.label(
            egui::RichText::new("Restore Encrypted Wallet File")
                .size(22.0)
                .strong(),
        );
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            "Choose an encrypted Atho wallet backup. Atho authenticates it and installs a protected local copy.",
        );
        ui.add_space(16.0);

        form_label(ui, "Encrypted wallet file");
        render_browse_row(
            ui,
            &mut app.import_file_form.source_path,
            "Choose file",
            &mut browse_clicked,
        );
        ui.add_space(8.0);
        form_label(ui, "Wallet name");
        widgets::text_input(ui, &mut app.import_file_form.wallet_name, "Imported Wallet");
        ui.add_space(8.0);
        form_label(ui, "Existing wallet password");
        let password_width = widgets::finite_widget_width(ui, 500.0, 180.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.import_file_form.wallet_password)
                .desired_width(password_width)
                .password(!app.import_file_form.show_password),
        );
        ui.checkbox(
            &mut app.import_file_form.show_password,
            "Show passphrase",
        );
        ui.add_space(8.0);
        widgets::muted_label(
            ui,
            &format!(
                "Installed wallet: {}",
                app.import_file_form.destination_path
            ),
        );
        ui.add_space(18.0);
        ui.horizontal_wrapped(|ui| {
            let ready = !app.import_file_form.source_path.trim().is_empty()
                && !app.import_file_form.wallet_name.trim().is_empty()
                && !app.import_file_form.wallet_password.is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Restore Wallet"))
                .clicked()
            {
                import_clicked = true;
            }
            if ui.button("Back").clicked() {
                cancel_clicked = true;
            }
        });
    });

    if browse_clicked {
        if let Some(path) = pick_wallet_file() {
            app.import_file_form.source_path = path;
        }
    }
    if import_clicked {
        app.start_import_wallet_file_preparation(
            app.import_file_form.source_path.clone(),
            app.import_file_form.destination_path.clone(),
            app.import_file_form.wallet_password.clone(),
            app.import_file_form.wallet_name.clone(),
        );
        app.import_file_form.wallet_password.zeroize();
    }
    if cancel_clicked {
        app.import_file_form.wallet_password.zeroize();
        app.launch_page = LaunchPage::Welcome;
    }
}

fn form_label(ui: &mut egui::Ui, label: &str) {
    ui.label(egui::RichText::new(label).size(16.0).strong());
}

fn render_browse_row(ui: &mut egui::Ui, text: &mut String, button_label: &str, clicked: &mut bool) {
    ui.horizontal(|ui| {
        let input_width = widgets::reserved_width(
            widgets::finite_available_width(ui, 360.0),
            110.0,
            140.0,
            360.0,
        );
        ui.add(
            egui::TextEdit::singleline(text)
                .desired_width(input_width)
                .hint_text("Select a wallet path"),
        );
        if ui
            .add_sized([96.0, 28.0], egui::Button::new(button_label))
            .clicked()
        {
            *clicked = true;
        }
    });
}

fn pick_wallet_folder() -> Option<String> {
    FileDialog::new()
        .pick_folder()
        .map(|path| path.to_string_lossy().into_owned())
}

fn pick_wallet_file() -> Option<String> {
    FileDialog::new()
        .add_filter("Atho wallet", &["datafile", "backup", "dat"])
        .pick_file()
        .map(|path| path.to_string_lossy().into_owned())
}

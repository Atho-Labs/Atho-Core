// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! One-action wallet reauthentication. No reusable password grant is retained.
use super::{amounts::MiningRotationProfile, widgets, DesktopApp, WalletAddress};
use eframe::egui;
use std::{path::PathBuf, sync::mpsc, time::Instant};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PayoutSettings {
    pub address: String,
    pub rotate: bool,
    pub profile: MiningRotationProfile,
    pub external: bool,
}

#[derive(Clone)]
pub(super) enum Action {
    Payout(PayoutSettings),
    Sign {
        address: WalletAddress,
        message: String,
    },
}

enum Outcome {
    Payout(PayoutSettings),
    Signed(String),
}

#[derive(Default)]
pub(super) struct Authorization {
    action: Option<Action>,
    password: Zeroizing<String>,
    path: PathBuf,
    fingerprint: [u8; 32],
    network: String,
    receiver: Option<mpsc::Receiver<Result<Outcome, String>>>,
    retry_after: Option<Instant>,
    error: Option<String>,
}

impl DesktopApp {
    pub(super) fn authorization_pending(&self) -> bool {
        self.authorization.action.is_some()
    }

    pub(super) fn request_authorization(&mut self, action: Action) {
        if self.authorization_pending()
            || self.wallet_preparation_job.is_some()
            || self.send_job.is_some()
            || self.psat_job.is_some()
            || self.encrypted_backup_job.is_some()
            || self.offline_address_export_job.is_some()
        {
            self.last_error = Some("Finish the current wallet operation first".into());
            return;
        }
        let (Some(wallet), Some(path)) = (self.wallet_ref(), self.wallet_path.as_ref()) else {
            self.last_error =
                Some("Unlock an encrypted wallet before authorizing this action".into());
            return;
        };
        self.authorization = Authorization {
            action: Some(action),
            path: PathBuf::from(path),
            fingerprint: wallet.wallet_fingerprint(),
            network: self.active_network().id().to_string(),
            ..Default::default()
        };
    }

    fn start_authorization_check(&mut self) {
        if self.authorization.receiver.is_some() {
            return;
        }
        if self
            .authorization
            .retry_after
            .is_some_and(|time| Instant::now() < time)
        {
            return;
        }
        if self.authorization.password.is_empty() {
            self.authorization.error = Some("Enter the wallet encryption password".into());
            return;
        }
        let Some(action) = self.authorization.action.clone() else {
            return;
        };
        let path = self.authorization.path.clone();
        let fingerprint = self.authorization.fingerprint;
        let password = std::mem::take(&mut self.authorization.password);
        let (sender, receiver) = mpsc::channel();
        self.authorization.receiver = Some(receiver);
        self.authorization.error = None;
        std::thread::spawn(move || {
            let result = (|| {
                let metadata = super::Wallet::inspect_datafile(&path)
                    .map_err(|_| "Cannot inspect the selected wallet")?;
                if metadata.encryption_mode != super::WalletEncryptionMode::PasswordAes256Gcm {
                    return Err("Encrypt this wallet before authorizing sensitive actions".into());
                }
                let wallet = super::verify_encrypted_wallet_file(&path, &password)
                    .map_err(|_| "Wallet password rejected")?;
                if wallet.wallet_fingerprint() != fingerprint {
                    return Err("Wallet identity changed; reopen it before continuing".into());
                }
                match action {
                    Action::Payout(settings) => Ok(Outcome::Payout(settings)),
                    Action::Sign { address, message } => wallet
                        .sign_message_for_address(&address, &message)
                        .map(|proof| Outcome::Signed(proof.to_armored()))
                        .map_err(|error| error.to_string()),
                }
            })();
            let _ = sender.send(result);
        });
    }

    #[cfg(test)]
    pub(super) fn authorize_with_test_password(&mut self, password: &str) {
        self.authorization.password = Zeroizing::new(password.into());
        self.start_authorization_check();
    }

    #[cfg(test)]
    pub(super) fn authorization_check_in_progress(&self) -> bool {
        self.authorization.receiver.is_some()
    }

    pub(super) fn poll_authorization(&mut self) {
        let Some(receiver) = self.authorization.receiver.as_ref() else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("Authorization worker disconnected; nothing was applied".into())
            }
        };
        self.authorization.receiver = None;
        if self.wallet_path.as_ref().map(PathBuf::from).as_ref() != Some(&self.authorization.path)
            || self.active_network().id() != self.authorization.network
            || self.wallet_ref().map(|wallet| wallet.wallet_fingerprint())
                != Some(self.authorization.fingerprint)
        {
            self.authorization = Authorization::default();
            self.last_error =
                Some("Wallet or network changed during authorization; action discarded".into());
            return;
        }
        match result {
            Ok(outcome) => {
                self.authorization = Authorization::default();
                match outcome {
                    Outcome::Signed(proof) => {
                        self.message_sign_form.proof = proof;
                        self.message_sign_form.status =
                            "Message signed after password confirmation".into();
                        self.last_error = None;
                    }
                    Outcome::Payout(settings) => {
                        if self.mining_job.is_some() || self.ui_state.generate_coins {
                            self.last_error =
                                Some("Stop mining before applying payout settings".into());
                            return;
                        }
                        let result = self.validate_payout_settings(&settings).and_then(|()| {
                            self.persist_mining_reward_address_config(&settings.address)?;
                            self.display_preferences.mining_rotation_profile = settings.profile;
                            self.display_preferences.allow_external_mining_rewards =
                                settings.external;
                            self.ui_state.rotate_coinbase_address = settings.rotate;
                            self.display_preferences = self
                                .display_preferences
                                .with_rotate_coinbase_address(settings.rotate);
                            self.persist_client_display_preferences()
                        });
                        match result {
                            Ok(()) => {
                                self.mining_payout_draft = settings;
                                self.last_error = None;
                                self.mining_status = "Payout settings authorized and saved".into();
                            }
                            Err(error) => {
                                self.ui_state.generate_coins = false;
                                self.last_error = Some(format!("Payout settings could not be fully saved: {error}. Mining remains stopped; review saved settings before restarting."));
                            }
                        }
                    }
                }
            }
            Err(error) => {
                self.authorization.error = Some(error);
                self.authorization.retry_after =
                    Instant::now().checked_add(std::time::Duration::from_secs(2));
            }
        }
    }

    pub(super) fn validate_payout_settings(&self, settings: &PayoutSettings) -> Result<(), String> {
        let target = self.validate_mining_reward_address(&settings.address)?;
        if !settings.external && !self.mining_reward_target_belongs_to_loaded_wallet(&target) {
            return Err(
                "Choose an owned address, or explicitly enable external fixed payout".into(),
            );
        }
        if settings.external && settings.rotate {
            return Err("External payouts require rotation off".into());
        }
        if settings.rotate {
            let wallet = self.wallet_ref().ok_or("Unlock the wallet first")?;
            use atho_wallet::wallet::WalletProfile::{
                HashSlhDsaShake128s as Hash, StandardFalcon512 as Lattice,
            };
            let supported = match settings.profile {
                MiningRotationProfile::Current => true,
                MiningRotationProfile::Lattice => wallet.supports_profile(Lattice),
                MiningRotationProfile::Hash => wallet.supports_profile(Hash),
                MiningRotationProfile::Mixed => {
                    wallet.supports_profile(Lattice) && wallet.supports_profile(Hash)
                }
            };
            if !supported {
                return Err("Rotation profile is not enabled in this wallet".into());
            }
        }
        Ok(())
    }
}

pub(super) fn render(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some(action) = app.authorization.action.clone() else {
        return;
    };
    ctx.request_repaint_after(std::time::Duration::from_millis(80));
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new("authorization_scrim"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click_and_drag());
            ui.painter()
                .rect_filled(rect, 0.0, egui::Color32::from_black_alpha(170));
        });
    let mut confirm = false;
    let mut cancel = false;
    egui::Window::new("Confirm sensitive action")
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .default_width((screen.width() - 48.0).clamp(240.0, 560.0))
        .show(ctx, |ui| {
            match action {
                Action::Payout(settings) => {
                    ui.heading("Authorize mining payout settings");
                    ui.label("Reward address");
                    ui.label(egui::RichText::new(&settings.address).monospace());
                    ui.label(format!(
                        "Rotation: {} · {}",
                        if settings.rotate { "on" } else { "off" },
                        settings.profile.label()
                    ));
                    if settings.external {
                        ui.colored_label(
                            widgets::warning(),
                            "External payout: this wallet's phrase may not recover the rewards.",
                        );
                    }
                }
                Action::Sign { address, message } => {
                    ui.heading("Authorize message signature");
                    ui.label(format!(
                        "{} · {}",
                        address.profile.display_name(),
                        address.address
                    ));
                    egui::ScrollArea::vertical()
                        .max_height(160.0)
                        .show(ui, |ui| {
                            ui.label(message);
                        });
                    ui.label(
                        "Address-control proof, not a payment. Only sign messages you understand.",
                    );
                }
            }
            ui.separator();
            ui.label("Confirm with the wallet encryption password (not your seed passphrase).");
            let busy = app.authorization.receiver.is_some();
            ui.add_enabled_ui(!busy, |ui| {
                let password_response = ui.add(
                    egui::TextEdit::singleline(&mut *app.authorization.password)
                        .password(true)
                        .hint_text("Wallet password"),
                );
                if ui.memory(|memory| memory.focused().is_none()) {
                    password_response.request_focus();
                }
                if password_response.has_focus()
                    && ui.input_mut(|input| {
                        input.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
                    })
                {
                    confirm = true;
                }
            });
            if let Some(error) = &app.authorization.error {
                ui.colored_label(widgets::error(), error);
            }
            if busy {
                widgets::loading_row(ui, "Authenticating securely…");
            }
            ui.horizontal(|ui| {
                confirm |= ui
                    .add_enabled(!busy, egui::Button::new("Authorize this action"))
                    .clicked();
                cancel = ui.add_enabled(!busy, egui::Button::new("Cancel")).clicked();
            });
        });
    if cancel {
        app.authorization = Authorization::default();
    }
    if confirm {
        app.start_authorization_check();
    }
}

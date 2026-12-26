// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! View-model types and small UI enums shared across the desktop client.

use super::{default_wallet_name, default_wallet_path, suggested_wallet_path};
use atho_core::network::Network;
use atho_node::config::NodeConfig;
use atho_rpc::command::{CommandGroup, CommandPermission};
use atho_wallet::mnemonic::DEFAULT_MNEMONIC_WORD_COUNT;
use atho_wallet::wallet::DEFAULT_RESTORE_GAP_LIMIT;
use atho_wallet::wallet::{PaymentControl, WalletSigningProgress};
use atho_wallet::wallet::{WalletAddress, WalletProfile};
use serde::{Deserialize, Serialize};
use std::sync::mpsc;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Instant;

/// Primary navigation tabs in the main application shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NavTab {
    Overview,
    Send,
    Receive,
    Transactions,
    DebugConsole,
    Settings,
}

/// Focused groups within the Settings page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsSection {
    Appearance,
    Wallet,
    Security,
    Node,
    Mining,
    Diagnostics,
}

impl SettingsSection {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Appearance",
            Self::Wallet => "Wallet",
            Self::Security => "Security & Backup",
            Self::Node => "Node",
            Self::Mining => "Mining",
            Self::Diagnostics => "Client & Diagnostics",
        }
    }

    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::Appearance => {
                "Light and dark client appearance, without changing wallet behavior."
            }
            Self::Wallet => {
                "Wallet identity, known wallets, recovery scanning, and payment proofs."
            }
            Self::Security => "Wallet encryption, backups, recovery material, and network privacy.",
            Self::Node => "Storage paths, RPC authentication, sync, and runtime configuration.",
            Self::Mining => "Mining backend, accelerator status, threads, and miner controls.",
            Self::Diagnostics => "Client lifecycle, connection status, and peer diagnostics.",
        }
    }

    pub(crate) fn variants() -> [Self; 6] {
        [
            Self::Appearance,
            Self::Wallet,
            Self::Security,
            Self::Node,
            Self::Mining,
            Self::Diagnostics,
        ]
    }
}

/// Sub-tabs within the receive page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceivePageTab {
    RequestPayment,
    AddressPool,
}

impl ReceivePageTab {
    /// Returns the button label used for the sub-tab.
    pub(crate) fn label(self) -> &'static str {
        match self {
            ReceivePageTab::RequestPayment => "Request payment",
            ReceivePageTab::AddressPool => "Address pool",
        }
    }
}

/// Filters for the receive-address pool table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressPoolFilter {
    Unused,
    Used,
    All,
}

impl AddressPoolFilter {
    /// Returns the UI label for the filter option.
    pub(crate) fn label(self) -> &'static str {
        match self {
            AddressPoolFilter::Unused => "Unused",
            AddressPoolFilter::Used => "Used",
            AddressPoolFilter::All => "All",
        }
    }

    /// Returns whether the filter should include an address with the given usage flag.
    pub(crate) fn matches(self, used: bool) -> bool {
        match self {
            AddressPoolFilter::Unused => !used,
            AddressPoolFilter::Used => used,
            AddressPoolFilter::All => true,
        }
    }

    /// Returns every selectable address-pool filter.
    pub(crate) fn variants() -> [AddressPoolFilter; 3] {
        [
            AddressPoolFilter::Unused,
            AddressPoolFilter::Used,
            AddressPoolFilter::All,
        ]
    }
}

impl NavTab {
    /// Returns the tabs shown in the primary toolbar.
    pub(crate) fn toolbar_tabs() -> [NavTab; 4] {
        [
            NavTab::Overview,
            NavTab::Send,
            NavTab::Receive,
            NavTab::Transactions,
        ]
    }

    /// Returns the visible tab label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            NavTab::Overview => "Overview",
            NavTab::Send => "Send",
            NavTab::Receive => "Receive",
            NavTab::Transactions => "Transactions",
            NavTab::DebugConsole => "Debug Console",
            NavTab::Settings => "Settings",
        }
    }
}

/// Output formatting modes for the embedded debug console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DebugConsoleOutputMode {
    Pretty,
    Json,
    Table,
}

impl DebugConsoleOutputMode {
    /// Returns the short label used in the console UI.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pretty => "Pretty",
            Self::Json => "JSON",
            Self::Table => "Table",
        }
    }
}

/// Tabs within the separate node/debug window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DebugWindowTab {
    Information,
    Console,
    Notifications,
    Logs,
    NetworkTraffic,
    Peers,
}

impl DebugWindowTab {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Information => "Information",
            Self::Console => "Console",
            Self::Notifications => "Notifications",
            Self::Logs => "Logs",
            Self::NetworkTraffic => "Network Traffic",
            Self::Peers => "Peers",
        }
    }

    pub(crate) fn variants() -> [DebugWindowTab; 6] {
        [
            Self::Information,
            Self::Console,
            Self::Notifications,
            Self::Logs,
            Self::NetworkTraffic,
            Self::Peers,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DebugConsoleEntry {
    pub(crate) timestamp_unix: u64,
    pub(crate) command_line: String,
    pub(crate) command_name: String,
    pub(crate) group: CommandGroup,
    pub(crate) permission: CommandPermission,
    pub(crate) dangerous: bool,
    pub(crate) success: bool,
    pub(crate) network_label: String,
    pub(crate) output: String,
    pub(crate) error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct NetworkTrafficSample {
    pub(crate) timestamp_unix: u64,
    pub(crate) bytes_sent_per_second: f64,
    pub(crate) bytes_received_per_second: f64,
    pub(crate) total_bytes_sent: u64,
    pub(crate) total_bytes_received: u64,
}

/// Time windows available in the network traffic graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkTrafficRange {
    FifteenMinutes,
    OneHour,
    SixHours,
    OneDay,
    SevenDays,
}

impl NetworkTrafficRange {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15 min",
            Self::OneHour => "1 hour",
            Self::SixHours => "6 hours",
            Self::OneDay => "24 hours",
            Self::SevenDays => "7 days",
        }
    }

    pub(crate) fn seconds(self) -> u64 {
        match self {
            Self::FifteenMinutes => 15 * 60,
            Self::OneHour => 60 * 60,
            Self::SixHours => 6 * 60 * 60,
            Self::OneDay => 24 * 60 * 60,
            Self::SevenDays => 7 * 24 * 60 * 60,
        }
    }

    pub(crate) fn variants() -> [Self; 5] {
        [
            Self::FifteenMinutes,
            Self::OneHour,
            Self::SixHours,
            Self::OneDay,
            Self::SevenDays,
        ]
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SyncProgressSample {
    pub(crate) recorded_at: Instant,
    pub(crate) local_height: u64,
    pub(crate) target_height: u64,
    pub(crate) progress: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchPage {
    Welcome,
    CreateWallet,
    ImportWallet,
    ImportWalletFile,
    OpenWallet,
}

pub(crate) struct CreateWalletForm {
    pub(crate) profile: WalletProfile,
    pub(crate) advanced_profile_selection: bool,
    pub(crate) wallet_name: String,
    pub(crate) wallet_path: String,
    pub(crate) mnemonic_word_count: usize,
    pub(crate) encrypt_wallet: bool,
    pub(crate) wallet_password: String,
    pub(crate) wallet_password_confirm: String,
    pub(crate) mnemonic_passphrase: String,
    pub(crate) mnemonic_words: Vec<String>,
    pub(crate) acknowledged_backup: bool,
    pub(crate) show_passwords: bool,
}

impl CreateWalletForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            profile: WalletProfile::StandardFalcon512,
            advanced_profile_selection: false,
            wallet_name: default_wallet_name(network),
            wallet_path: suggested_wallet_path(network)
                .to_string_lossy()
                .into_owned(),
            mnemonic_word_count: DEFAULT_MNEMONIC_WORD_COUNT,
            encrypt_wallet: true,
            wallet_password: String::new(),
            wallet_password_confirm: String::new(),
            mnemonic_passphrase: String::new(),
            mnemonic_words: vec![String::new(); DEFAULT_MNEMONIC_WORD_COUNT],
            acknowledged_backup: false,
            show_passwords: false,
        }
    }

    /// Simple mode creates both; advanced mode restricts the wallet to the
    /// selected profile. Ignore a hidden advanced selection in simple mode.
    pub(crate) fn starting_profile(&self) -> WalletProfile {
        if self.advanced_profile_selection {
            self.profile
        } else {
            WalletProfile::StandardFalcon512
        }
    }

    pub(crate) fn profile_scope(&self) -> Option<WalletProfile> {
        self.advanced_profile_selection.then_some(self.profile)
    }

    pub(crate) fn invalidate_backup_for_scope_change(&mut self, previous: Option<WalletProfile>) {
        if previous != self.profile_scope() {
            self.acknowledged_backup = false;
        }
    }

    pub(crate) fn reset_phrase(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.mnemonic_words);
        self.mnemonic_words = vec![String::new(); self.mnemonic_word_count];
        self.acknowledged_backup = false;
    }

    pub(crate) fn set_mnemonic_word_count(&mut self, count: usize) {
        self.mnemonic_word_count = count;
        zeroize::Zeroize::zeroize(&mut self.mnemonic_words);
        self.mnemonic_words = vec![String::new(); count];
        self.acknowledged_backup = false;
    }
}

pub(crate) struct WalletManagementForm {
    pub(crate) backup_path: String,
    pub(crate) backup_json_path: String,
    pub(crate) backup_text_path: String,
    pub(crate) backup_phrase_qr_path: String,
    pub(crate) backup_password: String,
    pub(crate) backup_password_confirm: String,
    pub(crate) current_password: String,
    pub(crate) restore_gap_limit_input: String,
    pub(crate) idle_timeout_minutes_input: String,
    pub(crate) keep_unlocked: bool,
    pub(crate) show_passwords: bool,
}

#[cfg(test)]
mod create_wallet_profile_tests {
    use super::*;

    #[test]
    fn sensitive_form_debug_never_exposes_passwords_or_recovery_words() {
        let secret = "audit-secret-must-not-appear";
        let mut create = CreateWalletForm::new(Network::Testnet);
        create.wallet_password = secret.into();
        create.mnemonic_words = vec![secret.into(); 24];
        let mut restore = ImportWalletForm::new(Network::Testnet);
        restore.mnemonic_passphrase = secret.into();
        restore.wallet_password = secret.into();
        let mut unlock = WalletUnlockForm::default();
        unlock.password = secret.into();
        let mut delete = WalletDeleteForm::default();
        delete.password = secret.into();
        let mut backup = EncryptedBackupForm::default();
        backup.backup_password = secret.into();
        let mut open = OpenWalletForm::new(Network::Testnet);
        open.wallet_password = secret.into();
        let mut import = ImportWalletFileForm::new(Network::Testnet);
        import.wallet_password = secret.into();
        for rendered in [
            format!("{create:?}"),
            format!("{restore:?}"),
            format!("{unlock:?}"),
            format!("{delete:?}"),
            format!("{backup:?}"),
            format!("{open:?}"),
            format!("{import:?}"),
        ] {
            assert!(rendered.contains("<redacted>"));
            assert!(!rendered.contains(secret));
        }
        assert!(std::mem::needs_drop::<CreateWalletForm>());
        assert!(std::mem::needs_drop::<ImportWalletForm>());
        assert!(std::mem::needs_drop::<WalletUnlockForm>());
        create.reset_phrase();
        assert!(create.mnemonic_words.iter().all(String::is_empty));
    }

    #[test]
    fn new_wallet_defaults_to_simple_dual_profile_setup() {
        let form = CreateWalletForm::new(Network::Testnet);
        assert!(!form.advanced_profile_selection);
        assert_eq!(form.starting_profile(), WalletProfile::StandardFalcon512);
        assert!(form.encrypt_wallet);
    }

    #[test]
    fn advanced_setup_selects_the_same_profile_as_single_profile_recovery() {
        let mut form = CreateWalletForm::new(Network::Testnet);
        form.advanced_profile_selection = true;
        for profile in [
            WalletProfile::StandardFalcon512,
            WalletProfile::HashSlhDsaShake128s,
        ] {
            form.profile = profile;
            assert_eq!(form.starting_profile(), profile);
            let mut recovery = ImportWalletForm::new(Network::Testnet);
            recovery.single_profile = true;
            recovery.profile = profile;
            assert_eq!(recovery.starting_profile(), form.starting_profile());
        }
    }

    #[test]
    fn returning_to_simple_setup_ignores_hidden_advanced_selection() {
        let mut form = CreateWalletForm::new(Network::Testnet);
        form.advanced_profile_selection = true;
        form.profile = WalletProfile::HashSlhDsaShake128s;
        form.advanced_profile_selection = false;
        assert_eq!(form.starting_profile(), WalletProfile::StandardFalcon512);
        let mut recovery = ImportWalletForm::new(Network::Testnet);
        recovery.profile = WalletProfile::HashSlhDsaShake128s;
        assert!(!recovery.single_profile);
        assert_eq!(recovery.starting_profile(), form.starting_profile());
    }

    #[test]
    fn changing_wallet_scope_requires_a_new_backup_acknowledgement() {
        let mut form = CreateWalletForm::new(Network::Testnet);
        for choice in [
            Some(WalletProfile::StandardFalcon512),
            Some(WalletProfile::HashSlhDsaShake128s),
            None,
        ] {
            let previous = form.profile_scope();
            form.acknowledged_backup = true;
            form.advanced_profile_selection = choice.is_some();
            if let Some(profile) = choice {
                form.profile = profile;
            }
            form.invalidate_backup_for_scope_change(previous);
            assert!(!form.acknowledged_backup);
        }
    }
}

#[derive(Default)]
pub(crate) struct WalletUnlockForm {
    pub(crate) open: bool,
    pub(crate) wallet_path: String,
    pub(crate) wallet_name: String,
    pub(crate) password: String,
    pub(crate) show_password: bool,
    pub(crate) error_message: String,
}

#[derive(Default)]
pub(crate) struct WalletDeleteForm {
    pub(crate) open: bool,
    pub(crate) wallet_id: String,
    pub(crate) wallet_path: String,
    pub(crate) wallet_name: String,
    pub(crate) password: String,
    pub(crate) show_password: bool,
    pub(crate) error_message: String,
}

#[derive(Default)]
pub(crate) struct EncryptedBackupForm {
    pub(crate) open: bool,
    pub(crate) destination_path: String,
    pub(crate) current_password: String,
    pub(crate) use_separate_password: bool,
    pub(crate) backup_password: String,
    pub(crate) backup_password_confirm: String,
    pub(crate) show_passwords: bool,
    pub(crate) error_message: String,
}

#[derive(Debug)]
pub(crate) struct OfflineAddressExportForm {
    pub(crate) address_count: String,
    pub(crate) destination_path: String,
    pub(crate) acknowledge_recovery_gap: bool,
}

impl OfflineAddressExportForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            address_count: String::from("100"),
            destination_path: format!("atho-{}-receive-addresses.txt", network.id()),
            acknowledge_recovery_gap: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NodeSettingsForm {
    pub(crate) rpc_auth_enabled: bool,
    pub(crate) rpc_cookie_auth: bool,
    pub(crate) rpc_user: String,
    pub(crate) rpc_password: String,
    pub(crate) mining_reward_address: String,
    pub(crate) wallet_enabled: bool,
    pub(crate) wallet_require_encryption: bool,
    pub(crate) max_mempool_mib: String,
    pub(crate) max_mempool_transactions: String,
    pub(crate) archive_mode: bool,
    pub(crate) prune_mib: String,
    pub(crate) db_cache_mib: String,
    pub(crate) db_max_readers: String,
    pub(crate) max_peer_connections: String,
    pub(crate) auto_port_mapping: bool,
    pub(crate) peer_only: bool,
    pub(crate) advertise_mode: String,
    pub(crate) manual_peer_addresses: String,
    pub(crate) dns_seed_hosts: String,
    pub(crate) advertise_addresses: String,
    pub(crate) peer_wizard_address: String,
    pub(crate) fast_sync_enabled: bool,
    pub(crate) background_validation_enabled: bool,
    pub(crate) checkpoint_sync_enabled: bool,
    pub(crate) bootstrap_snapshot_path: String,
    pub(crate) bootstrap_snapshot_hash: String,
    pub(crate) pool_listen_addr: String,
    pub(crate) pool_worker_token: String,
    pub(crate) pool_share_leading_zero_bits: String,
    pub(crate) pool_ledger_path: String,
    pub(crate) node_privacy_report_path: String,
    pub(crate) desktop_notifications_enabled: bool,
    pub(crate) notify_node_events: bool,
    pub(crate) notify_sync_events: bool,
    pub(crate) notify_block_events: bool,
    pub(crate) notify_peer_events: bool,
    pub(crate) notify_mining_events: bool,
    pub(crate) notify_transaction_events: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeResourceProfile {
    Lightweight,
    Balanced,
    HighThroughput,
}

impl NodeSettingsForm {
    pub(crate) fn load(network: Network) -> Self {
        Self::from_config(&NodeConfig::from_env(network))
    }

    pub(crate) fn from_config(config: &NodeConfig) -> Self {
        Self {
            rpc_auth_enabled: config.rpc_auth.enabled,
            rpc_cookie_auth: config.rpc_auth.cookie_auth,
            rpc_user: config.rpc_auth.username.clone(),
            rpc_password: String::new(),
            mining_reward_address: config.mining_reward_address.clone(),
            wallet_enabled: config.wallet.enabled,
            wallet_require_encryption: config.wallet.require_encryption,
            max_mempool_mib: bytes_to_mib_ceil(config.mempool.max_vbytes as u64).to_string(),
            max_mempool_transactions: config.mempool.max_transactions.to_string(),
            archive_mode: config.storage.archive_mode,
            prune_mib: bytes_to_mib_ceil(config.storage.prune_target_bytes).to_string(),
            db_cache_mib: bytes_to_mib_ceil(config.storage.db_cache_bytes).to_string(),
            db_max_readers: config.storage.db_max_readers.to_string(),
            max_peer_connections: config.peers.max_connections.to_string(),
            auto_port_mapping: config.peers.auto_port_mapping,
            peer_only: config.peers.peer_only,
            advertise_mode: config.peers.advertise_mode.to_string(),
            manual_peer_addresses: config.peers.manual_peers.join("\n"),
            dns_seed_hosts: config.peers.dns_seed_hosts.join("\n"),
            advertise_addresses: config.peers.advertise_addresses.join("\n"),
            peer_wizard_address: String::new(),
            fast_sync_enabled: config.sync.fast_body_download,
            background_validation_enabled: config.sync.background_validation,
            checkpoint_sync_enabled: config.sync.checkpoint_anchored_sync,
            bootstrap_snapshot_path: config.sync.bootstrap_snapshot_path.clone(),
            bootstrap_snapshot_hash: config.sync.bootstrap_snapshot_hash.clone(),
            pool_listen_addr: String::from("127.0.0.1:29951"),
            pool_worker_token: String::new(),
            pool_share_leading_zero_bits: String::from("12"),
            pool_ledger_path: atho_storage::path::database_dir(config.network)
                .join("pool-ledger.json")
                .to_string_lossy()
                .into_owned(),
            node_privacy_report_path: default_node_privacy_report_path(config.network),
            desktop_notifications_enabled: config.notifications.enabled,
            notify_node_events: config.notifications.node_events,
            notify_sync_events: config.notifications.sync_events,
            notify_block_events: config.notifications.block_events,
            notify_peer_events: config.notifications.peer_events,
            notify_mining_events: config.notifications.mining_events,
            notify_transaction_events: config.notifications.transaction_events,
        }
    }

    pub(crate) fn apply_resource_profile(&mut self, profile: NodeResourceProfile) {
        let (mempool_mib, mempool_transactions, db_cache_mib, db_readers, peers) = match profile {
            NodeResourceProfile::Lightweight => (16, 10_000, 128, 64, 24),
            NodeResourceProfile::Balanced => (64, 50_000, 512, 128, 40),
            NodeResourceProfile::HighThroughput => (256, 200_000, 1_024, 256, 96),
        };
        self.max_mempool_mib = mempool_mib.to_string();
        self.max_mempool_transactions = mempool_transactions.to_string();
        self.db_cache_mib = db_cache_mib.to_string();
        self.db_max_readers = db_readers.to_string();
        self.max_peer_connections = peers.to_string();
    }
}

#[cfg(test)]
mod connectivity_settings_tests {
    use super::*;

    #[test]
    fn port_mapping_choice_is_visible_in_node_settings_form() {
        let mut config = NodeConfig::new(Network::Testnet);
        assert!(!NodeSettingsForm::from_config(&config).auto_port_mapping);
        config.peers.auto_port_mapping = true;
        assert!(NodeSettingsForm::from_config(&config).auto_port_mapping);
    }

    #[test]
    fn resource_profiles_stage_bounded_node_settings() {
        let mut form = NodeSettingsForm::from_config(&NodeConfig::new(Network::Testnet));
        form.apply_resource_profile(NodeResourceProfile::Lightweight);
        assert_eq!(form.max_mempool_mib, "16");
        assert_eq!(form.max_mempool_transactions, "10000");
        assert_eq!(form.db_cache_mib, "128");
        assert_eq!(form.db_max_readers, "64");
        assert_eq!(form.max_peer_connections, "24");

        form.apply_resource_profile(NodeResourceProfile::HighThroughput);
        assert_eq!(form.max_mempool_mib, "256");
        assert_eq!(form.max_peer_connections, "96");
    }
}

fn default_node_privacy_report_path(network: Network) -> String {
    atho_storage::path::database_dir(network)
        .join("node-privacy-report.txt")
        .to_string_lossy()
        .into_owned()
}

fn bytes_to_mib_ceil(bytes: u64) -> u64 {
    bytes.saturating_add(1024 * 1024 - 1) / (1024 * 1024)
}

impl WalletManagementForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            backup_path: default_backup_wallet_path(network),
            backup_json_path: default_backup_wallet_json_path(network),
            backup_text_path: default_backup_wallet_text_path(network),
            backup_phrase_qr_path: default_backup_wallet_phrase_qr_path(network),
            backup_password: String::new(),
            backup_password_confirm: String::new(),
            current_password: String::new(),
            restore_gap_limit_input: DEFAULT_RESTORE_GAP_LIMIT.to_string(),
            idle_timeout_minutes_input: String::from("15"),
            keep_unlocked: false,
            show_passwords: false,
        }
    }
}

pub(crate) struct ImportWalletFileForm {
    pub(crate) source_path: String,
    pub(crate) wallet_name: String,
    pub(crate) destination_path: String,
    pub(crate) wallet_password: String,
    pub(crate) show_password: bool,
}

impl ImportWalletFileForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            source_path: String::new(),
            wallet_name: default_wallet_name(network),
            destination_path: suggested_wallet_path(network)
                .to_string_lossy()
                .into_owned(),
            wallet_password: String::new(),
            show_password: false,
        }
    }
}

pub(crate) struct ImportWalletForm {
    pub(crate) profile: WalletProfile,
    pub(crate) single_profile: bool,
    pub(crate) wallet_name: String,
    pub(crate) wallet_path: String,
    pub(crate) encrypt_wallet: bool,
    pub(crate) wallet_password: String,
    pub(crate) wallet_password_confirm: String,
    pub(crate) mnemonic_words: Vec<String>,
    pub(crate) mnemonic_word_count: usize,
    pub(crate) mnemonic_passphrase: String,
    pub(crate) show_passwords: bool,
}

impl ImportWalletForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            profile: WalletProfile::StandardFalcon512,
            single_profile: false,
            wallet_name: default_wallet_name(network),
            wallet_path: suggested_wallet_path(network)
                .to_string_lossy()
                .into_owned(),
            encrypt_wallet: true,
            wallet_password: String::new(),
            wallet_password_confirm: String::new(),
            mnemonic_words: vec![String::new(); DEFAULT_MNEMONIC_WORD_COUNT],
            mnemonic_word_count: DEFAULT_MNEMONIC_WORD_COUNT,
            mnemonic_passphrase: String::new(),
            show_passwords: false,
        }
    }

    pub(crate) fn set_mnemonic_word_count(&mut self, count: usize) {
        self.mnemonic_word_count = count;
        self.mnemonic_words.resize_with(count, String::new);
        self.mnemonic_words.truncate(count);
    }

    pub(crate) fn starting_profile(&self) -> WalletProfile {
        if self.single_profile {
            self.profile
        } else {
            WalletProfile::StandardFalcon512
        }
    }
}

fn default_backup_wallet_path(network: Network) -> String {
    format!("{}.backup", default_wallet_path(network).to_string_lossy())
}

fn default_backup_wallet_json_path(network: Network) -> String {
    format!(
        "{}.recovery.json",
        default_wallet_path(network).to_string_lossy()
    )
}

fn default_backup_wallet_text_path(network: Network) -> String {
    format!(
        "{}.recovery.txt",
        default_wallet_path(network).to_string_lossy()
    )
}

fn default_backup_wallet_phrase_qr_path(network: Network) -> String {
    format!(
        "{}.recovery-phrase.qr.png",
        default_wallet_path(network).to_string_lossy()
    )
}

pub(crate) struct OpenWalletForm {
    pub(crate) wallet_path: String,
    pub(crate) wallet_password: String,
    pub(crate) show_password: bool,
}

impl OpenWalletForm {
    pub(crate) fn new(network: Network) -> Self {
        Self {
            wallet_path: default_wallet_path(network).to_string_lossy().into_owned(),
            wallet_password: String::new(),
            show_password: false,
        }
    }
}

// Form debug output must never dump passwords, recovery words, or RPC secrets.
macro_rules! redacted_form_debug {
    ($($form:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $form {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($form), "(<redacted>)"))
            }
        }
    )+};
}
redacted_form_debug!(
    CreateWalletForm,
    WalletManagementForm,
    WalletUnlockForm,
    WalletDeleteForm,
    EncryptedBackupForm,
    NodeSettingsForm,
    ImportWalletFileForm,
    ImportWalletForm,
    OpenWalletForm,
);

macro_rules! wipe_form_secrets {
    ($form:ty, $($field:ident),+ $(,)?) => {
        impl Drop for $form {
            fn drop(&mut self) {
                $(zeroize::Zeroize::zeroize(&mut self.$field);)+
            }
        }
    };
}
wipe_form_secrets!(
    CreateWalletForm,
    wallet_password,
    wallet_password_confirm,
    mnemonic_passphrase,
    mnemonic_words
);
wipe_form_secrets!(
    ImportWalletForm,
    wallet_password,
    wallet_password_confirm,
    mnemonic_passphrase,
    mnemonic_words
);
wipe_form_secrets!(
    WalletManagementForm,
    backup_password,
    backup_password_confirm,
    current_password
);
wipe_form_secrets!(WalletUnlockForm, password);
wipe_form_secrets!(WalletDeleteForm, password);
wipe_form_secrets!(
    EncryptedBackupForm,
    current_password,
    backup_password,
    backup_password_confirm
);
wipe_form_secrets!(ImportWalletFileForm, wallet_password);
wipe_form_secrets!(OpenWalletForm, wallet_password);
wipe_form_secrets!(NodeSettingsForm, rpc_password);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WalletActivityRow {
    pub(crate) when: String,
    pub(crate) timestamp_unix: Option<u64>,
    pub(crate) wallet_addresses: Vec<String>,
    pub(crate) external_output_addresses: Vec<String>,
    pub(crate) outputs: Vec<atho_rpc::response::WalletActivityOutput>,
    pub(crate) fee_atoms: Option<u64>,
    pub(crate) reorg_details: Option<String>,
    pub(crate) height: u64,
    pub(crate) pending: bool,
    pub(crate) status: WalletActivityStatus,
    pub(crate) confirmations: u64,
    pub(crate) settlement_confirmations_required: u64,
    pub(crate) settlement_eligible: bool,
    pub(crate) settlement_quarantined: bool,
    pub(crate) settlement_quarantine_reason: Option<String>,
    pub(crate) fast_settlement_eligible: bool,
    pub(crate) fast_settlement_status: Option<String>,
    pub(crate) kind: WalletActivityKind,
    pub(crate) label: String,
    pub(crate) amount_atoms: i128,
    pub(crate) reference: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalletActivityStatus {
    Pending,
    Confirmed,
    Reorged,
    Conflicted,
}

impl WalletActivityStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Confirmed => "Confirmed",
            Self::Reorged => "Reorged",
            Self::Conflicted => "Conflicted",
        }
    }

    pub(crate) fn sort_rank(self) -> u8 {
        match self {
            Self::Reorged => 0,
            Self::Conflicted => 1,
            Self::Pending => 2,
            Self::Confirmed => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalletActivityKind {
    Mined,
    Received,
    Sent,
}

impl WalletActivityKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            WalletActivityKind::Mined => "Mined",
            WalletActivityKind::Received => "Received",
            WalletActivityKind::Sent => "Sent",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WalletBalanceSummary {
    pub(crate) available_atoms: u64,
    pub(crate) pending_atoms: u64,
    pub(crate) total_atoms: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ReceiveRequestRecord {
    pub(crate) sequence: usize,
    pub(crate) label: String,
    pub(crate) message: String,
    pub(crate) amount_atoms: Option<u64>,
    pub(crate) address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReceiveAddressRow {
    pub(crate) address: WalletAddress,
    pub(crate) used: bool,
    pub(crate) utxo_count: usize,
    pub(crate) total_atoms: u64,
    pub(crate) is_current: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MessageSignForm {
    pub(crate) selected_address: String,
    pub(crate) message: String,
    pub(crate) proof: String,
    pub(crate) status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MessageVerifyForm {
    pub(crate) proof: String,
    pub(crate) status: String,
    pub(crate) verified_address: String,
    pub(crate) verified_network: String,
    pub(crate) verified_message: String,
}

#[derive(Debug, Clone)]
pub(crate) struct MiningOutcome {
    pub(crate) height: u64,
    pub(crate) block_hash: [u8; 48],
    pub(crate) accepted: bool,
    pub(crate) message: String,
    pub(crate) backend_used: String,
    pub(crate) accelerator_label: Option<String>,
    pub(crate) fallback_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct MiningStaleTemplate {
    pub(crate) height: u64,
    pub(crate) previous_block_hash: [u8; 48],
    pub(crate) current_height: Option<u64>,
    pub(crate) current_tip_hash: Option<[u8; 48]>,
    pub(crate) sync_target_height: Option<u64>,
    pub(crate) headers_synced: Option<bool>,
    pub(crate) safe_to_mine: Option<bool>,
    pub(crate) solved_block_hash: Option<[u8; 48]>,
}

#[derive(Debug, Clone)]
pub(crate) enum MiningJobResult {
    Completed(MiningOutcome),
    StaleTemplate(MiningStaleTemplate),
    Cancelled,
    Failed(String),
}

#[derive(Debug)]
pub(crate) struct MiningJob {
    pub(crate) started_at: Instant,
    pub(crate) stop_requested: Arc<AtomicBool>,
    pub(crate) mining_stop_requested: Arc<AtomicBool>,
    pub(crate) receiver: mpsc::Receiver<MiningJobResult>,
}

#[derive(Debug, Clone)]
pub(crate) struct SendOutcome {
    pub(crate) fee_atoms: u64,
    pub(crate) txid: [u8; 48],
    pub(crate) spent_inputs: Vec<([u8; 48], u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendProgressStage {
    Preparing,
    Signing,
    FinalizingTransaction,
    Broadcasting,
}

impl SendProgressStage {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Preparing => "Preparing transaction…",
            Self::Signing => "Signing transaction…",
            Self::FinalizingTransaction => "Finalizing transaction…",
            Self::Broadcasting => "Submitting transaction to node…",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum SendJobEvent {
    TransactionProgress {
        stage: SendProgressStage,
        part: usize,
        parts: usize,
    },
    SigningProgress {
        part: usize,
        parts: usize,
        progress: WalletSigningProgress,
    },
    Progress {
        stage: SendProgressStage,
    },
    Accepted(SendOutcome),
    /// The node was asked to broadcast but neither accepted nor definitely
    /// rejected the transaction (timeout, transport error, restart). The
    /// payment may already be in flight, so the draft must not be reused.
    BroadcastUncertain {
        txid: [u8; 48],
        error: String,
    },
    Finished(Result<Vec<SendOutcome>, String>),
}

/// What to conclude after a broadcast attempt returned an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BroadcastVerdict {
    /// The node holds the transaction (mempool or chain): it was accepted.
    Accepted,
    /// The node returned a validation error and confirms it lacks the tx.
    Rejected,
    /// Acceptance cannot be determined.
    Unknown,
}

/// `definite_rejection`: the node itself answered with a non-transport
/// error. `node_has_tx`: result of a follow-up lookup (`None` when the
/// lookup failed too).
pub(crate) fn broadcast_failure_verdict(
    definite_rejection: bool,
    node_has_tx: Option<bool>,
) -> BroadcastVerdict {
    match node_has_tx {
        Some(true) => BroadcastVerdict::Accepted,
        Some(false) if definite_rejection => BroadcastVerdict::Rejected,
        _ => BroadcastVerdict::Unknown,
    }
}

#[derive(Debug)]
pub(crate) struct SendJob {
    pub(crate) control: PaymentControl,
    pub(crate) detail: Option<(usize, usize, WalletSigningProgress)>,
    pub(crate) started_at: Instant,
    pub(crate) stage: SendProgressStage,
    pub(crate) receiver: mpsc::Receiver<SendJobEvent>,
}

impl Drop for SendJob {
    fn drop(&mut self) {
        // Closing/replacing the UI job must not leave an orphan preparation
        // worker free to start a broadcast. Already-started broadcasts win.
        self.control.cancel();
    }
}

#[cfg(test)]
mod broadcast_verdict_tests {
    use super::*;

    #[test]
    fn broadcast_failures_only_reject_when_node_confirms_absence() {
        // Node holds the tx: accepted, whatever the submit said (timeout,
        // or a retried submit refused as a conflict with itself).
        assert_eq!(
            broadcast_failure_verdict(false, Some(true)),
            BroadcastVerdict::Accepted
        );
        assert_eq!(
            broadcast_failure_verdict(true, Some(true)),
            BroadcastVerdict::Accepted
        );
        // Real validation error and the node confirms it lacks the tx.
        assert_eq!(
            broadcast_failure_verdict(true, Some(false)),
            BroadcastVerdict::Rejected
        );
        // Transport failure: a missing tx may still be in flight.
        assert_eq!(
            broadcast_failure_verdict(false, Some(false)),
            BroadcastVerdict::Unknown
        );
        // Lookup failed too.
        assert_eq!(
            broadcast_failure_verdict(true, None),
            BroadcastVerdict::Unknown
        );
        assert_eq!(
            broadcast_failure_verdict(false, None),
            BroadcastVerdict::Unknown
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Top-level desktop application state and event handling.
use crate::connection::{ConnectionStatus, ReadOnlyNodeConnection, StatusMonitor};
use crate::error::QtError;
use crate::state::UiState;
use crate::view::ViewModel;
use ab_glyph::{FontArc, PxScale};
use amounts::{
    format_amount_atoms, format_amount_atoms_without_unit, format_fee_atoms, parse_amount_to_atoms,
    ClientDisplayPreferences, DisplayUnit, InputUnit,
};
use atho_core::address::{
    address_typo_check, address_typo_check_machine, decode_payment_address,
    decode_payment_address_auto, encode_base56_address, encode_slh_address,
    payment_digest_from_locking_script, public_key_digest, slh_commitment_from_locking_script,
    slh_public_key_commitment,
};
use atho_core::block::{merkle_root, Block};
use atho_core::consensus::tx_policy::minimum_required_fee_atoms_for_profile_sizes;
use atho_core::constants::{
    DUST_RELAY_VALUE_ATOMS, MAX_BLOCK_VBYTES, MAX_STANDARD_INPUTS, MAX_STANDARD_OUTPUTS,
    MAX_TRANSACTION_RAW_BYTES, MAX_TRANSACTION_VBYTES, MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
    MIN_TX_FEE_ATOMS, MIN_TX_FEE_PER_VBYTE_ATOMS, NORMAL_TX_VALID_AFTER_CONFIRMATIONS,
    SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::encoding::{vsize_from_weight, weight_from_base_and_total};
use atho_core::genesis::genesis_hash;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_crypto::falcon::FALCON_512_PUBLIC_KEY_BYTES;
use atho_node::dev::ActivityLine;
#[cfg(test)]
use atho_node::miner::Miner;
use atho_node::mining_backend::{
    available_mining_threads, recommended_mining_threads, MiningAcceleratorInfo, MiningBackendKind,
    MiningController, MiningDeviceType,
};
use atho_node::notifications::{OperatorEvent, OperatorEventCategory};
use atho_node::validation::finalize_witness_commit_refs;
use atho_rpc::command::{command_definition, help_payload, parse_command_line, search_commands};
use atho_rpc::command::{CommandInvocation, CommandResponse};
use atho_rpc::error::RpcError;
use atho_rpc::request::{RpcRequest, WalletHistoryAddress};
#[cfg(test)]
use atho_rpc::response::NetworkDiagnostics;
use atho_rpc::response::{
    BlockTemplate, FeeRateByDepth, FeeSuggestion, FeeSuggestions, MempoolFeeEstimate, MempoolPage,
    MempoolSpentInput, NodeStatus, RpcResponse, WalletActivityEntry as RpcWalletActivityEntry,
    WalletActivityKind as RpcWalletActivityKind, WalletActivityStatus as RpcWalletActivityStatus,
    WalletScanSnapshot,
};
use atho_rpc::transport::RpcClient;
use atho_storage::utxo::UtxoEntry;
use atho_wallet::hardware_signer::{HardwareSigningRequest, HardwareSigningResponse};
use atho_wallet::hd::AddressKind;
use atho_wallet::message::verify_signed_message;
use atho_wallet::mnemonic::{MnemonicLength, MnemonicPhrase};
use atho_wallet::payment_uri::PaymentUri;
use atho_wallet::psat::{Psat, PsatSummary};
use atho_wallet::wallet::datafile::{
    wallet_recovery_path, WalletDatafileError, WalletEncryptionMode, WalletFileLock,
};
use atho_wallet::wallet::{
    payment_digest_policy_warning, PaymentControl, Wallet, WalletAddress, WalletProfile,
    WalletSpendBatchPlan, WalletSpendProgressStage, WalletSpendRecipient, WalletSpendRequest,
    WalletSpendUtxo, DEFAULT_RESTORE_GAP_LIMIT,
};
use eframe::egui;
use getrandom::getrandom;
use image::{Rgba, RgbaImage};
use imageproc::drawing::draw_text_mut;
use qrcodegen::{QrCode, QrCodeEcc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod amounts;
mod authorization;
mod combined_send;
mod dialogs;
mod mnemonic_ui;
mod models;
mod pages;
mod recent_blocks;
mod shell;
mod startup;
mod theme;
mod wallet_ledger;
mod widgets;

pub(crate) fn dark_mode_enabled() -> bool {
    widgets::is_dark_mode()
}

pub(crate) fn icon_tint() -> egui::Color32 {
    if widgets::is_dark_mode() {
        egui::Color32::from_rgb(222, 232, 228)
    } else {
        egui::Color32::from_rgb(50, 54, 50)
    }
}

pub(crate) fn warning_icon_tint() -> egui::Color32 {
    if widgets::is_dark_mode() {
        egui::Color32::from_rgb(231, 179, 95)
    } else {
        egui::Color32::from_rgb(185, 84, 56)
    }
}

pub(crate) fn disconnected_icon_tint() -> egui::Color32 {
    if widgets::is_dark_mode() {
        egui::Color32::from_rgb(226, 185, 119)
    } else {
        egui::Color32::from_rgb(117, 88, 62)
    }
}
pub(crate) use models::{
    broadcast_failure_verdict, AddressPoolFilter, BroadcastVerdict, CreateWalletForm,
    DebugConsoleEntry, DebugConsoleOutputMode, DebugWindowTab, EncryptedBackupForm,
    ImportWalletFileForm, ImportWalletForm, LaunchPage, MessageSignForm, MessageVerifyForm,
    MiningJob, MiningJobResult, MiningOutcome, MiningStaleTemplate, NavTab, NetworkTrafficRange,
    NetworkTrafficSample, NodeResourceProfile, NodeSettingsForm, OfflineAddressExportForm,
    OpenWalletForm, ReceiveAddressRow, ReceivePageTab, ReceiveRequestRecord, SendJob, SendJobEvent,
    SendOutcome, SendProgressStage, SettingsSection, SyncProgressSample, WalletActivityKind,
    WalletActivityRow, WalletActivityStatus, WalletBalanceSummary, WalletDeleteForm,
    WalletManagementForm, WalletUnlockForm,
};
use zeroize::{Zeroize, Zeroizing};

const RECEIVE_ADDRESS_LIST_LIMIT: usize = 100;
/// Console command that would bypass the Mining page's payout authorization.
const CONSOLE_BLOCKED_PAYOUT_COMMAND: &str = "setminingrewardaddress";

/// True when a submit error came from the node judging the transaction,
/// not from the transport (internal/unreachable/not-ready/exited), which
/// the client maps to `internal` or `invalid_request`.
fn submission_error_is_definite(error: &RpcError) -> bool {
    error.code != RpcError::internal().code && error.code != RpcError::invalid_request("").code
}
const WALLET_DISCOVERY_SCAN_STEPS: &[usize] = &[
    32, 128, 256, 512, 1_000, 2_000, 4_000, 8_000, 12_000, 16_000, 20_000,
];
const MIN_WALLET_DISCOVERY_SCAN_LIMIT: usize = 32;
const MAX_WALLET_DISCOVERY_SCAN_LIMIT: usize = 20_000;
const TEST_WALLET_DATAFILE_ITERATIONS: u32 = 10_000;
const WALLET_PREPARATION_STALL_TIMEOUT: Duration = Duration::from_secs(120);
const WALLET_READINESS_GATE_TIMEOUT: Duration = Duration::from_secs(5);
const WALLET_SCAN_BACKOFF_BASE: Duration = Duration::from_secs(2);
const WALLET_SCAN_BACKOFF_MAX: Duration = Duration::from_secs(60);
const WALLET_SCAN_RPC_PAGE_SIZE: usize = 512;
const MINING_RETRY_BACKOFF_BASE: Duration = Duration::from_secs(2);
const MINING_RETRY_BACKOFF_MAX: Duration = Duration::from_secs(60);
const MINING_TEMPLATE_WATCH_INTERVAL: Duration = Duration::from_millis(500);
const MINING_TEMPLATE_WATCH_SLEEP_SLICE: Duration = Duration::from_millis(50);
const NETWORK_TRAFFIC_SAMPLE_INTERVAL: Duration = Duration::from_secs(30);
const NETWORK_TRAFFIC_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
const NETWORK_TRAFFIC_MAX_SAMPLES: usize =
    (NETWORK_TRAFFIC_RETENTION_SECS / NETWORK_TRAFFIC_SAMPLE_INTERVAL.as_secs()) as usize + 2;
const NETWORK_TRAFFIC_JOURNAL_MAX_BYTES: u64 = 8 * 1024 * 1024;
const DEBUG_CONSOLE_MAX_OUTPUT_BYTES: usize = 64 * 1024;
const DEBUG_CONSOLE_MAX_ENTRIES: usize = 64;
const DEBUG_CONSOLE_MAX_RETAINED_BYTES: usize = 2 * 1024 * 1024;
const DEBUG_CONSOLE_MAX_HISTORY: usize = 128;
const MEMPOOL_CLIENT_PAGE_SIZE: usize = 100;
const QR_EXPORT_MODULE_RED: [u8; 4] = [191, 41, 48, 255];
const QR_EXPORT_HEADER_BG: [u8; 4] = [255, 239, 240, 255];
const QR_EXPORT_RULE_RED: [u8; 4] = [228, 92, 96, 255];
const QR_EXPORT_TEXT_DARK: [u8; 4] = [72, 24, 24, 255];
const QR_EXPORT_MODULE_BLACK: [u8; 4] = [0, 0, 0, 255];
const CLIENT_NOTICE_DURATION: Duration = Duration::from_secs(7);

fn numbered_psat_path(base: &Path, index: usize, total: usize) -> PathBuf {
    let parent = base.parent().unwrap_or_else(|| Path::new(""));
    let stem = base
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("transaction");
    let width = total.to_string().len().max(2);
    parent.join(format!(
        "{stem}-part-{part:0width$}-of-{total:0width$}.psat",
        part = index + 1
    ))
}

fn fetch_psat_prevouts(
    connection: &ReadOnlyNodeConnection,
    selected_utxos: &[WalletSpendUtxo],
) -> Result<Vec<Transaction>, String> {
    selected_utxos
        .iter()
        .map(|utxo| {
            match connection.request(RpcRequest::GetTransaction {
                txid: utxo.previous_txid,
            }) {
                RpcResponse::Transaction(Some(transaction)) => Ok(transaction),
                RpcResponse::Transaction(None) => Err(format!(
                    "The node cannot provide source transaction {}. Use an archive-capable node to create an authenticated PSAT.",
                    hex::encode(utxo.previous_txid)
                )),
                RpcResponse::Error(err) => Err(err.message),
                other => Err(format!("Unexpected source-transaction response: {other:?}")),
            }
        })
        .collect()
}

fn visible_payment_address(network: Network, locking_script: &[u8]) -> Option<String> {
    if let Some(digest) = payment_digest_from_locking_script(locking_script) {
        return Some(encode_base56_address(network, &digest));
    }
    slh_commitment_from_locking_script(locking_script)
        .map(|commitment| encode_slh_address(network, &commitment))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientNoticeKind {
    Success,
    Error,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientNotice {
    pub(crate) kind: ClientNoticeKind,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) details: Option<String>,
    pub(crate) code: Option<&'static str>,
    pub(crate) reveal_path: Option<PathBuf>,
    pub(crate) created_at: Instant,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum PsatJobResult {
    Saved {
        psat: Psat,
        path: PathBuf,
        message: String,
    },
    Broadcast {
        txid: [u8; 48],
        spent_inputs: Vec<([u8; 48], u32)>,
    },
}

#[derive(Debug)]
struct PsatJob {
    receiver: mpsc::Receiver<Result<PsatJobResult, String>>,
    stage: String,
    progress: Option<mpsc::Receiver<atho_wallet::wallet::WalletSigningProgress>>,
    completed_groups: usize,
}

pub struct DesktopApp {
    pub connection: ReadOnlyNodeConnection,
    status_monitor: StatusMonitor,
    desktop_notifier: atho_node::notifications::DesktopNotifier,
    pub ui_state: UiState,
    pub view_model: ViewModel,
    wallet: Option<Wallet>,
    current_wallet_id: Option<String>,
    current_wallet_name: Option<String>,
    wallet_path: Option<String>,
    wallet_file_lock: Option<WalletFileLock>,
    wallet_session_password: Option<Zeroizing<String>>,
    wallet_locked: bool,
    wallet_unlock_form: WalletUnlockForm,
    wallet_delete_form: WalletDeleteForm,
    encrypted_backup_form: EncryptedBackupForm,
    encrypted_backup_job: Option<EncryptedBackupJob>,
    offline_address_export_form: OfflineAddressExportForm,
    offline_address_export_job: Option<OfflineAddressExportJob>,
    offline_address_export_completed: usize,
    offline_address_export_total: usize,
    startup_selected_wallet_path: String,
    wallet_addresses_cache: Vec<WalletAddress>,
    // Full 33-byte typed ownership locks are the cache key. A digest alone
    // must never erase the profile tag or authorize a spend.
    wallet_address_index_cache: HashMap<Vec<u8>, usize>,
    wallet_address_digests_cache: HashSet<Vec<u8>>,
    wallet_used_payment_digests_cache: HashSet<[u8; 32]>,
    wallet_owned_utxos_cache: Vec<UtxoEntry>,
    receive_addresses: Vec<WalletAddress>,
    receive_address_rows: Vec<ReceiveAddressRow>,
    receive_page_tab: ReceivePageTab,
    address_pool_filter: AddressPoolFilter,
    current_receive_address: Option<WalletAddress>,
    launch_page: LaunchPage,
    create_form: CreateWalletForm,
    import_form: ImportWalletForm,
    import_file_form: ImportWalletFileForm,
    open_form: OpenWalletForm,
    wallet_management_form: WalletManagementForm,
    node_settings_form: NodeSettingsForm,
    authorization: authorization::Authorization,
    mining_payout_draft: authorization::PayoutSettings,
    approved_mining_reward_address: String,
    message_sign_form: MessageSignForm,
    message_verify_form: MessageVerifyForm,
    last_error: Option<String>,
    client_notice: Option<ClientNotice>,
    last_reported_error: Option<String>,
    last_reported_status: String,
    active_tab: NavTab,
    wallet_preparation_return_tab: Option<NavTab>,
    prepared_receive: Option<PreparedReceive>,
    settings_section: SettingsSection,
    offline_mode: bool,
    send_to: String,
    send_uri_typo_check: Option<String>,
    send_uri_typo_check_address: Option<String>,
    send_typo_check_mismatch_confirmed: bool,
    send_label: String,
    send_amount: String,
    send_recipient_rows: Vec<SendRecipientDraft>,
    send_include_fee_in_total: bool,
    send_auto_profiles: bool,
    send_fee: String,
    send_fee_confirmation: Option<SendFeeConfirmation>,
    send_final_confirmation: Option<SendFinalConfirmation>,
    send_completion: Option<SendCompletion>,
    pending_send_batch_plan: Option<WalletSpendBatchPlan>,
    send_custom_fee_rate: String,
    send_change_mode: SendChangeMode,
    send_change_output_count: usize,
    send_custom_change_address: String,
    advanced_send_window_open: bool,
    advanced_send_intro_open: bool,
    advanced_send_intro_never_show: bool,
    coin_control_window_open: bool,
    coin_control_window_warmup_frames: u8,
    coin_control_enabled: bool,
    coin_control_filter: String,
    coin_control_label_filter: String,
    coin_control_label_editor: String,
    coin_control_selected_outpoints: HashSet<String>,
    coin_control_metadata: HashMap<String, CoinControlMetadata>,
    display_preferences: ClientDisplayPreferences,
    recipient_address_book: Vec<RecipientAddressEntry>,
    recipient_address_book_filter: String,
    recipient_address_book_open: bool,
    recipient_address_editor_open: bool,
    recipient_address_editor_id: Option<String>,
    recipient_address_editor_label: String,
    recipient_address_editor_address: String,
    recipient_address_editor_notes: String,
    receive_label: String,
    receive_amount: String,
    receive_message: String,
    send_status: String,
    debug_console_status: String,
    send_job: Option<SendJob>,
    send_accepted_outcomes: Vec<SendOutcome>,
    pub(crate) psat_window_open: bool,
    pub(crate) psat_online_sign_warning_open: bool,
    psat_document: Option<Psat>,
    psat_path: Option<PathBuf>,
    pub(crate) psat_status: String,
    psat_job: Option<PsatJob>,
    wallet_preparation_job: Option<WalletPreparationJob>,
    mining_rotation_reward: Option<String>,
    wallet_preparation_stage: String,
    wallet_preparation_progress: f32,
    wallet_preparation_completed: usize,
    wallet_preparation_total: usize,
    wallet_scan_job: Option<WalletScanJob>,
    wallet_readiness_gate_active: bool,
    wallet_scan_retry_after: Option<Instant>,
    wallet_scan_failure_count: u32,
    mining_status: String,
    pub(crate) pool_gateway_status: String,
    pub(crate) pool_gateway_pid: Option<u32>,
    mining_accelerator_info: MiningAcceleratorInfo,
    mining_job: Option<MiningJob>,
    mining_session_announced: bool,
    pending_mining_restart: Option<u32>,
    mining_retry_after: Option<Instant>,
    mining_failure_count: u32,
    last_mined_height: Option<u64>,
    last_mined_block_hash: Option<[u8; 48]>,
    last_mined_at_unix: Option<u64>,
    requested_payments: Vec<ReceiveRequestRecord>,
    selected_receive_request: Option<usize>,
    transaction_search: String,
    transaction_min_amount: String,
    transaction_date_filter: usize,
    transaction_type_filter: usize,
    selected_transaction_reference: Option<String>,
    selected_transaction_input_addresses: Vec<String>,
    selected_transaction_unresolved_inputs: usize,
    show_mempool_dialog: bool,
    recent_blocks: recent_blocks::RecentBlocks,
    mempool_page: Option<MempoolPage>,
    mempool_page_error: Option<String>,
    show_about_dialog: bool,
    show_keyboard_shortcuts_dialog: bool,
    show_help_dialog: bool,
    help_search: String,
    show_guided_tour: bool,
    guided_tour_step: usize,
    show_debug_window: bool,
    debug_window_tab: DebugWindowTab,
    debug_console_input: String,
    debug_console_output_mode: DebugConsoleOutputMode,
    debug_console_entries: Vec<DebugConsoleEntry>,
    debug_console_history: Vec<String>,
    debug_console_history_index: Option<usize>,
    debug_console_confirmed: bool,
    debug_console_font_size: f32,
    debug_log_lines: Vec<ActivityLine>,
    debug_log_component: String,
    debug_log_auto_refresh: bool,
    debug_log_status: String,
    last_debug_log_refresh_at: Instant,
    operator_events: Vec<OperatorEvent>,
    operator_event_filter: Option<OperatorEventCategory>,
    operator_event_status: String,
    last_operator_event_refresh_at: Instant,
    debug_selected_peer: Option<String>,
    network_traffic_range: NetworkTrafficRange,
    network_traffic_samples: Vec<NetworkTrafficSample>,
    network_traffic_zoom: f32,
    network_traffic_pan: f32,
    sync_progress_samples: Vec<SyncProgressSample>,
    last_network_traffic_snapshot: Option<(Instant, u64, u64)>,
    wallet_utxos_cache: Vec<UtxoEntry>,
    wallet_activity_cache: Vec<WalletActivityRow>,
    wallet_balance_summary_cache: WalletBalanceSummary,
    wallet_cache_dirty: bool,
    wallet_scan_nonce: u64,
    wallet_discovery_scan_limit: usize,
    wallet_discovery_scan_limit_cached: usize,
    last_wallet_refresh_at: Instant,
    wallet_balance_cache: u64,
    theme_initialized: bool,
    native_theme_applied: Option<(bool, bool, u16)>,
    compact_viewport: bool,
    show_sync_status_dialog: bool,
    sync_status_hidden_until_synced: bool,
    storage_recovery_notice: Option<String>,
    show_storage_recovery_notice_dialog: bool,
    show_wallet_encryption_notice_dialog: bool,
    last_wallet_activity: Instant,
    wallet_idle_timeout: Duration,
    recovery_phrase_revealed_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct SpendableWalletUtxo {
    address: WalletAddress,
    utxo: UtxoEntry,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CoinControlMetadata {
    label: String,
    frozen: bool,
    do_not_merge: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CoinControlUtxoRow {
    pub(crate) key: String,
    pub(crate) amount_atoms: u64,
    pub(crate) address: String,
    pub(crate) path_label: String,
    pub(crate) label: String,
    pub(crate) coin_type: String,
    pub(crate) confirmations: u64,
    pub(crate) status: String,
    pub(crate) privacy_status: String,
    pub(crate) selected: bool,
    pub(crate) frozen: bool,
    pub(crate) do_not_merge: bool,
    pub(crate) selectable: bool,
}

#[derive(Debug, Clone)]
struct CoinControlWarning {
    severity: &'static str,
    message: String,
}

#[derive(Debug, Clone)]
struct SelectedSpendPlan {
    utxos: Vec<UtxoEntry>,
    total_input_atoms: u64,
    output_count: usize,
    signer_group_count: usize,
    transaction_version: u16,
    estimated_fee_atoms: u64,
    estimated_raw_size_bytes: usize,
    estimated_vsize_bytes: usize,
    transaction_count: usize,
    estimated_change_atoms: u64,
    selection_kind: CoinSelectionKind,
    mixes_coinbase_and_regular: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoinSelectionKind {
    Manual,
    SingleCoin,
    ExactMatch,
    SameAddress,
    LowestWaste,
    Batched,
}

impl CoinSelectionKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Manual => "manual coin control",
            Self::SingleCoin => "single coin",
            Self::ExactMatch => "no change",
            Self::SameAddress => "one address group",
            Self::LowestWaste => "lowest bounded waste",
            Self::Batched => "standard-size batches",
        }
    }
}

#[derive(Debug, Clone)]
struct PreparedSendRecipient {
    address: String,
    payment_digest: [u8; 32],
    locking_script: Vec<u8>,
    amount_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SendRecipientDraft {
    pub(crate) address: String,
    pub(crate) amount: String,
}

impl SendRecipientDraft {
    fn empty() -> Self {
        Self {
            address: String::new(),
            amount: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendChangeMode {
    WalletDefault,
    Rotate,
    Custom,
}

impl SendChangeMode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::WalletDefault => "Wallet default change",
            Self::Rotate => "New unused wallet address",
            Self::Custom => "Custom change address",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SendFeeConfirmation {
    pub(crate) recipient_address: String,
    pub(crate) recipient_count: usize,
    pub(crate) source_addresses: Vec<String>,
    pub(crate) amount_atoms: u64,
    pub(crate) include_fee_in_total: bool,
    pub(crate) estimated_raw_size_bytes: usize,
    pub(crate) estimated_vsize_bytes: usize,
    pub(crate) output_count: usize,
    pub(crate) change_output_count: usize,
    pub(crate) change_mode_label: String,
    pub(crate) network_pressure: String,
    pub(crate) suggestions: FeeSuggestions,
    pub(crate) minimum_fee_rate_atoms_per_vbyte: u64,
    pub(crate) minimum_fee_atoms: u64,
    pub(crate) suggested_fee_rate_atoms_per_vbyte: u64,
    pub(crate) suggested_fee_atoms: u64,
    pub(crate) coin_selection_label: String,
    pub(crate) warnings: Vec<String>,
    pub(crate) transaction_count: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SendRecipientSummary {
    pub(crate) address: String,
    pub(crate) typo_check: String,
    pub(crate) amount_atoms: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct SendAddressSummary {
    pub(crate) address: String,
    pub(crate) typo_check: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SendFinalConfirmation {
    pub(crate) source_addresses: Vec<SendAddressSummary>,
    pub(crate) recipients: Vec<SendRecipientSummary>,
    pub(crate) fee_rate_atoms_per_vbyte: u64,
    pub(crate) fee_atoms: u64,
    pub(crate) total_sent_atoms: u64,
    pub(crate) final_wallet_debit_atoms: u64,
    pub(crate) estimated_raw_size_bytes: usize,
    pub(crate) estimated_vsize_bytes: usize,
    pub(crate) output_count: usize,
    pub(crate) change_output_count: usize,
    pub(crate) change_mode_label: String,
    pub(crate) change_destinations: Vec<SendAddressSummary>,
    pub(crate) coin_selection_label: String,
    pub(crate) warnings: Vec<String>,
    pub(crate) transaction_count: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SendCompletion {
    pub(crate) txid_hexes: Vec<String>,
    pub(crate) fee_atoms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TransactionShapeEstimate {
    fee_atoms: u64,
    input_count: usize,
    output_count: usize,
    raw_size_bytes: usize,
    vsize_bytes: usize,
}

#[derive(Debug, Clone)]
struct WalletScanOutcome {
    wallet_scan_nonce: u64,
    scan_limit: usize,
    wallet_addresses_cache: Vec<WalletAddress>,
    used_payment_digests: HashSet<[u8; 32]>,
    receive_addresses: Vec<WalletAddress>,
    wallet_owned_utxos_cache: Vec<UtxoEntry>,
    wallet_utxos_cache: Vec<UtxoEntry>,
    wallet_balance_cache: u64,
    wallet_balance_summary_cache: WalletBalanceSummary,
    wallet_activity_cache: Vec<WalletActivityRow>,
    wallet_activity_complete: bool,
    mempool_changed_during_scan: bool,
    chain_changed_during_scan: bool,
}

#[derive(Debug, Clone)]
struct MiningRewardTarget {
    address: String,
    locking_script: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BackgroundMinerState {
    pid: u32,
    network: String,
    rpc_address: String,
    stop_file: String,
    cores: u32,
    backend: String,
    reward_address: String,
    started_at_unix: u64,
}

#[derive(Debug)]
struct WalletPreparationJob {
    started_at: Instant,
    last_progress_at: Instant,
    receiver: mpsc::Receiver<WalletPreparationEvent>,
}

#[derive(Debug)]
struct EncryptedBackupJob {
    receiver: mpsc::Receiver<Result<String, String>>,
}

#[derive(Debug)]
struct OfflineAddressExportJob {
    receiver: mpsc::Receiver<OfflineAddressExportEvent>,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum OfflineAddressExportEvent {
    Progress { completed: usize, total: usize },
    Finished(Result<OfflineAddressExportOutcome, String>),
}

#[derive(Debug)]
struct OfflineAddressExportOutcome {
    wallet: Wallet,
    addresses: Vec<WalletAddress>,
    destination: String,
    first_index: u32,
    last_index: u32,
}

#[derive(Debug)]
struct PreparedReceive {
    address: WalletAddress,
    request: Option<ReceiveRequestRecord>,
}

#[derive(Debug)]
enum WalletPreparationEvent {
    MiningRewardAddress(String),
    ReceiveAddress(Box<PreparedReceive>),
    Progress {
        stage: String,
        completed: usize,
        total: usize,
    },
    Finished(Box<Result<WalletPreparationOutcome, String>>),
}

struct WalletPreparationOutcome {
    wallet: Wallet,
    wallet_addresses: Vec<WalletAddress>,
    wallet_path: String,
    wallet_file_lock: Option<WalletFileLock>,
    wallet_password: Zeroizing<String>,
    registry_entry: Option<WalletRegistryEntry>,
}

impl std::fmt::Debug for WalletPreparationOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletPreparationOutcome(<redacted>)")
    }
}

struct MnemonicWalletPreparationRequest {
    profile: WalletProfile,
    single_profile: bool,
    mnemonic_text: String,
    mnemonic_passphrase: String,
    wallet_path: String,
    wallet_password: String,
    wallet_name: String,
    wallet_word_count: usize,
    stage: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct WalletRegistry {
    entries: Vec<WalletRegistryEntry>,
    last_opened_wallet_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WalletRegistryEntry {
    wallet_id: String,
    wallet_name: String,
    wallet_path: String,
    network: String,
    created_at_unix: u64,
    updated_at_unix: u64,
    last_opened_at_unix: Option<u64>,
    word_count: usize,
    #[serde(default)]
    wallet_fingerprint: Option<String>,
}

#[derive(Debug)]
struct WalletScanJob {
    started_at: Instant,
    cancel_requested: Arc<AtomicBool>,
    receiver: mpsc::Receiver<Result<WalletScanOutcome, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WalletBackupMetadata {
    network: String,
    exported_at_unix: u64,
    configured_recovery_window: usize,
    active_scan_window: usize,
    receive_keypool_queued: usize,
    change_keypool_queued: usize,
    highest_generated_receive_index: Option<u32>,
    highest_generated_change_index: Option<u32>,
    highest_reserved_receive_index: Option<u32>,
    highest_reserved_change_index: Option<u32>,
    next_receive_index: u32,
    next_change_index: u32,
}

fn default_recovery_profile_scope() -> String {
    // Exports from the earlier UI always represented dual-profile wallets.
    String::from("both")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WalletRecoveryExport {
    #[serde(default = "default_recovery_profile_scope")]
    profile_scope: String,
    wallet_name: String,
    wallet_path: String,
    wallet_id: Option<String>,
    network: String,
    exported_at_unix: u64,
    mnemonic_word_count: usize,
    mnemonic_phrase: Option<String>,
    configured_recovery_window: usize,
    active_scan_window: usize,
    current_receive_index: Option<u32>,
    next_receive_index: u32,
    next_change_index: u32,
    highest_generated_receive_index: Option<u32>,
    highest_generated_change_index: Option<u32>,
    highest_reserved_receive_index: Option<u32>,
    highest_reserved_change_index: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct WalletStartupMetadata {
    wallet_path: String,
    recorded_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RecipientAddressEntry {
    id: String,
    label: String,
    address: String,
    #[serde(default)]
    typo_check: String,
    notes: String,
    created_at_unix: u64,
    updated_at_unix: u64,
    last_used_at_unix: Option<u64>,
}

impl Drop for DesktopApp {
    fn drop(&mut self) {
        self.stop_pool_gateway();
        if self.display_preferences.keep_local_node_running {
            if let Err(err) = self.handoff_loop_mining_to_background() {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("background miner handoff failed: {err}"),
                );
            }
        } else {
            let _ = self.stop_background_miner();
        }
        self.connection
            .shutdown_for_gui_exit(self.display_preferences.keep_local_node_running);
    }
}

impl DesktopApp {
    fn active_network(&self) -> Network {
        self.connection.network()
    }

    pub(crate) fn offline_mode(&self) -> bool {
        self.offline_mode
    }

    pub(crate) fn set_offline_mode(&mut self, offline: bool) {
        if self.offline_mode == offline {
            return;
        }
        self.psat_online_sign_warning_open = false;
        let network = self.active_network();
        if offline {
            self.connection.shutdown_for_gui_exit(false);
            self.connection = ReadOnlyNodeConnection::offline(network);
            self.send_status = String::from(
                "Offline mode active. Import a PSAT to review and sign without network access.",
            );
        } else {
            self.connection = ReadOnlyNodeConnection::new_with_background_mode(
                network,
                self.display_preferences.keep_local_node_running,
            );
            self.send_status = String::from("Online mode selected. Connecting to the Atho node.");
        }
        self.status_monitor =
            self.connection
                .spawn_status_monitor(if self.connection.has_local_node() {
                    Duration::from_millis(200)
                } else {
                    Duration::from_secs(1)
                });
        self.offline_mode = offline;
        self.last_error = None;
    }

    pub fn new(network: Network) -> Self {
        Self::new_with_rpc(network, None)
    }

    pub fn new_with_rpc(network: Network, rpc_address: Option<String>) -> Self {
        let initial_config = atho_node::config::NodeConfig::from_env(network);
        let desktop_notifier =
            atho_node::notifications::DesktopNotifier::new(network, initial_config.notifications);
        let initial_config_error = initial_config
            .ensure_operator_config_file()
            .err()
            .map(|err| {
                format!(
                    "Node config file could not be created at {}: {err}",
                    atho_node::config::NodeConfig::config_file_path().display()
                )
            });
        let display_preferences = load_client_display_preferences(network);
        let offline_mode = std::env::var("ATHO_QT_OFFLINE").ok().is_some_and(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let connection = if offline_mode {
            ReadOnlyNodeConnection::offline(network)
        } else {
            match rpc_address {
                Some(address) => ReadOnlyNodeConnection::with_rpc_address_and_background_mode(
                    network,
                    address,
                    display_preferences.keep_local_node_running,
                ),
                None => ReadOnlyNodeConnection::new_with_background_mode(
                    network,
                    display_preferences.keep_local_node_running,
                ),
            }
        };
        let status_monitor = connection.spawn_status_monitor(if connection.has_local_node() {
            Duration::from_millis(200)
        } else {
            Duration::from_secs(1)
        });
        let launch_page = LaunchPage::Welcome;
        let recommended_cores = recommended_mining_cores();
        let configured_backend = MiningBackendKind::from_env().unwrap_or_default();
        let recipient_address_book = load_recipient_address_book(network);
        let coin_control_metadata = load_coin_control_metadata(network);
        let network_traffic_samples = load_network_traffic_samples(network);
        let mut view_model = ViewModel::default();
        if connection.has_local_node() {
            view_model.blockchain_size_bytes = connection.initial_blockchain_size_bytes();
        }

        let mut app = Self {
            connection,
            status_monitor,
            desktop_notifier,
            ui_state: UiState {
                mining_cores: recommended_cores,
                mining_backend: configured_backend,
                rotate_coinbase_address: display_preferences.rotate_coinbase_address,
                ..UiState::default()
            },
            view_model,
            wallet: None,
            current_wallet_id: None,
            current_wallet_name: None,
            wallet_path: None,
            wallet_file_lock: None,
            wallet_session_password: None,
            wallet_locked: false,
            wallet_unlock_form: WalletUnlockForm::default(),
            wallet_delete_form: WalletDeleteForm::default(),
            encrypted_backup_form: EncryptedBackupForm::default(),
            encrypted_backup_job: None,
            offline_address_export_form: OfflineAddressExportForm::new(network),
            offline_address_export_job: None,
            offline_address_export_completed: 0,
            offline_address_export_total: 0,
            startup_selected_wallet_path: String::new(),
            wallet_addresses_cache: Vec::new(),
            wallet_address_index_cache: HashMap::new(),
            wallet_address_digests_cache: HashSet::new(),
            wallet_used_payment_digests_cache: HashSet::new(),
            wallet_owned_utxos_cache: Vec::new(),
            receive_addresses: Vec::new(),
            receive_address_rows: Vec::new(),
            receive_page_tab: ReceivePageTab::RequestPayment,
            address_pool_filter: AddressPoolFilter::Unused,
            current_receive_address: None,
            launch_page,
            create_form: CreateWalletForm::new(network),
            import_form: ImportWalletForm::new(network),
            import_file_form: ImportWalletFileForm::new(network),
            open_form: OpenWalletForm::new(network),
            wallet_management_form: WalletManagementForm::new(network),
            node_settings_form: NodeSettingsForm::from_config(&initial_config),
            authorization: authorization::Authorization::default(),
            approved_mining_reward_address: initial_config.mining_reward_address.clone(),
            mining_payout_draft: authorization::PayoutSettings {
                address: initial_config.mining_reward_address.clone(),
                rotate: display_preferences.rotate_coinbase_address,
                profile: display_preferences.mining_rotation_profile,
                external: display_preferences.allow_external_mining_rewards,
            },
            message_sign_form: MessageSignForm::default(),
            message_verify_form: MessageVerifyForm::default(),
            last_error: None,
            active_tab: NavTab::Overview,
            wallet_preparation_return_tab: None,
            prepared_receive: None,
            settings_section: SettingsSection::Wallet,
            offline_mode,
            send_to: String::new(),
            send_uri_typo_check: None,
            send_uri_typo_check_address: None,
            send_typo_check_mismatch_confirmed: false,
            send_label: String::new(),
            send_amount: String::new(),
            send_recipient_rows: Vec::new(),
            send_include_fee_in_total: false,
            send_auto_profiles: true,
            send_fee: String::new(),
            send_fee_confirmation: None,
            send_final_confirmation: None,
            send_completion: None,
            pending_send_batch_plan: None,
            send_custom_fee_rate: String::from("0"),
            send_change_mode: SendChangeMode::WalletDefault,
            send_change_output_count: 1,
            send_custom_change_address: String::new(),
            advanced_send_window_open: false,
            advanced_send_intro_open: false,
            advanced_send_intro_never_show: false,
            coin_control_window_open: false,
            coin_control_window_warmup_frames: 0,
            coin_control_enabled: false,
            coin_control_filter: String::new(),
            coin_control_label_filter: String::from("all"),
            coin_control_label_editor: String::new(),
            coin_control_selected_outpoints: HashSet::new(),
            coin_control_metadata,
            display_preferences,
            recipient_address_book,
            recipient_address_book_filter: String::new(),
            recipient_address_book_open: false,
            recipient_address_editor_open: false,
            recipient_address_editor_id: None,
            recipient_address_editor_label: String::new(),
            recipient_address_editor_address: String::new(),
            recipient_address_editor_notes: String::new(),
            receive_label: String::new(),
            receive_amount: String::new(),
            receive_message: String::new(),
            send_status: String::from("Enter a destination address and amount."),
            client_notice: None,
            last_reported_error: None,
            last_reported_status: String::from("Enter a destination address and amount."),
            debug_console_status: String::from("Type help to see commands grouped by area."),
            send_job: None,
            send_accepted_outcomes: Vec::new(),
            psat_window_open: false,
            psat_online_sign_warning_open: false,
            psat_document: None,
            psat_path: None,
            psat_status: String::from("Choose a role to begin the offline transaction workflow."),
            psat_job: None,
            wallet_preparation_job: None,
            mining_rotation_reward: None,
            wallet_preparation_stage: String::new(),
            wallet_preparation_progress: 0.0,
            wallet_preparation_completed: 0,
            wallet_preparation_total: 0,
            wallet_scan_job: None,
            wallet_readiness_gate_active: false,
            wallet_scan_retry_after: None,
            wallet_scan_failure_count: 0,
            mining_status: String::from("Idle"),
            pool_gateway_status: String::from("Stopped"),
            pool_gateway_pid: None,
            mining_accelerator_info: MiningAcceleratorInfo::unavailable("probe pending"),
            mining_job: None,
            mining_session_announced: false,
            pending_mining_restart: None,
            mining_retry_after: None,
            mining_failure_count: 0,
            last_mined_height: None,
            last_mined_block_hash: None,
            last_mined_at_unix: None,
            requested_payments: Vec::new(),
            selected_receive_request: None,
            transaction_search: String::new(),
            transaction_min_amount: String::new(),
            transaction_date_filter: 0,
            transaction_type_filter: 0,
            selected_transaction_reference: None,
            selected_transaction_input_addresses: Vec::new(),
            selected_transaction_unresolved_inputs: 0,
            show_mempool_dialog: false,
            recent_blocks: recent_blocks::RecentBlocks::default(),
            mempool_page: None,
            mempool_page_error: None,
            show_about_dialog: false,
            show_keyboard_shortcuts_dialog: false,
            show_help_dialog: false,
            help_search: String::new(),
            show_guided_tour: !display_preferences.guided_tour_completed,
            guided_tour_step: 0,
            show_debug_window: false,
            debug_window_tab: DebugWindowTab::Console,
            debug_console_input: String::new(),
            debug_console_output_mode: DebugConsoleOutputMode::Pretty,
            debug_console_entries: Vec::new(),
            debug_console_history: Vec::new(),
            debug_console_history_index: None,
            debug_console_confirmed: false,
            debug_console_font_size: 13.0,
            debug_log_lines: Vec::new(),
            debug_log_component: String::new(),
            debug_log_auto_refresh: true,
            debug_log_status: String::from("Log view ready"),
            last_debug_log_refresh_at: Instant::now()
                .checked_sub(Duration::from_secs(2))
                .unwrap_or_else(Instant::now),
            operator_events: Vec::new(),
            operator_event_filter: None,
            operator_event_status: String::from("Notification center ready"),
            last_operator_event_refresh_at: Instant::now()
                .checked_sub(atho_node::notifications::OPERATOR_EVENT_REFRESH_INTERVAL)
                .unwrap_or_else(Instant::now),
            debug_selected_peer: None,
            network_traffic_range: NetworkTrafficRange::FifteenMinutes,
            network_traffic_samples,
            network_traffic_zoom: 1.0,
            network_traffic_pan: 1.0,
            sync_progress_samples: Vec::new(),
            last_network_traffic_snapshot: None,
            wallet_utxos_cache: Vec::new(),
            wallet_activity_cache: Vec::new(),
            wallet_balance_summary_cache: WalletBalanceSummary::default(),
            wallet_cache_dirty: true,
            wallet_scan_nonce: 0,
            wallet_discovery_scan_limit: WALLET_DISCOVERY_SCAN_STEPS[0],
            wallet_discovery_scan_limit_cached: 0,
            last_wallet_refresh_at: Instant::now()
                .checked_sub(Duration::from_secs(2))
                .unwrap_or_else(Instant::now),
            wallet_balance_cache: 0,
            theme_initialized: false,
            native_theme_applied: None,
            compact_viewport: false,
            show_sync_status_dialog: false,
            sync_status_hidden_until_synced: false,
            storage_recovery_notice: None,
            show_storage_recovery_notice_dialog: false,
            show_wallet_encryption_notice_dialog: false,
            last_wallet_activity: Instant::now(),
            wallet_idle_timeout: Duration::from_secs(15 * 60),
            recovery_phrase_revealed_until: None,
        };
        if let Some(err) = initial_config_error {
            app.last_error = Some(err);
        }

        app.view_model.network_label = app.connection.network().id().to_string();
        app.view_model.sync_stage = if app.connection.has_local_node() {
            String::from("Starting node")
        } else {
            String::from("Disconnected")
        };
        app.refresh_mining_accelerator_info();
        app.poll_storage_recovery_notice();
        app.restore_background_miner_status();
        app.try_open_existing_wallet_on_startup();
        app
    }

    pub fn refresh(&mut self) -> Result<(), QtError> {
        let status = self.connection.status();
        self.apply_connection_status(status);
        self.poll_storage_recovery_notice();
        self.poll_wallet_preparation_job();
        if self.wallet.is_some() {
            self.wallet_cache_dirty = true;
            self.refresh_wallet_cache_if_needed();
        }
        Ok(())
    }

    fn apply_connection_status(&mut self, status: ConnectionStatus) {
        let previously_synced = self.view_model.chain_synced();
        let runtime_was_ready = self.ui_state.connected && self.view_model.running;
        let previous_block_count = self.view_model.block_count;
        let previous_mempool_count = self.view_model.mempool_count;
        let previous_tip_hash = self.view_model.tip_hash;
        let previous_mempool_fingerprint = self.view_model.mempool_fingerprint;
        let startup_error = status.startup_error.clone();
        self.view_model.network_label = status.network.id().to_string();
        self.view_model.block_count = status.block_count;
        self.view_model.blockchain_size_bytes = status.blockchain_size_bytes;
        self.view_model.tip_hash = status.tip_hash;
        self.view_model.tip_timestamp = status.tip_timestamp;
        self.view_model.estimated_hashrate_hps = status.estimated_hashrate_hps;
        self.view_model.mempool_count = status.mempool_count;
        self.view_model.mempool_total_fee_atoms = status.mempool_total_fee_atoms;
        self.view_model.mempool_fingerprint = status.mempool_fingerprint;
        self.view_model.peer_count = status.peer_count;
        self.view_model.inbound_peer_count = status.inbound_peer_count;
        self.view_model.outbound_peer_count = status.outbound_peer_count;
        self.view_model.connecting_peer_count = status.connecting_peer_count;
        self.view_model.bytes_sent = status.bytes_sent;
        self.view_model.bytes_received = status.bytes_received;
        self.view_model.peers = status.peers.clone();
        self.view_model.connecting_peers = status.connecting_peers.clone();
        self.view_model.network_privacy = status.network_privacy.clone();
        self.view_model.running = status.running;
        self.view_model.headers_synced = status.headers_synced;
        self.view_model.safe_to_serve = status.safe_to_serve;
        self.view_model.sync_best_height = status.sync_best_height.max(status.block_count);
        self.view_model.sync_performance = status.sync_performance.clone();
        self.record_network_traffic_sample(&status);
        self.record_sync_progress_sample();
        self.ensure_debug_peer_selection();
        self.view_model.sync_stage = if let Some(error) = startup_error.as_ref() {
            format!("Startup error: {error}")
        } else if status.connected {
            if self.view_model.chain_synced() {
                String::from("Synced")
            } else if status.running
                && self.view_model.sync_target_height() > self.view_model.block_count
            {
                format!(
                    "Syncing blocks {}/{}",
                    self.view_model.block_count,
                    self.view_model.sync_target_height()
                )
            } else if status.running && !status.headers_synced {
                String::from("Checking network tip")
            } else if status.running && !status.safe_to_serve {
                String::from("Verifying network tip")
            } else if status.running {
                format!("Running at local height {}", self.view_model.block_count)
            } else {
                String::from("Connected")
            }
        } else if self.connection.has_local_node() {
            String::from("Starting node")
        } else {
            String::from("Disconnected")
        };
        if let Some(error) = startup_error {
            self.wallet_readiness_gate_active = false;
            self.last_error = Some(error);
        }

        let currently_syncing =
            status.connected && status.running && !self.view_model.chain_synced();
        if currently_syncing {
            if !self.sync_status_hidden_until_synced {
                self.show_sync_status_dialog = true;
            }
        } else if previously_synced != self.view_model.chain_synced()
            || self.view_model.chain_synced()
        {
            self.sync_status_hidden_until_synced = false;
        }

        if self.has_active_wallet()
            && (status.block_count != previous_block_count
                || status.mempool_count != previous_mempool_count
                || status.tip_hash != previous_tip_hash
                || status.mempool_fingerprint != previous_mempool_fingerprint)
        {
            self.wallet_cache_dirty = true;
        }

        if let Some(wallet) = &self.wallet {
            self.view_model.ui_state.wallet_snapshot = wallet.snapshot.clone();
            self.ui_state.wallet_snapshot = wallet.snapshot.clone();
        }
        self.ui_state.set_connected(status.connected);
        if self.has_active_wallet() && status.connected && status.running && !runtime_was_ready {
            self.ensure_loaded_wallet_mining_reward_address("node connected");
        }
    }

    fn wallet_mut(&mut self) -> Option<&mut Wallet> {
        self.wallet.as_mut()
    }

    fn wallet_ref(&self) -> Option<&Wallet> {
        self.wallet.as_ref()
    }

    fn has_active_wallet(&self) -> bool {
        self.wallet.is_some() || (self.wallet_locked && self.wallet_path.is_some())
    }

    fn open_mempool_dialog(&mut self) {
        self.show_mempool_dialog = true;
        self.refresh_mempool_page(0);
    }

    fn refresh_mempool_page(&mut self, cursor: usize) {
        let prior_fingerprint = self.mempool_page.as_ref().map(|page| page.fingerprint);
        match self.connection.request(RpcRequest::GetMempoolPage {
            cursor,
            limit: MEMPOOL_CLIENT_PAGE_SIZE,
        }) {
            RpcResponse::MempoolPage(page)
                if cursor > 0
                    && prior_fingerprint
                        .is_some_and(|fingerprint| fingerprint != page.fingerprint) =>
            {
                match self.connection.request(RpcRequest::GetMempoolPage {
                    cursor: 0,
                    limit: MEMPOOL_CLIENT_PAGE_SIZE,
                }) {
                    RpcResponse::MempoolPage(first_page) => {
                        self.mempool_page = Some(first_page);
                        self.mempool_page_error = Some(String::from(
                            "The mempool changed while paging, so the list returned to the first page.",
                        ));
                    }
                    RpcResponse::Error(error) => {
                        self.mempool_page_error = Some(error.to_string());
                    }
                    other => {
                        self.mempool_page_error = Some(format!(
                            "Node returned an unexpected mempool response: {other:?}"
                        ));
                    }
                }
            }
            RpcResponse::MempoolPage(page) => {
                self.mempool_page = Some(page);
                self.mempool_page_error = None;
            }
            RpcResponse::Error(error) => {
                self.mempool_page_error = Some(error.to_string());
            }
            other => {
                self.mempool_page_error = Some(format!(
                    "Node returned an unexpected mempool response: {other:?}"
                ));
            }
        }
    }

    pub(crate) fn wallet_public_view_available(&self) -> bool {
        self.has_active_wallet()
    }

    fn wallet_file_label(&self) -> String {
        self.wallet_path
            .as_ref()
            .and_then(|path| {
                normalize_wallet_path_input(path)
                    .parent()
                    .and_then(Path::file_name)
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| String::from("wallet"))
    }

    pub(crate) fn active_wallet_file_encrypted(&self) -> Option<bool> {
        let path = self.wallet_path.as_deref()?;
        let metadata =
            Wallet::inspect_datafile(normalize_wallet_path_input(path).as_path()).ok()?;
        Some(matches!(
            metadata.encryption_mode,
            WalletEncryptionMode::PasswordAes256Gcm
        ))
    }

    fn wallet_display_name(&self) -> String {
        self.current_wallet_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| self.wallet_path.as_deref().map(infer_wallet_name_from_path))
            .unwrap_or_else(|| String::from("Wallet"))
    }

    fn wallet_registry_entries(&self) -> Vec<WalletRegistryEntry> {
        let mut entries = load_wallet_registry(self.connection.network()).entries;
        entries.sort_by(|left, right| {
            right
                .updated_at_unix
                .cmp(&left.updated_at_unix)
                .then(left.wallet_name.cmp(&right.wallet_name))
        });
        entries
    }

    fn wallet_path_matches(&self, wallet_path: &str) -> bool {
        self.wallet_path
            .as_deref()
            .map(|current| {
                normalize_wallet_path_input(current) == normalize_wallet_path_input(wallet_path)
            })
            .unwrap_or(false)
    }

    pub(crate) fn begin_wallet_switch(&mut self, wallet_path: &str) -> Result<(), String> {
        if self.wallet_preparation_job.is_some()
            || self.authorization_pending()
            || self.send_job.is_some()
            || self.psat_job.is_some()
            || self.encrypted_backup_job.is_some()
            || self.offline_address_export_job.is_some()
        {
            return Err(String::from(
                "Wait for the active wallet operation to finish before switching wallets",
            ));
        }
        let normalized = normalize_wallet_path_input(wallet_path);
        let normalized_label = normalized.to_string_lossy().into_owned();
        if self.wallet_path_matches(&normalized_label) {
            if self.wallet_locked {
                self.open_wallet_unlock_dialog(normalized_label, self.wallet_display_name());
            }
            return Ok(());
        }

        let metadata =
            Wallet::inspect_datafile(normalized.as_path()).map_err(|err| err.to_string())?;
        if metadata.network != self.connection.network() {
            return Err(format!(
                "Selected wallet belongs to {} not {}",
                metadata.network.id(),
                self.connection.network().id()
            ));
        }

        self.open_form.wallet_path = normalized_label.clone();
        self.open_form.wallet_password.zeroize();
        self.last_error = None;
        self.stop_mining_job();

        match metadata.encryption_mode {
            WalletEncryptionMode::Plaintext => {
                self.lock_active_wallet("Switching wallets");
                self.start_open_wallet_preparation(normalized_label, String::new());
            }
            WalletEncryptionMode::PasswordAes256Gcm => {
                let wallet_name = self
                    .wallet_registry_entries()
                    .into_iter()
                    .find(|entry| entry.wallet_path == normalized_label)
                    .map(|entry| entry.wallet_name)
                    .unwrap_or_else(|| infer_wallet_name_from_path(&normalized_label));
                self.lock_active_wallet("Current wallet locked before switching");
                self.open_wallet_unlock_dialog(normalized_label, wallet_name);
            }
        }
        Ok(())
    }

    pub(crate) fn wallet_path_is_available(&self, wallet_path: &str) -> bool {
        wallet_datafile_available(&normalize_wallet_path_input(wallet_path))
    }

    fn open_wallet_delete_dialog(&mut self, entry: &WalletRegistryEntry) {
        self.wallet_delete_form = WalletDeleteForm {
            open: true,
            wallet_id: entry.wallet_id.clone(),
            wallet_path: entry.wallet_path.clone(),
            wallet_name: entry.wallet_name.clone(),
            password: String::new(),
            show_password: false,
            error_message: String::new(),
        };
    }

    pub(crate) fn submit_wallet_delete(&mut self) -> Result<(), String> {
        let wallet_id = self.wallet_delete_form.wallet_id.clone();
        let wallet_name = self.wallet_delete_form.wallet_name.clone();
        let wallet_path = normalize_wallet_path_input(&self.wallet_delete_form.wallet_path);
        let password = self.wallet_delete_form.password.clone();
        if password.is_empty() {
            return Err(String::from(
                "Enter the wallet password to confirm deletion",
            ));
        }

        let network = self.connection.network();
        let mut registry = load_wallet_registry(network);
        let registered = registry
            .entries
            .iter()
            .find(|entry| {
                entry.wallet_id == wallet_id
                    && normalize_wallet_path_input(&entry.wallet_path) == wallet_path
            })
            .cloned()
            .ok_or_else(|| String::from("The selected wallet is no longer registered"))?;

        let metadata = Wallet::inspect_datafile(&wallet_path).map_err(|err| {
            format!("The wallet file is unavailable or damaged; no files were deleted: {err}")
        })?;
        if metadata.network != network {
            return Err(String::from(
                "The selected wallet belongs to a different network; no files were deleted",
            ));
        }
        if metadata.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
            return Err(String::from(
                "Encrypt this legacy wallet before deleting it from the client",
            ));
        }

        let deleting_active_wallet = self.wallet_path_matches(&wallet_path.to_string_lossy());
        let inactive_lock = if deleting_active_wallet {
            if self.wallet_file_lock.is_none() {
                return Err(String::from(
                    "The active wallet is not exclusively locked; close other wallet processes and try again",
                ));
            }
            None
        } else {
            Some(WalletFileLock::acquire(&wallet_path).map_err(|err| {
                format!("The wallet is open in another process; no files were deleted: {err}")
            })?)
        };

        let verified = verify_encrypted_wallet_file(&wallet_path, &password)
            .map_err(|_| String::from("Wallet password rejected; no files were deleted"))?;
        let verified_fingerprint = hex::encode(verified.wallet_fingerprint());
        if registered
            .wallet_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| fingerprint != verified_fingerprint)
        {
            return Err(String::from(
                "Wallet identity does not match the registry; no files were deleted",
            ));
        }
        if deleting_active_wallet
            && self
                .wallet_ref()
                .is_some_and(|wallet| wallet.wallet_fingerprint() != verified.wallet_fingerprint())
        {
            return Err(String::from(
                "Loaded wallet identity does not match the selected file; no files were deleted",
            ));
        }

        let lock_path = if deleting_active_wallet {
            self.wallet_file_lock
                .as_ref()
                .map(|lock| lock.path().to_path_buf())
        } else {
            inactive_lock.as_ref().map(|lock| lock.path().to_path_buf())
        };
        drop(verified);
        if deleting_active_wallet {
            self.clear_wallet_state();
        }
        drop(inactive_lock);

        remove_file_if_present(&wallet_path)?;
        remove_file_if_present(&wallet_recovery_path(&wallet_path))?;
        if let Some(lock_path) = lock_path {
            let _ = remove_file_if_present(&lock_path);
        }

        registry
            .entries
            .retain(|entry| entry.wallet_id != wallet_id);
        if registry.last_opened_wallet_id.as_deref() == Some(wallet_id.as_str()) {
            registry.last_opened_wallet_id = registry
                .entries
                .iter()
                .filter(|entry| wallet_datafile_available(Path::new(&entry.wallet_path)))
                .max_by_key(|entry| entry.last_opened_at_unix.unwrap_or_default())
                .map(|entry| entry.wallet_id.clone());
        }
        persist_wallet_registry(network, &registry)?;
        clear_startup_wallet_metadata_for_path(network, &wallet_path)?;
        remove_empty_managed_wallet_directory(network, &wallet_path);

        if deleting_active_wallet {
            self.startup_selected_wallet_path.clear();
            self.launch_page = LaunchPage::Welcome;
        }
        self.wallet_delete_form = WalletDeleteForm::default();
        self.send_status = format!("Wallet {wallet_name} deleted");
        self.show_client_success(
            "Wallet deleted",
            format!("{wallet_name} was removed after password verification."),
            None,
        );
        Ok(())
    }

    fn upsert_wallet_registry_entry(
        &mut self,
        entry: WalletRegistryEntry,
        mark_last_opened: bool,
    ) -> Result<WalletRegistryEntry, String> {
        let network = self.connection.network();
        let mut registry = load_wallet_registry(network);
        let now = current_unix_seconds();
        let mut merged = entry.clone();

        if let Some(existing) = registry
            .entries
            .iter_mut()
            .find(|existing| existing.wallet_id == entry.wallet_id)
        {
            existing.wallet_name = entry.wallet_name.clone();
            existing.wallet_path = entry.wallet_path.clone();
            existing.network = entry.network.clone();
            existing.word_count = entry.word_count;
            existing.updated_at_unix = now;
            if mark_last_opened {
                existing.last_opened_at_unix = Some(now);
            }
            merged = existing.clone();
        } else {
            merged.updated_at_unix = now;
            if mark_last_opened {
                merged.last_opened_at_unix = Some(now);
            }
            registry.entries.push(merged.clone());
        }

        registry.entries.sort_by(|left, right| {
            right
                .updated_at_unix
                .cmp(&left.updated_at_unix)
                .then(left.wallet_name.cmp(&right.wallet_name))
        });
        if mark_last_opened {
            registry.last_opened_wallet_id = Some(merged.wallet_id.clone());
        }
        persist_wallet_registry(network, &registry)?;
        Ok(merged)
    }

    fn rename_current_wallet(&mut self) -> Result<(), String> {
        let wallet_id = self
            .current_wallet_id
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet_path = self
            .wallet_path
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet_name = self
            .current_wallet_name
            .clone()
            .unwrap_or_default()
            .trim()
            .to_owned();
        if wallet_name.is_empty() {
            return Err(String::from("Enter a wallet name"));
        }
        let word_count = self
            .wallet_ref()
            .and_then(Wallet::mnemonic_phrase)
            .map(MnemonicPhrase::word_count)
            .unwrap_or_default();
        let created_at_unix = self
            .wallet_registry_entries()
            .into_iter()
            .find(|entry| entry.wallet_id == wallet_id)
            .map(|entry| entry.created_at_unix)
            .unwrap_or_else(current_unix_seconds);
        let entry = WalletRegistryEntry {
            wallet_id,
            wallet_name: wallet_name.clone(),
            wallet_path,
            network: self.connection.network().id().to_string(),
            created_at_unix,
            updated_at_unix: current_unix_seconds(),
            last_opened_at_unix: Some(current_unix_seconds()),
            word_count,
            wallet_fingerprint: self
                .wallet_ref()
                .map(|wallet| hex::encode(wallet.wallet_fingerprint())),
        };
        let saved = self.upsert_wallet_registry_entry(entry, true)?;
        self.current_wallet_name = Some(saved.wallet_name);
        Ok(())
    }

    fn wallet_recovery_export(&self) -> Result<WalletRecoveryExport, String> {
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet_path = self
            .wallet_path
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let (highest_generated_receive_index, highest_generated_change_index) =
            wallet.highest_generated_indices();
        let (highest_reserved_receive_index, highest_reserved_change_index) =
            wallet.highest_reserved_indices();
        let (next_receive_index, next_change_index) = wallet.next_indices();
        let mnemonic_word_count = wallet
            .mnemonic_phrase()
            .map(MnemonicPhrase::word_count)
            .unwrap_or_default();

        Ok(WalletRecoveryExport {
            profile_scope: wallet.profile_scope_label().to_string(),
            wallet_name: self.wallet_display_name(),
            wallet_path: wallet_path.clone(),
            wallet_id: self.current_wallet_id.clone(),
            network: wallet.network.id().to_string(),
            exported_at_unix: current_unix_seconds(),
            mnemonic_word_count,
            mnemonic_phrase: wallet.mnemonic_sentence(),
            configured_recovery_window: wallet.restore_gap_limit(),
            active_scan_window: self.wallet_discovery_scan_limit,
            current_receive_index: self.wallet_current_receive_index(),
            next_receive_index,
            next_change_index,
            highest_generated_receive_index,
            highest_generated_change_index,
            highest_reserved_receive_index,
            highest_reserved_change_index,
        })
    }

    fn operator_root_label(&self) -> String {
        atho_storage::path::sandbox_root()
            .to_string_lossy()
            .into_owned()
    }

    fn network_data_root_label(&self) -> String {
        atho_storage::path::database_dir(self.connection.network())
            .to_string_lossy()
            .into_owned()
    }

    fn block_storage_root_label(&self) -> String {
        atho_storage::path::block_storage_dir(self.connection.network())
            .to_string_lossy()
            .into_owned()
    }

    fn chain_recovery_root_label(&self) -> String {
        atho_storage::path::chain_dir()
            .to_string_lossy()
            .into_owned()
    }

    fn quarantine_root_label(&self) -> String {
        atho_storage::path::quarantine_dir()
            .to_string_lossy()
            .into_owned()
    }

    fn wallet_keypool_depths(&self) -> (usize, usize) {
        self.wallet_ref()
            .map(Wallet::keypool_depths)
            .unwrap_or_default()
    }

    fn wallet_next_indices(&self) -> (u32, u32) {
        self.wallet_ref()
            .map(Wallet::next_indices)
            .unwrap_or((0, 0))
    }

    fn wallet_highest_reserved_indices(&self) -> (Option<u32>, Option<u32>) {
        self.wallet_ref()
            .map(Wallet::highest_reserved_indices)
            .unwrap_or((None, None))
    }

    fn wallet_highest_generated_indices(&self) -> (Option<u32>, Option<u32>) {
        self.wallet_ref()
            .map(Wallet::highest_generated_indices)
            .unwrap_or((None, None))
    }

    fn wallet_configured_recovery_window(&self) -> usize {
        self.wallet_ref()
            .map(Wallet::restore_gap_limit)
            .unwrap_or(DEFAULT_RESTORE_GAP_LIMIT)
    }

    fn wallet_current_receive_index(&self) -> Option<u32> {
        self.current_receive_address
            .as_ref()
            .map(|address| address.path.index)
    }

    pub(crate) fn message_signing_addresses(&self) -> Vec<WalletAddress> {
        let mut per_profile_count = [0usize; 2];
        let mut addresses = self
            .wallet_addresses_cache
            .iter()
            .filter(|address| address.path.kind == AddressKind::Receive)
            .filter(|address| {
                self.wallet_ref()
                    .is_some_and(|wallet| wallet.supports_profile(address.profile))
            })
            .filter(|address| {
                let index = usize::from(address.profile == WalletProfile::HashSlhDsaShake128s);
                per_profile_count[index] += 1;
                per_profile_count[index] <= RECEIVE_ADDRESS_LIST_LIMIT
            })
            .cloned()
            .collect::<Vec<_>>();
        if let Some(current) = self.current_receive_address.as_ref() {
            addresses.push(current.clone());
        }
        if addresses.is_empty() {
            addresses = self
                .wallet_ref()
                .map(|wallet| wallet.generated_receive_addresses(RECEIVE_ADDRESS_LIST_LIMIT))
                .unwrap_or_default();
        }
        let mut seen = HashSet::new();
        addresses.retain(|address| seen.insert(address.locking_script.clone()));
        addresses.sort_by(|left, right| {
            address_kind_order(left.path.kind)
                .cmp(&address_kind_order(right.path.kind))
                .then(left.path.index.cmp(&right.path.index))
                .then(left.address.cmp(&right.address))
        });
        addresses
    }

    pub(crate) fn ensure_message_sign_address_selected(&mut self) {
        if !self.message_sign_form.selected_address.trim().is_empty() {
            return;
        }
        if let Some(address) = self
            .current_receive_address
            .as_ref()
            .cloned()
            .or_else(|| self.message_signing_addresses().into_iter().next())
        {
            self.message_sign_form.selected_address = address.address;
        }
    }

    pub(crate) fn sign_settings_message(&mut self) {
        self.ensure_message_sign_address_selected();
        let selected_address = self.message_sign_form.selected_address.trim().to_owned();
        let message = self.message_sign_form.message.clone();
        if selected_address.is_empty() {
            self.message_sign_form.status = String::from("Generate a wallet address first");
            self.last_error = Some(self.message_sign_form.status.clone());
            return;
        }
        let Some(address) = self
            .message_signing_addresses()
            .into_iter()
            .find(|address| address.address == selected_address)
        else {
            self.message_sign_form.status = String::from("Selected address is not in this wallet");
            self.last_error = Some(self.message_sign_form.status.clone());
            return;
        };
        let Some(wallet) = self.wallet_ref() else {
            self.message_sign_form.status = String::from("Load or create a wallet first");
            self.last_error = Some(self.message_sign_form.status.clone());
            return;
        };
        let _ = wallet;
        self.message_sign_form.proof.clear();
        self.request_authorization(authorization::Action::Sign { address, message });
    }

    pub(crate) fn verify_settings_message(&mut self) {
        self.message_verify_form.verified_address.clear();
        self.message_verify_form.verified_network.clear();
        self.message_verify_form.verified_message.clear();
        let proof_text = self.message_verify_form.proof.trim();
        if proof_text.is_empty() {
            self.message_verify_form.status = String::from("Paste an Atho signed message proof");
            self.last_error = Some(self.message_verify_form.status.clone());
            return;
        }
        match verify_signed_message(proof_text) {
            Ok(proof) if proof.network == self.active_network() => {
                let message = proof.message_text_lossy();
                self.message_verify_form.status = String::from("Signature verified");
                self.message_verify_form.verified_address = proof.address;
                self.message_verify_form.verified_network = proof.network.id().to_string();
                self.message_verify_form.verified_message = message;
                self.last_error = None;
            }
            Ok(proof) => {
                self.message_verify_form.status = format!(
                    "Proof is valid for {}, not {}",
                    proof.network.id(),
                    self.active_network().id()
                );
                self.last_error = Some(self.message_verify_form.status.clone());
            }
            Err(err) => {
                self.message_verify_form.status = err.to_string();
                self.last_error = Some(err.to_string());
            }
        }
    }

    fn sync_wallet_recovery_window_form(&mut self) {
        self.wallet_management_form.restore_gap_limit_input =
            self.wallet_configured_recovery_window().to_string();
    }

    fn queue_wallet_scan_to_limit(&mut self, limit: usize) -> bool {
        if limit <= self.wallet_discovery_scan_limit {
            return false;
        }
        self.wallet_discovery_scan_limit = limit;
        self.wallet_cache_dirty = true;
        self.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        true
    }

    fn wallet_preparation_blocks_startup(&self) -> bool {
        self.wallet.is_none()
            && self.wallet_preparation_job.is_some()
            && !self.background_reward_rotation()
    }

    fn wallet_readiness_blocks_main_ui(&self) -> bool {
        // Keep the launch screen only for active wallet preparation or an in-flight first scan.
        // Deferred scans keep retrying from the main shell so backend churn cannot trap startup.
        self.wallet_preparation_blocks_startup() || self.wallet_readiness_gate_active
    }

    pub(crate) fn clear_wallet_state(&mut self) {
        self.stop_mining_job();
        self.cancel_wallet_scan_job("wallet state cleared");
        self.send_job = None;
        self.mining_job = None;
        self.pending_mining_restart = None;
        self.wallet = None;
        self.current_wallet_id = None;
        self.current_wallet_name = None;
        self.wallet_path = None;
        self.wallet_file_lock = None;
        self.wallet_session_password = None;
        self.wallet_locked = false;
        self.wallet_unlock_form = WalletUnlockForm::default();
        self.wallet_delete_form = WalletDeleteForm::default();
        self.encrypted_backup_form = EncryptedBackupForm::default();
        self.recovery_phrase_revealed_until = None;
        self.wallet_management_form.current_password.zeroize();
        self.wallet_addresses_cache.clear();
        self.wallet_address_index_cache.clear();
        self.wallet_address_digests_cache.clear();
        self.wallet_used_payment_digests_cache.clear();
        self.wallet_owned_utxos_cache.clear();
        self.receive_addresses.clear();
        self.receive_address_rows.clear();
        self.current_receive_address = None;
        self.requested_payments.clear();
        self.selected_receive_request = None;
        self.wallet_utxos_cache.clear();
        self.wallet_activity_cache.clear();
        self.selected_transaction_reference = None;
        self.wallet_balance_summary_cache = WalletBalanceSummary::default();
        self.wallet_balance_cache = 0;
        self.wallet_cache_dirty = true;
        self.wallet_readiness_gate_active = false;
        self.wallet_scan_retry_after = None;
        self.wallet_scan_failure_count = 0;
        self.wallet_scan_nonce = self.wallet_scan_nonce.wrapping_add(1);
        self.wallet_discovery_scan_limit = WALLET_DISCOVERY_SCAN_STEPS[0];
        self.wallet_discovery_scan_limit_cached = 0;
        self.receive_label.clear();
        self.receive_amount.clear();
        self.receive_message.clear();
        self.send_to.clear();
        self.send_label.clear();
        self.send_amount.clear();
        self.send_recipient_rows.clear();
        self.send_fee.clear();
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.send_completion = None;
        self.pending_send_batch_plan = None;
        self.send_include_fee_in_total = false;
        self.send_auto_profiles = true;
        self.send_change_mode = SendChangeMode::WalletDefault;
        self.send_change_output_count = 1;
        self.send_custom_change_address.clear();
        self.advanced_send_window_open = false;
        self.advanced_send_intro_open = false;
        self.advanced_send_intro_never_show = false;
        self.coin_control_window_open = false;
        self.coin_control_window_warmup_frames = 0;
        self.coin_control_filter.clear();
        self.coin_control_label_filter = String::from("all");
        self.send_status = String::from("Enter a destination address and amount.");
        self.mining_status = String::from("Idle");
        self.mining_retry_after = None;
        self.mining_failure_count = 0;
        self.last_mined_height = None;
        self.last_mined_block_hash = None;
        self.last_mined_at_unix = None;
        self.last_error = None;
        self.wallet_management_form.backup_password.zeroize();
        self.wallet_management_form
            .backup_password_confirm
            .zeroize();
        let default_wallet_path = default_wallet_path(self.connection.network())
            .to_string_lossy()
            .into_owned();
        self.wallet_management_form.backup_path = backup_wallet_path(&default_wallet_path);
        self.wallet_management_form.backup_json_path =
            backup_wallet_json_path(&default_wallet_path);
        self.wallet_management_form.backup_text_path =
            backup_wallet_text_path(&default_wallet_path);
        self.wallet_management_form.backup_phrase_qr_path =
            backup_wallet_phrase_qr_path(&default_wallet_path);
        self.wallet_management_form.restore_gap_limit_input = DEFAULT_RESTORE_GAP_LIMIT.to_string();
        self.message_sign_form = MessageSignForm::default();
        self.message_verify_form = MessageVerifyForm::default();
        self.receive_page_tab = ReceivePageTab::RequestPayment;
        self.address_pool_filter = AddressPoolFilter::Unused;
        self.recipient_address_book_filter.clear();
        self.recipient_address_book_open = false;
        self.recipient_address_editor_open = false;
        self.recipient_address_editor_id = None;
        self.recipient_address_editor_label.clear();
        self.recipient_address_editor_address.clear();
        self.recipient_address_editor_notes.clear();
        self.ui_state.wallet_snapshot = Default::default();
        self.view_model.ui_state.wallet_snapshot = Default::default();
    }

    #[allow(dead_code)]
    fn refresh_wallet_cache(&mut self) {
        let Some(_wallet) = self.wallet_ref() else {
            self.wallet_addresses_cache.clear();
            self.wallet_address_index_cache.clear();
            self.wallet_address_digests_cache.clear();
            self.wallet_used_payment_digests_cache.clear();
            self.wallet_owned_utxos_cache.clear();
            self.wallet_utxos_cache.clear();
            self.wallet_activity_cache.clear();
            self.wallet_balance_summary_cache = WalletBalanceSummary::default();
            self.wallet_balance_cache = 0;
            self.receive_addresses.clear();
            self.receive_address_rows.clear();
            self.wallet_discovery_scan_limit = WALLET_DISCOVERY_SCAN_STEPS[0];
            self.wallet_discovery_scan_limit_cached = 0;
            self.current_receive_address = None;
            return;
        };
        if !self.wallet_scan_rpc_ready() {
            return;
        }
        let utxos = match self.connection.request(RpcRequest::ListUtxos) {
            RpcResponse::Utxos(utxos) => utxos,
            RpcResponse::Error(err) => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet utxo refresh deferred error={err}"),
                );
                return;
            }
            other => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet utxo refresh received unexpected response: {other:?}"),
                );
                return;
            }
        };

        if self.wallet_addresses_cache.is_empty()
            || self.wallet_discovery_scan_limit_cached != self.wallet_discovery_scan_limit
        {
            let wallet_addresses = {
                let Some(wallet) = self.wallet_ref() else {
                    return;
                };
                wallet.discovery_addresses_up_to(self.wallet_discovery_scan_limit)
            };
            self.cache_wallet_addresses(wallet_addresses);
        } else if self.wallet_address_index_cache.len() != self.wallet_addresses_cache.len()
            || self.wallet_address_digests_cache.len() != self.wallet_addresses_cache.len()
        {
            self.rebuild_wallet_address_caches();
        }

        let current_height = {
            let status = self.connection.status();
            Self::wallet_scan_height(&status)
        };
        let min_confirmations = self.wallet_min_confirmations();
        let reserved_inputs = match self.mempool_reserved_inputs() {
            Ok(inputs) => inputs,
            Err(err) => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet cache refresh deferred error={err}"),
                );
                self.wallet_cache_dirty = true;
                return;
            }
        };
        let address_locks = &self.wallet_address_digests_cache;
        let mut owned = utxos;
        owned.retain(|utxo| {
            address_locks.contains(&utxo.locking_script)
                && !reserved_inputs.contains(&(utxo.txid, utxo.output_index))
        });
        owned.sort_by(|left, right| {
            right
                .txid
                .cmp(&left.txid)
                .then(right.output_index.cmp(&left.output_index))
        });
        let available_owned = owned
            .iter()
            .filter(|utxo| Self::wallet_policy_allows_utxo(utxo, current_height, min_confirmations))
            .cloned()
            .collect::<Vec<_>>();
        let balance_summary =
            wallet_ledger::summarize_wallet_utxos(&owned, current_height, min_confirmations);
        let available_balance = available_owned.iter().map(|utxo| utxo.value_atoms).sum();
        let activity = match Self::request_wallet_activity_rows(
            &self.connection,
            &self.wallet_addresses_cache,
        ) {
            Ok(activity) => activity,
            Err(err) => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet activity refresh failed error={err}"),
                );
                Vec::new()
            }
        };

        self.wallet_owned_utxos_cache = owned;
        self.refresh_receive_address_rows();
        self.wallet_balance_summary_cache = balance_summary;
        self.wallet_activity_cache = activity;

        self.wallet_utxos_cache = available_owned;
        self.wallet_balance_cache = available_balance;
        self.wallet_balance_summary_cache.available_atoms = available_balance;
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "wallet cache refreshed scan_limit={} addresses={} owned_utxos={} spendable_utxos={} available_atoms={} pending_atoms={} total_atoms={} height={}",
                self.wallet_discovery_scan_limit,
                self.wallet_addresses_cache.len(),
                self.wallet_owned_utxos_cache.len(),
                self.wallet_utxos_cache.len(),
                self.wallet_balance_summary_cache.available_atoms,
                self.wallet_balance_summary_cache.pending_atoms,
                self.wallet_balance_summary_cache.total_atoms,
                current_height
            ),
        );
        let continue_scanning = if self.extend_inactive_profile_recovery() {
            true
        } else if self.active_profile_needs_recovery() {
            self.advance_wallet_discovery_scan_limit()
        } else {
            false
        };
        if !continue_scanning {
            self.wallet_readiness_gate_active = false;
        }
        self.last_wallet_refresh_at = Instant::now();
        self.wallet_cache_dirty = continue_scanning;
    }

    #[cfg(test)]
    fn wallet_balance_atoms(&self) -> u64 {
        self.wallet_balance_cache
    }

    fn active_profile_balance_atoms(&self) -> u64 {
        let Some(wallet) = self.wallet_ref() else {
            return 0;
        };
        self.wallet_utxos_cache
            .iter()
            .filter(|utxo| {
                atho_core::address::authorization_profile_from_locking_script(&utxo.locking_script)
                    == Some(wallet.profile.authorization_profile())
            })
            .fold(0u64, |total, utxo| total.saturating_add(utxo.value_atoms))
    }

    fn wallet_policy_allows_utxo(
        utxo: &UtxoEntry,
        current_height: u64,
        min_confirmations: u64,
    ) -> bool {
        utxo.is_spendable_at(current_height)
            && utxo.confirmation_count(current_height) >= min_confirmations
    }

    #[cfg(test)]
    fn force_wallet_cache_refresh_for_test(&mut self) {
        self.wallet_scan_nonce = self.wallet_scan_nonce.wrapping_add(1);
        self.cancel_wallet_scan_job("forced wallet cache refresh");
        self.wallet_cache_dirty = false;
        self.refresh_wallet_cache();
    }

    #[cfg(test)]
    fn refresh_status_only_for_test(&mut self) -> Result<(), QtError> {
        let status = self.connection.status();
        self.apply_connection_status(status);
        Ok(())
    }

    fn mempool_reserved_inputs(&self) -> Result<HashSet<([u8; 48], u32)>, String> {
        match self.connection.request(RpcRequest::GetMempoolSpentInputs) {
            RpcResponse::MempoolSpentInputs(inputs) => Ok(inputs
                .into_iter()
                .map(|MempoolSpentInput { txid, output_index }| (txid, output_index))
                .collect()),
            RpcResponse::Error(err) => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("mempool reservation lookup failed error={err}"),
                );
                Err(format!(
                    "Cannot verify mempool reservations; transaction creation is paused: {err}"
                ))
            }
            other => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("unexpected mempool reservation response: {other:?}"),
                );
                Err(String::from(
                    "Cannot verify mempool reservations; transaction creation is paused",
                ))
            }
        }
    }

    fn record_locally_submitted_inputs(&mut self, spent_inputs: &[([u8; 48], u32)]) {
        if spent_inputs.is_empty() {
            return;
        }
        let spent_keys = spent_inputs
            .iter()
            .map(|(txid, output_index)| Self::coin_control_key(txid, *output_index))
            .collect::<HashSet<_>>();
        let spent_inputs = spent_inputs.iter().copied().collect::<HashSet<_>>();
        self.wallet_scan_nonce = self.wallet_scan_nonce.wrapping_add(1);
        self.cancel_wallet_scan_job("transaction accepted locally");
        self.wallet_owned_utxos_cache
            .retain(|utxo| !spent_inputs.contains(&(utxo.txid, utxo.output_index)));
        self.wallet_utxos_cache
            .retain(|utxo| !spent_inputs.contains(&(utxo.txid, utxo.output_index)));
        self.coin_control_selected_outpoints
            .retain(|outpoint| !spent_keys.contains(outpoint));
        self.wallet_balance_summary_cache = wallet_ledger::summarize_wallet_utxos(
            &self.wallet_owned_utxos_cache,
            self.view_model.block_count,
            self.wallet_min_confirmations(),
        );
        self.wallet_balance_cache = self
            .wallet_utxos_cache
            .iter()
            .map(|utxo| utxo.value_atoms)
            .sum();
        self.wallet_balance_summary_cache.available_atoms = self.wallet_balance_cache;
        self.refresh_receive_address_rows();
        self.wallet_cache_dirty = true;
    }

    fn spendable_wallet_inputs(
        &self,
        reserved_inputs: &HashSet<([u8; 48], u32)>,
    ) -> Result<Vec<SpendableWalletUtxo>, String> {
        self.spendable_wallet_inputs_for_profile(
            reserved_inputs,
            self.wallet_ref().map(|w| w.profile),
        )
    }

    fn spendable_wallet_inputs_for_profile(
        &self,
        reserved_inputs: &HashSet<([u8; 48], u32)>,
        profile: Option<WalletProfile>,
    ) -> Result<Vec<SpendableWalletUtxo>, String> {
        if self.wallet_utxos_cache.is_empty() {
            return Err(String::from(
                "No cached wallet UTXOs available; wait for the wallet scan to complete",
            ));
        }
        if self.wallet_address_index_cache.is_empty() {
            return Err(String::from(
                "Wallet discovery is still scanning; try again after the refresh completes",
            ));
        }

        let wallet_addresses = &self.wallet_addresses_cache;
        let wallet_address_index_cache = &self.wallet_address_index_cache;
        let mut entries = Vec::new();
        for utxo in &self.wallet_utxos_cache {
            if reserved_inputs.contains(&(utxo.txid, utxo.output_index)) {
                continue;
            }
            let key = Self::coin_control_key(&utxo.txid, utxo.output_index);
            if self
                .coin_control_metadata
                .get(&key)
                .is_some_and(|metadata| metadata.frozen)
            {
                continue;
            }
            let Some(&index) = wallet_address_index_cache.get(&utxo.locking_script) else {
                continue;
            };
            // Candidates are partitioned before selection: consensus does not
            // permit mixing input authorization profiles in one transaction.
            if profile.is_some_and(|profile| wallet_addresses[index].profile != profile)
                || !self
                    .wallet_ref()
                    .is_some_and(|wallet| wallet.supports_profile(wallet_addresses[index].profile))
            {
                continue;
            }
            entries.push(SpendableWalletUtxo {
                address: wallet_addresses[index].clone(),
                utxo: utxo.clone(),
            });
        }
        Ok(entries)
    }

    fn coin_control_key(txid: &[u8; 48], output_index: u32) -> String {
        format!("{}:{output_index}", hex::encode(txid))
    }

    fn coin_control_utxo_key(utxo: &UtxoEntry) -> String {
        Self::coin_control_key(&utxo.txid, utxo.output_index)
    }

    fn path_label(address: &WalletAddress) -> String {
        let prefix = match address.path.kind {
            AddressKind::Receive => 'R',
            AddressKind::Change => 'C',
        };
        format!("{prefix}{:04}", address.path.index)
    }

    fn address_kind_label(address: &WalletAddress) -> &'static str {
        match address.path.kind {
            AddressKind::Receive => "receive",
            AddressKind::Change => "change",
        }
    }

    fn metadata_label_for_utxo(&self, utxo: &UtxoEntry, address: &WalletAddress) -> String {
        let key = Self::coin_control_utxo_key(utxo);
        let stored = self
            .coin_control_metadata
            .get(&key)
            .map(|metadata| metadata.label.trim())
            .unwrap_or_default();
        if !stored.is_empty() {
            return stored.to_owned();
        }
        if utxo.is_coinbase {
            String::from("mining")
        } else if address.path.kind == AddressKind::Change {
            String::from("change")
        } else {
            String::from("fresh")
        }
    }

    fn privacy_status_for_utxo(
        utxo: &UtxoEntry,
        address: &WalletAddress,
        metadata: Option<&CoinControlMetadata>,
    ) -> String {
        if metadata.is_some_and(|metadata| metadata.frozen) {
            return String::from("frozen");
        }
        if metadata.is_some_and(|metadata| metadata.do_not_merge) {
            return String::from("do-not-merge");
        }
        let label = metadata
            .map(|metadata| metadata.label.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if utxo.is_coinbase || label == "mining" {
            String::from("mining")
        } else if label == "exchange" {
            String::from("known-source")
        } else if matches!(label.as_str(), "split" | "private-prepared" | "prepared") {
            String::from("prepared")
        } else if matches!(label.as_str(), "weak-change" | "linked") {
            label
        } else if address.path.kind == AddressKind::Change {
            String::from("change")
        } else {
            String::from("fresh")
        }
    }

    fn wallet_address_for_utxo(&self, utxo: &UtxoEntry) -> Option<&WalletAddress> {
        let index = *self.wallet_address_index_cache.get(&utxo.locking_script)?;
        self.wallet_addresses_cache.get(index)
    }

    pub(crate) fn coin_control_rows(&mut self) -> Vec<CoinControlUtxoRow> {
        // Wallet snapshots already exclude inputs reserved by the mempool. Do not
        // issue another synchronous RPC from the render loop: large coin-control
        // tables otherwise stall the UI once per frame and a transient RPC error
        // incorrectly marks every cached UTXO as unavailable.
        let current_height = self.view_model.block_count;
        let min_confirmations = self.wallet_min_confirmations();
        let filter = self.coin_control_filter.trim().to_ascii_lowercase();
        let label_filter = self.coin_control_label_filter.trim().to_ascii_lowercase();
        let mut rows = Vec::new();
        let mut unavailable_selected = Vec::new();

        for utxo in &self.wallet_owned_utxos_cache {
            let Some(address) = self.wallet_address_for_utxo(utxo) else {
                continue;
            };
            let key = Self::coin_control_utxo_key(utxo);
            let metadata = self.coin_control_metadata.get(&key);
            let frozen = metadata.is_some_and(|metadata| metadata.frozen);
            let do_not_merge = metadata.is_some_and(|metadata| metadata.do_not_merge);
            let confirmations = utxo.confirmation_count(current_height);
            let reserved = false;
            let policy_spendable =
                Self::wallet_policy_allows_utxo(utxo, current_height, min_confirmations);
            let matching_profile = self
                .wallet_ref()
                .is_some_and(|wallet| address.profile == wallet.profile);
            let selectable = policy_spendable && matching_profile && !reserved && !frozen;
            let status = if !matching_profile {
                "other profile"
            } else if frozen {
                "frozen"
            } else if reserved {
                "reserved"
            } else if !utxo.is_spendable_at(current_height) {
                "immature"
            } else if confirmations < min_confirmations {
                "pending"
            } else {
                "spendable"
            };
            let label = self.metadata_label_for_utxo(utxo, address);
            let privacy_status = Self::privacy_status_for_utxo(utxo, address, metadata);
            let coin_type = if utxo.is_coinbase {
                "coinbase"
            } else {
                Self::address_kind_label(address)
            };
            let path_label = Self::path_label(address);
            let label_matches = label_filter.is_empty()
                || label_filter == "all"
                || label.to_ascii_lowercase() == label_filter
                || privacy_status.to_ascii_lowercase() == label_filter
                || coin_type.to_ascii_lowercase() == label_filter
                || status.to_ascii_lowercase() == label_filter;
            if !label_matches {
                continue;
            }
            if !filter.is_empty()
                && !key.to_ascii_lowercase().contains(&filter)
                && !address.address.to_ascii_lowercase().contains(&filter)
                && !path_label.to_ascii_lowercase().contains(&filter)
                && !label.to_ascii_lowercase().contains(&filter)
                && !privacy_status.to_ascii_lowercase().contains(&filter)
            {
                continue;
            }
            if !selectable {
                unavailable_selected.push(key.clone());
            }
            rows.push(CoinControlUtxoRow {
                key: key.clone(),
                amount_atoms: utxo.value_atoms,
                address: address.address.clone(),
                path_label,
                label,
                coin_type: coin_type.to_owned(),
                confirmations,
                status: status.to_owned(),
                privacy_status,
                selected: selectable && self.coin_control_selected_outpoints.contains(&key),
                frozen,
                do_not_merge,
                selectable,
            });
        }
        for key in unavailable_selected {
            self.coin_control_selected_outpoints.remove(&key);
        }

        rows.sort_by(|left, right| {
            right
                .amount_atoms
                .cmp(&left.amount_atoms)
                .then(left.path_label.cmp(&right.path_label))
                .then(left.key.cmp(&right.key))
        });
        rows
    }

    pub(crate) fn set_coin_control_enabled(&mut self, enabled: bool) {
        self.coin_control_enabled = enabled;
        if !enabled {
            self.coin_control_selected_outpoints.clear();
        }
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.pending_send_batch_plan = None;
    }

    pub(crate) fn set_coin_control_selected(&mut self, key: &str, selected: bool) {
        if selected {
            self.coin_control_selected_outpoints.insert(key.to_owned());
        } else {
            self.coin_control_selected_outpoints.remove(key);
        }
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
    }

    pub(crate) fn clear_coin_control_selection(&mut self) {
        self.coin_control_selected_outpoints.clear();
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
    }

    pub(crate) fn set_coin_control_frozen(
        &mut self,
        key: &str,
        frozen: bool,
    ) -> Result<(), String> {
        let metadata = self
            .coin_control_metadata
            .entry(key.to_owned())
            .or_default();
        metadata.frozen = frozen;
        if frozen {
            self.coin_control_selected_outpoints.remove(key);
        }
        self.persist_coin_control_metadata()?;
        self.wallet_cache_dirty = true;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        Ok(())
    }

    pub(crate) fn apply_coin_control_label_to_selected(&mut self) -> Result<(), String> {
        let label = self.coin_control_label_editor.trim().to_owned();
        if label.is_empty() {
            return Err(String::from("Enter a label before applying it"));
        }
        if self.coin_control_selected_outpoints.is_empty() {
            return Err(String::from(
                "Select at least one UTXO before applying a label",
            ));
        }
        for key in self.coin_control_selected_outpoints.clone() {
            self.coin_control_metadata.entry(key).or_default().label = label.clone();
        }
        self.persist_coin_control_metadata()?;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.send_status = format!("Applied label '{label}' to selected UTXOs");
        Ok(())
    }

    pub(crate) fn set_do_not_merge_for_selected(
        &mut self,
        do_not_merge: bool,
    ) -> Result<(), String> {
        if self.coin_control_selected_outpoints.is_empty() {
            return Err(String::from("Select at least one UTXO first"));
        }
        for key in self.coin_control_selected_outpoints.clone() {
            self.coin_control_metadata
                .entry(key)
                .or_default()
                .do_not_merge = do_not_merge;
        }
        self.persist_coin_control_metadata()?;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        Ok(())
    }

    pub(crate) fn selected_coin_control_total_atoms(&self) -> u64 {
        self.wallet_owned_utxos_cache
            .iter()
            .filter(|utxo| {
                self.coin_control_selected_outpoints
                    .contains(&Self::coin_control_utxo_key(utxo))
            })
            .fold(0u64, |sum, utxo| sum.saturating_add(utxo.value_atoms))
    }

    fn coin_control_smart_candidates(&self) -> Result<Vec<SpendableWalletUtxo>, String> {
        let reserved_inputs = self.mempool_reserved_inputs()?;
        let candidates = self.spendable_wallet_inputs(&reserved_inputs)?;
        if candidates.is_empty() {
            Err(String::from(
                "No spendable UTXOs are available for coin control",
            ))
        } else {
            Ok(candidates)
        }
    }

    fn coin_control_select_plan(&mut self, plan: SelectedSpendPlan) {
        self.coin_control_enabled = true;
        self.coin_control_selected_outpoints =
            plan.utxos.iter().map(Self::coin_control_utxo_key).collect();
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
    }

    pub(crate) fn coin_control_select_minimize_change(&mut self) -> Result<(), String> {
        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let change_output_count = self.requested_wallet_change_output_count(recipients.len());
        let candidates = self.coin_control_smart_candidates()?;
        let plan = Self::select_wallet_utxos(
            candidates,
            self.active_network(),
            recipients.len(),
            change_output_count,
            amount,
            self.send_include_fee_in_total,
            None,
        )?
        .ok_or_else(|| String::from("No UTXO set can cover the current send amount"))?;
        self.coin_control_select_plan(plan);
        self.send_status = String::from("Coin control selected a minimize-change input set.");
        Ok(())
    }

    pub(crate) fn coin_control_select_exact_match(&mut self) -> Result<(), String> {
        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let candidates = self.coin_control_smart_candidates()?;
        let plan = Self::select_wallet_utxos(
            candidates,
            self.active_network(),
            recipients.len(),
            0,
            amount,
            self.send_include_fee_in_total,
            None,
        )?
        .filter(|plan| plan.output_count == recipients.len())
        .ok_or_else(|| String::from("No no-change input set fits the current send amount"))?;
        self.coin_control_select_plan(plan);
        self.send_status = String::from("Coin control selected a no-change input set.");
        Ok(())
    }

    pub(crate) fn coin_control_select_spend_one_coin(&mut self) -> Result<(), String> {
        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let change_output_count = self.requested_wallet_change_output_count(recipients.len());
        let mut best = None;
        for candidate in self.coin_control_smart_candidates()? {
            let plan = Self::select_wallet_utxos(
                vec![candidate],
                self.active_network(),
                recipients.len(),
                change_output_count,
                amount,
                self.send_include_fee_in_total,
                None,
            )?;
            if let Some(plan) = plan {
                best = Self::prefer_candidate(best, plan);
            }
        }
        let plan = best.ok_or_else(|| String::from("No single UTXO can cover this send"))?;
        self.coin_control_select_plan(plan);
        self.send_status = String::from("Coin control selected one spendable coin.");
        Ok(())
    }

    pub(crate) fn coin_control_select_prepared_only(&mut self) -> Result<(), String> {
        let mut selected = HashSet::new();
        for candidate in self.coin_control_smart_candidates()? {
            let label = self
                .metadata_label_for_utxo(&candidate.utxo, &candidate.address)
                .to_ascii_lowercase();
            let privacy = Self::privacy_status_for_utxo(
                &candidate.utxo,
                &candidate.address,
                self.coin_control_metadata
                    .get(&Self::coin_control_utxo_key(&candidate.utxo)),
            );
            if matches!(label.as_str(), "split" | "private-prepared" | "prepared")
                || privacy == "prepared"
            {
                selected.insert(Self::coin_control_utxo_key(&candidate.utxo));
            }
        }
        if selected.is_empty() {
            return Err(String::from(
                "No prepared or split UTXOs are currently spendable",
            ));
        }
        self.coin_control_enabled = true;
        self.coin_control_selected_outpoints = selected;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.send_status = String::from("Coin control selected prepared coins only.");
        Ok(())
    }

    pub(crate) fn coin_control_avoid_mining_rewards(&mut self) -> Result<(), String> {
        let spendable = self.coin_control_smart_candidates()?;
        let non_mining = spendable
            .into_iter()
            .filter(|candidate| {
                let label = self
                    .metadata_label_for_utxo(&candidate.utxo, &candidate.address)
                    .to_ascii_lowercase();
                !candidate.utxo.is_coinbase && label != "mining"
            })
            .map(|candidate| Self::coin_control_utxo_key(&candidate.utxo))
            .collect::<HashSet<_>>();
        if non_mining.is_empty() {
            return Err(String::from("All spendable UTXOs are mining rewards"));
        }
        if self.coin_control_selected_outpoints.is_empty() {
            self.coin_control_selected_outpoints = non_mining;
        } else {
            self.coin_control_selected_outpoints
                .retain(|key| non_mining.contains(key));
        }
        self.coin_control_enabled = true;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.send_status = String::from("Coin control is avoiding mining reward UTXOs.");
        Ok(())
    }

    fn spend_candidates_for_send(
        &self,
        spendable_inputs: Vec<SpendableWalletUtxo>,
    ) -> Result<Vec<SpendableWalletUtxo>, String> {
        if !self.coin_control_enabled {
            return Ok(spendable_inputs);
        }
        if self.coin_control_selected_outpoints.is_empty() {
            return Err(String::from(
                "Manual coin control is enabled. Select at least one spendable UTXO.",
            ));
        }
        let available_keys = spendable_inputs
            .iter()
            .map(|entry| Self::coin_control_utxo_key(&entry.utxo))
            .collect::<HashSet<_>>();
        let missing = self
            .coin_control_selected_outpoints
            .iter()
            .filter(|key| !available_keys.contains(*key))
            .count();
        if missing > 0 {
            return Err(String::from(
                "One or more selected UTXOs are frozen, reserved, immature, or no longer spendable.",
            ));
        }
        let selected = spendable_inputs
            .into_iter()
            .filter(|entry| {
                self.coin_control_selected_outpoints
                    .contains(&Self::coin_control_utxo_key(&entry.utxo))
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            Err(String::from(
                "Manual coin control selected no spendable UTXOs.",
            ))
        } else {
            Ok(selected)
        }
    }

    fn select_send_plan(
        &self,
        candidates: Vec<SpendableWalletUtxo>,
        recipient_count: usize,
        change_output_count: usize,
        amount: u64,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<Option<SelectedSpendPlan>, String> {
        if self.coin_control_enabled {
            Self::plan_from_exact_selected_utxos(
                candidates,
                self.active_network(),
                recipient_count,
                change_output_count,
                amount,
                self.send_include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            )
        } else {
            Self::select_wallet_utxos(
                candidates,
                self.active_network(),
                recipient_count,
                change_output_count,
                amount,
                self.send_include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            )
        }
    }

    fn plan_from_exact_selected_utxos(
        candidates: Vec<SpendableWalletUtxo>,
        network: Network,
        recipient_output_count: usize,
        change_output_count: usize,
        amount_atoms: u64,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<Option<SelectedSpendPlan>, String> {
        if recipient_output_count == 0 {
            return Err(String::from("At least one recipient output is required"));
        }
        if recipient_output_count > MAX_STANDARD_OUTPUTS {
            return Err(format!(
                "A transaction can have at most {MAX_STANDARD_OUTPUTS} outputs"
            ));
        }
        if change_output_count > 0
            && recipient_output_count.saturating_add(change_output_count) > MAX_STANDARD_OUTPUTS
        {
            return Err(format!(
                "Recipient and change outputs can total at most {MAX_STANDARD_OUTPUTS}"
            ));
        }
        if candidates.is_empty() {
            return Ok(None);
        }

        let min_output = Self::wallet_min_output_amount_atoms(network);
        let min_change_total = min_output.saturating_mul(change_output_count as u64);
        let mut selected = candidates;
        Self::sort_spend_candidates(&mut selected);
        let total_input_atoms = selected.iter().fold(0u64, |sum, entry| {
            sum.saturating_add(entry.utxo.value_atoms)
        });
        let signer_group_count = selected
            .iter()
            .map(|entry| entry.address.payment_digest)
            .collect::<BTreeSet<_>>()
            .len();
        let profile = selected[0].address.profile.authorization_profile();
        if selected
            .iter()
            .any(|entry| entry.address.profile.authorization_profile() != profile)
        {
            return Err("Select inputs from only one source profile".into());
        }
        let exact = Self::estimate_transaction_shape_for_profile(
            network,
            profile,
            selected.len(),
            recipient_output_count,
            signer_group_count,
            fee_rate_atoms_per_vbyte,
        );
        if !Self::transaction_shape_is_standard(exact) {
            return Ok(None);
        }

        let change_estimate = if change_output_count == 0 {
            None
        } else {
            recipient_output_count
                .checked_add(change_output_count)
                .filter(|output_count| *output_count <= MAX_STANDARD_OUTPUTS)
                .map(|output_count| {
                    Self::estimate_transaction_shape_for_profile(
                        network,
                        profile,
                        selected.len(),
                        output_count,
                        signer_group_count,
                        fee_rate_atoms_per_vbyte,
                    )
                })
        };

        let output_count = if include_fee_in_total {
            let recipient_without_change = amount_atoms.saturating_sub(exact.fee_atoms);
            let raw_change = total_input_atoms.saturating_sub(amount_atoms);
            if total_input_atoms >= amount_atoms
                && raw_change < min_output
                && recipient_without_change >= min_output
            {
                Some(recipient_output_count)
            } else if let Some(change_estimate) = change_estimate {
                let recipient_with_change = amount_atoms.saturating_sub(change_estimate.fee_atoms);
                if total_input_atoms > amount_atoms
                    && raw_change >= min_change_total
                    && recipient_with_change >= min_output
                    && Self::transaction_shape_is_standard(change_estimate)
                {
                    recipient_output_count.checked_add(change_output_count)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            let exact_target = amount_atoms.checked_add(exact.fee_atoms);
            if exact_target.is_some_and(|target| {
                total_input_atoms >= target && total_input_atoms.saturating_sub(target) < min_output
            }) {
                Some(recipient_output_count)
            } else if let Some(change_estimate) = change_estimate {
                amount_atoms
                    .checked_add(change_estimate.fee_atoms)
                    .filter(|target| {
                        total_input_atoms > *target
                            && total_input_atoms.saturating_sub(*target) >= min_change_total
                            && Self::transaction_shape_is_standard(change_estimate)
                    })
                    .and_then(|_| recipient_output_count.checked_add(change_output_count))
            } else {
                None
            }
        };

        let Some(output_count) = output_count else {
            return Ok(None);
        };
        let estimate = if output_count == recipient_output_count {
            exact
        } else {
            change_estimate.expect("change estimate exists")
        };
        Ok(Some(SelectedSpendPlan {
            utxos: selected.iter().map(|entry| entry.utxo.clone()).collect(),
            total_input_atoms,
            output_count,
            signer_group_count,
            transaction_version: 1,
            estimated_fee_atoms: estimate.fee_atoms,
            estimated_raw_size_bytes: estimate.raw_size_bytes,
            estimated_vsize_bytes: estimate.vsize_bytes,
            transaction_count: 1,
            estimated_change_atoms: if output_count > recipient_output_count {
                if include_fee_in_total {
                    total_input_atoms.saturating_sub(amount_atoms)
                } else {
                    total_input_atoms
                        .saturating_sub(amount_atoms)
                        .saturating_sub(estimate.fee_atoms)
                }
            } else {
                0
            },
            selection_kind: CoinSelectionKind::Manual,
            mixes_coinbase_and_regular: selected.iter().any(|entry| entry.utxo.is_coinbase)
                && selected.iter().any(|entry| !entry.utxo.is_coinbase),
        }))
    }

    fn coin_control_warnings_for_utxos(&self, utxos: &[UtxoEntry]) -> Vec<CoinControlWarning> {
        let mut labels = BTreeSet::new();
        let mut address_groups = BTreeSet::new();
        let mut has_mining = false;
        let mut has_exchange = false;
        let mut has_prepared = false;
        let mut has_weak_change = false;
        let mut has_do_not_merge = false;

        for utxo in utxos {
            let Some(address) = self.wallet_address_for_utxo(utxo) else {
                continue;
            };
            let key = Self::coin_control_utxo_key(utxo);
            let metadata = self.coin_control_metadata.get(&key);
            let label = self
                .metadata_label_for_utxo(utxo, address)
                .to_ascii_lowercase();
            let privacy = Self::privacy_status_for_utxo(utxo, address, metadata);
            labels.insert(label.clone());
            address_groups.insert(address.payment_digest);
            has_mining |= utxo.is_coinbase || label == "mining";
            has_exchange |= label == "exchange";
            has_prepared |= matches!(label.as_str(), "split" | "private-prepared" | "prepared")
                || privacy == "prepared";
            has_weak_change |= matches!(privacy.as_str(), "change" | "weak-change" | "linked")
                || label == "weak-change";
            has_do_not_merge |= metadata.is_some_and(|metadata| metadata.do_not_merge);
        }
        let has_non_mining = utxos.iter().any(|utxo| {
            self.wallet_address_for_utxo(utxo).is_some_and(|address| {
                let label = self
                    .metadata_label_for_utxo(utxo, address)
                    .to_ascii_lowercase();
                !utxo.is_coinbase && label != "mining"
            })
        });

        let mut warnings = Vec::new();
        if labels.len() > 1 {
            warnings.push(CoinControlWarning {
                severity: "Medium",
                message: String::from(
                    "You are combining coins from different labels. This can link those histories together on-chain.",
                ),
            });
        }
        if address_groups.len() > 1 {
            warnings.push(CoinControlWarning {
                severity: "Medium",
                message: String::from(
                    "You are spending UTXOs from multiple wallet addresses. This can cluster those addresses.",
                ),
            });
        }
        if has_mining && has_non_mining {
            warnings.push(CoinControlWarning {
                severity: "High",
                message: String::from(
                    "You are combining mining rewards with other funds. This can link mining activity to other wallet history.",
                ),
            });
        } else if has_mining && utxos.len() > 1 {
            warnings.push(CoinControlWarning {
                severity: "High",
                message: String::from(
                    "You are combining mining rewards. This may link separate coinbase payouts together.",
                ),
            });
        }
        if has_exchange && has_prepared {
            warnings.push(CoinControlWarning {
                severity: "High",
                message: String::from(
                    "You are linking exchange-known coins with prepared privacy coins.",
                ),
            });
        }
        if has_weak_change && utxos.len() > 1 {
            warnings.push(CoinControlWarning {
                severity: "Medium",
                message: String::from(
                    "Weak change is being spent with other coins. This can reveal more wallet history.",
                ),
            });
        }
        if has_do_not_merge {
            warnings.push(CoinControlWarning {
                severity: "High",
                message: String::from(
                    "A selected coin is marked do-not-merge. Clear that flag before combining it with unrelated coins.",
                ),
            });
        }
        warnings
    }

    fn privacy_warning_messages_for_plan(&self, utxos: &[UtxoEntry]) -> Vec<String> {
        self.coin_control_warnings_for_utxos(utxos)
            .into_iter()
            .map(|warning| format!("{}: {}", warning.severity, warning.message))
            .collect()
    }

    fn transaction_warning_messages_for_plan(
        &self,
        recipients: &[PreparedSendRecipient],
        utxos: &[UtxoEntry],
    ) -> Vec<String> {
        let mut warnings = self.privacy_warning_messages_for_plan(utxos);
        // Lookup identifiers hash Hash locks; inspect the actual commitment for
        // the same obvious-burn warning on either authorization profile.
        let warning_for_lock = |lock: &[u8]| {
            payment_digest_from_locking_script(lock)
                .or_else(|| slh_commitment_from_locking_script(lock))
                .and_then(|commitment| payment_digest_policy_warning(&commitment))
        };
        for (index, recipient) in recipients.iter().enumerate() {
            if let Some(warning) = warning_for_lock(&recipient.locking_script) {
                warnings.push(format!("High: Recipient {}: {warning}", index + 1));
            }
        }
        if self.send_change_mode == SendChangeMode::Custom {
            if let Ok(destination) = decode_payment_address(
                self.send_custom_change_address.trim(),
                self.connection.network(),
            ) {
                if let Some(warning) = warning_for_lock(&destination.locking_script) {
                    warnings.push(format!("High: Custom change: {warning}"));
                }
            }
        }
        warnings
    }

    fn coin_selection_summary_label(&self, plan: &SelectedSpendPlan) -> String {
        let mode = if self.coin_control_enabled {
            "Manual coin control"
        } else {
            "Automatic selection"
        };
        let change = if plan.estimated_change_atoms == 0 {
            String::from("no change")
        } else {
            format!("{} change", self.format_amount(plan.estimated_change_atoms))
        };
        let mixing = if plan.mixes_coinbase_and_regular {
            "; mixes mining and regular funds"
        } else {
            ""
        };
        format!(
            "{mode} ({}): {} input(s), {} address group(s), estimated fee {}, {change}{mixing}",
            plan.selection_kind.label(),
            plan.utxos.len(),
            plan.signer_group_count,
            self.format_fee_amount(plan.estimated_fee_atoms),
        )
    }

    fn wallet_activity_rows(&self) -> &[WalletActivityRow] {
        &self.wallet_activity_cache
    }

    pub(crate) fn select_wallet_transaction(&mut self, reference: String) {
        self.selected_transaction_reference = Some(reference.clone());
        self.selected_transaction_input_addresses.clear();
        self.selected_transaction_unresolved_inputs = 0;

        let Ok(txid_bytes) = hex::decode(&reference) else {
            self.selected_transaction_unresolved_inputs = 1;
            return;
        };
        let Ok(txid) = <[u8; 48]>::try_from(txid_bytes.as_slice()) else {
            self.selected_transaction_unresolved_inputs = 1;
            return;
        };
        let transaction = match self.connection.request(RpcRequest::GetTransaction { txid }) {
            RpcResponse::Transaction(Some(transaction)) => transaction,
            _ => {
                self.selected_transaction_unresolved_inputs = 1;
                return;
            }
        };
        if transaction.is_coinbase() {
            return;
        }

        let network = self.connection.network();
        if let Some(witness) = transaction.witness_payload() {
            let mut signer_keys = vec![witness.pubkey.as_slice()];
            signer_keys.extend(
                witness
                    .additional_signers
                    .iter()
                    .map(|signer| signer.pubkey.as_slice()),
            );
            let addresses = signer_keys
                .into_iter()
                .filter_map(|public_key| match public_key.len() {
                    FALCON_512_PUBLIC_KEY_BYTES => Some(encode_base56_address(
                        network,
                        &public_key_digest(network, public_key),
                    )),
                    SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES => Some(encode_slh_address(
                        network,
                        &slh_public_key_commitment(network, public_key),
                    )),
                    _ => None,
                })
                .collect::<BTreeSet<_>>();
            if !addresses.is_empty() {
                self.selected_transaction_input_addresses = addresses.into_iter().collect();
                return;
            }
        }

        let mut addresses = BTreeSet::new();
        for input in &transaction.inputs {
            let previous = match self.connection.request(RpcRequest::GetTransaction {
                txid: input.previous_txid,
            }) {
                RpcResponse::Transaction(Some(previous)) => previous,
                _ => {
                    self.selected_transaction_unresolved_inputs = self
                        .selected_transaction_unresolved_inputs
                        .saturating_add(1);
                    continue;
                }
            };
            let Some(output) = previous.outputs.get(input.output_index as usize) else {
                self.selected_transaction_unresolved_inputs = self
                    .selected_transaction_unresolved_inputs
                    .saturating_add(1);
                continue;
            };
            if let Some(address) = visible_payment_address(network, &output.locking_script) {
                addresses.insert(address);
            } else {
                self.selected_transaction_unresolved_inputs = self
                    .selected_transaction_unresolved_inputs
                    .saturating_add(1);
            }
        }
        self.selected_transaction_input_addresses = addresses.into_iter().collect();
    }

    fn wallet_balance_summary(&self) -> &WalletBalanceSummary {
        &self.wallet_balance_summary_cache
    }

    fn wallet_history_addresses(wallet_addresses: &[WalletAddress]) -> Vec<WalletHistoryAddress> {
        wallet_addresses
            .iter()
            .map(|address| WalletHistoryAddress {
                payment_digest: address.payment_digest,
                address: address.address.clone(),
            })
            .collect()
    }

    fn wallet_activity_row_from_rpc(entry: RpcWalletActivityEntry) -> WalletActivityRow {
        let status = match entry.status {
            RpcWalletActivityStatus::Pending => WalletActivityStatus::Pending,
            RpcWalletActivityStatus::Confirmed => WalletActivityStatus::Confirmed,
            RpcWalletActivityStatus::Reorged => WalletActivityStatus::Reorged,
            RpcWalletActivityStatus::Conflicted => WalletActivityStatus::Conflicted,
        };
        WalletActivityRow {
            when: entry
                .timestamp_unix
                .map(|timestamp| {
                    let formatted = recent_blocks::local_timestamp(timestamp);
                    formatted.chars().take(16).collect()
                })
                .unwrap_or_else(|| match status {
                    WalletActivityStatus::Confirmed => format!("H{}", entry.height),
                    _ => status.label().to_string(),
                }),
            timestamp_unix: entry.timestamp_unix,
            wallet_addresses: entry.wallet_addresses,
            external_output_addresses: entry.external_output_addresses,
            outputs: entry.outputs,
            fee_atoms: entry.fee_atoms,
            reorg_details: entry.reorg_details,
            height: entry.height,
            pending: entry.pending,
            status,
            confirmations: entry.confirmations,
            settlement_confirmations_required: entry.settlement_confirmations_required,
            settlement_eligible: entry.settlement_eligible,
            settlement_quarantined: entry.settlement_quarantined,
            settlement_quarantine_reason: entry.settlement_quarantine_reason,
            fast_settlement_eligible: entry.fast_settlement_eligible,
            fast_settlement_status: entry.fast_settlement_status,
            kind: match entry.kind {
                RpcWalletActivityKind::Mined => WalletActivityKind::Mined,
                RpcWalletActivityKind::Received => WalletActivityKind::Received,
                RpcWalletActivityKind::Sent => WalletActivityKind::Sent,
            },
            label: entry.label,
            amount_atoms: entry.amount_atoms,
            reference: hex::encode(entry.txid),
        }
    }

    fn request_wallet_activity_rows(
        connection: &ReadOnlyNodeConnection,
        wallet_addresses: &[WalletAddress],
    ) -> Result<Vec<WalletActivityRow>, String> {
        match connection.request(RpcRequest::GetWalletActivity {
            addresses: Self::wallet_history_addresses(wallet_addresses),
        }) {
            RpcResponse::WalletActivity(entries) => {
                let mut rows = entries
                    .into_iter()
                    .map(Self::wallet_activity_row_from_rpc)
                    .collect::<Vec<_>>();
                Self::sort_wallet_activity_rows(&mut rows);
                Ok(rows)
            }
            RpcResponse::Error(err) => Err(format!("wallet activity lookup failed: {err}")),
            other => Err(format!("unexpected wallet activity response: {other:?}")),
        }
    }

    fn refresh_receive_address_rows(&mut self) {
        let current_lock = self
            .current_receive_address
            .as_ref()
            .map(|address| address.locking_script.clone());
        self.receive_address_rows = Self::build_receive_address_rows(
            &self.wallet_addresses_cache,
            &self.wallet_owned_utxos_cache,
            &self.wallet_used_payment_digests_cache,
            current_lock,
        );
        if let Some(profile) = self.wallet_ref().map(|wallet| wallet.profile) {
            self.receive_address_rows
                .retain(|row| row.address.profile == profile);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_wallet_scan_snapshot(
        connection: ReadOnlyNodeConnection,
        wallet_addresses_cache: Vec<WalletAddress>,
        receive_addresses: Vec<WalletAddress>,
        scan_start_status: ConnectionStatus,
        wallet_scan_nonce: u64,
        scan_limit: usize,
        min_confirmations: u64,
        cancel_requested: Arc<AtomicBool>,
    ) -> Result<WalletScanOutcome, String> {
        if cancel_requested.load(Ordering::Acquire) {
            return Err(String::from("wallet scan cancelled"));
        }
        let history_addresses = Self::wallet_history_addresses(&wallet_addresses_cache);
        let mut cursor = 0usize;
        let mut utxos = Vec::new();
        let mut activity = Vec::new();
        let mut used_payment_digests = HashSet::new();
        let mut activity_complete = true;
        let mut first_page_status = None;
        let mut chain_changed_between_pages = false;
        let mut mempool_changed_between_pages = false;
        let (current_height, tip_hash, mempool_fingerprint) = loop {
            if cancel_requested.load(Ordering::Acquire) {
                return Err(String::from("wallet scan cancelled"));
            }
            let page_end = cursor
                .saturating_add(WALLET_SCAN_RPC_PAGE_SIZE)
                .min(history_addresses.len());
            let page_addresses = history_addresses[cursor..page_end].to_vec();
            let mut result_cursor = 0usize;
            let page_status = loop {
                if cancel_requested.load(Ordering::Acquire) {
                    return Err(String::from("wallet scan cancelled"));
                }
                let snapshot = match connection.request(RpcRequest::GetWalletScanSnapshotPage {
                    addresses: page_addresses.clone(),
                    cursor,
                    limit: WALLET_SCAN_RPC_PAGE_SIZE,
                    total_address_count: history_addresses.len(),
                    result_cursor,
                    result_limit: 64,
                }) {
                    RpcResponse::WalletScanSnapshot(snapshot) => snapshot,
                    RpcResponse::Error(err) => {
                        return Err(format!("wallet snapshot lookup failed: {err}"));
                    }
                    other => {
                        return Err(format!("unexpected wallet snapshot response: {other:?}"));
                    }
                };
                let WalletScanSnapshot {
                    height,
                    tip_hash: page_tip_hash,
                    mempool_fingerprint: page_mempool_fingerprint,
                    scan_cursor,
                    next_scan_cursor,
                    result_cursor: response_result_cursor,
                    next_result_cursor,
                    used_payment_digests: page_used_payment_digests,
                    owned_unspent_outputs,
                    activity: page_activity,
                    activity_complete: page_activity_complete,
                    ..
                } = snapshot;
                if scan_cursor != cursor || response_result_cursor != result_cursor {
                    return Err(String::from("wallet snapshot cursor mismatch"));
                }
                let page_status = (height, page_tip_hash, page_mempool_fingerprint);
                if let Some((first_height, first_tip, first_mempool)) = first_page_status {
                    chain_changed_between_pages |=
                        first_height != height || first_tip != page_tip_hash;
                    mempool_changed_between_pages |= first_mempool != page_mempool_fingerprint;
                } else {
                    first_page_status = Some(page_status);
                }
                activity_complete &= page_activity_complete;
                used_payment_digests.extend(page_used_payment_digests);
                utxos.extend(owned_unspent_outputs);
                activity.extend(page_activity);
                if let Some(next_result_cursor) = next_result_cursor {
                    if next_result_cursor <= result_cursor {
                        return Err(String::from("wallet result cursor did not advance"));
                    }
                    result_cursor = next_result_cursor;
                    continue;
                }
                if let Some(next_cursor) = next_scan_cursor {
                    if next_cursor <= cursor {
                        return Err(String::from("wallet snapshot cursor did not advance"));
                    }
                    cursor = next_cursor;
                } else {
                    cursor = history_addresses.len();
                }
                break page_status;
            };
            if cursor >= history_addresses.len() {
                break page_status;
            }
        };

        if cancel_requested.load(Ordering::Acquire) {
            return Err(String::from("wallet scan cancelled"));
        }
        let address_locks = wallet_addresses_cache
            .iter()
            .map(|address| address.locking_script.clone())
            .collect::<HashSet<_>>();
        // The server already scopes these rows to the requested addresses. Keep
        // a cheap defensive filter, but do it serially: scheduling a global
        // Rayon job here made wallet refresh contend with validation and the UI
        // on low-core machines for a simple hash lookup per row.
        let mut owned = utxos;
        owned.retain(|utxo| address_locks.contains(&utxo.locking_script));
        owned.sort_by(|left, right| {
            right
                .txid
                .cmp(&left.txid)
                .then(right.output_index.cmp(&left.output_index))
        });
        owned.dedup_by(|left, right| {
            left.txid == right.txid && left.output_index == right.output_index
        });
        let available_owned = owned
            .iter()
            .filter(|utxo| Self::wallet_policy_allows_utxo(utxo, current_height, min_confirmations))
            .cloned()
            .collect::<Vec<_>>();
        let balance_summary =
            wallet_ledger::summarize_wallet_utxos(&owned, current_height, min_confirmations);
        let available_balance = available_owned.iter().map(|utxo| utxo.value_atoms).sum();
        let mut wallet_activity_cache = activity
            .into_iter()
            .map(Self::wallet_activity_row_from_rpc)
            .collect::<Vec<_>>();
        Self::sort_wallet_activity_rows(&mut wallet_activity_cache);
        if cancel_requested.load(Ordering::Acquire) {
            return Err(String::from("wallet scan cancelled"));
        }
        let (mut chain_changed_during_scan, mut mempool_changed_during_scan) =
            Self::wallet_scan_churn_flags(
                &scan_start_status,
                current_height,
                tip_hash,
                mempool_fingerprint,
            );
        chain_changed_during_scan |= chain_changed_between_pages;
        mempool_changed_during_scan |= mempool_changed_between_pages;

        Ok(WalletScanOutcome {
            wallet_scan_nonce,
            scan_limit,
            wallet_addresses_cache,
            used_payment_digests,
            receive_addresses,
            wallet_owned_utxos_cache: owned,
            wallet_utxos_cache: available_owned,
            wallet_balance_cache: available_balance,
            wallet_balance_summary_cache: balance_summary,
            wallet_activity_cache,
            wallet_activity_complete: activity_complete,
            mempool_changed_during_scan,
            chain_changed_during_scan,
        })
    }

    fn sort_wallet_activity_rows(rows: &mut [WalletActivityRow]) {
        rows.sort_by(|left, right| {
            right
                .timestamp_unix
                .cmp(&left.timestamp_unix)
                .then_with(|| right.height.cmp(&left.height))
                .then_with(|| right.pending.cmp(&left.pending))
                .then_with(|| left.status.sort_rank().cmp(&right.status.sort_rank()))
                .then_with(|| right.reference.cmp(&left.reference))
        });
    }

    fn wallet_scan_churn_flags(
        scan_start_status: &ConnectionStatus,
        snapshot_height: u64,
        snapshot_tip_hash: [u8; 48],
        snapshot_mempool_fingerprint: [u8; 32],
    ) -> (bool, bool) {
        // Long scans can overlap mining or sync progress; mark that churn so
        // the UI can keep the cache dirty and queue a follow-up scan.
        let chain_changed = scan_start_status.block_count != snapshot_height
            || scan_start_status.tip_hash != snapshot_tip_hash;
        let mempool_changed = scan_start_status.mempool_fingerprint != snapshot_mempool_fingerprint;
        (chain_changed, mempool_changed)
    }

    fn cache_wallet_addresses(&mut self, wallet_addresses: Vec<WalletAddress>) {
        self.wallet_addresses_cache = wallet_addresses;
        self.wallet_discovery_scan_limit_cached = self.wallet_discovery_scan_limit;
        self.rebuild_wallet_address_caches();
    }

    fn rebuild_wallet_address_caches(&mut self) {
        self.wallet_address_index_cache.clear();
        self.wallet_address_digests_cache.clear();
        for (index, address) in self.wallet_addresses_cache.iter().enumerate() {
            self.wallet_address_index_cache
                .insert(address.locking_script.clone(), index);
            self.wallet_address_digests_cache
                .insert(address.locking_script.clone());
        }
    }

    fn append_generated_address(&mut self, address: WalletAddress) {
        let index = self.wallet_addresses_cache.len();
        self.wallet_addresses_cache.push(address.clone());
        self.wallet_address_index_cache
            .insert(address.locking_script.clone(), index);
        self.wallet_address_digests_cache
            .insert(address.locking_script.clone());

        let (utxo_count, total_atoms) = self
            .wallet_owned_utxos_cache
            .iter()
            .filter_map(|utxo| {
                (utxo.locking_script == address.locking_script).then_some(utxo.value_atoms)
            })
            .fold((0usize, 0u64), |(count, total), value_atoms| {
                (count.saturating_add(1), total.saturating_add(value_atoms))
            });

        if Self::should_show_address_pool_row(&address, utxo_count) {
            for row in &mut self.receive_address_rows {
                if address.path.kind == AddressKind::Receive {
                    row.is_current = false;
                }
            }
            self.receive_address_rows.push(ReceiveAddressRow {
                address: address.clone(),
                used: utxo_count > 0,
                utxo_count,
                total_atoms,
                is_current: address.path.kind == AddressKind::Receive,
            });
        }
    }

    fn should_show_address_pool_row(address: &WalletAddress, utxo_count: usize) -> bool {
        address.path.kind == AddressKind::Receive
            || (address.path.kind == AddressKind::Change && utxo_count > 0)
    }

    fn build_receive_address_rows(
        wallet_addresses: &[WalletAddress],
        owned_utxos: &[UtxoEntry],
        used_payment_digests: &HashSet<[u8; 32]>,
        current_lock: Option<Vec<u8>>,
    ) -> Vec<ReceiveAddressRow> {
        let mut usage_by_lock: HashMap<Vec<u8>, (usize, u64)> = HashMap::new();
        for utxo in owned_utxos {
            let entry = usage_by_lock
                .entry(utxo.locking_script.clone())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(utxo.value_atoms);
        }

        wallet_addresses
            .iter()
            .filter_map(|address| {
                let (utxo_count, total_atoms) = usage_by_lock
                    .get(&address.locking_script)
                    .copied()
                    .unwrap_or((0, 0));
                Self::should_show_address_pool_row(address, utxo_count).then(|| ReceiveAddressRow {
                    address: address.clone(),
                    used: utxo_count > 0 || used_payment_digests.contains(&address.payment_digest),
                    utxo_count,
                    total_atoms,
                    is_current: address.path.kind == AddressKind::Receive
                        && current_lock.as_ref() == Some(&address.locking_script),
                })
            })
            .collect()
    }

    fn refresh_wallet_address_views(&mut self) {
        self.wallet_addresses_cache.clear();
        self.wallet_address_index_cache.clear();
        self.wallet_address_digests_cache.clear();
        self.wallet_used_payment_digests_cache.clear();
        self.wallet_owned_utxos_cache.clear();
        self.wallet_utxos_cache.clear();
        self.wallet_activity_cache.clear();
        self.wallet_balance_summary_cache = WalletBalanceSummary::default();
        self.wallet_balance_cache = 0;
        self.receive_addresses.clear();
        self.receive_address_rows.clear();
    }

    fn start_wallet_scan_job(&mut self) {
        if !self.has_active_wallet()
            || self.wallet_scan_job.is_some()
            || !self.wallet_scan_rpc_ready()
        {
            return;
        }

        let locked_public_scan = self.wallet.is_none();
        if locked_public_scan && self.wallet_addresses_cache.is_empty() {
            return;
        }
        let scan_limit = if locked_public_scan {
            self.wallet_discovery_scan_limit_cached
        } else {
            self.wallet_discovery_scan_limit
        };
        let reuse_cached_addresses = locked_public_scan
            || (self.wallet_discovery_scan_limit_cached == scan_limit
                && !self.wallet_addresses_cache.is_empty());
        let wallet_addresses_cache = if reuse_cached_addresses {
            self.wallet_addresses_cache.clone()
        } else {
            Vec::new()
        };
        let wallet_for_scan = if reuse_cached_addresses {
            None
        } else {
            self.wallet_ref().cloned()
        };
        let connection = self.connection.clone();
        let wallet_scan_nonce = self.wallet_scan_nonce;
        let min_confirmations = self.wallet_min_confirmations();
        let cancel_requested = Arc::new(AtomicBool::new(false));
        let worker_cancel_requested = Arc::clone(&cancel_requested);
        let (sender, receiver) = mpsc::channel();

        thread::spawn(move || {
            if worker_cancel_requested.load(Ordering::Acquire) {
                let _ = sender.send(Err(String::from("wallet scan cancelled")));
                return;
            }
            let scan_start_status = connection.status();
            let wallet_addresses_cache = if let Some(wallet) = wallet_for_scan {
                wallet.discovery_addresses_up_to_while(scan_limit, || {
                    worker_cancel_requested.load(Ordering::Acquire)
                })
            } else {
                wallet_addresses_cache
            };
            if worker_cancel_requested.load(Ordering::Acquire) {
                let _ = sender.send(Err(String::from("wallet scan cancelled")));
                return;
            }
            let receive_addresses = wallet_addresses_cache
                .iter()
                .filter(|address| address.path.kind == AddressKind::Receive)
                .take(RECEIVE_ADDRESS_LIST_LIMIT)
                .cloned()
                .collect::<Vec<_>>();
            let result = Self::build_wallet_scan_snapshot(
                connection,
                wallet_addresses_cache,
                receive_addresses,
                scan_start_status,
                wallet_scan_nonce,
                scan_limit,
                min_confirmations,
                worker_cancel_requested,
            );
            let _ = sender.send(result);
        });

        self.wallet_scan_job = Some(WalletScanJob {
            started_at: Instant::now(),
            cancel_requested,
            receiver,
        });
        self.wallet_cache_dirty = false;
    }

    fn cancel_wallet_scan_job(&mut self, reason: &str) {
        let Some(job) = self.wallet_scan_job.take() else {
            return;
        };
        job.cancel_requested.store(true, Ordering::Release);
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!("wallet scan cancelled reason={reason}"),
        );
    }

    fn apply_wallet_scan_outcome(&mut self, outcome: WalletScanOutcome) {
        if outcome.wallet_scan_nonce != self.wallet_scan_nonce || !self.has_active_wallet() {
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!(
                    "wallet scan outcome discarded stale_nonce={} current_nonce={}",
                    outcome.wallet_scan_nonce, self.wallet_scan_nonce
                ),
            );
            return;
        }

        self.cache_wallet_addresses(outcome.wallet_addresses_cache);
        self.wallet_used_payment_digests_cache = outcome.used_payment_digests;
        self.receive_addresses = outcome.receive_addresses;
        self.wallet_owned_utxos_cache = outcome.wallet_owned_utxos_cache;
        self.wallet_utxos_cache = outcome.wallet_utxos_cache;
        self.wallet_balance_cache = outcome.wallet_balance_cache;
        self.wallet_balance_summary_cache = outcome.wallet_balance_summary_cache;
        self.wallet_activity_cache = outcome.wallet_activity_cache;
        self.wallet_scan_retry_after = None;
        self.wallet_scan_failure_count = 0;
        self.refresh_receive_address_rows();
        let continue_scanning = if self.extend_inactive_profile_recovery() {
            true
        } else if self.active_profile_needs_recovery() {
            self.advance_wallet_discovery_scan_limit()
        } else {
            false
        };
        self.wallet_cache_dirty = self.wallet_cache_dirty
            || continue_scanning
            || outcome.mempool_changed_during_scan
            || outcome.chain_changed_during_scan;
        if !continue_scanning {
            self.wallet_readiness_gate_active = false;
        }
        self.last_wallet_refresh_at = Instant::now();
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "wallet cache refreshed scan_limit={} addresses={} owned_utxos={} spendable_utxos={} available_atoms={} pending_atoms={} total_atoms={} activity_complete={} mempool_changed_during_scan={} chain_changed_during_scan={}",
                outcome.scan_limit,
                self.wallet_addresses_cache.len(),
                self.wallet_owned_utxos_cache.len(),
                self.wallet_utxos_cache.len(),
                self.wallet_balance_summary_cache.available_atoms,
                self.wallet_balance_summary_cache.pending_atoms,
                self.wallet_balance_summary_cache.total_atoms,
                outcome.wallet_activity_complete,
                outcome.mempool_changed_during_scan,
                outcome.chain_changed_during_scan
            ),
        );
    }

    fn poll_wallet_scan_job(&mut self) {
        let Some(job) = self.wallet_scan_job.take() else {
            return;
        };

        match job.receiver.try_recv() {
            Ok(Ok(outcome)) => {
                self.apply_wallet_scan_outcome(outcome);
            }
            Ok(Err(err)) => {
                if err.contains("wallet scan cancelled") {
                    self.wallet_cache_dirty = true;
                    self.release_wallet_readiness_gate("wallet scan cancelled");
                    self.last_wallet_refresh_at = Instant::now();
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!("wallet scan cancelled error={err}"),
                    );
                    return;
                }
                if err.contains("node RPC is not ready")
                    || err.contains("backend state changed during refresh")
                {
                    self.wallet_cache_dirty = true;
                    self.release_wallet_readiness_gate("wallet scan deferred");
                    self.schedule_wallet_scan_retry("wallet scan deferred");
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!("wallet scan deferred error={err}"),
                    );
                    return;
                }
                self.wallet_cache_dirty = true;
                self.wallet_readiness_gate_active = false;
                self.schedule_wallet_scan_retry("wallet scan worker failed");
                self.last_error = Some(err.clone());
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet scan worker failed error={err}"),
                );
            }
            Err(mpsc::TryRecvError::Empty) => {
                if self.wallet_readiness_gate_active
                    && job.started_at.elapsed() >= WALLET_READINESS_GATE_TIMEOUT
                {
                    self.release_wallet_readiness_gate("wallet initial scan still running");
                }
                self.wallet_scan_job = Some(job);
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.wallet_cache_dirty = true;
                self.wallet_readiness_gate_active = false;
                self.schedule_wallet_scan_retry("wallet scan worker disconnected");
                self.last_error = Some(String::from("wallet scan worker disconnected"));
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    "wallet scan worker disconnected error=channel closed",
                );
            }
        }

        if self.wallet_scan_job.is_none() {
            let elapsed = job.started_at.elapsed();
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!("wallet scan job finished in {}ms", elapsed.as_millis()),
            );
        }
    }

    fn refresh_wallet_cache_if_needed(&mut self) {
        self.poll_wallet_scan_job();
        if !self.wallet_cache_dirty || !self.has_active_wallet() {
            return;
        }
        if !self.wallet_scan_rpc_ready() {
            self.cancel_wallet_scan_job("wallet scan RPC not ready");
            self.release_wallet_readiness_gate("wallet scan RPC not ready");
            return;
        }
        if let Some(retry_after) = self.wallet_scan_retry_after {
            if Instant::now() < retry_after {
                return;
            }
            self.wallet_scan_retry_after = None;
        }
        if self.last_wallet_refresh_at.elapsed() < Duration::from_millis(250) {
            return;
        }
        self.start_wallet_scan_job();
    }

    fn schedule_wallet_scan_retry(&mut self, reason: &str) {
        self.wallet_scan_failure_count = self.wallet_scan_failure_count.saturating_add(1);
        let shift = self.wallet_scan_failure_count.saturating_sub(1).min(5);
        let factor = 1u32 << shift;
        let delay = WALLET_SCAN_BACKOFF_BASE
            .checked_mul(factor)
            .unwrap_or(WALLET_SCAN_BACKOFF_MAX)
            .min(WALLET_SCAN_BACKOFF_MAX);
        self.wallet_scan_retry_after = Instant::now().checked_add(delay);
        self.last_wallet_refresh_at = Instant::now();
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "wallet scan retry scheduled reason={} delay_ms={} failures={}",
                reason,
                delay.as_millis(),
                self.wallet_scan_failure_count
            ),
        );
    }

    fn release_wallet_readiness_gate(&mut self, reason: &str) {
        if !self.wallet_readiness_gate_active {
            return;
        }
        self.wallet_readiness_gate_active = false;
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!("wallet readiness gate released reason={reason}"),
        );
    }

    fn wallet_scan_rpc_ready(&self) -> bool {
        self.ui_state.connected && self.view_model.running && self.view_model.chain_synced()
    }

    fn wallet_scan_height(status: &ConnectionStatus) -> u64 {
        // Wallet maturity and spendability must follow the local canonical chain height.
        // Peer-advertised best height is useful for display, but it must not make immature
        // outputs appear spendable before the node has actually advanced its own tip.
        status.block_count
    }

    #[cfg(test)]
    fn wallet_chain_snapshot_token(status: &ConnectionStatus) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(
            status.network.id().len() + core::mem::size_of::<u64>() + status.tip_hash.len(),
        );
        preimage.extend_from_slice(status.network.id().as_bytes());
        preimage.extend_from_slice(&status.block_count.to_be_bytes());
        preimage.extend_from_slice(&status.tip_hash);
        sha3_256(&preimage)
    }

    fn start_wallet_preparation_job<F>(&mut self, stage: &str, worker: F)
    where
        F: FnOnce(mpsc::Sender<WalletPreparationEvent>) -> Result<WalletPreparationOutcome, String>
            + Send
            + 'static,
    {
        if self.wallet_preparation_job.is_some() {
            self.last_error = Some(String::from("wallet preparation already in progress"));
            return;
        }

        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = worker(sender.clone());
            let _ = sender.send(WalletPreparationEvent::Finished(Box::new(result)));
        });

        let now = Instant::now();
        self.wallet_preparation_job = Some(WalletPreparationJob {
            started_at: now,
            last_progress_at: now,
            receiver,
        });
        self.wallet_preparation_stage = stage.to_owned();
        self.wallet_preparation_progress = 0.0;
        self.wallet_preparation_completed = 0;
        self.wallet_preparation_total = 0;
        self.wallet_preparation_return_tab = None;
        self.prepared_receive = None;
        self.last_error = None;
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!("wallet preparation started stage={stage}"),
        );
    }

    fn poll_wallet_preparation_job(&mut self) {
        let Some(mut job) = self.wallet_preparation_job.take() else {
            return;
        };

        let completed_result = loop {
            match job.receiver.try_recv() {
                Ok(WalletPreparationEvent::ReceiveAddress(result)) => {
                    self.prepared_receive = Some(*result);
                }
                Ok(WalletPreparationEvent::MiningRewardAddress(address)) => {
                    self.mining_rotation_reward = Some(address);
                }
                Ok(WalletPreparationEvent::Progress {
                    stage,
                    completed,
                    total,
                }) => {
                    job.last_progress_at = Instant::now();
                    self.wallet_preparation_stage = stage;
                    self.wallet_preparation_completed = completed;
                    self.wallet_preparation_total = total;
                    self.wallet_preparation_progress = if total == 0 {
                        0.0
                    } else {
                        (completed as f32 / total as f32).clamp(0.0, 1.0)
                    };
                }
                Ok(WalletPreparationEvent::Finished(result)) => {
                    break *result;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if job.last_progress_at.elapsed() >= WALLET_PREPARATION_STALL_TIMEOUT {
                        // A slow worker may still be saving a wallet. Never detach it and
                        // admit a second writer merely because key generation is slow.
                        self.last_error = Some(String::from(
                            "Wallet preparation is taking longer than expected. Keep this window open; wallet actions remain protected.",
                        ));
                    }
                    self.wallet_preparation_job = Some(job);
                    return;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.prepared_receive = None;
                    if self.mining_rotation_reward.take().is_some() {
                        self.ui_state.generate_coins = false;
                    }
                    self.last_error = Some(String::from("wallet preparation worker disconnected"));
                    self.wallet_preparation_stage = String::from("Wallet preparation failed");
                    self.wallet_preparation_progress = 0.0;
                    self.wallet_preparation_completed = 0;
                    self.wallet_preparation_total = 0;
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        "wallet preparation worker disconnected error=channel closed",
                    );
                    return;
                }
            }
        };

        let elapsed = job.started_at.elapsed();
        self.wallet_preparation_job = None;
        let rotated_reward = self.mining_rotation_reward.take();
        let prepared_receive = self.prepared_receive.take();
        let return_tab = self.wallet_preparation_return_tab.take();
        match completed_result {
            Ok(mut outcome) => {
                self.last_error = None;
                self.wallet_preparation_stage = String::from("Wallet ready");
                self.wallet_preparation_progress = 1.0;
                self.wallet_preparation_completed = self.wallet_preparation_total;
                if rotated_reward.is_some() {
                    // Same-wallet exclusive save, not a wallet switch. The worker
                    // persisted the reservation before publishing the payout.
                    let valid = self.wallet_locked
                        && self.wallet_file_lock.is_some()
                        && self.wallet_path_matches(&outcome.wallet_path)
                        && outcome.wallet.network == self.active_network()
                        && rotated_reward.as_ref().is_some_and(|reward| {
                            !reward.is_empty()
                                && outcome
                                    .wallet_addresses
                                    .iter()
                                    .any(|a| &a.address == reward)
                        });
                    if !valid {
                        self.ui_state.generate_coins = false;
                        self.last_error = Some(
                            "Reward rotation no longer matches the locked wallet; mining stopped"
                                .into(),
                        );
                        return;
                    }
                    self.cancel_wallet_scan_job("reward address reserved");
                    self.cache_wallet_addresses(outcome.wallet_addresses);
                    self.wallet = Some(outcome.wallet);
                    self.wallet_session_password = Some(outcome.wallet_password);
                    self.wallet_locked = false;
                    self.wallet_cache_dirty = true;
                    self.wallet_readiness_gate_active = false;
                    // Background mining is not user activity: preserve the
                    // configured idle-lock deadline.
                } else {
                    self.load_or_create_wallet_with_addresses(
                        outcome.wallet,
                        outcome.wallet_addresses,
                        outcome.wallet_path,
                        outcome.wallet_file_lock,
                        std::mem::take(&mut *outcome.wallet_password),
                        outcome.registry_entry,
                    );
                }
                if self.wallet.is_some() {
                    if let Some(tab) = return_tab.filter(|_| rotated_reward.is_none()) {
                        self.active_tab = tab;
                    }
                    if let Some(prepared) = prepared_receive {
                        self.current_receive_address = Some(prepared.address);
                        if let Some(mut request) = prepared.request {
                            request.sequence = self
                                .requested_payments
                                .iter()
                                .map(|r| r.sequence)
                                .max()
                                .unwrap_or(0)
                                + 1;
                            self.selected_receive_request = Some(request.sequence);
                            self.requested_payments.push(request);
                            self.receive_amount.clear();
                            self.receive_message.clear();
                        }
                        self.receive_label.clear();
                        self.send_status = "Receive address saved and ready".into();
                    }
                }
                if let Some(address) = rotated_reward {
                    if address.is_empty() {
                        self.ui_state.generate_coins = false;
                        self.last_error =
                            Some("Reward-address rotation did not complete; mining stopped".into());
                    } else if self.wallet.is_none() {
                        self.ui_state.generate_coins = false;
                        self.last_error =
                            Some("Rotated wallet could not be loaded; mining stopped".into());
                    } else if let Err(error) = self.persist_mining_reward_address_config(&address) {
                        self.ui_state.generate_coins = false;
                        self.last_error = Some(format!(
                            "Could not save the rotated reward address: {error}"
                        ));
                    } else if self.ui_state.generate_coins {
                        self.start_mining_job();
                    }
                }
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("wallet preparation finished in {}ms", elapsed.as_millis()),
                );
            }
            Err(err) => {
                if rotated_reward.is_some() {
                    self.ui_state.generate_coins = false;
                }
                self.wallet_preparation_stage = String::from("Wallet preparation failed");
                self.wallet_preparation_progress = 0.0;
                self.wallet_preparation_completed = 0;
                self.wallet_preparation_total = 0;
                self.last_error = Some(err.clone());
                if !self.wallet_unlock_form.wallet_path.is_empty() {
                    self.wallet_unlock_form.open = true;
                }
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!(
                        "wallet preparation failed error={err} elapsed_ms={}",
                        elapsed.as_millis()
                    ),
                );
            }
        }
    }

    fn inactive_profile_recovery_target(
        profile: atho_core::address::AuthorizationProfile,
        window: usize,
        addresses: &[WalletAddress],
        owned: &[UtxoEntry],
        used: &HashSet<[u8; 32]>,
    ) -> Option<usize> {
        if window == 0 || window >= MAX_WALLET_DISCOVERY_SCAN_LIMIT {
            return None;
        }
        // Large mining wallets can have many rewards per owner. Do not scan
        // every UTXO again for every address on the UI refresh path.
        let funded_locks: HashSet<&[u8]> = owned
            .iter()
            .map(|utxo| utxo.locking_script.as_slice())
            .collect();
        let highest_used = addresses
            .iter()
            .filter(|address| {
                address.profile.authorization_profile() == profile
                    && (used.contains(&address.payment_digest)
                        || funded_locks.contains(address.locking_script.as_slice()))
            })
            .map(|address| address.path.index.saturating_add(1) as usize)
            .max()?;
        let needed = highest_used.saturating_add(Self::profile_recovery_gap(profile));
        (needed > window).then(|| {
            window
                .saturating_mul(2)
                .max(needed)
                .min(MAX_WALLET_DISCOVERY_SCAN_LIMIT)
        })
    }

    fn profile_recovery_gap(profile: atho_core::address::AuthorizationProfile) -> usize {
        match profile {
            atho_core::address::AuthorizationProfile::StandardFalcon512 => 32,
            atho_core::address::AuthorizationProfile::HashSlhDsaShake128s => 16,
        }
    }

    fn active_profile_needs_recovery(&self) -> bool {
        let Some(wallet) = self.wallet_ref() else {
            return false;
        };
        let addresses = self
            .wallet_addresses_cache
            .iter()
            .filter(|address| address.profile == wallet.profile)
            .cloned()
            .collect::<Vec<_>>();
        Self::should_expand_wallet_discovery_scan_limit(
            self.wallet_discovery_scan_limit,
            &addresses,
            &self.wallet_owned_utxos_cache,
            &self.wallet_used_payment_digests_cache,
        )
    }

    fn extend_inactive_profile_recovery(&mut self) -> bool {
        use atho_wallet::wallet::WalletProfile;
        let Some(wallet) = self.wallet_ref() else {
            return false;
        };
        let other = if wallet.profile == WalletProfile::StandardFalcon512 {
            WalletProfile::HashSlhDsaShake128s
        } else {
            WalletProfile::StandardFalcon512
        };
        let Some(branch) = wallet.branch(other) else {
            return false;
        };
        let Some(next) = Self::inactive_profile_recovery_target(
            other.authorization_profile(),
            branch.restore_gap_limit(),
            &self.wallet_addresses_cache,
            &self.wallet_owned_utxos_cache,
            &self.wallet_used_payment_digests_cache,
        ) else {
            return false;
        };
        if let Some(wallet) = self.wallet_mut() {
            wallet.set_profile_restore_gap_limit(other, next);
        }
        // A capped inactive branch can grow while the active window stays the
        // same. Invalidate address snapshots as well as scheduling another scan.
        self.wallet_discovery_scan_limit_cached = 0;
        self.wallet_cache_dirty = true;
        true
    }

    fn should_expand_wallet_discovery_scan_limit(
        scan_limit: usize,
        wallet_addresses: &[WalletAddress],
        owned_utxos: &[UtxoEntry],
        used_payment_digests: &HashSet<[u8; 32]>,
    ) -> bool {
        let index_by_digest = wallet_addresses
            .iter()
            .map(|address| {
                (
                    address.payment_digest,
                    (address.path.index.saturating_add(1) as usize).saturating_add(
                        Self::profile_recovery_gap(address.profile.authorization_profile()),
                    ),
                )
            })
            .collect::<HashMap<_, _>>();
        let index_by_lock = wallet_addresses
            .iter()
            .map(|address| {
                (
                    address.locking_script.clone(),
                    (address.path.index.saturating_add(1) as usize).saturating_add(
                        Self::profile_recovery_gap(address.profile.authorization_profile()),
                    ),
                )
            })
            .collect::<HashMap<_, _>>();
        used_payment_digests
            .iter()
            .filter_map(|digest| index_by_digest.get(digest).copied())
            .chain(
                owned_utxos
                    .iter()
                    .filter_map(|utxo| index_by_lock.get(&utxo.locking_script).copied()),
            )
            .max()
            .is_some_and(|required_window| required_window > scan_limit)
    }

    fn advance_wallet_discovery_scan_limit(&mut self) -> bool {
        for &step in WALLET_DISCOVERY_SCAN_STEPS {
            if step > self.wallet_discovery_scan_limit {
                return self.queue_wallet_scan_to_limit(step);
            }
        }
        false
    }

    fn apply_wallet_recovery_window_setting(&mut self) -> Result<String, String> {
        let limit = self
            .wallet_management_form
            .restore_gap_limit_input
            .trim()
            .parse::<usize>()
            .map_err(|_| String::from("Recovery window must be a whole number"))?;
        if limit < MIN_WALLET_DISCOVERY_SCAN_LIMIT {
            return Err(format!(
                "Recovery window must be at least {MIN_WALLET_DISCOVERY_SCAN_LIMIT}"
            ));
        }
        if limit > MAX_WALLET_DISCOVERY_SCAN_LIMIT {
            return Err(format!(
                "Recovery window must be at most {MAX_WALLET_DISCOVERY_SCAN_LIMIT}"
            ));
        }

        let current_scan_limit = self.wallet_discovery_scan_limit;
        {
            let wallet = self
                .wallet_mut()
                .ok_or_else(|| String::from("Load or create a wallet first"))?;
            wallet.set_restore_gap_limit(limit);
        }
        self.sync_wallet_recovery_window_form();
        self.persist_loaded_wallet_state()?;

        if self.queue_wallet_scan_to_limit(limit) {
            Ok(format!(
                "Recovery window set to {limit}. Background scan queued from {current_scan_limit} to {limit}."
            ))
        } else {
            self.wallet_cache_dirty = true;
            Ok(format!(
                "Recovery window set to {limit}. Current session already scanned to {current_scan_limit}."
            ))
        }
    }

    #[cfg(test)]
    fn attach_wallet(&mut self, wallet: Wallet, wallet_path: String) {
        self.attach_wallet_with_addresses(wallet, Vec::new(), wallet_path);
    }

    fn attach_wallet_with_addresses(
        &mut self,
        mut wallet: Wallet,
        prepared_wallet_addresses: Vec<WalletAddress>,
        wallet_path: String,
    ) {
        let has_receive = wallet
            .address_book
            .snapshot()
            .iter()
            .any(|record| record.path.kind == AddressKind::Receive);
        let mut generated_initial_receive = None;
        if !has_receive {
            match wallet.try_checkout_receive_address_with_label(None) {
                Ok(address) => {
                    self.current_receive_address = Some(address.clone());
                    generated_initial_receive = Some(address);
                }
                Err(error) => self.last_error = Some(error.to_string()),
            }
        }

        let address_records = wallet.address_book.snapshot();
        let generated_receive_addresses = address_records
            .iter()
            .filter(|record| record.path.kind == AddressKind::Receive)
            .take(RECEIVE_ADDRESS_LIST_LIMIT)
            .map(|record| wallet.address_for_path(record.path))
            .collect::<Vec<_>>();
        if self.current_receive_address.is_none() {
            self.current_receive_address = address_records
                .into_iter()
                .rev()
                .find(|record| record.path.kind == AddressKind::Receive)
                .map(|record| wallet.address_for_path(record.path))
                .or_else(|| generated_receive_addresses.first().cloned());
        }
        let prepared_wallet_addresses = if prepared_wallet_addresses.is_empty() {
            wallet.all_addresses()
        } else {
            prepared_wallet_addresses
        };

        self.wallet_management_form.backup_path = backup_wallet_path(&wallet_path);
        self.wallet_management_form.backup_json_path = backup_wallet_json_path(&wallet_path);
        self.wallet_management_form.backup_text_path = backup_wallet_text_path(&wallet_path);
        self.wallet_management_form.backup_phrase_qr_path =
            backup_wallet_phrase_qr_path(&wallet_path);
        self.wallet_management_form.backup_password.zeroize();
        self.wallet_management_form
            .backup_password_confirm
            .zeroize();
        self.wallet_path = Some(wallet_path);
        self.wallet = Some(wallet);
        if self.wallet_session_password.is_none() {
            self.wallet_session_password = Some(Zeroizing::new(String::new()));
        }
        if let Err(err) = self.persist_startup_wallet_metadata() {
            self.last_error = Some(format!(
                "Wallet loaded, but startup metadata save failed: {err}"
            ));
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!("persist startup wallet metadata failed error={err}"),
            );
        }
        self.wallet_discovery_scan_limit = WALLET_DISCOVERY_SCAN_STEPS[0];
        self.sync_wallet_recovery_window_form();
        self.wallet_readiness_gate_active =
            self.connection.has_local_node() && self.wallet_scan_rpc_ready();
        self.refresh_wallet_address_views();
        self.cache_wallet_addresses(prepared_wallet_addresses);
        self.receive_addresses = self
            .wallet_addresses_cache
            .iter()
            .filter(|address| address.path.kind == AddressKind::Receive)
            .take(RECEIVE_ADDRESS_LIST_LIMIT)
            .cloned()
            .collect();
        self.refresh_receive_address_rows();
        self.wallet_cache_dirty = true;
        self.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        self.sync_wallet_state();
        if let Some(address) = generated_initial_receive {
            if !self
                .wallet_address_digests_cache
                .contains(&address.locking_script)
            {
                self.append_generated_address(address);
            }
            if let Err(err) = self.persist_loaded_wallet_state() {
                self.last_error = Some(format!(
                    "Wallet loaded, but initial receive address save failed: {err}"
                ));
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("persist initial receive address failed error={err}"),
                );
            }
        }
        self.ensure_loaded_wallet_mining_reward_address("wallet loaded");
        if self.wallet_scan_rpc_ready() {
            self.start_wallet_scan_job();
        }
        self.active_tab = NavTab::Overview;
        self.launch_page = LaunchPage::Welcome;
    }

    fn sync_wallet_state(&mut self) {
        if let Some(wallet) = &self.wallet {
            self.ui_state.wallet_snapshot = wallet.snapshot.clone();
            self.view_model.ui_state.wallet_snapshot = wallet.snapshot.clone();
        }
    }

    fn poll_mining_job(&mut self) {
        let Some(job) = self.mining_job.take() else {
            return;
        };

        match job.receiver.try_recv() {
            Ok(MiningJobResult::Completed(outcome)) => {
                self.last_mined_height = Some(outcome.height);
                self.last_mined_block_hash = Some(outcome.block_hash);
                self.last_mined_at_unix = Some(current_unix_seconds());
                self.mining_retry_after = None;
                self.mining_failure_count = 0;
                let mut backend_parts = vec![format!("backend={}", outcome.backend_used)];
                if let Some(accelerator) = outcome.accelerator_label.as_deref() {
                    backend_parts.push(format!("device={accelerator}"));
                }
                if let Some(reason) = outcome.fallback_reason.as_deref() {
                    backend_parts.push(format!("fallback={reason}"));
                }
                let backend_note = backend_parts.join(" ");
                self.mining_status = format!(
                    "{} at height {} [{}]",
                    outcome.message, outcome.height, backend_note
                );
                if !outcome.accepted || atho_node::dev::trace_logs_enabled() {
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!(
                            "mining outcome accepted={} height={} hash={} backend={} accelerator={} fallback={}",
                            outcome.accepted,
                            outcome.height,
                            hex::encode(outcome.block_hash),
                            outcome.backend_used,
                            outcome.accelerator_label.as_deref().unwrap_or("none"),
                            outcome.fallback_reason.as_deref().unwrap_or("none")
                        ),
                    );
                }
                self.last_error = None;
                if outcome.accepted {
                    if self.ui_state.rotate_coinbase_address {
                        self.advance_coinbase_reward_address();
                    }
                    self.wallet_cache_dirty = true;
                }
                if self.ui_state.generate_coins {
                    self.start_mining_job();
                }
            }
            Ok(MiningJobResult::StaleTemplate(stale)) => {
                let current_height = stale
                    .current_height
                    .map(|height| height.to_string())
                    .unwrap_or_else(|| String::from("unknown"));
                let sync_target_height = stale
                    .sync_target_height
                    .map(|height| height.to_string())
                    .unwrap_or_else(|| String::from("unknown"));
                self.mining_status = format!(
                    "Mining template for height {} went stale; refreshing from height {}",
                    stale.height, current_height
                );
                self.last_error = None;
                if atho_node::dev::trace_logs_enabled() {
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!(
                            "mining template stale height={} prev={} current_height={} sync_target_height={} headers_synced={} safe_to_mine={} current_tip={} solved_hash={}",
                            stale.height,
                            hex::encode(stale.previous_block_hash),
                            current_height,
                            sync_target_height,
                            stale
                                .headers_synced
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| String::from("unknown")),
                            stale
                                .safe_to_mine
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| String::from("unknown")),
                            stale
                                .current_tip_hash
                                .map(hex::encode)
                                .unwrap_or_else(|| String::from("unknown")),
                            stale
                                .solved_block_hash
                                .map(hex::encode)
                                .unwrap_or_else(|| String::from("none")),
                        ),
                    );
                }
                self.pending_mining_restart = None;
                if !job.stop_requested.load(Ordering::Acquire) {
                    self.start_mining_job();
                }
            }
            Ok(MiningJobResult::Cancelled) => {
                let _ = atho_node::dev::append_log("atho-qt", "mining worker cancelled");
                self.last_error = None;
                if let Some(cores) = self.pending_mining_restart.take() {
                    self.ui_state.mining_cores = self.clamp_mining_cores(cores);
                    if self.ui_state.generate_coins
                        && self.ui_state.connected
                        && self.has_active_wallet()
                    {
                        self.mining_status = format!(
                            "Restarting miner with {} thread(s)",
                            self.ui_state.mining_cores
                        );
                        self.start_mining_job();
                    } else {
                        self.mining_status = String::from("Idle");
                    }
                } else {
                    self.mining_status = String::from("Idle");
                }
            }
            Ok(MiningJobResult::Failed(err)) => {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("mining worker failed error={err}"),
                );
                self.pending_mining_restart = None;
                if self.ui_state.generate_coins
                    && !job.stop_requested.load(Ordering::Acquire)
                    && mining_error_is_retryable(&err)
                {
                    let delay = self.schedule_mining_retry(&err);
                    self.mining_status = format!(
                        "Mining paused after transient error: {err}; retrying in {}s",
                        delay.as_secs().max(1)
                    );
                    self.last_error = Some(err.clone());
                } else {
                    self.mining_status = format!("Mining failed: {err}");
                    self.last_error = Some(err.clone());
                    self.mining_retry_after = None;
                    self.mining_failure_count = 0;
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.mining_job = Some(job);
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.last_error = Some(String::from("mining worker disconnected"));
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    "mining worker disconnected error=channel closed",
                );
                self.pending_mining_restart = None;
                if self.ui_state.generate_coins && !job.stop_requested.load(Ordering::Acquire) {
                    let delay = self.schedule_mining_retry("mining worker disconnected");
                    self.mining_status = format!(
                        "Mining worker disconnected; retrying in {}s",
                        delay.as_secs().max(1)
                    );
                } else {
                    self.mining_status = String::from("Mining worker disconnected");
                    self.mining_retry_after = None;
                    self.mining_failure_count = 0;
                }
            }
        }

        if self.mining_job.is_none() {
            let elapsed = job.started_at.elapsed();
            self.mining_status = format!("{} ({}s)", self.mining_status, elapsed.as_secs());
        }
    }

    fn poll_mining_retry(&mut self) {
        let Some(retry_after) = self.mining_retry_after else {
            return;
        };
        if self.mining_job.is_some() || !self.ui_state.generate_coins {
            return;
        }
        if Instant::now() < retry_after {
            return;
        }
        self.mining_retry_after = None;
        if self.ui_state.connected && self.has_active_wallet() {
            self.start_mining_job();
        }
    }

    fn advance_coinbase_reward_address(&mut self) {
        if self.send_job.is_some() || self.psat_job.is_some() || self.authorization_pending() {
            self.ui_state.generate_coins = false;
            self.last_error = Some("Block accepted, but mining paused: finish the active transaction operation before changing reward addresses.".into());
            return;
        }
        if let Some(mut wallet) = self.wallet.clone() {
            if self.wallet_preparation_job.is_some() {
                return;
            }
            let Some(wallet_path) = self.wallet_path.clone() else {
                return;
            };
            let password = self.wallet_session_password.clone().unwrap_or_default();
            let return_tab = self.active_tab;
            let mut addresses = self.wallet_addresses_cache.clone();
            let previous_profile = addresses
                .iter()
                .find(|address| address.address == self.approved_mining_reward_address)
                .map(|address| address.profile)
                .unwrap_or(wallet.profile);
            let rotation_profile = self
                .display_preferences
                .mining_rotation_profile
                .next(previous_profile);
            if !wallet.supports_profile(rotation_profile) {
                self.ui_state.generate_coins = false;
                self.last_error = Some(
                    "The selected mining rotation profile is not enabled in this wallet".into(),
                );
                return;
            }
            self.lock_active_wallet("Preparing the next mining reward address");
            if !self.wallet_locked {
                self.ui_state.generate_coins = false;
                return;
            }
            self.start_wallet_preparation_job(
                "Preparing next mining reward address",
                move |sender| {
                    let _ = sender.send(WalletPreparationEvent::Progress {
                        stage: "Deriving one fresh reward address".into(),
                        completed: 0,
                        total: 2,
                    });
                    let selected_profile = wallet.profile;
                    wallet.select_profile(rotation_profile);
                    let address = wallet
                        .try_checkout_receive_address_with_label(None)
                        .map_err(|error| error.to_string())?;
                    wallet.select_profile(selected_profile);
                    if !addresses
                        .iter()
                        .any(|known| known.locking_script == address.locking_script)
                    {
                        addresses.push(address.clone());
                    }
                    let _ = sender.send(WalletPreparationEvent::Progress {
                        stage: "Saving the reserved address before mining".into(),
                        completed: 1,
                        total: 2,
                    });
                    Self::save_wallet_to_path(&wallet, &wallet_path, &password)?;
                    let _ =
                        sender.send(WalletPreparationEvent::MiningRewardAddress(address.address));
                    Ok(WalletPreparationOutcome {
                        wallet,
                        wallet_addresses: addresses,
                        wallet_path,
                        wallet_file_lock: None,
                        wallet_password: Zeroizing::new(password.to_string()),
                        registry_entry: None,
                    })
                },
            );
            self.mining_rotation_reward = Some(String::new());
            self.wallet_preparation_return_tab = Some(return_tab);
            return;
        }

        if !self.wallet_locked {
            return;
        }
        let current_payout = self
            .wallet_addresses_cache
            .iter()
            .find(|address| address.address == self.approved_mining_reward_address);
        let profile = current_payout
            .or(self.current_receive_address.as_ref())
            .as_ref()
            .map(|address| address.profile);
        let mut addresses = self
            .wallet_addresses_cache
            .iter()
            .filter(|address| {
                address.path.kind == AddressKind::Receive
                    && self
                        .display_preferences
                        .mining_rotation_profile
                        .permits(address.profile, profile)
            })
            .cloned()
            .collect::<Vec<_>>();
        addresses.sort_by_key(|address| (address.path.account, address.path.index));
        addresses.dedup_by_key(|address| address.locking_script.clone());
        if addresses.is_empty() {
            self.ui_state.generate_coins = false;
            self.last_error = Some("No prepared reward addresses match the rotation profile. Unlock the wallet to prepare one.".into());
            return;
        }
        let current_lock = current_payout
            .or(self.current_receive_address.as_ref())
            .as_ref()
            .map(|address| address.locking_script.clone());
        let next_index = current_lock
            .and_then(|locking_script| {
                addresses
                    .iter()
                    .position(|address| address.locking_script == locking_script)
            })
            .map(|index| (index + 1) % addresses.len())
            .unwrap_or(0);
        self.current_receive_address = Some(addresses[next_index].clone());
        self.node_settings_form.mining_reward_address = addresses[next_index].address.clone();
        self.approved_mining_reward_address = addresses[next_index].address.clone();
    }

    fn schedule_mining_retry(&mut self, reason: &str) -> Duration {
        self.mining_failure_count = self.mining_failure_count.saturating_add(1);
        let shift = self.mining_failure_count.saturating_sub(1).min(5);
        let factor = 1u32 << shift;
        let delay = MINING_RETRY_BACKOFF_BASE
            .checked_mul(factor)
            .unwrap_or(MINING_RETRY_BACKOFF_MAX)
            .min(MINING_RETRY_BACKOFF_MAX);
        self.mining_retry_after = Instant::now().checked_add(delay);
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "mining retry scheduled reason={} delay_ms={} failures={}",
                reason,
                delay.as_millis(),
                self.mining_failure_count
            ),
        );
        delay
    }

    fn poll_send_job(&mut self) {
        let Some(mut job) = self.send_job.take() else {
            return;
        };

        let mut keep_job = true;
        let mut disconnected = false;
        while keep_job {
            match job.receiver.try_recv() {
                Ok(SendJobEvent::TransactionProgress { stage, part, parts }) => {
                    if job.control.is_cancelled() {
                        continue;
                    }
                    job.stage = stage;
                    job.detail = None;
                    self.send_status = format!("Transaction {part} of {parts} · {}", stage.label());
                }
                Ok(SendJobEvent::SigningProgress {
                    part,
                    parts,
                    progress,
                }) => {
                    if job.control.is_cancelled() {
                        continue;
                    }
                    if job.detail.is_some_and(|(old_part, _, old)| {
                        old_part > part || (old_part == part && old.completed > progress.completed)
                    }) {
                        continue;
                    }
                    job.stage = SendProgressStage::Signing;
                    job.detail = Some((part, parts, progress));
                    self.send_status = format!(
                        "Transaction {part} of {parts} · Signing group {} of {}",
                        progress.completed, progress.total
                    );
                }
                Ok(SendJobEvent::Progress { stage }) => {
                    if job.control.is_cancelled() {
                        continue;
                    }
                    job.stage = stage;
                    self.send_status = stage.label().to_string();
                }
                Ok(SendJobEvent::Accepted(outcome)) => {
                    self.record_locally_submitted_inputs(&outcome.spent_inputs);
                    if !self
                        .send_accepted_outcomes
                        .iter()
                        .any(|accepted| accepted.txid == outcome.txid)
                    {
                        self.send_accepted_outcomes.push(outcome);
                    }
                }
                Ok(SendJobEvent::Finished(Ok(outcomes))) => {
                    if outcomes.is_empty() {
                        self.send_status = String::from("Submission returned no transactions");
                        self.last_error = Some(self.send_status.clone());
                        keep_job = false;
                        continue;
                    }
                    let txid_hexes = outcomes
                        .iter()
                        .map(|outcome| hex::encode(outcome.txid))
                        .collect::<Vec<_>>();
                    let txid_hex = txid_hexes.first().cloned().unwrap_or_default();
                    let total_fee_atoms = outcomes
                        .iter()
                        .map(|outcome| outcome.fee_atoms)
                        .sum::<u64>();
                    self.send_fee = self.format_fee_amount(total_fee_atoms);
                    self.send_status = if outcomes.len() == 1 {
                        format!(
                            "Accepted locally {} (relay pending with synced peers; confirm after mining)",
                            txid_hex
                        )
                    } else {
                        format!(
                            "Accepted {} transaction batch locally; each transaction confirms independently",
                            outcomes.len()
                        )
                    };
                    self.send_completion = Some(SendCompletion {
                        txid_hexes,
                        fee_atoms: total_fee_atoms,
                    });
                    self.last_error = None;
                    let submitted_address = self.send_to.clone();
                    self.mark_recipient_address_book_entry_used(&submitted_address);
                    self.reset_send_draft_after_success();
                    keep_job = false;
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!("send outcome fee_atoms={total_fee_atoms}"),
                    );
                }
                Ok(SendJobEvent::BroadcastUncertain { txid, error }) => {
                    let txid_hex = hex::encode(txid);
                    self.reset_send_draft_after_success();
                    let message = format!(
                        "Payment status unknown: {error}. The node may already have accepted transaction {txid_hex}. The draft was cleared to prevent a duplicate payment; check Transactions for this ID before paying again."
                    );
                    self.send_status = message.clone();
                    self.last_error = Some(message);
                    keep_job = false;
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!("send broadcast uncertain txid={txid_hex} error={error}"),
                    );
                }
                Ok(SendJobEvent::Finished(Err(err))) => {
                    if job.control.is_cancelled() && self.send_accepted_outcomes.is_empty() {
                        self.send_status =
                            "Payment cancelled before broadcast. No transaction was submitted."
                                .into();
                        self.last_error = None;
                        self.pending_send_batch_plan = None;
                        self.send_final_confirmation = None;
                        self.send_fee_confirmation = None;
                        keep_job = false;
                        continue;
                    }
                    let err = if self.pending_send_batch_plan.is_some()
                        || !self.send_accepted_outcomes.is_empty()
                    {
                        let accepted = self
                            .send_accepted_outcomes
                            .iter()
                            .map(|outcome| hex::encode(outcome.txid))
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.reset_send_draft_after_success();
                        format!("Payment interrupted: {err}. Accepted transaction IDs: [{accepted}]. The full draft was cleared to prevent duplicate payment. Check Transactions and the attempted transaction ID before paying any remainder; a network error can leave acceptance uncertain.")
                    } else {
                        err
                    };
                    self.send_status = format!("Submission failed: {err}");
                    self.last_error = Some(err);
                    keep_job = false;
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!(
                            "send submission failed error={}",
                            self.last_error.as_deref().unwrap_or("unknown")
                        ),
                    );
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.send_job = Some(job);
                    return;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    keep_job = false;
                }
            }
        }

        if disconnected {
            if self.pending_send_batch_plan.is_some() || !self.send_accepted_outcomes.is_empty() {
                self.reset_send_draft_after_success();
            }
            self.send_status = format!("Submission worker disconnected. Check Transactions before retrying; accepted IDs: {}", self.send_accepted_outcomes.iter().map(|outcome| hex::encode(outcome.txid)).collect::<Vec<_>>().join(", "));
            self.last_error = Some(self.send_status.clone());
            let _ = atho_node::dev::append_log("atho-qt", "send worker disconnected");
        } else {
            let elapsed = job.started_at.elapsed();
            self.send_status = format!("{} ({}s)", self.send_status, elapsed.as_secs());
        }
    }

    fn reset_send_draft_after_success(&mut self) {
        self.send_auto_profiles = true;
        self.send_to.clear();
        self.send_label.clear();
        self.send_amount.clear();
        self.send_recipient_rows.clear();
        self.send_include_fee_in_total = false;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.pending_send_batch_plan = None;
        self.send_custom_fee_rate = String::from("0");
        self.send_change_mode = SendChangeMode::WalletDefault;
        self.send_change_output_count = 1;
        self.send_custom_change_address.clear();
        self.coin_control_enabled = false;
        self.coin_control_selected_outpoints.clear();
        self.coin_control_window_open = false;
    }

    fn poll_storage_recovery_notice(&mut self) {
        if self.storage_recovery_notice.is_some() {
            return;
        }
        let notice_path = atho_storage::path::storage_recovery_notice_path(self.active_network());
        let Ok(notice) = fs::read_to_string(&notice_path) else {
            return;
        };
        let trimmed = notice.trim();
        if trimmed.is_empty() {
            let _ = fs::remove_file(notice_path);
            return;
        }
        self.storage_recovery_notice = Some(trimmed.to_owned());
        self.show_storage_recovery_notice_dialog = true;
        let _ = fs::remove_file(notice_path);
    }

    pub(crate) fn dismiss_storage_recovery_notice(&mut self) {
        self.show_storage_recovery_notice_dialog = false;
        self.storage_recovery_notice = None;
    }

    fn restore_background_miner_status(&mut self) {
        let Some(state) =
            active_background_miner_state(self.connection.network(), self.connection.rpc_address())
        else {
            return;
        };
        self.ui_state.generate_coins = true;
        self.mining_session_announced = true;
        self.ui_state.mining_cores = self.clamp_mining_cores(state.cores);
        if let Some(backend) = MiningBackendKind::parse(&state.backend) {
            self.ui_state.mining_backend = backend;
        }
        self.mining_status = format!(
            "Mining in background (pid {}, {} thread(s), backend={})",
            state.pid, state.cores, state.backend
        );
    }

    fn handoff_loop_mining_to_background(&mut self) -> Result<(), String> {
        if !self.ui_state.generate_coins || !self.connection.supports_background_node() {
            return Ok(());
        }
        if let Some(state) =
            active_background_miner_state(self.connection.network(), self.connection.rpc_address())
        {
            self.mining_status = format!("Mining in background (pid {})", state.pid);
            return Ok(());
        }

        let reward_addresses = self.background_mining_reward_addresses()?;

        if let Some(job) = &self.mining_job {
            job.stop_requested.store(true, Ordering::Release);
            job.mining_stop_requested.store(true, Ordering::Release);
        }

        let state = spawn_background_miner(
            self.connection.network(),
            self.connection.rpc_address(),
            self.clamp_mining_cores(self.ui_state.mining_cores),
            self.ui_state.mining_backend,
            &reward_addresses,
        )?;
        self.mining_status = format!("Mining handed to background process {}", state.pid);
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "background miner handoff complete pid={} network={} rpc={} cores={} backend={}",
                state.pid, state.network, state.rpc_address, state.cores, state.backend
            ),
        );
        Ok(())
    }

    fn background_mining_reward_addresses(&mut self) -> Result<Vec<String>, String> {
        let current = self.mining_reward_target()?.address;
        if !self.ui_state.rotate_coinbase_address {
            return Ok(vec![current]);
        }

        let profile = self
            .wallet_addresses_cache
            .iter()
            .find(|address| address.address == current)
            .map(|address| address.profile);
        let mut addresses = self
            .wallet_addresses_cache
            .iter()
            .filter(|address| {
                address.path.kind == AddressKind::Receive
                    && self
                        .display_preferences
                        .mining_rotation_profile
                        .permits(address.profile, profile)
            })
            .cloned()
            .collect::<Vec<_>>();
        addresses.sort_by_key(|address| (address.path.account, address.path.index));
        addresses.dedup_by_key(|address| address.locking_script.clone());
        let mut addresses = addresses
            .into_iter()
            .map(|address| address.address)
            .collect::<Vec<_>>();
        if let Some(current_index) = addresses.iter().position(|address| address == &current) {
            addresses.rotate_left(current_index);
        }
        if addresses.is_empty() {
            return Err("No prepared reward addresses match the requested rotation profile".into());
        }
        Ok(addresses)
    }

    fn stop_background_miner(&mut self) -> Result<bool, String> {
        let stopped = stop_background_miner_process(
            self.connection.network(),
            self.connection.rpc_address(),
        )?;
        if stopped {
            self.mining_status = String::from("Background miner stopped");
        }
        Ok(stopped)
    }

    fn start_mining_job(&mut self) {
        if self.wallet_preparation_job.is_some() || self.authorization_pending() {
            self.mining_status =
                "Waiting for secure wallet preparation before requesting the next template".into();
            return;
        }
        if let Err(err) = self.stop_background_miner() {
            self.ui_state.generate_coins = false;
            self.mining_status = format!("Could not stop background miner: {err}");
            self.last_error = Some(err);
            return;
        }
        if self.mining_job.is_some() {
            self.mining_status = String::from("Mining already running");
            return;
        }
        self.mining_retry_after = None;
        if let Some(reason) = self.wallet_mining_block_reason() {
            if self.ui_state.generate_coins && self.has_active_wallet() {
                let delay = self.schedule_mining_retry(&reason);
                self.mining_status = format!(
                    "Mining paused: {reason}; checking again in {}s",
                    delay.as_secs().max(1)
                );
                self.last_error = None;
            } else {
                self.ui_state.generate_coins = false;
                self.mining_status = reason.clone();
                self.last_error = Some(reason);
                self.mining_failure_count = 0;
            }
            return;
        }

        let reward_target = match self.mining_reward_target() {
            Ok(target) => target,
            Err(err) => {
                self.ui_state.generate_coins = false;
                self.mining_status = err.clone();
                self.last_error = Some(err);
                self.mining_failure_count = 0;
                return;
            }
        };
        if let Err(err) = self.persist_mining_reward_address_config(&reward_target.address) {
            self.ui_state.generate_coins = false;
            self.mining_status = err.clone();
            self.last_error = Some(err);
            self.mining_failure_count = 0;
            return;
        }

        let rpc_address = self.connection.rpc_address().to_string();
        let cores = self.clamp_mining_cores(self.ui_state.mining_cores);
        self.ui_state.mining_cores = cores;
        // Device probing can enter a vendor driver. Do not repeat it on the
        // UI thread for every block; startup/backend changes refresh the cache.
        let requested_backend = self.mining_backend_status_hint();
        let mining_backend = self.ui_state.mining_backend;
        let announce_mining_session = !self.mining_session_announced;
        if announce_mining_session {
            let _ = atho_node::notifications::notify_mining_started(
                self.active_network(),
                self.view_model.block_count.saturating_add(1),
                cores as usize,
                mining_backend.label(),
            );
            self.mining_session_announced = true;
        }
        let connection = self.connection.clone();
        let reward_address = reward_target.address;
        let reward_script = Some(reward_target.locking_script);
        let stop_requested = Arc::new(AtomicBool::new(false));
        let mining_stop_requested = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel();
        let stop_for_thread = Arc::clone(&stop_requested);
        let mining_stop_for_thread = Arc::clone(&mining_stop_requested);
        self.mining_status = format!(
            "Starting generation with {} thread(s) [{}]",
            cores, requested_backend
        );
        self.last_error = None;
        self.pending_mining_restart = None;
        if announce_mining_session || atho_node::dev::trace_logs_enabled() {
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!(
                    "starting mining session rpc={} cores={} max_cores={} backend_hint={}",
                    rpc_address,
                    cores,
                    self.max_mining_cores(),
                    requested_backend
                ),
            );
        }

        std::thread::spawn(move || {
            // Runtime payout acknowledgement must precede template acquisition,
            // but a slow RPC must never block the UI event loop.
            if stop_for_thread.load(Ordering::Acquire)
                || mining_stop_for_thread.load(Ordering::Acquire)
            {
                let _ = sender.send(MiningJobResult::Cancelled);
                return;
            }
            match connection.request(RpcRequest::ExecuteCommand(CommandInvocation::new(
                "setminingrewardaddress",
                vec![reward_address],
            ))) {
                RpcResponse::Command(command) if command.command == "setminingrewardaddress" => {}
                _ => {
                    let _ = sender.send(MiningJobResult::Failed(
                        "Could not acknowledge the mining reward address; no template requested"
                            .into(),
                    ));
                    return;
                }
            }
            let result = mine_via_connection(
                connection,
                cores,
                mining_backend,
                reward_script,
                stop_for_thread,
                mining_stop_for_thread,
            );
            let _ = sender.send(result);
        });

        self.mining_job = Some(MiningJob {
            started_at: Instant::now(),
            stop_requested,
            mining_stop_requested,
            receiver,
        });
    }

    fn mining_reward_target(&mut self) -> Result<MiningRewardTarget, String> {
        self.ensure_loaded_wallet_mining_reward_address("mining reward target requested");
        {
            let configured = self.approved_mining_reward_address.trim().to_string();
            if !configured.is_empty() {
                let configured_target = self.validate_mining_reward_address(&configured)?;
                if !self.has_active_wallet()
                    || self.display_preferences.allow_external_mining_rewards
                    || self.mining_reward_target_belongs_to_loaded_wallet(&configured_target)
                {
                    if self.ui_state.rotate_coinbase_address
                        && !self.mining_reward_target_belongs_to_loaded_wallet(&configured_target)
                    {
                        return Err("External reward addresses require fixed payout mode; disable reward rotation".into());
                    }
                    return Ok(configured_target);
                }

                if let Some(address) = self.wallet_mining_reward_address() {
                    let _ = atho_node::dev::append_log(
                        "atho-qt",
                        &format!(
                            "replacing stale configured mining reward address old={} new={}",
                            configured, address.address
                        ),
                    );
                    self.node_settings_form.mining_reward_address = address.address.clone();
                    return Ok(MiningRewardTarget {
                        address: address.address,
                        locking_script: address.locking_script,
                    });
                }

                return Err(String::from(
                    "Unlock the active wallet before selecting a different mining reward address",
                ));
            }
        }

        let address = self.wallet_mining_reward_address().ok_or_else(|| {
            String::from("Load or create a wallet with at least one receive address before mining")
        })?;
        self.node_settings_form.mining_reward_address = address.address.clone();
        Ok(MiningRewardTarget {
            address: address.address,
            locking_script: address.locking_script,
        })
    }

    fn mining_reward_target_belongs_to_loaded_wallet(&self, target: &MiningRewardTarget) -> bool {
        if self
            .current_receive_address
            .as_ref()
            .is_some_and(|address| address.locking_script == target.locking_script)
        {
            return true;
        }
        self.wallet_ref().is_some_and(|wallet| {
            wallet
                .address_for_locking_script(&target.locking_script)
                .is_some()
        })
    }

    fn ensure_loaded_wallet_mining_reward_address(&mut self, reason: &str) {
        let Some(address) = self.wallet_mining_reward_address() else {
            return;
        };
        let configured = self.approved_mining_reward_address.trim().to_string();
        let configured_target = if configured.is_empty() {
            None
        } else {
            self.validate_mining_reward_address(&configured).ok()
        };
        let configured_belongs_to_wallet = configured_target
            .as_ref()
            .is_some_and(|target| self.mining_reward_target_belongs_to_loaded_wallet(target));
        if self.display_preferences.allow_external_mining_rewards && configured_target.is_some() {
            return;
        }
        if configured_belongs_to_wallet {
            return;
        }

        let old_address = if configured.is_empty() {
            String::from("<empty>")
        } else {
            configured
        };
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "replacing stale configured mining reward address reason={} old={} new={}",
                reason, old_address, address.address
            ),
        );
        if let Err(err) = self.persist_mining_reward_address_config(&address.address) {
            self.last_error = Some(format!(
                "Wallet loaded, but miner reward address save failed: {err}"
            ));
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!("persist mining reward address config failed error={err}"),
            );
            return;
        }
        if self.ui_state.connected && self.view_model.running {
            if let Err(err) = self.update_runtime_mining_reward_address(&address.address) {
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("runtime mining reward address update deferred error={err}"),
                );
            }
        }
    }

    #[cfg(test)]
    fn mining_reward_script(&mut self) -> Option<Vec<u8>> {
        self.mining_reward_target()
            .ok()
            .map(|target| target.locking_script)
    }

    fn wallet_mining_reward_address(&mut self) -> Option<WalletAddress> {
        if let Some(address) = self.current_receive_address.as_ref() {
            return Some(address.clone());
        }

        if !self.wallet_addresses_cache.is_empty() {
            if let Some(address) = self
                .wallet_addresses_cache
                .iter()
                .filter(|address| address.path.kind == AddressKind::Receive)
                .max_by_key(|address| (address.path.account, address.path.index))
                .cloned()
            {
                self.current_receive_address = Some(address.clone());
                return Some(address);
            }
        }

        let fallback = if let Some(wallet) = self.wallet_ref() {
            wallet
                .address_book
                .snapshot()
                .into_iter()
                .rev()
                .find(|record| record.path.kind == AddressKind::Receive)
                .map(|record| wallet.address_for_path(record.path))
        } else {
            None
        };

        if let Some(address) = fallback {
            self.current_receive_address = Some(address.clone());
            return Some(address);
        }

        let (address, snapshot) = {
            let wallet = self.wallet_mut()?;
            let address = match wallet.try_checkout_receive_address_with_label(None) {
                Ok(address) => address,
                Err(error) => {
                    self.last_error = Some(error.to_string());
                    return None;
                }
            };
            let snapshot = wallet.snapshot.clone();
            (address, snapshot)
        };
        self.current_receive_address = Some(address.clone());
        self.ui_state.wallet_snapshot = snapshot.clone();
        self.view_model.ui_state.wallet_snapshot = snapshot;
        self.append_generated_address(address.clone());
        if let Err(err) = self.persist_loaded_wallet_state() {
            self.last_error = Some(format!(
                "Generated mining reward address, but wallet save failed: {err}"
            ));
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!("persist mining reward address failed error={err}"),
            );
        }
        Some(address)
    }

    fn validate_mining_reward_address(&self, address: &str) -> Result<MiningRewardTarget, String> {
        let decoded = decode_payment_address_auto(address)
            .map_err(|err| format!("Default miner address is invalid: {err}"))?;
        if decoded.network != self.connection.network() {
            return Err(format!(
                "Default miner address belongs to {} not {}",
                decoded.network.id(),
                self.connection.network().id()
            ));
        }
        Ok(MiningRewardTarget {
            address: address.to_string(),
            locking_script: decoded.locking_script,
        })
    }

    fn persist_mining_reward_address_config(&mut self, address: &str) -> Result<(), String> {
        let mut config = atho_node::config::NodeConfig::from_env(self.connection.network());
        config.network = self.connection.network();
        let changed = config.mining_reward_address != address.trim();
        config.mining_reward_address = address.trim().to_string();
        if changed {
            config
                .write_operator_config_file()
                .map_err(|err| err.to_string())?;
        }
        self.node_settings_form.mining_reward_address = config.mining_reward_address;
        self.approved_mining_reward_address = self.node_settings_form.mining_reward_address.clone();
        self.mining_payout_draft.address = self.approved_mining_reward_address.clone();
        Ok(())
    }

    fn update_runtime_mining_reward_address(&self, address: &str) -> Result<(), String> {
        let response = self
            .connection
            .request(RpcRequest::ExecuteCommand(CommandInvocation::new(
                "setminingrewardaddress",
                vec![address.to_string()],
            )));
        match response {
            RpcResponse::Command(command) if command.command == "setminingrewardaddress" => Ok(()),
            RpcResponse::Error(err) => Err(format!(
                "Could not update the running node's miner address: {err}"
            )),
            other => Err(format!(
                "Unexpected response while updating miner address: {other:?}"
            )),
        }
    }

    fn stop_mining_job(&mut self) {
        self.pending_mining_restart = None;
        self.mining_retry_after = None;
        self.mining_failure_count = 0;
        self.ui_state.generate_coins = false;
        self.mining_session_announced = false;
        self.last_error = None;
        let background_stop_failed = if let Err(err) = self.stop_background_miner() {
            self.mining_status = format!("Could not stop background miner: {err}");
            self.last_error = Some(err);
            true
        } else {
            false
        };
        if let Some(job) = &self.mining_job {
            job.stop_requested.store(true, Ordering::Release);
            job.mining_stop_requested.store(true, Ordering::Release);
            self.mining_status = String::from("Stopping miner");
            let _ = atho_node::dev::append_log("atho-qt", "stop miner requested");
        } else if !background_stop_failed {
            self.mining_status = String::from("Idle");
        }
    }

    pub(crate) fn start_pool_gateway(&mut self) {
        if self.pool_gateway_pid.is_some() {
            return;
        }
        let token = self.node_settings_form.pool_worker_token.trim();
        if !(16..=256).contains(&token.len()) {
            self.pool_gateway_status = String::from("Worker token must contain 16-256 bytes");
            return;
        }
        let share_bits = match self
            .node_settings_form
            .pool_share_leading_zero_bits
            .trim()
            .parse::<u16>()
        {
            Ok(bits) if bits <= 383 => bits,
            _ => {
                self.pool_gateway_status =
                    String::from("Share zero bits must be between 0 and 383");
                return;
            }
        };
        let listen = self.node_settings_form.pool_listen_addr.trim();
        let ledger = self.node_settings_form.pool_ledger_path.trim();
        if listen.is_empty() || ledger.is_empty() {
            self.pool_gateway_status = String::from("Listener and ledger path are required");
            return;
        }
        let network = self.connection.network();
        let mut command = pool_gateway_command();
        command
            .arg("serve")
            .arg("--network")
            .arg(network.cli_arg())
            .arg("--listen")
            .arg(listen)
            .arg("--rpc-addr")
            .arg(atho_node::runtime::rpc_bind_address(network))
            .arg("--share-leading-zero-bits")
            .arg(share_bits.to_string())
            .arg("--ledger")
            .arg(ledger)
            .env("ATHO_POOL_TOKEN", token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        match command.spawn() {
            Ok(child) => {
                let pid = child.id();
                self.pool_gateway_pid = Some(pid);
                self.pool_gateway_status = format!("Running on {listen} (pid {pid})");
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!(
                        "pool gateway started network={} listen={} pid={pid}",
                        network.id(),
                        listen
                    ),
                );
            }
            Err(err) => {
                self.pool_gateway_status = format!("Could not start gateway: {err}");
            }
        }
    }

    pub(crate) fn stop_pool_gateway(&mut self) {
        let Some(pid) = self.pool_gateway_pid.take() else {
            return;
        };
        match terminate_background_miner_process(pid, false) {
            Ok(()) => self.pool_gateway_status = String::from("Stopped"),
            Err(err) => {
                self.pool_gateway_status = format!("Could not stop gateway: {err}");
            }
        }
    }

    fn restart_mining_job(&mut self) {
        let cores = self.clamp_mining_cores(self.ui_state.mining_cores);
        self.ui_state.mining_cores = cores;
        self.last_error = None;
        self.mining_retry_after = None;
        self.mining_failure_count = 0;
        self.refresh_mining_accelerator_info();
        let requested_backend = self.mining_backend_status_hint();
        if self.mining_job.is_some() {
            self.pending_mining_restart = Some(cores);
            if let Some(job) = &self.mining_job {
                job.stop_requested.store(true, Ordering::Release);
                job.mining_stop_requested.store(true, Ordering::Release);
            }
            self.mining_status = format!(
                "Restarting miner with {} thread(s) [{}]",
                cores, requested_backend
            );
            let _ = atho_node::dev::append_log(
                "atho-qt",
                &format!("restart miner requested cores={cores} backend_hint={requested_backend}"),
            );
            return;
        }
        if self.ui_state.generate_coins {
            self.start_mining_job();
        }
    }

    fn refresh_mining_accelerator_info(&mut self) {
        if matches!(self.ui_state.mining_backend, MiningBackendKind::Cpu) {
            self.mining_accelerator_info = MiningAcceleratorInfo {
                backend: String::from("cpu"),
                device_type: MiningDeviceType::Cpu,
                device_name: Some(String::from("CPU threads")),
                vendor: None,
                driver: None,
                compute_units: None,
                global_mem_mb: None,
                local_mem_kb: None,
                clock_mhz: None,
                kernel_path: None,
                supports_fixed: false,
                supports_template: false,
                max_batch: None,
                template_max_bytes: None,
                usable: false,
                reason_code: None,
                reason_if_not: None,
            };
            return;
        }
        let cores = self.ui_state.mining_cores.max(1);
        self.mining_accelerator_info =
            MiningController::new(self.ui_state.mining_backend, cores).gpu_probe_info();
    }

    fn mining_backend_status_hint(&self) -> String {
        let requested = self.ui_state.mining_backend.label();
        if matches!(self.ui_state.mining_backend, MiningBackendKind::Cpu) {
            return format!("requested backend={requested}");
        }
        if self.mining_accelerator_info.usable {
            return format!(
                "requested backend={} target gpu={}",
                requested,
                self.mining_accelerator_info
                    .runtime_label()
                    .unwrap_or_else(|| String::from("OpenCL GPU"))
            );
        }
        format!(
            "requested backend={} gpu unavailable={}",
            requested,
            self.mining_accelerator_info
                .reason_if_not
                .as_deref()
                .unwrap_or("unknown reason")
        )
    }

    fn generate_create_mnemonic(&mut self) -> Result<(), String> {
        let mnemonic_length = MnemonicLength::from_word_count(self.create_form.mnemonic_word_count)
            .ok_or_else(|| String::from("unsupported mnemonic word count"))?;
        let mut entropy = Zeroizing::new(vec![0u8; mnemonic_length.entropy_bytes()]);
        getrandom(entropy.as_mut_slice())
            .map_err(|_| String::from("failed to gather wallet entropy"))?;
        let mnemonic = MnemonicPhrase::from_entropy(entropy.as_slice(), mnemonic_length)
            .map_err(|err| err.to_string())?;
        self.create_form.mnemonic_words = mnemonic_ui::words_from_sentence(&mnemonic.as_sentence());
        self.create_form.acknowledged_backup = false;
        Ok(())
    }

    #[allow(dead_code)]
    fn make_wallet_from_mnemonic(&self, mnemonic: MnemonicPhrase, passphrase: &str) -> Wallet {
        Wallet::from_mnemonic(mnemonic, passphrase, self.connection.network())
    }

    fn start_wallet_from_mnemonic_preparation(
        &mut self,
        request: MnemonicWalletPreparationRequest,
    ) {
        let MnemonicWalletPreparationRequest {
            profile,
            single_profile,
            mnemonic_text,
            mnemonic_passphrase,
            wallet_path,
            wallet_password,
            wallet_name,
            wallet_word_count,
            stage,
        } = request;
        let network = self.connection.network();
        let wallet_path_for_job = normalize_wallet_path_input(&wallet_path)
            .to_string_lossy()
            .into_owned();
        let wallet_password_for_job = Zeroizing::new(wallet_password);
        let mnemonic_text = Zeroizing::new(mnemonic_text);
        let mnemonic_passphrase = Zeroizing::new(mnemonic_passphrase);
        let requested_name = wallet_name.trim().to_owned();
        let requested_word_count = wallet_word_count;
        self.start_wallet_preparation_job(stage, move |sender| {
            let wallet_file_lock = WalletFileLock::acquire(Path::new(&wallet_path_for_job))
                .map_err(|err| err.to_string())?;
            let mnemonic = MnemonicPhrase::parse(&mnemonic_text).map_err(|err| err.to_string())?;
            let now = current_unix_seconds();
            let progress_sender = sender.clone();
            let wallet = Wallet::from_mnemonic_with_scope_and_progress(
                mnemonic,
                &mnemonic_passphrase,
                network,
                profile,
                single_profile,
                move |completed, total| {
                    let _ = progress_sender.send(WalletPreparationEvent::Progress {
                        stage: String::from("Preparing keypool"),
                        completed,
                        total,
                    });
                },
            );
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Saving wallet"),
                completed: 0,
                total: 1,
            });
            let saved = if cfg!(test) {
                atho_wallet::wallet::datafile::save_new_wallet_with_iterations(
                    &wallet, &wallet_password_for_job, Path::new(&wallet_path_for_job),
                    TEST_WALLET_DATAFILE_ITERATIONS,
                )
            } else {
                atho_wallet::wallet::datafile::save_new_wallet(
                    &wallet, &wallet_password_for_job, Path::new(&wallet_path_for_job),
                )
            };
            saved.map_err(|err| format!("Cannot create or recover into this wallet folder: {err}. Choose a new folder, or open the existing wallet instead."))?;
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Saving wallet"),
                completed: 1,
                total: 1,
            });
            let wallet_fingerprint = hex::encode(wallet.wallet_fingerprint());
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 0,
                total: 1,
            });
            let wallet_addresses = wallet.discovery_addresses_up_to(WALLET_DISCOVERY_SCAN_STEPS[0]);
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 1,
                total: 1,
            });
            Ok(WalletPreparationOutcome {
                wallet,
                wallet_addresses,
                wallet_path: wallet_path_for_job.clone(),
                wallet_file_lock: Some(wallet_file_lock),
                wallet_password: wallet_password_for_job,
                registry_entry: Some(WalletRegistryEntry {
                    wallet_id: wallet_registry_entry_id(&wallet_path_for_job, now),
                    wallet_name: requested_name.clone(),
                    wallet_path: wallet_path_for_job,
                    network: network.id().to_string(),
                    created_at_unix: now,
                    updated_at_unix: now,
                    last_opened_at_unix: Some(now),
                    word_count: requested_word_count,
                    wallet_fingerprint: Some(wallet_fingerprint),
                }),
            })
        });
    }

    fn start_open_wallet_preparation(&mut self, wallet_path: String, wallet_password: String) {
        self.start_open_wallet_preparation_with_lock(wallet_path, wallet_password, true);
    }

    fn start_open_wallet_preparation_with_lock(
        &mut self,
        wallet_path: String,
        wallet_password: String,
        acquire_file_lock: bool,
    ) {
        let network = self.connection.network();
        let wallet_path_for_job = normalize_wallet_path_input(&wallet_path)
            .to_string_lossy()
            .into_owned();
        let wallet_password_for_job = Zeroizing::new(wallet_password);
        self.start_wallet_preparation_job("Loading wallet", move |sender| {
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Reading wallet"),
                completed: 0,
                total: 0,
            });
            let wallet_path_buf = PathBuf::from(&wallet_path_for_job);
            let wallet_file_lock = if acquire_file_lock {
                Some(
                    WalletFileLock::acquire(wallet_path_buf.as_path())
                        .map_err(|err| err.to_string())?,
                )
            } else {
                None
            };
            #[cfg(test)]
            let wallet = Wallet::load_from_datafile_with_iterations(
                wallet_path_buf.as_path(),
                &wallet_password_for_job,
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .map_err(|err| err.to_string())?;
            #[cfg(not(test))]
            let wallet = {
                let progress_sender = sender.clone();
                Wallet::load_from_datafile_with_progress(
                    wallet_path_buf.as_path(),
                    &wallet_password_for_job,
                    move |completed, total| {
                        let _ = progress_sender.send(WalletPreparationEvent::Progress {
                            stage: String::from("Preparing keypool"),
                            completed,
                            total,
                        });
                    },
                )
                .map_err(|err| err.to_string())?
            };
            if wallet.network != network {
                return Err(format!(
                    "wallet belongs to {} not {}",
                    wallet.network.id(),
                    network.id()
                ));
            }
            let now = current_unix_seconds();
            let existing_entry = load_wallet_registry(network)
                .entries
                .into_iter()
                .find(|entry| entry.wallet_path == wallet_path_for_job);
            let wallet_fingerprint = hex::encode(wallet.wallet_fingerprint());
            let registry_entry = existing_entry
                .map(|mut entry| {
                    entry.wallet_fingerprint = Some(wallet_fingerprint.clone());
                    entry
                })
                .unwrap_or_else(|| WalletRegistryEntry {
                    wallet_id: wallet_registry_entry_id(&wallet_path_for_job, now),
                    wallet_name: infer_wallet_name_from_path(&wallet_path_for_job),
                    wallet_path: wallet_path_for_job.clone(),
                    network: network.id().to_string(),
                    created_at_unix: now,
                    updated_at_unix: now,
                    last_opened_at_unix: Some(now),
                    word_count: 0,
                    wallet_fingerprint: Some(wallet_fingerprint),
                });
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 0,
                total: 1,
            });
            let wallet_addresses = wallet.discovery_addresses_up_to(WALLET_DISCOVERY_SCAN_STEPS[0]);
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 1,
                total: 1,
            });
            Ok(WalletPreparationOutcome {
                wallet,
                wallet_addresses,
                wallet_path: wallet_path_for_job.clone(),
                wallet_file_lock,
                wallet_password: wallet_password_for_job,
                registry_entry: Some(registry_entry),
            })
        });
    }

    pub(crate) fn start_import_wallet_file_preparation(
        &mut self,
        source_path: String,
        destination_path: String,
        wallet_password: String,
        wallet_name: String,
    ) {
        let network = self.connection.network();
        let source_path_for_job = PathBuf::from(source_path.trim());
        let destination_path_for_job = normalize_wallet_path_input(&destination_path);
        let destination_label = destination_path_for_job.to_string_lossy().into_owned();
        let requested_name = wallet_name.trim().to_owned();
        let wallet_password_for_job = Zeroizing::new(wallet_password);
        self.start_wallet_preparation_job("Restoring encrypted wallet", move |sender| {
            let wallet_file_lock = WalletFileLock::acquire(&destination_path_for_job)
                .map_err(|err| err.to_string())?;
            let metadata = Wallet::inspect_datafile(&source_path_for_job)
                .map_err(|err| format!("invalid wallet backup: {err}"))?;
            if metadata.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
                return Err(String::from(
                    "plaintext wallet backups cannot be imported into the desktop client",
                ));
            }
            if metadata.network != network {
                return Err(format!(
                    "wallet backup belongs to {} not {}",
                    metadata.network.id(),
                    network.id()
                ));
            }
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Authenticating backup"),
                completed: 0,
                total: 0,
            });
            let wallet = Wallet::restore_encrypted_datafile(
                &source_path_for_job,
                &destination_path_for_job,
                &wallet_password_for_job,
            )
            .map_err(|err| format!("wallet backup restore failed: {err}"))?;
            let fingerprint = hex::encode(wallet.wallet_fingerprint());
            if let Some(existing) =
                load_wallet_registry(network)
                    .entries
                    .into_iter()
                    .find(|entry| {
                        entry.wallet_fingerprint.as_deref() == Some(fingerprint.as_str())
                            && entry.wallet_path != destination_label
                    })
            {
                let _ = fs::remove_file(&destination_path_for_job);
                return Err(format!(
                    "this wallet is already installed as {}",
                    existing.wallet_name
                ));
            }
            let now = current_unix_seconds();
            let word_count = wallet
                .mnemonic_phrase()
                .map(MnemonicPhrase::word_count)
                .unwrap_or_default();
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 0,
                total: 1,
            });
            let wallet_addresses = wallet.discovery_addresses_up_to(WALLET_DISCOVERY_SCAN_STEPS[0]);
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: String::from("Preparing address list"),
                completed: 1,
                total: 1,
            });
            Ok(WalletPreparationOutcome {
                wallet,
                wallet_addresses,
                wallet_path: destination_label.clone(),
                wallet_file_lock: Some(wallet_file_lock),
                wallet_password: wallet_password_for_job,
                registry_entry: Some(WalletRegistryEntry {
                    wallet_id: wallet_registry_entry_id(&destination_label, now),
                    wallet_name: requested_name,
                    wallet_path: destination_label,
                    network: network.id().to_string(),
                    created_at_unix: now,
                    updated_at_unix: now,
                    last_opened_at_unix: Some(now),
                    word_count,
                    wallet_fingerprint: Some(fingerprint),
                }),
            })
        });
    }

    fn save_wallet_to_path(
        wallet: &Wallet,
        wallet_path: &str,
        password: &str,
    ) -> Result<(), String> {
        let path = normalize_wallet_path_input(wallet_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        if cfg!(test) {
            wallet
                .save_to_datafile_with_iterations(&path, password, TEST_WALLET_DATAFILE_ITERATIONS)
                .map_err(|err| err.to_string())
        } else {
            wallet
                .save_to_datafile(&path, password)
                .map_err(|err| err.to_string())
        }
    }

    #[cfg(test)]
    fn export_wallet_backup(&self, backup_path: &str, password: &str) -> Result<(), String> {
        if password.is_empty() {
            return Err(String::from(
                "Encrypted wallet backups require a non-empty passphrase",
            ));
        }
        let backup_path = PathBuf::from(backup_path.trim());
        if backup_path.as_os_str().is_empty() {
            return Err(String::from("Choose a backup destination"));
        }
        if backup_path.exists() {
            return Err(String::from(
                "Backup destination already exists; choose a new file name",
            ));
        }
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        if cfg!(test) {
            wallet
                .save_to_datafile_with_iterations(
                    &backup_path,
                    password,
                    TEST_WALLET_DATAFILE_ITERATIONS,
                )
                .map_err(|err| err.to_string())?;
        } else {
            wallet
                .save_to_datafile(&backup_path, password)
                .map_err(|err| err.to_string())?;
        }
        self.write_wallet_backup_metadata(backup_path.to_string_lossy().as_ref())
    }

    pub(crate) fn open_encrypted_backup_dialog(&mut self, destination_path: String) {
        let destination_path = normalize_export_path(&destination_path, "backup")
            .to_string_lossy()
            .into_owned();
        let mut form = EncryptedBackupForm::default();
        form.open = true;
        form.destination_path = destination_path;
        self.encrypted_backup_form = form;
    }

    pub(crate) fn submit_encrypted_backup_export(&mut self) -> Result<(), String> {
        if self.encrypted_backup_job.is_some() {
            return Err(String::from("An encrypted backup is already being created"));
        }
        if self.offline_address_export_job.is_some() {
            return Err(String::from(
                "Wait for the receive-address export to finish before creating a backup",
            ));
        }
        let current_password = self.encrypted_backup_form.current_password.clone();
        if current_password.is_empty() {
            return Err(String::from("Enter the current wallet password"));
        }
        let backup_password = if self.encrypted_backup_form.use_separate_password {
            self.encrypted_backup_form.backup_password.clone()
        } else {
            current_password.clone()
        };
        if self.encrypted_backup_form.use_separate_password
            && (backup_password.is_empty()
                || backup_password != self.encrypted_backup_form.backup_password_confirm)
        {
            return Err(String::from(
                "Backup passwords must match and cannot be empty",
            ));
        }
        let destination_path =
            normalize_export_path(&self.encrypted_backup_form.destination_path, "backup");
        if destination_path.as_os_str().is_empty() {
            return Err(String::from("Choose a backup destination"));
        }
        self.encrypted_backup_form.destination_path =
            destination_path.to_string_lossy().into_owned();
        if destination_path.exists() {
            return Err(String::from(
                "Backup destination already exists; choose a new file name",
            ));
        }
        let wallet = self
            .wallet_ref()
            .cloned()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet_path = self
            .wallet_path
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let active_fingerprint = wallet.wallet_fingerprint();
        let (sender, receiver) = mpsc::channel();
        self.encrypted_backup_form.error_message.clear();
        self.encrypted_backup_job = Some(EncryptedBackupJob { receiver });
        thread::spawn(move || {
            let current_password = Zeroizing::new(current_password);
            let backup_password = Zeroizing::new(backup_password);
            let result = (|| {
                let metadata = Wallet::inspect_datafile(Path::new(&wallet_path))
                    .map_err(|err| err.to_string())?;
                if metadata.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
                    return Err(String::from(
                        "Encrypt this legacy wallet before creating a backup",
                    ));
                }
                let authenticated = if cfg!(test) {
                    Wallet::load_from_datafile_with_iterations(
                        Path::new(&wallet_path),
                        current_password.as_str(),
                        TEST_WALLET_DATAFILE_ITERATIONS,
                    )
                } else {
                    Wallet::verify_encrypted_datafile(
                        Path::new(&wallet_path),
                        current_password.as_str(),
                    )
                }
                .map_err(|_| String::from("Wallet password rejected"))?;
                if authenticated.wallet_fingerprint() != active_fingerprint {
                    return Err(String::from("Wallet identity mismatch"));
                }
                if let Some(parent) = destination_path.parent() {
                    fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                }
                if cfg!(test) {
                    wallet.save_to_datafile_with_iterations(
                        &destination_path,
                        backup_password.as_str(),
                        TEST_WALLET_DATAFILE_ITERATIONS,
                    )
                } else {
                    wallet.save_to_datafile(&destination_path, backup_password.as_str())
                }
                .map_err(|err| err.to_string())?;
                let verified = if cfg!(test) {
                    Wallet::load_from_datafile_with_iterations(
                        &destination_path,
                        backup_password.as_str(),
                        TEST_WALLET_DATAFILE_ITERATIONS,
                    )
                } else {
                    Wallet::verify_encrypted_datafile(&destination_path, backup_password.as_str())
                }
                .map_err(|err| format!("Backup verification failed after saving: {err}"))?;
                if verified.wallet_fingerprint() != active_fingerprint {
                    return Err(String::from(
                        "Backup verification failed: wallet fingerprint mismatch",
                    ));
                }
                if !destination_path.is_file() {
                    return Err(String::from(
                        "Backup write completed without a visible destination file",
                    ));
                }
                Ok(destination_path
                    .canonicalize()
                    .unwrap_or(destination_path)
                    .to_string_lossy()
                    .into_owned())
            })();
            let _ = sender.send(result);
        });
        self.encrypted_backup_form.current_password.zeroize();
        self.encrypted_backup_form.backup_password.zeroize();
        self.encrypted_backup_form.backup_password_confirm.zeroize();
        Ok(())
    }

    fn poll_encrypted_backup_job(&mut self) {
        let Some(job) = self.encrypted_backup_job.as_ref() else {
            return;
        };
        let result = match job.receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(String::from("Encrypted backup worker disconnected"))
            }
        };
        self.encrypted_backup_job = None;
        match result {
            Ok(destination) => match self.write_wallet_backup_metadata(&destination) {
                Ok(()) => {
                    self.encrypted_backup_form = EncryptedBackupForm::default();
                    self.send_status = format!("Encrypted wallet backup saved to {destination}");
                    self.show_client_success(
                        "Encrypted backup saved",
                        format!("Verified backup file: {destination}"),
                        Some(PathBuf::from(destination)),
                    );
                }
                Err(err) => {
                    self.encrypted_backup_form.error_message =
                        format!("Backup file was saved, but metadata could not be written: {err}");
                    self.last_error = Some(self.encrypted_backup_form.error_message.clone());
                }
            },
            Err(err) => {
                self.encrypted_backup_form.error_message = friendly_client_error(&err);
                self.encrypted_backup_form.open = true;
                self.last_error = Some(err);
            }
        }
    }

    pub(crate) fn offline_address_export_count(&self) -> Result<usize, String> {
        let count = self
            .offline_address_export_form
            .address_count
            .trim()
            .parse::<usize>()
            .map_err(|_| String::from("Enter a whole number of receive addresses"))?;
        if count == 0 {
            return Err(String::from("Export at least one receive address"));
        }
        if count > 10_000 {
            return Err(String::from(
                "A single export is limited to 10,000 addresses; create additional lists as needed",
            ));
        }
        Ok(count)
    }

    pub(crate) fn offline_address_export_range(&self, count: usize) -> Result<(u32, u32), String> {
        let first = self
            .wallet_ref()
            .ok_or_else(|| String::from("Unlock the wallet before reserving addresses"))?
            .next_indices()
            .0;
        let count_u32 =
            u32::try_from(count).map_err(|_| String::from("Address count is too large"))?;
        let last = first
            .checked_add(count_u32.saturating_sub(1))
            .ok_or_else(|| String::from("Receive address index would overflow"))?;
        Ok((first, last))
    }

    pub(crate) fn offline_address_export_requires_warning(&self, count: usize) -> bool {
        count > self.wallet_configured_recovery_window()
    }

    pub(crate) fn start_offline_receive_address_export(
        &mut self,
        destination: String,
    ) -> Result<(), String> {
        if self.offline_address_export_job.is_some() {
            return Err(String::from("A receive-address export is already running"));
        }
        if self.encrypted_backup_job.is_some() {
            return Err(String::from(
                "Wait for the encrypted backup to finish before exporting addresses",
            ));
        }
        if self.send_job.is_some() || self.wallet_preparation_job.is_some() {
            return Err(String::from(
                "Wait for the active wallet operation to finish before exporting addresses",
            ));
        }
        let count = self.offline_address_export_count()?;
        if self.offline_address_export_requires_warning(count)
            && !self.offline_address_export_form.acknowledge_recovery_gap
        {
            return Err(String::from(
                "Confirm the recovery-gap warning before exporting this many unused addresses",
            ));
        }
        let (first_index, last_index) = self.offline_address_export_range(count)?;
        let destination_path = PathBuf::from(destination.trim());
        if destination_path.as_os_str().is_empty() {
            return Err(String::from("Choose an address-list destination"));
        }
        if destination_path.exists() {
            return Err(String::from(
                "Address-list destination already exists; choose a new file name",
            ));
        }
        let wallet = self
            .wallet_ref()
            .cloned()
            .ok_or_else(|| String::from("Unlock the wallet before reserving addresses"))?;
        let wallet_path = self
            .wallet_path
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet_password = self.wallet_session_password.clone().unwrap_or_default();
        let network = wallet.network;
        let wallet_id = hex::encode(wallet.wallet_fingerprint());
        let (sender, receiver) = mpsc::channel();
        self.offline_address_export_job = Some(OfflineAddressExportJob { receiver });
        self.offline_address_export_completed = 0;
        self.offline_address_export_total = count;
        self.offline_address_export_form.destination_path = destination;
        self.stop_mining_job();
        thread::spawn(move || {
            let result = (|| {
                let mut updated_wallet = wallet;
                let mut addresses = Vec::with_capacity(count);
                let progress_step = (count / 200).max(1);
                for completed in 1..=count {
                    addresses.push(
                        updated_wallet
                            .try_checkout_receive_address_with_label(None)
                            .map_err(|error| error.to_string())?,
                    );
                    if completed == count || completed % progress_step == 0 {
                        let _ = sender.send(OfflineAddressExportEvent::Progress {
                            completed,
                            total: count,
                        });
                    }
                }
                let document = build_offline_receive_address_document(
                    network,
                    &wallet_id,
                    first_index,
                    last_index,
                    &addresses,
                );
                write_locked_public_address_list(&destination_path, document.as_bytes())?;
                let persist_result = if cfg!(test) {
                    updated_wallet.save_to_datafile_with_iterations(
                        Path::new(&wallet_path),
                        wallet_password.as_str(),
                        TEST_WALLET_DATAFILE_ITERATIONS,
                    )
                } else {
                    updated_wallet
                        .save_to_datafile(Path::new(&wallet_path), wallet_password.as_str())
                };
                if let Err(err) = persist_result {
                    let _ = fs::remove_file(&destination_path);
                    return Err(format!(
                        "Wallet could not reserve the exported addresses: {err}"
                    ));
                }
                lock_public_address_list(&destination_path)?;
                Ok(OfflineAddressExportOutcome {
                    wallet: updated_wallet,
                    addresses,
                    destination: destination_path
                        .canonicalize()
                        .unwrap_or(destination_path)
                        .to_string_lossy()
                        .into_owned(),
                    first_index,
                    last_index,
                })
            })();
            let _ = sender.send(OfflineAddressExportEvent::Finished(result));
        });
        Ok(())
    }

    fn poll_offline_address_export_job(&mut self) {
        let Some(job) = self.offline_address_export_job.as_ref() else {
            return;
        };
        let mut finished = None;
        while let Ok(event) = job.receiver.try_recv() {
            match event {
                OfflineAddressExportEvent::Progress { completed, total } => {
                    self.offline_address_export_completed = completed;
                    self.offline_address_export_total = total;
                }
                OfflineAddressExportEvent::Finished(result) => finished = Some(result),
            }
        }
        let Some(result) = finished else {
            return;
        };
        self.offline_address_export_job = None;
        match result {
            Ok(outcome) => {
                let snapshot = outcome.wallet.snapshot.clone();
                let latest_address = outcome.addresses.last().cloned();
                self.wallet = Some(outcome.wallet);
                self.ui_state.wallet_snapshot = snapshot.clone();
                self.view_model.ui_state.wallet_snapshot = snapshot;
                for address in outcome.addresses {
                    self.append_generated_address(address);
                }
                self.current_receive_address = latest_address;
                self.wallet_cache_dirty = true;
                self.offline_address_export_form.acknowledge_recovery_gap = false;
                self.send_status = format!("Receive address list saved to {}", outcome.destination);
                self.show_client_success(
                    "Receive addresses exported",
                    format!(
                        "Reserved R{:04} through R{:04} and saved a read-only list.",
                        outcome.first_index, outcome.last_index
                    ),
                    Some(PathBuf::from(outcome.destination)),
                );
            }
            Err(err) => {
                self.last_error = Some(err);
            }
        }
    }

    fn export_wallet_recovery_json(&self, export_path: &str) -> Result<(), String> {
        let export = self.wallet_recovery_export()?;
        let path = PathBuf::from(export_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(&export).map_err(|err| err.to_string())?;
        fs::write(&path, bytes).map_err(|err| err.to_string())?;
        restrict_sensitive_export_permissions(&path)
    }

    pub(crate) fn export_node_privacy_report(&self, export_path: &str) -> Result<(), String> {
        let trimmed = export_path.trim();
        if trimmed.is_empty() {
            return Err(String::from("Choose a node privacy report path first"));
        }
        let path = PathBuf::from(trimmed);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let privacy = &self.view_model.network_privacy;
        let mut lines = vec![
            String::from("Atho Network Privacy Report"),
            format!("Network: {}", self.connection.network().id()),
            format!("Status: {}", privacy.status),
            format!(
                "PQC transport encryption required: {}",
                yes_no(privacy.transport_encryption_required)
            ),
            format!("Transport version: {}", privacy.transport_version),
            format!(
                "Node identity authentication: {}",
                yes_no(privacy.node_identity_auth_enabled)
            ),
            format!("Local node ID: {}", dash_if_empty(&privacy.node_id_hex)),
            format!(
                "Local node public key: {}",
                dash_if_empty(&privacy.node_public_key_hex)
            ),
            format!(
                "Local node identity path: {}",
                dash_if_empty(&privacy.node_identity_path)
            ),
            format!(
                "Local node identity created unix: {}",
                privacy.node_identity_created_at_unix
            ),
            format!(
                "Private identity exportable from GUI: {}",
                yes_no(privacy.private_identity_exportable)
            ),
            format!(
                "Directional rekeying: {}",
                yes_no(privacy.directional_rekey_enabled)
            ),
            format!("Rekey after records: {}", privacy.rekey_after_records),
            format!("Rekey after bytes: {}", privacy.rekey_after_bytes),
            format!(
                "Encrypted feature negotiation: {}",
                yes_no(privacy.encrypted_feature_negotiation)
            ),
            format!(
                "Tx-origin batching: {}",
                yes_no(privacy.tx_origin_batching_enabled)
            ),
            format!("Tx relay jitter ms: {}", privacy.tx_relay_jitter_ms),
            format!(
                "Authenticated connected peers: {}",
                privacy.authenticated_peer_count
            ),
            format!(
                "Known peer identities: {}",
                privacy.known_peer_identity_count
            ),
        ];
        if let Some(warning) = &privacy.warning {
            lines.push(format!("Warning: {warning}"));
        }
        lines.push(String::new());
        lines.push(String::from("Current Peers"));
        if self.view_model.peers.is_empty() {
            lines.push(String::from("- none"));
        } else {
            for peer in &self.view_model.peers {
                lines.push(format!(
                    "- {} {:?} identity={} node_id={} bytes_sent={} bytes_received={}",
                    peer.remote_addr,
                    peer.direction,
                    peer.node_identity_status.as_deref().unwrap_or("-"),
                    peer.node_id_hex.as_deref().unwrap_or("-"),
                    peer.bytes_sent,
                    peer.bytes_received
                ));
            }
        }
        lines.push(String::new());
        lines.push(String::from(
            "Private node identity keys and live session keys are not exported.",
        ));
        fs::write(path, format!("{}\n", lines.join("\n"))).map_err(|err| err.to_string())
    }

    fn export_wallet_recovery_text(&self, export_path: &str) -> Result<(), String> {
        let export = self.wallet_recovery_export()?;
        let path = PathBuf::from(export_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let phrase = export
            .mnemonic_phrase
            .clone()
            .unwrap_or_else(|| String::from("Unavailable"));
        let current_receive_index = export
            .current_receive_index
            .map(|index| format!("R{index:04}"))
            .unwrap_or_else(|| String::from("Unavailable"));
        let next_receive_index = format!("R{:04}", export.next_receive_index);
        let next_change_index = format!("C{:04}", export.next_change_index);
        let highest_generated_receive_index = export
            .highest_generated_receive_index
            .map(|index| format!("R{index:04}"))
            .unwrap_or_else(|| String::from("Unavailable"));
        let highest_generated_change_index = export
            .highest_generated_change_index
            .map(|index| format!("C{index:04}"))
            .unwrap_or_else(|| String::from("Unavailable"));
        let highest_reserved_receive_index = export
            .highest_reserved_receive_index
            .map(|index| format!("R{index:04}"))
            .unwrap_or_else(|| String::from("Unavailable"));
        let highest_reserved_change_index = export
            .highest_reserved_change_index
            .map(|index| format!("C{index:04}"))
            .unwrap_or_else(|| String::from("Unavailable"));
        let text = format!(
            "Atho Wallet Recovery Export\n\
            ==========================\n\
            Wallet Name: {wallet_name}\n\
            Wallet ID: {wallet_id}\n\
            Network: {network}\n\
            Wallet Mode: {profile_scope}\n\
            Seed Passphrase: use the original if set; it is not included here\n\
            Wallet Path: {wallet_path}\n\
            Exported At: {exported_at_unix}\n\
            Mnemonic Word Count: {mnemonic_word_count}\n\
            Recovery Phrase: {phrase}\n\
            Configured Recovery Window: {configured_recovery_window}\n\
            Active Scan Window: {active_scan_window}\n\
            Current Receive Index: {current_receive_index}\n\
            Next Receive Index: {next_receive_index}\n\
            Next Change Index: {next_change_index}\n\
            Highest Generated Receive Index: {highest_generated_receive_index}\n\
            Highest Generated Change Index: {highest_generated_change_index}\n\
            Highest Reserved Receive Index: {highest_reserved_receive_index}\n\
            Highest Reserved Change Index: {highest_reserved_change_index}\n",
            wallet_name = export.wallet_name,
            wallet_id = export
                .wallet_id
                .unwrap_or_else(|| String::from("Unavailable")),
            network = export.network,
            profile_scope = export.profile_scope,
            wallet_path = export.wallet_path,
            exported_at_unix = export.exported_at_unix,
            mnemonic_word_count = export.mnemonic_word_count,
            phrase = phrase,
            configured_recovery_window = export.configured_recovery_window,
            active_scan_window = export.active_scan_window,
            current_receive_index = current_receive_index,
            next_receive_index = next_receive_index,
            next_change_index = next_change_index,
            highest_generated_receive_index = highest_generated_receive_index,
            highest_generated_change_index = highest_generated_change_index,
            highest_reserved_receive_index = highest_reserved_receive_index,
            highest_reserved_change_index = highest_reserved_change_index,
        );
        fs::write(&path, text).map_err(|err| err.to_string())?;
        restrict_sensitive_export_permissions(&path)
    }

    fn export_wallet_recovery_phrase_qr(&self, export_path: &str) -> Result<(), String> {
        let export = self.wallet_recovery_export()?;
        let phrase = export
            .mnemonic_phrase
            .clone()
            .ok_or_else(|| String::from("No recovery phrase is loaded for this wallet"))?;
        let subtitle = format!("Recovery phrase QR • {} words", export.mnemonic_word_count);
        let footer = format!(
            "{} • {} • keep offline",
            export.network, export.profile_scope
        );
        write_labeled_qr_png(
            export_path,
            &export.wallet_name,
            &subtitle,
            &footer,
            &phrase,
            true,
        )
    }

    fn export_receive_address_qr(&self, export_path: &str, payload: &str) -> Result<(), String> {
        let request = PaymentUri::parse(payload)
            .or_else(|_| PaymentUri::new(payload.to_owned()))
            .map_err(|err| format!("Unable to parse receive payment request: {err}"))?;
        let subtitle = format!("Typo check: {}", request.typo_check);
        write_labeled_qr_png(
            export_path,
            self.current_wallet_name.as_deref().unwrap_or("Atho Wallet"),
            &subtitle,
            &request.address,
            payload,
            false,
        )
    }

    pub(crate) fn receive_payment_uri(
        &self,
        address: &str,
        request: Option<&ReceiveRequestRecord>,
    ) -> String {
        let Ok(mut uri) = PaymentUri::new(address.to_owned()) else {
            return address.to_owned();
        };
        if let Some(request) = request {
            uri.amount_atoms = request.amount_atoms;
            uri.label = (!request.label.is_empty()).then(|| request.label.clone());
            uri.message = (!request.message.is_empty()).then(|| request.message.clone());
        }
        uri.to_string()
    }

    fn suggested_receive_qr_export_path(
        &self,
        detail_address: &str,
        selected_request: Option<&ReceiveRequestRecord>,
    ) -> String {
        let wallet_path = self
            .wallet_path
            .as_deref()
            .unwrap_or(self.open_form.wallet_path.as_str());
        receive_address_qr_path(
            wallet_path,
            self.wallet_current_receive_index(),
            detail_address,
            selected_request,
        )
    }

    fn write_wallet_backup_metadata(&self, backup_path: &str) -> Result<(), String> {
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let (receive_keypool_queued, change_keypool_queued) = wallet.keypool_depths();
        let (highest_generated_receive_index, highest_generated_change_index) =
            wallet.highest_generated_indices();
        let (highest_reserved_receive_index, highest_reserved_change_index) =
            wallet.highest_reserved_indices();
        let (next_receive_index, next_change_index) = wallet.next_indices();
        let metadata = WalletBackupMetadata {
            network: wallet.network.id().to_string(),
            exported_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            configured_recovery_window: wallet.restore_gap_limit(),
            active_scan_window: self.wallet_discovery_scan_limit,
            receive_keypool_queued,
            change_keypool_queued,
            highest_generated_receive_index,
            highest_generated_change_index,
            highest_reserved_receive_index,
            highest_reserved_change_index,
            next_receive_index,
            next_change_index,
        };
        let metadata_path = PathBuf::from(format!(
            "{}.meta.json",
            Path::new(backup_path).to_string_lossy()
        ));
        let metadata_bytes = serde_json::to_vec_pretty(&metadata).map_err(|err| err.to_string())?;
        fs::write(&metadata_path, metadata_bytes).map_err(|err| err.to_string())?;
        restrict_sensitive_export_permissions(&metadata_path)
    }

    fn persist_startup_wallet_metadata(&self) -> Result<(), String> {
        let wallet_path = self
            .wallet_path
            .as_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let metadata = WalletStartupMetadata {
            wallet_path: wallet_path.clone(),
            recorded_at_unix: current_unix_seconds(),
        };
        let metadata_path = startup_wallet_metadata_path(self.connection.network());
        let bytes = serde_json::to_vec_pretty(&metadata).map_err(|err| err.to_string())?;
        atomic_write_client_file(&metadata_path, &bytes)
    }

    fn persist_client_display_preferences(&self) -> Result<(), String> {
        let preferences_path = client_display_preferences_path(self.connection.network());
        if let Some(parent) = preferences_path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let bytes =
            serde_json::to_vec_pretty(&self.display_preferences).map_err(|err| err.to_string())?;
        fs::write(preferences_path, bytes).map_err(|err| err.to_string())
    }

    fn persist_coin_control_metadata(&self) -> Result<(), String> {
        let path = coin_control_metadata_path(self.connection.network());
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(&self.coin_control_metadata)
            .map_err(|err| err.to_string())?;
        fs::write(path, bytes).map_err(|err| err.to_string())
    }

    pub(crate) fn save_node_settings(&mut self) -> Result<String, String> {
        if self.node_settings_form.mining_reward_address.trim()
            != self.approved_mining_reward_address.trim()
        {
            return Err("Unlock the wallet and authorize payout changes with its password in Mining settings".into());
        }
        let network = self.connection.network();
        let mut config = atho_node::config::NodeConfig::from_env(network);
        config.network = network;
        config.rpc_auth.enabled = self.node_settings_form.rpc_auth_enabled;
        config.rpc_auth.cookie_auth = self.node_settings_form.rpc_cookie_auth;
        config.rpc_auth.username = self.node_settings_form.rpc_user.trim().to_string();
        config.mining_reward_address = self
            .node_settings_form
            .mining_reward_address
            .trim()
            .to_string();
        config.wallet.enabled = self.node_settings_form.wallet_enabled;
        config.wallet.require_encryption = self.node_settings_form.wallet_require_encryption;
        config.mempool.max_vbytes =
            parse_mib_setting(&self.node_settings_form.max_mempool_mib, "max mempool")? as usize;
        config.mempool.max_transactions = parse_usize_setting(
            &self.node_settings_form.max_mempool_transactions,
            "max mempool transactions",
        )?;
        config.storage.archive_mode = self.node_settings_form.archive_mode;
        config.storage.prune_target_bytes =
            parse_mib_setting(&self.node_settings_form.prune_mib, "prune target")?;
        config.storage.db_cache_bytes =
            parse_mib_setting(&self.node_settings_form.db_cache_mib, "database cache")?;
        config.storage.db_max_readers =
            parse_u32_setting(&self.node_settings_form.db_max_readers, "database readers")?;
        config.peers.max_connections =
            parse_usize_setting(&self.node_settings_form.max_peer_connections, "max peers")?;
        config.peers.auto_port_mapping = self.node_settings_form.auto_port_mapping;
        config.peers.peer_only = self.node_settings_form.peer_only;
        config.peers.advertise_mode = self
            .node_settings_form
            .advertise_mode
            .parse()
            .map_err(|err: String| err)?;
        config.peers.manual_peers = parse_peer_endpoint_list(
            &self.node_settings_form.manual_peer_addresses,
            network.p2p_port(),
            256,
        )?;
        config.peers.dns_seed_hosts =
            parse_dns_seed_list(&self.node_settings_form.dns_seed_hosts, 64)?;
        config.peers.advertise_addresses = parse_peer_endpoint_list(
            &self.node_settings_form.advertise_addresses,
            network.p2p_port(),
            64,
        )?;
        config.sync.fast_body_download = self.node_settings_form.fast_sync_enabled;
        config.sync.background_validation = self.node_settings_form.background_validation_enabled;
        config.sync.checkpoint_anchored_sync = self.node_settings_form.checkpoint_sync_enabled;
        config.sync.bootstrap_snapshot_path = self
            .node_settings_form
            .bootstrap_snapshot_path
            .trim()
            .to_string();
        config.sync.bootstrap_snapshot_hash = self
            .node_settings_form
            .bootstrap_snapshot_hash
            .trim()
            .to_string();
        config.notifications.enabled = self.node_settings_form.desktop_notifications_enabled;
        config.notifications.node_events = self.node_settings_form.notify_node_events;
        config.notifications.sync_events = self.node_settings_form.notify_sync_events;
        config.notifications.block_events = self.node_settings_form.notify_block_events;
        config.notifications.peer_events = self.node_settings_form.notify_peer_events;
        config.notifications.mining_events = self.node_settings_form.notify_mining_events;
        config.notifications.transaction_events = self.node_settings_form.notify_transaction_events;

        if config.rpc_auth.enabled && config.rpc_auth.username.is_empty() {
            return Err(String::from("RPC auth requires an operator username"));
        }
        if !config.mining_reward_address.is_empty() {
            let target = self.validate_mining_reward_address(&config.mining_reward_address)?;
            if self.wallet_locked && !self.mining_reward_target_belongs_to_loaded_wallet(&target) {
                return Err(String::from(
                    "Unlock the wallet before changing the miner to a non-wallet reward address",
                ));
            }
        }
        if config.rpc_auth.enabled && !config.rpc_auth.cookie_auth {
            let updating_hash = !self.node_settings_form.rpc_password.trim().is_empty();
            let preserving_hash = config.rpc_auth.password_hmac.is_some()
                || !config.rpc_auth.password.trim().is_empty();
            if !updating_hash && !preserving_hash {
                return Err(String::from(
                    "RPC auth without local cookie auth needs a password so Atho can write a hashed rpcauth entry.",
                ));
            }
        }
        if config.wallet.enabled
            && config.wallet.require_encryption
            && self.wallet.is_some()
            && self
                .wallet_session_password
                .as_ref()
                .map(|password| password.as_str())
                .unwrap_or_default()
                .is_empty()
        {
            return Err(String::from(
                "Wallet protection is enabled. Set a wallet passphrase in Backup & Passphrase before saving this mode.",
            ));
        }

        if config.rpc_auth.enabled && !self.node_settings_form.rpc_password.trim().is_empty() {
            config.rpc_auth.password_hmac = Some(
                atho_node::config::RpcHashedCredential::from_password(
                    &config.rpc_auth.username,
                    self.node_settings_form.rpc_password.trim(),
                )
                .map_err(|err| err.to_string())?,
            );
        } else if config.rpc_auth.enabled
            && config.rpc_auth.password_hmac.is_none()
            && !config.rpc_auth.password.trim().is_empty()
        {
            config.rpc_auth.password_hmac = Some(
                atho_node::config::RpcHashedCredential::from_password(
                    &config.rpc_auth.username,
                    config.rpc_auth.password.trim(),
                )
                .map_err(|err| err.to_string())?,
            );
        } else if config.rpc_auth.enabled
            && config.rpc_auth.password_hmac.is_some()
            && config.rpc_auth.username
                != config
                    .rpc_auth
                    .password_hmac
                    .as_ref()
                    .map(|credential| credential.username.as_str())
                    .unwrap_or_default()
        {
            return Err(String::from(
                "Changing the RPC username requires entering a new password so Atho can regenerate the hashed rpcauth entry.",
            ));
        }
        config.rpc_auth.password.zeroize();
        config.rpc_auth.cookie_secret = None;

        config
            .write_operator_config_file()
            .map_err(|err| err.to_string())?;
        if !config.mining_reward_address.is_empty()
            && self.ui_state.connected
            && self.view_model.running
        {
            self.update_runtime_mining_reward_address(&config.mining_reward_address)?;
        }
        self.node_settings_form = NodeSettingsForm::from_config(&config);
        self.desktop_notifier = atho_node::notifications::DesktopNotifier::new(
            self.active_network(),
            config.notifications,
        );
        Ok(format!(
            "Node settings saved to {}. Restart the local node for runtime-only changes.",
            atho_node::config::NodeConfig::config_file_path().display()
        ))
    }

    pub(crate) fn connect_peer_from_wizard(&mut self, retain: bool) {
        let network = self.connection.network();
        let address = match normalize_peer_endpoint(
            &self.node_settings_form.peer_wizard_address,
            network.p2p_port(),
        ) {
            Ok(address) => address,
            Err(err) => {
                self.last_error = Some(err);
                return;
            }
        };
        let mode = if retain { "add" } else { "onetry" };
        let response = self
            .connection
            .request(RpcRequest::ExecuteCommand(CommandInvocation::new(
                "addnode",
                vec![address.clone(), mode.to_string()],
            )));
        match response {
            RpcResponse::Command(command) if command.command == "addnode" => {
                if retain {
                    match parse_peer_endpoint_list(
                        &self.node_settings_form.manual_peer_addresses,
                        network.p2p_port(),
                        256,
                    ) {
                        Ok(mut peers) => {
                            if !peers.contains(&address) {
                                peers.push(address.clone());
                            }
                            self.node_settings_form.manual_peer_addresses = peers.join("\n");
                        }
                        Err(err) => {
                            self.last_error = Some(err);
                            return;
                        }
                    }
                }
                self.node_settings_form.peer_wizard_address.clear();
                self.last_error = None;
                self.send_status = if retain {
                    format!(
                        "Added {address} as a retained peer. Save Node Settings to keep it after restart."
                    )
                } else {
                    format!("Started a one-time connection to {address}")
                };
            }
            RpcResponse::Error(err) => {
                self.last_error = Some(format!("Could not connect to {address}: {err}"));
            }
            other => {
                self.last_error = Some(format!(
                    "Unexpected response while connecting to {address}: {other:?}"
                ));
            }
        }
    }

    pub(crate) fn send_test_desktop_notification(&mut self) {
        self.desktop_notifier = atho_node::notifications::DesktopNotifier::new(
            self.active_network(),
            atho_node::config::NotificationConfig {
                enabled: true,
                node_events: self.node_settings_form.notify_node_events,
                sync_events: self.node_settings_form.notify_sync_events,
                block_events: self.node_settings_form.notify_block_events,
                peer_events: self.node_settings_form.notify_peer_events,
                mining_events: self.node_settings_form.notify_mining_events,
                transaction_events: self.node_settings_form.notify_transaction_events,
            },
        );
        self.desktop_notifier.test_notification();
        self.operator_event_status = String::from("Test desktop alert queued");
        self.send_status = self.operator_event_status.clone();
        self.last_error = None;
    }

    pub(crate) fn save_notification_preferences(&mut self) {
        let mut config = atho_node::config::NodeConfig::from_env(self.active_network());
        config.network = self.active_network();
        config.notifications.enabled = self.node_settings_form.desktop_notifications_enabled;
        config.notifications.node_events = self.node_settings_form.notify_node_events;
        config.notifications.sync_events = self.node_settings_form.notify_sync_events;
        config.notifications.peer_events = self.node_settings_form.notify_peer_events;
        config.notifications.block_events = self.node_settings_form.notify_block_events;
        config.notifications.mining_events = self.node_settings_form.notify_mining_events;
        config.notifications.transaction_events = self.node_settings_form.notify_transaction_events;
        match config.write_operator_config_file() {
            Ok(()) => {
                self.desktop_notifier = atho_node::notifications::DesktopNotifier::new(
                    self.active_network(),
                    config.notifications,
                );
                self.operator_event_status = String::from("Desktop alert choices saved and active");
                self.last_error = None;
            }
            Err(err) => {
                let message = format!("Could not save notification choices: {err}");
                self.operator_event_status = message.clone();
                self.last_error = Some(message);
            }
        }
    }

    fn persist_recipient_address_book(&self) -> Result<(), String> {
        let address_book_path = recipient_address_book_path(self.connection.network());
        if let Some(parent) = address_book_path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(&self.recipient_address_book)
            .map_err(|err| err.to_string())?;
        fs::write(address_book_path, bytes).map_err(|err| err.to_string())
    }

    pub(crate) fn open_recipient_address_book(&mut self) {
        self.recipient_address_book_open = true;
        self.recipient_address_editor_open = false;
        self.recipient_address_book_filter.clear();
    }

    pub(crate) fn start_add_current_recipient_to_address_book(&mut self) {
        self.recipient_address_book_open = true;
        self.recipient_address_editor_open = true;
        self.recipient_address_editor_id = None;
        self.recipient_address_editor_label = self.send_label.trim().to_owned();
        self.recipient_address_editor_address = self.send_to.trim().to_owned();
        self.recipient_address_editor_notes.clear();
    }

    pub(crate) fn edit_recipient_address_book_entry(&mut self, id: &str) {
        let Some(entry) = self
            .recipient_address_book
            .iter()
            .find(|entry| entry.id == id)
        else {
            self.last_error = Some(String::from("Recipient address book entry not found"));
            return;
        };
        self.recipient_address_book_open = true;
        self.recipient_address_editor_open = true;
        self.recipient_address_editor_id = Some(entry.id.clone());
        self.recipient_address_editor_label = entry.label.clone();
        self.recipient_address_editor_address = entry.address.clone();
        self.recipient_address_editor_notes = entry.notes.clone();
    }

    pub(crate) fn save_recipient_address_book_entry(&mut self) -> Result<(), String> {
        let label = self.recipient_address_editor_label.trim();
        let address = self.recipient_address_editor_address.trim();
        let notes = self.recipient_address_editor_notes.trim();
        if label.is_empty() {
            return Err(String::from("Enter a recipient label"));
        }
        if address.is_empty() {
            return Err(String::from("Enter a recipient address"));
        }
        let identity = recipient_address_identity(address)
            .ok_or_else(|| String::from("Invalid Atho address"))?;
        let typo_check = address_typo_check(address).map_err(|err| err.to_string())?;
        let network = identity.1;
        if network != self.connection.network() {
            return Err(format!("Address belongs to {}", network.id()));
        }
        let now = current_unix_seconds();
        if self.recipient_address_book.iter().any(|entry| {
            recipient_address_identity(&entry.address).as_ref() == Some(&identity)
                && match self.recipient_address_editor_id.as_ref() {
                    Some(current_id) => current_id != &entry.id,
                    None => true,
                }
        }) {
            return Err(String::from(
                "That address is already saved in the recipient address book",
            ));
        }
        if let Some(existing_id) = self.recipient_address_editor_id.as_ref() {
            if let Some(entry) = self
                .recipient_address_book
                .iter_mut()
                .find(|entry| &entry.id == existing_id)
            {
                entry.label = label.to_owned();
                entry.address = address.to_owned();
                entry.typo_check = typo_check.clone();
                entry.notes = notes.to_owned();
                entry.updated_at_unix = now;
            } else {
                return Err(String::from("Recipient address book entry not found"));
            }
        } else {
            self.recipient_address_book.push(RecipientAddressEntry {
                id: recipient_address_entry_id(address, now),
                label: label.to_owned(),
                address: address.to_owned(),
                typo_check,
                notes: notes.to_owned(),
                created_at_unix: now,
                updated_at_unix: now,
                last_used_at_unix: None,
            });
        }
        self.recipient_address_book.sort_by(|left, right| {
            left.label
                .to_ascii_lowercase()
                .cmp(&right.label.to_ascii_lowercase())
                .then(left.address.cmp(&right.address))
        });
        self.persist_recipient_address_book()?;
        self.recipient_address_editor_open = false;
        self.recipient_address_editor_id = None;
        self.recipient_address_editor_label.clear();
        self.recipient_address_editor_address.clear();
        self.recipient_address_editor_notes.clear();
        self.last_error = None;
        self.send_status = String::from("Recipient saved to address book");
        Ok(())
    }

    pub(crate) fn delete_recipient_address_book_entry(&mut self, id: &str) -> Result<(), String> {
        let original_len = self.recipient_address_book.len();
        self.recipient_address_book.retain(|entry| entry.id != id);
        if self.recipient_address_book.len() == original_len {
            return Err(String::from("Recipient address book entry not found"));
        }
        self.persist_recipient_address_book()?;
        self.last_error = None;
        self.send_status = String::from("Recipient removed from address book");
        Ok(())
    }

    pub(crate) fn select_recipient_address_book_entry(&mut self, id: &str) -> Result<(), String> {
        let now = current_unix_seconds();
        let Some(index) = self
            .recipient_address_book
            .iter()
            .position(|entry| entry.id == id)
        else {
            return Err(String::from("Recipient address book entry not found"));
        };
        let (address, label) = {
            let entry = &mut self.recipient_address_book[index];
            entry.last_used_at_unix = Some(now);
            entry.updated_at_unix = now;
            (entry.address.clone(), entry.label.clone())
        };
        self.send_to = address;
        if !label.trim().is_empty() {
            self.send_label = label.clone();
        }
        self.persist_recipient_address_book()?;
        self.recipient_address_book_open = false;
        self.recipient_address_editor_open = false;
        self.last_error = None;
        self.send_status = format!("Loaded recipient {label}");
        Ok(())
    }

    fn mark_recipient_address_book_entry_used(&mut self, address: &str) {
        let normalized = address.trim();
        let Some(identity) = recipient_address_identity(normalized) else {
            return;
        };
        let Some(index) = self.recipient_address_book.iter().position(|entry| {
            recipient_address_identity(&entry.address).as_ref() == Some(&identity)
        }) else {
            return;
        };
        let now = current_unix_seconds();
        {
            let entry = &mut self.recipient_address_book[index];
            entry.last_used_at_unix = Some(now);
            entry.updated_at_unix = now;
        }
        let _ = self.persist_recipient_address_book();
    }

    fn change_wallet_passphrase(&mut self, password: &str) -> Result<(), String> {
        if self.encrypted_backup_job.is_some() || self.offline_address_export_job.is_some() {
            return Err(String::from(
                "Wait for the active wallet export to finish before changing the password",
            ));
        }
        if password.is_empty() {
            return Err(String::from("Wallet passphrase cannot be empty"));
        }
        let wallet_path = self
            .wallet_path
            .as_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        Self::save_wallet_to_path(wallet, wallet_path, password)?;
        self.wallet_session_password = Some(Zeroizing::new(password.to_owned()));
        Ok(())
    }

    pub(crate) fn reveal_recovery_phrase(&mut self, password: &str) -> Result<(), String> {
        self.authenticate_active_wallet_password(password)?;
        self.recovery_phrase_revealed_until = Some(Instant::now() + Duration::from_secs(120));
        self.last_wallet_activity = Instant::now();
        Ok(())
    }

    fn authenticate_active_wallet_password(&self, password: &str) -> Result<(), String> {
        let path = self
            .wallet_path
            .as_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let metadata = Wallet::inspect_datafile(Path::new(path)).map_err(|err| err.to_string())?;
        if metadata.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
            return Err(String::from(
                "Encrypt this legacy wallet before revealing recovery material",
            ));
        }
        if password.is_empty() {
            return Err(String::from("Enter the current wallet password"));
        }
        let verified = Wallet::verify_encrypted_datafile(Path::new(path), password)
            .map_err(|_| String::from("Wallet password rejected"))?;
        let active_fingerprint = self
            .wallet_ref()
            .map(Wallet::wallet_fingerprint)
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        if verified.wallet_fingerprint() != active_fingerprint {
            return Err(String::from("Wallet backup identity mismatch"));
        }
        Ok(())
    }

    pub(crate) fn recovery_phrase_is_revealed(&self) -> bool {
        self.recovery_phrase_revealed_until
            .is_some_and(|deadline| Instant::now() < deadline)
    }

    pub(crate) fn hide_recovery_phrase(&mut self) {
        self.recovery_phrase_revealed_until = None;
        self.wallet_management_form.current_password.zeroize();
    }

    pub(crate) fn verify_wallet_backup(
        &self,
        backup_path: &str,
        password: &str,
    ) -> Result<String, String> {
        if password.is_empty() {
            return Err(String::from("Enter the backup password"));
        }
        let backup = Wallet::verify_encrypted_datafile(Path::new(backup_path), password)
            .map_err(|err| format!("Backup verification failed: {err}"))?;
        let active = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        if backup.network != active.network
            || backup.wallet_fingerprint() != active.wallet_fingerprint()
        {
            return Err(String::from(
                "Backup is valid but belongs to a different wallet or network",
            ));
        }
        Ok(hex::encode(backup.wallet_fingerprint()))
    }

    pub(crate) fn apply_wallet_idle_timeout(&mut self) -> Result<(), String> {
        let minutes = self
            .wallet_management_form
            .idle_timeout_minutes_input
            .trim()
            .parse::<u64>()
            .map_err(|_| String::from("Idle timeout must be a whole number of minutes"))?;
        if !(1..=1_440).contains(&minutes) {
            return Err(String::from(
                "Idle timeout must be between 1 and 1440 minutes",
            ));
        }
        self.wallet_idle_timeout = Duration::from_secs(minutes * 60);
        self.last_wallet_activity = Instant::now();
        Ok(())
    }

    pub(crate) fn lock_active_wallet(&mut self, reason: &str) {
        if self.wallet_path.is_none() {
            return;
        }
        if self.encrypted_backup_job.is_some() || self.offline_address_export_job.is_some() {
            self.last_error = Some(String::from(
                "Wait for the active wallet export to finish before locking or switching wallets",
            ));
            return;
        }
        if let Some(wallet) = self.wallet_ref() {
            // Lock immediately using issued addresses and already-derived public
            // lookahead. Never perform a new SLH/Falcon recovery scan on the UI
            // thread merely to discard the secret wallet afterwards.
            let mut public_addresses = self.wallet_addresses_cache.clone();
            let mut seen = public_addresses
                .iter()
                .map(|address| address.locking_script.clone())
                .collect::<HashSet<_>>();
            for address in wallet.all_addresses() {
                if seen.insert(address.locking_script.clone()) {
                    public_addresses.push(address);
                }
            }
            self.receive_addresses = public_addresses
                .iter()
                .filter(|address| address.path.kind == AddressKind::Receive)
                .take(RECEIVE_ADDRESS_LIST_LIMIT)
                .cloned()
                .collect();
            self.cache_wallet_addresses(public_addresses);
        }
        self.ensure_loaded_wallet_mining_reward_address("wallet locked");
        self.cancel_wallet_scan_job("wallet locked");
        self.send_job = None;
        self.send_fee_confirmation = None;
        self.send_final_confirmation = None;
        self.pending_send_batch_plan = None;
        self.wallet = None;
        self.wallet_session_password = None;
        self.recovery_phrase_revealed_until = None;
        self.wallet_management_form.current_password.zeroize();
        self.wallet_unlock_form.password.zeroize();
        self.wallet_locked = true;
        self.wallet_readiness_gate_active = false;
        self.wallet_cache_dirty = true;
        self.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        self.send_status = reason.to_owned();
    }

    pub(crate) fn wallet_is_locked(&self) -> bool {
        self.wallet_locked
    }

    pub(crate) fn open_active_wallet_unlock_dialog(&mut self) {
        let Some(path) = self.wallet_path.clone() else {
            return;
        };
        self.open_wallet_unlock_dialog(path, self.wallet_display_name());
    }

    fn open_wallet_unlock_dialog(&mut self, wallet_path: String, wallet_name: String) {
        self.wallet_unlock_form.open = true;
        self.wallet_unlock_form.wallet_path = wallet_path;
        self.wallet_unlock_form.wallet_name = wallet_name;
        self.wallet_unlock_form.password.zeroize();
        self.wallet_unlock_form.show_password = false;
        self.wallet_unlock_form.error_message.clear();
    }

    pub(crate) fn submit_wallet_unlock(&mut self) -> Result<(), String> {
        if self.wallet_preparation_job.is_some() {
            return Err(String::from("Wallet preparation is already in progress"));
        }
        let path = self.wallet_unlock_form.wallet_path.trim().to_owned();
        if path.is_empty() {
            return Err(String::from("No wallet was selected"));
        }
        let password = self.wallet_unlock_form.password.clone();
        self.wallet_unlock_form.password.zeroize();
        self.wallet_unlock_form.open = false;
        let reuse_active_file_lock = self.wallet_locked
            && self.wallet_path_matches(&path)
            && self.wallet_file_lock.is_some();
        self.start_open_wallet_preparation_with_lock(path, password, !reuse_active_file_lock);
        Ok(())
    }

    fn update_wallet_lock_state(&mut self, ctx: &egui::Context) {
        if ctx.input(|input| !input.events.is_empty()) {
            self.last_wallet_activity = Instant::now();
        }
        if !self.wallet_management_form.keep_unlocked
            && self.wallet.is_some()
            && self.send_job.is_none()
            && self.wallet_preparation_job.is_none()
            && self.encrypted_backup_job.is_none()
            && self.offline_address_export_job.is_none()
            && self.last_wallet_activity.elapsed() >= self.wallet_idle_timeout
        {
            self.lock_active_wallet("Wallet locked after the configured idle timeout");
        }
        if self
            .recovery_phrase_revealed_until
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.hide_recovery_phrase();
        }
    }

    pub(crate) fn wallet_mnemonic_sentence(&self) -> Option<String> {
        self.wallet_ref().and_then(Wallet::mnemonic_sentence)
    }

    fn try_open_existing_wallet_on_startup(&mut self) {
        let Some(path) = startup_wallet_path(self.connection.network()) else {
            self.launch_page = LaunchPage::Welcome;
            return;
        };

        let wallet_path = path.to_string_lossy().into_owned();
        self.open_form.wallet_path = wallet_path.clone();
        self.open_form.wallet_password.zeroize();

        // Never synchronously decrypt or hydrate a wallet in the constructor. Startup must remain
        // responsive and all real wallet preparation must flow through the same gated background
        // worker used by explicit open/create/import actions.
        match Wallet::inspect_datafile(path.as_path()) {
            Ok(metadata) if metadata.network == self.connection.network() => {
                match metadata.encryption_mode {
                    WalletEncryptionMode::Plaintext => {
                        self.start_open_wallet_preparation(wallet_path, String::new());
                    }
                    WalletEncryptionMode::PasswordAes256Gcm => {
                        self.startup_selected_wallet_path = wallet_path;
                        self.launch_page = LaunchPage::Welcome;
                    }
                }
            }
            _ => {
                self.launch_page = LaunchPage::OpenWallet;
                self.last_error = None;
            }
        }
    }

    #[cfg(test)]
    fn load_or_create_wallet(
        &mut self,
        wallet: Wallet,
        wallet_path: String,
        wallet_file_lock: Option<WalletFileLock>,
        wallet_password: String,
        registry_entry: Option<WalletRegistryEntry>,
    ) {
        self.load_or_create_wallet_with_addresses(
            wallet,
            Vec::new(),
            wallet_path,
            wallet_file_lock,
            wallet_password,
            registry_entry,
        );
    }

    fn load_or_create_wallet_with_addresses(
        &mut self,
        wallet: Wallet,
        wallet_addresses: Vec<WalletAddress>,
        wallet_path: String,
        wallet_file_lock: Option<WalletFileLock>,
        wallet_password: String,
        registry_entry: Option<WalletRegistryEntry>,
    ) {
        let active_network = self.connection.network();
        if wallet.network != active_network {
            self.last_error = Some(format!(
                "Wallet belongs to {} but the client is connected to {}",
                wallet.network.cli_arg(),
                active_network.cli_arg()
            ));
            self.send_status = String::from("Wallet network mismatch");
            return;
        }
        let reusing_active_file_lock = wallet_file_lock.is_none()
            && self.wallet_locked
            && self.wallet_file_lock.is_some()
            && self.wallet_path_matches(&wallet_path);
        if !reusing_active_file_lock {
            self.clear_wallet_state();
            self.wallet_file_lock = wallet_file_lock;
        }
        self.wallet_session_password = Some(Zeroizing::new(wallet_password));
        self.wallet_locked = false;
        self.last_wallet_activity = Instant::now();
        let fallback_entry = registry_entry.unwrap_or_else(|| {
            let now = current_unix_seconds();
            WalletRegistryEntry {
                wallet_id: wallet_registry_entry_id(&wallet_path, now),
                wallet_name: infer_wallet_name_from_path(&wallet_path),
                wallet_path: wallet_path.clone(),
                network: self.connection.network().id().to_string(),
                created_at_unix: now,
                updated_at_unix: now,
                last_opened_at_unix: Some(now),
                word_count: wallet
                    .mnemonic_phrase()
                    .map(MnemonicPhrase::word_count)
                    .unwrap_or_default(),
                wallet_fingerprint: Some(hex::encode(wallet.wallet_fingerprint())),
            }
        });
        self.current_wallet_id = Some(fallback_entry.wallet_id.clone());
        self.current_wallet_name = Some(fallback_entry.wallet_name.clone());
        self.attach_wallet_with_addresses(wallet, wallet_addresses, wallet_path);
        if let Err(err) = self.upsert_wallet_registry_entry(fallback_entry, true) {
            self.last_error = Some(format!(
                "Wallet loaded, but wallet registry save failed: {err}"
            ));
        }
        self.send_status = if reusing_active_file_lock {
            String::from("Wallet unlocked")
        } else {
            String::from("Wallet loaded")
        };
    }

    fn persist_loaded_wallet_state(&mut self) -> Result<(), String> {
        let wallet_path = self
            .wallet_path
            .clone()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let password = self.wallet_session_password.clone().unwrap_or_default();
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        Self::save_wallet_to_path(wallet, &wallet_path, &password)?;
        self.persist_startup_wallet_metadata()?;
        Ok(())
    }

    fn select_wallet_profile(&mut self, profile: atho_wallet::wallet::WalletProfile) {
        let Some(wallet) = self.wallet_ref() else {
            return;
        };
        if wallet.profile == profile {
            return;
        }
        if !wallet.supports_profile(profile) {
            self.last_error = Some("This single-profile wallet cannot select the other profile. Restore Both profiles only if that was your intended recovery mode.".into());
            return;
        }
        if self.send_job.is_some()
            || self.authorization_pending()
            || self.psat_job.is_some()
            || self.wallet_preparation_job.is_some()
            || self.offline_address_export_job.is_some()
            || self.encrypted_backup_job.is_some()
        {
            self.last_error =
                Some("Wait for the current wallet operation before changing profiles".into());
            return;
        }
        let mut wallet = wallet.clone();
        let Some(wallet_path) = self.wallet_path.clone() else {
            return;
        };
        let password = self.wallet_session_password.clone().unwrap_or_default();
        let return_tab = self.active_tab;
        self.stop_mining_job();
        self.lock_active_wallet("Switching wallet profile");
        if !self.wallet_locked {
            return;
        }
        self.current_receive_address = None;
        self.coin_control_selected_outpoints.clear();
        self.start_wallet_preparation_job("Switching wallet profile", move |sender| {
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: "Preparing the selected profile's addresses".into(),
                completed: 0,
                total: 2,
            });
            if !wallet.select_profile(profile) {
                return Err("The requested profile is unavailable".into());
            }
            // Reserve the initial address and warm public derivations in the worker.
            // Never run SLH key generation or password stretching in the render loop.
            if !wallet
                .address_book
                .snapshot()
                .iter()
                .any(|r| r.path.kind == AddressKind::Receive)
            {
                wallet
                    .try_checkout_receive_address_with_label(None)
                    .map_err(|error| error.to_string())?;
            }
            let wallet_addresses = wallet.discovery_addresses_up_to(WALLET_DISCOVERY_SCAN_STEPS[0]);
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: "Saving the selected profile securely".into(),
                completed: 1,
                total: 2,
            });
            Self::save_wallet_to_path(&wallet, &wallet_path, &password)?;
            Ok(WalletPreparationOutcome {
                wallet,
                wallet_addresses,
                wallet_path,
                wallet_file_lock: None,
                wallet_password: Zeroizing::new(password.to_string()),
                registry_entry: None,
            })
        });
        self.wallet_preparation_return_tab = Some(return_tab);
    }

    fn start_receive_preparation(&mut self, mut request: Option<ReceiveRequestRecord>) {
        if self.wallet_preparation_job.is_some()
            || self.authorization_pending()
            || self.send_job.is_some()
            || self.psat_job.is_some()
            || self.offline_address_export_job.is_some()
            || self.encrypted_backup_job.is_some()
        {
            self.last_error =
                Some("Wait for the current wallet operation before reserving an address".into());
            return;
        }
        let (Some(mut wallet), Some(wallet_path)) = (self.wallet.clone(), self.wallet_path.clone())
        else {
            return;
        };
        let password = self.wallet_session_password.clone().unwrap_or_default();
        let return_tab = self.active_tab;
        let label =
            (!self.receive_label.trim().is_empty()).then(|| self.receive_label.trim().to_owned());
        let mut addresses = self.wallet_addresses_cache.clone();
        self.stop_mining_job();
        self.lock_active_wallet("Preparing a fresh receive address");
        if !self.wallet_locked {
            return;
        }
        self.current_receive_address = None;
        self.start_wallet_preparation_job("Preparing receive address", move |sender| {
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: "Deriving one receive address".into(),
                completed: 0,
                total: 2,
            });
            let address = wallet
                .try_checkout_receive_address_with_label(label)
                .map_err(|error| error.to_string())?;
            addresses.push(address.clone());
            let _ = sender.send(WalletPreparationEvent::Progress {
                stage: "Saving address reservation securely".into(),
                completed: 1,
                total: 2,
            });
            Self::save_wallet_to_path(&wallet, &wallet_path, &password)?;
            if let Some(record) = &mut request {
                record.address = address.address.clone();
            }
            let _ = sender.send(WalletPreparationEvent::ReceiveAddress(Box::new(
                PreparedReceive { address, request },
            )));
            Ok(WalletPreparationOutcome {
                wallet,
                wallet_addresses: addresses,
                wallet_path,
                wallet_file_lock: None,
                wallet_password: Zeroizing::new(password.to_string()),
                registry_entry: None,
            })
        });
        self.wallet_preparation_return_tab = Some(return_tab);
    }

    fn create_receive_request(&mut self) {
        if self.offline_address_export_job.is_some() {
            self.last_error = Some(String::from(
                "Wait for the receive-address export to finish before creating a payment request",
            ));
            return;
        }
        if self.wallet.is_none() {
            self.last_error = Some(String::from("Load or create a wallet first"));
            return;
        }

        let requested_amount = if self.receive_amount.trim().is_empty() {
            None
        } else {
            match self.receive_amount.trim().parse::<u64>() {
                Ok(value) if value > 0 => Some(value),
                _ => {
                    self.last_error = Some(String::from(
                        "Requested amount must be an integer atom value",
                    ));
                    return;
                }
            }
        };

        let label = self.receive_label.trim().to_owned();
        let message = self.receive_message.trim().to_owned();
        self.start_receive_preparation(Some(ReceiveRequestRecord {
            sequence: 0,
            label,
            message,
            amount_atoms: requested_amount,
            address: String::new(),
        }));
    }

    #[allow(dead_code)]
    fn generate_change_address(&mut self) {
        let (address, snapshot) = {
            let Some(wallet) = self.wallet_mut() else {
                self.send_status = String::from("Load or create a wallet first");
                return;
            };
            let address = match wallet.try_checkout_change_address_with_label(None) {
                Ok(address) => address,
                Err(error) => {
                    self.last_error = Some(error.to_string());
                    return;
                }
            };
            let snapshot = wallet.snapshot.clone();
            (address, snapshot)
        };
        self.ui_state.wallet_snapshot = snapshot.clone();
        self.view_model.ui_state.wallet_snapshot = snapshot;
        self.append_generated_address(address);
        match self.persist_loaded_wallet_state() {
            Ok(()) => {
                self.send_status = String::from("Change address generated");
                self.last_error = None;
            }
            Err(err) => {
                self.send_status =
                    format!("Change address generated, but wallet save failed: {err}");
                self.last_error = Some(err.clone());
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!("persist change address failed error={err}"),
                );
            }
        }
    }

    fn wallet_send_block_reason(&self) -> Option<String> {
        if self.encrypted_backup_job.is_some() || self.offline_address_export_job.is_some() {
            return Some(String::from(
                "Wait for the active wallet export to finish before sending",
            ));
        }
        if !self.node_settings_form.wallet_enabled {
            return Some(String::from(
                "Wallet sending is disabled in Node Settings. The node can still receive and relay transactions.",
            ));
        }
        if self.wallet.is_none() {
            return Some(String::from("Load or create a wallet first"));
        }
        if !self.ui_state.connected || !self.view_model.running {
            return Some(String::from(
                "Cannot send while the local node is disconnected or still starting",
            ));
        }
        if matches!(self.active_network(), Network::Mainnet | Network::Testnet)
            && self.view_model.peer_count == 0
        {
            return Some(String::from(
                "Cannot send until Atho connects to at least one network peer",
            ));
        }
        if !self.view_model.chain_synced() {
            return Some(String::from(
                "Cannot send while Atho is still synchronizing to the network tip. Wallet balances and history may still change until sync completes.",
            ));
        }
        if self.wallet_readiness_gate_active {
            return Some(String::from(
                "Cannot send until the wallet finishes its initial chain scan",
            ));
        }
        None
    }

    fn ensure_node_consensus_compatible(&self) -> Result<(), String> {
        let response = self
            .connection
            .request(RpcRequest::ExecuteCommand(CommandInvocation::new(
                "getblockchaininfo",
                Vec::new(),
            )));
        match response {
            RpcResponse::Command(command) if command.command == "getblockchaininfo" => {
                Self::validate_node_consensus_identity(self.active_network(), &command.data)
            }
            RpcResponse::Error(err) => Err(format!(
                "Could not verify the local node consensus identity before sending: {err}"
            )),
            other => Err(format!(
                "Could not verify the local node consensus identity before sending: unexpected response {other:?}"
            )),
        }
    }

    fn validate_node_consensus_identity(
        network: Network,
        blockchain_info: &serde_json::Value,
    ) -> Result<(), String> {
        let expected_genesis = hex::encode(genesis_hash(network));
        let Some(node_genesis) = blockchain_info
            .get("genesis_hash")
            .and_then(serde_json::Value::as_str)
        else {
            return Err(String::from(
                "The connected node did not report its consensus identity; rebuild and restart the paired Atho client and node binaries",
            ));
        };
        if !node_genesis.eq_ignore_ascii_case(&expected_genesis) {
            return Err(format!(
                "Client and node use different {} consensus identities (client genesis {}, node genesis {}). Rebuild and restart both Atho binaries before sending.",
                network.id(),
                expected_genesis,
                node_genesis
            ));
        }
        Ok(())
    }

    fn wallet_mining_block_reason(&self) -> Option<String> {
        if !self.has_active_wallet() {
            return Some(String::from("Load or create a wallet first"));
        }
        if self.wallet_locked
            && self.current_receive_address.is_none()
            && !self
                .wallet_addresses_cache
                .iter()
                .any(|address| address.path.kind == AddressKind::Receive)
        {
            return Some(String::from(
                "Unlock the wallet once to prepare a wallet-owned mining reward address",
            ));
        }
        if !self.ui_state.connected || !self.view_model.running {
            return Some(String::from(
                "Cannot mine while the local node is disconnected or still starting",
            ));
        }
        if matches!(self.active_network(), Network::Mainnet | Network::Testnet)
            && self.view_model.peer_count == 0
        {
            return Some(String::from(
                "Cannot mine until Atho connects to at least one network peer",
            ));
        }
        if !self.view_model.chain_synced() {
            return Some(String::from(
                "Cannot mine while Atho is still synchronizing to the network tip. Mining stays disabled until sync completes.",
            ));
        }
        if self.wallet_readiness_gate_active {
            return Some(String::from(
                "Cannot mine until the wallet finishes its initial chain scan",
            ));
        }
        None
    }

    fn parse_send_recipients(&self) -> Result<Vec<PreparedSendRecipient>, String> {
        let destination = Self::sanitize_address_input(&self.send_to);
        if destination.is_empty() {
            return Err(String::from("Enter a destination address"));
        }
        let amount = Self::parse_send_amount_atoms(self.send_input_unit(), &self.send_amount)?;
        let mut recipients =
            vec![self.parse_send_recipient("Primary recipient", &destination, amount)?];

        for (row_index, row) in self.send_recipient_rows.iter().enumerate() {
            let address = Self::sanitize_address_input(&row.address);
            let amount_text = row.amount.trim();
            if address.is_empty() && amount_text.is_empty() {
                continue;
            }
            let amount = Self::parse_send_amount_atoms(self.send_input_unit(), amount_text)
                .map_err(|err| format!("Recipient row {}: {err}", row_index + 2))?;
            recipients.push(self.parse_send_recipient(
                &format!("Recipient row {}", row_index + 2),
                &address,
                amount,
            )?);
        }

        if recipients.len() > MAX_STANDARD_OUTPUTS {
            return Err(format!(
                "A transaction can have at most {MAX_STANDARD_OUTPUTS} recipient outputs without change"
            ));
        }
        let _ = Self::total_send_recipient_atoms(&recipients)?;
        Ok(recipients)
    }

    fn parse_send_recipient(
        &self,
        label: &str,
        address: &str,
        amount_atoms: u64,
    ) -> Result<PreparedSendRecipient, String> {
        if amount_atoms == 0 {
            return Err(format!("{label} amount must be greater than zero"));
        }
        if amount_atoms < Self::wallet_min_output_amount_atoms(self.active_network()) {
            return Err(Self::dust_amount_error_message(self.active_network()));
        }
        let destination = decode_payment_address(address, self.connection.network())
            .map_err(|err| err.to_string())?;
        let payment_digest =
            atho_core::address::payment_lock_identifier(&destination.locking_script)
                .ok_or_else(|| String::from("Unsupported recipient profile"))?;
        Ok(PreparedSendRecipient {
            address: address.to_string(),
            payment_digest,
            locking_script: destination.locking_script,
            amount_atoms,
        })
    }

    fn total_send_recipient_atoms(recipients: &[PreparedSendRecipient]) -> Result<u64, String> {
        recipients.iter().try_fold(0u64, |sum, recipient| {
            sum.checked_add(recipient.amount_atoms)
                .ok_or_else(|| String::from("Recipient amount total overflowed"))
        })
    }

    pub(crate) fn sanitize_address_input(input: &str) -> String {
        input.chars().filter(|ch| !ch.is_whitespace()).collect()
    }

    pub(crate) fn normalize_send_address_fields(&mut self) {
        if self
            .send_to
            .trim()
            .to_ascii_lowercase()
            .starts_with("atho:")
        {
            if let Ok(request) = PaymentUri::parse(self.send_to.trim()) {
                self.send_uri_typo_check = request.provided_typo_check.clone();
                self.send_uri_typo_check_address = Some(request.address.clone());
                self.send_typo_check_mismatch_confirmed = false;
                self.send_to = request.address;
                if let Some(amount_atoms) = request.amount_atoms {
                    self.send_amount =
                        Self::format_send_amount_input(self.send_input_unit(), amount_atoms);
                }
            }
        }
        let sanitized_primary = Self::sanitize_address_input(&self.send_to);
        if sanitized_primary != self.send_to {
            self.send_to = sanitized_primary;
        }
        if self.send_uri_typo_check_address.as_deref() != Some(self.send_to.as_str()) {
            self.send_uri_typo_check = None;
            self.send_uri_typo_check_address = None;
            self.send_typo_check_mismatch_confirmed = false;
        }
        for row in &mut self.send_recipient_rows {
            let sanitized = Self::sanitize_address_input(&row.address);
            if sanitized != row.address {
                row.address = sanitized;
            }
        }
        let sanitized_change = Self::sanitize_address_input(&self.send_custom_change_address);
        if sanitized_change != self.send_custom_change_address {
            self.send_custom_change_address = sanitized_change;
        }
    }

    pub fn open_payment_uri(&mut self, input: &str) -> Result<(), String> {
        let request = PaymentUri::parse(input).map_err(|err| err.to_string())?;
        if request.network != self.active_network() {
            return Err(format!(
                "payment request is for {} but the client is using {}",
                request.network.id(),
                self.active_network().id()
            ));
        }
        self.send_uri_typo_check = request.provided_typo_check.clone();
        self.send_uri_typo_check_address = Some(request.address.clone());
        self.send_typo_check_mismatch_confirmed = false;
        self.send_to = request.address;
        if let Some(amount_atoms) = request.amount_atoms {
            self.send_amount = Self::format_send_amount_input(self.send_input_unit(), amount_atoms);
        }
        self.send_label = request.label.unwrap_or_default();
        self.active_tab = NavTab::Send;
        Ok(())
    }

    pub(crate) fn send_destination_typo_check(&self) -> Option<String> {
        address_typo_check(&Self::sanitize_address_input(&self.send_to)).ok()
    }

    pub(crate) fn send_supplied_typo_check_matches(&self) -> Option<bool> {
        let computed = self
            .send_destination_typo_check()
            .and_then(|value| address_typo_check_machine(&value))?;
        self.send_uri_typo_check
            .as_deref()
            .map(|provided| provided == computed)
    }

    pub(crate) fn add_send_recipient_row(&mut self) {
        if self.send_recipient_rows.len() + 1 < MAX_STANDARD_OUTPUTS {
            self.send_recipient_rows.push(SendRecipientDraft::empty());
        }
        self.clamp_send_change_output_count();
    }

    pub(crate) fn remove_send_recipient_row(&mut self, index: usize) {
        if index >= self.send_recipient_rows.len() {
            return;
        }
        let amount_text = self.send_recipient_rows[index].amount.clone();
        self.add_to_primary_send_amount(&amount_text);
        self.send_recipient_rows.remove(index);
        self.clamp_send_change_output_count();
    }

    pub(crate) fn clear_send_recipient_rows(&mut self) {
        let amounts = self
            .send_recipient_rows
            .iter()
            .map(|row| row.amount.clone())
            .collect::<Vec<_>>();
        for amount in amounts {
            self.add_to_primary_send_amount(&amount);
        }
        self.send_recipient_rows.clear();
        self.clamp_send_change_output_count();
    }

    pub(crate) fn max_wallet_change_outputs_for_recipient_count(
        &self,
        recipient_count: usize,
    ) -> usize {
        MAX_STANDARD_OUTPUTS.saturating_sub(recipient_count)
    }

    pub(crate) fn requested_wallet_change_output_count(&self, recipient_count: usize) -> usize {
        let max_count = self.max_wallet_change_outputs_for_recipient_count(recipient_count);
        if max_count == 0 {
            return 0;
        }
        if self.send_change_mode == SendChangeMode::Custom {
            return 1;
        }
        self.send_change_output_count.clamp(1, max_count)
    }

    pub(crate) fn clamp_send_change_output_count(&mut self) {
        let recipient_count = self.send_recipient_rows.len() + 1;
        let max_count = self.max_wallet_change_outputs_for_recipient_count(recipient_count);
        self.send_change_output_count = if max_count == 0 {
            1
        } else {
            self.send_change_output_count.clamp(1, max_count)
        };
    }

    pub(crate) fn apply_recipient_amount_edit(&mut self, old_amount: &str, new_amount: &str) {
        let Some(old_atoms) =
            Self::parse_optional_send_amount_atoms(self.send_input_unit(), old_amount)
        else {
            return;
        };
        let Some(new_atoms) =
            Self::parse_optional_send_amount_atoms(self.send_input_unit(), new_amount)
        else {
            return;
        };
        if old_atoms == new_atoms {
            return;
        }
        let Ok(primary_atoms) =
            Self::parse_send_amount_atoms(self.send_input_unit(), &self.send_amount)
        else {
            return;
        };
        let adjusted = if new_atoms > old_atoms {
            primary_atoms.saturating_sub(new_atoms - old_atoms)
        } else {
            primary_atoms.saturating_add(old_atoms - new_atoms)
        };
        self.send_amount = Self::format_send_amount_input(self.send_input_unit(), adjusted);
    }

    fn add_to_primary_send_amount(&mut self, amount_text: &str) {
        let Some(row_atoms) =
            Self::parse_optional_send_amount_atoms(self.send_input_unit(), amount_text)
        else {
            return;
        };
        if row_atoms == 0 {
            return;
        }
        let Ok(primary_atoms) =
            Self::parse_send_amount_atoms(self.send_input_unit(), &self.send_amount)
        else {
            return;
        };
        self.send_amount = Self::format_send_amount_input(
            self.send_input_unit(),
            primary_atoms.saturating_add(row_atoms),
        );
    }

    fn parse_optional_send_amount_atoms(input_unit: InputUnit, input: &str) -> Option<u64> {
        if input.trim().is_empty() {
            Some(0)
        } else {
            Self::parse_send_amount_atoms(input_unit, input).ok()
        }
    }

    fn wallet_spend_recipients(recipients: &[PreparedSendRecipient]) -> Vec<WalletSpendRecipient> {
        recipients
            .iter()
            .map(|recipient| WalletSpendRecipient {
                locking_script: recipient.locking_script.clone(),
                amount_atoms: recipient.amount_atoms,
            })
            .collect()
    }

    fn source_addresses_for_utxos(&self, utxos: &[UtxoEntry]) -> Vec<String> {
        let network = self.connection.network();
        utxos
            .iter()
            .filter_map(|utxo| visible_payment_address(network, &utxo.locking_script))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn custom_change_locking_script_if_needed(&self) -> Result<Option<Vec<u8>>, String> {
        if self.send_change_mode != SendChangeMode::Custom {
            return Ok(None);
        }
        let address = self.send_custom_change_address.trim();
        if address.is_empty() {
            return Err(String::from(
                "Enter a custom change address or choose wallet change",
            ));
        }
        let destination = decode_payment_address(address, self.connection.network())
            .map_err(|err| err.to_string())?;
        Ok(Some(destination.locking_script))
    }

    pub(crate) fn begin_send_fee_confirmation(&mut self) -> Result<(), String> {
        if self.send_job.is_some() {
            return Err(String::from("A send submission is already in progress"));
        }
        if self.wallet_locked {
            self.open_active_wallet_unlock_dialog();
            return Err(String::from("Unlock the wallet before sending"));
        }
        if let Some(reason) = self.wallet_send_block_reason() {
            return Err(reason);
        }

        self.send_completion = None;
        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let destination = recipients
            .first()
            .map(|recipient| recipient.address.clone())
            .unwrap_or_default();
        if self.send_change_mode == SendChangeMode::Custom {
            let _ = self.custom_change_locking_script_if_needed()?;
        }
        let selected_plan = self.resolve_send_selection_plan(&recipients, None)?;

        let estimate = self.mempool_fee_estimate_for_vsize(selected_plan.estimated_vsize_bytes);
        let suggested_fee_rate = estimate.suggestions.normal.fee_rate_atoms_per_vbyte;
        let suggested_fee_atoms = selected_plan.estimated_fee_atoms.max(
            suggested_fee_rate.saturating_mul(selected_plan.estimated_vsize_bytes.max(1) as u64),
        );

        self.send_custom_fee_rate = String::from("0");
        self.send_fee = self.format_fee_amount(selected_plan.estimated_fee_atoms);
        let coin_selection_label = self.coin_selection_summary_label(&selected_plan);
        let mut warnings =
            self.transaction_warning_messages_for_plan(&recipients, &selected_plan.utxos);
        if selected_plan.transaction_count > 1 {
            warnings.push(format!(
                "This payment will be split into {} independent transactions. Some may confirm even if a later transaction fails.",
                selected_plan.transaction_count
            ));
        }
        self.send_final_confirmation = None;
        self.send_fee_confirmation = Some(SendFeeConfirmation {
            recipient_address: destination,
            recipient_count: recipients.len(),
            source_addresses: self.source_addresses_for_utxos(&selected_plan.utxos),
            amount_atoms: amount,
            include_fee_in_total: self.send_include_fee_in_total,
            estimated_raw_size_bytes: selected_plan.estimated_raw_size_bytes,
            estimated_vsize_bytes: selected_plan.estimated_vsize_bytes,
            output_count: selected_plan.output_count,
            change_output_count: self
                .pending_send_batch_plan
                .as_ref()
                .map(|plan| {
                    plan.chunks
                        .iter()
                        .filter(|chunk| chunk.change_required)
                        .count()
                })
                .unwrap_or_else(|| selected_plan.output_count.saturating_sub(recipients.len())),
            change_mode_label: self.send_change_mode.label().to_string(),
            network_pressure: estimate.network_pressure.clone(),
            suggestions: estimate.suggestions.clone(),
            minimum_fee_rate_atoms_per_vbyte: 0,
            minimum_fee_atoms: selected_plan.estimated_fee_atoms,
            suggested_fee_rate_atoms_per_vbyte: suggested_fee_rate,
            suggested_fee_atoms,
            coin_selection_label,
            warnings,
            transaction_count: selected_plan.transaction_count,
        });
        self.send_status = String::from("Review the total fee before broadcasting.");
        self.last_error = None;
        Ok(())
    }

    pub(crate) fn open_psat_window(&mut self) {
        self.psat_window_open = true;
        self.psat_online_sign_warning_open = false;
        self.psat_status = if self.offline_mode {
            String::from(
                "Offline mode: import an unsigned PSAT, verify every output, then sign it.",
            )
        } else {
            String::from("Online mode: prepare or import a PSAT, review it, then sign locally or import an offline signature before broadcast.")
        };
    }

    pub(crate) fn request_loaded_psat_signing(&mut self) -> Result<bool, String> {
        if self.psat_busy() {
            return Err(String::from(
                "Wait for the current PSAT operation to finish",
            ));
        }
        if self.wallet_locked {
            self.open_active_wallet_unlock_dialog();
            return Err(String::from(
                "Unlock the wallet, review the PSAT again, then sign",
            ));
        }
        if self.wallet_ref().is_none() {
            return Err(String::from("Load or create a wallet first"));
        }
        let psat = self
            .psat_document
            .as_ref()
            .ok_or_else(|| String::from("Import or create a PSAT first"))?;
        if psat.is_complete() {
            return Err(String::from(
                "This PSAT is already fully signed; broadcast it or import another PSAT",
            ));
        }
        if self.offline_mode {
            Ok(true)
        } else {
            self.psat_online_sign_warning_open = true;
            Ok(false)
        }
    }

    pub(crate) fn psat_busy(&self) -> bool {
        self.psat_job.is_some()
    }

    pub(crate) fn psat_job_stage(&self) -> Option<&str> {
        self.psat_job.as_ref().map(|job| job.stage.as_str())
    }

    pub(crate) fn psat_path_text(&self) -> String {
        self.psat_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default()
    }

    pub(crate) fn psat_summary(&self) -> Result<Option<PsatSummary>, String> {
        self.psat_document
            .as_ref()
            .map(|psat| psat.summary().map_err(|err| err.to_string()))
            .transpose()
    }

    pub(crate) fn export_hardware_signing_request(&mut self, path: PathBuf) -> Result<(), String> {
        let psat = self
            .psat_document
            .clone()
            .ok_or_else(|| String::from("Import or create a PSAT first"))?;
        let request = HardwareSigningRequest::new(psat).map_err(|err| err.to_string())?;
        request.write_usb(&path).map_err(|err| err.to_string())?;
        self.psat_status = format!(
            "Hardware signing request saved to {}. Review its transaction ID, outputs, amounts, and fee on the offline signer.",
            path.display()
        );
        Ok(())
    }

    pub(crate) fn import_hardware_signing_response(&mut self, path: PathBuf) -> Result<(), String> {
        let psat = self
            .psat_document
            .clone()
            .ok_or_else(|| String::from("Import the matching PSAT first"))?;
        let request = HardwareSigningRequest::new(psat).map_err(|err| err.to_string())?;
        let response = HardwareSigningResponse::read_usb(&path).map_err(|err| err.to_string())?;
        let signed = response.apply(&request).map_err(|err| err.to_string())?;
        let summary = signed.summary().map_err(|err| err.to_string())?;
        self.psat_document = Some(signed);
        self.psat_status = format!(
            "Hardware response verified for {} signed input(s). Save or broadcast the reviewed PSAT.",
            summary.signed_input_count
        );
        Ok(())
    }

    pub(crate) fn import_psat(&mut self, path: PathBuf) -> Result<(), String> {
        if self.psat_busy() {
            return Err(String::from(
                "Wait for the current PSAT operation to finish",
            ));
        }
        let psat = Psat::read(&path).map_err(|err| format!("PSAT validation failed: {err}"))?;
        if psat.network != self.active_network() {
            return Err(format!(
                "This PSAT is for {}, but the client is on {}",
                psat.network.id(),
                self.active_network().id()
            ));
        }
        let summary = psat.summary().map_err(|err| err.to_string())?;
        self.psat_status = format!(
            "Validated {} input(s), {} output(s), and a fee of {}.",
            summary.input_count,
            summary.output_count,
            self.format_fee_amount(summary.fee_atoms)
        );
        self.psat_document = Some(psat);
        self.psat_path = Some(path);
        self.last_error = None;
        Ok(())
    }

    pub(crate) fn export_current_send_psat(
        &mut self,
        path: PathBuf,
        fee_rate_atoms_per_vbyte: u64,
    ) -> Result<(), String> {
        let path = normalize_path_extension(path, "psat");
        if self.offline_mode {
            return Err(String::from(
                "Prepare the unsigned PSAT on an online client with synchronized wallet UTXOs",
            ));
        }
        if self.psat_busy() {
            return Err(String::from(
                "Wait for the current PSAT operation to finish",
            ));
        }
        if self.wallet_locked {
            self.open_active_wallet_unlock_dialog();
            return Err(String::from(
                "Unlock the wallet before reserving a change address",
            ));
        }
        if let Some(reason) = self.wallet_send_block_reason() {
            return Err(reason);
        }
        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let recipient_digest = recipients
            .first()
            .map(|recipient| recipient.payment_digest)
            .ok_or_else(|| String::from("Enter a destination address"))?;
        let wallet_recipients = Self::wallet_spend_recipients(&recipients);
        let selected_plan =
            self.resolve_send_selection_plan(&recipients, Some(fee_rate_atoms_per_vbyte))?;
        if selected_plan.transaction_count != 1 {
            let batch_plan = self.pending_send_batch_plan.clone().ok_or_else(|| {
                String::from(
                    "The split transaction plan is no longer available; review the send again",
                )
            })?;
            return self.export_current_send_psat_batch(
                path,
                fee_rate_atoms_per_vbyte,
                selected_plan.transaction_version,
                batch_plan,
            );
        }
        let actual_change_output_count =
            selected_plan.output_count.saturating_sub(recipients.len());
        let mut change_locking_script = None;
        let mut change_locking_scripts = Vec::new();
        let change_address = if actual_change_output_count > 0 {
            match self.send_change_mode {
                SendChangeMode::Custom => {
                    change_locking_script = self.custom_change_locking_script_if_needed()?;
                    None
                }
                SendChangeMode::WalletDefault | SendChangeMode::Rotate => {
                    let (addresses, snapshot) = {
                        let wallet = self
                            .wallet_mut()
                            .ok_or_else(|| String::from("Load or create a wallet first"))?;
                        let addresses = (0..actual_change_output_count)
                            .map(|_| wallet.try_checkout_change_address_with_label(None))
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|error| error.to_string())?;
                        (addresses, wallet.snapshot.clone())
                    };
                    self.ui_state.wallet_snapshot = snapshot.clone();
                    self.view_model.ui_state.wallet_snapshot = snapshot;
                    for address in &addresses {
                        self.append_generated_address(address.clone());
                    }
                    self.persist_loaded_wallet_state()?;
                    change_locking_scripts = addresses
                        .iter()
                        .map(|address| address.locking_script.clone())
                        .collect();
                    addresses.first().cloned()
                }
            }
        } else {
            None
        };
        let selected_utxos = selected_plan
            .utxos
            .iter()
            .map(|utxo| WalletSpendUtxo {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                value_atoms: utxo.value_atoms,
                locking_script: utxo.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let request = WalletSpendRequest {
            selected_utxos: selected_utxos.clone(),
            recipient_digest,
            amount_atoms: amount,
            recipient_outputs: wallet_recipients,
            include_fee_in_total: self.send_include_fee_in_total,
            fee_rate_atoms_per_vbyte: Some(fee_rate_atoms_per_vbyte),
            transaction_version: selected_plan.transaction_version,
            lock_time: Self::transaction_lock_time_nonce()?,
            change_address,
            change_locking_script,
            change_locking_scripts,
        };
        let previous_transactions = fetch_psat_prevouts(&self.connection, &selected_utxos)?;
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let unsigned = wallet
            .build_unsigned_payment_transaction(request)
            .map_err(|err| format!("Could not prepare unsigned transaction: {err}"))?;
        let psat = Psat::from_unsigned_spend_with_prevouts(
            wallet,
            unsigned,
            &selected_utxos,
            previous_transactions,
            self.view_model.block_count,
        )
        .map_err(|err| format!("Could not create PSAT: {err}"))?;
        psat.write_read_only(&path)
            .map_err(|err| format!("Could not save PSAT: {err}"))?;
        self.psat_document = Some(psat);
        self.psat_path = Some(path.clone());
        self.psat_status = format!(
            "Unsigned PSAT saved to {}. Move it to the offline signer.",
            path.display()
        );
        Ok(())
    }

    fn export_current_send_psat_batch(
        &mut self,
        base_path: PathBuf,
        fee_rate_atoms_per_vbyte: u64,
        transaction_version: u16,
        plan: WalletSpendBatchPlan,
    ) -> Result<(), String> {
        let paths = (0..plan.chunks.len())
            .map(|index| numbered_psat_path(&base_path, index, plan.chunks.len()))
            .collect::<Vec<_>>();
        if let Some(existing) = paths.iter().find(|path| path.exists()) {
            return Err(format!(
                "PSAT output already exists: {}",
                existing.display()
            ));
        }
        let changes = self.reserve_batch_changes(&plan)?;
        let custom_change = self.custom_change_locking_script_if_needed()?;
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let reference_height = self.view_model.block_count;
        let mut exported = Vec::with_capacity(plan.chunks.len());
        for (index, (chunk, path)) in plan.chunks.iter().zip(&paths).enumerate() {
            let use_change = chunk.change_required;
            let branch = wallet
                .branch(combined_send::chunk_profile(chunk)?)
                .ok_or("Payment profile unavailable")?;
            let request = WalletSpendRequest {
                selected_utxos: chunk.selected_utxos.clone(),
                recipient_digest: atho_core::address::payment_lock_identifier(
                    &chunk.recipient.locking_script,
                )
                .unwrap_or_else(|| sha3_256(&chunk.recipient.locking_script)),
                amount_atoms: chunk.recipient.amount_atoms,
                recipient_outputs: vec![chunk.recipient.clone()],
                include_fee_in_total: self.send_include_fee_in_total,
                fee_rate_atoms_per_vbyte: Some(fee_rate_atoms_per_vbyte),
                transaction_version,
                lock_time: Self::transaction_lock_time_nonce()?.wrapping_add(index as u32),
                change_address: changes[index].clone(),
                change_locking_script: use_change.then(|| custom_change.clone()).flatten(),
                change_locking_scripts: Vec::new(),
            };
            let unsigned = branch
                .build_unsigned_payment_transaction(request)
                .map_err(|err| format!("Could not prepare PSAT part {}: {err}", index + 1))?;
            let previous_transactions =
                fetch_psat_prevouts(&self.connection, &chunk.selected_utxos)?;
            let psat = Psat::from_unsigned_spend_with_prevouts(
                branch,
                unsigned,
                &chunk.selected_utxos,
                previous_transactions,
                reference_height,
            )
            .map_err(|err| format!("Could not create PSAT part {}: {err}", index + 1))?;
            psat.write_read_only(path)
                .map_err(|err| format!("Could not save PSAT part {}: {err}", index + 1))?;
            exported.push((psat, path.clone()));
        }
        let (first_psat, first_path) = exported
            .into_iter()
            .next()
            .ok_or_else(|| String::from("Split PSAT plan did not contain transactions"))?;
        self.psat_document = Some(first_psat);
        self.psat_path = Some(first_path);
        self.psat_status = format!(
            "Saved {} numbered PSAT files. Sign and broadcast every part in order; partial confirmation is possible.",
            plan.chunks.len()
        );
        Ok(())
    }

    pub(crate) fn sign_loaded_psat(&mut self, output: PathBuf) -> Result<(), String> {
        if self.psat_busy() {
            return Err(String::from(
                "Wait for the current PSAT operation to finish",
            ));
        }
        if self.wallet_locked {
            self.open_active_wallet_unlock_dialog();
            return Err(String::from(
                "Unlock the wallet, review the PSAT again, then sign",
            ));
        }
        let output = normalize_path_extension(output, "psat");
        if output.exists() {
            return Err(format!("PSAT output already exists: {}", output.display()));
        }
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?
            .clone();
        let mut psat = self
            .psat_document
            .clone()
            .ok_or_else(|| String::from("Import a PSAT first"))?;
        let (sender, receiver) = mpsc::channel();
        let offline_signer = self.offline_mode;
        let (progress_sender, progress_receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let result = (|| {
                let groups = psat
                    .sign_with_wallet_controlled(
                        &wallet,
                        &atho_wallet::wallet::WalletSigningSession::default(),
                        |progress| {
                            let _ = progress_sender.send(progress);
                        },
                    )
                    .map_err(|err| format!("Offline signing failed: {err}"))?;
                psat.write_read_only(&output)
                    .map_err(|err| format!("Could not save signed PSAT: {err}"))?;
                Ok(PsatJobResult::Saved {
                    psat,
                    path: output,
                    message: if offline_signer {
                        format!(
                            "Signed {groups} key group(s). Return this file to the online client."
                        )
                    } else {
                        format!(
                            "Signed {groups} key group(s) on this network-enabled computer. Review it once more before broadcast."
                        )
                    },
                })
            })();
            let _ = sender.send(result);
        });
        self.psat_job = Some(PsatJob {
            receiver,
            stage: String::from("Signing with the offline wallet…"),
            progress: Some(progress_receiver),
            completed_groups: 0,
        });
        self.psat_status = String::from("Signing in progress. Keep this window open.");
        Ok(())
    }

    pub(crate) fn broadcast_loaded_psat(&mut self) -> Result<(), String> {
        if self.offline_mode {
            return Err(String::from("Switch to Online mode before broadcasting"));
        }
        if self.psat_busy() {
            return Err(String::from(
                "Wait for the current PSAT operation to finish",
            ));
        }
        if let Some(reason) = self.wallet_send_block_reason() {
            return Err(reason);
        }
        let psat = self
            .psat_document
            .clone()
            .ok_or_else(|| String::from("Import a signed PSAT first"))?;
        if !psat.is_complete() {
            return Err(String::from("This PSAT is not fully signed"));
        }
        let connection = self.connection.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let result = (|| {
                let fee_atoms = psat.fee_atoms().map_err(|err| err.to_string())?;
                let transaction = psat
                    .finalize_for_broadcast()
                    .map_err(|err| format!("Finalization failed: {err}"))?;
                let spent_inputs = transaction
                    .inputs
                    .iter()
                    .map(|input| (input.previous_txid, input.output_index))
                    .collect();
                match connection.request(RpcRequest::SubmitTransaction {
                    transaction,
                    fee_atoms,
                }) {
                    RpcResponse::TransactionSubmitted(txid) => {
                        Ok(PsatJobResult::Broadcast { txid, spent_inputs })
                    }
                    RpcResponse::Error(err) => {
                        Err(format!("Node rejected the PSAT transaction: {err}"))
                    }
                    other => Err(format!("Unexpected broadcast response: {other:?}")),
                }
            })();
            let _ = sender.send(result);
        });
        self.psat_job = Some(PsatJob {
            receiver,
            stage: String::from("Finalizing transaction and broadcasting…"),
            progress: None,
            completed_groups: 0,
        });
        self.psat_status = String::from("Finalizing and broadcasting signed transaction.");
        Ok(())
    }

    fn poll_psat_job(&mut self) {
        let Some(job) = self.psat_job.as_mut() else {
            return;
        };
        if let Some(receiver) = &job.progress {
            for progress in receiver.try_iter() {
                if progress.completed >= job.completed_groups {
                    job.completed_groups = progress.completed;
                    job.stage = format!(
                        "Offline signing group {} of {}",
                        progress.completed, progress.total
                    );
                    self.psat_status = job.stage.clone();
                }
            }
        }
        let result = match job.receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err(String::from(
                "PSAT worker stopped before reporting a result",
            )),
        };
        self.psat_job = None;
        match result {
            Ok(PsatJobResult::Saved {
                psat,
                path,
                message,
            }) => {
                let path = path.canonicalize().unwrap_or(path);
                self.psat_document = Some(psat);
                self.psat_path = Some(path.clone());
                self.psat_status = format!("{message} Saved to {}", path.display());
                self.show_client_success(
                    "Signed transaction saved",
                    format!("Verified signed PSAT: {}", path.display()),
                    Some(path),
                );
            }
            Ok(PsatJobResult::Broadcast { txid, spent_inputs }) => {
                self.psat_status = format!("Transaction broadcast: {}", hex::encode(txid));
                self.last_error = None;
                self.record_locally_submitted_inputs(&spent_inputs);
            }
            Err(err) => {
                self.psat_status = err.clone();
                self.last_error = Some(err.clone());
                let _ =
                    atho_node::dev::append_log("atho-qt", &format!("PSAT operation failed: {err}"));
            }
        }
    }

    fn automatic_send_selection_plan(
        &self,
        reserved_inputs: &HashSet<([u8; 48], u32)>,
        recipient_count: usize,
        amount: u64,
        fee_rate: Option<u64>,
    ) -> Result<Option<(WalletProfile, SelectedSpendPlan)>, String> {
        let mut best: Option<(WalletProfile, SelectedSpendPlan)> = None;
        for profile in [
            WalletProfile::StandardFalcon512,
            WalletProfile::HashSlhDsaShake128s,
        ] {
            if self
                .wallet_ref()
                .is_none_or(|wallet| wallet.branch(profile).is_none())
            {
                continue;
            }
            let candidates =
                self.spendable_wallet_inputs_for_profile(reserved_inputs, Some(profile))?;
            if let Some(plan) = self.select_send_plan(
                candidates,
                recipient_count,
                self.requested_wallet_change_output_count(recipient_count),
                amount,
                fee_rate,
            )? {
                let score = |plan: &SelectedSpendPlan| {
                    (
                        plan.estimated_fee_atoms,
                        plan.utxos.len(),
                        plan.estimated_raw_size_bytes,
                    )
                };
                if best
                    .as_ref()
                    .is_none_or(|(_, previous)| score(&plan) < score(previous))
                {
                    best = Some((profile, plan));
                }
            }
        }
        Ok(best)
    }

    fn resolve_send_selection_plan(
        &mut self,
        recipients: &[PreparedSendRecipient],
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<SelectedSpendPlan, String> {
        if self.authorization_pending() {
            return Err("Finish or cancel password authorization first".into());
        }
        let amount = Self::total_send_recipient_atoms(recipients)?;
        let reserved_inputs = self.mempool_reserved_inputs()?;
        if self.wallet_address_index_cache.is_empty() && self.wallet_scan_job.is_none() {
            self.wallet_cache_dirty = true;
            self.start_wallet_scan_job();
        }
        if self.send_auto_profiles && !self.coin_control_enabled {
            if let Some((profile, plan)) = self.automatic_send_selection_plan(
                &reserved_inputs,
                recipients.len(),
                amount,
                fee_rate_atoms_per_vbyte,
            )? {
                // Only select an already-initialized branch. No key generation,
                // discovery, password stretching or disk I/O in this path.
                self.wallet_mut()
                    .ok_or("Unlock the wallet first")?
                    .select_profile(profile);
                self.pending_send_batch_plan = None;
                return Ok(plan);
            }
            let all = self.spendable_wallet_inputs_for_profile(&reserved_inputs, None)?;
            if recipients.len() == 1 {
                let plan = combined_send::plan_combined(
                    self.wallet_ref().ok_or("Unlock the wallet first")?,
                    &all,
                    WalletSpendRecipient {
                        locking_script: recipients[0].locking_script.clone(),
                        amount_atoms: amount,
                    },
                    self.send_include_fee_in_total,
                    fee_rate_atoms_per_vbyte,
                )?;
                return self.adopt_send_batch_plan(plan, &all);
            }
        }
        let spendable_inputs = self.spendable_wallet_inputs(&reserved_inputs)?;
        let spend_candidates = self.spend_candidates_for_send(spendable_inputs.clone())?;
        if spend_candidates.is_empty() {
            return Err(String::from(
                "No spendable wallet UTXOs available; refresh to clear mempool-locked outputs",
            ));
        }

        let change_output_count = self.requested_wallet_change_output_count(recipients.len());
        if let Some(plan) = self.select_send_plan(
            spend_candidates.clone(),
            recipients.len(),
            change_output_count,
            amount,
            fee_rate_atoms_per_vbyte,
        )? {
            self.pending_send_batch_plan = None;
            return Ok(plan);
        }

        if recipients.len() != 1 {
            return Err(self.unspendable_send_amount_message(amount, &spendable_inputs));
        }
        let available_utxos = spend_candidates
            .iter()
            .map(|candidate| WalletSpendUtxo {
                previous_txid: candidate.utxo.txid,
                output_index: candidate.utxo.output_index,
                value_atoms: candidate.utxo.value_atoms,
                locking_script: candidate.utxo.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?;
        let batch_plan = wallet
            .plan_single_recipient_batches(
                &available_utxos,
                WalletSpendRecipient {
                    locking_script: recipients[0].locking_script.clone(),
                    amount_atoms: recipients[0].amount_atoms,
                },
                self.send_include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            )
            .map_err(|err| {
                format!(
                    "{} Automatic transaction splitting also failed: {err}",
                    self.unspendable_send_amount_message(amount, &spendable_inputs)
                )
            })?;
        if batch_plan.chunks.len() <= 1 {
            return Err(self.unspendable_send_amount_message(amount, &spendable_inputs));
        }
        self.adopt_send_batch_plan(batch_plan, &spend_candidates)
    }

    fn adopt_send_batch_plan(
        &mut self,
        batch_plan: WalletSpendBatchPlan,
        spend_candidates: &[SpendableWalletUtxo],
    ) -> Result<SelectedSpendPlan, String> {
        for chunk in &batch_plan.chunks {
            combined_send::chunk_profile(chunk)?;
        }
        if let Some(chunk) = batch_plan.chunks.first() {
            let profile = combined_send::chunk_profile(chunk)?;
            self.wallet_mut()
                .ok_or("Unlock the wallet first")?
                .select_profile(profile);
        }
        let selected_outpoints = batch_plan
            .chunks
            .iter()
            .flat_map(|chunk| chunk.selected_utxos.iter())
            .map(|utxo| (utxo.previous_txid, utxo.output_index))
            .collect::<HashSet<_>>();
        let selected_entries = spend_candidates
            .iter()
            .filter(|candidate| {
                selected_outpoints.contains(&(candidate.utxo.txid, candidate.utxo.output_index))
            })
            .map(|candidate| candidate.utxo.clone())
            .collect::<Vec<_>>();
        let transaction_count = batch_plan.chunks.len();
        let final_change_count = batch_plan
            .chunks
            .iter()
            .filter(|chunk| chunk.change_required)
            .count();
        let mixes_coinbase_and_regular = selected_entries.iter().any(|utxo| utxo.is_coinbase)
            && selected_entries.iter().any(|utxo| !utxo.is_coinbase);
        let aggregate = SelectedSpendPlan {
            utxos: selected_entries,
            total_input_atoms: batch_plan.total_input_atoms,
            output_count: transaction_count.saturating_add(final_change_count),
            signer_group_count: batch_plan
                .chunks
                .iter()
                .map(|chunk| chunk.estimate.signer_group_count)
                .sum(),
            transaction_version: 1,
            estimated_fee_atoms: batch_plan.estimated_total_fee_atoms,
            estimated_raw_size_bytes: batch_plan
                .chunks
                .iter()
                .map(|chunk| chunk.estimate.raw_size_bytes)
                .sum(),
            estimated_vsize_bytes: batch_plan
                .chunks
                .iter()
                .map(|chunk| chunk.estimate.vsize_bytes)
                .sum(),
            transaction_count,
            estimated_change_atoms: batch_plan
                .chunks
                .iter()
                .filter(|chunk| chunk.change_required)
                .map(|chunk| {
                    chunk
                        .selected_utxos
                        .iter()
                        .map(|utxo| utxo.value_atoms)
                        .sum::<u64>()
                        .saturating_sub(chunk.recipient.amount_atoms)
                        .saturating_sub(if self.send_include_fee_in_total {
                            0
                        } else {
                            chunk.estimate.estimated_fee_atoms
                        })
                })
                .sum(),
            selection_kind: CoinSelectionKind::Batched,
            mixes_coinbase_and_regular,
        };
        self.pending_send_batch_plan = Some(batch_plan);
        Ok(aggregate)
    }

    pub(crate) fn parse_custom_send_fee_rate(&self) -> Result<u64, String> {
        let trimmed = self.send_custom_fee_rate.trim();
        if trimmed.is_empty() {
            return Ok(0);
        }
        trimmed.parse::<u64>().map_err(|_| {
            String::from("Custom extra-tip rate must be a whole number of atoms/vbyte")
        })
    }

    pub(crate) fn prepare_final_send_confirmation(
        &mut self,
        fee_rate_atoms_per_vbyte: u64,
    ) -> Result<(), String> {
        if self.send_supplied_typo_check_matches() == Some(false)
            && !self.send_typo_check_mismatch_confirmed
        {
            return Err(String::from(
                "The payment request check does not match this address. Confirm the mismatch below the address before continuing.",
            ));
        }
        if fee_rate_atoms_per_vbyte != 0 && fee_rate_atoms_per_vbyte < MIN_TX_FEE_PER_VBYTE_ATOMS {
            return Err(format!(
                "Custom extra tip must be at least {MIN_TX_FEE_PER_VBYTE_ATOMS} atoms/vbyte"
            ));
        }
        let confirm = self
            .send_fee_confirmation
            .clone()
            .ok_or_else(|| String::from("Review the fee before sending"))?;
        let recipients = self.parse_send_recipients()?;
        let total_sent_atoms = Self::total_send_recipient_atoms(&recipients)?;
        if recipients.len() != confirm.recipient_count || total_sent_atoms != confirm.amount_atoms {
            return Err(String::from(
                "Send details changed after fee review. Refresh the fee preview before continuing.",
            ));
        }
        if self.send_change_mode == SendChangeMode::Custom {
            let _ = self.custom_change_locking_script_if_needed()?;
        }
        let selected_plan =
            self.resolve_send_selection_plan(&recipients, Some(fee_rate_atoms_per_vbyte))?;
        let batch_plan = self.pending_send_batch_plan.as_ref();
        let fee_atoms = selected_plan.estimated_fee_atoms;
        let final_wallet_debit_atoms = if self.send_include_fee_in_total {
            confirm.amount_atoms
        } else {
            confirm.amount_atoms.saturating_add(fee_atoms)
        };
        let coin_selection_label = self.coin_selection_summary_label(&selected_plan);
        let mut warnings =
            self.transaction_warning_messages_for_plan(&recipients, &selected_plan.utxos);
        if selected_plan.transaction_count > 1 {
            warnings.push(format!(
                "Broadcast will submit {} independent transactions in order. This operation is not atomic.",
                selected_plan.transaction_count
            ));
        }

        let reviewed_sent_atoms = if self.send_include_fee_in_total {
            total_sent_atoms
                .checked_sub(fee_atoms)
                .ok_or_else(|| String::from("The selected fee exceeds the recipient total"))?
        } else {
            total_sent_atoms
        };
        let mut reviewed_recipients = recipients
            .into_iter()
            .map(|recipient| SendRecipientSummary {
                typo_check: address_typo_check(&recipient.address)
                    .expect("prepared recipient already passed address validation"),
                address: recipient.address,
                amount_atoms: recipient.amount_atoms,
            })
            .collect::<Vec<_>>();
        if self.send_include_fee_in_total {
            let primary = reviewed_recipients
                .first_mut()
                .ok_or_else(|| String::from("Enter a destination address"))?;
            primary.amount_atoms =
                primary.amount_atoms.checked_sub(fee_atoms).ok_or_else(|| {
                    String::from("The selected fee exceeds the primary recipient amount")
                })?;
        }

        let change_output_count = batch_plan
            .map(|plan| {
                plan.chunks
                    .iter()
                    .filter(|chunk| chunk.change_required)
                    .count()
            })
            .unwrap_or_else(|| {
                selected_plan
                    .output_count
                    .saturating_sub(confirm.recipient_count)
            });
        let change_destinations = if change_output_count == 0 {
            Vec::new()
        } else if self.send_change_mode == SendChangeMode::Custom {
            let address = Self::sanitize_address_input(&self.send_custom_change_address);
            vec![SendAddressSummary {
                typo_check: address_typo_check(&address)
                    .expect("custom change already passed address validation"),
                address,
            }]
        } else {
            let addresses = if let Some(plan) = batch_plan {
                self.batch_change_previews(plan)?
                    .into_iter()
                    .flatten()
                    .collect()
            } else {
                self.wallet_ref()
                    .ok_or_else(|| String::from("Load or create a wallet first"))?
                    .change_addresses(change_output_count)
            };
            if addresses.len() != change_output_count {
                return Err(String::from(
                    "Could not preview every wallet-managed change destination",
                ));
            }
            addresses
                .into_iter()
                .map(|address| SendAddressSummary {
                    typo_check: address_typo_check(&address.address)
                        .expect("wallet generated a valid address"),
                    address: address.address,
                })
                .collect()
        };

        self.send_final_confirmation = Some(SendFinalConfirmation {
            source_addresses: self
                .source_addresses_for_utxos(&selected_plan.utxos)
                .into_iter()
                .filter_map(|address| {
                    address_typo_check(&address)
                        .ok()
                        .map(|typo_check| SendAddressSummary {
                            address,
                            typo_check,
                        })
                })
                .collect(),
            recipients: reviewed_recipients,
            fee_rate_atoms_per_vbyte,
            fee_atoms,
            total_sent_atoms: reviewed_sent_atoms,
            final_wallet_debit_atoms,
            estimated_raw_size_bytes: selected_plan.estimated_raw_size_bytes,
            estimated_vsize_bytes: selected_plan.estimated_vsize_bytes,
            output_count: selected_plan.output_count,
            change_output_count,
            change_mode_label: self.send_change_mode.label().to_string(),
            change_destinations,
            coin_selection_label,
            warnings,
            transaction_count: selected_plan.transaction_count,
        });
        self.send_status = String::from("Final confirmation required before broadcast.");
        Ok(())
    }

    fn mempool_fee_estimate_for_vsize(&self, tx_vsize: usize) -> MempoolFeeEstimate {
        let tx_vsize = tx_vsize.max(1) as u64;
        match self.connection.request(RpcRequest::GetMempoolFeeEstimate {
            tx_vsize: Some(tx_vsize),
        }) {
            RpcResponse::MempoolFeeEstimate(estimate) => estimate,
            _ => Self::fallback_mempool_fee_estimate(tx_vsize),
        }
    }

    fn fallback_mempool_fee_estimate(tx_vsize: u64) -> MempoolFeeEstimate {
        let suggestions = Self::fallback_fee_suggestions(tx_vsize);
        let suggested_fee_rate_atoms_per_vbyte = suggestions.normal.fee_rate_atoms_per_vbyte;
        let suggested_total_fee_atoms_for_vsize = suggestions.normal.total_fee_atoms;
        let minimum_total_fee_atoms =
            MIN_TX_FEE_ATOMS.max(MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE.saturating_mul(tx_vsize));
        MempoolFeeEstimate {
            min_fee_rate_atoms_per_vbyte: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
            sample_size: 0,
            sample_limit: 50,
            block_vbytes: MAX_BLOCK_VBYTES as u64,
            max_lookahead_blocks: 50,
            max_scanned_vbytes: (MAX_BLOCK_VBYTES as u64).saturating_mul(50),
            mempool_tx_count: 0,
            mempool_vbytes_total: 0,
            mempool_blocks_estimated: 0,
            scanned_tx_count: 0,
            scanned_vbytes: 0,
            scan_limited_by: String::from("fallback"),
            network_pressure: String::from("low"),
            fee_rate_by_depth: FeeRateByDepth {
                quarter_block: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                half_block: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                one_block: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                two_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                three_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                six_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                twelve_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                twenty_five_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                fifty_blocks: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
            },
            suggestions,
            avg_top_fee_rate_atoms_per_vbyte: 0,
            median_top_fee_rate_atoms_per_vbyte: 0,
            suggested_fee_rate_atoms_per_vbyte,
            suggested_total_fee_atoms_for_vsize,
            minimum_total_fee_atoms_for_vsize: minimum_total_fee_atoms,
            tx_vsize_used_for_estimate: tx_vsize,
            cache_age_seconds: 0,
        }
    }

    fn fallback_fee_suggestions(tx_vsize: u64) -> FeeSuggestions {
        FeeSuggestions {
            minimum: Self::fee_suggestion("Minimum", 0, tx_vsize, "required fee floor only"),
            economy: Self::fee_suggestion(
                "Economy",
                MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
                tx_vsize,
                "light extra tip",
            ),
            normal: Self::fee_suggestion(
                "Normal",
                MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE.saturating_mul(2),
                tx_vsize,
                "balanced inclusion target",
            ),
            priority: Self::fee_suggestion(
                "Priority",
                MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE.saturating_mul(4),
                tx_vsize,
                "next-block fee target",
            ),
            fast: Self::fee_suggestion(
                "Fast",
                MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE.saturating_mul(8),
                tx_vsize,
                "strong next-block fee priority",
            ),
        }
    }

    fn fee_suggestion(
        label: &str,
        fee_rate_atoms_per_vbyte: u64,
        tx_vsize: u64,
        target: &str,
    ) -> FeeSuggestion {
        FeeSuggestion {
            label: String::from(label),
            fee_rate_atoms_per_vbyte,
            total_fee_atoms: MIN_TX_FEE_ATOMS
                .max(fee_rate_atoms_per_vbyte.saturating_mul(tx_vsize)),
            estimated_target: String::from(target),
        }
    }

    pub(crate) fn submit_send_transaction_with_fee_rate(
        &mut self,
        fee_rate_atoms_per_vbyte: u64,
    ) -> Result<(), String> {
        if self.send_job.is_some() {
            return Err(String::from("A send submission is already in progress"));
        }
        self.send_accepted_outcomes.clear();
        if self.wallet_locked {
            self.open_active_wallet_unlock_dialog();
            return Err(String::from("Unlock the wallet before sending"));
        }
        if let Some(reason) = self.wallet_send_block_reason() {
            return Err(reason);
        }
        self.ensure_node_consensus_compatible()?;
        if fee_rate_atoms_per_vbyte != 0 && fee_rate_atoms_per_vbyte < MIN_TX_FEE_PER_VBYTE_ATOMS {
            return Err(format!(
                "Custom extra tip must be at least {MIN_TX_FEE_PER_VBYTE_ATOMS} atoms/vbyte"
            ));
        }

        let recipients = self.parse_send_recipients()?;
        let amount = Self::total_send_recipient_atoms(&recipients)?;
        let recipient_digest = recipients
            .first()
            .map(|recipient| recipient.payment_digest)
            .ok_or_else(|| String::from("Enter a destination address"))?;
        let recipient_count = recipients.len();
        let wallet_recipients = Self::wallet_spend_recipients(&recipients);

        let selected_plan =
            self.resolve_send_selection_plan(&recipients, Some(fee_rate_atoms_per_vbyte))?;
        if let Some(review) = &self.send_final_confirmation {
            let sent = if self.send_include_fee_in_total {
                amount
                    .checked_sub(selected_plan.estimated_fee_atoms)
                    .ok_or("Payment fee exceeds amount")?
            } else {
                amount
            };
            if review.fee_atoms != selected_plan.estimated_fee_atoms
                || review.transaction_count != selected_plan.transaction_count
                || review.total_sent_atoms != sent
                || review.fee_rate_atoms_per_vbyte != fee_rate_atoms_per_vbyte
                || review.recipients.len() != recipients.len()
                || review.change_mode_label != self.send_change_mode.label()
                || (self.send_change_mode == SendChangeMode::Custom
                    && review.change_output_count > 0
                    && review.change_destinations.iter().any(|destination| {
                        destination.address
                            != Self::sanitize_address_input(&self.send_custom_change_address)
                    }))
                || review.recipients.iter().zip(&recipients).enumerate().any(
                    |(index, (reviewed, current))| {
                        reviewed.address != current.address
                            || reviewed.amount_atoms
                                != if self.send_include_fee_in_total && index == 0 {
                                    current
                                        .amount_atoms
                                        .saturating_sub(selected_plan.estimated_fee_atoms)
                                } else {
                                    current.amount_atoms
                                }
                    },
                )
            {
                return Err("Payment selection or fees changed after review. Review the payment again before sending; nothing was broadcast.".into());
            }
        }
        if let Some(batch_plan) = self.pending_send_batch_plan.clone() {
            return self.submit_send_batch_plan(batch_plan, fee_rate_atoms_per_vbyte);
        }

        let total_input_atoms = selected_plan.total_input_atoms;
        let output_count = selected_plan.output_count;
        let tx_lock_time = Self::transaction_lock_time_nonce()?;
        let actual_change_output_count = output_count.saturating_sub(recipient_count);
        let change_needed = actual_change_output_count > 0;
        let mut change_locking_script = None;
        let mut change_locking_scripts = Vec::new();
        let change_address = if change_needed {
            match self.send_change_mode {
                SendChangeMode::Custom => {
                    change_locking_script = self.custom_change_locking_script_if_needed()?;
                    None
                }
                SendChangeMode::WalletDefault | SendChangeMode::Rotate => {
                    let (addresses, snapshot) = {
                        let wallet = self
                            .wallet_mut()
                            .ok_or_else(|| String::from("Load or create a wallet first"))?;
                        let addresses = (0..actual_change_output_count)
                            .map(|_| wallet.try_checkout_change_address_with_label(None))
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|error| error.to_string())?;
                        let snapshot = wallet.snapshot.clone();
                        (addresses, snapshot)
                    };
                    self.ui_state.wallet_snapshot = snapshot.clone();
                    self.view_model.ui_state.wallet_snapshot = snapshot;
                    for address in &addresses {
                        self.append_generated_address(address.clone());
                    }
                    self.persist_loaded_wallet_state()?;
                    change_locking_scripts = addresses
                        .iter()
                        .map(|address| address.locking_script.clone())
                        .collect();
                    addresses.first().cloned()
                }
            }
        } else {
            None
        };
        let spend_request = WalletSpendRequest {
            selected_utxos: selected_plan
                .utxos
                .iter()
                .map(|utxo| WalletSpendUtxo {
                    previous_txid: utxo.txid,
                    output_index: utxo.output_index,
                    value_atoms: utxo.value_atoms,
                    locking_script: utxo.locking_script.clone(),
                })
                .collect(),
            recipient_digest,
            amount_atoms: amount,
            recipient_outputs: wallet_recipients,
            include_fee_in_total: self.send_include_fee_in_total,
            fee_rate_atoms_per_vbyte: Some(fee_rate_atoms_per_vbyte),
            transaction_version: selected_plan.transaction_version,
            lock_time: tx_lock_time,
            change_address: change_address.clone(),
            change_locking_script,
            change_locking_scripts,
        };
        let control = PaymentControl::default();
        let worker_control = control.clone();
        let (sender, receiver) = mpsc::channel();
        let rpc_address = self.connection.rpc_address().to_string();
        let use_local_node = self.connection.has_local_node();
        let connection = self.connection.clone();
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?
            .clone();
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "submitting transaction rpc={} amount_atoms={} fee_rate_atoms_per_vbyte={} estimated_fee_atoms={} estimated_raw_bytes={} estimated_vbytes={} include_fee_total={} inputs={} outputs={}",
                rpc_address,
                amount,
                fee_rate_atoms_per_vbyte,
                selected_plan.estimated_fee_atoms,
                selected_plan.estimated_raw_size_bytes,
                selected_plan.estimated_vsize_bytes,
                self.send_include_fee_in_total,
                selected_plan.utxos.len(),
                selected_plan.output_count
            ),
        );
        std::thread::spawn(move || {
            let session = match wallet
                .signing_session_for_requests([&spend_request], worker_control.clone())
            {
                Ok(session) => session,
                Err(err) => {
                    let _ = sender.send(SendJobEvent::Finished(Err(err.to_string())));
                    return;
                }
            };
            let _ = sender.send(SendJobEvent::Progress {
                stage: SendProgressStage::Preparing,
            });
            let built_spend = wallet.build_signed_payment_transaction_with_session(
                spend_request,
                &session,
                |stage| {
                    let mapped = match stage {
                        WalletSpendProgressStage::Preparing => SendProgressStage::Preparing,
                        WalletSpendProgressStage::Signing => SendProgressStage::Signing,
                        WalletSpendProgressStage::FinalizingTransaction => {
                            SendProgressStage::FinalizingTransaction
                        }
                    };
                    let _ = sender.send(SendJobEvent::Progress { stage: mapped });
                },
                |progress| {
                    let _ = sender.send(SendJobEvent::SigningProgress {
                        part: 1,
                        parts: 1,
                        progress,
                    });
                },
            );
            let built_spend = match built_spend {
                Ok(spend) => spend,
                Err(err) => {
                    let _ = sender.send(SendJobEvent::Finished(Err(err.to_string())));
                    return;
                }
            };
            let final_transaction = built_spend.transaction;
            let fee_atoms = built_spend.fee_atoms;
            let output_total_atoms = match final_transaction.checked_output_value_atoms() {
                Some(total) => total,
                None => {
                    let _ = sender.send(SendJobEvent::Finished(Err(String::from(
                        "transaction output total overflow",
                    ))));
                    return;
                }
            };
            let actual_fee = match total_input_atoms.checked_sub(output_total_atoms) {
                Some(fee) => fee,
                None => {
                    let _ = sender.send(SendJobEvent::Finished(Err(String::from(
                        "selected inputs do not cover amount and the selected fee target",
                    ))));
                    return;
                }
            };
            if actual_fee != fee_atoms {
                let _ = sender.send(SendJobEvent::Finished(Err(String::from(
                    "transaction fee calculation mismatch",
                ))));
                return;
            }
            let spent_inputs = final_transaction
                .inputs
                .iter()
                .map(|input| (input.previous_txid, input.output_index))
                .collect::<Vec<_>>();
            session.clear_keys();
            if !worker_control.begin_broadcast() {
                let _ = sender.send(SendJobEvent::Finished(Err(
                    "Payment cancelled before broadcast".into(),
                )));
                return;
            }
            let _ = sender.send(SendJobEvent::Progress {
                stage: SendProgressStage::Broadcasting,
            });
            let attempted_txid = final_transaction.txid();
            let client = (!use_local_node).then(|| RpcClient::new(rpc_address));
            let call = |request: RpcRequest| -> Result<RpcResponse, String> {
                match &client {
                    None => Ok(connection.request(request)),
                    Some(client) => client.call(&request).map_err(|err| err.to_string()),
                }
            };
            let attempt = match call(RpcRequest::SubmitTransaction {
                transaction: final_transaction,
                fee_atoms,
            }) {
                Ok(RpcResponse::TransactionSubmitted(txid)) => Ok(txid),
                Ok(RpcResponse::Error(err)) => {
                    let definite = submission_error_is_definite(&err);
                    Err((err.to_string(), definite))
                }
                Ok(other) => Err((format!("unexpected rpc response: {other:?}"), false)),
                Err(err) => Err((err, false)),
            };
            let result = match attempt {
                Ok(txid) => Ok(SendOutcome {
                    fee_atoms,
                    txid,
                    spent_inputs,
                }),
                Err((error, definite)) => {
                    // A timeout or retried submit can fail after the node
                    // already accepted the payment. Ask before reporting.
                    let node_has_tx = match call(RpcRequest::GetTransaction {
                        txid: attempted_txid,
                    }) {
                        Ok(RpcResponse::Transaction(found)) => Some(found.is_some()),
                        _ => None,
                    };
                    match broadcast_failure_verdict(definite, node_has_tx) {
                        BroadcastVerdict::Accepted => Ok(SendOutcome {
                            fee_atoms,
                            txid: attempted_txid,
                            spent_inputs,
                        }),
                        BroadcastVerdict::Rejected => Err(error),
                        BroadcastVerdict::Unknown => {
                            let _ = sender.send(SendJobEvent::BroadcastUncertain {
                                txid: attempted_txid,
                                error,
                            });
                            return;
                        }
                    }
                }
            };
            if let Ok(outcome) = result.as_ref() {
                let _ = sender.send(SendJobEvent::Accepted(outcome.clone()));
            }
            let _ = sender.send(SendJobEvent::Finished(result.map(|outcome| vec![outcome])));
        });

        self.send_fee = self.format_fee_amount(selected_plan.estimated_fee_atoms);
        self.send_status = SendProgressStage::Preparing.label().to_string();
        self.last_error = None;
        self.send_job = Some(SendJob {
            control,
            detail: None,
            started_at: Instant::now(),
            stage: SendProgressStage::Preparing,
            receiver,
        });
        Ok(())
    }

    fn submit_send_batch_plan(
        &mut self,
        batch_plan: WalletSpendBatchPlan,
        fee_rate_atoms_per_vbyte: u64,
    ) -> Result<(), String> {
        self.ensure_node_consensus_compatible()?;
        self.send_accepted_outcomes.clear();
        let changes = self.reserve_batch_changes(&batch_plan)?;
        let change_locking_script = self.custom_change_locking_script_if_needed()?;
        let base_lock_time = Self::transaction_lock_time_nonce()?;
        let requests = batch_plan
            .chunks
            .iter()
            .enumerate()
            .map(|(index, chunk)| {
                let use_change = chunk.change_required;
                let total_input_atoms = chunk
                    .selected_utxos
                    .iter()
                    .map(|utxo| utxo.value_atoms)
                    .sum::<u64>();
                (
                    WalletSpendRequest {
                        selected_utxos: chunk.selected_utxos.clone(),
                        recipient_digest: atho_core::address::payment_lock_identifier(
                            &chunk.recipient.locking_script,
                        )
                        .unwrap_or_else(|| sha3_256(&chunk.recipient.locking_script)),
                        amount_atoms: chunk.requested_amount_atoms,
                        recipient_outputs: vec![chunk.recipient.clone()],
                        include_fee_in_total: self.send_include_fee_in_total,
                        fee_rate_atoms_per_vbyte: Some(fee_rate_atoms_per_vbyte),
                        transaction_version: 1,
                        lock_time: base_lock_time.wrapping_add(index as u32),
                        change_address: changes[index].clone(),
                        change_locking_script: use_change
                            .then(|| change_locking_script.clone())
                            .flatten(),
                        change_locking_scripts: Vec::new(),
                    },
                    total_input_atoms,
                    chunk.estimate.estimated_fee_atoms,
                )
            })
            .collect::<Vec<_>>();
        let transaction_count = requests.len();
        let control = PaymentControl::default();
        let worker_control = control.clone();
        let (sender, receiver) = mpsc::channel();
        let rpc_address = self.connection.rpc_address().to_string();
        let use_local_node = self.connection.has_local_node();
        let connection = self.connection.clone();
        let wallet = self
            .wallet_ref()
            .ok_or_else(|| String::from("Load or create a wallet first"))?
            .clone();
        std::thread::spawn(move || {
            let session = match wallet.signing_session_for_requests(
                requests.iter().map(|(request, _, _)| request),
                worker_control.clone(),
            ) {
                Ok(session) => session,
                Err(err) => {
                    let _ = sender.send(SendJobEvent::Finished(Err(err.to_string())));
                    return;
                }
            };
            let mut outcomes = Vec::with_capacity(requests.len());
            let mut prepared = Vec::with_capacity(requests.len());
            for (index, (request, total_input_atoms, reviewed_fee)) in
                requests.into_iter().enumerate()
            {
                let Some(profile) = request
                    .selected_utxos
                    .first()
                    .and_then(|u| {
                        atho_core::address::authorization_profile_from_locking_script(
                            &u.locking_script,
                        )
                    })
                    .and_then(|p| {
                        [
                            WalletProfile::StandardFalcon512,
                            WalletProfile::HashSlhDsaShake128s,
                        ]
                        .into_iter()
                        .find(|profile| profile.authorization_profile() == p)
                    })
                else {
                    let _ = sender.send(SendJobEvent::Finished(Err(
                        "Payment part has an unsupported profile".into(),
                    )));
                    return;
                };
                let Some(branch) = wallet.branch(profile) else {
                    let _ = sender.send(SendJobEvent::Finished(Err(
                        "Payment profile unavailable".into()
                    )));
                    return;
                };
                let _ = sender.send(SendJobEvent::TransactionProgress {
                    stage: SendProgressStage::Preparing,
                    part: index + 1,
                    parts: transaction_count,
                });
                let built = match branch.build_signed_payment_transaction_with_session(
                    request,
                    &session,
                    |stage| {
                        let stage = match stage {
                            WalletSpendProgressStage::Preparing => SendProgressStage::Preparing,
                            WalletSpendProgressStage::Signing => SendProgressStage::Signing,
                            WalletSpendProgressStage::FinalizingTransaction => {
                                SendProgressStage::FinalizingTransaction
                            }
                        };
                        let _ = sender.send(SendJobEvent::TransactionProgress {
                            stage,
                            part: index + 1,
                            parts: transaction_count,
                        });
                    },
                    |progress| {
                        let _ = sender.send(SendJobEvent::SigningProgress {
                            part: index + 1,
                            parts: transaction_count,
                            progress,
                        });
                    },
                ) {
                    Ok(built) => built,
                    Err(err) => {
                        let _ = sender.send(SendJobEvent::Finished(Err(format!(
                            "batch transaction {} of {} failed after {} accepted: {err}",
                            index + 1,
                            transaction_count,
                            outcomes.len()
                        ))));
                        return;
                    }
                };
                let output_total = match built.transaction.checked_output_value_atoms() {
                    Some(total) => total,
                    None => {
                        let _ = sender.send(SendJobEvent::Finished(Err(String::from(
                            "batch transaction output total overflow",
                        ))));
                        return;
                    }
                };
                if total_input_atoms.checked_sub(output_total) != Some(built.fee_atoms)
                    || built.fee_atoms != reviewed_fee
                {
                    let _ = sender.send(SendJobEvent::Finished(Err(String::from(
                        "batch transaction fee calculation mismatch",
                    ))));
                    return;
                }
                let transaction = built.transaction;
                let fee_atoms = built.fee_atoms;
                let spent_inputs = transaction
                    .inputs
                    .iter()
                    .map(|input| (input.previous_txid, input.output_index))
                    .collect::<Vec<_>>();
                prepared.push((transaction, fee_atoms, spent_inputs));
            }
            // Build and check every part before submitting any of them. A
            // later signing error must not cause a needless partial payment.
            session.clear_keys();
            if !worker_control.begin_broadcast() {
                let _ = sender.send(SendJobEvent::Finished(Err(
                    "Payment cancelled before broadcast".into(),
                )));
                return;
            }
            for (index, (transaction, fee_atoms, spent_inputs)) in prepared.into_iter().enumerate()
            {
                let attempted_txid = hex::encode(transaction.txid());
                let _ = sender.send(SendJobEvent::TransactionProgress {
                    stage: SendProgressStage::Broadcasting,
                    part: index + 1,
                    parts: transaction_count,
                });
                let submitted = if use_local_node {
                    match connection.request(RpcRequest::SubmitTransaction {
                        transaction,
                        fee_atoms,
                    }) {
                        RpcResponse::TransactionSubmitted(txid) => Ok(txid),
                        RpcResponse::Error(err) => Err(err.to_string()),
                        other => Err(format!("unexpected rpc response: {other:?}")),
                    }
                } else {
                    let client = RpcClient::new(rpc_address.clone());
                    match client.call(&RpcRequest::SubmitTransaction {
                        transaction,
                        fee_atoms,
                    }) {
                        Ok(RpcResponse::TransactionSubmitted(txid)) => Ok(txid),
                        Ok(RpcResponse::Error(err)) => Err(err.to_string()),
                        Ok(other) => Err(format!("unexpected rpc response: {other:?}")),
                        Err(err) => Err(err.to_string()),
                    }
                };
                let submitted = submitted.and_then(|txid| {
                    if hex::encode(txid) == attempted_txid {
                        Ok(txid)
                    } else {
                        Err(
                            "Node returned a transaction ID different from the signed payment part"
                                .into(),
                        )
                    }
                });
                match submitted {
                    Ok(txid) => {
                        let outcome = SendOutcome {
                            fee_atoms,
                            txid,
                            spent_inputs,
                        };
                        let _ = sender.send(SendJobEvent::Accepted(outcome.clone()));
                        outcomes.push(outcome);
                    }
                    Err(err) => {
                        let _ = sender.send(SendJobEvent::Finished(Err(format!(
                            "batch transaction {} of {} failed after {} accepted; attempted transaction {attempted_txid}: {err}",
                            index + 1,
                            transaction_count,
                            outcomes.len()
                        ))));
                        return;
                    }
                }
            }
            let _ = sender.send(SendJobEvent::Finished(Ok(outcomes)));
        });
        self.send_fee = self.format_fee_amount(batch_plan.estimated_total_fee_atoms);
        self.send_status = format!("Preparing {} transaction batch", transaction_count);
        self.last_error = None;
        self.send_job = Some(SendJob {
            control,
            detail: None,
            started_at: Instant::now(),
            stage: SendProgressStage::Preparing,
            receiver,
        });
        Ok(())
    }

    pub(crate) fn use_max_sendable_amount(&mut self) -> Result<(), String> {
        if self.authorization_pending() {
            return Err("Finish or cancel password authorization first".into());
        }
        if !self.send_recipient_rows.is_empty() {
            return Err(String::from(
                "Use max spendable only supports the primary recipient. Clear recipient rows first.",
            ));
        }
        let reserved_inputs = self.mempool_reserved_inputs()?;
        if self.wallet_address_index_cache.is_empty() && self.wallet_scan_job.is_none() {
            self.wallet_cache_dirty = true;
            self.start_wallet_scan_job();
        }
        if self.send_auto_profiles && !self.coin_control_enabled {
            let all = self.spendable_wallet_inputs_for_profile(&reserved_inputs, None)?;
            let wallet = self.wallet_ref().ok_or("Unlock the wallet first")?;
            let script = atho_core::address::falcon_locking_script(&[1; 32]).to_vec();
            let total = combined_send::max_budget(wallet, &all, script)?;
            self.send_include_fee_in_total = true;
            self.send_amount = Self::format_send_amount_input(self.send_input_unit(), total);
            self.send_status = "Max uses all eligible profiles together. Network fees are deducted from this total; review every payment part before sending.".into();
            self.last_error = None;
            return Ok(());
        }
        let spendable_inputs = self.spendable_wallet_inputs(&reserved_inputs)?;
        let spend_candidates = self.spend_candidates_for_send(spendable_inputs)?;
        if spend_candidates.is_empty() {
            return Err(String::from(
                "No spendable wallet UTXOs are available for a new transaction",
            ));
        }
        let single_transaction_total = Self::max_single_address_sendable_atoms(
            spend_candidates.clone(),
            self.active_network(),
            true,
        );
        if single_transaction_total == 0 {
            return Err(String::from(
                "No spendable wallet balance can cover a valid transaction at the selected fee target",
            ));
        }
        let total_atoms = spend_candidates.iter().fold(0u64, |total, candidate| {
            total.saturating_add(candidate.utxo.value_atoms)
        });
        self.send_include_fee_in_total = true;
        self.send_amount = Self::format_send_amount_input(self.send_input_unit(), total_atoms);
        self.last_error = None;
        self.send_status = if total_atoms > single_transaction_total {
            format!(
                "Filled {} from selectable wallet coins. Fees come out of this total; spending it requires multiple independent transactions.",
                self.format_amount(total_atoms)
            )
        } else {
            format!(
                "Filled {} from selectable wallet coins. Fees come out of this total.",
                self.format_amount(total_atoms)
            )
        };
        Ok(())
    }

    fn unspendable_send_amount_message(
        &self,
        amount: u64,
        spendable_inputs: &[SpendableWalletUtxo],
    ) -> String {
        let max_sendable = Self::max_single_address_sendable_atoms(
            spendable_inputs.to_vec(),
            self.active_network(),
            self.send_include_fee_in_total,
        );
        if max_sendable == 0 {
            return String::from(
                "No spendable wallet balance can cover a valid transaction at the selected fee target",
            );
        }
        format!(
            "The wallet cannot cover {} in one transaction at the selected fee target. Largest single-transaction amount now: {}.",
            self.format_amount(amount),
            self.format_amount(max_sendable)
        )
    }

    fn select_wallet_utxos(
        candidates: Vec<SpendableWalletUtxo>,
        network: Network,
        recipient_output_count: usize,
        change_output_count: usize,
        amount_atoms: u64,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<Option<SelectedSpendPlan>, String> {
        if recipient_output_count == 0 {
            return Err(String::from("At least one recipient output is required"));
        }
        if recipient_output_count > MAX_STANDARD_OUTPUTS {
            return Err(format!(
                "A transaction can have at most {MAX_STANDARD_OUTPUTS} outputs"
            ));
        }
        if change_output_count > 0
            && recipient_output_count.saturating_add(change_output_count) > MAX_STANDARD_OUTPUTS
        {
            return Err(format!(
                "Recipient and change outputs can total at most {MAX_STANDARD_OUTPUTS}"
            ));
        }
        let mut candidates = candidates;
        Self::sort_spend_candidates(&mut candidates);
        let mut best: Option<SelectedSpendPlan> = None;

        // Always inspect every single coin. This makes the common case fast and
        // prevents a large wallet from needlessly merging inputs.
        for candidate in &candidates {
            let selected = [candidate];
            if let Some(plan) = Self::plan_for_candidate_set(
                &selected,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            ) {
                best = Self::prefer_candidate(best, plan);
            }
        }

        // Try one address cluster at a time before allowing wallet history to
        // be linked. The inputs in each group retain the deterministic
        // largest-first ordering established above.
        let mut address_groups =
            std::collections::BTreeMap::<[u8; 32], Vec<&SpendableWalletUtxo>>::new();
        for candidate in &candidates {
            address_groups
                .entry(candidate.address.payment_digest)
                .or_default()
                .push(candidate);
        }
        for group in address_groups.values() {
            if let Some(plan) = Self::first_greedy_candidate_plan(
                group,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            ) {
                best = Self::prefer_candidate(best, plan);
            }
        }

        // Avoid combining mining rewards with regular funds when either pool
        // can fund the payment independently.
        let regular = candidates
            .iter()
            .filter(|candidate| !candidate.utxo.is_coinbase)
            .collect::<Vec<_>>();
        let mining = candidates
            .iter()
            .filter(|candidate| candidate.utxo.is_coinbase)
            .collect::<Vec<_>>();
        for pool in [&regular, &mining] {
            if let Some(plan) = Self::first_greedy_candidate_plan(
                pool,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            ) {
                best = Self::prefer_candidate(best, plan);
            }
            best = Self::bounded_subset_search(
                pool,
                best,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            );
        }

        let all = candidates.iter().collect::<Vec<_>>();
        if let Some(plan) = Self::first_greedy_candidate_plan(
            &all,
            network,
            recipient_output_count,
            change_output_count,
            amount_atoms,
            include_fee_in_total,
            fee_rate_atoms_per_vbyte,
        ) {
            best = Self::prefer_candidate(best, plan);
        }
        best = Self::bounded_subset_search(
            &all,
            best,
            network,
            recipient_output_count,
            change_output_count,
            amount_atoms,
            include_fee_in_total,
            fee_rate_atoms_per_vbyte,
        );

        Ok(best)
    }

    #[allow(clippy::too_many_arguments)]
    fn first_greedy_candidate_plan(
        candidates: &[&SpendableWalletUtxo],
        network: Network,
        recipient_output_count: usize,
        change_output_count: usize,
        amount_atoms: u64,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Option<SelectedSpendPlan> {
        let mut selected = Vec::with_capacity(candidates.len().min(MAX_STANDARD_INPUTS));
        for candidate in candidates.iter().take(MAX_STANDARD_INPUTS) {
            selected.push(*candidate);
            if let Some(plan) = Self::plan_for_candidate_set(
                &selected,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            ) {
                return Some(plan);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn bounded_subset_search(
        candidates: &[&SpendableWalletUtxo],
        mut best: Option<SelectedSpendPlan>,
        network: Network,
        recipient_output_count: usize,
        change_output_count: usize,
        amount_atoms: u64,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Option<SelectedSpendPlan> {
        const SEARCH_CANDIDATES: usize = 15;
        let mut shortlist = candidates.to_vec();
        shortlist.sort_by(|left, right| {
            left.utxo
                .value_atoms
                .abs_diff(amount_atoms)
                .cmp(&right.utxo.value_atoms.abs_diff(amount_atoms))
                .then(right.utxo.value_atoms.cmp(&left.utxo.value_atoms))
                .then(left.utxo.txid.cmp(&right.utxo.txid))
                .then(left.utxo.output_index.cmp(&right.utxo.output_index))
        });
        shortlist.truncate(SEARCH_CANDIDATES);
        let subset_count = 1usize << shortlist.len();
        for mask in 1..subset_count {
            let input_count = mask.count_ones() as usize;
            if best
                .as_ref()
                .is_some_and(|existing| input_count > existing.utxos.len())
            {
                continue;
            }
            let mut selected = Vec::with_capacity(input_count);
            let mut total = 0u64;
            for (index, candidate) in shortlist.iter().enumerate() {
                if mask & (1usize << index) != 0 {
                    total = total.saturating_add(candidate.utxo.value_atoms);
                    selected.push(*candidate);
                }
            }
            if total < amount_atoms {
                continue;
            }
            if let Some(plan) = Self::plan_for_candidate_set(
                &selected,
                network,
                recipient_output_count,
                change_output_count,
                amount_atoms,
                include_fee_in_total,
                fee_rate_atoms_per_vbyte,
            ) {
                best = Self::prefer_candidate(best, plan);
            }
        }
        best
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_for_candidate_set(
        selected: &[&SpendableWalletUtxo],
        network: Network,
        recipient_output_count: usize,
        change_output_count: usize,
        amount_atoms: u64,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Option<SelectedSpendPlan> {
        if selected.is_empty() || selected.len() > MAX_STANDARD_INPUTS {
            return None;
        }
        let min_output = Self::wallet_min_output_amount_atoms(network);
        let min_change_total = min_output.saturating_mul(change_output_count as u64);
        let total_input_atoms = selected.iter().fold(0u64, |total, candidate| {
            total.saturating_add(candidate.utxo.value_atoms)
        });
        let signer_group_count = selected
            .iter()
            .map(|candidate| candidate.address.payment_digest)
            .collect::<BTreeSet<_>>()
            .len();
        let profile = selected[0].address.profile.authorization_profile();
        if selected
            .iter()
            .any(|entry| entry.address.profile.authorization_profile() != profile)
        {
            return None;
        }
        let exact = Self::estimate_transaction_shape_for_profile(
            network,
            profile,
            selected.len(),
            recipient_output_count,
            signer_group_count,
            fee_rate_atoms_per_vbyte,
        );
        if !Self::transaction_shape_is_standard(exact) {
            return None;
        }
        let change = recipient_output_count
            .checked_add(change_output_count)
            .filter(|_| change_output_count > 0)
            .filter(|output_count| *output_count <= MAX_STANDARD_OUTPUTS)
            .map(|output_count| {
                Self::estimate_transaction_shape_for_profile(
                    network,
                    profile,
                    selected.len(),
                    output_count,
                    signer_group_count,
                    fee_rate_atoms_per_vbyte,
                )
            })
            .filter(|estimate| Self::transaction_shape_is_standard(*estimate));

        let (output_count, estimate, estimated_change_atoms) = if include_fee_in_total {
            let exact_recipient = amount_atoms.checked_sub(exact.fee_atoms)?;
            let excess = total_input_atoms.checked_sub(amount_atoms)?;
            if excess < min_output && exact_recipient >= min_output {
                (recipient_output_count, exact, 0)
            } else {
                let change = change?;
                if excess < min_change_total
                    || amount_atoms.checked_sub(change.fee_atoms)? < min_output
                {
                    return None;
                }
                (change.output_count, change, excess)
            }
        } else {
            if amount_atoms < min_output {
                return None;
            }
            let exact_target = amount_atoms.checked_add(exact.fee_atoms)?;
            if total_input_atoms >= exact_target
                && total_input_atoms.saturating_sub(exact_target) < min_output
            {
                (recipient_output_count, exact, 0)
            } else {
                let change = change?;
                let target = amount_atoms.checked_add(change.fee_atoms)?;
                let change_atoms = total_input_atoms.checked_sub(target)?;
                if change_atoms < min_change_total {
                    return None;
                }
                (change.output_count, change, change_atoms)
            }
        };

        let has_coinbase = selected.iter().any(|candidate| candidate.utxo.is_coinbase);
        let has_regular = selected.iter().any(|candidate| !candidate.utxo.is_coinbase);
        let selection_kind = if selected.len() == 1 {
            CoinSelectionKind::SingleCoin
        } else if output_count == recipient_output_count {
            CoinSelectionKind::ExactMatch
        } else if signer_group_count == 1 {
            CoinSelectionKind::SameAddress
        } else {
            CoinSelectionKind::LowestWaste
        };
        Some(SelectedSpendPlan {
            utxos: selected
                .iter()
                .map(|candidate| candidate.utxo.clone())
                .collect(),
            total_input_atoms,
            output_count,
            signer_group_count,
            transaction_version: 1,
            estimated_fee_atoms: estimate.fee_atoms,
            estimated_raw_size_bytes: estimate.raw_size_bytes,
            estimated_vsize_bytes: estimate.vsize_bytes,
            transaction_count: 1,
            estimated_change_atoms,
            selection_kind,
            mixes_coinbase_and_regular: has_coinbase && has_regular,
        })
    }

    fn max_single_address_sendable_atoms(
        candidates: Vec<SpendableWalletUtxo>,
        network: Network,
        include_fee_in_total: bool,
    ) -> u64 {
        let min_output = Self::wallet_min_output_amount_atoms(network);
        let mut candidates = candidates;
        Self::sort_spend_candidates(&mut candidates);
        let mut total = 0u64;
        let mut included_inputs = 0usize;
        let mut signer_groups = std::collections::BTreeSet::<[u8; 32]>::new();
        for candidate in candidates {
            let next_signer_group_count = signer_groups.len()
                + usize::from(!signer_groups.contains(&candidate.address.payment_digest));
            let next_estimate = Self::estimate_transaction_shape(
                network,
                included_inputs + 1,
                1,
                next_signer_group_count,
            );
            if !Self::transaction_shape_is_standard(next_estimate) {
                break;
            }
            total = total.saturating_add(candidate.utxo.value_atoms);
            included_inputs += 1;
            signer_groups.insert(candidate.address.payment_digest);
        }
        if included_inputs == 0 {
            return 0;
        }
        let fee =
            Self::estimate_transaction_shape(network, included_inputs, 1, signer_groups.len())
                .fee_atoms;
        if include_fee_in_total {
            if total > fee && total.saturating_sub(fee) >= min_output {
                total
            } else {
                0
            }
        } else {
            let recipient_atoms = total.saturating_sub(fee);
            if recipient_atoms >= min_output {
                recipient_atoms
            } else {
                0
            }
        }
    }

    fn sort_spend_candidates(candidates: &mut [SpendableWalletUtxo]) {
        candidates.sort_by(|left, right| {
            right
                .utxo
                .value_atoms
                .cmp(&left.utxo.value_atoms)
                .then(
                    left.address
                        .payment_digest
                        .cmp(&right.address.payment_digest),
                )
                .then(left.utxo.txid.cmp(&right.utxo.txid))
                .then(left.utxo.output_index.cmp(&right.utxo.output_index))
        });
    }

    fn prefer_candidate(
        current: Option<SelectedSpendPlan>,
        candidate: SelectedSpendPlan,
    ) -> Option<SelectedSpendPlan> {
        match current {
            None => Some(candidate),
            Some(existing) => {
                let existing_score = (
                    existing.estimated_fee_atoms,
                    existing.signer_group_count,
                    existing.utxos.len(),
                    existing.mixes_coinbase_and_regular,
                    existing.estimated_change_atoms > 0,
                    existing.estimated_change_atoms,
                    existing.total_input_atoms,
                );
                let candidate_score = (
                    candidate.estimated_fee_atoms,
                    candidate.signer_group_count,
                    candidate.utxos.len(),
                    candidate.mixes_coinbase_and_regular,
                    candidate.estimated_change_atoms > 0,
                    candidate.estimated_change_atoms,
                    candidate.total_input_atoms,
                );
                if candidate_score < existing_score {
                    Some(candidate)
                } else {
                    Some(existing)
                }
            }
        }
    }

    #[cfg(test)]
    fn estimate_fee(
        network: Network,
        input_count: usize,
        output_count: usize,
        signer_group_count: usize,
    ) -> u64 {
        Self::estimate_transaction_shape(network, input_count, output_count, signer_group_count)
            .fee_atoms
    }

    fn estimate_transaction_shape(
        network: Network,
        input_count: usize,
        output_count: usize,
        signer_group_count: usize,
    ) -> TransactionShapeEstimate {
        Self::estimate_transaction_shape_with_fee_rate(
            network,
            input_count,
            output_count,
            signer_group_count,
            None,
        )
    }

    fn estimate_transaction_shape_with_fee_rate(
        network: Network,
        input_count: usize,
        output_count: usize,
        signer_group_count: usize,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> TransactionShapeEstimate {
        Self::estimate_transaction_shape_for_profile(
            network,
            atho_core::address::AuthorizationProfile::StandardFalcon512,
            input_count,
            output_count,
            signer_group_count,
            fee_rate_atoms_per_vbyte,
        )
    }

    fn estimate_transaction_shape_for_profile(
        network: Network,
        profile: atho_core::address::AuthorizationProfile,
        input_count: usize,
        output_count: usize,
        signer_group_count: usize,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> TransactionShapeEstimate {
        let _ = network;
        let signer_group_count = signer_group_count.max(1).min(input_count.max(1));
        // Typed input/output locks have equal widths in both profiles. Keep
        // previews allocation-free but use the source profile's witness/fee.
        let base_size_bytes = 14usize
            .saturating_add(input_count.saturating_mul(48 + 4 + 4 + 33))
            .saturating_add(output_count.saturating_mul(8 + 4 + 33));
        let signer_material_bytes = profile
            .signature_bytes()
            .saturating_add(profile.public_key_bytes());
        let witness_size_bytes = 16usize
            .saturating_add(signer_material_bytes)
            .saturating_add(input_count.saturating_mul(4 + 2 + 16))
            .saturating_add(
                signer_group_count
                    .saturating_sub(1)
                    .saturating_mul(12usize.saturating_add(signer_material_bytes)),
            );
        let raw_size_bytes = base_size_bytes
            .saturating_add(2 + 4)
            .saturating_add(witness_size_bytes);
        let vsize_bytes =
            vsize_from_weight(weight_from_base_and_total(base_size_bytes, raw_size_bytes));
        let minimum_fee = minimum_required_fee_atoms_for_profile_sizes(
            raw_size_bytes,
            vsize_bytes,
            profile == atho_core::address::AuthorizationProfile::HashSlhDsaShake128s,
        );
        let fee_atoms = fee_rate_atoms_per_vbyte
            .filter(|rate| *rate != 0)
            .map(|rate| minimum_fee.max((vsize_bytes.max(1) as u64).saturating_mul(rate)))
            .unwrap_or(minimum_fee);
        TransactionShapeEstimate {
            fee_atoms,
            input_count,
            output_count,
            raw_size_bytes,
            vsize_bytes,
        }
    }

    fn transaction_shape_is_standard(estimate: TransactionShapeEstimate) -> bool {
        estimate.input_count <= MAX_STANDARD_INPUTS
            && estimate.output_count <= MAX_STANDARD_OUTPUTS
            && estimate.raw_size_bytes <= MAX_TRANSACTION_RAW_BYTES
            && estimate.vsize_bytes <= MAX_TRANSACTION_VBYTES
    }

    fn wallet_min_output_amount_atoms(network: Network) -> u64 {
        let _ = network;
        DUST_RELAY_VALUE_ATOMS
    }

    fn dust_amount_error_message(network: Network) -> String {
        format!(
            "Spendable outputs must be at least {}",
            format_amount_atoms(
                Self::wallet_min_output_amount_atoms(network),
                DisplayUnit::Atom
            )
        )
    }

    fn transaction_lock_time_nonce() -> Result<u32, String> {
        let mut entropy = [0u8; 16];
        getrandom(&mut entropy).map_err(|_| String::from("Cannot gather transaction entropy; nothing was signed or broadcast. Try again when OS randomness is available."))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let mut preimage = Vec::with_capacity(core::mem::size_of::<u128>() + entropy.len());
        preimage.extend_from_slice(&nanos.to_le_bytes());
        preimage.extend_from_slice(&entropy);
        let digest = sha3_256(&preimage);
        Ok(u32::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3],
        ]))
    }

    pub(crate) fn format_send_amount_input(input_unit: InputUnit, atoms: u64) -> String {
        format_amount_atoms_without_unit(atoms, input_unit)
    }

    fn parse_send_amount_atoms(input_unit: InputUnit, input: &str) -> Result<u64, String> {
        parse_amount_to_atoms(input, input_unit)
    }

    pub(crate) fn display_unit(&self) -> DisplayUnit {
        self.display_preferences.display_unit
    }

    pub(crate) fn send_input_unit(&self) -> InputUnit {
        self.display_preferences.send_input_unit
    }

    pub(crate) fn wallet_min_confirmations(&self) -> u64 {
        self.display_preferences
            .min_confirmations
            .max(NORMAL_TX_VALID_AFTER_CONFIRMATIONS)
    }

    pub(crate) fn keep_local_node_running(&self) -> bool {
        self.display_preferences.keep_local_node_running
    }

    pub(crate) fn dark_mode(&self) -> bool {
        self.display_preferences.dark_mode
    }

    pub(crate) fn set_dark_mode(&mut self, enabled: bool) {
        if self.display_preferences.dark_mode != enabled {
            self.display_preferences = self.display_preferences.with_dark_mode(enabled);
            let _ = self.persist_client_display_preferences();
        }
    }

    pub(crate) fn open_guided_tour(&mut self) {
        self.guided_tour_step = 0;
        self.show_guided_tour = true;
        self.active_tab = NavTab::Overview;
    }

    pub(crate) fn finish_guided_tour(&mut self) {
        self.show_guided_tour = false;
        self.guided_tour_step = 0;
        if !self.display_preferences.guided_tour_completed {
            self.display_preferences = self.display_preferences.with_guided_tour_completed(true);
            let _ = self.persist_client_display_preferences();
        }
    }

    pub(crate) fn high_contrast(&self) -> bool {
        self.display_preferences.high_contrast
    }

    pub(crate) fn set_high_contrast(&mut self, enabled: bool) {
        if self.display_preferences.high_contrast != enabled {
            self.display_preferences = self.display_preferences.with_high_contrast(enabled);
            self.native_theme_applied = None;
            let _ = self.persist_client_display_preferences();
        }
    }

    pub(crate) fn reduce_motion(&self) -> bool {
        self.display_preferences.reduce_motion
    }

    pub(crate) fn set_reduce_motion(&mut self, enabled: bool) {
        if self.display_preferences.reduce_motion != enabled {
            self.display_preferences = self.display_preferences.with_reduce_motion(enabled);
            let _ = self.persist_client_display_preferences();
        }
    }

    pub(crate) fn text_scale_percent(&self) -> u16 {
        self.display_preferences.text_scale_percent.clamp(100, 140)
    }

    pub(crate) fn set_text_scale_percent(&mut self, percent: u16) {
        let percent = percent.clamp(100, 140);
        if self.text_scale_percent() != percent {
            self.display_preferences = self.display_preferences.with_text_scale_percent(percent);
            self.native_theme_applied = None;
            let _ = self.persist_client_display_preferences();
        }
    }

    pub(crate) fn supports_background_node(&self) -> bool {
        self.connection.supports_background_node()
    }

    pub(crate) fn set_keep_local_node_running(&mut self, enabled: bool) {
        if self.display_preferences.keep_local_node_running == enabled {
            return;
        }
        self.display_preferences = self
            .display_preferences
            .with_keep_local_node_running(enabled);
        if !enabled {
            if let Err(err) = self.stop_background_miner() {
                self.last_error = Some(format!("Could not stop background miner: {err}"));
            }
        }
        let _ = self.persist_client_display_preferences();
    }

    pub(crate) fn set_display_unit(&mut self, unit: DisplayUnit) {
        if self.display_preferences.display_unit == unit {
            return;
        }
        self.display_preferences = self.display_preferences.with_display_unit(unit);
        let _ = self.persist_client_display_preferences();
    }

    pub(crate) fn set_send_input_unit(&mut self, unit: InputUnit) {
        if self.display_preferences.send_input_unit == unit {
            return;
        }
        let previous_unit = self.display_preferences.send_input_unit;
        if !self.send_amount.trim().is_empty() {
            if let Ok(amount_atoms) =
                Self::parse_send_amount_atoms(previous_unit, &self.send_amount)
            {
                self.send_amount = Self::format_send_amount_input(unit, amount_atoms);
            }
        }
        for row in &mut self.send_recipient_rows {
            if row.amount.trim().is_empty() {
                continue;
            }
            if let Ok(amount_atoms) = Self::parse_send_amount_atoms(previous_unit, &row.amount) {
                row.amount = Self::format_send_amount_input(unit, amount_atoms);
            }
        }
        self.display_preferences = self.display_preferences.with_send_input_unit(unit);
        let _ = self.persist_client_display_preferences();
    }

    pub(crate) fn set_wallet_min_confirmations(&mut self, confirmations: u64) {
        let confirmations = confirmations.max(NORMAL_TX_VALID_AFTER_CONFIRMATIONS);
        if self.wallet_min_confirmations() == confirmations {
            return;
        }
        self.display_preferences = self
            .display_preferences
            .with_min_confirmations(confirmations);
        self.wallet_cache_dirty = true;
        self.wallet_scan_nonce = self.wallet_scan_nonce.wrapping_add(1);
        self.cancel_wallet_scan_job("wallet confirmation policy changed");
        let _ = self.persist_client_display_preferences();
    }

    pub(crate) fn open_advanced_send(&mut self) {
        self.advanced_send_window_open = true;
        if !self.display_preferences.advanced_send_intro_dismissed {
            self.advanced_send_intro_open = true;
            self.advanced_send_intro_never_show = false;
        }
    }

    pub(crate) fn dismiss_advanced_send_intro(&mut self) {
        if self.advanced_send_intro_never_show
            && !self.display_preferences.advanced_send_intro_dismissed
        {
            self.display_preferences = self
                .display_preferences
                .with_advanced_send_intro_dismissed(true);
            let _ = self.persist_client_display_preferences();
        }
        self.advanced_send_intro_open = false;
    }

    pub(crate) fn format_amount(&self, atoms: u64) -> String {
        format_amount_atoms(atoms, self.display_unit())
    }

    pub(crate) fn format_fee_amount(&self, atoms: u64) -> String {
        format_fee_atoms(atoms, self.display_unit())
    }

    fn current_receive_address_text(&self) -> String {
        self.current_receive_address
            .as_ref()
            .map(|address| address.address.clone())
            .unwrap_or_default()
    }

    pub(crate) fn open_debug_window(&mut self, tab: DebugWindowTab) {
        self.show_debug_window = true;
        self.debug_window_tab = tab;
        self.ensure_debug_peer_selection();
        match tab {
            DebugWindowTab::Logs => self.refresh_debug_logs(),
            DebugWindowTab::Notifications => self.refresh_operator_events(),
            _ => {}
        }
    }

    pub(crate) fn close_debug_window(&mut self) {
        self.show_debug_window = false;
    }

    pub(crate) fn refresh_debug_logs_if_due(&mut self) {
        if self.debug_log_auto_refresh
            && self.last_debug_log_refresh_at.elapsed() >= Duration::from_secs(7)
        {
            self.refresh_debug_logs();
        }
    }

    pub(crate) fn refresh_debug_logs(&mut self) {
        let component = self.debug_log_component.trim();
        let component = (!component.is_empty()).then_some(component);
        match atho_node::dev::recent_activity_lines_filtered(
            atho_node::dev::MAX_RECENT_ACTIVITY_LINES,
            component,
        ) {
            Ok(lines) => {
                self.debug_log_status = format!(
                    "{} record(s) from {}",
                    lines.len(),
                    atho_node::dev::activity_log_path().display()
                );
                self.debug_log_lines = lines;
                self.last_debug_log_refresh_at = Instant::now();
            }
            Err(err) => {
                self.debug_log_status = format!("Could not read activity log: {err}");
                self.last_error = Some(self.debug_log_status.clone());
                self.last_debug_log_refresh_at = Instant::now();
            }
        }
    }

    pub(crate) fn copy_debug_logs(&self, ui: &mut egui::Ui) {
        let text = self
            .debug_log_lines
            .iter()
            .map(|line| format!("[{}] {:<10} {}", line.timestamp, line.component, line.line))
            .collect::<Vec<_>>()
            .join("\n");
        Self::copy_text(ui, text);
    }

    pub(crate) fn open_debug_log_folder(&mut self) {
        let path = atho_node::dev::logs_dir();
        match open_directory(&path) {
            Ok(()) => self.debug_log_status = format!("Opened {}", path.display()),
            Err(err) => {
                self.debug_log_status = err.clone();
                self.last_error = Some(err);
            }
        }
    }

    pub(crate) fn open_debug_log_terminal(&mut self) {
        let component = self.debug_log_component.trim();
        let component = (!component.is_empty()).then_some(component);
        match crate::connection::open_node_logs_terminal(self.active_network(), component) {
            Ok(()) => {
                self.debug_log_status = String::from("Opened live node log terminal");
            }
            Err(err) => {
                self.debug_log_status = err.clone();
                self.last_error = Some(err);
            }
        }
    }

    pub(crate) fn refresh_operator_events_if_due(&mut self) {
        if self.last_operator_event_refresh_at.elapsed()
            >= atho_node::notifications::OPERATOR_EVENT_REFRESH_INTERVAL
        {
            self.refresh_operator_events();
        }
    }

    pub(crate) fn refresh_operator_events(&mut self) {
        match atho_node::notifications::recent_operator_events(
            self.active_network(),
            atho_node::notifications::MAX_OPERATOR_EVENTS,
        ) {
            Ok(events) => {
                let delivery = if !self.node_settings_form.desktop_notifications_enabled {
                    String::from("Desktop alerts off")
                } else {
                    match atho_node::notifications::latest_desktop_notification_status(
                        self.active_network(),
                    ) {
                        Ok(Some(status)) if status.success => {
                            format!("Last alert delivered: {}", status.event_kind.label())
                        }
                        Ok(Some(status)) => format!("Delivery problem: {}", status.message),
                        Ok(None) => String::from("Desktop alerts on; waiting for an event"),
                        Err(err) => format!("Could not read delivery status: {err}"),
                    }
                };
                self.operator_event_status = format!(
                    "{} event(s), newest {} retained | {delivery}",
                    events.len(),
                    atho_node::notifications::MAX_OPERATOR_EVENTS,
                );
                self.operator_events = events;
                self.last_operator_event_refresh_at = Instant::now();
            }
            Err(err) => {
                self.operator_event_status = format!("Could not read notifications: {err}");
                self.last_error = Some(self.operator_event_status.clone());
                self.last_operator_event_refresh_at = Instant::now();
            }
        }
    }

    pub(crate) fn operator_event_visible(&self, event: &OperatorEvent) -> bool {
        self.operator_event_filter
            .map(|category| event.kind.category() == category)
            .unwrap_or(true)
    }

    pub(crate) fn clear_operator_event_history(&mut self) {
        match atho_node::notifications::clear_operator_events(self.active_network()) {
            Ok(()) => {
                self.operator_events.clear();
                self.operator_event_status = String::from("Notification history cleared");
                self.last_error = None;
            }
            Err(err) => {
                let message = format!("Could not clear notification history: {err}");
                self.operator_event_status = message.clone();
                self.last_error = Some(message);
            }
        }
        self.last_operator_event_refresh_at = Instant::now();
    }

    pub(crate) fn open_operator_event_details(&mut self, command: &str) {
        self.debug_window_tab = DebugWindowTab::Console;
        self.debug_console_input = command.to_string();
        self.run_debug_console_command();
    }

    fn ensure_debug_peer_selection(&mut self) {
        if let Some(selected) = self.debug_selected_peer.as_ref() {
            if self
                .view_model
                .peers
                .iter()
                .any(|peer| &peer.remote_addr == selected)
            {
                return;
            }
        }
        self.debug_selected_peer = self
            .view_model
            .peers
            .first()
            .map(|peer| peer.remote_addr.clone());
    }

    fn record_network_traffic_sample(&mut self, status: &ConnectionStatus) {
        let now = Instant::now();
        let timestamp_unix = current_unix_seconds();
        let Some((previous_at, previous_sent, previous_received)) =
            self.last_network_traffic_snapshot
        else {
            self.push_network_traffic_sample(NetworkTrafficSample {
                timestamp_unix,
                bytes_sent_per_second: 0.0,
                bytes_received_per_second: 0.0,
                total_bytes_sent: status.bytes_sent,
                total_bytes_received: status.bytes_received,
            });
            self.last_network_traffic_snapshot =
                Some((now, status.bytes_sent, status.bytes_received));
            return;
        };

        if status.bytes_sent < previous_sent || status.bytes_received < previous_received {
            self.push_network_traffic_sample(NetworkTrafficSample {
                timestamp_unix,
                bytes_sent_per_second: 0.0,
                bytes_received_per_second: 0.0,
                total_bytes_sent: status.bytes_sent,
                total_bytes_received: status.bytes_received,
            });
            self.last_network_traffic_snapshot =
                Some((now, status.bytes_sent, status.bytes_received));
            return;
        }

        let elapsed_duration = now.saturating_duration_since(previous_at);
        if elapsed_duration < NETWORK_TRAFFIC_SAMPLE_INTERVAL {
            return;
        }
        let elapsed = elapsed_duration.as_secs_f64();

        let sent_delta = status.bytes_sent.saturating_sub(previous_sent) as f64;
        let received_delta = status.bytes_received.saturating_sub(previous_received) as f64;
        self.push_network_traffic_sample(NetworkTrafficSample {
            timestamp_unix,
            bytes_sent_per_second: sent_delta / elapsed,
            bytes_received_per_second: received_delta / elapsed,
            total_bytes_sent: status.bytes_sent,
            total_bytes_received: status.bytes_received,
        });
        self.last_network_traffic_snapshot = Some((now, status.bytes_sent, status.bytes_received));
    }

    fn push_network_traffic_sample(&mut self, sample: NetworkTrafficSample) {
        self.network_traffic_samples.push(sample.clone());
        trim_network_traffic_samples(&mut self.network_traffic_samples, sample.timestamp_unix);
        if let Err(err) = append_network_traffic_sample(self.connection.network(), &sample) {
            let _ = atho_node::dev::append_log(
                "client",
                &format!("level=warning event=network_traffic_persist_failed error={err}"),
            );
        }
        let journal_path = network_traffic_journal_path(self.connection.network());
        if fs::metadata(&journal_path)
            .is_ok_and(|metadata| metadata.len() > NETWORK_TRAFFIC_JOURNAL_MAX_BYTES)
        {
            let _ = compact_network_traffic_journal(
                self.connection.network(),
                &self.network_traffic_samples,
            );
        }
    }

    pub(crate) fn reset_network_traffic_view(&mut self) {
        self.network_traffic_zoom = 1.0;
        self.network_traffic_pan = 1.0;
    }

    pub(crate) fn network_traffic_window_bounds(&self) -> (u64, u64) {
        let now = current_unix_seconds();
        let range_seconds = self.network_traffic_range.seconds().max(1);
        let zoom = self.network_traffic_zoom.clamp(1.0, 64.0) as f64;
        let visible_seconds =
            ((range_seconds as f64 / zoom).round() as u64).clamp(30, range_seconds);
        let available_shift = range_seconds.saturating_sub(visible_seconds);
        let pan = self.network_traffic_pan.clamp(0.0, 1.0) as f64;
        let shifted = (available_shift as f64 * pan).round() as u64;
        let start = now.saturating_sub(range_seconds).saturating_add(shifted);
        (start, start.saturating_add(visible_seconds))
    }

    fn record_sync_progress_sample(&mut self) {
        if !self.view_model.running {
            return;
        }

        let now = Instant::now();
        let target_height = self.view_model.sync_target_height();
        let progress = self.view_model.sync_progress_display();
        let latest = self.sync_progress_samples.last();

        if latest.is_some_and(|sample| {
            sample.local_height == self.view_model.block_count
                && sample.target_height == target_height
                && sample.recorded_at.elapsed() < Duration::from_secs(20)
        }) {
            return;
        }

        self.sync_progress_samples.push(SyncProgressSample {
            recorded_at: now,
            local_height: self.view_model.block_count,
            target_height,
            progress,
        });

        if self.sync_progress_samples.len() > 360 {
            let drop_count = self.sync_progress_samples.len() - 360;
            self.sync_progress_samples.drain(0..drop_count);
        }

        let retention = Duration::from_secs(6 * 60 * 60);
        self.sync_progress_samples
            .retain(|sample| now.saturating_duration_since(sample.recorded_at) <= retention);
    }

    pub(crate) fn clear_network_traffic_samples(&mut self) {
        self.network_traffic_samples.clear();
        self.reset_network_traffic_view();
        if let Err(err) = atomic_write_client_file(
            &network_traffic_journal_path(self.connection.network()),
            &[],
        ) {
            self.last_error = Some(format!("Could not clear saved network traffic: {err}"));
        }
        self.last_network_traffic_snapshot = Some((
            Instant::now(),
            self.view_model.bytes_sent,
            self.view_model.bytes_received,
        ));
    }

    pub(crate) fn visible_network_traffic_samples(&self) -> &[NetworkTrafficSample] {
        let (window_start, window_end) = self.network_traffic_window_bounds();
        let start = self
            .network_traffic_samples
            .partition_point(|sample| sample.timestamp_unix < window_start);
        let end = self
            .network_traffic_samples
            .partition_point(|sample| sample.timestamp_unix <= window_end);
        &self.network_traffic_samples[start.min(end)..end]
    }

    fn current_receive_address_row(&self) -> Option<&ReceiveAddressRow> {
        let digest = self.current_receive_address.as_ref()?.payment_digest;
        self.receive_address_rows
            .iter()
            .find(|row| row.address.payment_digest == digest)
    }

    fn selected_receive_request(&self) -> Option<&ReceiveRequestRecord> {
        let selected = self.selected_receive_request?;
        self.requested_payments
            .iter()
            .find(|request| request.sequence == selected)
    }

    fn select_receive_request(&mut self, sequence: usize) {
        self.selected_receive_request = Some(sequence);
    }

    fn remove_selected_receive_request(&mut self) {
        let Some(selected) = self.selected_receive_request else {
            return;
        };
        self.requested_payments
            .retain(|request| request.sequence != selected);
        self.selected_receive_request = self
            .requested_payments
            .last()
            .map(|request| request.sequence);
    }

    pub(crate) fn run_debug_console_command(&mut self) {
        let line = self.debug_console_input.trim().to_string();
        if line.is_empty() {
            self.record_debug_console_problem(
                String::from("(empty)"),
                String::from("debug console command is empty"),
                Vec::new(),
                None,
            );
            return;
        }
        self.run_debug_console_line(line, true);
        self.debug_console_input.clear();
    }

    pub(crate) fn run_debug_console_line(&mut self, line: String, push_history: bool) {
        if line.is_empty() {
            self.last_error = Some(String::from("debug console command is empty"));
            return;
        }
        let timestamp_unix = current_unix_seconds();
        let executable_line = debug_console_executable_line(&line);

        let parsed = match parse_command_line(&executable_line) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.record_debug_console_problem(line, err, Vec::new(), None);
                return;
            }
        };

        let Some(definition) = command_definition(&parsed.name) else {
            let suggestions = self
                .debug_console_suggestions(&parsed.name)
                .into_iter()
                .filter(|suggestion| suggestion != &parsed.name)
                .collect::<Vec<_>>();
            self.record_debug_console_problem(
                line,
                format!("unknown command {}", parsed.name),
                suggestions,
                Some(parsed.name),
            );
            return;
        };

        if definition.name.eq_ignore_ascii_case("help") {
            let payload = match help_payload(parsed.args.first().map(String::as_str)) {
                Ok(payload) => payload,
                Err(err) => {
                    self.record_debug_console_problem(
                        line,
                        err,
                        self.debug_console_suggestions(
                            parsed.args.first().map(String::as_str).unwrap_or_default(),
                        ),
                        Some(definition.name.to_string()),
                    );
                    return;
                }
            };
            let entry = DebugConsoleEntry {
                timestamp_unix,
                command_line: line.clone(),
                command_name: definition.name.to_string(),
                group: definition.group,
                permission: definition.permission,
                dangerous: definition.dangerous,
                success: true,
                network_label: self.view_model.network_label.clone(),
                output: self.format_console_help_payload(&payload),
                error_code: None,
            };
            self.last_error = None;
            self.debug_console_status = String::from("Command help completed");
            self.push_debug_console_entry(line, push_history, entry);
            return;
        }

        if definition
            .name
            .eq_ignore_ascii_case(CONSOLE_BLOCKED_PAYOUT_COMMAND)
        {
            // The Mining page asks for the wallet password before redirecting
            // block rewards; the console must not offer a way around it.
            self.record_debug_console_problem(
                line,
                String::from(
                    "setminingrewardaddress is disabled in the desktop console. Change the payout address on the Mining page, which asks for the wallet password.",
                ),
                Vec::new(),
                Some(definition.name.to_string()),
            );
            return;
        }

        let mut invocation = parsed;
        invocation.confirmed = self.debug_console_confirmed;
        let response = self
            .connection
            .request(RpcRequest::ExecuteCommand(invocation.clone()));
        let entry = match response {
            RpcResponse::Command(command) => {
                self.last_error = None;
                self.debug_console_status = format!("Command {} completed", command.command);
                self.debug_console_entry_success(line.clone(), timestamp_unix, command)
            }
            RpcResponse::Error(error) => {
                self.last_error = Some(error.to_string());
                DebugConsoleEntry {
                    timestamp_unix,
                    command_line: line.clone(),
                    command_name: definition.name.to_string(),
                    group: definition.group,
                    permission: definition.permission,
                    dangerous: definition.dangerous,
                    success: false,
                    network_label: self.view_model.network_label.clone(),
                    output: self.format_console_error(&error),
                    error_code: Some(error.code),
                }
            }
            other => {
                let message = format!("unexpected rpc response: {other:?}");
                self.last_error = Some(message.clone());
                DebugConsoleEntry {
                    timestamp_unix,
                    command_line: line.clone(),
                    command_name: definition.name.to_string(),
                    group: definition.group,
                    permission: definition.permission,
                    dangerous: definition.dangerous,
                    success: false,
                    network_label: self.view_model.network_label.clone(),
                    output: message,
                    error_code: None,
                }
            }
        };

        self.push_debug_console_entry(line, push_history, entry);
    }

    pub(crate) fn debug_console_previous_history(&mut self) {
        if self.debug_console_history.is_empty() {
            return;
        }
        let next_index = match self.debug_console_history_index {
            Some(index) if index > 0 => index - 1,
            Some(_) => 0,
            None => self.debug_console_history.len().saturating_sub(1),
        };
        self.debug_console_history_index = Some(next_index);
        self.debug_console_input = self.debug_console_history[next_index].clone();
    }

    pub(crate) fn debug_console_next_history(&mut self) {
        let Some(index) = self.debug_console_history_index else {
            return;
        };
        if index + 1 >= self.debug_console_history.len() {
            self.debug_console_history_index = None;
            self.debug_console_input.clear();
            return;
        }
        let next_index = index + 1;
        self.debug_console_history_index = Some(next_index);
        self.debug_console_input = self.debug_console_history[next_index].clone();
    }

    fn debug_console_entry_success(
        &self,
        command_line: String,
        timestamp_unix: u64,
        command: CommandResponse,
    ) -> DebugConsoleEntry {
        DebugConsoleEntry {
            timestamp_unix,
            command_line,
            command_name: command.command.clone(),
            group: command.group,
            permission: command.permission,
            dangerous: command.dangerous,
            success: true,
            network_label: command.network,
            output: self.format_console_command_output(&command.command, &command.data),
            error_code: None,
        }
    }

    fn format_console_command_output(
        &self,
        command_name: &str,
        value: &serde_json::Value,
    ) -> String {
        if command_name.eq_ignore_ascii_case("help") {
            return self.format_console_help_payload(value);
        }
        self.format_console_value(value)
    }

    fn format_console_value(&self, value: &serde_json::Value) -> String {
        match self.debug_console_output_mode {
            DebugConsoleOutputMode::Pretty | DebugConsoleOutputMode::Json => {
                bounded_json_string(value, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true)
            }
            DebugConsoleOutputMode::Table => format_table_value(value).unwrap_or_else(|| {
                bounded_json_string(value, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true)
            }),
        }
    }

    fn format_console_help_payload(&self, payload: &serde_json::Value) -> String {
        if matches!(self.debug_console_output_mode, DebugConsoleOutputMode::Json) {
            return bounded_json_string(payload, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true);
        }

        if let Some(groups) = payload.get("groups").and_then(|value| value.as_object()) {
            let mut out = String::from("Atho RPC Commands\n");
            out.push_str("Type help <command> for usage details.\n");
            for (group, commands) in groups {
                out.push_str(&format!("\n== {} ==\n", group));
                if let Some(items) = commands.as_array() {
                    for item in items {
                        let name = item
                            .get("name")
                            .and_then(|value| value.as_str())
                            .unwrap_or("?");
                        let description = item
                            .get("description")
                            .and_then(|value| value.as_str())
                            .unwrap_or("");
                        out.push_str(&format!("  {name:<24} {description}\n"));
                    }
                }
            }
            return out.trim_end().to_string();
        }

        if let Some(name) = payload.get("name").and_then(|value| value.as_str()) {
            let group = payload
                .get("group")
                .and_then(|value| value.as_str())
                .unwrap_or("unknown");
            let description = payload
                .get("description")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let usage = payload
                .get("usage")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let permission = payload
                .get("permission")
                .and_then(|value| value.as_str())
                .unwrap_or("UNKNOWN");
            let examples = payload
                .get("examples")
                .and_then(|value| value.as_array())
                .cloned()
                .unwrap_or_default();

            let mut out = format!(
                "{name}\n  Group: {group}\n  Permission: {permission}\n  Description: {description}\n  Usage: {usage}"
            );
            if !examples.is_empty() {
                out.push_str("\n  Examples:");
                for example in examples {
                    if let Some(example) = example.as_str() {
                        out.push_str(&format!("\n    {example}"));
                    }
                }
            }
            return out;
        }

        if let Some(commands) = payload.get("commands").and_then(|value| value.as_array()) {
            let query = payload
                .get("query")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let mut out = format!("Matches for {query}\n");
            for item in commands {
                let name = item
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?");
                let group = item
                    .get("group")
                    .and_then(|value| value.as_str())
                    .unwrap_or("unknown");
                let description = item
                    .get("description")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                out.push_str(&format!("  [{group}] {name:<24} {description}\n"));
            }
            return out.trim_end().to_string();
        }

        bounded_json_string(payload, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true)
    }

    fn format_console_error(&self, error: &atho_rpc::error::RpcError) -> String {
        let value = serde_json::json!({
            "success": false,
            "error": {
                "code": error.code,
                "title": error.title,
                "message": error.message,
                "severity": error.severity,
                "details": error.details,
            }
        });
        match self.debug_console_output_mode {
            DebugConsoleOutputMode::Json
            | DebugConsoleOutputMode::Pretty
            | DebugConsoleOutputMode::Table => {
                bounded_json_string(&value, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true)
            }
        }
    }

    pub(crate) fn copy_latest_debug_console_output(&self, ui: &mut egui::Ui) {
        if let Some(entry) = self.debug_console_entries.last() {
            Self::copy_text(ui, entry.output.clone());
        }
    }

    pub(crate) fn clear_debug_console(&mut self) {
        self.debug_console_entries.clear();
        self.debug_console_history_index = None;
        self.debug_console_status = String::from("Console cleared");
    }

    fn push_debug_console_entry(
        &mut self,
        line: String,
        push_history: bool,
        mut entry: DebugConsoleEntry,
    ) {
        let already_truncated = entry.output.contains("[Output truncated:");
        let (bounded_output, truncated) =
            truncate_console_output(&entry.output, DEBUG_CONSOLE_MAX_OUTPUT_BYTES);
        entry.output = bounded_output;
        if truncated || already_truncated {
            let limit_message = format!(
                "Output limited to {} KiB",
                DEBUG_CONSOLE_MAX_OUTPUT_BYTES / 1024
            );
            self.debug_console_status = if self.debug_console_status.is_empty() {
                limit_message
            } else {
                format!("{}; {limit_message}", self.debug_console_status)
            };
        }
        if push_history
            && self
                .debug_console_history
                .last()
                .is_none_or(|previous| previous != &line)
        {
            self.debug_console_history.push(line);
            if self.debug_console_history.len() > DEBUG_CONSOLE_MAX_HISTORY {
                let drop_count = self.debug_console_history.len() - DEBUG_CONSOLE_MAX_HISTORY;
                self.debug_console_history.drain(0..drop_count);
            }
        }
        self.debug_console_history_index = None;
        self.debug_console_entries.push(entry);
        while self.debug_console_entries.len() > DEBUG_CONSOLE_MAX_ENTRIES
            || self
                .debug_console_entries
                .iter()
                .map(|entry| entry.output.len())
                .sum::<usize>()
                > DEBUG_CONSOLE_MAX_RETAINED_BYTES
        {
            if self.debug_console_entries.len() <= 1 {
                break;
            }
            self.debug_console_entries.remove(0);
        }
    }

    fn record_debug_console_problem(
        &mut self,
        line: String,
        message: String,
        suggestions: Vec<String>,
        command_name: Option<String>,
    ) {
        let timestamp_unix = current_unix_seconds();
        self.last_error = Some(message.clone());
        self.debug_console_status = String::from("Command failed");
        let output = if suggestions.is_empty() {
            message
        } else {
            format!("{message}\nDid you mean:\n  {}", suggestions.join("\n  "))
        };
        let entry = DebugConsoleEntry {
            timestamp_unix,
            command_line: line.clone(),
            command_name: command_name.unwrap_or_else(|| String::from("unknown")),
            group: atho_rpc::command::CommandGroup::Debug,
            permission: atho_rpc::command::CommandPermission::PublicRead,
            dangerous: false,
            success: false,
            network_label: self.view_model.network_label.clone(),
            output,
            error_code: None,
        };
        let push_history = !line.trim().is_empty() && line != "(empty)";
        self.push_debug_console_entry(line, push_history, entry);
    }

    pub(crate) fn debug_console_suggestions(&self, query: &str) -> Vec<String> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let token = trimmed.split_whitespace().next().unwrap_or(trimmed);
        let normalized = token.to_ascii_lowercase();
        let mut suggestions = search_commands(token)
            .into_iter()
            .map(|definition| definition.name.to_string())
            .filter(|name| name.starts_with(&normalized))
            .collect::<Vec<_>>();
        if suggestions.is_empty() {
            suggestions = search_commands(token)
                .into_iter()
                .map(|definition| definition.name.to_string())
                .collect::<Vec<_>>();
        }
        if suggestions.is_empty() {
            let mut ranked = search_commands("")
                .into_iter()
                .map(|definition| {
                    (
                        levenshtein_distance(&normalized, definition.name),
                        definition.name.to_string(),
                    )
                })
                .collect::<Vec<_>>();
            ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            suggestions = ranked
                .into_iter()
                .filter(|(distance, _)| *distance <= 4)
                .map(|(_, name)| name)
                .collect();
        }
        suggestions.sort();
        suggestions.dedup();
        suggestions.truncate(8);
        suggestions
    }

    fn copy_text(ui: &mut egui::Ui, text: String) {
        ui.output_mut(|output| {
            output.copied_text = text;
        });
    }

    fn max_mining_cores(&self) -> u32 {
        available_mining_cores()
    }

    fn recommended_mining_cores(&self) -> u32 {
        recommended_mining_cores()
    }

    fn render_wallet_encryption_notice(&mut self, ctx: &egui::Context) {
        if !self.show_wallet_encryption_notice_dialog {
            return;
        }

        let mut keep_open = true;
        egui::Window::new("Wallet Passphrase")
            .id(egui::Id::new("wallet_encryption_notice_modal"))
            .collapsible(false)
            .resizable(true)
            .vscroll(true)
            .default_size(egui::vec2(460.0, 240.0))
            .max_size(egui::vec2(
                (ctx.screen_rect().width() - 48.0).clamp(320.0, 620.0),
                (ctx.screen_rect().height() - 48.0).clamp(260.0, 480.0),
            ))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .open(&mut keep_open)
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new("Wallet passphrases will be required")
                        .size(18.0)
                        .strong(),
                );
                ui.add_space(8.0);
                widgets::muted_label(
                    ui,
                    "New and imported wallets must be encrypted before they can be used. If a plaintext wallet is already open, set a passphrase in Backup & Passphrase before saving Node Settings.",
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui.button("Continue").clicked() {
                        self.show_wallet_encryption_notice_dialog = false;
                    }
                    if ui.button("Turn Off").clicked() {
                        self.node_settings_form.wallet_require_encryption = false;
                        self.show_wallet_encryption_notice_dialog = false;
                    }
                });
            });
        if !keep_open {
            self.show_wallet_encryption_notice_dialog = false;
        }
    }

    fn background_reward_rotation(&self) -> bool {
        self.wallet_preparation_job.is_some() && self.mining_rotation_reward.is_some()
    }

    fn render_wallet_preparation_overlay(&mut self, ctx: &egui::Context) {
        if self.wallet_preparation_job.is_none() {
            return;
        }
        if self.background_reward_rotation() {
            return;
        }

        let progress = self.wallet_preparation_progress.clamp(0.0, 1.0);
        let show_progress = self.wallet_preparation_total > 0;
        let title = if self.wallet_preparation_stage.is_empty() {
            "Preparing wallet".to_owned()
        } else {
            self.wallet_preparation_stage.clone()
        };

        let screen_rect = ctx.input(|input| input.screen_rect());
        egui::Area::new(egui::Id::new("wallet_preparation_scrim"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(screen_rect.size(), egui::Sense::click_and_drag());
                ui.painter()
                    .rect_filled(rect, 0.0, egui::Color32::from_black_alpha(170));
            });

        egui::Window::new("Wallet preparation")
            .order(egui::Order::Foreground)
            .id(egui::Id::new("wallet_preparation_modal"))
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .fixed_size(egui::vec2(
                (screen_rect.width() - 32.0).clamp(240.0, 500.0),
                210.0,
            ))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new("Preparing wallet").size(20.0).strong());
                    ui.add_space(4.0);
                    ui.label(title);
                    if self.wallet_preparation_total > 0 {
                        ui.label(format!(
                            "{} / {} steps",
                            self.wallet_preparation_completed, self.wallet_preparation_total
                        ));
                    }
                    ui.add_space(10.0);
                    if show_progress {
                        ui.add(
                            egui::ProgressBar::new(progress)
                                .desired_width(ui.available_width().min(380.0))
                                .animate(true),
                        );
                        ui.add_space(4.0);
                    } else {
                        ui.add(egui::Spinner::new().size(18.0));
                        ui.add_space(6.0);
                    }
                    ui.label("Wallet actions stay locked until preparation finishes.");
                    if self.wallet_preparation_job.as_ref().is_some_and(|job|
                        job.last_progress_at.elapsed() >= WALLET_PREPARATION_STALL_TIMEOUT)
                    {
                        ui.label("Still working. Hash keys and encrypted saves can take longer on slower computers.");
                    }
                });
            });
    }

    fn clamp_mining_cores(&self, cores: u32) -> u32 {
        cores.clamp(1, self.max_mining_cores())
    }
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    total_bytes: usize,
    limit: usize,
}

impl BoundedJsonWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit.min(8 * 1024)),
            total_bytes: 0,
            limit,
        }
    }
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.total_bytes = self.total_bytes.saturating_add(buffer.len());
        let remaining = self.limit.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(&buffer[..buffer.len().min(remaining)]);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn bounded_json_string(value: &serde_json::Value, limit: usize, pretty: bool) -> String {
    let mut writer = BoundedJsonWriter::new(limit);
    let result = if pretty {
        serde_json::to_writer_pretty(&mut writer, value)
    } else {
        serde_json::to_writer(&mut writer, value)
    };
    if let Err(err) = result {
        return format!("Could not format RPC response: {err}");
    }
    let raw = String::from_utf8_lossy(&writer.bytes);
    truncate_console_output_with_original(&raw, limit, writer.total_bytes).0
}

fn truncate_console_output(value: &str, limit: usize) -> (String, bool) {
    truncate_console_output_with_original(value, limit, value.len())
}

fn truncate_console_output_with_original(
    value: &str,
    limit: usize,
    original_bytes: usize,
) -> (String, bool) {
    if original_bytes <= limit && value.len() <= limit {
        return (value.to_string(), false);
    }
    let marker = format!(
        "\n\n[Output truncated: {original_bytes} bytes. Use the paginated explorer/API for the full result.]"
    );
    let prefix_limit = limit.saturating_sub(marker.len());
    let mut end = value.len().min(prefix_limit);
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut output = String::with_capacity(limit);
    output.push_str(&value[..end]);
    if marker.len() <= limit {
        output.push_str(&marker);
    }
    (output, true)
}

fn format_table_value(value: &serde_json::Value) -> Option<String> {
    let rows = value.as_array()?;
    if rows.is_empty() {
        return Some(String::from("(empty)"));
    }
    if rows.len() > 128 {
        return None;
    }
    let objects: Vec<_> = rows.iter().map(|row| row.as_object()).collect();
    if objects.iter().any(|row| row.is_none()) {
        return None;
    }

    let mut columns = Vec::<String>::new();
    for row in objects.iter().flatten() {
        for key in row.keys() {
            if !columns.contains(key) {
                columns.push(key.clone());
            }
        }
    }

    if columns.is_empty() {
        return None;
    }

    let mut widths = columns
        .iter()
        .map(|column| column.len())
        .collect::<Vec<_>>();
    let rendered_rows = objects
        .into_iter()
        .flatten()
        .map(|row| {
            columns
                .iter()
                .enumerate()
                .map(|(index, column)| {
                    let cell = row
                        .get(column)
                        .map(render_table_cell)
                        .unwrap_or_else(|| String::from("-"));
                    widths[index] = widths[index].max(cell.len());
                    cell
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

    let mut output = String::new();
    output.push_str(&render_table_row(&columns, &widths));
    output.push('\n');
    output.push_str(&render_table_separator(&widths));
    for row in rendered_rows {
        output.push('\n');
        output.push_str(&render_table_row(&row, &widths));
    }
    Some(output)
}

fn render_table_row(row: &[String], widths: &[usize]) -> String {
    row.iter()
        .zip(widths.iter())
        .map(|(cell, width)| format!("{cell:<width$}", width = *width))
        .collect::<Vec<_>>()
        .join(" | ")
}

fn render_table_separator(widths: &[usize]) -> String {
    widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>()
        .join("-+-")
}

fn render_table_cell(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::from("-"),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::String(value) => truncate_console_output(value, 2_048).0,
        _ => bounded_json_string(value, 2_048, false),
    }
}

fn levenshtein_distance(left: &str, right: &str) -> usize {
    let left_chars = left.chars().collect::<Vec<_>>();
    let right_chars = right.chars().collect::<Vec<_>>();
    if left_chars.is_empty() {
        return right_chars.len();
    }
    if right_chars.is_empty() {
        return left_chars.len();
    }

    let mut previous = (0..=right_chars.len()).collect::<Vec<_>>();
    let mut current = vec![0usize; right_chars.len() + 1];

    for (i, left_char) in left_chars.iter().enumerate() {
        current[0] = i + 1;
        for (j, right_char) in right_chars.iter().enumerate() {
            let substitution = previous[j] + usize::from(left_char != right_char);
            let insertion = current[j] + 1;
            let deletion = previous[j + 1] + 1;
            current[j + 1] = substitution.min(insertion).min(deletion);
        }
        std::mem::swap(&mut previous, &mut current);
    }

    previous[right_chars.len()]
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.theme_initialized {
            theme::install_fonts(ctx);
            self.theme_initialized = true;
        }
        if self.active_tab == NavTab::DebugConsole {
            self.open_debug_window(DebugWindowTab::Console);
            self.active_tab = NavTab::Overview;
        }
        self.handle_global_shortcuts(ctx);
        let viewport_maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
        let wallet_shell_active = self.wallet.is_some() || self.wallet_locked;
        if !wallet_shell_active && !self.compact_viewport {
            if !viewport_maximized {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(700.0, 440.0)));
            }
            self.compact_viewport = true;
        } else if wallet_shell_active && self.compact_viewport {
            if !viewport_maximized {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(960.0, 640.0)));
            }
            self.compact_viewport = false;
        }
        let dark_mode = self.dark_mode();
        let theme_key = (dark_mode, self.high_contrast(), self.text_scale_percent());
        if self.native_theme_applied != Some(theme_key) {
            ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if dark_mode {
                egui::SystemTheme::Dark
            } else {
                egui::SystemTheme::Light
            }));
            theme::apply_theme(ctx, theme_key.0, theme_key.1, theme_key.2);
            self.native_theme_applied = Some(theme_key);
        }
        self.update_wallet_lock_state(ctx);
        self.drain_status_updates();
        self.poll_send_job();
        self.poll_psat_job();
        self.poll_mining_job();
        self.poll_mining_retry();
        self.poll_wallet_preparation_job();
        self.poll_authorization();
        self.poll_encrypted_backup_job();
        self.poll_offline_address_export_job();
        self.refresh_wallet_cache_if_needed();
        self.sync_client_feedback();
        let repaint_after = if self.wallet_preparation_job.is_some()
            || self.wallet_readiness_gate_active
            || self.encrypted_backup_job.is_some()
            || self.offline_address_export_job.is_some()
        {
            Duration::from_millis(50)
        } else if self.mining_job.is_some()
            || self.mining_retry_after.is_some()
            || self.send_job.is_some()
        {
            Duration::from_millis(150)
        } else if self.show_debug_window {
            Duration::from_millis(250)
        } else if self.wallet_cache_dirty || self.active_tab == NavTab::Overview {
            Duration::from_millis(400)
        } else {
            Duration::from_millis(750)
        };
        ctx.request_repaint_after(repaint_after);

        if (self.wallet.is_some() || self.wallet_locked) && !self.wallet_readiness_gate_active {
            shell::render_main_shell(self, ctx);
        } else if self.wallet_readiness_blocks_main_ui() {
            startup::render_wallet_preparation_screen(self, ctx);
        } else {
            startup::render_startup_screen(self, ctx);
        }
        if self.wallet_preparation_job.is_none() && !self.authorization_pending() {
            shell::render_wallet_unlock_window(self, ctx);
            shell::render_wallet_delete_window(self, ctx);
            shell::render_encrypted_backup_window(self, ctx);
            shell::render_client_notice(self, ctx);
            shell::render_keyboard_shortcuts_window(self, ctx);
            self.render_wallet_encryption_notice(ctx);
        }
        self.render_wallet_preparation_overlay(ctx);
        authorization::render(self, ctx);
    }
}

impl DesktopApp {
    fn handle_global_shortcuts(&mut self, ctx: &egui::Context) {
        if self.wallet_preparation_job.is_some() || self.authorization_pending() {
            return;
        }
        let command = egui::Modifiers::COMMAND;
        let command_shift = egui::Modifiers {
            command: true,
            shift: true,
            ..Default::default()
        };
        let consumed = |ctx: &egui::Context, modifiers, key| {
            ctx.input_mut(|input| {
                input.consume_shortcut(&egui::KeyboardShortcut::new(modifiers, key))
            })
        };

        if consumed(ctx, command, egui::Key::Num1) {
            self.active_tab = NavTab::Overview;
        } else if consumed(ctx, command, egui::Key::Num2) {
            self.active_tab = NavTab::Send;
        } else if consumed(ctx, command, egui::Key::Num3) {
            self.active_tab = NavTab::Receive;
        } else if consumed(ctx, command, egui::Key::Num4) {
            self.active_tab = NavTab::Transactions;
        } else if consumed(ctx, command, egui::Key::Comma) {
            self.active_tab = NavTab::Settings;
        } else if consumed(ctx, command_shift, egui::Key::C) {
            self.open_debug_window(DebugWindowTab::Console);
        } else if consumed(ctx, command_shift, egui::Key::L) {
            if self.wallet_is_locked() {
                self.open_active_wallet_unlock_dialog();
            } else if self.wallet_path.is_some() {
                self.lock_active_wallet("Wallet locked");
            }
        } else if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::F1)) {
            self.show_keyboard_shortcuts_dialog = true;
        }
    }

    fn sync_client_feedback(&mut self) {
        if self.client_notice.as_ref().is_some_and(|notice| {
            notice.kind == ClientNoticeKind::Success
                && notice.created_at.elapsed() >= CLIENT_NOTICE_DURATION
        }) {
            self.client_notice = None;
        }

        let current_error = self.last_error.clone();
        if current_error != self.last_reported_error {
            if let Some(message) = current_error.as_deref() {
                let code = client_error_code(message);
                let event = client_activity_event(message);
                let _ = atho_node::dev::append_log(
                    "client",
                    &format!("level=error code={code} event={event}"),
                );
                self.client_notice = Some(ClientNotice {
                    kind: ClientNoticeKind::Error,
                    title: String::from("Action could not be completed"),
                    message: friendly_client_error(message),
                    details: Some(message.to_string()),
                    code: Some(code),
                    reveal_path: None,
                    created_at: Instant::now(),
                });
            }
            self.last_reported_error = current_error;
        }

        if self.send_status != self.last_reported_status {
            if let Some(title) = client_success_title(&self.send_status) {
                let event = client_activity_event(&self.send_status);
                let _ =
                    atho_node::dev::append_log("client", &format!("level=success event={event}"));
                if self.client_notice.is_none() {
                    self.client_notice = Some(ClientNotice {
                        kind: ClientNoticeKind::Success,
                        title: title.to_string(),
                        message: self.send_status.clone(),
                        details: None,
                        code: None,
                        reveal_path: None,
                        created_at: Instant::now(),
                    });
                }
            }
            self.last_reported_status = self.send_status.clone();
        }
    }

    fn show_client_success(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        reveal_path: Option<PathBuf>,
    ) {
        self.last_error = None;
        self.last_reported_status = self.send_status.clone();
        let message = message.into();
        let _ = atho_node::dev::append_log(
            "client",
            &format!("level=success event={}", client_activity_event(&message)),
        );
        self.client_notice = Some(ClientNotice {
            kind: ClientNoticeKind::Success,
            title: title.into(),
            message,
            details: None,
            code: None,
            reveal_path,
            created_at: Instant::now(),
        });
    }

    pub(crate) fn dismiss_client_notice(&mut self) {
        self.client_notice = None;
    }

    pub(crate) fn reveal_client_notice_path(&mut self) {
        let Some(path) = self
            .client_notice
            .as_ref()
            .and_then(|notice| notice.reveal_path.clone())
        else {
            return;
        };
        let directory = path.parent().unwrap_or(path.as_path());
        if let Err(err) = open_directory(directory) {
            self.last_error = Some(err);
        }
    }

    fn drain_status_updates(&mut self) {
        while let Some(status) = self.status_monitor.try_recv_latest() {
            self.apply_connection_status(status);
        }
    }
}

fn debug_console_executable_line(line: &str) -> String {
    let trimmed = line.trim();
    if looks_like_atho_error_code(trimmed) {
        format!("geterrorcodes {}", trimmed.to_ascii_uppercase())
    } else {
        trimmed.to_string()
    }
}

fn looks_like_atho_error_code(value: &str) -> bool {
    let parts = value.split('-').collect::<Vec<_>>();
    parts.len() == 3
        && parts[0].eq_ignore_ascii_case("ATHO")
        && !parts[1].is_empty()
        && parts[1].bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_lowercase() || byte.is_ascii_digit()
        })
        && parts[2].len() == 3
        && parts[2].bytes().all(|byte| byte.is_ascii_digit())
}

fn client_error_code(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("passphrase") || lower.contains("decrypt") {
        "ATHO-UI-401"
    } else if lower.contains("backup") || lower.contains("destination") || lower.contains("export")
    {
        "ATHO-UI-410"
    } else if lower.contains("wallet") || lower.contains("mnemonic") {
        "ATHO-UI-420"
    } else if lower.contains("transaction") || lower.contains("send") || lower.contains("fee") {
        "ATHO-UI-430"
    } else if lower.contains("node") || lower.contains("connect") || lower.contains("sync") {
        "ATHO-UI-440"
    } else {
        "ATHO-UI-500"
    }
}

fn friendly_client_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("password rejected")
        || lower.contains("invalid password")
        || lower.contains("authentication failed")
        || lower.contains("decrypt")
    {
        String::from("The wallet password is incorrect, or the selected wallet file is damaged.")
    } else {
        message.to_string()
    }
}

fn client_activity_event(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("passphrase") || lower.contains("decrypt") {
        "wallet_authentication"
    } else if lower.contains("backup") || lower.contains("export") {
        "wallet_backup"
    } else if lower.contains("wallet") && lower.contains("load") {
        "wallet_load"
    } else if lower.contains("wallet") && lower.contains("lock") {
        "wallet_lock"
    } else if lower.contains("wallet") {
        "wallet_operation"
    } else if lower.contains("transaction") || lower.contains("submission") {
        "transaction_operation"
    } else if lower.contains("receive") || lower.contains("address generated") {
        "receive_operation"
    } else if lower.contains("node") || lower.contains("sync") {
        "node_operation"
    } else {
        "client_operation"
    }
}

fn client_success_title(status: &str) -> Option<&'static str> {
    let lower = status.to_ascii_lowercase();
    if lower.contains("backup saved") || lower.contains("backup verified") {
        Some("Backup complete")
    } else if lower.contains("wallet loaded") {
        Some("Wallet ready")
    } else if lower.contains("wallet locked") {
        Some("Wallet locked")
    } else if lower.contains("wallet unlocked") {
        Some("Wallet unlocked")
    } else if lower.contains("passphrase updated") {
        Some("Password updated")
    } else if lower.contains("exported") {
        Some("Export complete")
    } else if lower.contains("address generated") {
        Some("Address ready")
    } else if lower.contains("transaction submitted") || lower.contains("transactions submitted") {
        Some("Transaction sent")
    } else if lower.contains("wallet name saved") || lower.contains("settings updated") {
        Some("Changes saved")
    } else {
        None
    }
}

fn build_offline_receive_address_document(
    network: Network,
    wallet_id: &str,
    first_index: u32,
    last_index: u32,
    addresses: &[WalletAddress],
) -> String {
    let address_payload = addresses
        .iter()
        .map(|address| address.address.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let checksum = hex::encode(sha3_256(address_payload.as_bytes()));
    let mut output = String::with_capacity(addresses.len().saturating_mul(180).max(1024));
    output.push_str("ATHO PUBLIC RECEIVE ADDRESS LIST\n");
    output.push_str("================================\n");
    output.push_str("PUBLIC DATA ONLY - THIS FILE CONTAINS NO PRIVATE KEYS OR RECOVERY PHRASE\n");
    output.push_str(
        "Each address below has been reserved by the wallet and may be given to one payer.\n\n",
    );
    output.push_str(&format!("Network: {}\n", network.id()));
    output.push_str(&format!(
        "Wallet ID: {}\n",
        &wallet_id[..16.min(wallet_id.len())]
    ));
    output.push_str(&format!("Address count: {}\n", addresses.len()));
    output.push_str(&format!(
        "Reserved range: R{first_index:04} through R{last_index:04}\n\n"
    ));
    for (position, address) in addresses.iter().enumerate() {
        let number = position + 1;
        output.push_str(&format!(
            "[ START ADDRESS {number:04} | R{:04} ]\n",
            address.path.index
        ));
        output.push_str(&address.address);
        output.push('\n');
        output.push_str(&format!(
            "Address check: {}\n",
            address_typo_check(&address.address).expect("wallet generated a valid address")
        ));
        output.push_str(&format!(
            "[ END ADDRESS {number:04} | R{:04} ]\n\n",
            address.path.index
        ));
    }
    output.push_str("================================\n");
    output.push_str(&format!("Address-list SHA3-256: {checksum}\n"));
    output.push_str("END OF ATHO PUBLIC RECEIVE ADDRESS LIST\n");
    output
}

fn write_locked_public_address_list(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o000);
    }
    let mut file = options.open(path).map_err(|err| err.to_string())?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err.to_string());
    }
    Ok(())
}

fn lock_public_address_list(path: &Path) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|err| err.to_string())?
        .permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o400);
    }
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).map_err(|err| err.to_string())
}

fn default_wallet_path(network: Network) -> PathBuf {
    wallet_slot_path(network, 1)
}

pub(crate) fn suggested_wallet_path(network: Network) -> PathBuf {
    next_available_wallet_path(network)
}

pub(crate) fn default_wallet_name(network: Network) -> String {
    next_available_wallet_name(network)
}

fn qt_wallet_root() -> PathBuf {
    #[cfg(test)]
    {
        std::env::var_os(atho_storage::path::ATHO_WALLET_DIR_ENV)
            .map(PathBuf::from)
            .unwrap_or_else(|| atho_storage::path::sandbox_root().join("wallet"))
    }

    #[cfg(not(test))]
    {
        atho_storage::path::wallet_root()
    }
}

fn wallet_storage_root(network: Network) -> PathBuf {
    qt_wallet_root().join(network.id())
}

fn wallet_registry_path(network: Network) -> PathBuf {
    wallet_storage_root(network).join("wallet-registry.json")
}

fn wallet_registry_backup_path(network: Network) -> PathBuf {
    wallet_storage_root(network).join("wallet-registry.json.recovery")
}

fn wallet_slot_name(index: usize) -> String {
    if index <= 1 {
        String::from("wallet")
    } else {
        format!("wallet{index}")
    }
}

fn wallet_slot_display_name(index: usize) -> String {
    format!("Wallet {index}")
}

fn address_kind_order(kind: AddressKind) -> u8 {
    match kind {
        AddressKind::Receive => 0,
        AddressKind::Change => 1,
    }
}

fn wallet_slot_path(network: Network, index: usize) -> PathBuf {
    wallet_storage_root(network)
        .join(wallet_slot_name(index))
        .join(Wallet::datafile_name())
}

fn next_available_wallet_slot(network: Network) -> usize {
    for index in 1..10_000 {
        if !wallet_datafile_available(&wallet_slot_path(network, index)) {
            return index;
        }
    }
    10_000
}

fn next_available_wallet_path(network: Network) -> PathBuf {
    wallet_slot_path(network, next_available_wallet_slot(network))
}

fn next_available_wallet_name(network: Network) -> String {
    wallet_slot_display_name(next_available_wallet_slot(network))
}

fn normalize_wallet_path_input(wallet_path: &str) -> PathBuf {
    let path = PathBuf::from(wallet_path.trim());
    if path
        .file_name()
        .is_some_and(|name| name == Wallet::datafile_name())
        || path.extension().is_some()
    {
        path
    } else {
        path.join(Wallet::datafile_name())
    }
}

fn infer_wallet_name_from_path(wallet_path: &str) -> String {
    let path = normalize_wallet_path_input(wallet_path);
    let candidate = path
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| String::from("Wallet"));

    let normalized = candidate.replace(['-', '_'], " ");
    let mut words = Vec::new();
    for part in normalized.split_whitespace() {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            let first_upper = first.to_uppercase().collect::<String>();
            words.push(format!("{first_upper}{}", chars.as_str()));
        }
    }
    if words.is_empty() {
        String::from("Wallet")
    } else {
        words.join(" ")
    }
}

fn wallet_registry_entry_id(wallet_path: &str, created_at_unix: u64) -> String {
    let mut preimage = Vec::with_capacity(wallet_path.len() + core::mem::size_of::<u64>());
    preimage.extend_from_slice(wallet_path.as_bytes());
    preimage.extend_from_slice(&created_at_unix.to_be_bytes());
    hex::encode(sha3_256(&preimage))
}

fn load_wallet_registry(network: Network) -> WalletRegistry {
    let primary = load_wallet_registry_file(&wallet_registry_path(network));
    let recovered_from_backup = primary.is_none();
    let mut registry = primary
        .or_else(|| load_wallet_registry_file(&wallet_registry_backup_path(network)))
        .unwrap_or_default();
    let original_registry = registry.clone();

    let mut seen_paths = HashSet::new();
    registry
        .entries
        .retain(|entry| seen_paths.insert(normalize_wallet_path_input(&entry.wallet_path)));
    for wallet_path in discover_managed_wallet_paths(network) {
        let normalized = normalize_wallet_path_input(wallet_path.to_string_lossy().as_ref());
        if !seen_paths.insert(normalized.clone()) {
            continue;
        }
        let Ok(metadata) = Wallet::inspect_datafile(&normalized) else {
            continue;
        };
        if metadata.network != network {
            continue;
        }
        let recorded_at = wallet_file_modified_unix(&normalized).unwrap_or_default();
        let path_label = normalized.to_string_lossy().into_owned();
        registry.entries.push(WalletRegistryEntry {
            wallet_id: wallet_registry_entry_id(&path_label, 0),
            wallet_name: infer_wallet_name_from_path(&path_label),
            wallet_path: path_label,
            network: network.id().to_string(),
            created_at_unix: recorded_at,
            updated_at_unix: recorded_at,
            last_opened_at_unix: None,
            word_count: 0,
            wallet_fingerprint: None,
        });
    }
    if recovered_from_backup || registry != original_registry {
        let _ = persist_wallet_registry(network, &registry);
    }
    registry
}

fn persist_wallet_registry(network: Network, registry: &WalletRegistry) -> Result<(), String> {
    let path = wallet_registry_path(network);
    let bytes = serde_json::to_vec_pretty(registry).map_err(|err| err.to_string())?;
    atomic_write_client_file(&wallet_registry_backup_path(network), &bytes)?;
    atomic_write_client_file(&path, &bytes)
}

fn load_wallet_registry_file(path: &Path) -> Option<WalletRegistry> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn discover_managed_wallet_paths(network: Network) -> Vec<PathBuf> {
    let root = wallet_storage_root(network);
    let mut paths = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten().take(10_000) {
            let path = entry.path();
            let candidate = if path.is_dir() {
                path.join(Wallet::datafile_name())
            } else {
                path
            };
            if candidate
                .file_name()
                .is_some_and(|name| name == Wallet::datafile_name())
                && wallet_datafile_available(&candidate)
            {
                paths.push(candidate);
            }
        }
    }
    let legacy = legacy_default_wallet_path(network);
    if wallet_datafile_available(&legacy) {
        paths.push(legacy);
    }
    paths.sort();
    paths.dedup();
    paths
}

fn wallet_file_modified_unix(path: &Path) -> Option<u64> {
    let metadata = fs::metadata(path)
        .or_else(|_| fs::metadata(wallet_recovery_path(path)))
        .ok()?;
    metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

fn wallet_datafile_available(path: &Path) -> bool {
    path.is_file() || wallet_recovery_path(path).is_file()
}

fn verify_encrypted_wallet_file(
    path: &Path,
    password: &str,
) -> Result<Wallet, WalletDatafileError> {
    #[cfg(test)]
    {
        Wallet::load_from_datafile_with_iterations(path, password, TEST_WALLET_DATAFILE_ITERATIONS)
    }
    #[cfg(not(test))]
    {
        Wallet::verify_encrypted_datafile(path, password)
    }
}

fn remove_file_if_present(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove {}: {err}", path.display())),
    }
}

fn remove_empty_managed_wallet_directory(network: Network, wallet_path: &Path) {
    let Some(parent) = wallet_path.parent() else {
        return;
    };
    if parent.parent() == Some(wallet_storage_root(network).as_path()) {
        let _ = fs::remove_dir(parent);
    }
}

fn atomic_write_client_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("atho-client-data");
    let mut random = [0u8; 8];
    getrandom(&mut random).map_err(|err| err.to_string())?;
    let temporary = path.with_file_name(format!(".{file_name}.{}.tmp", hex::encode(random)));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|err| err.to_string())?;
        file.write_all(bytes).map_err(|err| err.to_string())?;
        file.sync_all().map_err(|err| err.to_string())?;
        fs::rename(&temporary, path).map_err(|err| err.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|err| err.to_string())?;
        }
        if let Some(parent) = path.parent() {
            if let Ok(directory) = File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn legacy_wallet_root() -> PathBuf {
    atho_storage::path::sandbox_root().join("wallet")
}

fn legacy_default_wallet_path(network: Network) -> PathBuf {
    legacy_wallet_root()
        .join(network.id())
        .join(Wallet::datafile_name())
}

fn startup_wallet_metadata_path(network: Network) -> PathBuf {
    wallet_storage_root(network).join("last-wallet.json")
}

fn client_display_preferences_path(network: Network) -> PathBuf {
    qt_wallet_root()
        .join(network.id())
        .join("client-display.json")
}

fn network_traffic_journal_path(network: Network) -> PathBuf {
    wallet_storage_root(network).join("network-traffic.jsonl")
}

fn load_network_traffic_samples(network: Network) -> Vec<NetworkTrafficSample> {
    let path = network_traffic_journal_path(network);
    let Ok(mut file) = File::open(&path) else {
        return Vec::new();
    };
    let file_len = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
    let reading_tail = file_len > NETWORK_TRAFFIC_JOURNAL_MAX_BYTES;
    if reading_tail
        && file
            .seek(SeekFrom::Start(
                file_len.saturating_sub(NETWORK_TRAFFIC_JOURNAL_MAX_BYTES),
            ))
            .is_err()
    {
        return Vec::new();
    }

    let mut reader = BufReader::new(file);
    if reading_tail {
        let mut partial_line = Vec::new();
        let _ = reader.read_until(b'\n', &mut partial_line);
    }

    let now = current_unix_seconds();
    let cutoff = now.saturating_sub(NETWORK_TRAFFIC_RETENTION_SECS);
    let future_limit = now.saturating_add(5 * 60);
    let mut needs_compaction = reading_tail;
    let mut samples = Vec::new();
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        let Ok(read) = reader.read_until(b'\n', &mut line) else {
            break;
        };
        if read == 0 {
            break;
        }
        if line.len() > 4 * 1024 {
            needs_compaction = true;
            continue;
        }
        let Ok(sample) = serde_json::from_slice::<NetworkTrafficSample>(&line) else {
            needs_compaction = true;
            continue;
        };
        if sample.timestamp_unix < cutoff
            || sample.timestamp_unix > future_limit
            || !sample.bytes_sent_per_second.is_finite()
            || !sample.bytes_received_per_second.is_finite()
            || sample.bytes_sent_per_second < 0.0
            || sample.bytes_received_per_second < 0.0
        {
            needs_compaction = true;
            continue;
        }
        samples.push(sample);
    }
    samples.sort_by_key(|sample| sample.timestamp_unix);
    let before_trim = samples.len();
    trim_network_traffic_samples(&mut samples, now);
    if needs_compaction || samples.len() != before_trim {
        let _ = compact_network_traffic_journal(network, &samples);
    }
    samples
}

fn trim_network_traffic_samples(samples: &mut Vec<NetworkTrafficSample>, now: u64) {
    let retention_cutoff = now.saturating_sub(NETWORK_TRAFFIC_RETENTION_SECS);
    let stale_count = samples.partition_point(|sample| sample.timestamp_unix < retention_cutoff);
    if stale_count > 0 {
        samples.drain(0..stale_count);
    }
    if samples.len() > NETWORK_TRAFFIC_MAX_SAMPLES {
        let drop_count = samples.len() - NETWORK_TRAFFIC_MAX_SAMPLES;
        samples.drain(0..drop_count);
    }
}

fn append_network_traffic_sample(
    network: Network,
    sample: &NetworkTrafficSample,
) -> Result<(), String> {
    let path = network_traffic_journal_path(network);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|err| err.to_string())?;
    let mut bytes = serde_json::to_vec(sample).map_err(|err| err.to_string())?;
    bytes.push(b'\n');
    file.write_all(&bytes).map_err(|err| err.to_string())?;
    file.flush().map_err(|err| err.to_string())
}

fn compact_network_traffic_journal(
    network: Network,
    samples: &[NetworkTrafficSample],
) -> Result<(), String> {
    let mut bytes = Vec::with_capacity(samples.len().saturating_mul(160));
    for sample in samples {
        serde_json::to_writer(&mut bytes, sample).map_err(|err| err.to_string())?;
        bytes.push(b'\n');
    }
    atomic_write_client_file(&network_traffic_journal_path(network), &bytes)
}

fn recipient_address_book_path(network: Network) -> PathBuf {
    qt_wallet_root()
        .join(network.id())
        .join("recipient-address-book.json")
}

fn coin_control_metadata_path(network: Network) -> PathBuf {
    qt_wallet_root()
        .join(network.id())
        .join("coin-control.json")
}

fn load_client_display_preferences(network: Network) -> ClientDisplayPreferences {
    let path = client_display_preferences_path(network);
    let Ok(bytes) = fs::read(path) else {
        return ClientDisplayPreferences::default();
    };
    serde_json::from_slice::<ClientDisplayPreferences>(&bytes).unwrap_or_default()
}

fn background_miner_state_path(network: Network, rpc_address: &str) -> PathBuf {
    let endpoint = rpc_address
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    atho_storage::path::sandbox_root().join("run").join(format!(
        "atho-background-miner-{}-{endpoint}.json",
        network.cli_arg()
    ))
}

fn active_background_miner_state(
    network: Network,
    rpc_address: &str,
) -> Option<BackgroundMinerState> {
    let state_path = background_miner_state_path(network, rpc_address);
    let bytes = fs::read(&state_path).ok()?;
    let state = serde_json::from_slice::<BackgroundMinerState>(&bytes).ok()?;
    if state.network != network.id()
        || state.rpc_address != rpc_address
        || !background_process_matches(&state)
    {
        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(&state.stop_file);
        return None;
    }
    Some(state)
}

fn spawn_background_miner(
    network: Network,
    rpc_address: &str,
    cores: u32,
    backend: MiningBackendKind,
    reward_addresses: &[String],
) -> Result<BackgroundMinerState, String> {
    if let Some(state) = active_background_miner_state(network, rpc_address) {
        return Ok(state);
    }

    let state_path = background_miner_state_path(network, rpc_address);
    let parent = state_path
        .parent()
        .ok_or_else(|| String::from("background miner state path has no parent"))?;
    fs::create_dir_all(parent).map_err(|err| err.to_string())?;

    let mut entropy = [0u8; 16];
    getrandom(&mut entropy).map_err(|_| String::from("failed to gather miner control entropy"))?;
    let stop_file = parent.join(format!(
        "atho-background-miner-{}.stop",
        hex::encode(entropy)
    ));
    let _ = fs::remove_file(&stop_file);

    let reward_addresses = reward_addresses
        .iter()
        .map(|address| address.trim())
        .filter(|address| !address.is_empty())
        .collect::<Vec<_>>();
    if reward_addresses.is_empty() {
        return Err(String::from(
            "active loop mining has no configured reward address",
        ));
    }

    let mut command = background_miner_command();
    command
        .arg("--network")
        .arg(network.cli_arg())
        .arg("--rpc-addr")
        .arg(rpc_address)
        .arg("--data-dir")
        .arg(atho_storage::path::sandbox_root())
        .arg("--cores")
        .arg(cores.max(1).to_string())
        .arg("--backend")
        .arg(backend.label())
        .arg(if reward_addresses.len() == 1 {
            "--reward-address"
        } else {
            "--reward-addresses"
        })
        .arg(reward_addresses.join(","))
        .arg("--retry-delay")
        .arg("2")
        .arg("--stop-file")
        .arg(&stop_file)
        .arg("--loop")
        .stdin(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let log_path = atho_node::dev::logs_dir().join(format!(
        "atho-mine-{}-background-stdio.log",
        network.cli_arg()
    ));
    let _ = atho_node::dev::ensure_layout();
    let stdout = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|err| format!("failed to open miner log {}: {err}", log_path.display()))?;
    let stderr = stdout
        .try_clone()
        .map_err(|err| format!("failed to clone miner log {}: {err}", log_path.display()))?;
    command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start background miner: {err}"))?;
    let state = BackgroundMinerState {
        pid: child.id(),
        network: network.id().to_string(),
        rpc_address: rpc_address.to_string(),
        stop_file: stop_file.to_string_lossy().into_owned(),
        cores: cores.max(1),
        backend: backend.label().to_string(),
        reward_address: reward_addresses[0].to_string(),
        started_at_unix: current_unix_seconds(),
    };
    if let Err(err) = persist_background_miner_state(&state_path, &state) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    drop(child);
    Ok(state)
}

fn persist_background_miner_state(path: &Path, state: &BackgroundMinerState) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|err| err.to_string())?;
    fs::write(path, bytes).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn stop_background_miner_process(network: Network, rpc_address: &str) -> Result<bool, String> {
    let Some(state) = active_background_miner_state(network, rpc_address) else {
        return Ok(false);
    };
    create_background_miner_stop_file(Path::new(&state.stop_file))?;

    for _ in 0..100 {
        if !background_process_alive(state.pid) {
            cleanup_background_miner_state(network, rpc_address, &state);
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(50));
    }

    if !background_process_matches(&state) {
        return Err(format!(
            "refusing to force-stop pid {} because it no longer matches the managed miner command",
            state.pid
        ));
    }
    terminate_background_miner_process(state.pid, false)?;
    for _ in 0..30 {
        if !background_process_alive(state.pid) {
            cleanup_background_miner_state(network, rpc_address, &state);
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !background_process_matches(&state) {
        return Err(format!(
            "refusing to force-kill pid {} because it no longer matches the managed miner command",
            state.pid
        ));
    }
    terminate_background_miner_process(state.pid, true)?;
    for _ in 0..30 {
        if !background_process_alive(state.pid) {
            cleanup_background_miner_state(network, rpc_address, &state);
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("background miner pid {} did not stop", state.pid))
}

fn create_background_miner_stop_file(path: &Path) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(format!(
            "failed to create miner stop file {}: {err}",
            path.display()
        )),
    }
}

fn cleanup_background_miner_state(
    network: Network,
    rpc_address: &str,
    state: &BackgroundMinerState,
) {
    let _ = fs::remove_file(background_miner_state_path(network, rpc_address));
    let _ = fs::remove_file(&state.stop_file);
}

fn background_process_matches(state: &BackgroundMinerState) -> bool {
    if !background_process_alive(state.pid) {
        return false;
    }
    #[cfg(unix)]
    {
        let output = Command::new("ps")
            .args(["-ww", "-p", &state.pid.to_string(), "-o", "args="])
            .output();
        output
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .is_some_and(|command| {
                command.contains("atho-mine") && command.contains(&state.stop_file)
            })
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn background_process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .map(|state| !state.is_empty() && !state.starts_with('Z'))
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .map(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains(&pid.to_string())
            })
            .unwrap_or(false)
    }
}

fn terminate_background_miner_process(pid: u32, force: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        let signal = if force { "-KILL" } else { "-TERM" };
        let process_group = format!("-{pid}");
        let status = Command::new("kill")
            .args([signal, "--", &process_group])
            .status()
            .map_err(|err| format!("failed to signal background miner pid {pid}: {err}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "failed to signal background miner pid {pid} with {signal}"
            ))
        }
    }
    #[cfg(windows)]
    {
        let mut command = Command::new("taskkill");
        command.args(["/PID", &pid.to_string(), "/T"]);
        if force {
            command.arg("/F");
        }
        let status = command
            .status()
            .map_err(|err| format!("failed to stop background miner pid {pid}: {err}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("failed to stop background miner pid {pid}"))
        }
    }
}

fn background_miner_command() -> Command {
    if let Some(binary) = background_miner_binary_path() {
        return Command::new(binary);
    }
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .join("Cargo.toml");
    let mut command = Command::new("cargo");
    command
        .arg("run")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("-p")
        .arg("atho-node")
        .arg("--bin")
        .arg("atho-mine")
        .arg("--");
    command
}

fn pool_gateway_command() -> Command {
    if let Some(binary) = pool_gateway_binary_path() {
        return Command::new(binary);
    }
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .join("Cargo.toml");
    let mut command = Command::new("cargo");
    command
        .arg("run")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("-p")
        .arg("atho-node")
        .arg("--bin")
        .arg("atho-pool")
        .arg("--");
    command
}

fn pool_gateway_binary_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ATHO_POOL_BIN") {
        return Some(PathBuf::from(path));
    }
    #[cfg(test)]
    return None;
    #[cfg(not(test))]
    {
        let exe = std::env::current_exe().ok()?;
        let name = if cfg!(windows) {
            "atho-pool.exe"
        } else {
            "atho-pool"
        };
        let mut candidates = Vec::new();
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join(name));
            if parent.ends_with("deps") {
                candidates.push(parent.parent()?.join(name));
            }
        }
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().and_then(Path::parent)?;
        candidates.push(workspace_root.join("target").join("release").join(name));
        candidates.push(workspace_root.join("target").join("debug").join(name));
        candidates.into_iter().find(|candidate| candidate.is_file())
    }
}

fn background_miner_binary_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ATHO_MINER_BIN") {
        return Some(PathBuf::from(path));
    }
    // Tests should not execute an unrelated stale target artifact after an RPC
    // schema change. The Cargo fallback rebuilds the miner from this tree.
    #[cfg(test)]
    return None;
    #[cfg(not(test))]
    {
        let exe = std::env::current_exe().ok()?;
        let name = if cfg!(windows) {
            "atho-mine.exe"
        } else {
            "atho-mine"
        };
        let mut candidates = Vec::new();
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join(name));
            if parent.ends_with("deps") {
                if let Some(target_profile) = parent.parent() {
                    candidates.push(target_profile.join(name));
                }
            }
        }
        if let Some(contents) = exe
            .ancestors()
            .find(|candidate| candidate.file_name().is_some_and(|name| name == "Contents"))
        {
            candidates.push(contents.join("MacOS").join(name));
            candidates.push(contents.join("Resources").join(name));
        }
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)?;
        candidates.push(workspace_root.join("target").join("release").join(name));
        candidates.push(workspace_root.join("target").join("debug").join(name));
        candidates.into_iter().find(|candidate| candidate.is_file())
    }
}

fn load_recipient_address_book(network: Network) -> Vec<RecipientAddressEntry> {
    let path = recipient_address_book_path(network);
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<RecipientAddressEntry>>(&bytes).unwrap_or_default()
}

fn load_coin_control_metadata(network: Network) -> HashMap<String, CoinControlMetadata> {
    let path = coin_control_metadata_path(network);
    let Ok(bytes) = fs::read(path) else {
        return HashMap::new();
    };
    serde_json::from_slice::<HashMap<String, CoinControlMetadata>>(&bytes).unwrap_or_default()
}

fn recipient_address_entry_id(address: &str, created_at_unix: u64) -> String {
    let mut preimage = Vec::with_capacity(address.len() + core::mem::size_of::<u64>());
    preimage.extend_from_slice(address.as_bytes());
    preimage.extend_from_slice(&created_at_unix.to_be_bytes());
    hex::encode(sha3_256(&preimage))
}

fn recipient_address_identity(address: &str) -> Option<(Vec<u8>, Network)> {
    decode_payment_address_auto(address.trim())
        .ok()
        .map(|decoded| (decoded.locking_script, decoded.network))
}

fn legacy_startup_wallet_metadata_path(network: Network) -> PathBuf {
    legacy_wallet_root()
        .join(network.id())
        .join("last-wallet.json")
}

fn startup_wallet_path_from_metadata(metadata_path: &Path) -> Option<PathBuf> {
    if let Ok(bytes) = fs::read(metadata_path) {
        if let Ok(metadata) = serde_json::from_slice::<WalletStartupMetadata>(&bytes) {
            let candidate = PathBuf::from(metadata.wallet_path);
            if wallet_datafile_available(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn startup_wallet_path(network: Network) -> Option<PathBuf> {
    let metadata_path = startup_wallet_metadata_path(network);
    if let Some(candidate) = startup_wallet_path_from_metadata(&metadata_path) {
        return Some(candidate);
    }

    let legacy_metadata_path = legacy_startup_wallet_metadata_path(network);
    if legacy_metadata_path != metadata_path {
        if let Some(candidate) = startup_wallet_path_from_metadata(&legacy_metadata_path) {
            return Some(candidate);
        }
    }

    let registry = load_wallet_registry(network);
    if let Some(last_id) = registry.last_opened_wallet_id.as_deref() {
        if let Some(entry) = registry
            .entries
            .iter()
            .find(|entry| entry.wallet_id == last_id)
            .filter(|entry| wallet_datafile_available(Path::new(&entry.wallet_path)))
        {
            return Some(PathBuf::from(&entry.wallet_path));
        }
    }

    let default = default_wallet_path(network);
    if wallet_datafile_available(&default) {
        return Some(default);
    }

    let legacy_default = legacy_default_wallet_path(network);
    if legacy_default != default && wallet_datafile_available(&legacy_default) {
        return Some(legacy_default);
    }

    None
}

fn clear_startup_wallet_metadata_for_path(
    network: Network,
    deleted_wallet_path: &Path,
) -> Result<(), String> {
    for metadata_path in [
        startup_wallet_metadata_path(network),
        legacy_startup_wallet_metadata_path(network),
    ] {
        let Ok(bytes) = fs::read(&metadata_path) else {
            continue;
        };
        let Ok(metadata) = serde_json::from_slice::<WalletStartupMetadata>(&bytes) else {
            continue;
        };
        if normalize_wallet_path_input(&metadata.wallet_path) == deleted_wallet_path {
            remove_file_if_present(&metadata_path)?;
        }
    }
    Ok(())
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn parse_usize_setting(value: &str, label: &str) -> Result<usize, String> {
    value
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("{label} must be a whole number"))
}

fn parse_u32_setting(value: &str, label: &str) -> Result<u32, String> {
    value
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("{label} must be a whole number"))
}

fn parse_mib_setting(value: &str, label: &str) -> Result<u64, String> {
    let mib = value
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a whole number of MiB"))?;
    Ok(mib.saturating_mul(1024).saturating_mul(1024))
}

fn parse_peer_endpoint_list(
    value: &str,
    default_port: u16,
    limit: usize,
) -> Result<Vec<String>, String> {
    let mut peers = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in value.split(|character: char| character == ',' || character.is_whitespace()) {
        if raw.trim().is_empty() {
            continue;
        }
        let endpoint = normalize_peer_endpoint(raw, default_port)?;
        if seen.insert(endpoint.clone()) {
            peers.push(endpoint);
        }
        if peers.len() > limit {
            return Err(format!("At most {limit} peer endpoints may be configured"));
        }
    }
    Ok(peers)
}

fn normalize_peer_endpoint(value: &str, default_port: u16) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        return Err(String::from("Peer address is empty or too long"));
    }
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        if address.port() == 0 {
            return Err(String::from("Peer port must be between 1 and 65535"));
        }
        return Ok(address.to_string());
    }
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, default_port).to_string());
    }
    if value.starts_with('[') && value.ends_with(']') {
        let ip = value[1..value.len() - 1]
            .parse::<std::net::IpAddr>()
            .map_err(|_| String::from("Invalid bracketed peer IP address"))?;
        return Ok(std::net::SocketAddr::new(ip, default_port).to_string());
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, raw_port)) if !host.contains(':') => {
            let port = raw_port
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| String::from("Peer port must be between 1 and 65535"))?;
            (host, port)
        }
        Some(_) => {
            return Err(String::from(
                "IPv6 peer addresses must use [address]:port notation",
            ));
        }
        None => (value, default_port),
    };
    let host = normalize_dns_host(host)?;
    Ok(format!("{host}:{port}"))
}

fn parse_dns_seed_list(value: &str, limit: usize) -> Result<Vec<String>, String> {
    let mut seeds = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in value.split(|character: char| character == ',' || character.is_whitespace()) {
        if raw.trim().is_empty() {
            continue;
        }
        let host = normalize_dns_host(raw)?;
        if seen.insert(host.clone()) {
            seeds.push(host);
        }
        if seeds.len() > limit {
            return Err(format!("At most {limit} DNS seed hosts may be configured"));
        }
    }
    Ok(seeds)
}

fn normalize_dns_host(value: &str) -> Result<String, String> {
    let host = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err(format!("Invalid DNS host or peer name: {value}"));
    }
    Ok(host)
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn dash_if_empty(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

fn backup_wallet_path(wallet_path: &str) -> String {
    format!(
        "{}.backup",
        normalize_wallet_path_input(wallet_path).to_string_lossy()
    )
}

fn backup_wallet_json_path(wallet_path: &str) -> String {
    format!(
        "{}.recovery.json",
        normalize_wallet_path_input(wallet_path).to_string_lossy()
    )
}

fn backup_wallet_text_path(wallet_path: &str) -> String {
    format!(
        "{}.recovery.txt",
        normalize_wallet_path_input(wallet_path).to_string_lossy()
    )
}

fn backup_wallet_phrase_qr_path(wallet_path: &str) -> String {
    format!(
        "{}.recovery-phrase.qr.png",
        normalize_wallet_path_input(wallet_path).to_string_lossy()
    )
}

pub(crate) fn normalize_export_path(export_path: &str, default_extension: &str) -> PathBuf {
    normalize_path_extension(PathBuf::from(export_path.trim()), default_extension)
}

fn normalize_path_extension(mut path: PathBuf, default_extension: &str) -> PathBuf {
    if path.extension().is_none() && !path.as_os_str().is_empty() {
        path.set_extension(default_extension);
    }
    path
}

pub(crate) fn normalize_png_export_path(export_path: &str) -> PathBuf {
    let mut path = PathBuf::from(export_path.trim());
    let is_png = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("png"))
        .unwrap_or(false);
    if !is_png {
        path.set_extension("png");
    }
    path
}

fn receive_address_qr_path(
    wallet_path: &str,
    current_receive_index: Option<u32>,
    address: &str,
    selected_request: Option<&ReceiveRequestRecord>,
) -> String {
    let suffix = selected_request
        .and_then(|request| {
            (!request.label.trim().is_empty())
                .then(|| sanitize_export_file_component(&request.label))
        })
        .filter(|label| !label.is_empty())
        .map(|label| format!("request-{label}"))
        .or_else(|| current_receive_index.map(|index| format!("receive-r{index:04}")))
        .unwrap_or_else(|| {
            let short = sanitize_export_file_component(&widgets::elide_text(address, 16));
            format!("receive-{short}")
        });
    format!(
        "{}.{suffix}.qr.png",
        normalize_wallet_path_input(wallet_path).to_string_lossy()
    )
}

fn sanitize_export_file_component(input: &str) -> String {
    let sanitized: String = input
        .trim()
        .chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' => ch,
            '-' | '_' => ch,
            _ => '-',
        })
        .collect();
    let collapsed = sanitized
        .split('-')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if collapsed.is_empty() {
        String::from("qr")
    } else {
        collapsed.to_ascii_lowercase()
    }
}

fn write_labeled_qr_png(
    export_path: &str,
    wallet_name: &str,
    subtitle: &str,
    footer: &str,
    payload: &str,
    recovery_phrase: bool,
) -> Result<(), String> {
    let path = normalize_png_export_path(export_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }

    let code = QrCode::encode_text(payload, QrCodeEcc::Medium)
        .map_err(|_| String::from("Unable to encode QR payload"))?;
    let module_count = code.size();
    if module_count <= 0 {
        return Err(String::from("QR payload produced an empty matrix"));
    }

    let quiet_zone = 4;
    let total_modules = (module_count + quiet_zone * 2).max(1) as u32;
    let target_qr_pixels = 520u32;
    let module_size = (target_qr_pixels / total_modules).max(8);
    let qr_pixels = total_modules * module_size;
    let horizontal_margin = 36u32;
    let vertical_margin = 24u32;
    let header_height = 116u32;
    let footer_height = 72u32;
    let width = (qr_pixels + horizontal_margin * 2).max(720);
    let height = header_height + qr_pixels + footer_height + vertical_margin * 2;
    let mut image = RgbaImage::from_pixel(width, height, Rgba([255, 255, 255, 255]));
    let module_color = if recovery_phrase {
        QR_EXPORT_MODULE_RED
    } else {
        QR_EXPORT_MODULE_BLACK
    };
    let header_color = if recovery_phrase {
        QR_EXPORT_HEADER_BG
    } else {
        [255, 255, 255, 255]
    };
    let rule_color = if recovery_phrase {
        QR_EXPORT_RULE_RED
    } else {
        QR_EXPORT_MODULE_BLACK
    };
    let text_color = if recovery_phrase {
        QR_EXPORT_TEXT_DARK
    } else {
        [24, 30, 29, 255]
    };

    fill_rect(&mut image, 0, 0, width, header_height, Rgba(header_color));
    fill_rect(
        &mut image,
        0,
        header_height.saturating_sub(6),
        width,
        6,
        Rgba(rule_color),
    );

    let title = wallet_name.trim();
    let title = if title.is_empty() {
        "Atho Wallet"
    } else {
        title
    };
    let title = widgets::elide_text(title, 34);
    let subtitle = widgets::elide_text(subtitle.trim(), 52);
    let footer = widgets::elide_text(footer.trim(), 52);

    let font = FontArc::try_from_slice(include_bytes!("../assets/fonts/RobotoMono-Bold.ttf"))
        .map_err(|_| String::from("Failed to load QR export font"))?;
    draw_text_mut(
        &mut image,
        Rgba(text_color),
        28,
        20,
        PxScale::from(34.0),
        &font,
        &title,
    );
    draw_text_mut(
        &mut image,
        Rgba(module_color),
        30,
        64,
        PxScale::from(20.0),
        &font,
        &subtitle,
    );
    draw_text_mut(
        &mut image,
        Rgba(text_color),
        30,
        height.saturating_sub(48) as i32,
        PxScale::from(18.0),
        &font,
        &footer,
    );

    let qr_left = ((width - qr_pixels) / 2) as i32;
    let qr_top = (header_height + vertical_margin) as i32;
    fill_rect(
        &mut image,
        qr_left.max(0) as u32,
        qr_top.max(0) as u32,
        qr_pixels,
        qr_pixels,
        Rgba([255, 255, 255, 255]),
    );

    for y in 0..module_count {
        for x in 0..module_count {
            if !code.get_module(x, y) {
                continue;
            }
            let left = qr_left + (x + quiet_zone) * module_size as i32;
            let top = qr_top + (y + quiet_zone) * module_size as i32;
            fill_rect(
                &mut image,
                left.max(0) as u32,
                top.max(0) as u32,
                module_size,
                module_size,
                Rgba(module_color),
            );
        }
    }

    image
        .save(&path)
        .map_err(|err| format!("Failed to save QR image: {err}"))?;
    restrict_sensitive_export_permissions(&path)
}

fn restrict_sensitive_export_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn fill_rect(image: &mut RgbaImage, left: u32, top: u32, width: u32, height: u32, color: Rgba<u8>) {
    let right = left.saturating_add(width).min(image.width());
    let bottom = top.saturating_add(height).min(image.height());
    for y in top..bottom {
        for x in left..right {
            image.put_pixel(x, y, color);
        }
    }
}

fn available_mining_cores() -> u32 {
    u32::try_from(available_mining_threads())
        .unwrap_or(u32::MAX)
        .max(1)
}

fn recommended_mining_cores() -> u32 {
    u32::try_from(recommended_mining_threads())
        .unwrap_or(u32::MAX)
        .max(1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MiningTemplateTip {
    height: u64,
    previous_block_hash: [u8; 48],
}

impl From<&BlockTemplate> for MiningTemplateTip {
    fn from(template: &BlockTemplate) -> Self {
        Self {
            height: template.height,
            previous_block_hash: template.previous_block_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MiningTemplateStaleStatus {
    current_height: u64,
    current_tip_hash: [u8; 48],
    sync_target_height: u64,
    headers_synced: bool,
    safe_to_mine: bool,
}

fn mining_template_stale_status_for_node(
    tip: MiningTemplateTip,
    status: &NodeStatus,
) -> Option<MiningTemplateStaleStatus> {
    let target_ahead = status.sync_best_height > status.block_count;
    let sync_not_mine_safe = !status.headers_synced || !status.network_diagnostics.safe_to_mine;
    if status.block_count.saturating_add(1) != tip.height
        || status.tip_hash != tip.previous_block_hash
        || target_ahead
        || sync_not_mine_safe
    {
        Some(MiningTemplateStaleStatus {
            current_height: status.block_count,
            current_tip_hash: status.tip_hash,
            sync_target_height: status.sync_best_height,
            headers_synced: status.headers_synced,
            safe_to_mine: status.network_diagnostics.safe_to_mine,
        })
    } else {
        None
    }
}

fn mining_template_stale_status(
    connection: &ReadOnlyNodeConnection,
    tip: MiningTemplateTip,
) -> Option<MiningTemplateStaleStatus> {
    match connection.request(RpcRequest::GetNodeStatus) {
        RpcResponse::NodeStatus(status) => mining_template_stale_status_for_node(tip, &status),
        _ => None,
    }
}

fn stale_mining_template_result(
    tip: MiningTemplateTip,
    status: Option<MiningTemplateStaleStatus>,
    solved_block_hash: Option<[u8; 48]>,
) -> MiningJobResult {
    MiningJobResult::StaleTemplate(MiningStaleTemplate {
        height: tip.height,
        previous_block_hash: tip.previous_block_hash,
        current_height: status.map(|status| status.current_height),
        current_tip_hash: status.map(|status| status.current_tip_hash),
        sync_target_height: status.map(|status| status.sync_target_height),
        headers_synced: status.map(|status| status.headers_synced),
        safe_to_mine: status.map(|status| status.safe_to_mine),
        solved_block_hash,
    })
}

fn is_invalid_block_height_error(error: &RpcError) -> bool {
    error.code == atho_errors::BLK_INVALID_HEIGHT.code.as_str()
}

fn mined_block_submit_error_result(
    connection: &ReadOnlyNodeConnection,
    tip: MiningTemplateTip,
    block_hash: [u8; 48],
    error: RpcError,
) -> MiningJobResult {
    if is_invalid_block_height_error(&error) {
        let stale_status = mining_template_stale_status(connection, tip);
        if stale_status.is_some() {
            return stale_mining_template_result(tip, stale_status, Some(block_hash));
        }
    }
    MiningJobResult::Failed(error.to_string())
}

fn mining_error_is_retryable(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("timed out")
        || error.contains("timeout")
        || error.contains("connection refused")
        || error.contains("connection reset")
        || error.contains("broken pipe")
        || error.contains("transport")
        || error.contains("rpc")
        || error.contains("not ready")
        || error.contains("temporar")
        || error.contains("stale")
        || error.contains("sync")
        || error.contains("invalid block height")
        || error.contains("unexpected rpc response")
}

fn spawn_mining_template_watcher(
    connection: ReadOnlyNodeConnection,
    tip: MiningTemplateTip,
    user_stop_requested: Arc<AtomicBool>,
    mining_stop_requested: Arc<AtomicBool>,
    stale_detected: Arc<AtomicBool>,
    watcher_finished: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !watcher_finished.load(Ordering::Acquire) {
            if user_stop_requested.load(Ordering::Acquire) {
                mining_stop_requested.store(true, Ordering::Release);
                return;
            }

            if let Some(status) = mining_template_stale_status(&connection, tip) {
                stale_detected.store(true, Ordering::Release);
                mining_stop_requested.store(true, Ordering::Release);
                let _ = atho_node::dev::append_log(
                    "atho-qt",
                    &format!(
                        "mining template stale height={} prev={} current_height={} sync_target_height={} headers_synced={} safe_to_mine={} current_tip={}",
                        tip.height,
                        hex::encode(tip.previous_block_hash),
                        status.current_height,
                        status.sync_target_height,
                        status.headers_synced,
                        status.safe_to_mine,
                        hex::encode(status.current_tip_hash),
                    ),
                );
                return;
            }

            let sleep_started = Instant::now();
            while sleep_started.elapsed() < MINING_TEMPLATE_WATCH_INTERVAL {
                if watcher_finished.load(Ordering::Acquire) {
                    return;
                }
                if user_stop_requested.load(Ordering::Acquire) {
                    mining_stop_requested.store(true, Ordering::Release);
                    return;
                }
                thread::sleep(MINING_TEMPLATE_WATCH_SLEEP_SLICE);
            }
        }
    })
}

fn mine_via_connection(
    connection: crate::connection::ReadOnlyNodeConnection,
    cores: u32,
    backend: MiningBackendKind,
    reward_script: Option<Vec<u8>>,
    stop_requested: Arc<AtomicBool>,
    mining_stop_requested: Arc<AtomicBool>,
) -> MiningJobResult {
    if stop_requested.load(Ordering::Acquire) || mining_stop_requested.load(Ordering::Acquire) {
        return MiningJobResult::Cancelled;
    }
    if atho_node::dev::trace_logs_enabled() {
        let _ = atho_node::dev::append_log("atho-qt", "requesting block template");
    }
    let template = match connection.request(RpcRequest::GetBlockTemplate) {
        RpcResponse::BlockTemplate(template) => template,
        RpcResponse::Error(err) => return MiningJobResult::Failed(err.to_string()),
        other => return MiningJobResult::Failed(format!("unexpected rpc response: {other:?}")),
    };
    let template_tip = MiningTemplateTip::from(&template);
    let block = if let Some(reward_script) = reward_script.as_deref() {
        rewrite_reward_script(&template.block, reward_script)
    } else {
        template.block.clone()
    };

    let controller = MiningController::new(backend, cores);
    if atho_node::dev::trace_logs_enabled() {
        let _ = atho_node::dev::append_log(
            "atho-qt",
            &format!(
                "solving block height={} cores={} requested_backend={} txs={} reward_bound={}",
                template.height,
                cores,
                controller.backend().label(),
                template.transaction_count,
                reward_script.is_some()
            ),
        );
    }
    let mined_template = BlockTemplate {
        block,
        ..template.clone()
    };
    let stale_detected = Arc::new(AtomicBool::new(false));
    let watcher_finished = Arc::new(AtomicBool::new(false));
    let watcher = spawn_mining_template_watcher(
        connection.clone(),
        template_tip,
        Arc::clone(&stop_requested),
        Arc::clone(&mining_stop_requested),
        Arc::clone(&stale_detected),
        Arc::clone(&watcher_finished),
    );

    let mining_result =
        controller.mine_block_reported(mined_template, Arc::clone(&mining_stop_requested));
    watcher_finished.store(true, Ordering::Release);
    if watcher.join().is_err() {
        let _ = atho_node::dev::append_log("atho-qt", "mining template watcher panicked");
    }

    let report = match mining_result {
        Ok(report) => report,
        Err(atho_node::mining_backend::MiningBackendError::Cancelled) => {
            if stop_requested.load(Ordering::Acquire) {
                return MiningJobResult::Cancelled;
            }
            if stale_detected.load(Ordering::Acquire) {
                return stale_mining_template_result(
                    template_tip,
                    mining_template_stale_status(&connection, template_tip),
                    None,
                );
            }
            return MiningJobResult::Cancelled;
        }
        Err(err) => return MiningJobResult::Failed(err.to_string()),
    };
    if stop_requested.load(Ordering::Acquire) {
        return MiningJobResult::Cancelled;
    }
    let accelerator_label = report
        .accelerator
        .as_ref()
        .and_then(|info| info.runtime_label());
    let block = report.block;
    let block_hash = block.header.block_hash();
    let backend_used = report.backend_used.label().to_string();
    let fallback_reason = report.fallback_reason.clone();
    let stale_status = mining_template_stale_status(&connection, template_tip);
    if stale_status.is_some() || stale_detected.load(Ordering::Acquire) {
        return stale_mining_template_result(template_tip, stale_status, Some(block_hash));
    }
    match connection.request(RpcRequest::SubmitBlock(block)) {
        RpcResponse::BlockSubmitted { accepted: true, .. } => {
            MiningJobResult::Completed(MiningOutcome {
                height: template.height,
                block_hash,
                accepted: true,
                message: format!(
                    "Block {} accepted at height {}",
                    hex::encode(block_hash),
                    template.height
                ),
                backend_used: backend_used.clone(),
                accelerator_label: accelerator_label.clone(),
                fallback_reason: fallback_reason.clone(),
            })
        }
        RpcResponse::BlockSubmitted {
            accepted: false, ..
        } => MiningJobResult::Completed(MiningOutcome {
            height: template.height,
            block_hash,
            accepted: false,
            message: format!("Block {} rejected", hex::encode(block_hash)),
            backend_used,
            accelerator_label,
            fallback_reason,
        }),
        RpcResponse::Error(err) => {
            mined_block_submit_error_result(&connection, template_tip, block_hash, err)
        }
        other => MiningJobResult::Failed(format!("unexpected rpc response: {other:?}")),
    }
}

fn rewrite_reward_script(block: &Block, reward_script: &[u8]) -> Block {
    let mut transactions = block.transactions.clone();
    if let Some(coinbase) = transactions.first_mut() {
        if let Some(output) = coinbase.outputs.first_mut() {
            output.locking_script = reward_script.to_vec();
        }
    }
    let witness_root = atho_core::block::witness_root(&transactions);
    transactions = transactions
        .into_iter()
        .map(|tx| finalize_witness_commit_refs(&tx, witness_root))
        .collect();

    let mut header = block.header.clone();
    header.merkle_root = merkle_root(&transactions);
    header.witness_root = witness_root;
    let mut rebuilt = Block::new(header, transactions);
    rebuilt.fees_total_atoms = block.fees_total_atoms;
    rebuilt.fees_miner_atoms = block.fees_miner_atoms;
    rebuilt
}

fn open_directory(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut command = Command::new("xdg-open");
        command.arg(path);
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = Command::new("open");
        command.arg(path);
        command
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = Command::new("explorer.exe");
        command.arg(path);
        command
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    return Err(String::from(
        "opening the log directory is unsupported on this platform",
    ));

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    command
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("failed to open {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_node_validation_errors_count_as_definite_submit_rejections() {
        assert!(!submission_error_is_definite(&RpcError::internal()));
        assert!(!submission_error_is_definite(&RpcError::invalid_request(
            "local node RPC is not ready yet"
        )));
        assert!(submission_error_is_definite(&RpcError::validation(
            "fee too low"
        )));
    }
    use crate::test_support::acquire_global_test_lock;
    use atho_core::address::slh_locking_script;
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::consensus::pow;
    use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
    use atho_core::constants::{atoms_per_atho_for_network, NORMAL_TX_VALID_AFTER_CONFIRMATIONS};
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use atho_crypto::falcon::{generate_from_seed, sign, FalconKeypair};
    use atho_node::validation::{derive_sig_ref_short, derive_witness_commit_ref};
    use atho_rpc::response::{NetworkPeerDiagnostics, NetworkPeerDirection};
    use atho_storage::path::{ATHO_DATA_DIR_ENV, ATHO_WALLET_DIR_ENV};
    use std::ffi::OsString;
    use std::fs;
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn visible_payment_address_supports_standard_and_slh_sources() {
        let standard_digest = [0x31; 32];
        assert_eq!(
            visible_payment_address(
                Network::Testnet,
                &atho_core::address::falcon_locking_script(&standard_digest)
            ),
            Some(encode_base56_address(Network::Testnet, &standard_digest))
        );

        let slh_commitment = [0x52; 32];
        assert_eq!(
            visible_payment_address(Network::Testnet, &slh_locking_script(&slh_commitment)),
            Some(encode_slh_address(Network::Testnet, &slh_commitment))
        );
        assert_eq!(visible_payment_address(Network::Testnet, &[0x11; 17]), None);
        assert_eq!(
            visible_payment_address(Network::Testnet, &standard_digest),
            None
        );
    }

    #[test]
    fn both_profiles_warn_for_zero_commitment_recipients_and_custom_change() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.send_change_mode = SendChangeMode::Custom;
        for lock in [
            atho_core::address::falcon_locking_script(&[0; 32]),
            slh_locking_script(&[0; 32]),
        ] {
            let address = visible_payment_address(Network::Regnet, &lock).unwrap();
            app.send_custom_change_address = address.clone();
            let recipients = [PreparedSendRecipient {
                address,
                payment_digest: atho_core::address::payment_lock_identifier(&lock).unwrap(),
                locking_script: lock.to_vec(),
                amount_atoms: 1000,
            }];
            let warnings = app.transaction_warning_messages_for_plan(&recipients, &[]);
            assert_eq!(warnings.len(), 2);
            assert!(warnings[0].contains("High: Recipient 1:"));
            assert!(warnings[1].contains("High: Custom change:"));
            assert!(warnings
                .iter()
                .all(|warning| warning.contains("unspendable")));
        }
    }

    #[test]
    fn peer_endpoint_parser_normalizes_ips_dns_and_default_ports() {
        assert_eq!(
            normalize_peer_endpoint("203.0.113.10", 56_000).unwrap(),
            "203.0.113.10:56000"
        );
        assert_eq!(
            normalize_peer_endpoint("NODE.Example.org.", 56_000).unwrap(),
            "node.example.org:56000"
        );
        assert_eq!(
            normalize_peer_endpoint("[2001:db8::10]", 56_000).unwrap(),
            "[2001:db8::10]:56000"
        );
        assert_eq!(
            normalize_peer_endpoint("[2001:db8::10]:56001", 56_000).unwrap(),
            "[2001:db8::10]:56001"
        );
    }

    #[test]
    fn peer_and_dns_lists_are_deduplicated_and_bounded() {
        assert_eq!(
            parse_peer_endpoint_list(
                "node.example.org, NODE.example.org.\n203.0.113.10:56001",
                56_000,
                2,
            )
            .unwrap(),
            vec![
                String::from("node.example.org:56000"),
                String::from("203.0.113.10:56001"),
            ]
        );
        assert_eq!(
            parse_dns_seed_list("SEED.example.org.\nseed.example.org", 1).unwrap(),
            vec![String::from("seed.example.org")]
        );
        assert!(parse_peer_endpoint_list("one.example two.example", 56_000, 1).is_err());
        assert!(parse_dns_seed_list("bad_host.example", 1).is_err());
        assert!(normalize_peer_endpoint("[2001:db8::10]:0", 56_000).is_err());
    }

    fn test_keypair() -> FalconKeypair {
        generate_from_seed(b"atho-qt-rewrite-reward").expect("deterministic keypair")
    }

    fn test_wallet(seed_byte: u8) -> Wallet {
        Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[seed_byte; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        )
    }

    fn wait_for_action_authorization(app: &mut DesktopApp) {
        let started = Instant::now();
        while app.authorization_check_in_progress() && started.elapsed() < Duration::from_secs(30) {
            app.poll_authorization();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !app.authorization_check_in_progress(),
            "authorization timed out"
        );
    }

    #[test]
    fn sensitive_action_requires_fresh_password_and_binds_wallet_identity() {
        let root = temp_sandbox_root("sensitive-action-password");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let path = root.join("authorized.datafile");
        let mut wallet = test_wallet(0xb1);
        let address = wallet.checkout_receive_address();
        wallet
            .save_to_datafile_with_iterations(
                &path,
                "correct password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .unwrap();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet_path = Some(path.to_string_lossy().into_owned());
        app.wallet = Some(wallet);
        let action = authorization::Action::Sign {
            address: address.clone(),
            message: "exact reviewed message".into(),
        };
        app.request_authorization(action.clone());
        app.authorize_with_test_password("wrong password");
        wait_for_action_authorization(&mut app);
        assert!(app.authorization_pending());
        assert!(app.message_sign_form.proof.is_empty());
        // Retry backoff is intentionally not bypassed. Start a distinct request
        // only after explicitly cancelling the rejected prompt.
        app.authorization = authorization::Authorization::default();
        app.request_authorization(action.clone());
        app.authorize_with_test_password("correct password");
        wait_for_action_authorization(&mut app);
        assert!(!app.authorization_pending());
        assert!(!app.message_sign_form.proof.is_empty());
        let proof = app.message_sign_form.proof.clone();
        let verified = verify_signed_message(&proof).unwrap();
        assert_eq!(verified.address, address.address);
        assert_eq!(verified.message_text_lossy(), "exact reviewed message");
        app.request_authorization(action.clone());
        assert!(
            app.authorization_pending(),
            "previous password must not grant another action"
        );
        assert!(!app.authorization_check_in_progress());
        app.authorize_with_test_password("correct password");
        app.wallet = Some(test_wallet(0xb2));
        wait_for_action_authorization(&mut app);
        assert_eq!(app.message_sign_form.proof, proof);
        assert!(app.last_error.as_ref().unwrap().contains("changed"));
    }

    #[test]
    fn debug_console_cannot_redirect_mining_payout() {
        let root = temp_sandbox_root("console-payout-bypass");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut wallet = test_wallet(0xb4);
        let original = wallet.checkout_receive_address();
        let attacker = wallet.checkout_receive_address();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(wallet);
        app.persist_mining_reward_address_config(&original.address)
            .unwrap();
        let before = fs::read_to_string(atho_node::config::NodeConfig::config_file_path()).unwrap();

        app.run_debug_console_line(
            format!("SetMiningRewardAddress {}", attacker.address),
            false,
        );

        let error = app.last_error.clone().unwrap_or_default();
        assert!(error.contains("Mining page"), "{error}");
        let after = fs::read_to_string(atho_node::config::NodeConfig::config_file_path()).unwrap();
        assert_eq!(before, after);
        assert!(!after.contains(&attacker.address));
    }

    #[test]
    fn payout_draft_cannot_redirect_mining_without_authorization() {
        let root = temp_sandbox_root("payout-draft-authorization");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut wallet = test_wallet(0xb3);
        let original = wallet.checkout_receive_address();
        let next = wallet.checkout_receive_address();
        let path = root.join("payout.datafile");
        wallet
            .save_to_datafile_with_iterations(
                &path,
                "payout password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .unwrap();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet_path = Some(path.to_string_lossy().into_owned());
        app.wallet = Some(wallet);
        app.current_receive_address = Some(original.clone());
        app.persist_mining_reward_address_config(&original.address)
            .unwrap();
        let settings = authorization::PayoutSettings {
            address: next.address.clone(),
            rotate: false,
            profile: amounts::MiningRotationProfile::Current,
            external: false,
        };
        app.mining_payout_draft = settings.clone();
        assert_eq!(
            app.mining_reward_target().unwrap().address,
            original.address
        );
        app.node_settings_form.mining_reward_address = next.address.clone();
        assert!(app.save_node_settings().unwrap_err().contains("authorize"));
        assert_eq!(app.approved_mining_reward_address, original.address);
        app.request_authorization(authorization::Action::Payout(settings));
        app.authorize_with_test_password("payout password");
        wait_for_action_authorization(&mut app);
        assert!(!app.authorization_pending());
        assert!(app.last_error.is_none(), "{:?}", app.last_error);
        assert_eq!(app.approved_mining_reward_address, next.address);
        let saved = fs::read_to_string(atho_node::config::NodeConfig::config_file_path()).unwrap();
        assert!(saved.contains(&next.address));
    }

    #[test]
    fn automatic_send_compares_profiles_without_mixing_frozen_or_reserved_inputs() {
        let root = temp_sandbox_root("automatic-profile-selection");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut wallet = test_wallet(0xb4);
        let lattice = wallet.checkout_receive_address();
        wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
        let hash = wallet.checkout_receive_address();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(wallet);
        app.cache_wallet_addresses(vec![lattice.clone(), hash.clone()]);
        app.wallet_utxos_cache = vec![
            UtxoEntry::new(
                Network::Regnet,
                [1; 48],
                0,
                1_000_000,
                lattice.locking_script.clone(),
                1,
                false,
            ),
            UtxoEntry::new(
                Network::Regnet,
                [2; 48],
                0,
                1_000_000,
                hash.locking_script.clone(),
                1,
                false,
            ),
        ];
        let empty = HashSet::new();
        let (profile, plan) = app
            .automatic_send_selection_plan(&empty, 1, 100_000, None)
            .unwrap()
            .unwrap();
        assert_eq!(profile, WalletProfile::StandardFalcon512);
        assert_eq!(plan.utxos.len(), 1);
        // Merely comparing sources must not switch the receiving profile.
        assert_eq!(
            app.wallet_ref().unwrap().profile,
            WalletProfile::HashSlhDsaShake128s
        );
        assert!(app
            .automatic_send_selection_plan(&empty, 1, 1_500_000, None)
            .unwrap()
            .is_none());
        app.coin_control_metadata
            .entry(DesktopApp::coin_control_key(&[1; 48], 0))
            .or_default()
            .frozen = true;
        assert_eq!(
            app.automatic_send_selection_plan(&empty, 1, 100_000, None)
                .unwrap()
                .unwrap()
                .0,
            WalletProfile::HashSlhDsaShake128s
        );
        assert!(app
            .automatic_send_selection_plan(&HashSet::from([([2; 48], 0)]), 1, 100_000, None)
            .unwrap()
            .is_none());
        app.send_include_fee_in_total = true;
        let (_, plan) = app
            .automatic_send_selection_plan(&empty, 1, 1_000_000, None)
            .unwrap()
            .unwrap();
        assert_eq!(plan.total_input_atoms, 1_000_000);
        assert!(plan.estimated_fee_atoms < plan.total_input_atoms);
        app.coin_control_metadata.clear();
        app.set_send_input_unit(InputUnit::Atom);
        app.send_to = lattice.address;
        app.use_max_sendable_amount().unwrap();
        assert_eq!(
            DesktopApp::parse_send_amount_atoms(InputUnit::Atom, &app.send_amount).unwrap(),
            2_000_000
        );
        let recipients = app.parse_send_recipients().unwrap();
        let combined = app
            .resolve_send_selection_plan(&recipients, Some(0))
            .unwrap();
        assert_eq!(combined.transaction_count, 2);
        assert_eq!(combined.total_input_atoms, 2_000_000);
        assert_eq!(combined.estimated_change_atoms, 0);
        assert!(app.pending_send_batch_plan.is_some());
        assert!(app.send_job.is_none(), "Max and review must not broadcast");
    }

    #[test]
    fn hash_message_authorization_uses_exact_reviewed_address_and_message() {
        let root = temp_sandbox_root("hash-message-authorization");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut wallet = Wallet::from_mnemonic_with_profile(
            MnemonicPhrase::from_entropy(&[0xb5; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
            WalletProfile::HashSlhDsaShake128s,
        );
        let address = wallet.checkout_receive_address();
        let path = root.join("hash.datafile");
        wallet
            .save_to_datafile_with_iterations(
                &path,
                "hash password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .unwrap();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(wallet);
        app.wallet_path = Some(path.to_string_lossy().into_owned());
        app.request_authorization(authorization::Action::Sign {
            address: address.clone(),
            message: "reviewed Hash message".into(),
        });
        app.authorize_with_test_password("hash password");
        wait_for_action_authorization(&mut app);
        assert!(!app.authorization_pending(), "{:?}", app.last_error);
        let proof = verify_signed_message(&app.message_sign_form.proof).unwrap();
        assert_eq!(proof.address, address.address);
        assert_eq!(proof.message_text_lossy(), "reviewed Hash message");
    }

    fn test_unsigned_psat(wallet: &mut Wallet) -> Psat {
        let funded = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        let previous = Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms: 2_000_000,
                locking_script: funded.locking_script.clone(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 0,
            value_atoms: 2_000_000,
            locking_script: funded.locking_script.clone(),
        }];
        let unsigned = wallet
            .build_unsigned_payment_transaction(WalletSpendRequest {
                selected_utxos: selected.clone(),
                recipient_digest: [0x72; 32],
                amount_atoms: 250_000,
                recipient_outputs: Vec::new(),
                include_fee_in_total: false,
                fee_rate_atoms_per_vbyte: Some(0),
                transaction_version: 1,
                lock_time: 0,
                change_address: Some(change),
                change_locking_script: None,
                change_locking_scripts: Vec::new(),
            })
            .expect("build unsigned spend");
        Psat::from_unsigned_spend_with_prevouts(wallet, unsigned, &selected, vec![previous], 0)
            .expect("create test PSAT")
    }

    fn build_wallet_test_spend(
        wallet: &Wallet,
        funding_utxos: &[UtxoEntry],
        recipient_digest: [u8; 32],
        amount_atoms: u64,
        include_fee_in_total: bool,
        change_address: Option<WalletAddress>,
    ) -> Transaction {
        let request = WalletSpendRequest {
            selected_utxos: funding_utxos
                .iter()
                .map(|utxo| WalletSpendUtxo {
                    previous_txid: utxo.txid,
                    output_index: utxo.output_index,
                    value_atoms: utxo.value_atoms,
                    locking_script: utxo.locking_script.clone(),
                })
                .collect(),
            recipient_digest,
            amount_atoms,
            recipient_outputs: Vec::new(),
            include_fee_in_total,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address,
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };
        wallet
            .build_signed_payment_transaction(request)
            .expect("build wallet test spend")
            .transaction
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
        _lock: crate::test_support::TestLockGuard,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &std::path::Path) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self {
                key,
                previous,
                _lock: lock,
            }
        }

        fn set_value(key: &'static str, value: &str) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self {
                key,
                previous,
                _lock: lock,
            }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(previous) = self.previous.take() {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    fn temp_sandbox_root(label: &str) -> PathBuf {
        let root = std::env::temp_dir();
        // macOS aliases /var; Windows canonicalization adds a verbatim prefix
        // which the LMDB C path adapter does not accept.
        #[cfg(target_os = "macos")]
        let root = root.canonicalize().expect("temporary directory");
        root.join(format!(
            "atho-qt-app-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn free_local_address() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind temporary local port");
        listener.local_addr().expect("local address").to_string()
    }

    fn test_connection_status(
        network: Network,
        bytes_sent: u64,
        bytes_received: u64,
    ) -> ConnectionStatus {
        ConnectionStatus {
            network,
            rpc_address: String::from("127.0.0.1:18445"),
            block_count: 0,
            blockchain_size_bytes: 0,
            tip_hash: [0; 48],
            tip_timestamp: 0,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0; 32],
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            connecting_peer_count: 0,
            bytes_sent,
            bytes_received,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 0,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        }
    }

    fn wait_until(
        label: &str,
        app: &mut DesktopApp,
        timeout: Duration,
        predicate: impl Fn(&DesktopApp) -> bool,
    ) {
        let started = Instant::now();
        while started.elapsed() < timeout {
            app.refresh().expect("app refresh");
            app.poll_send_job();
            app.poll_mining_job();
            app.poll_wallet_scan_job();
            app.poll_wallet_preparation_job();
            if predicate(app) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "timed out waiting for app lifecycle condition: {label}; connected={} wallet_loaded={} block_count={} best_height={} mempool={} send_status={:?} mining_status={:?} last_error={:?} mining_active={} send_active={} scan_active={}",
            app.ui_state.connected,
            app.wallet.is_some(),
            app.view_model.block_count,
            app.view_model.sync_best_height,
            app.view_model.mempool_count,
            app.send_status,
            app.mining_status,
            app.last_error,
            app.mining_job.is_some(),
            app.send_job.is_some(),
            app.wallet_scan_job.is_some(),
        );
    }

    fn wait_until_without_wallet_scan(
        label: &str,
        app: &mut DesktopApp,
        timeout: Duration,
        predicate: impl Fn(&DesktopApp) -> bool,
    ) {
        let started = Instant::now();
        while started.elapsed() < timeout {
            app.refresh_status_only_for_test().expect("app refresh");
            app.poll_send_job();
            app.poll_mining_job();
            app.poll_wallet_scan_job();
            app.poll_wallet_preparation_job();
            if app.wallet.is_some() {
                app.refresh_wallet_cache_if_needed();
            }
            if predicate(app) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "timed out waiting without wallet scan: {label}; connected={} wallet_loaded={} block_count={} best_height={} mempool={} send_status={:?} mining_status={:?} last_error={:?} mining_active={} send_active={} scan_active={}",
            app.ui_state.connected,
            app.wallet.is_some(),
            app.view_model.block_count,
            app.view_model.sync_best_height,
            app.view_model.mempool_count,
            app.send_status,
            app.mining_status,
            app.last_error,
            app.mining_job.is_some(),
            app.send_job.is_some(),
            app.wallet_scan_job.is_some(),
        );
    }

    fn submit_external_funding_tx(
        app: &ReadOnlyNodeConnection,
        recipient_digest: [u8; 32],
        value_atoms: u64,
    ) -> ([u8; 48], u64) {
        let mut funding_wallet = test_wallet(0x73);
        let funding_address = funding_wallet.checkout_receive_address();
        let change_address = funding_wallet.checkout_change_address();
        let fee_buffer_atoms = DesktopApp::estimate_fee(Network::Regnet, 1, 2, 1)
            .saturating_add(DUST_RELAY_VALUE_ATOMS);
        let funding_value_atoms = value_atoms.saturating_add(fee_buffer_atoms);
        let mut funding_utxo = None;
        let seeded = app.with_local_system_for_test(|system| {
            system.sandbox_with_node_mut(|node| {
                let utxo = UtxoEntry::new(
                    Network::Regnet,
                    [0x6b; 48],
                    0,
                    funding_value_atoms,
                    funding_address.locking_script.clone(),
                    node.height()
                        .saturating_sub(NORMAL_TX_VALID_AFTER_CONFIRMATIONS.saturating_sub(1)),
                    false,
                );
                node.dev_seed_chainstate(node.height(), node.tip_hash(), [utxo.clone()])
                    .expect("seed external utxo");
                node.dev_persist_seeded_chainstate()
                    .expect("persist external utxo");
                funding_utxo = Some(utxo);
            });
        });
        assert!(seeded.is_some(), "expected local test backend");

        let funding_utxo = funding_utxo.expect("funding utxo");
        let credited_atoms = value_atoms;
        let transaction = build_wallet_test_spend(
            &funding_wallet,
            std::slice::from_ref(&funding_utxo),
            recipient_digest,
            credited_atoms,
            false,
            Some(change_address),
        );
        let fee_atoms = funding_value_atoms
            .checked_sub(
                transaction
                    .checked_output_value_atoms()
                    .expect("funding transaction outputs"),
            )
            .expect("funding transaction fee");
        match app.request(RpcRequest::SubmitTransaction {
            transaction,
            fee_atoms,
        }) {
            RpcResponse::TransactionSubmitted(txid) => (txid, credited_atoms),
            other => panic!("unexpected funding submit response: {other:?}"),
        }
    }

    fn mine_local_block(app: &ReadOnlyNodeConnection) -> [u8; 48] {
        let mined = app.with_local_system_for_test(|system| {
            let cores = available_mining_cores().clamp(1, 4);
            system.sandbox_with_node_mut(|node| {
                node.mine_and_connect_candidate_block(&Miner::new(cores))
                    .expect("mine local block")
                    .header
                    .block_hash()
            })
        });
        mined.expect("expected local test backend")
    }

    fn mine_local_blocks(app: &ReadOnlyNodeConnection, count: u64) {
        for _ in 0..count {
            let _ = mine_local_block(app);
        }
    }

    fn witness_bytes(tx: &Transaction) -> Vec<u8> {
        let keypair = test_keypair();
        let txid = tx.txid();
        let digest = transaction_signing_digest(Network::Regnet, tx);
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &digest,
        )
        .expect("deterministic signature");
        let sig_bytes = signature.0.clone();
        let staged = TxWitness {
            signature: sig_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: derive_sig_ref_short(&txid, &sig_bytes, index as u32),
                    witness_commit_ref: [0; 16],
                })
                .collect(),
            additional_signers: vec![],
        };
        let staged_tx = Transaction {
            witness: staged.canonical_bytes(),
            ..tx.clone()
        };
        let witness_root = staged_tx.witness_commitment_hash();
        TxWitness {
            signature: sig_bytes.clone(),
            pubkey: keypair.public_key.0,
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: derive_sig_ref_short(&txid, &sig_bytes, index as u32),
                    witness_commit_ref: derive_witness_commit_ref(
                        &txid,
                        &witness_root,
                        index as u32,
                    ),
                })
                .collect(),
            additional_signers: vec![],
        }
        .canonical_bytes()
    }

    fn test_block() -> Block {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: atho_core::consensus::subsidy::block_subsidy_atoms(0),
                locking_script: vec![0x11, 0x22, 0x33],
            }],
            lock_time: 1,
            witness: vec![],
        };
        let spend = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![4, 5, 6],
            }],
            lock_time: 2,
            witness: vec![],
        };
        let spend = Transaction {
            witness: witness_bytes(&spend),
            ..spend
        };
        let transactions = vec![coinbase, spend];
        let header = BlockHeader {
            version: 1,
            network_id: Network::Mainnet,
            height: 2,
            previous_block_hash: [9; 48],
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 150,
            difficulty_target_or_bits: pow::DIFFICULTY_PROFILE.min_difficulty_target,
            nonce: 0,
        };
        Block::new(header, transactions)
    }

    #[test]
    fn desktop_app_refreshes_view_state() {
        let root = temp_sandbox_root("refresh-view");
        fs::create_dir_all(&root).expect("root");
        let _data_dir = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        wait_until(
            "desktop app reaches connected state",
            &mut app,
            Duration::from_secs(5),
            |app| app.ui_state.connected,
        );
        assert!(app.ui_state.connected);
        assert_eq!(app.view_model.network_label, "atho-mainnet");
        assert!(matches!(
            app.launch_page,
            LaunchPage::Welcome | LaunchPage::OpenWallet
        ));
    }

    #[test]
    fn desktop_app_applies_peer_diagnostics_from_connection_status() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.apply_connection_status(ConnectionStatus {
            network: Network::Regnet,
            rpc_address: String::from("127.0.0.1:18445"),
            block_count: 12,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 1,
            mempool_total_fee_atoms: 44,
            mempool_fingerprint: [0x22; 32],
            peer_count: 2,
            inbound_peer_count: 1,
            outbound_peer_count: 1,
            connecting_peer_count: 1,
            bytes_sent: 8_192,
            bytes_received: 16_384,
            peers: vec![NetworkPeerDiagnostics {
                remote_addr: String::from("192.0.2.163:9100"),
                direction: NetworkPeerDirection::Outbound,
                roles: vec![
                    String::from("OUTBOUND_PEER"),
                    String::from("FULL_RELAY_PEER"),
                    String::from("BLOCK_RELAY_PEER"),
                    String::from("SYNC_PEER"),
                    String::from("TX_RELAY_PEER"),
                    String::from("ADDR_RELAY_PEER"),
                ],
                handshake_ready: true,
                best_height: Some(12),
                protocol_version: Some(1),
                services: Some(9),
                user_agent: Some(atho_core::version::user_agent("Atho")),
                ruleset_version: Some(1),
                bytes_sent: 4_096,
                bytes_received: 12_288,
                last_send_unix: Some(1_777_416_445),
                last_receive_unix: Some(1_777_416_445),
                quality_score: Some(100),
                consecutive_failures: Some(0),
                ..NetworkPeerDiagnostics::default()
            }],
            connecting_peers: vec![NetworkPeerDiagnostics {
                remote_addr: String::from("9.9.9.9:9200"),
                direction: NetworkPeerDirection::Outbound,
                roles: vec![String::from("OUTBOUND_PEER")],
                handshake_ready: false,
                best_height: None,
                protocol_version: None,
                services: None,
                user_agent: None,
                ruleset_version: None,
                bytes_sent: 96,
                bytes_received: 0,
                last_send_unix: Some(1_777_416_445),
                last_receive_unix: None,
                quality_score: Some(85),
                consecutive_failures: Some(1),
                ..NetworkPeerDiagnostics::default()
            }],
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 12,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        });
        assert_eq!(app.view_model.peer_count, 2);
        assert_eq!(app.view_model.inbound_peer_count, 1);
        assert_eq!(app.view_model.outbound_peer_count, 1);
        assert_eq!(app.view_model.connecting_peer_count, 1);
        assert_eq!(app.view_model.bytes_sent, 8_192);
        assert_eq!(app.view_model.bytes_received, 16_384);
        assert_eq!(app.view_model.peers.len(), 1);
        assert_eq!(app.view_model.peers[0].remote_addr, "192.0.2.163:9100");
        assert_eq!(app.view_model.connecting_peers.len(), 1);
        assert_eq!(
            app.view_model.connecting_peers[0].remote_addr,
            "9.9.9.9:9200"
        );
    }

    #[test]
    fn desktop_app_does_not_report_synced_when_local_height_is_behind_target() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        app.apply_connection_status(ConnectionStatus {
            network: Network::Mainnet,
            rpc_address: String::from("127.0.0.1:9210"),
            block_count: 0,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x22; 32],
            peer_count: 1,
            inbound_peer_count: 0,
            outbound_peer_count: 1,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: false,
            sync_best_height: 128,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        });
        assert_eq!(app.view_model.sync_target_height(), 128);
        assert!(!app.view_model.chain_synced());
        assert_eq!(app.view_model.sync_stage, "Syncing blocks 0/128");
    }

    #[test]
    fn desktop_app_reports_tip_verification_instead_of_synced() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        app.apply_connection_status(ConnectionStatus {
            network: Network::Mainnet,
            rpc_address: String::from("127.0.0.1:9210"),
            block_count: 128,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x22; 32],
            peer_count: 1,
            inbound_peer_count: 0,
            outbound_peer_count: 1,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: false,
            sync_best_height: 128,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        });

        assert!(!app.view_model.chain_synced());
        assert_eq!(app.view_model.sync_stage, "Verifying network tip");
    }

    #[test]
    fn parses_decimal_atho_amounts_with_commas() {
        let scale = atoms_per_atho_for_network(Network::Mainnet);
        let atoms =
            DesktopApp::parse_send_amount_atoms(InputUnit::Atho, "10,000.44554444").unwrap();
        assert_eq!(atoms, 10_000 * scale + 44_554_444);
        assert_eq!(
            DesktopApp::parse_send_amount_atoms(InputUnit::Atho, "0.93844911").unwrap(),
            93_844_911
        );
        assert_eq!(
            DesktopApp::parse_send_amount_atoms(InputUnit::Atho, "1").unwrap(),
            scale
        );
        assert_eq!(
            DesktopApp::parse_send_amount_atoms(InputUnit::Atho, "0.00000001").unwrap(),
            1
        );
        assert!(DesktopApp::parse_send_amount_atoms(InputUnit::Atho, "0.000000001").is_err());
    }

    #[test]
    fn formats_atho_amounts_for_input() {
        let scale = atoms_per_atho_for_network(Network::Mainnet);
        let atoms = 10_000 * scale + 44_554_444;
        assert_eq!(
            DesktopApp::format_send_amount_input(InputUnit::Atho, atoms),
            "10,000.44554444"
        );
        assert_eq!(
            DesktopApp::format_send_amount_input(InputUnit::Atho, scale),
            "1"
        );
    }

    #[test]
    fn display_preferences_persist_across_app_restart() {
        let root = temp_sandbox_root("display-preferences");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let mut first = DesktopApp::new(Network::Regnet);
        assert_eq!(first.wallet_min_confirmations(), 6);
        first.set_display_unit(DisplayUnit::MicroAtho);
        first.set_send_input_unit(InputUnit::Atom);
        first.set_wallet_min_confirmations(6);
        first.set_keep_local_node_running(true);
        first.set_dark_mode(true);
        first.set_high_contrast(true);
        first.set_reduce_motion(true);
        first.set_text_scale_percent(130);

        let second = DesktopApp::new(Network::Regnet);
        assert_eq!(second.display_unit(), DisplayUnit::MicroAtho);
        assert_eq!(second.send_input_unit(), InputUnit::Atom);
        assert_eq!(second.wallet_min_confirmations(), 6);
        assert!(second.keep_local_node_running());
        assert!(second.dark_mode());
        assert!(second.high_contrast());
        assert!(second.reduce_motion());
        assert_eq!(second.text_scale_percent(), 130);
    }

    #[test]
    fn desktop_close_keeps_node_and_loop_miner_running_until_reopen_stops_them() {
        let _guard = acquire_global_test_lock();
        let root = temp_sandbox_root("desktop-background-close");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "1");
        let rpc_address = free_local_address();
        let p2p_address = free_local_address();
        let api_address = free_local_address();
        let (_, api_port) = api_address
            .rsplit_once(':')
            .expect("free API address includes port");
        let _p2p = EnvVarGuard::set_value("ATHO_P2P_ADDR", &p2p_address);
        let _api = EnvVarGuard::set_value("ATHO_API_PORT", api_port);

        let mut app = DesktopApp::new_with_rpc(Network::Regnet, Some(rpc_address.clone()));
        let started = (0..600).any(|_| {
            let status = app.connection.status();
            if status.connected && status.running {
                true
            } else {
                thread::sleep(Duration::from_millis(100));
                false
            }
        });
        let mut reward_wallet = test_wallet(0x6d);
        let reward_address = reward_wallet.checkout_receive_address_with_label(None);
        // Simulate a previously authorized configuration, not an editable draft.
        app.approved_mining_reward_address = reward_address.address.clone();
        app.node_settings_form.mining_reward_address = reward_address.address;
        app.ui_state.mining_backend = MiningBackendKind::Cpu;
        app.ui_state.mining_cores = 2;
        app.ui_state.generate_coins = true;
        app.set_keep_local_node_running(true);
        drop(app);

        let (stayed_running, mined_in_background) = {
            let _external = EnvVarGuard::set_value("ATHO_QT_LOCAL", "0");
            let observer =
                ReadOnlyNodeConnection::with_rpc_address(Network::Regnet, rpc_address.clone());
            let stayed_running = (0..30).any(|_| {
                let status = observer.status();
                if status.connected && status.running {
                    true
                } else {
                    thread::sleep(Duration::from_millis(100));
                    false
                }
            });
            let mined_in_background = (0..1_200).any(|_| {
                let status = observer.status();
                if status.block_count > 0 {
                    true
                } else {
                    thread::sleep(Duration::from_millis(100));
                    false
                }
            });
            (stayed_running, mined_in_background)
        };

        let mut reopened = DesktopApp::new_with_rpc(Network::Regnet, Some(rpc_address.clone()));
        let reconnected = (0..100).any(|_| {
            let status = reopened.connection.status();
            if status.connected && status.running {
                true
            } else {
                thread::sleep(Duration::from_millis(100));
                false
            }
        });
        let miner_reconnected = active_background_miner_state(Network::Regnet, &rpc_address)
            .is_some()
            && reopened.ui_state.generate_coins;
        reopened.stop_mining_job();
        let miner_stopped = active_background_miner_state(Network::Regnet, &rpc_address).is_none();
        reopened.set_keep_local_node_running(false);
        drop(reopened);

        let stopped = (0..100).any(|_| {
            if TcpListener::bind(&rpc_address).is_ok() {
                true
            } else {
                thread::sleep(Duration::from_millis(100));
                false
            }
        });

        assert!(started, "managed local node did not start");
        assert!(
            stayed_running,
            "managed node stopped when DesktopApp closed"
        );
        assert!(
            mined_in_background,
            "block height did not advance while the GUI was closed"
        );
        assert!(reconnected, "reopened DesktopApp did not reconnect");
        assert!(miner_reconnected, "GUI did not detect the background miner");
        assert!(
            miner_stopped,
            "Stop Miner did not stop the background miner"
        );
        assert!(
            stopped,
            "background node did not stop after disabling the setting"
        );
    }

    #[test]
    fn switching_send_input_units_reformats_existing_amount() {
        let root = temp_sandbox_root("switch-send-input-units");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let atoms = 125_000;
        app.set_send_input_unit(InputUnit::Atho);
        app.send_amount = DesktopApp::format_send_amount_input(InputUnit::Atho, atoms);
        app.send_recipient_rows.push(SendRecipientDraft {
            address: String::new(),
            amount: DesktopApp::format_send_amount_input(InputUnit::Atho, atoms / 10),
        });

        app.set_send_input_unit(InputUnit::MilliAtho);
        assert_eq!(app.send_amount, "1.25");
        assert_eq!(app.send_recipient_rows[0].amount, "0.125");

        app.set_send_input_unit(InputUnit::Atom);
        assert_eq!(app.send_amount, "125,000");
        assert_eq!(app.send_recipient_rows[0].amount, "12,500");
    }

    #[test]
    fn recipient_row_amount_edits_update_primary_amount() {
        let root = temp_sandbox_root("recipient-row-amount-edits");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.set_send_input_unit(InputUnit::Atho);
        app.send_amount = String::from("10");

        app.apply_recipient_amount_edit("", "2.5");
        assert_eq!(app.send_amount, "7.5");

        app.apply_recipient_amount_edit("2.5", "1.25");
        assert_eq!(app.send_amount, "8.75");
    }

    #[test]
    fn final_send_confirmation_summarizes_sanitized_recipients() {
        let root = temp_sandbox_root("final-send-confirmation-summary");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.set_send_input_unit(InputUnit::Atho);
        let mut wallet = test_wallet(0x44);
        let funding = wallet.checkout_receive_address();
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let unit = atoms_per_atho_for_network(Network::Regnet);

        app.wallet = Some(wallet);
        app.append_generated_address(funding.clone());
        app.append_generated_address(first.clone());
        app.append_generated_address(second.clone());
        app.wallet_utxos_cache = vec![UtxoEntry::new(
            Network::Regnet,
            [0x44; 48],
            0,
            4 * unit,
            funding.locking_script.clone(),
            24,
            false,
        )];
        app.wallet_owned_utxos_cache = app.wallet_utxos_cache.clone();

        app.send_to = format!(" {} \n", first.address);
        app.send_amount = String::from("2");
        app.send_recipient_rows.push(SendRecipientDraft {
            address: format!("{}\n", second.address),
            amount: String::from("1"),
        });
        app.send_fee_confirmation = Some(SendFeeConfirmation {
            recipient_address: first.address.clone(),
            recipient_count: 2,
            source_addresses: vec![funding.address.clone()],
            amount_atoms: 3 * unit,
            include_fee_in_total: false,
            estimated_raw_size_bytes: 1_806,
            estimated_vsize_bytes: 590,
            output_count: 3,
            transaction_count: 1,
            change_output_count: 1,
            change_mode_label: SendChangeMode::WalletDefault.label().to_string(),
            network_pressure: String::from("low"),
            suggestions: DesktopApp::fallback_fee_suggestions(590),
            minimum_fee_rate_atoms_per_vbyte: 0,
            minimum_fee_atoms: MIN_TX_FEE_ATOMS,
            suggested_fee_rate_atoms_per_vbyte: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
            suggested_fee_atoms: MIN_TX_FEE_ATOMS,
            coin_selection_label: String::from(
                "Automatic selection: 1 input(s), 1 signer group(s)",
            ),
            warnings: Vec::new(),
        });

        app.prepare_final_send_confirmation(0)
            .expect("final confirmation");
        let final_confirm = app
            .send_final_confirmation
            .clone()
            .expect("final confirmation state");

        assert_eq!(final_confirm.recipients.len(), 2);
        assert_eq!(final_confirm.change_output_count, 1);
        assert_eq!(final_confirm.change_destinations.len(), 1);
        assert_eq!(
            final_confirm.change_destinations[0].typo_check,
            address_typo_check(&final_confirm.change_destinations[0].address)
                .expect("wallet-managed change check")
        );
        assert_eq!(final_confirm.recipients[0].address, first.address);
        assert_eq!(final_confirm.recipients[0].amount_atoms, 2 * unit);
        assert_eq!(final_confirm.recipients[1].address, second.address);
        assert_eq!(final_confirm.recipients[1].amount_atoms, unit);
        assert_eq!(final_confirm.total_sent_atoms, 3 * unit);
        let expected_shape = DesktopApp::estimate_transaction_shape(Network::Regnet, 1, 3, 1);
        assert_eq!(
            final_confirm.estimated_raw_size_bytes,
            expected_shape.raw_size_bytes
        );
        assert_eq!(
            final_confirm.estimated_vsize_bytes,
            expected_shape.vsize_bytes
        );
        let expected_fee = expected_shape.fee_atoms;
        assert_eq!(final_confirm.fee_atoms, expected_fee);
        assert_eq!(
            final_confirm.final_wallet_debit_atoms,
            3 * unit + expected_fee
        );

        app.send_include_fee_in_total = true;
        app.send_fee_confirmation
            .as_mut()
            .expect("fee confirmation")
            .include_fee_in_total = true;
        app.prepare_final_send_confirmation(0)
            .expect("fee-in-total final confirmation");
        let inclusive = app
            .send_final_confirmation
            .as_ref()
            .expect("fee-in-total confirmation");
        assert_eq!(inclusive.total_sent_atoms, 3 * unit - inclusive.fee_atoms);
        assert_eq!(
            inclusive.recipients[0].amount_atoms,
            2 * unit - inclusive.fee_atoms
        );
        assert_eq!(inclusive.recipients[1].amount_atoms, unit);
        assert_eq!(inclusive.final_wallet_debit_atoms, 3 * unit);
    }

    #[test]
    fn max_wallet_sweep_reviews_batched_fee_before_submission() {
        let _guard = acquire_global_test_lock();
        let root = temp_sandbox_root("max-wallet-batch-review");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.set_send_input_unit(InputUnit::Atom);
        let mut wallet = test_wallet(0x69);
        let funding = wallet.checkout_receive_address();
        let recipient = wallet.checkout_receive_address();
        app.wallet = Some(wallet);
        app.append_generated_address(funding.clone());
        app.append_generated_address(recipient.clone());
        app.wallet_utxos_cache = (0..MAX_STANDARD_INPUTS + 1)
            .map(|index| {
                UtxoEntry::new(
                    Network::Regnet,
                    [0x69; 48],
                    index as u32,
                    1_000_000,
                    funding.locking_script.clone(),
                    24,
                    false,
                )
            })
            .collect();
        app.wallet_owned_utxos_cache = app.wallet_utxos_cache.clone();
        app.send_to = recipient.address.clone();
        let total = (MAX_STANDARD_INPUTS as u64 + 1) * 1_000_000;

        app.use_max_sendable_amount().expect("fill wallet total");
        assert!(app.send_include_fee_in_total);
        assert_eq!(
            DesktopApp::total_send_recipient_atoms(&app.parse_send_recipients().unwrap()).unwrap(),
            total
        );

        app.send_fee_confirmation = Some(SendFeeConfirmation {
            recipient_address: recipient.address,
            recipient_count: 1,
            source_addresses: vec![funding.address],
            amount_atoms: total,
            include_fee_in_total: true,
            estimated_raw_size_bytes: 1,
            estimated_vsize_bytes: 1,
            output_count: 1,
            transaction_count: 1,
            change_output_count: 0,
            change_mode_label: SendChangeMode::WalletDefault.label().to_string(),
            network_pressure: String::from("low"),
            suggestions: DesktopApp::fallback_fee_suggestions(1),
            minimum_fee_rate_atoms_per_vbyte: 0,
            minimum_fee_atoms: MIN_TX_FEE_ATOMS,
            suggested_fee_rate_atoms_per_vbyte: MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
            suggested_fee_atoms: MIN_TX_FEE_ATOMS,
            coin_selection_label: String::new(),
            warnings: Vec::new(),
        });

        app.prepare_final_send_confirmation(0)
            .expect("review batched sweep");
        let review = app.send_final_confirmation.as_ref().expect("final review");
        assert_eq!(review.transaction_count, 2);
        assert_eq!(review.change_output_count, 0);
        assert_eq!(review.final_wallet_debit_atoms, total);
        assert_eq!(review.total_sent_atoms, total - review.fee_atoms);
        assert_eq!(review.recipients[0].amount_atoms, review.total_sent_atoms);
        assert!(app.send_job.is_none(), "fee review must not broadcast");
    }

    #[test]
    fn final_send_confirmation_recomputes_change_output_count_for_selected_tip() {
        let root = temp_sandbox_root("final-send-confirmation-change-recompute");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x45);
        let spend_address = wallet.checkout_receive_address();
        let recipient_address = wallet.checkout_receive_address();
        let spend_amount_atoms = 100_000u64;
        let min_output_atoms = DesktopApp::wallet_min_output_amount_atoms(Network::Regnet);
        let preview_floor_fee =
            DesktopApp::estimate_transaction_shape(Network::Regnet, 1, 4, 1).fee_atoms;
        let selected_fee_rate = MIN_TX_FEE_PER_VBYTE_ATOMS.saturating_mul(10);
        let one_output_tip_fee = DesktopApp::estimate_transaction_shape_with_fee_rate(
            Network::Regnet,
            1,
            1,
            1,
            Some(selected_fee_rate),
        )
        .fee_atoms;
        assert!(
            one_output_tip_fee > preview_floor_fee + min_output_atoms.saturating_mul(2),
            "selected fee should leave room for the split-change recompute edge case"
        );
        let total_input_atoms = spend_amount_atoms
            .saturating_add(one_output_tip_fee)
            .saturating_add(min_output_atoms.saturating_sub(1));

        app.set_send_input_unit(InputUnit::Atom);
        app.wallet = Some(wallet);
        app.append_generated_address(spend_address.clone());
        app.append_generated_address(recipient_address.clone());
        app.wallet_utxos_cache = vec![UtxoEntry::new(
            Network::Regnet,
            [0x52; 48],
            0,
            total_input_atoms,
            spend_address.locking_script.clone(),
            42,
            false,
        )];
        app.wallet_owned_utxos_cache = app.wallet_utxos_cache.clone();
        app.set_coin_control_enabled(true);
        app.set_coin_control_selected(
            &DesktopApp::coin_control_utxo_key(&app.wallet_utxos_cache[0]),
            true,
        );
        app.ui_state.connected = true;
        app.view_model.running = true;
        app.view_model.headers_synced = true;
        app.view_model.safe_to_serve = true;
        app.view_model.block_count = 42;
        app.view_model.sync_best_height = 42;
        app.send_to = recipient_address.address.clone();
        app.send_amount = String::from("100,000");
        app.send_change_output_count = 3;

        app.begin_send_fee_confirmation()
            .expect("fee confirmation should build");
        let preview = app
            .send_fee_confirmation
            .clone()
            .expect("fee confirmation state");
        assert_eq!(preview.change_output_count, 3);
        assert_eq!(preview.output_count, 4);

        app.prepare_final_send_confirmation(selected_fee_rate)
            .expect("final confirmation should recompute");
        let final_confirm = app
            .send_final_confirmation
            .clone()
            .expect("final confirmation state");
        assert_eq!(final_confirm.change_output_count, 0);
        assert_eq!(final_confirm.output_count, 1);
        assert_eq!(final_confirm.fee_atoms, one_output_tip_fee);
        assert_eq!(
            final_confirm.final_wallet_debit_atoms,
            spend_amount_atoms + final_confirm.fee_atoms
        );
    }

    #[test]
    fn blank_custom_send_fee_rate_defaults_to_zero_tip() {
        let root = temp_sandbox_root("blank-send-tip-defaults-zero");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);

        app.send_custom_fee_rate = String::from("   ");

        assert_eq!(
            app.parse_custom_send_fee_rate().expect("zero-tip default"),
            0
        );
    }

    #[test]
    fn send_fee_shape_estimate_uses_minimum_and_custom_fee_rates() {
        let minimum = DesktopApp::estimate_transaction_shape(Network::Regnet, 1, 1, 1);
        assert_eq!(
            minimum.fee_atoms,
            MIN_TX_FEE_ATOMS.max(minimum.raw_size_bytes as u64)
        );

        let custom_rate = MIN_TX_FEE_PER_VBYTE_ATOMS + 11;
        let custom = DesktopApp::estimate_transaction_shape_with_fee_rate(
            Network::Regnet,
            1,
            1,
            1,
            Some(custom_rate),
        );
        assert_eq!(
            custom.fee_atoms,
            MIN_TX_FEE_ATOMS
                .max(custom.raw_size_bytes as u64)
                .max(custom.vsize_bytes as u64 * custom_rate)
        );
    }

    #[test]
    fn send_fee_fallback_estimate_exposes_priority_levels() {
        let estimate = DesktopApp::fallback_mempool_fee_estimate(590);

        assert_eq!(estimate.network_pressure, "low");
        assert_eq!(estimate.block_vbytes, MAX_BLOCK_VBYTES as u64);
        assert_eq!(
            estimate.min_fee_rate_atoms_per_vbyte,
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(
            estimate.suggestions.minimum.total_fee_atoms,
            MIN_TX_FEE_ATOMS
        );
        assert_eq!(
            estimate.suggestions.economy.total_fee_atoms,
            MIN_TX_FEE_ATOMS
        );
        assert_eq!(estimate.suggestions.normal.total_fee_atoms, 1_180);
        assert_eq!(estimate.suggestions.priority.total_fee_atoms, 2_360);
        assert_eq!(estimate.suggestions.fast.total_fee_atoms, 4_720);
        assert_eq!(
            estimate.suggestions.fast.fee_rate_atoms_per_vbyte,
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE * 8
        );
    }

    #[test]
    fn recipient_address_book_persists_and_reloads() {
        let root = temp_sandbox_root("recipient-address-book");
        fs::create_dir_all(&root).expect("root");
        let wallet_root = root.join("wallet");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x53u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let recipient = wallet.checkout_receive_address();

        let mut app = DesktopApp::new(Network::Regnet);
        app.send_to = recipient.address.clone();
        app.send_label = String::from("Test recipient");
        app.start_add_current_recipient_to_address_book();
        app.recipient_address_editor_notes = String::from("Sandbox");
        app.save_recipient_address_book_entry()
            .expect("save recipient address book entry");

        app.start_add_current_recipient_to_address_book();
        assert_eq!(
            app.save_recipient_address_book_entry(),
            Err(String::from(
                "That address is already saved in the recipient address book"
            ))
        );

        let reloaded = DesktopApp::new(Network::Regnet);
        assert_eq!(reloaded.recipient_address_book.len(), 1);
        assert_eq!(reloaded.recipient_address_book[0].label, "Test recipient");
        assert_eq!(
            reloaded.recipient_address_book[0].address,
            recipient.address
        );
        assert_eq!(
            reloaded.recipient_address_book[0].typo_check,
            address_typo_check(&recipient.address).unwrap()
        );
    }

    #[test]
    fn payment_uri_typo_check_state_survives_address_normalization() {
        let mut wallet = test_wallet(0x5b);
        let recipient = wallet.checkout_receive_address();
        let mut app = DesktopApp::new(Network::Regnet);

        let matching = PaymentUri::new(recipient.address.clone())
            .expect("payment URI")
            .to_string();
        app.open_payment_uri(&matching).expect("matching URI");
        app.normalize_send_address_fields();
        assert_eq!(app.send_supplied_typo_check_matches(), Some(true));

        let mismatch = format!("atho:{}?chk=AA000000000000", recipient.address);
        app.open_payment_uri(&mismatch)
            .expect("mismatched check is advisory");
        app.normalize_send_address_fields();
        assert_eq!(app.send_supplied_typo_check_matches(), Some(false));
        assert!(!app.send_typo_check_mismatch_confirmed);
        assert!(app
            .prepare_final_send_confirmation(0)
            .unwrap_err()
            .contains("Confirm the mismatch"));
        app.send_typo_check_mismatch_confirmed = true;
        assert_eq!(
            app.prepare_final_send_confirmation(0),
            Err(String::from("Review the fee before sending"))
        );
    }

    #[test]
    fn recipient_address_identity_is_canonical_and_case_sensitive() {
        let mut wallet = test_wallet(0x54);
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        assert_eq!(
            recipient_address_identity(&first.address),
            Some((first.locking_script.clone(), Network::Regnet))
        );
        assert_ne!(
            recipient_address_identity(&first.address),
            recipient_address_identity(&second.address)
        );

        let mut changed_case = first.address.as_bytes().to_vec();
        let index = changed_case
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(index, byte)| byte.is_ascii_alphabetic().then_some(index))
            .expect("address contains an alphabetic base56 character");
        changed_case[index] = if changed_case[index].is_ascii_lowercase() {
            changed_case[index].to_ascii_uppercase()
        } else {
            changed_case[index].to_ascii_lowercase()
        };
        let changed_case = String::from_utf8(changed_case).expect("address remains ASCII");
        assert!(recipient_address_identity(&changed_case).is_none());
    }

    #[test]
    fn transaction_warnings_flag_burn_recipient_without_blocking_parsing() {
        let app = DesktopApp::new(Network::Regnet);
        let burn_address = atho_core::address::encode_base56_address(Network::Regnet, &[0; 32]);
        let recipient = app
            .parse_send_recipient("Burn recipient", &burn_address, DUST_RELAY_VALUE_ATOMS)
            .expect("burn address remains a valid deliberate destination");
        let warnings = app.transaction_warning_messages_for_plan(&[recipient], &[]);

        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("intentional burn"));
    }

    #[test]
    fn startup_does_not_create_legacy_faucet_wallet_for_any_network() {
        let root = temp_sandbox_root("no-faucet-wallet");
        fs::create_dir_all(&root).expect("root");
        let wallet_root = root.join("wallet");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let _mainnet = DesktopApp::new(Network::Mainnet);
        let _testnet = DesktopApp::new(Network::Testnet);
        let _regnet = DesktopApp::new(Network::Regnet);

        assert!(!wallet_root
            .join(Network::Testnet.id())
            .join("local-testnet-faucet.datafile")
            .exists());
        assert!(!root.join("faucet-client-id.txt").exists());
    }

    #[test]
    fn storage_recovery_notice_is_network_aware_loaded_and_cleared() {
        let root = temp_sandbox_root("storage-recovery-notice");
        fs::create_dir_all(&root).expect("root");
        let wallet_root = root.join("wallet");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);

        fs::write(
            atho_storage::path::storage_recovery_notice_path(Network::Mainnet),
            "atho-mainnet storage was quarantined and rebuilt because local chain data needed recovery.\n",
        )
        .expect("write notice");
        fs::write(
            atho_storage::path::storage_recovery_notice_path(Network::Testnet),
            "atho-testnet storage was quarantined and rebuilt because local chain data needed recovery.\n",
        )
        .expect("write other-network notice");

        let mut app = DesktopApp::new(Network::Mainnet);
        app.poll_storage_recovery_notice();
        assert!(app.show_storage_recovery_notice_dialog);
        assert_eq!(
            app.storage_recovery_notice.as_deref(),
            Some("atho-mainnet storage was quarantined and rebuilt because local chain data needed recovery.")
        );
        assert!(!atho_storage::path::storage_recovery_notice_path(Network::Mainnet).exists());
        assert!(atho_storage::path::storage_recovery_notice_path(Network::Testnet).exists());

        app.dismiss_storage_recovery_notice();
        assert!(!app.show_storage_recovery_notice_dialog);
        assert!(app.storage_recovery_notice.is_none());
    }

    #[test]
    fn sync_status_dialog_auto_opens_until_hidden() {
        let mut app = DesktopApp::new(Network::Regnet);
        app.apply_connection_status(ConnectionStatus {
            network: Network::Regnet,
            rpc_address: String::from("127.0.0.1:18445"),
            block_count: 10,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x22; 32],
            peer_count: 1,
            inbound_peer_count: 0,
            outbound_peer_count: 1,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: false,
            safe_to_serve: false,
            sync_best_height: 20,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        });
        assert!(app.show_sync_status_dialog);
        app.show_sync_status_dialog = false;
        app.sync_status_hidden_until_synced = true;

        app.apply_connection_status(ConnectionStatus {
            network: Network::Regnet,
            rpc_address: String::from("127.0.0.1:18445"),
            block_count: 20,
            blockchain_size_bytes: 0,
            tip_hash: [0x12; 48],
            tip_timestamp: 1_777_416_500,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x23; 32],
            peer_count: 1,
            inbound_peer_count: 0,
            outbound_peer_count: 1,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 20,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        });
        assert!(!app.sync_status_hidden_until_synced);
    }

    #[test]
    fn poll_send_job_updates_progress_and_submission_details() {
        let mut app = DesktopApp::new(Network::Mainnet);
        let spent_utxo = UtxoEntry::new(
            Network::Mainnet,
            [0x44; 48],
            2,
            1_000,
            vec![0x55; 32],
            0,
            false,
        );
        app.wallet_owned_utxos_cache = vec![spent_utxo.clone()];
        app.wallet_utxos_cache = vec![spent_utxo];
        app.wallet_balance_cache = 1_000;
        let wallet_scan_nonce = app.wallet_scan_nonce;
        let (sender, receiver) = mpsc::channel();
        app.send_job = Some(SendJob {
            control: PaymentControl::default(),
            detail: None,
            started_at: Instant::now(),
            stage: SendProgressStage::Preparing,
            receiver,
        });
        sender
            .send(SendJobEvent::Progress {
                stage: SendProgressStage::FinalizingTransaction,
            })
            .expect("progress");
        app.poll_send_job();
        assert!(app.send_job.is_some());
        assert_eq!(app.send_status, "Finalizing transaction…");

        sender
            .send(SendJobEvent::Accepted(SendOutcome {
                fee_atoms: 650,
                txid: [0x22; 48],
                spent_inputs: vec![([0x44; 48], 2)],
            }))
            .expect("accepted");
        sender
            .send(SendJobEvent::Finished(Ok(vec![SendOutcome {
                fee_atoms: 650,
                txid: [0x22; 48],
                spent_inputs: vec![([0x44; 48], 2)],
            }])))
            .expect("finished");
        app.poll_send_job();
        assert!(app.send_job.is_none());
        assert!(app.send_status.contains("Accepted locally"));
        assert!(app.send_status.contains("relay pending"));
        assert!(app.send_fee.contains("650 atoms"));
        assert!(app.wallet_owned_utxos_cache.is_empty());
        assert!(app.wallet_utxos_cache.is_empty());
        assert_eq!(app.wallet_balance_cache, 0);
        assert_eq!(app.wallet_scan_nonce, wallet_scan_nonce.wrapping_add(1));
    }

    #[test]
    fn payment_progress_is_monotonic_and_prebroadcast_cancel_preserves_draft() {
        let mut app = DesktopApp::new(Network::Regnet);
        app.send_amount = "12".into();
        app.send_to = "unchanged recipient".into();
        let (sender, receiver) = mpsc::channel();
        let control = PaymentControl::default();
        app.send_job = Some(SendJob {
            control: control.clone(),
            detail: None,
            started_at: Instant::now(),
            stage: SendProgressStage::Preparing,
            receiver,
        });
        for completed in [2, 1] {
            sender
                .send(SendJobEvent::SigningProgress {
                    part: 1,
                    parts: 2,
                    progress: atho_wallet::wallet::WalletSigningProgress {
                        completed,
                        total: 4,
                        ..Default::default()
                    },
                })
                .unwrap();
        }
        app.poll_send_job();
        assert!(app.send_status.contains("group 2 of 4"));
        assert!(control.cancel());
        sender
            .send(SendJobEvent::Finished(Err(
                "Payment cancelled before broadcast".into(),
            )))
            .unwrap();
        app.poll_send_job();
        assert!(app.send_job.is_none());
        assert!(app.send_accepted_outcomes.is_empty());
        assert_eq!(app.send_amount, "12");
        assert_eq!(app.send_to, "unchanged recipient");
        assert!(app.last_error.is_none());
        assert!(app.send_status.contains("No transaction was submitted"));
        assert!(!control.begin_broadcast());
    }

    #[test]
    fn partially_accepted_batch_reserves_inputs_even_when_later_item_fails() {
        let mut app = DesktopApp::new(Network::Regnet);
        app.send_amount = "100".into();
        app.send_to = "original full payment".into();
        let spent_utxo = UtxoEntry::new(
            Network::Regnet,
            [0x46; 48],
            0,
            1_000,
            vec![0x55; 32],
            0,
            false,
        );
        app.wallet_owned_utxos_cache = vec![spent_utxo.clone()];
        app.wallet_utxos_cache = vec![spent_utxo];
        let (sender, receiver) = mpsc::channel();
        app.send_job = Some(SendJob {
            control: PaymentControl::default(),
            detail: None,
            started_at: Instant::now(),
            stage: SendProgressStage::Broadcasting,
            receiver,
        });
        sender
            .send(SendJobEvent::Accepted(SendOutcome {
                fee_atoms: 100,
                txid: [0x47; 48],
                spent_inputs: vec![([0x46; 48], 0)],
            }))
            .expect("first transaction accepted");
        sender
            .send(SendJobEvent::Finished(Err(String::from(
                "second transaction rejected",
            ))))
            .expect("batch failure");

        app.poll_send_job();

        assert!(app.wallet_owned_utxos_cache.is_empty());
        assert!(app.wallet_utxos_cache.is_empty());
        assert!(app.send_status.contains("second transaction rejected"));
        assert!(app.send_amount.is_empty());
        assert!(app.send_to.is_empty());
        assert!(app.send_status.contains(&hex::encode([0x47; 48])));
    }

    #[test]
    fn build_signed_spend_transaction_omits_dust_change_outputs() {
        let mut wallet = test_wallet(0x6d);
        let spend_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let funding = UtxoEntry::new(
            Network::Regnet,
            [0x31; 48],
            0,
            10_000,
            spend_address.locking_script.clone(),
            24,
            false,
        );

        let fee_atoms = DesktopApp::estimate_fee(Network::Regnet, 1, 1, 1);
        let amount_atoms = funding
            .value_atoms
            .saturating_sub(fee_atoms)
            .saturating_sub(DUST_RELAY_VALUE_ATOMS - 1);
        let tx = build_wallet_test_spend(
            &wallet,
            std::slice::from_ref(&funding),
            [0x22; 32],
            amount_atoms,
            false,
            Some(change_address),
        );

        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].value_atoms, amount_atoms);
    }

    #[test]
    fn select_wallet_utxos_prefers_single_output_when_remaining_change_would_be_dust() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x6eu8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        let exact_fee = DesktopApp::estimate_fee(Network::Regnet, 1, 1, 1);
        let total_input_atoms = 20_000u64;
        let amount_atoms = total_input_atoms
            .saturating_sub(exact_fee)
            .saturating_sub(DUST_RELAY_VALUE_ATOMS - 1);
        let candidates = vec![SpendableWalletUtxo {
            address: address.clone(),
            utxo: UtxoEntry::new(
                Network::Regnet,
                [0x41; 48],
                0,
                total_input_atoms,
                address.locking_script.clone(),
                24,
                false,
            ),
        }];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            amount_atoms,
            false,
            None,
        )
        .expect("selection")
        .expect("plan");

        assert_eq!(plan.output_count, 1);
    }

    #[test]
    fn frozen_coin_control_utxos_are_not_spend_candidates() {
        let _guard = acquire_global_test_lock();
        let root = temp_sandbox_root("coin-control-frozen");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x80);
        let address = wallet.checkout_receive_address();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x80; 48],
            0,
            5 * atoms_per_atho_for_network(Network::Regnet),
            address.locking_script.clone(),
            24,
            false,
        );
        let key = DesktopApp::coin_control_utxo_key(&utxo);
        app.cache_wallet_addresses(vec![address]);
        app.wallet_utxos_cache = vec![utxo];
        app.coin_control_metadata.insert(
            key,
            CoinControlMetadata {
                label: String::from("personal"),
                frozen: true,
                do_not_merge: false,
            },
        );

        let candidates = app
            .spendable_wallet_inputs(&HashSet::new())
            .expect("spendable inputs");
        assert!(candidates.is_empty());
    }

    #[test]
    fn manual_coin_control_plan_spends_all_selected_inputs() {
        let mut wallet = test_wallet(0x81);
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let unit = atoms_per_atho_for_network(Network::Regnet);
        let candidates = vec![
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x81; 48],
                    0,
                    60 * unit,
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: second.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x82; 48],
                    1,
                    60 * unit,
                    second.locking_script.clone(),
                    24,
                    false,
                ),
            },
        ];

        let plan = DesktopApp::plan_from_exact_selected_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            100 * unit,
            false,
            None,
        )
        .expect("manual plan")
        .expect("selected inputs cover spend");

        assert_eq!(plan.utxos.len(), 2);
        assert_eq!(plan.total_input_atoms, 120 * unit);
        assert_eq!(plan.signer_group_count, 2);
    }

    #[test]
    fn coin_control_warnings_flag_mining_reward_merge() {
        let _guard = acquire_global_test_lock();
        let root = temp_sandbox_root("coin-control-warnings");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x82);
        let mining = wallet.checkout_receive_address();
        let personal = wallet.checkout_receive_address();
        let unit = atoms_per_atho_for_network(Network::Regnet);
        let mining_utxo = UtxoEntry::coinbase(
            Network::Regnet,
            [0x83; 48],
            0,
            20 * unit,
            mining.locking_script.clone(),
            120,
        );
        let personal_utxo = UtxoEntry::new(
            Network::Regnet,
            [0x84; 48],
            0,
            10 * unit,
            personal.locking_script.clone(),
            24,
            false,
        );
        app.cache_wallet_addresses(vec![mining, personal]);

        let warnings = app.coin_control_warnings_for_utxos(&[mining_utxo, personal_utxo]);

        assert!(warnings.iter().any(|warning| {
            warning.severity == "High" && warning.message.contains("mining rewards")
        }));
    }

    #[test]
    fn select_wallet_utxos_can_span_multiple_addresses() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x6au8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();

        let candidates = vec![
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x11; 48],
                    0,
                    60 * atoms_per_atho_for_network(Network::Regnet),
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: second.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x22; 48],
                    0,
                    60 * atoms_per_atho_for_network(Network::Regnet),
                    second.locking_script.clone(),
                    24,
                    false,
                ),
            },
        ];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            100 * atoms_per_atho_for_network(Network::Regnet),
            false,
            None,
        )
        .expect("selection");

        let plan = plan.expect("multi-address plan");
        assert_eq!(plan.utxos.len(), 2);
        assert_eq!(plan.signer_group_count, 2);
    }

    #[test]
    fn select_wallet_utxos_accounts_for_multi_recipient_change_output() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x6fu8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        let candidates = vec![SpendableWalletUtxo {
            address: address.clone(),
            utxo: UtxoEntry::new(
                Network::Regnet,
                [0x6f; 48],
                0,
                60 * atoms_per_atho_for_network(Network::Regnet),
                address.locking_script.clone(),
                24,
                false,
            ),
        }];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            2,
            1,
            50 * atoms_per_atho_for_network(Network::Regnet),
            false,
            None,
        )
        .expect("selection")
        .expect("multi-recipient plan");

        assert_eq!(plan.utxos.len(), 1);
        assert_eq!(plan.output_count, 3);
        assert_eq!(plan.signer_group_count, 1);
    }

    #[test]
    fn select_wallet_utxos_accounts_for_multiple_change_outputs() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x70u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        let candidates = vec![SpendableWalletUtxo {
            address: address.clone(),
            utxo: UtxoEntry::new(
                Network::Regnet,
                [0x70; 48],
                0,
                60 * atoms_per_atho_for_network(Network::Regnet),
                address.locking_script.clone(),
                24,
                false,
            ),
        }];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            3,
            50 * atoms_per_atho_for_network(Network::Regnet),
            false,
            None,
        )
        .expect("selection")
        .expect("multi-change plan");

        assert_eq!(plan.utxos.len(), 1);
        assert_eq!(plan.output_count, 4);
    }

    #[test]
    fn select_wallet_utxos_can_use_multiple_inputs_from_one_address() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x6bu8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();

        let candidates = vec![
            SpendableWalletUtxo {
                address: address.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x11; 48],
                    0,
                    60 * atoms_per_atho_for_network(Network::Regnet),
                    address.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: address.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x22; 48],
                    0,
                    60 * atoms_per_atho_for_network(Network::Regnet),
                    address.locking_script.clone(),
                    24,
                    false,
                ),
            },
        ];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            100 * atoms_per_atho_for_network(Network::Regnet),
            false,
            None,
        )
        .expect("selection")
        .expect("single-address plan");

        assert_eq!(plan.utxos.len(), 2);
        assert_eq!(
            plan.total_input_atoms,
            120 * atoms_per_atho_for_network(Network::Regnet)
        );
        assert_eq!(plan.signer_group_count, 1);
    }

    #[test]
    fn select_wallet_utxos_finds_bounded_no_change_subset() {
        let mut wallet =
            Wallet::from_seed(atho_wallet::hd::WalletSeed([0x73; 32]), Network::Regnet);
        let address = wallet.checkout_receive_address();
        let amount_atoms = 100_000;
        let exact_fee = DesktopApp::estimate_fee(Network::Regnet, 2, 1, 1);
        let values = [80_000, 65_000, 35_000 + exact_fee];
        let candidates = values
            .into_iter()
            .enumerate()
            .map(|(index, value_atoms)| SpendableWalletUtxo {
                address: address.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x73; 48],
                    index as u32,
                    value_atoms,
                    address.locking_script.clone(),
                    24,
                    false,
                ),
            })
            .collect();

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            amount_atoms,
            false,
            None,
        )
        .expect("selection")
        .expect("bounded exact-match plan");

        assert_eq!(plan.utxos.len(), 2);
        assert_eq!(plan.output_count, 1);
        assert_eq!(plan.estimated_change_atoms, 0);
        assert_eq!(plan.selection_kind, CoinSelectionKind::ExactMatch);
    }

    #[test]
    fn select_wallet_utxos_prefers_one_address_group_for_equal_input_count() {
        let mut wallet = test_wallet(0x74);
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let amount_atoms = 100_000;
        let candidates = vec![
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x74; 48],
                    0,
                    60_000,
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x75; 48],
                    0,
                    60_000,
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: second.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x76; 48],
                    0,
                    70_000,
                    second.locking_script.clone(),
                    24,
                    false,
                ),
            },
        ];

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            amount_atoms,
            false,
            None,
        )
        .expect("selection")
        .expect("same-address plan");

        assert_eq!(plan.utxos.len(), 2);
        assert_eq!(plan.signer_group_count, 1);
        assert_eq!(plan.selection_kind, CoinSelectionKind::SameAddress);
    }

    #[test]
    fn direct_transaction_shape_estimator_matches_canonical_objects() {
        for profile in [
            atho_core::address::AuthorizationProfile::StandardFalcon512,
            atho_core::address::AuthorizationProfile::HashSlhDsaShake128s,
        ] {
            for (input_count, output_count, signer_group_count) in
                [(1, 1, 1), (4, 2, 1), (4, 3, 3), (128, 16, 8)]
            {
                let inputs = (0..input_count)
                    .map(|index| TxInput {
                        previous_txid: [index as u8; 48],
                        output_index: index as u32,
                        unlocking_script: profile
                            .locking_script(Network::Regnet, &vec![0; profile.public_key_bytes()])
                            .to_vec(),
                    })
                    .collect::<Vec<_>>();
                let outputs = (0..output_count)
                    .map(|_| TxOutput {
                        value_atoms: 1,
                        locking_script: atho_core::address::falcon_locking_script(&[0; 32])
                            .to_vec(),
                    })
                    .collect::<Vec<_>>();
                let mut groups = (0..signer_group_count)
                    .map(|group_index| atho_core::transaction::WitnessSignerGroup {
                        signature: vec![0; profile.signature_bytes()],
                        pubkey: vec![0; profile.public_key_bytes()],
                        input_refs: vec![WitnessInputRef {
                            input_index: group_index as u32,
                            sig_ref_short: [0; 2],
                            witness_commit_ref: [0; 16],
                        }],
                    })
                    .collect::<Vec<_>>();
                for input_index in signer_group_count..input_count {
                    groups[0].input_refs.push(WitnessInputRef {
                        input_index: input_index as u32,
                        sig_ref_short: [0; 2],
                        witness_commit_ref: [0; 16],
                    });
                }
                let primary = groups.remove(0);
                let transaction = Transaction {
                    version: 1,
                    inputs,
                    outputs,
                    lock_time: 0,
                    witness: TxWitness {
                        signature: primary.signature,
                        pubkey: primary.pubkey,
                        input_refs: primary.input_refs,
                        additional_signers: groups,
                    }
                    .canonical_bytes(),
                };
                let estimate = DesktopApp::estimate_transaction_shape_for_profile(
                    Network::Regnet,
                    profile,
                    input_count,
                    output_count,
                    signer_group_count,
                    None,
                );

                assert_eq!(estimate.raw_size_bytes, transaction.full_size_bytes());
                assert_eq!(estimate.vsize_bytes, transaction.vsize_bytes());
                assert_eq!(
                    estimate.fee_atoms,
                    atho_core::consensus::tx_policy::minimum_required_fee_atoms(
                        Network::Regnet,
                        &transaction
                    )
                );
            }
        }
    }

    #[test]
    fn select_wallet_utxos_rejects_oversized_transaction_shapes() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x5du8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        let input_count = 3_000usize;
        let value_atoms = 1_000_000u64;
        let candidates = (0..input_count)
            .map(|index| SpendableWalletUtxo {
                address: address.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x5d; 48],
                    index as u32,
                    value_atoms,
                    address.locking_script.clone(),
                    24,
                    false,
                ),
            })
            .collect::<Vec<_>>();
        let amount_atoms = (input_count as u64 - 1) * value_atoms;

        let plan = DesktopApp::select_wallet_utxos(
            candidates,
            Network::Regnet,
            1,
            1,
            amount_atoms,
            false,
            None,
        )
        .expect("selection");

        assert!(plan.is_none());
        assert!(
            DesktopApp::estimate_transaction_shape(Network::Regnet, input_count, 1, 1)
                .raw_size_bytes
                > MAX_TRANSACTION_RAW_BYTES
        );
        let count_limited =
            DesktopApp::estimate_transaction_shape(Network::Regnet, MAX_STANDARD_INPUTS + 1, 1, 1);
        assert!(count_limited.raw_size_bytes <= MAX_TRANSACTION_RAW_BYTES);
        assert!(!DesktopApp::transaction_shape_is_standard(count_limited));
    }

    #[test]
    fn max_sendable_amount_reserves_required_fee() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x6cu8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();

        let candidates = vec![
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x11; 48],
                    0,
                    25 * atoms_per_atho_for_network(Network::Regnet),
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: first.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x12; 48],
                    0,
                    20 * atoms_per_atho_for_network(Network::Regnet),
                    first.locking_script.clone(),
                    24,
                    false,
                ),
            },
            SpendableWalletUtxo {
                address: second.clone(),
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [0x21; 48],
                    0,
                    60 * atoms_per_atho_for_network(Network::Regnet),
                    second.locking_script.clone(),
                    24,
                    false,
                ),
            },
        ];

        let sendable =
            DesktopApp::max_single_address_sendable_atoms(candidates, Network::Regnet, false);
        let total_atoms = 105 * atoms_per_atho_for_network(Network::Regnet);
        let estimated_fee =
            DesktopApp::estimate_transaction_shape(Network::Regnet, 3, 1, 2).fee_atoms;
        assert_eq!(sendable, total_atoms - estimated_fee);
    }

    #[test]
    fn rewrite_reward_script_keeps_witness_refs_valid() {
        let block = test_block();
        let reward_script = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let rewritten = rewrite_reward_script(&block, &reward_script);

        assert_eq!(
            rewritten.transactions[0].outputs[0].locking_script,
            reward_script
        );
        assert_eq!(
            rewritten.header.witness_root,
            witness_root(&rewritten.transactions)
        );
        for tx in &rewritten.transactions[1..] {
            let witness = tx.witness_payload().expect("witness payload");
            witness.for_each_signer_group(|_, _, input_refs| {
                for input_ref in input_refs {
                    assert_eq!(
                        input_ref.witness_commit_ref,
                        derive_witness_commit_ref(
                            &tx.txid(),
                            &rewritten.header.witness_root,
                            input_ref.input_index,
                        )
                    );
                }
            });
        }
    }

    #[test]
    fn receive_address_rows_mark_used_and_current_addresses() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Testnet,
        );
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let _change = wallet.checkout_change_address();
        let utxo = UtxoEntry::new(
            Network::Testnet,
            [9; 48],
            0,
            12_345,
            first.locking_script.clone(),
            12,
            false,
        );

        let rows = DesktopApp::build_receive_address_rows(
            &wallet.all_addresses(),
            &[utxo],
            &HashSet::new(),
            Some(first.locking_script.clone()),
        );

        assert_eq!(rows.len(), 2);
        assert!(rows[0].used);
        assert!(rows[0].is_current);
        assert_eq!(rows[0].utxo_count, 1);
        assert_eq!(rows[0].total_atoms, 12_345);
        assert!(!rows[1].used);
        assert!(!rows[1].is_current);
        assert_eq!(rows[1].utxo_count, 0);
        assert_eq!(rows[1].total_atoms, 0);
        assert_eq!(rows[0].address.address, first.address);
        assert_eq!(rows[1].address.address, second.address);
    }

    #[test]
    fn receive_address_rows_include_used_change_addresses() {
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[2u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Testnet,
        );
        let first = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        let change_utxo = UtxoEntry::new(
            Network::Testnet,
            [8; 48],
            1,
            54_321,
            change.locking_script.clone(),
            20,
            false,
        );

        let rows = DesktopApp::build_receive_address_rows(
            &wallet.all_addresses(),
            &[change_utxo],
            &HashSet::new(),
            Some(first.locking_script.clone()),
        );

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].address.path.kind, AddressKind::Receive);
        assert_eq!(rows[0].address.address, first.address);
        assert!(rows[0].is_current);
        assert!(!rows[0].used);

        assert_eq!(rows[1].address.path.kind, AddressKind::Change);
        assert_eq!(rows[1].address.address, change.address);
        assert!(rows[1].used);
        assert!(!rows[1].is_current);
        assert_eq!(rows[1].utxo_count, 1);
        assert_eq!(rows[1].total_atoms, 54_321);
    }

    #[test]
    fn slh_receive_row_uses_full_lock_balance_and_common_typo_check() {
        let mut wallet = Wallet::from_mnemonic_with_profile(
            MnemonicPhrase::from_entropy(&[0x6au8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
            WalletProfile::HashSlhDsaShake128s,
        );
        let address = wallet.checkout_receive_address();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x6b; 48],
            0,
            98_765,
            address.locking_script.clone(),
            12,
            false,
        );

        let rows = DesktopApp::build_receive_address_rows(
            &wallet.all_addresses(),
            &[utxo],
            &HashSet::from([address.payment_digest]),
            Some(address.locking_script.clone()),
        );

        assert_eq!(rows.len(), 1);
        assert!(rows[0].used);
        assert!(rows[0].is_current);
        assert_eq!(rows[0].utxo_count, 1);
        assert_eq!(rows[0].total_atoms, 98_765);
        let check = atho_core::address::address_typo_check(&rows[0].address.address)
            .expect("Hash checksum and typo check");
        assert_eq!(check.len(), atho_core::address::TYPO_CHECK_DISPLAY_CHARS);
        assert_eq!(check.as_bytes()[2], b'-');
    }

    #[test]
    fn send_profile_balance_never_combines_authorization_sources() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(Wallet::from_seed(
            atho_wallet::hd::WalletSeed([0x53; 32]),
            Network::Regnet,
        ));
        app.wallet_utxos_cache = vec![
            UtxoEntry::new(
                Network::Regnet,
                [1; 48],
                0,
                10_000,
                atho_core::address::falcon_locking_script(&[1; 32]).to_vec(),
                1,
                false,
            ),
            UtxoEntry::new(
                Network::Regnet,
                [2; 48],
                0,
                20_000,
                slh_locking_script(&[2; 32]).to_vec(),
                1,
                false,
            ),
        ];
        app.wallet_balance_cache = 30_000;
        assert_eq!(app.wallet_balance_atoms(), 30_000);
        assert_eq!(app.active_profile_balance_atoms(), 10_000);
        app.wallet_mut()
            .unwrap()
            .select_profile(WalletProfile::HashSlhDsaShake128s);
        assert_eq!(app.active_profile_balance_atoms(), 20_000);
    }

    #[test]
    fn inactive_hash_recovery_preserves_a_gap_after_non_boundary_activity() {
        use atho_core::address::AuthorizationProfile;
        let mut wallet =
            Wallet::from_seed(atho_wallet::hd::WalletSeed([0x52; 32]), Network::Regnet);
        wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
        let mut address = wallet.checkout_receive_address();
        // The recovery calculation consumes public metadata, not private keys.
        // Activity at index 12 must extend a 16-index window even if 15 is unused.
        address.path.index = 12;
        let used = HashSet::from([address.payment_digest]);
        let target = |window, profile, used: &HashSet<[u8; 32]>| {
            DesktopApp::inactive_profile_recovery_target(
                profile,
                window,
                std::slice::from_ref(&address),
                &[],
                used,
            )
        };
        assert_eq!(
            target(16, AuthorizationProfile::HashSlhDsaShake128s, &used),
            Some(32)
        );
        assert_eq!(
            target(32, AuthorizationProfile::HashSlhDsaShake128s, &used),
            None
        );
        assert_eq!(
            target(16, AuthorizationProfile::StandardFalcon512, &used),
            None
        );
        assert_eq!(
            target(
                16,
                AuthorizationProfile::HashSlhDsaShake128s,
                &HashSet::new()
            ),
            None
        );
        assert_eq!(
            target(
                MAX_WALLET_DISCOVERY_SCAN_LIMIT,
                AuthorizationProfile::HashSlhDsaShake128s,
                &used
            ),
            None
        );
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x12; 48],
            0,
            1234,
            address.locking_script.clone(),
            1,
            false,
        );
        assert_eq!(
            DesktopApp::inactive_profile_recovery_target(
                AuthorizationProfile::HashSlhDsaShake128s,
                16,
                &[address],
                &[utxo],
                &HashSet::new(),
            ),
            Some(32)
        );
    }

    #[test]
    fn spent_historical_address_expands_rotating_reward_scan() {
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[3u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Testnet,
        );
        let addresses = wallet.discovery_addresses_up_to(32);
        let boundary = addresses
            .iter()
            .find(|address| address.path.kind == AddressKind::Receive && address.path.index == 31)
            .expect("boundary receive address");
        let used = HashSet::from([boundary.payment_digest]);

        assert!(DesktopApp::should_expand_wallet_discovery_scan_limit(
            32,
            &addresses,
            &[],
            &used,
        ));
    }

    #[test]
    fn generated_addresses_do_not_invalidate_wallet_scan_progress() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[1u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        );
        let address = wallet.checkout_receive_address();

        let before = app.wallet_scan_nonce;
        app.append_generated_address(address.clone());

        assert_eq!(app.wallet_scan_nonce, before);
        assert!(app
            .wallet_address_digests_cache
            .contains(&address.locking_script));
        assert!(app
            .wallet_addresses_cache
            .iter()
            .any(|row| row.payment_digest == address.payment_digest));
    }

    #[test]
    fn attach_wallet_generates_and_persists_initial_receive_address() {
        let root = temp_sandbox_root("attach-wallet-persist");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x44u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let wallet_path = root.join("wallet.dat");

        assert_eq!(wallet.snapshot.receive_count, 0);
        assert!(wallet.address_book.snapshot().is_empty());

        app.attach_wallet(wallet, wallet_path.to_string_lossy().into_owned());

        let attached = app.wallet_ref().expect("wallet attached");
        assert!(!attached.address_book.snapshot().is_empty());
        assert!(attached.snapshot.receive_count >= 1);
        let current = app
            .current_receive_address
            .as_ref()
            .expect("current receive address");
        assert!(attached.address_book.snapshot().iter().any(|entry| {
            entry.network == Network::Regnet
                && entry.path.kind == current.path.kind
                && entry.path.index == current.path.index
        }));
        assert_eq!(app.receive_address_rows.len(), 1);
        assert_eq!(
            app.receive_address_rows[0].address.payment_digest,
            current.payment_digest
        );

        let persisted =
            Wallet::load_from_datafile(wallet_path.as_path(), "").expect("reload persisted wallet");
        assert!(!persisted.address_book.snapshot().is_empty());
        assert!(persisted.snapshot.receive_count >= 1);
    }

    #[test]
    fn load_or_create_wallet_rejects_wrong_network_wallet() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Testnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x45u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        );

        app.load_or_create_wallet(
            wallet,
            String::from("wallet.dat"),
            None,
            String::new(),
            None,
        );

        assert!(app.wallet_ref().is_none());
        assert!(app.current_wallet_id.is_none());
        assert_eq!(app.send_status, "Wallet network mismatch");
        assert!(app
            .last_error
            .as_deref()
            .expect("error")
            .contains("mainnet"));
    }

    #[test]
    fn startup_auto_open_runs_through_background_wallet_preparation() {
        let root = temp_sandbox_root("startup-auto-open");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet_path = default_wallet_path(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x27u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        DesktopApp::save_wallet_to_path(&wallet, wallet_path.to_string_lossy().as_ref(), "")
            .expect("save wallet");

        let mut app = DesktopApp::new(Network::Regnet);
        assert!(app.wallet.is_none());
        assert!(app.wallet_preparation_job.is_some());
        assert!(app.wallet_readiness_blocks_main_ui());

        wait_until(
            "background wallet auto-open completes",
            &mut app,
            Duration::from_secs(20),
            |app| app.wallet.is_some() && app.wallet_preparation_job.is_none(),
        );
        assert!(app.current_receive_address.is_some());
        assert!(
            app.receive_address_rows.len() >= WALLET_DISCOVERY_SCAN_STEPS[0],
            "prepared wallet addresses must be visible before node RPC is ready"
        );
    }

    #[test]
    fn startup_auto_open_prefers_the_last_opened_non_default_wallet_path() {
        let root = temp_sandbox_root("startup-remembered-wallet");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x37u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let wallet_path = wallet_slot_path(Network::Regnet, 2);
        DesktopApp::save_wallet_to_path(&wallet, wallet_path.to_string_lossy().as_ref(), "")
            .expect("save remembered wallet");

        let mut remembered = DesktopApp::new(Network::Regnet);
        remembered.attach_wallet(wallet, wallet_path.to_string_lossy().into_owned());
        drop(remembered);

        let mut app = DesktopApp::new(Network::Regnet);
        assert_eq!(
            app.open_form.wallet_path,
            wallet_path.to_string_lossy().into_owned()
        );
        wait_until(
            "remembered wallet auto-open completes",
            &mut app,
            // Real Hash key preparation on low-core hosts is not a ten-second SLA.
            Duration::from_secs(30),
            |app| app.wallet.is_some() && app.wallet_preparation_job.is_none(),
        );
        assert_eq!(
            app.wallet_path.as_deref(),
            Some(wallet_path.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn startup_auto_open_falls_back_to_legacy_runtime_wallet_location() {
        let root = temp_sandbox_root("startup-legacy-wallet");
        let home = root.join("home");
        let data = root.join("data");
        let wallet_root = root.join("wallet-home");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x41u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let wallet_path = legacy_default_wallet_path(Network::Regnet);
        DesktopApp::save_wallet_to_path(&wallet, wallet_path.to_string_lossy().as_ref(), "")
            .expect("save legacy wallet");

        let mut app = DesktopApp::new(Network::Regnet);
        assert_eq!(
            app.open_form.wallet_path,
            wallet_path.to_string_lossy().into_owned()
        );
        wait_until(
            "legacy wallet auto-open completes",
            &mut app,
            Duration::from_secs(30),
            |app| app.wallet.is_some() && app.wallet_preparation_job.is_none(),
        );
        assert_eq!(
            app.wallet_path.as_deref(),
            Some(wallet_path.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn startup_auto_open_reports_compact_local_node_timings() {
        let root = temp_sandbox_root("startup-timings");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet_path = default_wallet_path(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x71u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        DesktopApp::save_wallet_to_path(&wallet, wallet_path.to_string_lossy().as_ref(), "")
            .expect("save wallet");

        let started = Instant::now();
        let mut app = DesktopApp::new(Network::Regnet);
        let constructor_elapsed = started.elapsed();

        wait_until(
            "wallet auto-open completes",
            &mut app,
            Duration::from_secs(30),
            |app| app.wallet.is_some() && app.wallet_preparation_job.is_none(),
        );
        let wallet_prepared_elapsed = started.elapsed();

        wait_until(
            "wallet readiness gate clears",
            &mut app,
            Duration::from_secs(10),
            |app| app.wallet.is_some() && !app.wallet_readiness_blocks_main_ui(),
        );
        let shell_ready_elapsed = started.elapsed();

        eprintln!(
            "qt_startup_timings constructor_ms={} wallet_prepared_ms={} shell_ready_ms={}",
            constructor_elapsed.as_millis(),
            wallet_prepared_elapsed.as_millis(),
            shell_ready_elapsed.as_millis()
        );

        assert!(app
            .connection
            .with_local_system_for_test(|_| true)
            .is_some());
        assert!(
            app.last_error.is_none(),
            "unexpected startup error: {:?}",
            app.last_error
        );
    }

    #[test]
    fn apply_wallet_recovery_window_updates_scan_target_and_wallet_setting() {
        let root = temp_sandbox_root("wallet-recovery-window");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x51u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(wallet, String::from("wallet.dat"));

        app.wallet_management_form.restore_gap_limit_input = String::from("2048");
        let message = app
            .apply_wallet_recovery_window_setting()
            .expect("apply recovery window");

        assert!(message.contains("2048"));
        assert_eq!(app.wallet_discovery_scan_limit, 2048);
        assert_eq!(app.wallet_ref().expect("wallet").restore_gap_limit(), 2048);
        assert!(app.wallet_cache_dirty);
    }

    #[test]
    fn psat_signing_is_available_offline_and_warns_before_online_signing() {
        let root = temp_sandbox_root("psat-online-sign-warning");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _offline = EnvVarGuard::set_value("ATHO_QT_OFFLINE", "0");
        let mut wallet = test_wallet(0x60);
        let psat = test_unsigned_psat(&mut wallet);
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(wallet);
        app.psat_document = Some(psat);

        assert!(!app
            .request_loaded_psat_signing()
            .expect("online signing request"));
        assert!(app.psat_online_sign_warning_open);

        app.psat_online_sign_warning_open = false;
        app.offline_mode = true;
        assert!(app
            .request_loaded_psat_signing()
            .expect("offline signing request"));
        assert!(!app.psat_online_sign_warning_open);
    }

    #[test]
    fn psat_signer_adds_extension_writes_complete_file_and_reports_location() {
        let root = temp_sandbox_root("psat-signed-output");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut wallet = test_wallet(0x5f);
        let psat = test_unsigned_psat(&mut wallet);
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(wallet);
        app.psat_document = Some(psat);
        app.offline_mode = true;
        let selected_path = root.join("signed-transaction");
        let saved_path = selected_path.with_extension("psat");

        app.sign_loaded_psat(selected_path)
            .expect("start PSAT signer");
        let started = Instant::now();
        while app.psat_job.is_some() && started.elapsed() < Duration::from_secs(10) {
            app.poll_psat_job();
            thread::sleep(Duration::from_millis(20));
        }

        assert!(app.psat_job.is_none());
        assert!(saved_path.is_file());
        assert!(Psat::read(&saved_path)
            .expect("read signed PSAT")
            .is_complete());
        assert!(app
            .psat_status
            .contains(saved_path.to_string_lossy().as_ref()));
        assert_eq!(
            app.client_notice
                .as_ref()
                .and_then(|notice| notice.reveal_path.as_deref()),
            Some(saved_path.as_path())
        );
    }

    #[test]
    fn export_wallet_backup_writes_index_metadata() {
        let root = temp_sandbox_root("backup-metadata");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x61u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let _ = wallet.checkout_receive_address();
        let _ = wallet.checkout_change_address();
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );
        app.wallet_management_form.restore_gap_limit_input = String::from("2048");
        app.apply_wallet_recovery_window_setting()
            .expect("apply recovery window");

        let backup_path = root.join("wallet.dat.backup");
        app.export_wallet_backup(
            backup_path.to_string_lossy().as_ref(),
            "backup-test-passphrase",
        )
        .expect("export backup");

        let metadata_path = PathBuf::from(format!("{}.meta.json", backup_path.to_string_lossy()));
        let metadata_bytes = fs::read(metadata_path).expect("read metadata");
        let metadata: WalletBackupMetadata =
            serde_json::from_slice(&metadata_bytes).expect("parse metadata");
        assert_eq!(metadata.network, Network::Regnet.id());
        assert_eq!(metadata.configured_recovery_window, 2048);
        assert_eq!(metadata.highest_generated_receive_index, Some(0));
        assert!(metadata.receive_keypool_queued > 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(PathBuf::from(format!(
                    "{}.meta.json",
                    backup_path.to_string_lossy()
                )))
                .unwrap()
                .permissions()
                .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn export_wallet_backup_rejects_empty_passphrase() {
        let root = temp_sandbox_root("backup-empty-passphrase");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let app = DesktopApp::new(Network::Regnet);
        let backup_path = root.join("wallet.dat.backup");

        let error = app
            .export_wallet_backup(backup_path.to_string_lossy().as_ref(), "")
            .expect_err("empty backup passphrase must be rejected");

        assert!(error.contains("non-empty passphrase"));
        assert!(!backup_path.exists());
    }

    #[test]
    fn export_wallet_backup_uses_extensionless_destination_as_exact_file() {
        let root = temp_sandbox_root("backup-exact-path");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x62u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );
        let destination = root.join("flash-drive-backup");

        app.export_wallet_backup(
            destination.to_string_lossy().as_ref(),
            "backup-test-passphrase",
        )
        .expect("export exact backup path");

        assert!(destination.is_file());
        assert!(!destination.join(Wallet::datafile_name()).exists());
        assert!(PathBuf::from(format!("{}.meta.json", destination.to_string_lossy())).is_file());
    }

    #[test]
    fn offline_receive_address_export_reserves_wallet_indexes_and_locks_list() {
        let root = temp_sandbox_root("offline-address-export");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet_path = root.join("wallet.datafile");
        let wallet = test_wallet(0x6a);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                "wallet-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save encrypted wallet");
        app.load_or_create_wallet(
            wallet,
            wallet_path.to_string_lossy().into_owned(),
            None,
            String::from("wallet-password"),
            None,
        );
        let first_index = app.wallet_ref().expect("wallet").next_indices().0;
        let destination = root.join("public-receive-addresses.txt");
        app.offline_address_export_form.address_count = String::from("3");

        app.start_offline_receive_address_export(destination.to_string_lossy().into_owned())
            .expect("start address export");
        let started = Instant::now();
        while app.offline_address_export_job.is_some()
            && started.elapsed() < Duration::from_secs(10)
        {
            app.poll_offline_address_export_job();
            thread::sleep(Duration::from_millis(20));
        }

        assert!(app.offline_address_export_job.is_none());
        assert!(
            app.last_error.is_none(),
            "unexpected error: {:?}",
            app.last_error
        );
        assert!(destination.is_file());
        let document = fs::read_to_string(&destination).expect("read public list");
        assert!(document.contains("PUBLIC DATA ONLY"));
        assert!(document.contains("[ START ADDRESS 0001"));
        assert!(document.contains("[ END ADDRESS 0003"));
        assert_eq!(document.matches("Address check: ").count(), 3);
        assert!(document.contains("Address-list SHA3-256:"));
        assert!(!document.contains("recovery phrase:"));
        assert_eq!(
            app.wallet_ref().expect("updated wallet").next_indices().0,
            first_index + 3
        );
        let persisted = Wallet::load_from_datafile_with_iterations(
            &wallet_path,
            "wallet-password",
            TEST_WALLET_DATAFILE_ITERATIONS,
        )
        .expect("reload reserved indexes");
        assert_eq!(persisted.next_indices().0, first_index + 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(destination).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
    }

    #[test]
    fn encrypted_backup_worker_reports_wrong_wallet_password_and_writes_nothing() {
        let root = temp_sandbox_root("backup-wrong-password-feedback");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet_path = root.join("wallet.datafile");
        let wallet = test_wallet(0x6b);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                "correct-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save encrypted wallet");
        app.load_or_create_wallet(
            wallet,
            wallet_path.to_string_lossy().into_owned(),
            None,
            String::from("correct-password"),
            None,
        );
        let destination = root.join("must-not-exist.backup");
        app.open_encrypted_backup_dialog(destination.to_string_lossy().into_owned());
        app.encrypted_backup_form.current_password = String::from("wrong-password");
        app.encrypted_backup_form.use_separate_password = true;
        app.encrypted_backup_form.backup_password = String::from("new-backup-password");
        app.encrypted_backup_form.backup_password_confirm = String::from("new-backup-password");

        app.submit_encrypted_backup_export()
            .expect("start backup worker");
        let started = Instant::now();
        while app.encrypted_backup_job.is_some() && started.elapsed() < Duration::from_secs(10) {
            app.poll_encrypted_backup_job();
            thread::sleep(Duration::from_millis(20));
        }

        assert!(app.encrypted_backup_job.is_none());
        assert!(!destination.exists());
        assert_eq!(
            app.encrypted_backup_form.error_message,
            "The wallet password is incorrect, or the selected wallet file is damaged."
        );
        assert!(app
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("password")));
    }

    #[test]
    fn encrypted_backup_worker_adds_extension_and_saves_verified_file() {
        let root = temp_sandbox_root("backup-worker-exact-path");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet_path = root.join("wallet.datafile");
        let wallet = test_wallet(0x6c);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                "current-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save encrypted wallet");
        app.load_or_create_wallet(
            wallet,
            wallet_path.to_string_lossy().into_owned(),
            None,
            String::from("current-password"),
            None,
        );
        let selected_destination = root.join("selected-flash-drive-file");
        let destination = selected_destination.with_extension("backup");
        app.open_encrypted_backup_dialog(selected_destination.to_string_lossy().into_owned());
        app.encrypted_backup_form.current_password = String::from("current-password");
        app.encrypted_backup_form.use_separate_password = true;
        app.encrypted_backup_form.backup_password = String::from("backup-password");
        app.encrypted_backup_form.backup_password_confirm = String::from("backup-password");

        app.submit_encrypted_backup_export()
            .expect("start backup worker");
        let started = Instant::now();
        while app.encrypted_backup_job.is_some() && started.elapsed() < Duration::from_secs(10) {
            app.poll_encrypted_backup_job();
            thread::sleep(Duration::from_millis(20));
        }

        assert!(app.encrypted_backup_job.is_none());
        assert!(
            app.last_error.is_none(),
            "unexpected error: {:?}",
            app.last_error
        );
        assert!(destination.is_file());
        assert!(PathBuf::from(format!("{}.meta.json", destination.to_string_lossy())).is_file());
        assert_eq!(
            app.client_notice
                .as_ref()
                .and_then(|notice| notice.reveal_path.as_deref()),
            Some(destination.as_path())
        );
        let restored = Wallet::load_from_datafile_with_iterations(
            &destination,
            "backup-password",
            TEST_WALLET_DATAFILE_ITERATIONS,
        )
        .expect("verify exported backup password");
        assert_eq!(
            restored.wallet_fingerprint(),
            app.wallet_ref()
                .expect("active wallet")
                .wallet_fingerprint()
        );
    }

    #[test]
    fn encrypted_backup_defaults_to_the_current_wallet_password() {
        let root = temp_sandbox_root("backup-current-password-default");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet_path = root.join("wallet.datafile");
        let wallet = test_wallet(0x6d);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                "current-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save encrypted wallet");
        app.load_or_create_wallet(
            wallet,
            wallet_path.to_string_lossy().into_owned(),
            None,
            String::from("current-password"),
            None,
        );
        let destination = root.join("same-password.backup");
        app.open_encrypted_backup_dialog(destination.to_string_lossy().into_owned());
        app.encrypted_backup_form.current_password = String::from("current-password");

        app.submit_encrypted_backup_export()
            .expect("start backup worker");
        let started = Instant::now();
        while app.encrypted_backup_job.is_some() && started.elapsed() < Duration::from_secs(10) {
            app.poll_encrypted_backup_job();
            thread::sleep(Duration::from_millis(20));
        }

        assert!(app.encrypted_backup_job.is_none());
        assert!(
            app.last_error.is_none(),
            "unexpected error: {:?}",
            app.last_error
        );
        let restored = Wallet::load_from_datafile_with_iterations(
            &destination,
            "current-password",
            TEST_WALLET_DATAFILE_ITERATIONS,
        )
        .expect("backup keeps current password by default");
        assert_eq!(
            restored.wallet_fingerprint(),
            app.wallet_ref()
                .expect("active wallet")
                .wallet_fingerprint()
        );
    }

    #[test]
    fn export_node_privacy_report_writes_public_identity_only() {
        let root = temp_sandbox_root("node-privacy-report");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.view_model.network_privacy = atho_rpc::response::NetworkPrivacyStatus {
            status: String::from("active"),
            node_id_hex: String::from("abc123"),
            node_public_key_hex: String::from("feedface"),
            node_identity_path: root
                .join("node-identity.json")
                .to_string_lossy()
                .into_owned(),
            transport_encryption_required: true,
            node_identity_auth_enabled: true,
            directional_rekey_enabled: true,
            encrypted_feature_negotiation: true,
            tx_origin_batching_enabled: true,
            ..Default::default()
        };

        let report_path = root.join("node-privacy.txt");
        app.export_node_privacy_report(report_path.to_string_lossy().as_ref())
            .expect("export node privacy report");

        let report = fs::read_to_string(report_path).expect("read report");
        assert!(report.contains("Local node ID: abc123"));
        assert!(report.contains("Local node public key: feedface"));
        assert!(!report.contains("secret_key_hex"));
    }

    #[test]
    fn export_wallet_recovery_phrase_qr_writes_png_file() {
        let root = temp_sandbox_root("recovery-qr");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x63u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        let export_path = root.join("wallet.recovery-phrase.qr.png");
        app.export_wallet_recovery_phrase_qr(export_path.to_string_lossy().as_ref())
            .expect("export phrase qr");

        let bytes = fs::read(export_path).expect("read qr");
        assert!(bytes.len() > 8);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let image = image::load_from_memory(&bytes)
            .expect("decode QR")
            .to_rgba8();
        assert!(image.pixels().any(|pixel| pixel.0 == QR_EXPORT_MODULE_RED));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(root.join("wallet.recovery-phrase.qr.png"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn export_receive_address_qr_writes_png_file() {
        let root = temp_sandbox_root("receive-qr");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x64u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        let export_path = root.join("wallet.receive.qr.png");
        app.export_receive_address_qr(export_path.to_string_lossy().as_ref(), &address.address)
            .expect("export receive qr");

        let bytes = fs::read(export_path).expect("read qr");
        assert!(bytes.len() > 8);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let image = image::load_from_memory(&bytes)
            .expect("decode QR")
            .to_rgba8();
        assert!(image
            .pixels()
            .any(|pixel| pixel.0 == QR_EXPORT_MODULE_BLACK));
        assert!(!image.pixels().any(|pixel| pixel.0 == QR_EXPORT_MODULE_RED));
    }

    #[test]
    fn export_wallet_recovery_phrase_qr_appends_png_extension_when_missing() {
        let root = temp_sandbox_root("recovery-qr-no-ext");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x67u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        let export_path = root.join("wallet.recovery-phrase.qr");
        app.export_wallet_recovery_phrase_qr(export_path.to_string_lossy().as_ref())
            .expect("export phrase qr");

        let bytes = fs::read(export_path.with_extension("png")).expect("read qr");
        assert!(bytes.len() > 8);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn export_receive_address_qr_appends_png_extension_when_missing() {
        let root = temp_sandbox_root("receive-qr-no-ext");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x68u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let address = wallet.checkout_receive_address();
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        let export_path = root.join("wallet.receive.qr");
        app.export_receive_address_qr(export_path.to_string_lossy().as_ref(), &address.address)
            .expect("export receive qr");

        let bytes = fs::read(export_path.with_extension("png")).expect("read qr");
        assert!(bytes.len() > 8);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn begin_wallet_switch_requests_miner_stop_before_loading_target_wallet() {
        let root = temp_sandbox_root("switch-wallet-stops-miner");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let mut app = DesktopApp::new(Network::Regnet);
        let current_wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x65u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(
            current_wallet,
            root.join("wallet-current").to_string_lossy().into_owned(),
        );

        let target_wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x66u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let target_path = root.join("wallet-target");
        DesktopApp::save_wallet_to_path(&target_wallet, target_path.to_string_lossy().as_ref(), "")
            .expect("save target wallet");

        let (_sender, receiver) = mpsc::channel();
        let stop_requested = Arc::new(AtomicBool::new(false));
        let mining_stop_requested = Arc::new(AtomicBool::new(false));
        app.mining_job = Some(MiningJob {
            started_at: Instant::now(),
            stop_requested: Arc::clone(&stop_requested),
            mining_stop_requested: Arc::clone(&mining_stop_requested),
            receiver,
        });
        app.ui_state.generate_coins = true;
        app.mining_status = String::from("Running");

        app.begin_wallet_switch(target_path.to_string_lossy().as_ref())
            .expect("switch wallet");

        assert!(stop_requested.load(Ordering::Acquire));
        assert!(mining_stop_requested.load(Ordering::Acquire));
        assert!(!app.ui_state.generate_coins);
        assert_eq!(app.mining_status, "Stopping miner");
        assert!(app.wallet_locked);
        assert!(app.wallet.is_none());
        assert!(app.wallet_path.is_some());
    }

    #[test]
    fn encrypted_wallet_switch_locks_current_wallet_and_opens_password_modal() {
        let root = temp_sandbox_root("switch-encrypted-wallet");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let current_path = root.join("current.datafile");
        app.attach_wallet(
            test_wallet(0x63),
            current_path.to_string_lossy().into_owned(),
        );
        app.view_model.running = true;
        let target_path = root.join("target.datafile");
        test_wallet(0x64)
            .save_to_datafile_with_iterations(
                &target_path,
                "target-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save encrypted target");

        app.begin_wallet_switch(target_path.to_string_lossy().as_ref())
            .expect("begin encrypted switch");

        assert!(app.wallet_locked);
        assert!(app.wallet.is_none());
        assert!(app.view_model.running);
        assert!(app.wallet_unlock_form.open);
        assert_eq!(
            app.wallet_unlock_form.wallet_path,
            target_path.to_string_lossy()
        );
        assert_eq!(
            app.wallet_path.as_deref(),
            Some(current_path.to_string_lossy().as_ref())
        );

        app.wallet_unlock_form.password = String::from("target-password");
        app.submit_wallet_unlock().expect("submit target password");
        wait_until(
            "encrypted wallet switch completes",
            &mut app,
            Duration::from_secs(120),
            |app| app.wallet.is_some() && app.wallet_preparation_job.is_none(),
        );
        assert!(!app.wallet_locked);
        assert_eq!(
            app.wallet_path.as_deref(),
            Some(target_path.to_string_lossy().as_ref())
        );
        assert!(app.wallet_session_password.is_some());
    }

    #[test]
    fn locking_wallet_preserves_node_shell_state_and_prompts_before_send() {
        let root = temp_sandbox_root("wallet-lock-shell-state");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet_path = root.join("wallet.datafile");
        app.attach_wallet(
            test_wallet(0x65),
            wallet_path.to_string_lossy().into_owned(),
        );
        app.current_wallet_name = Some(String::from("Daily Wallet"));
        app.view_model.running = true;
        app.view_model.block_count = 42;
        app.wallet_balance_cache = 123_456;
        let cached_address_locks = app
            .wallet_addresses_cache
            .iter()
            .map(|address| address.locking_script.clone())
            .collect::<Vec<_>>();
        let (_mining_sender, mining_receiver) = mpsc::channel();
        let stop_requested = Arc::new(AtomicBool::new(false));
        let mining_stop_requested = Arc::new(AtomicBool::new(false));
        app.mining_job = Some(MiningJob {
            started_at: Instant::now(),
            stop_requested: Arc::clone(&stop_requested),
            mining_stop_requested: Arc::clone(&mining_stop_requested),
            receiver: mining_receiver,
        });
        app.ui_state.generate_coins = true;
        app.mining_status = String::from("Running");

        app.lock_active_wallet("Wallet locked");

        assert!(app.wallet_locked);
        assert!(app.wallet.is_none());
        assert!(app.wallet_session_password.is_none());
        assert_eq!(
            app.wallet_path.as_deref(),
            Some(wallet_path.to_string_lossy().as_ref())
        );
        assert_eq!(app.wallet_display_name(), "Daily Wallet");
        assert!(app.view_model.running);
        assert_eq!(app.view_model.block_count, 42);
        assert_eq!(app.wallet_balance_cache, 123_456);
        assert!(app.wallet_addresses_cache.len() >= cached_address_locks.len());
        assert!(cached_address_locks
            .iter()
            .all(|digest| app.wallet_address_digests_cache.contains(digest)));
        assert!(app.wallet_public_view_available());
        assert!(app.mining_job.is_some());
        assert!(app.ui_state.generate_coins);
        assert!(!stop_requested.load(Ordering::Acquire));
        assert!(!mining_stop_requested.load(Ordering::Acquire));

        let error = app
            .begin_send_fee_confirmation()
            .expect_err("locked send requires authentication");
        assert!(error.contains("Unlock"));
        assert!(app.wallet_unlock_form.open);
        assert_eq!(
            app.wallet_unlock_form.wallet_path,
            wallet_path.to_string_lossy()
        );
    }

    #[test]
    fn receive_address_qr_path_prefers_request_label_when_present() {
        let request = ReceiveRequestRecord {
            sequence: 7,
            label: String::from("Primary Miner Wallet"),
            message: String::new(),
            amount_atoms: None,
            address: String::from("T8WWyujuhXSA7KWKSeVyu9SD94bx2q2FJtAsAXC6N26uT7zTenm"),
        };

        let path = receive_address_qr_path(
            "/tmp/atho-wallet/data",
            Some(4),
            &request.address,
            Some(&request),
        );

        assert!(path.ends_with(".request-primary-miner-wallet.qr.png"));
    }

    #[test]
    fn create_receive_request_preserves_label_even_after_address_generation_clears_form() {
        let root = temp_sandbox_root("receive-request-label");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x69u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        app.receive_label = String::from("Primary payout");
        app.receive_amount = String::from("100000000");
        app.receive_message = String::from("Test invoice");

        app.create_receive_request();

        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(30) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            app.wallet_preparation_job.is_none(),
            "receive preparation timed out"
        );

        let request = app.selected_receive_request().expect("selected request");
        assert_eq!(request.label, "Primary payout");
        assert_eq!(request.amount_atoms, Some(100_000_000));
        assert_eq!(request.message, "Test invoice");
        assert_eq!(app.receive_label, "");
    }

    #[test]
    fn mining_reward_script_falls_back_to_last_receive_address() {
        let root = temp_sandbox_root("mining-reward-script-fallback");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        let mut wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[2u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        );
        let _first = wallet.checkout_receive_address();
        let last = wallet.checkout_receive_address();
        app.wallet = Some(wallet);
        app.current_receive_address = None;
        app.node_settings_form.mining_reward_address.clear();

        let reward_script = app.mining_reward_script().expect("reward script");

        assert_eq!(reward_script, last.locking_script.clone());
        assert_eq!(
            app.current_receive_address
                .as_ref()
                .expect("current receive address")
                .payment_digest,
            last.payment_digest
        );
    }

    #[test]
    fn mining_reward_target_replaces_stale_configured_address_with_loaded_wallet() {
        let root = temp_sandbox_root("mining-reward-target-stale");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut stale_wallet = test_wallet(0x31);
        let stale_address = stale_wallet.checkout_receive_address();
        let mut active_wallet = test_wallet(0x32);
        let active_address = active_wallet.checkout_receive_address();
        app.wallet = Some(active_wallet);
        app.current_receive_address = Some(active_address.clone());
        app.node_settings_form.mining_reward_address = stale_address.address;

        let target = app.mining_reward_target().expect("mining reward target");

        assert_eq!(target.address, active_address.address);
        assert_eq!(target.locking_script, active_address.locking_script.clone());
        assert_eq!(
            app.node_settings_form.mining_reward_address,
            active_address.address
        );
    }

    #[test]
    fn attach_wallet_persists_loaded_wallet_as_mining_reward_address() {
        let root = temp_sandbox_root("attach-wallet-mining-reward");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut stale_wallet = test_wallet(0x34);
        let stale_address = stale_wallet.checkout_receive_address();
        app.node_settings_form.mining_reward_address = stale_address.address;

        let wallet = test_wallet(0x35);
        app.attach_wallet(
            wallet,
            root.join("wallet.dat").to_string_lossy().into_owned(),
        );

        let current = app
            .current_receive_address
            .as_ref()
            .expect("current receive address");
        let persisted =
            fs::read_to_string(atho_node::config::NodeConfig::config_file_path()).expect("config");
        assert_eq!(
            app.node_settings_form.mining_reward_address,
            current.address
        );
        assert!(
            persisted.contains(&format!("miningrewardaddress={}", current.address)),
            "unexpected config contents:\n{persisted}"
        );
    }

    #[test]
    fn mining_reward_target_keeps_configured_address_when_no_wallet_is_loaded() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x33);
        let configured_address = wallet.checkout_receive_address();
        app.wallet = None;
        app.current_receive_address = None;
        app.approved_mining_reward_address = configured_address.address.clone();
        app.node_settings_form.mining_reward_address = configured_address.address.clone();

        let target = app.mining_reward_target().expect("mining reward target");

        assert_eq!(target.address, configured_address.address);
        assert_eq!(
            target.locking_script,
            configured_address.locking_script.clone()
        );
    }

    #[test]
    fn node_settings_save_connectivity_choices_to_isolated_operator_config() {
        let root = temp_sandbox_root("node-settings-port-mapping");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);

        app.node_settings_form.auto_port_mapping = true;
        app.node_settings_form.manual_peer_addresses =
            String::from("NODE.community.example.\n127.0.0.1:9300");
        app.node_settings_form.dns_seed_hosts = String::from("SEED.community.example.");
        app.node_settings_form.advertise_addresses = String::from("node-public.community.example");
        app.save_node_settings().expect("save enabled mapping");
        let config_path = atho_node::config::NodeConfig::config_file_path();
        let config_text = fs::read_to_string(&config_path).expect("operator config");
        assert!(config_text.contains("portmapping=1"));
        assert!(config_text.contains("peers=node.community.example:9200,127.0.0.1:9300"));
        assert!(config_text.contains("dnsseeds=seed.community.example"));
        assert!(config_text.contains("advertiseaddr=node-public.community.example:9200"));

        app.node_settings_form.auto_port_mapping = false;
        app.save_node_settings().expect("save disabled mapping");
        assert!(fs::read_to_string(&config_path)
            .expect("operator config")
            .contains("portmapping=0"));
    }

    #[test]
    fn locked_wallet_mining_uses_only_cached_wallet_addresses_and_rotates_in_order() {
        let root = temp_sandbox_root("locked-wallet-mining-addresses");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x73);
        let first = wallet.checkout_receive_address_with_label(None);
        let second = wallet.checkout_receive_address_with_label(None);
        wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
        let hash = wallet.checkout_receive_address();
        wallet.select_profile(WalletProfile::StandardFalcon512);
        app.wallet_path = Some(root.join("wallet.datafile").to_string_lossy().into_owned());
        app.wallet = Some(wallet);
        app.current_receive_address = Some(first.clone());
        app.cache_wallet_addresses(vec![first.clone(), hash, second.clone()]);
        app.node_settings_form.mining_reward_address = first.address.clone();
        app.lock_active_wallet("Wallet locked");

        let mut external_wallet =
            Wallet::from_seed(atho_wallet::hd::WalletSeed([0x74; 32]), Network::Regnet);
        let external = external_wallet.checkout_receive_address_with_label(None);
        app.node_settings_form.mining_reward_address = external.address.clone();
        let target = app
            .mining_reward_target()
            .expect("locked mining falls back to a wallet-owned address");
        assert_eq!(target.address, first.address);
        assert_ne!(target.address, external.address);

        app.node_settings_form.mining_reward_address = external.address;
        assert!(app
            .save_node_settings()
            .expect_err("locked wallet cannot stage an external reward address")
            .contains("Unlock"));

        app.ui_state.rotate_coinbase_address = true;
        let mut owned_receive_addresses = app
            .wallet_addresses_cache
            .iter()
            .filter(|address| {
                address.path.kind == AddressKind::Receive && address.profile == first.profile
            })
            .cloned()
            .collect::<Vec<_>>();
        owned_receive_addresses.sort_by_key(|address| (address.path.account, address.path.index));
        owned_receive_addresses.dedup_by_key(|address| address.locking_script.clone());
        let first_index = owned_receive_addresses
            .iter()
            .position(|address| address.payment_digest == first.payment_digest)
            .expect("first address remains in locked public cache");
        assert_eq!(
            owned_receive_addresses[(first_index + 1) % owned_receive_addresses.len()].address,
            second.address
        );
        for offset in 1..=owned_receive_addresses.len() {
            app.advance_coinbase_reward_address();
            assert_eq!(
                app.current_receive_address.as_ref().unwrap().address,
                owned_receive_addresses[(first_index + offset) % owned_receive_addresses.len()]
                    .address
            );
        }
    }

    #[test]
    fn transaction_submission_consensus_identity_requires_the_expected_genesis() {
        let expected = hex::encode(genesis_hash(Network::Regnet));
        DesktopApp::validate_node_consensus_identity(
            Network::Regnet,
            &serde_json::json!({ "genesis_hash": expected }),
        )
        .expect("matching consensus identity");

        let mismatch = DesktopApp::validate_node_consensus_identity(
            Network::Regnet,
            &serde_json::json!({ "genesis_hash": hex::encode([0xabu8; 48]) }),
        )
        .expect_err("mismatched consensus identity");
        assert!(mismatch.contains("different atho-regnet consensus identities"));

        let missing =
            DesktopApp::validate_node_consensus_identity(Network::Regnet, &serde_json::json!({}))
                .expect_err("missing consensus identity");
        assert!(missing.contains("did not report"));
    }

    #[test]
    fn loop_mining_pauses_without_losing_user_intent_during_sync() {
        let root = temp_sandbox_root("mining-blocked-chain-sync");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x47u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        app.attach_wallet(wallet, String::from("wallet.dat"));
        app.ui_state.connected = true;
        app.view_model.running = true;
        app.view_model.headers_synced = false;
        app.view_model.block_count = 3;
        app.view_model.sync_best_height = 10;
        app.ui_state.generate_coins = true;

        let reason = app
            .wallet_mining_block_reason()
            .expect("mining block reason");
        assert!(reason.contains("synchronizing"));

        app.start_mining_job();

        assert!(app.mining_job.is_none());
        assert!(app.ui_state.generate_coins);
        assert!(app.mining_retry_after.is_some());
        assert!(
            app.mining_status.contains("synchronizing"),
            "unexpected mining status: {}",
            app.mining_status
        );
    }

    #[test]
    fn mining_template_goes_stale_when_network_target_moves_ahead() {
        let previous_block_hash = [0x41; 48];
        let tip = MiningTemplateTip {
            height: 8,
            previous_block_hash,
        };
        let status = NodeStatus {
            network: Network::Testnet,
            block_count: 7,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: previous_block_hash,
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x42; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 9,
            timestamp_status: atho_rpc::response::BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..Default::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                safe_to_mine: true,
                safe_to_serve: true,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let stale = mining_template_stale_status_for_node(tip, &status)
            .expect("advertised target above local height should invalidate mining work");
        assert_eq!(stale.current_height, 7);
        assert_eq!(stale.current_tip_hash, previous_block_hash);
        assert_eq!(stale.sync_target_height, 9);
        assert!(stale.headers_synced);
        assert!(stale.safe_to_mine);
    }

    #[test]
    fn stale_mined_block_submit_refreshes_template_instead_of_failing() {
        let root = temp_sandbox_root("stale-mined-block");
        let data = root.join("data");
        fs::create_dir_all(&data).expect("data");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let connection = ReadOnlyNodeConnection::new(Network::Regnet);
        assert!(connection.status().running);
        assert_eq!(connection.status().block_count, 0);

        let template = match connection.request(RpcRequest::GetBlockTemplate) {
            RpcResponse::BlockTemplate(template) => template,
            other => panic!("expected block template, got {other:?}"),
        };
        let template_tip = MiningTemplateTip::from(&template);
        let node_status = match connection.request(RpcRequest::GetNodeStatus) {
            RpcResponse::NodeStatus(status) => status,
            other => panic!("expected node status, got {other:?}"),
        };
        assert!(mining_template_stale_status_for_node(template_tip, &node_status).is_none());

        let stale_block = Miner::new(1).solve_block(template.block);
        let stale_block_hash = stale_block.header.block_hash();
        let _competing_hash = mine_local_block(&connection);

        let node_status = match connection.request(RpcRequest::GetNodeStatus) {
            RpcResponse::NodeStatus(status) => status,
            other => panic!("expected node status, got {other:?}"),
        };
        let stale_status = mining_template_stale_status_for_node(template_tip, &node_status)
            .expect("template should be stale after a competing block advances the tip");
        assert_eq!(stale_status.current_height, 1);
        assert_eq!(stale_status.sync_target_height, 1);

        let response = connection.request(RpcRequest::SubmitBlock(stale_block));
        let error = match response {
            RpcResponse::Error(error) => error,
            other => panic!("expected stale block-height error, got {other:?}"),
        };
        assert!(is_invalid_block_height_error(&error));

        match mined_block_submit_error_result(&connection, template_tip, stale_block_hash, error) {
            MiningJobResult::StaleTemplate(stale) => {
                assert_eq!(stale.height, template_tip.height);
                assert_eq!(stale.previous_block_hash, template_tip.previous_block_hash);
                assert_eq!(stale.current_height, Some(1));
                assert_eq!(stale.sync_target_height, Some(1));
                assert_eq!(stale.headers_synced, Some(true));
                assert_eq!(stale.safe_to_mine, Some(true));
                assert_eq!(stale.solved_block_hash, Some(stale_block_hash));
            }
            other => panic!("expected stale-template retry, got {other:?}"),
        }
    }

    #[test]
    fn wallet_scan_waits_for_rpc_readiness() {
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "1");
        let _clear_local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "0");

        let mut app = DesktopApp::new(Network::Mainnet);
        app.connection =
            ReadOnlyNodeConnection::with_rpc_address(Network::Mainnet, String::from("127.0.0.1:1"));
        app.status_monitor = app
            .connection
            .spawn_status_monitor(Duration::from_millis(5));
        app.apply_connection_status(app.connection.status());
        app.wallet = Some(Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[3u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        ));
        app.wallet_cache_dirty = true;
        app.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        app.refresh_wallet_cache_if_needed();

        assert!(!app.wallet_scan_rpc_ready());
        assert!(app.wallet_scan_job.is_none());
        assert!(app.wallet_cache_dirty);
    }

    #[test]
    fn wallet_scan_waits_for_public_network_to_finish_syncing() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        app.wallet = Some(Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[5u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        ));
        app.wallet_cache_dirty = true;
        app.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        let unsynced = ConnectionStatus {
            network: Network::Mainnet,
            rpc_address: String::from("127.0.0.1:18444"),
            block_count: 42,
            blockchain_size_bytes: 0,
            tip_hash: [0x42; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0; 32],
            peer_count: 1,
            inbound_peer_count: 0,
            outbound_peer_count: 1,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: false,
            sync_best_height: 100,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        };
        app.apply_connection_status(unsynced.clone());

        app.refresh_wallet_cache_if_needed();

        assert!(!app.wallet_scan_rpc_ready());
        assert!(app.wallet_scan_job.is_none());
        assert!(app.wallet_cache_dirty);

        app.apply_connection_status(ConnectionStatus {
            block_count: 100,
            safe_to_serve: true,
            sync_best_height: 100,
            ..unsynced
        });
        assert!(app.wallet_scan_rpc_ready());
    }

    #[test]
    fn clearing_wallet_state_cancels_inflight_wallet_scan() {
        let mut app = DesktopApp::new(Network::Regnet);
        let (_sender, receiver) = mpsc::channel();
        let cancel_requested = Arc::new(AtomicBool::new(false));
        app.wallet_scan_job = Some(WalletScanJob {
            started_at: Instant::now(),
            cancel_requested: Arc::clone(&cancel_requested),
            receiver,
        });

        app.clear_wallet_state();

        assert!(cancel_requested.load(Ordering::Acquire));
        assert!(app.wallet_scan_job.is_none());
    }

    #[test]
    fn wallet_readiness_gate_releases_when_rpc_is_not_ready() {
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "1");
        let _clear_local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "0");

        let mut app = DesktopApp::new(Network::Mainnet);
        app.connection =
            ReadOnlyNodeConnection::with_rpc_address(Network::Mainnet, String::from("127.0.0.1:1"));
        app.status_monitor = app
            .connection
            .spawn_status_monitor(Duration::from_millis(5));
        app.apply_connection_status(app.connection.status());
        app.wallet = Some(Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[4u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        ));
        app.wallet_cache_dirty = true;
        app.wallet_readiness_gate_active = true;
        app.last_wallet_refresh_at = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        app.refresh_wallet_cache_if_needed();

        assert!(!app.wallet_scan_rpc_ready());
        assert!(app.wallet_scan_job.is_none());
        assert!(app.wallet_cache_dirty);
        assert!(!app.wallet_readiness_gate_active);
    }

    #[test]
    fn long_wallet_scan_remains_single_live_job_without_false_timeout() {
        let mut app = DesktopApp::new(Network::Regnet);
        app.last_error = None;
        let (_sender, receiver) = mpsc::channel();
        let cancel_requested = Arc::new(AtomicBool::new(false));
        app.wallet_scan_job = Some(WalletScanJob {
            started_at: Instant::now()
                .checked_sub(Duration::from_secs(600))
                .unwrap_or_else(Instant::now),
            cancel_requested: Arc::clone(&cancel_requested),
            receiver,
        });
        app.wallet_readiness_gate_active = true;

        app.poll_wallet_scan_job();

        assert!(app.wallet_scan_job.is_some());
        assert!(!app.wallet_readiness_gate_active);
        assert!(!cancel_requested.load(Ordering::Acquire));
        assert!(app.wallet_scan_retry_after.is_none());
        assert!(app.last_error.is_none());
    }

    #[test]
    fn slow_initial_wallet_scan_releases_readiness_gate_without_cancelling_scan() {
        let mut app = DesktopApp::new(Network::Regnet);
        let (_sender, receiver) = mpsc::channel();
        let cancel_requested = Arc::new(AtomicBool::new(false));
        app.wallet_scan_job = Some(WalletScanJob {
            started_at: Instant::now()
                .checked_sub(WALLET_READINESS_GATE_TIMEOUT + Duration::from_millis(50))
                .unwrap_or_else(Instant::now),
            cancel_requested: Arc::clone(&cancel_requested),
            receiver,
        });
        app.wallet_readiness_gate_active = true;

        app.poll_wallet_scan_job();

        assert!(app.wallet_scan_job.is_some());
        assert!(!app.wallet_readiness_gate_active);
        assert!(!cancel_requested.load(Ordering::Acquire));
        assert!(app.wallet_scan_retry_after.is_none());
    }

    #[test]
    fn client_shell_pages_render_at_larger_text_in_both_themes() {
        let root = temp_sandbox_root("client-shell-layout");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _offline = EnvVarGuard::set_value("ATHO_QT_OFFLINE", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet_locked = true;
        app.show_guided_tour = false;
        for dark in [false, true] {
            for scale in [100, 140] {
                for size in [egui::vec2(960.0, 640.0), egui::vec2(1440.0, 900.0)] {
                    let ctx = egui::Context::default();
                    egui_extras::install_image_loaders(&ctx);
                    theme::apply_theme(&ctx, dark, false, scale);
                    for tab in [
                        NavTab::Overview,
                        NavTab::Send,
                        NavTab::Receive,
                        NavTab::Transactions,
                        NavTab::Settings,
                    ] {
                        app.active_tab = tab;
                        app.settings_section = SettingsSection::Mining;
                        for _ in 0..2 {
                            let output = ctx.run(
                                egui::RawInput {
                                    screen_rect: Some(egui::Rect::from_min_size(
                                        egui::Pos2::ZERO,
                                        size,
                                    )),
                                    ..Default::default()
                                },
                                |ctx| shell::render_main_shell(&mut app, ctx),
                            );
                            assert!(!output.shapes.is_empty());
                            for clipped in output.shapes {
                                assert!(
                                    clipped.clip_rect.is_finite(),
                                    "invalid clip geometry for {tab:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn client_preparation_overlay_renders_without_a_decrypted_wallet() {
        let root = temp_sandbox_root("client-overlay-layout");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let (_sender, receiver) = mpsc::channel();
        let now = Instant::now();
        app.wallet_preparation_job = Some(WalletPreparationJob {
            started_at: now,
            last_progress_at: now,
            receiver,
        });
        app.wallet_preparation_stage = "Saving selected profile securely".into();
        app.wallet_preparation_total = 2;
        app.wallet_preparation_completed = 1;
        app.wallet_preparation_progress = 0.5;
        assert!(app.wallet.is_none());
        for dark in [false, true] {
            for size in [egui::vec2(640.0, 480.0), egui::vec2(1280.0, 800.0)] {
                let ctx = egui::Context::default();
                theme::apply_theme(&ctx, dark, false, 140);
                let mut visible = false;
                for _ in 0..3 {
                    let output = ctx.run(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                            ..Default::default()
                        },
                        |ctx| app.render_wallet_preparation_overlay(ctx),
                    );
                    visible |= output.shapes.iter().any(|clipped| matches!(&clipped.shape, egui::Shape::Text(text) if text.galley.text() == "Preparing wallet"));
                }
                assert!(
                    visible,
                    "Preparation modal must not disappear when the wallet is locked"
                );
                assert!((ctx.zoom_factor() - 1.4).abs() < 0.001);
            }
        }
    }

    #[test]
    fn client_rotation_failure_stops_mining_without_publishing_address() {
        let root = temp_sandbox_root("client-rotation-failure");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let (sender, receiver) = mpsc::channel();
        let now = Instant::now();
        app.wallet_preparation_job = Some(WalletPreparationJob {
            started_at: now,
            last_progress_at: now,
            receiver,
        });
        app.mining_rotation_reward = Some(String::new());
        app.ui_state.generate_coins = true;
        app.node_settings_form.mining_reward_address = "unchanged".into();
        sender
            .send(WalletPreparationEvent::Finished(Box::new(Err(
                "save failed".into(),
            ))))
            .unwrap();
        app.poll_wallet_preparation_job();
        assert!(!app.ui_state.generate_coins);
        assert!(app.mining_job.is_none());
        assert_eq!(app.node_settings_form.mining_reward_address, "unchanged");
        assert_eq!(app.last_error.as_deref(), Some("save failed"));
    }

    #[test]
    fn client_exhausted_change_reports_error_without_publishing_address() {
        let root = temp_sandbox_root("client-exhausted-addresses");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _offline = EnvVarGuard::set_value("ATHO_QT_OFFLINE", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet =
            Wallet::from_seed(atho_wallet::hd::WalletSeed([0xc4; 32]), Network::Regnet);
        wallet.keypool = atho_wallet::keypool::Keypool::new();
        wallet.hd_wallet = atho_wallet::hd::HdWallet::with_counters(
            atho_wallet::hd::WalletSeed([0xc4; 32]),
            u32::MAX,
            u32::MAX,
        );
        app.wallet = Some(wallet);
        app.wallet_locked = false;
        app.generate_change_address();
        assert!(app
            .last_error
            .as_deref()
            .unwrap_or_default()
            .contains("range exhausted"));
        assert!(app.wallet_addresses_cache.is_empty());
        assert_eq!(app.wallet_ref().unwrap().address_book.len(), 0);
    }

    #[test]
    fn client_profile_switch_rejects_unsupported_single_profile() {
        let root = temp_sandbox_root("client-profile-scope");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let wallet = Wallet::from_mnemonic_with_scope_and_progress(
            MnemonicPhrase::from_entropy(&[0xa1; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
            atho_wallet::wallet::WalletProfile::StandardFalcon512,
            true,
            |_, _| {},
        );
        app.wallet = Some(wallet);
        app.select_wallet_profile(atho_wallet::wallet::WalletProfile::HashSlhDsaShake128s);
        assert!(app.wallet_preparation_job.is_none());
        assert!(app
            .last_error
            .as_deref()
            .unwrap()
            .contains("single-profile"));
        assert!(app.wallet.is_some());
    }

    #[test]
    fn client_mining_empty_poll_keeps_worker_and_cancel_handles() {
        let root = temp_sandbox_root("mining-empty-poll");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let (sender, receiver) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        app.mining_job = Some(MiningJob {
            started_at: Instant::now(),
            stop_requested: Arc::clone(&stop),
            mining_stop_requested: Arc::new(AtomicBool::new(false)),
            receiver,
        });
        app.poll_mining_job();
        assert!(app.mining_job.is_some());
        assert!(Arc::ptr_eq(
            &stop,
            &app.mining_job.as_ref().unwrap().stop_requested
        ));
        sender.send(MiningJobResult::Cancelled).unwrap();
        app.poll_mining_job();
        assert!(app.mining_job.is_none());
    }

    #[test]
    fn client_rotation_rejects_stale_wallet_completion() {
        let root = temp_sandbox_root("rotation-stale-wallet");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0xa5);
        let address = wallet.checkout_receive_address();
        let active = root.join("active.datafile");
        app.wallet_file_lock = Some(WalletFileLock::acquire(&active).unwrap());
        app.wallet_path = Some(active.to_string_lossy().into_owned());
        app.wallet_locked = true;
        app.ui_state.generate_coins = true;
        app.approved_mining_reward_address = "unchanged".into();
        app.mining_rotation_reward = Some(address.address.clone());
        let (sender, receiver) = mpsc::channel();
        let now = Instant::now();
        app.wallet_preparation_job = Some(WalletPreparationJob {
            started_at: now,
            last_progress_at: now,
            receiver,
        });
        sender
            .send(WalletPreparationEvent::Finished(Box::new(Ok(
                WalletPreparationOutcome {
                    wallet,
                    wallet_addresses: vec![address],
                    wallet_path: root
                        .join("different.datafile")
                        .to_string_lossy()
                        .into_owned(),
                    wallet_file_lock: None,
                    wallet_password: Zeroizing::new("password".into()),
                    registry_entry: None,
                },
            ))))
            .unwrap();
        app.poll_wallet_preparation_job();
        assert!(app.wallet_locked);
        assert!(app.wallet.is_none());
        assert!(!app.ui_state.generate_coins);
        assert_eq!(app.approved_mining_reward_address, "unchanged");
        assert!(app
            .last_error
            .as_deref()
            .unwrap()
            .contains("no longer matches"));
    }

    #[test]
    fn client_reward_rotation_saves_before_exposing_payout_and_preserves_page() {
        let root = temp_sandbox_root("client-reward-rotation");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let path = root.join("rotation.datafile");
        let mut wallet = test_wallet(0xa2);
        let first = wallet.checkout_receive_address();
        wallet
            .save_to_datafile_with_iterations(&path, "password", TEST_WALLET_DATAFILE_ITERATIONS)
            .unwrap();
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet_file_lock = Some(WalletFileLock::acquire(&path).unwrap());
        app.wallet_path = Some(path.to_string_lossy().into_owned());
        app.wallet_session_password = Some(Zeroizing::new("password".into()));
        app.wallet = Some(wallet);
        app.current_receive_address = Some(first.clone());
        app.wallet_addresses_cache = vec![first.clone()];
        app.node_settings_form.mining_reward_address = first.address.clone();
        app.active_tab = NavTab::Settings;
        app.wallet_discovery_scan_limit = 128;
        app.wallet_balance_cache = 123_456;
        app.wallet_balance_summary_cache.total_atoms = 123_456;
        let activity_before_rotation = app.last_wallet_activity;
        app.advance_coinbase_reward_address();
        assert!(app.wallet_preparation_job.is_some());
        assert!(app.wallet.is_none());
        assert!(app.background_reward_rotation());
        assert!(!app.wallet_readiness_blocks_main_ui());
        // Navigation during reservation must not snap back when it finishes.
        app.active_tab = NavTab::Transactions;
        assert_eq!(app.node_settings_form.mining_reward_address, first.address);
        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(30) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(app.wallet_preparation_job.is_none(), "rotation timed out");
        assert!(app.last_error.is_none(), "{:?}", app.last_error);
        assert_eq!(app.active_tab, NavTab::Transactions);
        assert_eq!(app.wallet_discovery_scan_limit, 128);
        assert!(!app.wallet_readiness_gate_active);
        assert_eq!(app.wallet_balance_cache, 123_456);
        assert_eq!(app.wallet_balance_summary_cache.total_atoms, 123_456);
        assert_eq!(app.last_wallet_activity, activity_before_rotation);
        assert!(app.wallet_file_lock.is_some());
        assert!(!app.ui_state.generate_coins);
        let saved = verify_encrypted_wallet_file(&path, "password").unwrap();
        let target = app
            .validate_mining_reward_address(&app.node_settings_form.mining_reward_address)
            .unwrap();
        assert_ne!(target.address, first.address);
        assert!(saved
            .address_for_locking_script(&target.locking_script)
            .is_some());
    }

    #[test]
    fn client_external_rewards_require_explicit_fixed_payout() {
        let root = temp_sandbox_root("client-external-payout");
        fs::create_dir_all(&root).unwrap();
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0xa3);
        let owned = wallet.checkout_receive_address();
        let external = test_wallet(0xa4).checkout_receive_address();
        app.wallet = Some(wallet);
        app.current_receive_address = Some(owned.clone());
        app.node_settings_form.mining_reward_address = external.address.clone();
        assert_eq!(app.mining_reward_target().unwrap().address, owned.address);
        app.display_preferences.allow_external_mining_rewards = true;
        // An authorized external payout, rather than an unapplied settings edit.
        app.approved_mining_reward_address = external.address.clone();
        app.node_settings_form.mining_reward_address = external.address.clone();
        assert_eq!(
            app.mining_reward_target().unwrap().address,
            external.address
        );
        app.ui_state.rotate_coinbase_address = true;
        assert!(app
            .mining_reward_target()
            .unwrap_err()
            .contains("fixed payout"));
    }

    #[test]
    fn slow_wallet_preparation_keeps_the_worker_and_writer_gate() {
        let mut app = DesktopApp::new(Network::Regnet);
        let (_sender, receiver) = mpsc::channel();
        let started_at = Instant::now()
            .checked_sub(WALLET_PREPARATION_STALL_TIMEOUT + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        app.wallet_preparation_job = Some(WalletPreparationJob {
            started_at,
            last_progress_at: started_at,
            receiver,
        });
        app.wallet_preparation_stage = String::from("Loading wallet");

        app.poll_wallet_preparation_job();

        assert!(app.wallet_preparation_job.is_some());
        assert_eq!(app.wallet_preparation_stage, "Loading wallet");
        assert!(app
            .last_error
            .as_deref()
            .unwrap()
            .contains("longer than expected"));
        assert!(app.begin_wallet_switch("another-wallet.datafile").is_err());
        drop(_sender);
        app.poll_wallet_preparation_job();
        assert!(app.wallet_preparation_job.is_none());
        assert_eq!(
            app.last_error.as_deref(),
            Some("wallet preparation worker disconnected")
        );
    }

    #[test]
    fn open_wallet_preparation_rejects_a_second_writer() {
        let root = temp_sandbox_root("wallet-second-writer");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let wallet_path = root.join("wallet.datafile");
        let wallet = test_wallet(0x7d);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                "wallet-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save wallet");
        let _first_writer = WalletFileLock::acquire(&wallet_path).expect("first writer");
        let mut app = DesktopApp::new(Network::Regnet);
        app.start_open_wallet_preparation(
            wallet_path.to_string_lossy().into_owned(),
            String::from("wallet-password"),
        );

        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(5) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }

        assert!(app.wallet_preparation_job.is_none());
        assert!(app.wallet.is_none());
        assert!(app
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("already open for writing")));
    }

    #[test]
    fn unlocking_active_wallet_reuses_the_clients_existing_file_lock() {
        let root = temp_sandbox_root("wallet-unlock-owned-file-lock");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let wallet_path = root.join("wallet.datafile");
        let password = "wallet-password";
        let wallet = test_wallet(0x7e);
        wallet
            .save_to_datafile_with_iterations(
                &wallet_path,
                password,
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save wallet");
        let file_lock = WalletFileLock::acquire(&wallet_path).expect("client wallet lock");
        let mut app = DesktopApp::new(Network::Regnet);
        app.load_or_create_wallet(
            wallet,
            wallet_path.to_string_lossy().into_owned(),
            Some(file_lock),
            String::from(password),
            None,
        );
        app.lock_active_wallet("Wallet locked");
        assert!(app.wallet_file_lock.is_some());

        app.open_active_wallet_unlock_dialog();
        app.wallet_unlock_form.password = String::from("wrong-password");
        app.submit_wallet_unlock().expect("submit wrong password");
        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(5) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(app.wallet_locked);
        assert!(app.wallet.is_none());
        assert!(app.wallet_file_lock.is_some());
        assert!(app
            .last_error
            .as_deref()
            .is_some_and(|error| !error.contains("already open for writing")));

        app.wallet_unlock_form.password = String::from(password);
        app.submit_wallet_unlock().expect("submit correct password");
        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(120) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }

        assert!(app.wallet.is_some());
        assert!(!app.wallet_locked);
        assert!(app.wallet_file_lock.is_some());
        assert_eq!(app.send_status, "Wallet unlocked");
        let second_writer_error = WalletFileLock::acquire(&wallet_path)
            .expect_err("the unlocked client must retain its writer lock")
            .to_string();
        assert!(second_writer_error.contains("already open for writing"));
    }

    #[test]
    fn deferred_wallet_scan_releases_readiness_gate() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[5u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        ));
        app.wallet_cache_dirty = false;
        app.wallet_readiness_gate_active = true;
        let (sender, receiver) = mpsc::channel();
        sender
            .send(Err(String::from(
                "wallet scan deferred: backend state changed during refresh",
            )))
            .expect("send deferred scan result");
        app.wallet_scan_job = Some(WalletScanJob {
            started_at: Instant::now(),
            cancel_requested: Arc::new(AtomicBool::new(false)),
            receiver,
        });

        app.poll_wallet_scan_job();

        assert!(app.wallet_scan_job.is_none());
        assert!(app.wallet_cache_dirty);
        assert!(!app.wallet_readiness_gate_active);
        assert!(app.wallet_scan_retry_after.is_some());
    }

    #[test]
    fn wallet_scan_height_tracks_local_block_count() {
        let status = ConnectionStatus {
            network: Network::Mainnet,
            rpc_address: String::from("127.0.0.1:18444"),
            block_count: 12,
            blockchain_size_bytes: 0,
            tip_hash: [0; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0; 32],
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: false,
            safe_to_serve: false,
            sync_best_height: 1_000,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        };

        assert_eq!(DesktopApp::wallet_scan_height(&status), 12);
    }

    #[test]
    fn locked_wallet_accepts_public_scan_updates_without_private_material() {
        let root = temp_sandbox_root("locked-wallet-public-scan");
        fs::create_dir_all(&root).expect("root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        let mut wallet = test_wallet(0x7f);
        let address = wallet.checkout_receive_address_with_label(None);
        app.wallet_path = Some(root.join("wallet.datafile").to_string_lossy().into_owned());
        app.wallet = Some(wallet);
        app.current_receive_address = Some(address.clone());
        app.cache_wallet_addresses(vec![address.clone()]);
        app.lock_active_wallet("Wallet locked");

        app.apply_wallet_scan_outcome(WalletScanOutcome {
            wallet_scan_nonce: app.wallet_scan_nonce,
            scan_limit: app.wallet_discovery_scan_limit_cached,
            wallet_addresses_cache: vec![address.clone()],
            used_payment_digests: HashSet::new(),
            receive_addresses: vec![address],
            wallet_owned_utxos_cache: Vec::new(),
            wallet_utxos_cache: Vec::new(),
            wallet_balance_cache: 88,
            wallet_balance_summary_cache: WalletBalanceSummary {
                available_atoms: 55,
                pending_atoms: 33,
                total_atoms: 88,
            },
            wallet_activity_cache: vec![WalletActivityRow {
                when: String::from("H1"),
                timestamp_unix: None,
                wallet_addresses: Vec::new(),
                external_output_addresses: Vec::new(),
                outputs: Vec::new(),
                fee_atoms: None,
                reorg_details: None,
                height: 1,
                pending: true,
                status: WalletActivityStatus::Pending,
                confirmations: 0,
                settlement_confirmations_required: 6,
                settlement_eligible: false,
                settlement_quarantined: false,
                settlement_quarantine_reason: None,
                fast_settlement_eligible: false,
                fast_settlement_status: None,
                kind: WalletActivityKind::Received,
                label: String::from("received while locked"),
                amount_atoms: 33,
                reference: String::from("locked-scan-test"),
            }],
            wallet_activity_complete: true,
            mempool_changed_during_scan: false,
            chain_changed_during_scan: false,
        });

        assert!(app.wallet.is_none());
        assert!(app.wallet_locked);
        assert_eq!(app.wallet_balance_summary_cache.total_atoms, 88);
        assert_eq!(app.wallet_activity_cache.len(), 1);
    }

    #[test]
    fn wallet_chain_snapshot_ignores_mempool_churn() {
        let status = ConnectionStatus {
            network: Network::Testnet,
            rpc_address: String::from("127.0.0.1:18444"),
            block_count: 12,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 3,
            mempool_total_fee_atoms: 44,
            mempool_fingerprint: [0x22; 32],
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 12,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        };

        let mempool_updated = ConnectionStatus {
            mempool_count: 7,
            mempool_total_fee_atoms: 91,
            mempool_fingerprint: [0x33; 32],
            ..status.clone()
        };
        let chain_updated = ConnectionStatus {
            block_count: 13,
            tip_hash: [0x44; 48],
            ..status.clone()
        };
        let network_updated = ConnectionStatus {
            network: Network::Mainnet,
            ..status.clone()
        };

        assert_eq!(
            DesktopApp::wallet_chain_snapshot_token(&status),
            DesktopApp::wallet_chain_snapshot_token(&mempool_updated)
        );
        assert_ne!(
            DesktopApp::wallet_chain_snapshot_token(&status),
            DesktopApp::wallet_chain_snapshot_token(&chain_updated)
        );
        assert_ne!(
            DesktopApp::wallet_chain_snapshot_token(&status),
            DesktopApp::wallet_chain_snapshot_token(&network_updated)
        );
    }

    #[test]
    fn wallet_scan_churn_flags_detect_tip_and_mempool_changes() {
        let status = ConnectionStatus {
            network: Network::Testnet,
            rpc_address: String::from("127.0.0.1:18444"),
            block_count: 12,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 3,
            mempool_total_fee_atoms: 44,
            mempool_fingerprint: [0x22; 32],
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 12,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        };

        assert_eq!(
            DesktopApp::wallet_scan_churn_flags(&status, 12, [0x11; 48], [0x22; 32]),
            (false, false)
        );
        assert_eq!(
            DesktopApp::wallet_scan_churn_flags(&status, 13, [0x44; 48], [0x22; 32]),
            (true, false)
        );
        assert_eq!(
            DesktopApp::wallet_scan_churn_flags(&status, 12, [0x11; 48], [0x33; 32]),
            (false, true)
        );
    }

    #[test]
    fn wallet_scan_mempool_churn_applies_balance_and_queues_rescan() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.wallet = Some(test_wallet(6));
        app.wallet_cache_dirty = false;
        app.wallet_readiness_gate_active = true;
        let nonce = app.wallet_scan_nonce;

        app.apply_wallet_scan_outcome(WalletScanOutcome {
            wallet_scan_nonce: nonce,
            scan_limit: WALLET_DISCOVERY_SCAN_STEPS[0],
            wallet_addresses_cache: Vec::new(),
            used_payment_digests: HashSet::new(),
            receive_addresses: Vec::new(),
            wallet_owned_utxos_cache: Vec::new(),
            wallet_utxos_cache: Vec::new(),
            wallet_balance_cache: 1_000,
            wallet_balance_summary_cache: WalletBalanceSummary {
                available_atoms: 1_000,
                pending_atoms: 23,
                total_atoms: 1_023,
            },
            wallet_activity_cache: Vec::new(),
            wallet_activity_complete: true,
            mempool_changed_during_scan: true,
            chain_changed_during_scan: true,
        });

        assert_eq!(app.wallet_balance_atoms(), 1_000);
        assert_eq!(app.wallet_balance_summary().available_atoms, 1_000);
        assert_eq!(app.wallet_balance_summary().pending_atoms, 23);
        assert_eq!(app.wallet_balance_summary().total_atoms, 1_023);
        assert!(app.wallet_cache_dirty);
        assert!(!app.wallet_readiness_gate_active);
        assert!(app.wallet_scan_retry_after.is_none());
    }

    #[test]
    fn wallet_cache_invalidates_when_mempool_fingerprint_changes() {
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Mainnet);
        app.wallet = Some(Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[4u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Mainnet,
        ));

        let status = ConnectionStatus {
            network: Network::Mainnet,
            rpc_address: String::from("127.0.0.1:18444"),
            block_count: 12,
            blockchain_size_bytes: 0,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 3,
            mempool_total_fee_atoms: 44,
            mempool_fingerprint: [0x22; 32],
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            connecting_peer_count: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
            running: true,
            headers_synced: true,
            safe_to_serve: true,
            sync_best_height: 12,
            network_privacy: Default::default(),
            connected: true,
            startup_error: None,
            sync_performance: Default::default(),
        };
        app.apply_connection_status(status.clone());
        app.wallet_cache_dirty = false;

        let updated = ConnectionStatus {
            mempool_fingerprint: [0x33; 32],
            ..status
        };
        app.apply_connection_status(updated);

        assert!(app.wallet_cache_dirty);
    }

    #[test]
    #[ignore = "slow sandbox lifecycle soak with real PoW"]
    fn full_local_wallet_lifecycle_mines_sends_restarts_and_keeps_tip_synced() {
        let root = temp_sandbox_root("full-lifecycle");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet_path = default_wallet_path(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[9u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );

        let mut app = DesktopApp::new(Network::Regnet);
        app.attach_wallet(wallet, wallet_path.to_string_lossy().into_owned());
        app.ui_state.mining_cores = app.max_mining_cores().min(4);
        wait_until_without_wallet_scan(
            "initial wallet open",
            &mut app,
            Duration::from_secs(5),
            |app| {
                app.ui_state.connected
                    && app.wallet.is_some()
                    && !app.wallet_readiness_gate_active
                    && app.wallet_mining_block_reason().is_none()
            },
        );

        app.receive_label = String::from("Primary");
        app.receive_message = String::from("Sandbox invoice");
        app.create_receive_request();
        let started = Instant::now();
        while app.wallet_preparation_job.is_some() && started.elapsed() < Duration::from_secs(30) {
            app.poll_wallet_preparation_job();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            app.wallet_preparation_job.is_none(),
            "receive preparation timed out"
        );
        assert_eq!(app.requested_payments.len(), 1);
        let current_address = app
            .current_receive_address
            .as_ref()
            .expect("current receive address")
            .clone();

        app.start_mining_job();
        wait_until_without_wallet_scan(
            "first mining job finished",
            &mut app,
            Duration::from_secs(15),
            |app| app.mining_job.is_none() && app.mining_status.contains("accepted"),
        );
        wait_until_without_wallet_scan(
            "first mined block accepted",
            &mut app,
            Duration::from_secs(5),
            |app| app.view_model.block_count >= 1,
        );
        app.force_wallet_cache_refresh_for_test();
        assert!(app.wallet_balance_summary().pending_atoms > 0);

        assert_eq!(app.view_model.block_count, 1);
        assert_eq!(app.view_model.sync_best_height, 1);
        assert!(app
            .wallet_activity_rows()
            .iter()
            .any(|row| row.kind == WalletActivityKind::Mined));

        let restart_expected_available = app.wallet_balance_summary().available_atoms;
        let restart_expected_pending = app.wallet_balance_summary().pending_atoms;
        let restart_expected_total = app.wallet_balance_summary().total_atoms;
        let persisted_wallet = app.wallet_ref().expect("wallet").clone();
        DesktopApp::save_wallet_to_path(
            &persisted_wallet,
            wallet_path.to_string_lossy().as_ref(),
            "",
        )
        .expect("save wallet before restart");
        drop(app);

        let mut app = DesktopApp::new(Network::Regnet);
        wait_until_without_wallet_scan(
            "reopened wallet loads",
            &mut app,
            Duration::from_secs(10),
            |app| app.wallet.is_some() && app.view_model.block_count == 1,
        );
        app.force_wallet_cache_refresh_for_test();
        assert_eq!(app.view_model.sync_best_height, 1);
        assert_eq!(
            app.wallet_balance_summary().available_atoms,
            restart_expected_available
        );
        assert_eq!(
            app.wallet_balance_summary().pending_atoms,
            restart_expected_pending
        );
        assert_eq!(
            app.wallet_balance_summary().total_atoms,
            restart_expected_total
        );
        assert!(app
            .wallet_activity_rows()
            .iter()
            .any(|row| row.kind == WalletActivityKind::Mined));

        let pre_funding_ready_height = NORMAL_TX_VALID_AFTER_CONFIRMATIONS.saturating_sub(1).max(1);
        if app.view_model.block_count < pre_funding_ready_height {
            mine_local_blocks(
                &app.connection,
                pre_funding_ready_height.saturating_sub(app.view_model.block_count),
            );
            wait_until_without_wallet_scan(
                "external funding source reaches standard spendability height",
                &mut app,
                Duration::from_secs(20),
                |app| app.view_model.block_count >= pre_funding_ready_height,
            );
        }

        let funding_atoms = 20 * atoms_per_atho_for_network(Network::Regnet);
        let (_, credited_funding_atoms) = submit_external_funding_tx(
            &app.connection,
            current_address.payment_digest,
            funding_atoms,
        );
        wait_until_without_wallet_scan(
            "external funding reaches mempool",
            &mut app,
            Duration::from_secs(10),
            |app| app.view_model.mempool_count >= 1,
        );
        mine_local_block(&app.connection);
        wait_until_without_wallet_scan(
            "funding block accepted",
            &mut app,
            Duration::from_secs(5),
            |app| {
                app.view_model.block_count > pre_funding_ready_height
                    && app.view_model.mempool_count == 0
            },
        );
        app.force_wallet_cache_refresh_for_test();
        let funding_block_height = app.view_model.block_count;
        let wallet_policy_ready_height =
            funding_block_height.saturating_add(app.wallet_min_confirmations().saturating_sub(1));
        assert!(app.wallet_balance_summary().pending_atoms >= credited_funding_atoms);
        if app.view_model.block_count < wallet_policy_ready_height {
            mine_local_blocks(
                &app.connection,
                wallet_policy_ready_height.saturating_sub(app.view_model.block_count),
            );
            wait_until_without_wallet_scan(
                "external funding reaches wallet confirmation policy",
                &mut app,
                Duration::from_secs(20),
                |app| app.view_model.block_count >= wallet_policy_ready_height,
            );
        }
        app.force_wallet_cache_refresh_for_test();
        // Consensus accepts the normal output after 1 confirmation, while the
        // official wallet default waits for its user-selected confirmation policy.
        assert!(app.wallet_balance_summary().available_atoms >= credited_funding_atoms);
        assert!(app
            .wallet_activity_rows()
            .iter()
            .any(|row| row.kind == WalletActivityKind::Received));

        let maturity_target_height = app.view_model.block_count;
        let available_before_send = app.wallet_balance_summary().available_atoms;

        let mut recipient_wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[7u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        let recipient = recipient_wallet.checkout_receive_address();

        app.send_to = recipient.address.clone();
        app.send_amount = DesktopApp::format_send_amount_input(
            InputUnit::Atho,
            5 * atoms_per_atho_for_network(Network::Regnet),
        );
        app.begin_send_fee_confirmation()
            .expect("prepare send fee confirmation");
        let fee_confirmation = app.send_fee_confirmation.clone().expect("fee confirmation");
        assert_eq!(fee_confirmation.minimum_fee_rate_atoms_per_vbyte, 0);
        assert!(fee_confirmation.minimum_fee_atoms >= MIN_TX_FEE_ATOMS);
        app.submit_send_transaction_with_fee_rate(0)
            .expect("submit zero-tip send");
        wait_until_without_wallet_scan(
            "send transaction accepted locally",
            &mut app,
            Duration::from_secs(20),
            |app| app.send_job.is_none() && app.send_status.contains("Accepted locally"),
        );
        wait_until_without_wallet_scan(
            "send transaction reaches mempool",
            &mut app,
            Duration::from_secs(20),
            |app| app.view_model.mempool_count >= 1,
        );

        mine_local_block(&app.connection);
        wait_until_without_wallet_scan(
            "second mined block accepted",
            &mut app,
            Duration::from_secs(5),
            |app| app.view_model.block_count > maturity_target_height,
        );
        app.force_wallet_cache_refresh_for_test();
        wait_until_without_wallet_scan(
            "sent transaction confirmed and cleared",
            &mut app,
            Duration::from_secs(10),
            |app| app.view_model.mempool_count == 0,
        );

        let available_after_send = app.wallet_balance_summary().available_atoms;
        assert!(available_after_send < available_before_send);
        assert_eq!(app.view_model.block_count, maturity_target_height + 1);
        assert_eq!(app.view_model.sync_best_height, maturity_target_height + 1);
        assert!(app
            .wallet_activity_rows()
            .iter()
            .any(|row| row.kind == WalletActivityKind::Sent));
    }

    #[test]
    fn wallet_history_uses_canonical_backend_activity_for_received_rows() {
        let root = temp_sandbox_root("wallet-history");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let wallet_path = default_wallet_path(Network::Regnet);
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x15u8; 32], MnemonicLength::Words24).unwrap(),
            "",
            Network::Regnet,
        );
        DesktopApp::save_wallet_to_path(&wallet, wallet_path.to_string_lossy().as_ref(), "")
            .expect("save wallet");

        let mut app = DesktopApp::new(Network::Regnet);
        wait_until("wallet open", &mut app, Duration::from_secs(120), |app| {
            app.ui_state.connected && app.wallet.is_some()
        });

        let receive_address = app
            .current_receive_address
            .as_ref()
            .expect("current receive address")
            .clone();
        for expected_height in 1..=6 {
            let _ = mine_local_block(&app.connection);
            wait_until(
                "warmup block accepted",
                &mut app,
                Duration::from_secs(5),
                |app| app.view_model.block_count >= expected_height,
            );
        }
        let (funding_txid, _) = submit_external_funding_tx(
            &app.connection,
            receive_address.payment_digest,
            9 * atoms_per_atho_for_network(Network::Regnet),
        );
        wait_until(
            "funding tx reaches mempool",
            &mut app,
            Duration::from_secs(10),
            |app| app.view_model.mempool_count >= 1,
        );

        let _ = mine_local_block(&app.connection);
        wait_until(
            "funding block accepted",
            &mut app,
            Duration::from_secs(5),
            |app| app.view_model.block_count >= 7,
        );
        app.force_wallet_cache_refresh_for_test();
        assert!(app.wallet_activity_rows().iter().any(|row| {
            row.kind == WalletActivityKind::Received && row.reference == hex::encode(funding_txid)
        }));
    }

    #[test]
    fn debug_console_help_runs_without_rpc_dependency() {
        let mut app = DesktopApp::new(Network::Mainnet);
        let original_send_status = app.send_status.clone();
        app.debug_console_input = String::from("help");
        app.run_debug_console_command();

        assert!(app.last_error.is_none());
        assert_eq!(app.debug_console_entries.len(), 1);
        let entry = app.debug_console_entries.last().expect("console entry");
        assert!(entry.success);
        assert_eq!(entry.command_name, "help");
        assert!(entry.output.contains("Atho RPC Commands"));
        assert!(entry.output.contains("getblockchaininfo"));
        assert_eq!(app.send_status, original_send_status);
        assert_eq!(app.debug_console_history, vec![String::from("help")]);
    }

    #[test]
    fn notification_details_open_and_run_in_the_console() {
        let mut app = DesktopApp::new(Network::Mainnet);
        app.debug_window_tab = DebugWindowTab::Notifications;

        app.open_operator_event_details("help");

        assert_eq!(app.debug_window_tab, DebugWindowTab::Console);
        assert_eq!(app.debug_console_input, "");
        let entry = app.debug_console_entries.last().expect("console entry");
        assert!(entry.success);
        assert_eq!(entry.command_name, "help");
        assert!(entry.output.contains("Atho RPC Commands"));
    }

    #[test]
    fn notification_history_filter_is_independent_from_alert_choices() {
        let mut app = DesktopApp::new(Network::Mainnet);
        app.node_settings_form.notify_block_events = false;
        let event = OperatorEvent {
            id: String::from("test-event"),
            timestamp: String::from("2026-07-25T04:44:30.415Z"),
            timestamp_unix_ms: 1,
            network: Network::Mainnet.id().to_string(),
            kind: atho_node::notifications::OperatorEventKind::BlockMined,
            title: String::from("Block mined"),
            body: String::from("body"),
            detail_command: None,
        };

        assert!(app.operator_event_visible(&event));
        app.operator_event_filter = Some(OperatorEventCategory::Transactions);
        assert!(!app.operator_event_visible(&event));
        app.operator_event_filter = Some(OperatorEventCategory::Blocks);
        assert!(app.operator_event_visible(&event));
    }

    #[test]
    fn debug_console_history_navigation_replays_commands() {
        let mut app = DesktopApp::new(Network::Mainnet);
        app.debug_console_history = vec![
            String::from("help"),
            String::from("getstatus"),
            String::from("getblockchaininfo"),
        ];

        app.debug_console_previous_history();
        assert_eq!(app.debug_console_input, "getblockchaininfo");
        app.debug_console_previous_history();
        assert_eq!(app.debug_console_input, "getstatus");
        app.debug_console_next_history();
        assert_eq!(app.debug_console_input, "getblockchaininfo");
        app.debug_console_next_history();
        assert_eq!(app.debug_console_input, "");
    }

    #[test]
    fn debug_console_executes_status_command_against_local_node() {
        let root = temp_sandbox_root("debug-console-status");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let mut app = DesktopApp::new(Network::Regnet);
        app.debug_console_input = String::from("getstatus");
        app.run_debug_console_command();

        assert!(app.last_error.is_none());
        let entry = app.debug_console_entries.last().expect("console entry");
        assert!(entry.success);
        assert_eq!(entry.command_name, "getstatus");
        assert!(entry.output.contains("\"network\""));
        assert_eq!(entry.network_label, "atho-regnet");
    }

    #[test]
    fn debug_console_explains_raw_error_code_input() {
        let root = temp_sandbox_root("debug-console-error-code");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(&data).expect("data");
        let _home = EnvVarGuard::set_path("HOME", &home);
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let _force_rpc = EnvVarGuard::set_value("ATHO_QT_FORCE_RPC", "0");

        let mut app = DesktopApp::new(Network::Regnet);
        app.debug_console_input = String::from("ATHO-RPC-002");
        app.run_debug_console_command();

        assert!(app.last_error.is_none());
        let entry = app.debug_console_entries.last().expect("console entry");
        assert!(entry.success);
        assert_eq!(entry.command_name, "geterrorcodes");
        assert_eq!(entry.command_line, "ATHO-RPC-002");
        assert!(entry.output.contains("ATHO-RPC-002"));
        assert!(entry.output.contains("\"category\""));
    }

    #[test]
    fn debug_console_unknown_command_records_suggestions() {
        let mut app = DesktopApp::new(Network::Mainnet);
        app.debug_console_input = String::from("getblok");
        app.run_debug_console_command();

        assert!(app.last_error.is_some());
        let entry = app.debug_console_entries.last().expect("console entry");
        assert!(!entry.success);
        assert!(entry.output.contains("Did you mean"));
        assert!(entry.output.contains("getblock"));
    }

    #[test]
    fn wallet_registry_recovers_from_backup_and_repairs_primary() {
        let root = temp_sandbox_root("wallet-registry-recovery");
        let wallet_root = root.join("wallet-root");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let entry = WalletRegistryEntry {
            wallet_id: String::from("wallet-a"),
            wallet_name: String::from("Wallet A"),
            wallet_path: root.join("missing.datafile").to_string_lossy().into_owned(),
            network: Network::Regnet.id().to_string(),
            created_at_unix: 1,
            updated_at_unix: 2,
            last_opened_at_unix: Some(2),
            word_count: 24,
            wallet_fingerprint: Some(String::from("fingerprint-a")),
        };
        let expected = WalletRegistry {
            entries: vec![entry],
            last_opened_wallet_id: Some(String::from("wallet-a")),
        };
        persist_wallet_registry(Network::Regnet, &expected).expect("persist registry");
        fs::write(wallet_registry_path(Network::Regnet), b"{truncated").expect("corrupt primary");

        let recovered = load_wallet_registry(Network::Regnet);

        assert_eq!(recovered, expected);
        assert_eq!(
            load_wallet_registry_file(&wallet_registry_path(Network::Regnet)),
            Some(expected)
        );
    }

    #[test]
    fn wallet_registry_rediscovers_managed_wallet_and_keeps_missing_entries() {
        let root = temp_sandbox_root("wallet-registry-discovery");
        let data_root = root.join("data");
        let wallet_root = root.join("wallet-root");
        fs::create_dir_all(&data_root).expect("data root");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data_root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");

        let discovered_path = wallet_slot_path(Network::Regnet, 1);
        test_wallet(0x91)
            .save_to_datafile_with_iterations(
                &discovered_path,
                "discovery-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save discoverable wallet");
        let discovered = load_wallet_registry(Network::Regnet);
        assert!(discovered
            .entries
            .iter()
            .any(|entry| { normalize_wallet_path_input(&entry.wallet_path) == discovered_path }));

        let missing_entry = WalletRegistryEntry {
            wallet_id: String::from("temporarily-missing"),
            wallet_name: String::from("External Wallet"),
            wallet_path: root
                .join("detached-volume/wallet.datafile")
                .to_string_lossy()
                .into_owned(),
            network: Network::Regnet.id().to_string(),
            created_at_unix: 3,
            updated_at_unix: 3,
            last_opened_at_unix: None,
            word_count: 24,
            wallet_fingerprint: None,
        };
        let mut registry = discovered;
        registry.entries.push(missing_entry.clone());
        persist_wallet_registry(Network::Regnet, &registry).expect("persist missing entry");

        let mut app = DesktopApp::new(Network::Regnet);
        let second_entry = WalletRegistryEntry {
            wallet_id: String::from("wallet-b"),
            wallet_name: String::from("Wallet B"),
            wallet_path: root
                .join("wallet-b.datafile")
                .to_string_lossy()
                .into_owned(),
            network: Network::Regnet.id().to_string(),
            created_at_unix: 4,
            updated_at_unix: 4,
            last_opened_at_unix: None,
            word_count: 24,
            wallet_fingerprint: None,
        };
        app.upsert_wallet_registry_entry(second_entry, false)
            .expect("upsert second wallet");

        let reloaded = load_wallet_registry(Network::Regnet);
        assert!(reloaded
            .entries
            .iter()
            .any(|entry| entry.wallet_id == missing_entry.wallet_id));
    }

    #[test]
    fn wallet_delete_requires_password_and_removes_only_selected_wallet() {
        let root = temp_sandbox_root("wallet-authenticated-delete");
        let data_root = root.join("data");
        let wallet_root = root.join("wallet-root");
        fs::create_dir_all(&data_root).expect("data root");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data_root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);

        let first_path = wallet_slot_path(Network::Regnet, 1);
        let second_path = wallet_slot_path(Network::Regnet, 2);
        let first_wallet = test_wallet(0xa1);
        let second_wallet = test_wallet(0xa2);
        first_wallet
            .save_to_datafile_with_iterations(
                &first_path,
                "correct-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save first wallet");
        second_wallet
            .save_to_datafile_with_iterations(
                &second_path,
                "other-password",
                TEST_WALLET_DATAFILE_ITERATIONS,
            )
            .expect("save second wallet");
        let first_entry = WalletRegistryEntry {
            wallet_id: String::from("delete-first"),
            wallet_name: String::from("First Wallet"),
            wallet_path: first_path.to_string_lossy().into_owned(),
            network: Network::Regnet.id().to_string(),
            created_at_unix: 10,
            updated_at_unix: 10,
            last_opened_at_unix: None,
            word_count: 24,
            wallet_fingerprint: Some(hex::encode(first_wallet.wallet_fingerprint())),
        };
        let second_entry = WalletRegistryEntry {
            wallet_id: String::from("keep-second"),
            wallet_name: String::from("Second Wallet"),
            wallet_path: second_path.to_string_lossy().into_owned(),
            network: Network::Regnet.id().to_string(),
            created_at_unix: 11,
            updated_at_unix: 11,
            last_opened_at_unix: None,
            word_count: 24,
            wallet_fingerprint: Some(hex::encode(second_wallet.wallet_fingerprint())),
        };
        persist_wallet_registry(
            Network::Regnet,
            &WalletRegistry {
                entries: vec![first_entry.clone(), second_entry],
                last_opened_wallet_id: None,
            },
        )
        .expect("persist registry");

        app.open_wallet_delete_dialog(&first_entry);
        app.wallet_delete_form.password = String::from("wrong-password");
        assert!(app.submit_wallet_delete().is_err());
        assert!(first_path.is_file());
        assert!(wallet_recovery_path(&first_path).is_file());
        assert!(second_path.is_file());

        app.wallet_delete_form.password = String::from("correct-password");
        app.submit_wallet_delete().expect("delete selected wallet");

        assert!(!first_path.exists());
        assert!(!wallet_recovery_path(&first_path).exists());
        assert!(second_path.is_file());
        assert!(wallet_recovery_path(&second_path).is_file());
        let remaining = load_wallet_registry(Network::Regnet);
        assert_eq!(remaining.entries.len(), 1);
        assert_eq!(remaining.entries[0].wallet_id, "keep-second");
    }

    #[test]
    fn network_traffic_journal_reloads_and_counter_reset_preserves_history() {
        let root = temp_sandbox_root("network-traffic-journal");
        let data_root = root.join("data");
        let wallet_root = root.join("wallet-root");
        fs::create_dir_all(&data_root).expect("data root");
        fs::create_dir_all(&wallet_root).expect("wallet root");
        let _data = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &data_root);
        let _wallet = EnvVarGuard::set_path(ATHO_WALLET_DIR_ENV, &wallet_root);
        let _local = EnvVarGuard::set_value("ATHO_QT_LOCAL", "1");
        let mut app = DesktopApp::new(Network::Regnet);
        app.network_traffic_samples.clear();
        let timestamp = current_unix_seconds().saturating_sub(60);
        app.push_network_traffic_sample(NetworkTrafficSample {
            timestamp_unix: timestamp,
            bytes_sent_per_second: 25.0,
            bytes_received_per_second: 50.0,
            total_bytes_sent: 1_000,
            total_bytes_received: 2_000,
        });
        app.last_network_traffic_snapshot = Some((
            Instant::now()
                .checked_sub(Duration::from_secs(31))
                .expect("prior instant"),
            1_000,
            2_000,
        ));

        app.record_network_traffic_sample(&test_connection_status(Network::Regnet, 5, 7));

        assert_eq!(app.network_traffic_samples.len(), 2);
        assert_eq!(app.network_traffic_samples[0].timestamp_unix, timestamp);
        assert_eq!(
            app.network_traffic_samples[1].bytes_received_per_second,
            0.0
        );
        let reloaded = load_network_traffic_samples(Network::Regnet);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded[0].timestamp_unix, timestamp);

        app.network_traffic_range = NetworkTrafficRange::SevenDays;
        app.network_traffic_zoom = 7.0;
        app.network_traffic_pan = 0.0;
        let early_window = app.network_traffic_window_bounds();
        app.network_traffic_pan = 1.0;
        let latest_window = app.network_traffic_window_bounds();
        assert_eq!(early_window.1 - early_window.0, 24 * 60 * 60);
        assert_eq!(latest_window.1 - latest_window.0, 24 * 60 * 60);
        assert!(latest_window.0 > early_window.0);
    }

    #[test]
    fn debug_console_output_and_history_are_bounded_on_utf8_boundaries() {
        let huge = serde_json::json!({ "block": "é".repeat(200_000) });
        let rendered = bounded_json_string(&huge, DEBUG_CONSOLE_MAX_OUTPUT_BYTES, true);
        assert!(rendered.len() <= DEBUG_CONSOLE_MAX_OUTPUT_BYTES);
        assert!(rendered.contains("Output truncated"));
        assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());

        let mut app = DesktopApp::new(Network::Mainnet);
        for index in 0..(DEBUG_CONSOLE_MAX_HISTORY + 20) {
            app.push_debug_console_entry(
                format!("command-{index}"),
                true,
                DebugConsoleEntry {
                    timestamp_unix: index as u64,
                    command_line: format!("command-{index}"),
                    command_name: String::from("test"),
                    group: atho_rpc::command::CommandGroup::Debug,
                    permission: atho_rpc::command::CommandPermission::PublicRead,
                    dangerous: false,
                    success: true,
                    network_label: String::from("atho-mainnet"),
                    output: "x".repeat(DEBUG_CONSOLE_MAX_OUTPUT_BYTES * 2),
                    error_code: None,
                },
            );
        }
        assert!(app.debug_console_history.len() <= DEBUG_CONSOLE_MAX_HISTORY);
        assert!(app.debug_console_entries.len() <= DEBUG_CONSOLE_MAX_ENTRIES);
        assert!(
            app.debug_console_entries
                .iter()
                .map(|entry| entry.output.len())
                .sum::<usize>()
                <= DEBUG_CONSOLE_MAX_RETAINED_BYTES
        );
        assert!(app
            .debug_console_entries
            .iter()
            .all(|entry| entry.output.len() <= DEBUG_CONSOLE_MAX_OUTPUT_BYTES));
    }
}

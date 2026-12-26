// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Node service layer for RPC, CLI, and GUI command execution.
//!
//! This module converts high-level operator requests into validated node
//! actions, gathers diagnostics, and formats human-readable command results.
//!
//! SECURITY: External callers never mutate chainstate directly. Every write path
//! still flows through the node's validated transaction or block submission APIs.
use crate::config::NodeConfig;
use crate::dev;
use crate::error::rpc_error_from_node;
use crate::error::NodeError;
use crate::explorer::{ExplorerIndex, IndexedWalletChainView};
use crate::mempool::{MempoolEntry, MempoolRelaySnapshot};
#[cfg(test)]
use crate::miner::Miner;
use crate::node_identity::{
    load_peer_identity_records, save_peer_identity_records, LocalNodeIdentityInfo, NodeIdentity,
    PeerIdentityRecord,
};
use crate::notifications;
use crate::orchestrator::NodeOrchestrator;
use crate::settlement::{
    agreeing_observer_groups, verify_observer_report, verify_partial_work_receipt_shape,
    SettlementAssurance, SettlementEvidenceSummary, SettlementHealthSnapshot, SettlementPolicy,
};
use crate::sync::{NodeSyncError, SyncNotice};
use crate::tcp_p2p::next_outbound_retry_delay;
use crate::validation::ValidationError;
use crate::wallet_history;
use atho_core::address::{
    address_typo_check, decode_payment_address_auto, encode_base56_address, encode_slh_address,
    slh_commitment_from_locking_script,
};
use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::{
    block_size::{initial_limit_state, AdaptiveBlockLimitDirection},
    params::consensus_params_for_network,
    pow, rules, subsidy,
};
use atho_core::constants::{
    ATOMS_PER_ATHO, BPS_DENOMINATOR, DECIMALS, DEFAULT_WALLET_MIN_CONFIRMATIONS,
    MAX_BLOCK_LIMIT_VBYTES, MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES,
    MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS, MAX_TRANSACTION_RAW_BYTES, MAX_TRANSACTION_VBYTES,
    MIN_BLOCK_LIMIT_VBYTES, MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE, MIN_TX_FEE_ATOMS,
    MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS, POW_AVERAGING_WINDOW_BLOCKS, POW_MEDIAN_WINDOW_BLOCKS,
};
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput};
use atho_p2p::address_manager::{format_remote_addr, parse_remote_addr};
use atho_p2p::config::{
    configured_bootstrap_peers, default_bootstrap_peers, encrypted_transport_required,
    network_params,
};
use atho_p2p::connection::{ConnectionDirection, ConnectionEvent};
use atho_p2p::encrypted_transport::ENCRYPTED_TRANSPORT_VERSION;
use atho_p2p::external_address::{
    AdvertiseMode, EndpointAnnouncement, EndpointSource, ExternalAddressManager,
    ExternalAddressStatus, AUTO_ENDPOINT_TTL_SECS,
};
use atho_p2p::node_identity::{
    default_transport_features, node_identity_id_hex, TransportAuthRole,
};
#[cfg(test)]
use atho_p2p::protocol::NODE_NETWORK;
use atho_p2p::protocol::{
    serves_blocks, serves_full_history, NetworkMessage, PeerAddress, PeerAuthMessage,
    P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY, P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES,
    P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH, P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING,
};
use atho_rpc::command::{
    command_definition, help_payload, CommandDefinition, CommandInvocation, CommandResponse,
};
use atho_rpc::request::{RpcRequest, WalletHistoryAddress};
use atho_rpc::response::{
    BlockTemplate, BlockTimestampStatus, FeeRateByDepth, FeeSuggestion, FeeSuggestions,
    InboundConnectivityStatus, MempoolFeeEstimate, MempoolInfo, MempoolPage, MempoolSpentInput,
    MempoolTransactionSummary, NetworkDiagnostics, NetworkPeerDiagnostics, NetworkPeerDirection,
    NetworkPrivacyStatus, NodeStatus, RpcResponse, WalletActivityEntry, WalletActivityKind,
    WalletActivityStatus, WalletScanSnapshot,
};
use atho_storage::db::{BlockArchiveRecord, PeerHealthRecord};
use atho_storage::error::StorageError;
use atho_storage::path::{database_dir, network_storage_size_bytes};
use atho_storage::replay::ReplayUtxoStore;
use atho_storage::settlement::{
    CompetingForkStatus, EvidenceOutpoint, ObserverReport, PartialWorkReceipt,
};
use atho_storage::utxo::UtxoEntry;
use atho_wallet::snapshot::WalletSnapshot;

const DIFFICULTY_DISPLAY_SCALE: u64 = 100_000_000;
const EXPLORER_API_SNAPSHOT_VERSION: u32 = 1;
const EXPLORER_API_SNAPSHOT_MAX_LAG_BLOCKS: u64 = 16;
const EXPLORER_API_SNAPSHOT_FILENAME: &str = "explorer-api-snapshot-v1.bin";
const HASHRATE_WINDOW_BLOCKS: usize = 120;
const BLOCKTIME_WINDOW_BLOCKS: usize = 120;
const FEE_WINDOW_BLOCKS: usize = 240;
const FEE_WINDOW_TRANSACTIONS: u64 = 1_000;
const MAX_TIP_COMPACT_ANNOUNCEMENT_BLOCKS: usize = 8;
/// Explicit recovery switch for the first miner after a complete testnet reset.
/// Ordinary public nodes must never infer this mode merely from having no peers.
pub const ATHO_ALLOW_ISOLATED_TESTNET_BOOTSTRAP_ENV: &str = "ATHO_ALLOW_ISOLATED_TESTNET_BOOTSTRAP";
pub(crate) const FEE_ESTIMATE_MAX_LOOKAHEAD_BLOCKS: u64 = 50;
pub(crate) const DEFAULT_FEE_ESTIMATE_TX_VSIZE: u64 = 590;
const WALLET_SCAN_PAGE_LIMIT: usize = 512;
/// Maximum UTXOs and activity entries returned for one wallet scan result page.
/// Fixed-array hashes are verbose in JSON, so bounding both vectors keeps RPC
/// frames comfortably below the transport limit even for very large wallets.
const WALLET_SCAN_RESULT_PAGE_LIMIT: usize = 1_024;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn ceil_div_u64(value: u64, divisor: u64) -> u64 {
    if divisor == 0 {
        return 0;
    }
    value.saturating_add(divisor.saturating_sub(1)) / divisor
}

pub(crate) fn next_reward_reference_height(tip_height: u64) -> u64 {
    tip_height.checked_add(1).unwrap_or(tip_height)
}

pub(crate) fn annualized_inflation_strings(
    annualized_issuance_atoms: u128,
    circulating_supply_atoms: u128,
) -> (Option<String>, Option<String>) {
    let ratio = scaled_ratio_u128_decimal(annualized_issuance_atoms, circulating_supply_atoms, 12)
        .map(|value| format_u128_scaled_decimal(value, 12));
    let percent = annualized_issuance_atoms
        .checked_mul(100)
        .and_then(|value| scaled_ratio_u128_decimal(value, circulating_supply_atoms, 6))
        .map(|value| format_u128_scaled_decimal(value, 6));
    (ratio, percent)
}

fn scaled_ratio_u128_decimal(
    numerator: u128,
    denominator: u128,
    scale_digits: u32,
) -> Option<u128> {
    if denominator == 0 {
        return None;
    }
    let scale = 10u128.checked_pow(scale_digits)?;
    numerator.checked_mul(scale)?.checked_div(denominator)
}

fn format_u128_scaled_decimal(value: u128, scale_digits: usize) -> String {
    if scale_digits == 0 {
        return value.to_string();
    }
    let divisor = 10u128.saturating_pow(scale_digits as u32).max(1);
    let whole = value / divisor;
    let fractional = value % divisor;
    format!("{whole}.{fractional:0scale_digits$}")
}

fn format_u128_atoms_decimal(atoms: u128) -> String {
    let divisor = u128::from(ATOMS_PER_ATHO);
    let whole = atoms / divisor;
    let fractional = atoms % divisor;
    format!("{whole}.{fractional:0width$}", width = DECIMALS)
}

fn current_unix_timestamp_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn total_block_count_at_tip(tip_height: u64) -> u128 {
    u128::from(tip_height) + 1
}

pub(crate) fn circulating_supply_at_tip(
    network: Network,
    tip_height: u64,
    coinbase_maturity_blocks: u64,
) -> u128 {
    if coinbase_maturity_blocks == 0 {
        return subsidy::cumulative_issued_through_height_for_network(network, tip_height);
    }

    let total_blocks = total_block_count_at_tip(tip_height);
    let maturity = u128::from(coinbase_maturity_blocks);
    if total_blocks < maturity {
        return 0;
    }

    let mature_height = u64::try_from(total_blocks - maturity).unwrap_or(u64::MAX);
    subsidy::cumulative_issued_through_height_for_network(network, mature_height)
}

fn adaptive_direction_label(direction: AdaptiveBlockLimitDirection) -> &'static str {
    match direction {
        AdaptiveBlockLimitDirection::Expand => "expand",
        AdaptiveBlockLimitDirection::Shrink => "shrink",
        AdaptiveBlockLimitDirection::Hold => "hold",
    }
}

fn network_pressure_label(mempool_vbytes: u64, block_vbytes: u64) -> &'static str {
    if block_vbytes == 0 || mempool_vbytes < block_vbytes {
        "low"
    } else if mempool_vbytes < block_vbytes.saturating_mul(3) {
        "moderate"
    } else if mempool_vbytes < block_vbytes.saturating_mul(12) {
        "busy"
    } else if mempool_vbytes <= block_vbytes.saturating_mul(FEE_ESTIMATE_MAX_LOOKAHEAD_BLOCKS) {
        "high"
    } else {
        "extreme"
    }
}

fn fee_suggestion(
    label: &str,
    fee_rate_atoms_per_vbyte: u64,
    tx_vsize: u64,
    estimated_target: &str,
) -> FeeSuggestion {
    let total_fee_atoms = MIN_TX_FEE_ATOMS.max(fee_rate_atoms_per_vbyte.saturating_mul(tx_vsize));
    FeeSuggestion {
        label: String::from(label),
        fee_rate_atoms_per_vbyte,
        total_fee_atoms,
        estimated_target: String::from(estimated_target),
    }
}

/// Snapshot of the local node state used by operator interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemStatus {
    pub network: Network,
    pub block_count: u64,
    pub tip_hash: [u8; 48],
    pub mempool_count: usize,
    pub mempool_total_fee_atoms: u64,
    pub wallet_snapshot: WalletSnapshot,
    pub running: bool,
    pub headers_synced: bool,
    pub sync_best_height: u64,
}

#[derive(Debug, Clone, Default)]
struct PeerTrafficStats {
    bytes_sent: u64,
    bytes_received: u64,
    last_send_unix: Option<u64>,
    last_receive_unix: Option<u64>,
    node_id_hex: Option<String>,
    node_public_key_hex: Option<String>,
    identity_status: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct NetworkRuntimeView {
    bytes_sent: u64,
    bytes_received: u64,
    peers: BTreeMap<String, PeerTrafficStats>,
}

pub(crate) fn is_public_inbound_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && first != 0
                && first < 224
                && !(first == 100 && (64..=127).contains(&second))
                && !(first == 198 && (18..=19).contains(&second))
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PeerSessionPerformance {
    pub(crate) useful_blocks: u64,
    pub(crate) useful_headers: u64,
    pub(crate) useful_transactions: u64,
    pub(crate) invalid_responses: u64,
    pub(crate) stalled_requests: u64,
    pub(crate) resource_limit_hits: u64,
    pub(crate) dropped_outbound_messages: u64,
    pub(crate) validation_latency_ms_total: u64,
    pub(crate) validation_samples: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedPendingTransaction {
    pub(crate) txid: [u8; 48],
    pub(crate) fee_atoms: u64,
    pub(crate) size_bytes: u64,
    pub(crate) size_vbytes: u64,
    pub(crate) feerate_atoms_per_vbyte: u64,
    pub(crate) received_at_unix: u64,
}

impl Default for CachedPendingTransaction {
    fn default() -> Self {
        Self {
            txid: [0u8; 48],
            fee_atoms: 0,
            size_bytes: 0,
            size_vbytes: 0,
            feerate_atoms_per_vbyte: 0,
            received_at_unix: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MempoolSummaryCache {
    pub(crate) network: Option<Network>,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) transaction_count: usize,
    pub(crate) mempool_size_bytes: u64,
    pub(crate) mempool_vsize_bytes: u64,
    pub(crate) total_fee_atoms: u64,
    pub(crate) average_fee_atoms: u64,
    pub(crate) highest_fee: Option<CachedPendingTransaction>,
    pub(crate) lowest_fee: Option<CachedPendingTransaction>,
    pub(crate) estimated_next_block_tx_count: usize,
    pub(crate) status: &'static str,
    pub(crate) recent_transactions: Vec<CachedPendingTransaction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ChainStatsCache {
    pub(crate) network: Option<Network>,
    pub(crate) tip_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub(crate) tip_hash: [u8; 48],
    pub(crate) total_transactions: u64,
    pub(crate) total_blocks: u64,
    pub(crate) hashrate_window_blocks: usize,
    pub(crate) estimated_hashrate_hps: u64,
    pub(crate) blocktime_window_blocks: usize,
    pub(crate) average_block_time_millis: u64,
    pub(crate) difficulty_ratio_scaled: u64,
    pub(crate) current_block_reward_atoms: u64,
    pub(crate) total_mined_supply_atoms: u128,
    pub(crate) circulating_supply_atoms: u128,
    pub(crate) average_confirmed_fee_atoms: u64,
    pub(crate) average_fee_window_transactions: u64,
    pub(crate) average_fee_window_blocks: usize,
    pub(crate) genesis_timestamp: u64,
}

impl Default for ChainStatsCache {
    fn default() -> Self {
        Self {
            network: None,
            tip_height: 0,
            tip_hash: [0u8; 48],
            total_transactions: 0,
            total_blocks: 0,
            hashrate_window_blocks: 0,
            estimated_hashrate_hps: 0,
            blocktime_window_blocks: 0,
            average_block_time_millis: 0,
            difficulty_ratio_scaled: 0,
            current_block_reward_atoms: 0,
            total_mined_supply_atoms: 0,
            circulating_supply_atoms: 0,
            average_confirmed_fee_atoms: 0,
            average_fee_window_transactions: 0,
            average_fee_window_blocks: 0,
            genesis_timestamp: 0,
        }
    }
}

/// One fully prepared wallet result set for the current chain and mempool tip.
///
/// A large, frequently-used address can have many thousands of activity rows.
/// Result pagination must not rebuild and re-sort that full history for every
/// 1,024-row RPC page, so the service keeps the most recently requested address
/// page and only clones the bounded slice returned to the caller.
#[derive(Debug, Clone)]
struct PreparedWalletScan {
    addresses: Vec<WalletHistoryAddress>,
    height: u64,
    tip_hash: [u8; 48],
    mempool_fingerprint: [u8; 32],
    scan_cursor: usize,
    next_scan_cursor: Option<usize>,
    scanned_address_count: usize,
    total_address_count: usize,
    used_payment_digests: Vec<[u8; 32]>,
    owned_unspent_outputs: Vec<UtxoEntry>,
    total_owned_unspent_atoms: u128,
    total_consensus_spendable_atoms: u128,
    total_default_policy_spendable_atoms: u128,
    activity: Vec<WalletActivityEntry>,
    activity_complete: bool,
}

impl PreparedWalletScan {
    fn matches(
        &self,
        addresses: &[WalletHistoryAddress],
        height: u64,
        tip_hash: [u8; 48],
        mempool_fingerprint: [u8; 32],
        scan_cursor: usize,
        total_address_count: usize,
    ) -> bool {
        self.addresses == addresses
            && self.height == height
            && self.tip_hash == tip_hash
            && self.mempool_fingerprint == mempool_fingerprint
            && self.scan_cursor == scan_cursor
            && self.total_address_count == total_address_count
    }

    fn page(&self, result_cursor: usize, result_limit: usize) -> WalletScanSnapshot {
        let result_end = result_cursor.saturating_add(result_limit);
        let owned_unspent_outputs = self
            .owned_unspent_outputs
            .get(
                result_cursor.min(self.owned_unspent_outputs.len())
                    ..result_end.min(self.owned_unspent_outputs.len()),
            )
            .unwrap_or_default()
            .to_vec();
        let activity = self
            .activity
            .get(result_cursor.min(self.activity.len())..result_end.min(self.activity.len()))
            .unwrap_or_default()
            .to_vec();
        let next_result_cursor = (result_end < self.owned_unspent_outputs.len()
            || result_end < self.activity.len())
        .then_some(result_end);
        WalletScanSnapshot {
            height: self.height,
            tip_hash: self.tip_hash,
            mempool_fingerprint: self.mempool_fingerprint,
            scan_cursor: self.scan_cursor,
            next_scan_cursor: self.next_scan_cursor,
            result_cursor,
            next_result_cursor,
            scanned_address_count: self.scanned_address_count,
            total_address_count: self.total_address_count,
            used_payment_digests: if result_cursor == 0 {
                self.used_payment_digests.clone()
            } else {
                Vec::new()
            },
            total_owned_unspent_output_count: self.owned_unspent_outputs.len(),
            total_owned_unspent_atoms: self.total_owned_unspent_atoms,
            total_consensus_spendable_atoms: self.total_consensus_spendable_atoms,
            total_default_policy_spendable_atoms: self.total_default_policy_spendable_atoms,
            total_activity_count: self.activity.len(),
            owned_unspent_outputs,
            activity,
            activity_complete: self.activity_complete,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExplorerApiSnapshot {
    version: u32,
    network: Network,
    #[serde(with = "serde_big_array::BigArray")]
    genesis_hash: [u8; 48],
    indexed_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    indexed_tip_hash: [u8; 48],
    explorer_index: ExplorerIndex,
    chain_stats: ChainStatsCache,
    saved_at_unix: u64,
}

/// Mutable service façade around a running [`NodeOrchestrator`].
#[derive(Debug)]
pub struct NodeService {
    orchestrator: NodeOrchestrator,
    wallet_snapshot: WalletSnapshot,
    network_runtime: NetworkRuntimeView,
    inbound_connectivity: InboundConnectivityStatus,
    external_address_manager: ExternalAddressManager,
    peer_health_cache: BTreeMap<String, PeerHealthRecord>,
    peer_identity_cache: BTreeMap<String, PeerIdentityRecord>,
    node_identity: OnceLock<Result<NodeIdentity, String>>,
    persistent_node_identity: bool,
    explorer_index: ExplorerIndex,
    explorer_index_ready: bool,
    explorer_index_source: &'static str,
    explorer_snapshot_persisted_unix: Option<u64>,
    explorer_snapshot_height: Option<u64>,
    explorer_snapshot_tip_hash: Option<[u8; 48]>,
    mempool_summary: MempoolSummaryCache,
    chain_stats: ChainStatsCache,
    prepared_wallet_scan: Mutex<Option<PreparedWalletScan>>,
}

impl NodeService {
    /// Creates a new service with a fresh orchestrator.
    pub fn new(config: NodeConfig) -> Self {
        let network = config.network;
        let auto_port_mapping = config.peers.auto_port_mapping;
        let external_address_manager = external_address_manager_from_config(&config);
        let orchestrator = NodeOrchestrator::new(config);
        let inbound_connectivity = InboundConnectivityStatus {
            auto_port_mapping,
            advertise_mode: external_address_manager.mode().to_string(),
            mapping_state: String::from("not_started"),
            ..Default::default()
        };
        Self {
            orchestrator,
            wallet_snapshot: WalletSnapshot::default(),
            network_runtime: NetworkRuntimeView::default(),
            inbound_connectivity,
            external_address_manager,
            peer_health_cache: BTreeMap::new(),
            peer_identity_cache: load_peer_identity_records(network),
            node_identity: OnceLock::new(),
            persistent_node_identity: true,
            explorer_index: ExplorerIndex::default_for_network(network),
            explorer_index_ready: false,
            explorer_index_source: "cold",
            explorer_snapshot_persisted_unix: None,
            explorer_snapshot_height: None,
            explorer_snapshot_tip_hash: None,
            mempool_summary: MempoolSummaryCache {
                network: Some(network),
                ..MempoolSummaryCache::default()
            },
            chain_stats: ChainStatsCache {
                network: Some(network),
                ..ChainStatsCache::default()
            },
            prepared_wallet_scan: Mutex::new(None),
        }
    }

    /// Creates an ephemeral service for tests and local tooling.
    pub fn new_ephemeral(config: NodeConfig) -> Self {
        let network = config.network;
        let auto_port_mapping = config.peers.auto_port_mapping;
        let external_address_manager = external_address_manager_from_config(&config);
        let orchestrator = NodeOrchestrator {
            runtime: crate::runtime::NodeRuntime::new(config),
            sync: crate::sync::NodeSync::new(network),
            rpc_server: atho_rpc::server::RpcServer::new(network),
        };
        let inbound_connectivity = InboundConnectivityStatus {
            auto_port_mapping,
            advertise_mode: external_address_manager.mode().to_string(),
            mapping_state: String::from("not_started"),
            ..Default::default()
        };
        Self {
            orchestrator,
            wallet_snapshot: WalletSnapshot::default(),
            network_runtime: NetworkRuntimeView::default(),
            inbound_connectivity,
            external_address_manager,
            peer_health_cache: BTreeMap::new(),
            peer_identity_cache: BTreeMap::new(),
            node_identity: OnceLock::new(),
            persistent_node_identity: false,
            explorer_index: ExplorerIndex::default_for_network(network),
            explorer_index_ready: false,
            explorer_index_source: "cold",
            explorer_snapshot_persisted_unix: None,
            explorer_snapshot_height: None,
            explorer_snapshot_tip_hash: None,
            mempool_summary: MempoolSummaryCache {
                network: Some(network),
                ..MempoolSummaryCache::default()
            },
            chain_stats: ChainStatsCache {
                network: Some(network),
                ..ChainStatsCache::default()
            },
            prepared_wallet_scan: Mutex::new(None),
        }
    }

    pub fn try_new(config: NodeConfig) -> Result<Self, NodeError> {
        let network = config.network;
        let auto_port_mapping = config.peers.auto_port_mapping;
        let external_address_manager = external_address_manager_from_config(&config);
        let orchestrator = NodeOrchestrator::try_new(config)?;
        let inbound_connectivity = InboundConnectivityStatus {
            auto_port_mapping,
            advertise_mode: external_address_manager.mode().to_string(),
            mapping_state: String::from("not_started"),
            ..Default::default()
        };
        Ok(Self {
            orchestrator,
            wallet_snapshot: WalletSnapshot::default(),
            network_runtime: NetworkRuntimeView::default(),
            inbound_connectivity,
            external_address_manager,
            peer_health_cache: BTreeMap::new(),
            peer_identity_cache: load_peer_identity_records(network),
            node_identity: OnceLock::new(),
            persistent_node_identity: true,
            explorer_index: ExplorerIndex::default_for_network(network),
            explorer_index_ready: false,
            explorer_index_source: "cold",
            explorer_snapshot_persisted_unix: None,
            explorer_snapshot_height: None,
            explorer_snapshot_tip_hash: None,
            mempool_summary: MempoolSummaryCache {
                network: Some(network),
                ..MempoolSummaryCache::default()
            },
            chain_stats: ChainStatsCache {
                network: Some(network),
                ..ChainStatsCache::default()
            },
            prepared_wallet_scan: Mutex::new(None),
        })
    }

    /// Starts the orchestrator and seeds the initial peer graph view.
    pub fn start(&mut self) {
        self.orchestrator.start();
        self.seed_peer_graph();
        self.restore_api_snapshot_if_valid();
        self.refresh_runtime_views();
    }

    pub fn stop(&mut self) {
        self.persist_api_snapshot_if_enabled(true);
        self.orchestrator.stop();
    }

    pub fn network(&self) -> Network {
        self.orchestrator.runtime.node.config.network
    }

    /// Handles read-only RPC requests.
    pub fn handle(&self, request: RpcRequest) -> RpcResponse {
        match request {
            RpcRequest::Authenticated { request, .. } => self.handle(*request),
            RpcRequest::GetNetwork => RpcResponse::Network(self.network().id().to_string()),
            RpcRequest::GetBlockCount => {
                RpcResponse::BlockCount(self.orchestrator.runtime.node.height())
            }
            RpcRequest::GetNodeStatus => RpcResponse::NodeStatus(self.node_status()),
            RpcRequest::GetMempoolInfo => RpcResponse::MempoolInfo(MempoolInfo {
                transaction_count: self.orchestrator.runtime.node.mempool_len(),
                total_fee_atoms: self.orchestrator.runtime.node.mempool_total_fee_atoms(),
            }),
            RpcRequest::GetMempoolPage { cursor, limit } => {
                RpcResponse::MempoolPage(self.mempool_page(cursor, limit))
            }
            RpcRequest::GetMempoolFeeEstimate { tx_vsize } => RpcResponse::MempoolFeeEstimate(
                self.mempool_fee_estimate(tx_vsize.unwrap_or(DEFAULT_FEE_ESTIMATE_TX_VSIZE)),
            ),
            RpcRequest::GetMempoolSpentInputs => RpcResponse::MempoolSpentInputs(
                self.orchestrator
                    .runtime
                    .node
                    .mempool_spent_inputs()
                    .into_iter()
                    .map(|(txid, output_index)| MempoolSpentInput { txid, output_index })
                    .collect(),
            ),
            RpcRequest::GetTransaction { txid } => RpcResponse::Transaction(
                self.orchestrator
                    .runtime
                    .node
                    .mempool_entry(&txid)
                    .map(|entry| std::sync::Arc::unwrap_or_clone(entry.transaction))
                    .or_else(|| {
                        self.orchestrator
                            .runtime
                            .node
                            .transaction_record_by_txid(txid)
                            .map(|record| record.transaction)
                    }),
            ),
            RpcRequest::ListUtxos => RpcResponse::Utxos(self.list_utxos()),
            RpcRequest::GetWalletActivity { addresses } => match self.wallet_activity(&addresses) {
                Ok(activity) => RpcResponse::WalletActivity(activity),
                Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
            },
            RpcRequest::GetWalletScanSnapshot { addresses } => {
                match self.wallet_scan_snapshot(&addresses) {
                    Ok(snapshot) => RpcResponse::WalletScanSnapshot(snapshot),
                    Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
                }
            }
            RpcRequest::GetWalletScanSnapshotPage {
                addresses,
                cursor,
                limit,
                total_address_count,
                result_cursor,
                result_limit,
            } => {
                match self.wallet_scan_snapshot_page(
                    &addresses,
                    cursor,
                    limit,
                    total_address_count,
                    result_cursor,
                    result_limit,
                ) {
                    Ok(snapshot) => RpcResponse::WalletScanSnapshot(snapshot),
                    Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
                }
            }
            RpcRequest::ExecuteCommand(invocation) => self.execute_command(invocation),
            RpcRequest::GetBlockTemplate => {
                let status = self.node_status();
                if let Some(reason) = Self::mining_template_sync_block_reason(&status) {
                    if dev::trace_logs_enabled() {
                        let _ = dev::append_log("athod", &format!("rpc template paused {reason}"));
                    }
                    return RpcResponse::Error(atho_rpc::error::RpcError::node_not_ready(reason));
                }
                match self.orchestrator.runtime.node.build_candidate_block() {
                    Ok(block) => {
                        if dev::trace_logs_enabled() {
                            let _ = dev::append_log(
                                "athod",
                                &format!(
                                    "rpc template height={} mempool={} fees={}",
                                    block.header.height,
                                    self.orchestrator.runtime.node.mempool_len(),
                                    block.fees_total_atoms
                                ),
                            );
                        }
                        RpcResponse::BlockTemplate(self.block_template(block))
                    }
                    Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
                }
            }
            RpcRequest::SubmitBlock(_) | RpcRequest::SubmitTransaction { .. } => {
                RpcResponse::Error(atho_rpc::error::RpcError::invalid_request(
                    "submit requests require mutable RPC handling",
                ))
            }
        }
    }

    /// Handles mutable RPC requests that may update node state.
    pub fn handle_mut(&mut self, request: RpcRequest) -> RpcResponse {
        match request {
            RpcRequest::Authenticated { request, .. } => self.handle_mut(*request),
            RpcRequest::ExecuteCommand(invocation) => self.execute_command_mut(invocation),
            RpcRequest::SubmitTransaction {
                transaction,
                fee_atoms,
            } => {
                let txid_for_log = hex::encode(transaction.txid());
                let status = self.node_status();
                let response =
                    if let Some(reason) = Self::transaction_submission_sync_block_reason(&status) {
                        RpcResponse::Error(atho_rpc::error::RpcError::node_not_ready(reason))
                    } else {
                        match self
                            .orchestrator
                            .runtime
                            .node
                            .submit_transaction(MempoolEntry::new(transaction, fee_atoms))
                        {
                            Ok(txid) => {
                                self.refresh_runtime_views();
                                let _ = notifications::notify_sent_transaction(
                                    self.network(),
                                    txid,
                                    fee_atoms,
                                );
                                RpcResponse::TransactionSubmitted(txid)
                            }
                            Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
                        }
                    };
                match &response {
                    RpcResponse::TransactionSubmitted(_) if dev::trace_logs_enabled() => {
                        let _ = dev::append_log(
                            "athod",
                            &format!(
                                "rpc tx submitted txid={} fee_atoms={} mempool={}",
                                txid_for_log,
                                fee_atoms,
                                self.orchestrator.runtime.node.mempool_len()
                            ),
                        );
                    }
                    RpcResponse::TransactionSubmitted(_) => {}
                    RpcResponse::Error(err) => {
                        let _ = dev::append_log(
                            "athod",
                            &format!(
                                "rpc tx rejected txid={} fee_atoms={} error={err}",
                                txid_for_log, fee_atoms
                            ),
                        );
                        if let Some(descriptor) = atho_errors::registry_descriptor(&err.code) {
                            let _ = dev::append_atho_error(
                                "athod",
                                &atho_errors::AthoError::new(
                                    descriptor,
                                    "atho-node::service",
                                    err.message.clone(),
                                )
                                .with_safe_details(
                                    err.details.clone().unwrap_or_else(|| {
                                        format!("txid={txid_for_log} fee_atoms={fee_atoms}")
                                    }),
                                ),
                            );
                        }
                    }
                    _ => {}
                }
                response
            }
            RpcRequest::SubmitBlock(block) => {
                let block_hash = block.header.block_hash();
                let status = self.node_status();
                let response = if let Some(err) = Self::stale_mined_block_error(&block, &status) {
                    RpcResponse::Error(err)
                } else {
                    match self.orchestrator.runtime.node.submit_block(&block) {
                        Ok(()) => {
                            self.orchestrator
                                .sync
                                .prime(&self.orchestrator.runtime.node);
                            self.refresh_runtime_views();
                            let reward_atoms = block
                                .transactions
                                .first()
                                .and_then(|transaction| transaction.checked_output_value_atoms())
                                .unwrap_or(0);
                            let _ = notifications::notify_block_mined(
                                self.network(),
                                block.header.height,
                                block_hash,
                                reward_atoms,
                            );
                            RpcResponse::BlockSubmitted {
                                accepted: true,
                                block_hash,
                            }
                        }
                        Err(err) => RpcResponse::Error(rpc_error_from_node(err)),
                    }
                };
                match &response {
                    RpcResponse::BlockSubmitted { accepted: true, .. }
                        if dev::trace_logs_enabled() =>
                    {
                        let block_summary = dev::summarize_block(&block);
                        let _ = dev::append_log(
                            "athod",
                            &format!(
                                "rpc block accepted height={} mempool={} {block_summary}",
                                self.orchestrator.runtime.node.height(),
                                self.orchestrator.runtime.node.mempool_len(),
                            ),
                        );
                    }
                    RpcResponse::BlockSubmitted { accepted: true, .. } => {}
                    RpcResponse::Error(err) => {
                        let block_summary = dev::summarize_block(&block);
                        let _ = dev::append_log(
                            "athod",
                            &format!("rpc block rejected error={err} {block_summary}"),
                        );
                        if let Some(descriptor) = atho_errors::registry_descriptor(&err.code) {
                            let _ = dev::append_atho_error(
                                "athod",
                                &atho_errors::AthoError::new(
                                    descriptor,
                                    "atho-node::service",
                                    err.message.clone(),
                                )
                                .with_safe_details(
                                    err.details.clone().unwrap_or_else(|| block_summary.clone()),
                                ),
                            );
                        }
                    }
                    _ => {}
                }
                response
            }
            other => self.handle(other),
        }
    }

    fn block_template(&self, block: Block) -> BlockTemplate {
        BlockTemplate {
            network: self.network(),
            height: block.header.height,
            previous_block_hash: block.header.previous_block_hash,
            target: block.header.difficulty_target_or_bits,
            active_block_limit_vbytes: self
                .orchestrator
                .runtime
                .node
                .active_block_limit_vbytes_for_next_block(),
            transaction_count: block.transactions.len(),
            fees_atoms: block.fees_total_atoms,
            block,
        }
    }

    fn mempool_page(&self, cursor: usize, limit: usize) -> MempoolPage {
        const MAX_PAGE_ENTRIES: usize = 200;

        let node = &self.orchestrator.runtime.node;
        let total_transactions = node.mempool_len();
        let cursor = cursor.min(total_transactions);
        let limit = limit.clamp(1, MAX_PAGE_ENTRIES);
        let entries = node
            .mempool_entries_iter()
            .skip(cursor)
            .take(limit)
            .map(|entry| MempoolTransactionSummary {
                txid: entry.txid(),
                output_amount_atoms: entry
                    .transaction
                    .checked_output_value_atoms()
                    // Mempool admission already rejects overflowing outputs. Keep
                    // the read-only inspector non-panicking if that invariant is
                    // ever violated by corrupted in-memory state.
                    .unwrap_or_default(),
                fee_atoms: entry.fee_atoms,
                vsize_bytes: entry.vsize_bytes() as u64,
                received_at_unix: entry.received_at_unix(),
            })
            .collect::<Vec<_>>();
        let consumed = cursor.saturating_add(entries.len());
        MempoolPage {
            fingerprint: node.mempool_fingerprint(),
            cursor,
            next_cursor: (consumed < total_transactions).then_some(consumed),
            total_transactions,
            entries,
        }
    }

    fn list_utxos(&self) -> Vec<atho_storage::utxo::UtxoEntry> {
        self.orchestrator
            .runtime
            .node
            .utxo_entries()
            .cloned()
            .collect()
    }

    pub fn mempool_fee_estimate(&self, tx_vsize: u64) -> MempoolFeeEstimate {
        let tx_vsize = tx_vsize.clamp(1, MAX_TRANSACTION_VBYTES as u64);
        let block_vbytes = self
            .orchestrator
            .runtime
            .node
            .active_block_limit_vbytes_for_next_block()
            .min(MAX_BLOCK_VBYTES as u64);
        let max_scanned_vbytes = block_vbytes.saturating_mul(FEE_ESTIMATE_MAX_LOOKAHEAD_BLOCKS);
        let node = &self.orchestrator.runtime.node;
        let mempool_tx_count = node.mempool_len();
        let mempool_vbytes_total = node.mempool_total_vbytes() as u64;
        let mempool_blocks_estimated = ceil_div_u64(mempool_vbytes_total, block_vbytes);
        let min_rate = MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE;
        let targets = [
            ("quarter", ceil_div_u64(block_vbytes, 4)),
            ("half", ceil_div_u64(block_vbytes, 2)),
            ("one", block_vbytes),
            ("two", block_vbytes.saturating_mul(2)),
            ("three", block_vbytes.saturating_mul(3)),
            ("six", block_vbytes.saturating_mul(6)),
            ("twelve", block_vbytes.saturating_mul(12)),
            ("twenty_five", block_vbytes.saturating_mul(25)),
            ("fifty", max_scanned_vbytes),
        ];
        let mut rates_by_depth = [min_rate; 9];
        let mut cumulative_vbytes = 0u64;
        let mut scanned_tx_count = 0usize;
        let mut scanned_rates = Vec::new();

        for entry in node.mempool_entries_by_fee_rate_iter() {
            let vbytes = entry.vsize_bytes().max(1) as u64;
            let fee_rate = entry.feerate_atoms_per_vbyte();
            if fee_rate < min_rate {
                continue;
            }
            if cumulative_vbytes >= max_scanned_vbytes {
                break;
            }
            let remaining_scan = max_scanned_vbytes.saturating_sub(cumulative_vbytes);
            cumulative_vbytes = cumulative_vbytes.saturating_add(vbytes.min(remaining_scan));
            scanned_tx_count = scanned_tx_count.saturating_add(1);
            scanned_rates.push(fee_rate);
            for (index, (_, target_vbytes)) in targets.iter().enumerate() {
                if rates_by_depth[index] == min_rate && cumulative_vbytes >= *target_vbytes {
                    rates_by_depth[index] = fee_rate.max(min_rate);
                }
            }
        }

        let sample_size = scanned_rates.len();
        let (avg, median) = if scanned_rates.is_empty() {
            (min_rate, min_rate)
        } else {
            let sum = scanned_rates
                .iter()
                .fold(0u128, |acc, rate| acc.saturating_add(*rate as u128));
            let avg = sum
                .div_ceil(scanned_rates.len() as u128)
                .min(u64::MAX as u128) as u64;
            (avg, scanned_rates[scanned_rates.len() / 2])
        };
        let fee_rate_by_depth = FeeRateByDepth {
            quarter_block: rates_by_depth[0],
            half_block: rates_by_depth[1],
            one_block: rates_by_depth[2],
            two_blocks: rates_by_depth[3],
            three_blocks: rates_by_depth[4],
            six_blocks: rates_by_depth[5],
            twelve_blocks: rates_by_depth[6],
            twenty_five_blocks: rates_by_depth[7],
            fifty_blocks: rates_by_depth[8],
        };
        let suggestions = FeeSuggestions {
            minimum: fee_suggestion(
                "Minimum",
                min_rate,
                tx_vsize,
                "meets the consensus fee floor",
            ),
            economy: fee_suggestion(
                "Economy",
                fee_rate_by_depth.six_blocks,
                tx_vsize,
                "low-priority inclusion above the minimum fee",
            ),
            normal: fee_suggestion(
                "Normal",
                fee_rate_by_depth.three_blocks,
                tx_vsize,
                "balanced fee for typical inclusion",
            ),
            priority: fee_suggestion(
                "Priority",
                fee_rate_by_depth.one_block,
                tx_vsize,
                "strong next-block fee target",
            ),
            fast: fee_suggestion(
                "Fast",
                fee_rate_by_depth.quarter_block,
                tx_vsize,
                "aggressive next-block fee priority",
            ),
        };
        let suggested_fee_rate = suggestions.normal.fee_rate_atoms_per_vbyte.max(min_rate);
        let scanned_vbytes = cumulative_vbytes.min(max_scanned_vbytes);
        let scan_limited_by =
            if scanned_vbytes >= max_scanned_vbytes && mempool_vbytes_total > max_scanned_vbytes {
                "max_lookahead"
            } else {
                "end_of_mempool"
            };

        MempoolFeeEstimate {
            min_fee_rate_atoms_per_vbyte: min_rate,
            sample_size,
            sample_limit: usize::try_from(FEE_ESTIMATE_MAX_LOOKAHEAD_BLOCKS).unwrap_or(50),
            block_vbytes,
            max_lookahead_blocks: FEE_ESTIMATE_MAX_LOOKAHEAD_BLOCKS,
            max_scanned_vbytes,
            mempool_tx_count,
            mempool_vbytes_total,
            mempool_blocks_estimated,
            scanned_tx_count,
            scanned_vbytes,
            scan_limited_by: String::from(scan_limited_by),
            network_pressure: String::from(network_pressure_label(
                mempool_vbytes_total,
                block_vbytes,
            )),
            fee_rate_by_depth,
            suggestions,
            avg_top_fee_rate_atoms_per_vbyte: avg,
            median_top_fee_rate_atoms_per_vbyte: median,
            suggested_fee_rate_atoms_per_vbyte: suggested_fee_rate,
            suggested_total_fee_atoms_for_vsize: MIN_TX_FEE_ATOMS
                .max(suggested_fee_rate.saturating_mul(tx_vsize)),
            minimum_total_fee_atoms_for_vsize: MIN_TX_FEE_ATOMS
                .max(min_rate.saturating_mul(tx_vsize)),
            tx_vsize_used_for_estimate: tx_vsize,
            cache_age_seconds: 0,
        }
    }

    fn execute_command(&self, invocation: CommandInvocation) -> RpcResponse {
        let definition = match self.prepare_command_execution(&invocation) {
            Ok(definition) => definition,
            Err(err) => return RpcResponse::Error(err),
        };
        if definition.permission.requires_mutable_access() {
            return RpcResponse::Error(atho_rpc::error::RpcError::invalid_request(format!(
                "command {} requires mutable RPC handling",
                definition.name
            )));
        }
        let data = match self.execute_command_data(definition, &invocation.args) {
            Ok(data) => data,
            Err(err) => return RpcResponse::Error(err),
        };
        self.command_response(definition, data)
    }

    fn execute_command_mut(&mut self, invocation: CommandInvocation) -> RpcResponse {
        let definition = match self.prepare_command_execution(&invocation) {
            Ok(definition) => definition,
            Err(err) => return RpcResponse::Error(err),
        };
        let data = if definition.permission.requires_mutable_access() {
            match self.execute_command_data_mut(definition, &invocation.args) {
                Ok(data) => data,
                Err(err) => return RpcResponse::Error(err),
            }
        } else {
            match self.execute_command_data(definition, &invocation.args) {
                Ok(data) => data,
                Err(err) => return RpcResponse::Error(err),
            }
        };
        self.command_response(definition, data)
    }

    fn command_response(&self, definition: &'static CommandDefinition, data: Value) -> RpcResponse {
        RpcResponse::Command(CommandResponse {
            command: definition.name.to_string(),
            group: definition.group,
            permission: definition.permission,
            dangerous: definition.dangerous,
            network: self.network().id().to_string(),
            data,
        })
    }

    fn prepare_command_execution(
        &self,
        invocation: &CommandInvocation,
    ) -> Result<&'static CommandDefinition, atho_rpc::error::RpcError> {
        let name = invocation.name.trim();
        let Some(definition) = command_definition(name) else {
            return Err(atho_rpc::error::RpcError::method_not_found());
        };

        if definition.dangerous && !invocation.confirmed {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "command {} requires confirmation",
                definition.name
            )));
        }
        if !definition.mainnet_allowed && self.network() == Network::Mainnet {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "command {} is blocked on mainnet",
                definition.name
            )));
        }
        if definition.test_only && !matches!(self.network(), Network::Regnet | Network::Prunetest) {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "command {} is only available on test networks",
                definition.name
            )));
        }
        Ok(definition)
    }

    fn execute_command_data(
        &self,
        definition: &'static CommandDefinition,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        match definition.name {
            "help" => self.command_help(args),
            "getstatus" => self.command_getstatus(args),
            "gethealth" => self.command_gethealth(args),
            "getversion" => self.command_getversion(args),
            "geterrorcodes" => self.command_geterrorcodes(args),
            "getrpcinfo" => self.command_getrpcinfo(args),
            "getmemoryinfo" => self.command_getmemoryinfo(args),
            "uptime" => self.command_uptime(args),
            "getblockcount" => self.command_getblockcount(args),
            "getbestblockhash" => self.command_getbestblockhash(args),
            "getblockhash" => self.command_getblockhash(args),
            "getblock" => self.command_getblock(args),
            "getblockheader" => self.command_getblockheader(args),
            "getblockchaininfo" => self.command_getblockchaininfo(args),
            "getinflationinfo" => self.command_getinflationinfo(args),
            "getblockstats" => self.command_getblockstats(args),
            "getchaintips" => self.command_getchaintips(args),
            "getreorginfo" => self.command_getreorginfo(args),
            "getreorghistory" => self.command_getreorghistory(args),
            "getchainchanges" => self.command_getchainchanges(args),
            "getsettlementassurance" => self.command_getsettlementassurance(args),
            "getsettlementevidence" => self.command_getsettlementevidence(args),
            "getchaintxstats" => self.command_getchaintxstats(args),
            "getdifficulty" => self.command_getdifficulty(args),
            "gettxout" => self.command_gettxout(args),
            "gettxoutsetinfo" => self.command_gettxoutsetinfo(args),
            "verifychain" => self.command_verifychain(args),
            "getchainwork" => self.command_getchainwork(args),
            "getrulesetinfo" => self.command_getrulesetinfo(args),
            "getconsensusstatus" => self.command_getconsensusstatus(args),
            "getnetworkinfo" => self.command_getnetworkinfo(args),
            "getconnectioncount" => self.command_getconnectioncount(args),
            "getnettotals" => self.command_getnettotals(args),
            "getnodeaddresses" => self.command_getnodeaddresses(args),
            "getaddednodeinfo" => self.command_getaddednodeinfo(args),
            "getpeerinfo" => self.command_getpeerinfo(args),
            "getmempoolinfo" => self.command_getmempoolinfo(args),
            "getmempoolfeeestimate" => self.command_getmempoolfeeestimate(args),
            "getrawmempool" => self.command_getrawmempool(args),
            "getmempoolentry" => self.command_getmempoolentry(args),
            "gettxspendingprevout" => self.command_gettxspendingprevout(args),
            "getmempoolancestors" => self.command_getmempoolancestors(args),
            "getmempooldescendants" => self.command_getmempooldescendants(args),
            "getblocktemplate" => self.command_getblocktemplate(args),
            "gettemplateinfo" => self.command_gettemplateinfo(args),
            "getmininginfo" => self.command_getmininginfo(args),
            "getnetworkhashps" => self.command_getnetworkhashps(args),
            "getnetworkparams" => self.command_getnetworkparams(args),
            "getgenesisinfo" => self.command_getgenesisinfo(args),
            "getrawtransaction" => self.command_getrawtransaction(args),
            "validateathoaddress" | "validateaddress" => self.command_validate_athoaddress(args),
            "sha3_384" => self.command_sha3_384(args),
            _ => Err(atho_rpc::error::RpcError::method_not_found()),
        }
    }

    fn execute_command_data_mut(
        &mut self,
        definition: &'static CommandDefinition,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        match definition.name {
            "stop" => self.command_stop(args),
            "addnode" => self.command_addnode(args),
            "disconnectnode" => self.command_disconnectnode(args),
            "acknowledgereorg" => self.command_acknowledge_reorg(args),
            "setminingrewardaddress" => self.command_setminingrewardaddress(args),
            "submitblock" => self.command_submitblock(args),
            "submitheader" => self.command_submitheader(args),
            "sendrawtransaction" => self.command_sendrawtransaction(args),
            "submitobserverreport" => self.command_submitobserverreport(args),
            "submitworkreceipt" => self.command_submitworkreceipt(args),
            _ => Err(atho_rpc::error::RpcError::method_not_found()),
        }
    }

    fn wallet_activity(
        &self,
        addresses: &[WalletHistoryAddress],
    ) -> Result<Vec<WalletActivityEntry>, NodeError> {
        let node = &self.orchestrator.runtime.node;
        let (owned_chain_outputs, mut activity) =
            if let Some(indexed) = self.indexed_wallet_chain_view(addresses) {
                (indexed.owned_chain_outputs, indexed.activity)
            } else {
                let blocks = node.canonical_blocks()?;
                (
                    self.wallet_owned_chain_outputs(addresses),
                    wallet_history::derive_wallet_activity(&blocks, addresses),
                )
            };
        activity.extend(wallet_history::derive_pending_wallet_activity(
            node.mempool_entries_iter(),
            addresses,
            &owned_chain_outputs,
            node.height(),
        ));
        wallet_history::apply_reorg_wallet_activity(&mut activity, node.reorg_events(), addresses);
        self.apply_fast_settlement_assurance(&mut activity);
        wallet_history::sort_wallet_activity(&mut activity);
        Ok(activity)
    }

    fn wallet_scan_snapshot(
        &self,
        addresses: &[WalletHistoryAddress],
    ) -> Result<WalletScanSnapshot, NodeError> {
        self.wallet_scan_snapshot_range(addresses, 0, addresses.len(), 0, usize::MAX)
    }

    fn wallet_scan_snapshot_page(
        &self,
        addresses: &[WalletHistoryAddress],
        cursor: usize,
        limit: usize,
        total_address_count: usize,
        result_cursor: usize,
        result_limit: usize,
    ) -> Result<WalletScanSnapshot, NodeError> {
        let page_len = addresses.len().min(limit.clamp(1, WALLET_SCAN_PAGE_LIMIT));
        self.wallet_scan_snapshot_page_addresses(
            &addresses[..page_len],
            cursor,
            total_address_count.max(cursor.saturating_add(page_len)),
            result_cursor,
            result_limit.clamp(1, WALLET_SCAN_RESULT_PAGE_LIMIT),
        )
    }

    fn wallet_scan_snapshot_range(
        &self,
        addresses: &[WalletHistoryAddress],
        start: usize,
        end: usize,
        result_cursor: usize,
        result_limit: usize,
    ) -> Result<WalletScanSnapshot, NodeError> {
        self.wallet_scan_snapshot_page_addresses(
            &addresses[start..end],
            start,
            addresses.len(),
            result_cursor,
            result_limit,
        )
    }

    fn wallet_scan_snapshot_page_addresses(
        &self,
        page_addresses: &[WalletHistoryAddress],
        cursor: usize,
        total_address_count: usize,
        result_cursor: usize,
        result_limit: usize,
    ) -> Result<WalletScanSnapshot, NodeError> {
        let node = &self.orchestrator.runtime.node;
        let height = node.height();
        let tip_hash = node.tip_hash();
        let mempool_fingerprint = node.mempool_fingerprint();
        {
            let cached = self
                .prepared_wallet_scan
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prepared) = cached.as_ref().filter(|prepared| {
                prepared.matches(
                    page_addresses,
                    height,
                    tip_hash,
                    mempool_fingerprint,
                    cursor,
                    total_address_count,
                )
            }) {
                return Ok(prepared.page(result_cursor, result_limit));
            }
        }

        let spent_inputs = self
            .orchestrator
            .runtime
            .node
            .mempool_spent_inputs()
            .into_iter()
            .collect::<BTreeSet<_>>();
        let (owned_chain_outputs, mut activity, used_payment_digests, activity_complete) =
            if let Some(indexed) = self.indexed_wallet_chain_view(page_addresses) {
                (
                    indexed.owned_chain_outputs,
                    indexed.activity,
                    indexed.used_payment_digests,
                    true,
                )
            } else {
                let payment_digests = page_addresses
                    .iter()
                    .map(|address| address.payment_digest)
                    .collect::<BTreeSet<_>>();
                let owned_chain_outputs = node
                    .utxo_entries()
                    .filter(|utxo| {
                        let Some(digest) =
                            atho_core::address::payment_lock_identifier(&utxo.locking_script)
                        else {
                            return false;
                        };
                        payment_digests.contains(&digest)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let (activity, used_payment_digests, activity_complete) = match node
                    .canonical_blocks()
                {
                    Ok(blocks) => {
                        let (activity, used) = wallet_history::derive_wallet_activity_with_usage(
                            &blocks,
                            page_addresses,
                        );
                        (activity, used, true)
                    }
                    Err(_) if !node.archive_mode() => {
                        let (activity, used) = wallet_history::derive_wallet_activity_with_usage(
                            node.blocks(),
                            page_addresses,
                        );
                        (activity, used, false)
                    }
                    Err(err) => return Err(err),
                };
                (
                    owned_chain_outputs,
                    activity,
                    used_payment_digests,
                    activity_complete,
                )
            };
        let owned_unspent_outputs = owned_chain_outputs
            .iter()
            .filter(|utxo| !spent_inputs.contains(&(utxo.txid, utxo.output_index)))
            .cloned()
            .collect::<Vec<_>>();
        let total_owned_unspent_atoms = owned_unspent_outputs
            .iter()
            .map(|utxo| u128::from(utxo.value_atoms))
            .sum();
        let total_consensus_spendable_atoms = owned_unspent_outputs
            .iter()
            .filter(|utxo| utxo.is_spendable_at(height))
            .map(|utxo| u128::from(utxo.value_atoms))
            .sum();
        let total_default_policy_spendable_atoms = owned_unspent_outputs
            .iter()
            .filter(|utxo| {
                utxo.is_spendable_at(height)
                    && utxo.confirmation_count(height) >= DEFAULT_WALLET_MIN_CONFIRMATIONS
            })
            .map(|utxo| u128::from(utxo.value_atoms))
            .sum();
        activity.extend(wallet_history::derive_pending_wallet_activity(
            node.mempool_entries_iter(),
            page_addresses,
            &owned_chain_outputs,
            node.height(),
        ));
        wallet_history::apply_reorg_wallet_activity(
            &mut activity,
            node.reorg_events(),
            page_addresses,
        );
        self.apply_fast_settlement_assurance(&mut activity);
        wallet_history::sort_wallet_activity(&mut activity);
        let prepared = PreparedWalletScan {
            addresses: page_addresses.to_vec(),
            height,
            tip_hash,
            mempool_fingerprint,
            scan_cursor: cursor,
            next_scan_cursor: cursor
                .saturating_add(page_addresses.len())
                .lt(&total_address_count)
                .then_some(cursor.saturating_add(page_addresses.len())),
            scanned_address_count: page_addresses.len(),
            total_address_count,
            used_payment_digests,
            owned_unspent_outputs,
            total_owned_unspent_atoms,
            total_consensus_spendable_atoms,
            total_default_policy_spendable_atoms,
            activity,
            activity_complete,
        };
        let page = prepared.page(result_cursor, result_limit);
        *self
            .prepared_wallet_scan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prepared);
        Ok(page)
    }

    fn indexed_wallet_chain_view(
        &self,
        addresses: &[WalletHistoryAddress],
    ) -> Option<IndexedWalletChainView> {
        let node = &self.orchestrator.runtime.node;
        if !self.explorer_index_ready
            || self
                .explorer_index
                .needs_refresh(self.network(), node.height(), node.tip_hash())
        {
            return None;
        }
        self.explorer_index.wallet_chain_view(addresses)
    }

    fn apply_fast_settlement_assurance(&self, activity: &mut [WalletActivityEntry]) {
        for entry in activity.iter_mut().filter(|entry| {
            entry.kind == WalletActivityKind::Received
                && entry.status == WalletActivityStatus::Confirmed
                && entry.confirmations > 0
                && entry.confirmations < atho_core::constants::DEFAULT_WALLET_MIN_CONFIRMATIONS
        }) {
            let exposure_atoms = u64::try_from(entry.amount_atoms).ok();
            let assurance = self.settlement_assurance(entry.txid, exposure_atoms);
            entry.fast_settlement_eligible = assurance.fast_settlement_eligible;
            entry.fast_settlement_status = Some(if assurance.fast_settlement_eligible {
                String::from("fast_eligible")
            } else {
                assurance
                    .blockers
                    .first()
                    .cloned()
                    .unwrap_or_else(|| assurance.status.clone())
            });
        }
    }

    fn wallet_owned_chain_outputs(&self, addresses: &[WalletHistoryAddress]) -> Vec<UtxoEntry> {
        if addresses.is_empty() {
            return Vec::new();
        }
        let payment_digests = addresses
            .iter()
            .map(|address| address.payment_digest)
            .collect::<BTreeSet<_>>();
        self.orchestrator
            .runtime
            .node
            .utxo_entries()
            .filter(|utxo| {
                let Some(digest) =
                    atho_core::address::payment_lock_identifier(&utxo.locking_script)
                else {
                    return false;
                };
                payment_digests.contains(&digest)
            })
            .cloned()
            .collect()
    }

    pub fn status(&self) -> SystemStatus {
        SystemStatus {
            network: self.network(),
            block_count: self.orchestrator.runtime.node.height(),
            tip_hash: self.orchestrator.runtime.node.tip_hash(),
            mempool_count: self.orchestrator.runtime.node.mempool_len(),
            mempool_total_fee_atoms: self.orchestrator.runtime.node.mempool_total_fee_atoms(),
            wallet_snapshot: self.wallet_snapshot.clone(),
            running: self.orchestrator.runtime.running,
            headers_synced: self.orchestrator.sync.sync_state().headers_synced,
            sync_best_height: self.orchestrator.sync.sync_state().best_height,
        }
    }

    pub fn node_status(&self) -> NodeStatus {
        let status = self.status();
        let node = &self.orchestrator.runtime.node;
        let tip_timestamp = self
            .orchestrator
            .runtime
            .node
            .block_record_by_height(status.block_count)
            .map(|record| record.timestamp)
            .or_else(|| {
                self.orchestrator
                    .runtime
                    .node
                    .blocks()
                    .last()
                    .map(|block| block.header.timestamp)
            })
            .unwrap_or_default();
        let local_time_unix = current_unix_timestamp_seconds();
        let median_time_past =
            pow::median_time_past_from_blocks(node.blocks()).unwrap_or(tip_timestamp);
        let next_block_min_timestamp = pow::minimum_next_block_timestamp(node.blocks())
            .unwrap_or_else(|| {
                if node.blocks().is_empty() {
                    local_time_unix.max(1)
                } else {
                    u64::MAX
                }
            });
        let consensus_max_timestamp = pow::maximum_next_block_timestamp(node.blocks())
            .unwrap_or_else(|| {
                if node.blocks().is_empty() {
                    u64::MAX
                } else {
                    0
                }
            });
        let local_max_timestamp =
            local_time_unix.saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);
        let next_block_max_timestamp = consensus_max_timestamp.min(local_max_timestamp);
        let timestamp_status = BlockTimestampStatus {
            local_time_unix,
            local_max_timestamp,
            median_time_past,
            next_block_min_timestamp,
            next_block_max_timestamp,
            clock_safe_to_mine: next_block_min_timestamp <= next_block_max_timestamp,
        };
        let mut network_diagnostics = self.network_diagnostics();
        network_diagnostics.safe_to_mine &= timestamp_status.clock_safe_to_mine;
        if Self::public_network_requires_ready_peer(status.network)
            && network_diagnostics.peer_count == 0
        {
            network_diagnostics.safe_to_mine = false;
        }
        NodeStatus {
            network: status.network,
            block_count: status.block_count,
            blockchain_size_bytes: network_storage_size_bytes(status.network),
            wallet_scan_result_pagination: true,
            tip_hash: status.tip_hash,
            tip_timestamp,
            estimated_hashrate_hps: self.chain_stats.estimated_hashrate_hps,
            mempool_count: status.mempool_count,
            mempool_total_fee_atoms: status.mempool_total_fee_atoms,
            mempool_fingerprint: self.orchestrator.runtime.node.mempool_fingerprint(),
            running: status.running,
            headers_synced: status.headers_synced,
            sync_best_height: status.sync_best_height,
            timestamp_status,
            network_diagnostics,
            network_privacy: self.network_privacy_status(),
        }
    }

    fn chain_synced(status: &NodeStatus) -> bool {
        if Self::isolated_testnet_bootstrap_ready(status) {
            return true;
        }
        let validation_safe = status
            .network_diagnostics
            .chain_validation_status
            .is_empty()
            || status.network_diagnostics.safe_to_serve;
        status.running
            && status.headers_synced
            && Self::local_height_reached_sync_target(status)
            && status.network_diagnostics.safe_to_serve
            && Self::has_required_ready_peer(status)
            && validation_safe
    }

    fn local_height_reached_sync_target(status: &NodeStatus) -> bool {
        status.sync_best_height == 0 || status.block_count >= status.sync_best_height
    }

    fn public_network_requires_ready_peer(network: Network) -> bool {
        !matches!(network, Network::Regnet | Network::Prunetest)
    }

    fn isolated_testnet_bootstrap_enabled() -> bool {
        std::env::var(ATHO_ALLOW_ISOLATED_TESTNET_BOOTSTRAP_ENV)
            .ok()
            .is_some_and(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
    }

    fn isolated_testnet_bootstrap_ready(status: &NodeStatus) -> bool {
        Self::isolated_testnet_bootstrap_ready_with_override(
            status,
            Self::isolated_testnet_bootstrap_enabled(),
        )
    }

    fn isolated_testnet_bootstrap_ready_with_override(status: &NodeStatus, enabled: bool) -> bool {
        enabled
            && status.network == Network::Testnet
            && status.running
            && status.headers_synced
            && status.network_diagnostics.peer_count == 0
            && Self::local_height_reached_sync_target(status)
            && status.network_diagnostics.pending_download_blocks == 0
            && status.network_diagnostics.inflight_download_blocks == 0
            && status.network_diagnostics.pending_validation_blocks == 0
            && status.network_diagnostics.validation_lag_blocks == 0
            && !status.network_diagnostics.unresolved_advertised_height
            && status.timestamp_status.clock_safe_to_mine
    }

    fn has_required_ready_peer(status: &NodeStatus) -> bool {
        !Self::public_network_requires_ready_peer(status.network)
            || status.network_diagnostics.peer_count > 0
    }

    fn transaction_submission_sync_block_reason(status: &NodeStatus) -> Option<String> {
        if Self::chain_synced(status) {
            return None;
        }

        let state = if !status.running {
            "node is not running"
        } else if !status.headers_synced {
            "headers are still synchronizing"
        } else if !Self::has_required_ready_peer(status) {
            "no ready network peers are connected"
        } else if !Self::local_height_reached_sync_target(status) {
            "local chain tip is behind the advertised network target"
        } else if !status.network_diagnostics.safe_to_serve {
            "chain validation is still catching up"
        } else {
            "node is not ready"
        };
        Some(format!(
            "transaction submission is paused until the node is synced ({state}; local_height={} sync_target_height={} headers_synced={} running={} peer_count={})",
            status.block_count,
            status.sync_best_height,
            status.headers_synced,
            status.running,
            status.network_diagnostics.peer_count
        ))
    }

    fn mining_template_sync_block_reason(status: &NodeStatus) -> Option<String> {
        let isolated_bootstrap = Self::isolated_testnet_bootstrap_ready(status);
        if Self::chain_synced(status)
            && (status.network_diagnostics.safe_to_mine || isolated_bootstrap)
            && status.timestamp_status.clock_safe_to_mine
        {
            return None;
        }

        let state = if !status.running {
            "node is not running"
        } else if !status.headers_synced {
            "headers are still synchronizing"
        } else if !Self::has_required_ready_peer(status) {
            "no ready network peers are connected"
        } else if !Self::local_height_reached_sync_target(status) {
            "local chain tip is behind the advertised network target"
        } else if !status.timestamp_status.clock_safe_to_mine {
            "local clock is too far behind median time past"
        } else if !status.network_diagnostics.safe_to_mine {
            "chain validation is not safe for mining yet"
        } else if !status.network_diagnostics.safe_to_serve {
            "chain state is not safe to serve yet"
        } else {
            "node is not ready"
        };
        Some(format!(
            "block template generation is paused until the node is synced ({state}; local_height={} sync_target_height={} headers_synced={} running={} peer_count={} safe_to_mine={} safe_to_serve={} clock_safe_to_mine={} validation_lag_blocks={})",
            status.block_count,
            status.sync_best_height,
            status.headers_synced,
            status.running,
            status.network_diagnostics.peer_count,
            status.network_diagnostics.safe_to_mine,
            status.network_diagnostics.safe_to_serve,
            status.timestamp_status.clock_safe_to_mine,
            status.network_diagnostics.validation_lag_blocks
        ))
    }

    fn stale_mined_block_error(
        block: &Block,
        status: &NodeStatus,
    ) -> Option<atho_rpc::error::RpcError> {
        let expected_height = status.block_count.saturating_add(1);
        let extends_active_tip = block.header.height == expected_height
            && block.header.previous_block_hash == status.tip_hash;
        if extends_active_tip {
            return None;
        }

        let mut err =
            rpc_error_from_node(NodeError::Validation(ValidationError::InvalidBlockHeight));
        err.details = Some(format!(
            "stale mining template: submitted_height={} expected_height={} submitted_prev={} current_tip={} local_height={} sync_target_height={} headers_synced={} safe_to_mine={} clock_safe_to_mine={}",
            block.header.height,
            expected_height,
            hex::encode(block.header.previous_block_hash),
            hex::encode(status.tip_hash),
            status.block_count,
            status.sync_best_height,
            status.headers_synced,
            status.network_diagnostics.safe_to_mine,
            status.timestamp_status.clock_safe_to_mine
        ));
        Some(err)
    }

    fn render_status_value(status: &NodeStatus) -> Value {
        json!({
            "network": status.network.id(),
            "running": status.running,
            "local_height": status.block_count,
            "block_count": status.block_count,
            "blockchain_size_bytes": status.blockchain_size_bytes,
            "sync_target_height": status.sync_best_height,
            "sync_best_height": status.sync_best_height,
            "headers_synced": status.headers_synced,
            "chain_synced": Self::chain_synced(status),
            "tip_hash": hex::encode(status.tip_hash),
            "tip_timestamp": status.tip_timestamp,
            "timestamp_status": {
                "local_time_unix": status.timestamp_status.local_time_unix,
                "local_max_timestamp": status.timestamp_status.local_max_timestamp,
                "median_time_past": status.timestamp_status.median_time_past,
                "next_block_min_timestamp": status.timestamp_status.next_block_min_timestamp,
                "next_block_max_timestamp": status.timestamp_status.next_block_max_timestamp,
                "clock_safe_to_mine": status.timestamp_status.clock_safe_to_mine,
            },
            "peer_count": status.network_diagnostics.peer_count,
            "connecting_peer_count": status.network_diagnostics.connecting_peer_count,
            "known_peer_count": status.network_diagnostics.known_peer_count,
            "healthy_peer_count": status.network_diagnostics.healthy_peer_count,
            "stale_peer_count": status.network_diagnostics.stale_peer_count,
            "banned_peer_count": status.network_diagnostics.banned_peer_count,
            "full_relay_peer_count": status.network_diagnostics.full_relay_peer_count,
            "block_relay_peer_count": status.network_diagnostics.block_relay_peer_count,
            "sync_peer_count": status.network_diagnostics.sync_peer_count,
            "tx_relay_peer_count": status.network_diagnostics.tx_relay_peer_count,
            "addr_relay_peer_count": status.network_diagnostics.addr_relay_peer_count,
            "topology_health_score": status.network_diagnostics.topology_health_score,
            "topology_warnings": status.network_diagnostics.topology_warnings.clone(),
            "best_advertised_peer_height": status.network_diagnostics.best_advertised_peer_height,
            "best_serviceable_peer_height": status.network_diagnostics.best_serviceable_peer_height,
            "unresolved_advertised_height": status.network_diagnostics.unresolved_advertised_height,
            "inconsistent_peer_count": status.network_diagnostics.inconsistent_peer_count,
            "healthy_sync_peer_count": status.network_diagnostics.healthy_sync_peer_count,
            "sync_warning": status.network_diagnostics.sync_warning.clone(),
            "best_header_height": status.network_diagnostics.best_header_height,
            "best_downloaded_body_height": status.network_diagnostics.best_downloaded_body_height,
            "best_validated_height": status.network_diagnostics.best_validated_height,
            "best_connected_height": status.network_diagnostics.best_connected_height,
            "latest_finalized_height": status.network_diagnostics.latest_finalized_height,
            "latest_finalized_hash": hex::encode(status.network_diagnostics.latest_finalized_hash),
            "pending_validation_blocks": status.network_diagnostics.pending_validation_blocks,
            "untrusted_downloaded_blocks": status.network_diagnostics.untrusted_downloaded_blocks,
            "untrusted_downloaded_bytes": status.network_diagnostics.untrusted_downloaded_bytes,
            "fast_download_enabled": status.network_diagnostics.fast_download_enabled,
            "checkpoint_anchored_sync_enabled": status.network_diagnostics.checkpoint_anchored_sync_enabled,
            "background_validation_enabled": status.network_diagnostics.background_validation_enabled,
            "chain_validation_status": status.network_diagnostics.chain_validation_status.clone(),
            "sync_mode": status.network_diagnostics.sync_mode.clone(),
            "safe_to_mine": status.network_diagnostics.safe_to_mine
                && status.timestamp_status.clock_safe_to_mine,
            "safe_to_serve": status.network_diagnostics.safe_to_serve,
            "validation_lag_blocks": status.network_diagnostics.validation_lag_blocks,
            "peer_discovery_status": status.network_diagnostics.peer_discovery_status,
            "last_getaddr_time_unix": status.network_diagnostics.last_getaddr_time_unix,
            "last_addr_received_time_unix": status.network_diagnostics.last_addr_received_time_unix,
            "peer_db_path": status.network_diagnostics.peer_db_path,
            "network_privacy": {
                "status": status.network_privacy.status.clone(),
                "transport_encryption_required": status.network_privacy.transport_encryption_required,
                "transport_version": status.network_privacy.transport_version,
                "node_identity_auth_enabled": status.network_privacy.node_identity_auth_enabled,
                "node_id": status.network_privacy.node_id_hex.clone(),
                "node_identity_path": status.network_privacy.node_identity_path.clone(),
                "directional_rekey_enabled": status.network_privacy.directional_rekey_enabled,
                "rekey_after_records": status.network_privacy.rekey_after_records,
                "rekey_after_bytes": status.network_privacy.rekey_after_bytes,
                "encrypted_feature_negotiation": status.network_privacy.encrypted_feature_negotiation,
                "tx_origin_batching_enabled": status.network_privacy.tx_origin_batching_enabled,
                "tx_relay_jitter_ms": status.network_privacy.tx_relay_jitter_ms,
                "authenticated_peer_count": status.network_privacy.authenticated_peer_count,
                "known_peer_identity_count": status.network_privacy.known_peer_identity_count,
                "warning": status.network_privacy.warning.clone(),
            },
            "mempool_count": status.mempool_count,
            "mempool_total_fee_atoms": status.mempool_total_fee_atoms,
        })
    }

    fn health_warnings(status: &NodeStatus) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        let chain_synced = Self::chain_synced(status);
        if !status.running {
            warnings.push("node runtime is not running");
        }
        if !status.headers_synced {
            warnings.push("headers are not fully synced");
        } else if !Self::has_required_ready_peer(status) {
            warnings.push("no peers are connected");
        } else if !chain_synced {
            warnings.push("local chain tip is behind the advertised network target");
        }
        if !Self::has_required_ready_peer(status) && !warnings.contains(&"no peers are connected") {
            warnings.push("no peers are connected");
        }
        if status.network_diagnostics.topology_health_score < 60
            && !status.network_diagnostics.topology_warnings.is_empty()
        {
            warnings.push("p2p topology health is weak");
        }
        if status.network_diagnostics.unresolved_advertised_height {
            warnings.push("peers advertised heights they did not serve");
        }
        if !status.network_diagnostics.safe_to_mine
            && !status
                .network_diagnostics
                .chain_validation_status
                .is_empty()
            && status.network_diagnostics.validation_lag_blocks > 0
        {
            warnings.push("block bodies are downloaded ahead of validation");
        }
        if !status.timestamp_status.clock_safe_to_mine {
            warnings.push("local clock is too far behind median time past");
        }
        warnings
    }

    pub fn network_diagnostics(&self) -> NetworkDiagnostics {
        let connections = self.orchestrator.sync.connections();
        let local_height = self.node_ref().height();
        let sync_target_height = self.orchestrator.sync.sync_state().best_height;
        let configured_bootstrap = configured_bootstrap_peers(self.network())
            .into_iter()
            .collect::<BTreeSet<_>>();
        let (peers, connecting_peers): (Vec<_>, Vec<_>) = connections
            .peer_snapshots()
            .into_iter()
            .map(|peer| {
                let remote_addr = peer.remote_addr.clone();
                let traffic = self
                    .network_runtime
                    .peers
                    .get(&remote_addr)
                    .cloned()
                    .unwrap_or_default();
                let health = self.peer_health_cache.get(&remote_addr);
                let direction = match peer.direction {
                    ConnectionDirection::Inbound => NetworkPeerDirection::Inbound,
                    ConnectionDirection::Outbound => NetworkPeerDirection::Outbound,
                };
                let mut roles = Self::classify_peer_roles(
                    direction,
                    peer.handshake_ready,
                    peer.best_height,
                    peer.services,
                    health,
                    local_height,
                    sync_target_height,
                    configured_bootstrap.contains(&remote_addr),
                );
                if peer.feeler {
                    roles.push(String::from("FEELER_PEER"));
                }
                NetworkPeerDiagnostics {
                    remote_addr,
                    direction,
                    roles,
                    handshake_ready: peer.handshake_ready,
                    best_height: peer.best_height,
                    protocol_version: peer.protocol_version,
                    services: peer.services,
                    user_agent: peer.user_agent,
                    ruleset_version: peer.ruleset_version,
                    bytes_sent: traffic.bytes_sent,
                    bytes_received: traffic.bytes_received,
                    last_send_unix: traffic.last_send_unix,
                    last_receive_unix: traffic.last_receive_unix,
                    node_id_hex: traffic.node_id_hex,
                    node_public_key_hex: traffic.node_public_key_hex,
                    node_identity_status: traffic.identity_status,
                    quality_score: health.map(|record| record.quality_score),
                    consecutive_failures: health.map(|record| record.consecutive_failures),
                    is_anchor: health.is_some_and(|record| record.is_anchor),
                    successful_sessions: health
                        .map(|record| record.successful_sessions)
                        .unwrap_or_default(),
                    useful_blocks: health
                        .map(|record| record.useful_blocks)
                        .unwrap_or_default(),
                    useful_headers: health
                        .map(|record| record.useful_headers)
                        .unwrap_or_default(),
                    useful_transactions: health
                        .map(|record| record.useful_transactions)
                        .unwrap_or_default(),
                    invalid_responses: health
                        .map(|record| record.invalid_responses)
                        .unwrap_or_default(),
                    stalled_requests: health
                        .map(|record| record.stalled_requests)
                        .unwrap_or_default(),
                    resource_limit_hits: health
                        .map(|record| record.resource_limit_hits)
                        .unwrap_or_default(),
                    dropped_outbound_messages: health
                        .map(|record| record.dropped_outbound_messages)
                        .unwrap_or_default(),
                    average_validation_latency_ms: health
                        .and_then(PeerHealthRecord::average_validation_latency_ms),
                }
            })
            .partition(|peer| peer.handshake_ready);

        let peer_count = peers.len();
        let inbound_peer_count = peers
            .iter()
            .filter(|peer| peer.direction == NetworkPeerDirection::Inbound)
            .count();
        let outbound_peer_count = peers
            .iter()
            .filter(|peer| peer.direction == NetworkPeerDirection::Outbound)
            .count();
        let full_relay_peer_count = Self::count_peers_with_role(&peers, "FULL_RELAY_PEER");
        let block_relay_peer_count = Self::count_peers_with_role(&peers, "BLOCK_RELAY_PEER");
        let sync_peer_count = Self::count_peers_with_role(&peers, "SYNC_PEER");
        let tx_relay_peer_count = Self::count_peers_with_role(&peers, "TX_RELAY_PEER");
        let addr_relay_peer_count = Self::count_peers_with_role(&peers, "ADDR_RELAY_PEER");
        let known_peer_count = self.orchestrator.sync.known_peer_count();
        let healthy_peer_count = self.orchestrator.sync.fresh_peer_count().max(peer_count);
        let stale_peer_count = self.orchestrator.sync.stale_peer_count();
        let banned_peer_count = self.orchestrator.sync.banned_peer_count();
        let last_addr_received_time_unix = self.orchestrator.sync.last_addr_received_unix();
        let fast_download = self
            .orchestrator
            .sync
            .fast_download_diagnostics(&self.orchestrator.runtime.node);
        let (mut topology_health_score, mut topology_warnings) = Self::topology_health(
            self.network(),
            &peers,
            known_peer_count,
            healthy_peer_count,
            stale_peer_count,
            banned_peer_count,
            outbound_peer_count,
            full_relay_peer_count,
            block_relay_peer_count,
            sync_peer_count,
            tx_relay_peer_count,
            addr_relay_peer_count,
            last_addr_received_time_unix,
        );
        let peer_sync_inconsistency = self.orchestrator.sync.peer_sync_inconsistency_summary();
        if let Some(sync_warning) = &peer_sync_inconsistency.sync_warning {
            topology_warnings.push(format!(
                "{sync_warning}: best_advertised={} best_serviceable={} inconsistent_peers={}",
                peer_sync_inconsistency.best_advertised_peer_height,
                peer_sync_inconsistency.best_serviceable_peer_height,
                peer_sync_inconsistency.inconsistent_peer_count
            ));
            topology_health_score = topology_health_score.min(40);
        }

        NetworkDiagnostics {
            peer_count,
            inbound_peer_count,
            outbound_peer_count,
            full_relay_peer_count,
            block_relay_peer_count,
            sync_peer_count,
            tx_relay_peer_count,
            addr_relay_peer_count,
            connecting_peer_count: connecting_peers.len(),
            known_peer_count,
            healthy_peer_count,
            stale_peer_count,
            banned_peer_count,
            dns_seed_status: if network_params(self.network()).dns_seeds.is_empty() {
                String::from("none")
            } else {
                String::from("configured")
            },
            bootstrap_status: if default_bootstrap_peers(self.network()).is_empty() {
                String::from("none")
            } else {
                String::from("configured")
            },
            peer_discovery_status: self.peer_discovery_status(peer_count),
            last_getaddr_time_unix: self.orchestrator.sync.last_getaddr_time_unix(),
            last_addr_received_time_unix,
            peer_db_path: database_dir(self.network()).display().to_string(),
            topology_health_score,
            topology_warnings,
            best_advertised_peer_height: peer_sync_inconsistency.best_advertised_peer_height,
            best_serviceable_peer_height: peer_sync_inconsistency.best_serviceable_peer_height,
            unresolved_advertised_height: peer_sync_inconsistency.unresolved_advertised_height,
            inconsistent_peer_count: peer_sync_inconsistency.inconsistent_peer_count,
            healthy_sync_peer_count: peer_sync_inconsistency.healthy_sync_peer_count,
            sync_warning: peer_sync_inconsistency.sync_warning,
            best_header_height: fast_download.best_header_height,
            best_downloaded_body_height: fast_download.best_downloaded_body_height,
            best_validated_height: fast_download.best_validated_height,
            best_connected_height: fast_download.best_connected_height,
            latest_finalized_height: fast_download.latest_finalized_height,
            latest_finalized_hash: fast_download.latest_finalized_hash,
            pending_validation_blocks: fast_download.pending_validation_blocks,
            untrusted_downloaded_blocks: fast_download.untrusted_downloaded_blocks,
            untrusted_downloaded_bytes: fast_download.untrusted_downloaded_bytes,
            fast_download_enabled: fast_download.fast_download_enabled,
            checkpoint_anchored_sync_enabled: fast_download.checkpoint_anchored_sync_enabled,
            background_validation_enabled: fast_download.background_validation_enabled,
            chain_validation_status: fast_download.chain_validation_status,
            sync_mode: fast_download.sync_mode,
            safe_to_mine: fast_download.safe_to_mine,
            safe_to_serve: fast_download.safe_to_serve,
            validation_lag_blocks: fast_download.validation_lag_blocks,
            max_fast_download_ahead: fast_download.max_fast_download_ahead,
            max_untrusted_block_cache: fast_download.max_untrusted_block_cache,
            max_pending_validation_blocks: fast_download.max_pending_validation_blocks,
            sync_elapsed_secs: fast_download.sync_elapsed_secs,
            downloaded_blocks_total: fast_download.downloaded_blocks_total,
            downloaded_blocks_per_second_milli: fast_download.downloaded_blocks_per_second_milli,
            connected_blocks_total: fast_download.connected_blocks_total,
            connected_blocks_per_second_milli: fast_download.connected_blocks_per_second_milli,
            chainstate_commit_latency_ewma_ms: fast_download.chainstate_commit_latency_ewma_ms,
            pending_download_blocks: fast_download.pending_download_blocks,
            inflight_download_blocks: fast_download.inflight_download_blocks,
            pending_header_heights: fast_download.pending_header_heights,
            bytes_sent: self.network_runtime.bytes_sent,
            bytes_received: self.network_runtime.bytes_received,
            peers,
            connecting_peers,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_peer_roles(
        direction: NetworkPeerDirection,
        handshake_ready: bool,
        best_height: Option<u64>,
        services: Option<u64>,
        health: Option<&PeerHealthRecord>,
        local_height: u64,
        sync_target_height: u64,
        is_bootstrap: bool,
    ) -> Vec<String> {
        let mut roles = Vec::new();
        roles.push(match direction {
            NetworkPeerDirection::Inbound => String::from("INBOUND_PEER"),
            NetworkPeerDirection::Outbound => String::from("OUTBOUND_PEER"),
        });
        if is_bootstrap {
            roles.push(String::from("BOOTSTRAP_PEER"));
        }
        if !handshake_ready {
            return roles;
        }

        let supports_network = services.is_none_or(serves_blocks);
        let supports_full_history = services.is_none_or(serves_full_history);
        let quality = health.map(|record| record.quality_score).unwrap_or(100);
        let failures = health
            .map(|record| record.consecutive_failures)
            .unwrap_or_default();
        let usable = quality >= 50 && failures <= 3;
        let good = quality >= 70 && failures <= 1;
        let peer_height = best_height.unwrap_or_default();

        if supports_full_history && usable {
            roles.push(String::from("FULL_RELAY_PEER"));
        }
        if supports_network && !supports_full_history && usable {
            roles.push(String::from("LIMITED_HISTORY_PEER"));
        }
        if supports_network && usable && peer_height >= local_height {
            roles.push(String::from("SYNC_PEER"));
        }
        if supports_network && good && peer_height >= local_height {
            roles.push(String::from("BLOCK_RELAY_PEER"));
        }
        if usable {
            roles.push(String::from("TX_RELAY_PEER"));
            roles.push(String::from("ADDR_RELAY_PEER"));
        }
        if peer_height < sync_target_height.saturating_sub(16) || quality < 50 || failures > 3 {
            roles.push(String::from("DISCOURAGED_PEER"));
        }
        roles
    }

    fn count_peers_with_role(peers: &[NetworkPeerDiagnostics], role: &str) -> usize {
        peers
            .iter()
            .filter(|peer| peer.roles.iter().any(|value| value == role))
            .count()
    }

    #[allow(clippy::too_many_arguments)]
    fn topology_health(
        network: Network,
        peers: &[NetworkPeerDiagnostics],
        known_peer_count: usize,
        healthy_peer_count: usize,
        stale_peer_count: usize,
        banned_peer_count: usize,
        outbound_peer_count: usize,
        _full_relay_peer_count: usize,
        block_relay_peer_count: usize,
        sync_peer_count: usize,
        tx_relay_peer_count: usize,
        addr_relay_peer_count: usize,
        last_addr_received_time_unix: Option<u64>,
    ) -> (u8, Vec<String>) {
        let limits = network_params(network).limits;
        let outbound_target = limits.max_outbound_peers.clamp(1, 8);
        let block_relay_target = limits.target_block_relay_peers.clamp(1, outbound_target);
        let sync_target = limits.target_sync_peers.clamp(1, outbound_target);
        let tx_target = limits.target_tx_relay_peers.clamp(1, outbound_target);
        let addr_target = limits.target_addr_relay_peers.clamp(1, outbound_target);
        let mut score = 0u8;
        let mut warnings = Vec::new();

        if outbound_peer_count >= outbound_target {
            score = score.saturating_add(15);
        } else {
            warnings.push(format!(
                "low outbound peer count: {outbound_peer_count}/{outbound_target}"
            ));
        }
        if block_relay_peer_count >= block_relay_target {
            score = score.saturating_add(15);
        } else {
            warnings.push(format!(
                "low block-relay peer count: {block_relay_peer_count}/{block_relay_target}"
            ));
        }
        if sync_peer_count >= sync_target {
            score = score.saturating_add(15);
        } else {
            warnings.push(format!(
                "low sync peer count: {sync_peer_count}/{sync_target}"
            ));
        }
        if tx_relay_peer_count >= tx_target {
            score = score.saturating_add(10);
        } else {
            warnings.push(format!(
                "low tx-relay peer count: {tx_relay_peer_count}/{tx_target}"
            ));
        }
        if addr_relay_peer_count >= addr_target {
            score = score.saturating_add(5);
        } else {
            warnings.push(format!(
                "low address-relay peer count: {addr_relay_peer_count}/{addr_target}"
            ));
        }

        let outbound_peers = peers
            .iter()
            .filter(|peer| peer.direction == NetworkPeerDirection::Outbound)
            .collect::<Vec<_>>();
        let subnet_groups = outbound_peers
            .iter()
            .map(|peer| diagnostic_peer_group(&peer.remote_addr, network.p2p_port()))
            .collect::<BTreeSet<_>>();
        if outbound_peers.len() <= 1 || subnet_groups.len() >= outbound_peers.len().min(3) {
            score = score.saturating_add(10);
        } else {
            warnings.push(String::from("weak outbound peer subnet diversity"));
        }

        let bootstrap_peers = peers
            .iter()
            .filter(|peer| peer.roles.iter().any(|role| role == "BOOTSTRAP_PEER"))
            .count();
        if peers.is_empty()
            || bootstrap_peers < peers.len()
            || last_addr_received_time_unix.is_some()
        {
            score = score.saturating_add(10);
        } else {
            warnings.push(String::from("topology depends only on bootstrap peers"));
        }

        let high_failure_peers = peers
            .iter()
            .filter(|peer| peer.consecutive_failures.unwrap_or_default() > 2)
            .count();
        if high_failure_peers == 0 {
            score = score.saturating_add(10);
        } else {
            warnings.push(format!("high failure peers: {high_failure_peers}"));
        }

        if banned_peer_count == 0 {
            score = score.saturating_add(5);
        } else {
            warnings.push(format!("banned peers observed: {banned_peer_count}"));
        }
        if known_peer_count > 0 && healthy_peer_count > stale_peer_count {
            score = score.saturating_add(5);
        } else {
            warnings.push(String::from("peer database is weak or stale"));
        }

        (score.min(100), warnings)
    }

    pub fn wallet_snapshot(&self) -> &WalletSnapshot {
        &self.wallet_snapshot
    }

    fn peer_discovery_status(&self, ready_peer_count: usize) -> String {
        if ready_peer_count > 0 {
            return String::from("connected");
        }
        if self.orchestrator.sync.known_peer_count() > 0 {
            return String::from("trying-known-peers");
        }
        let params = network_params(self.network());
        if !params.dns_seeds.is_empty() {
            return String::from("dns-seed-bootstrap");
        }
        if !default_bootstrap_peers(self.network()).is_empty() {
            return String::from("static-bootstrap");
        }
        String::from("manual-or-local")
    }

    pub fn is_running(&self) -> bool {
        self.orchestrator.runtime.running
    }

    pub fn runtime_started_at_unix(&self) -> Option<u64> {
        self.orchestrator.runtime.started_at_unix
    }

    pub fn runtime_uptime_seconds(&self) -> u64 {
        if !self.orchestrator.runtime.running {
            return 0;
        }
        let now = unix_timestamp();
        let started_at = self.orchestrator.runtime.started_at_unix.unwrap_or(now);
        now.saturating_sub(started_at)
    }

    pub fn height(&self) -> u64 {
        self.orchestrator.runtime.node.height()
    }

    pub fn tip_hash(&self) -> [u8; 48] {
        self.orchestrator.runtime.node.tip_hash()
    }

    pub fn p2p_peer_count(&self) -> usize {
        self.orchestrator.sync.connections().peer_count()
    }

    pub fn p2p_outbound_peer_count(&self) -> usize {
        self.orchestrator.sync.connections().outbound_count()
    }

    pub fn manual_peer_count(&self) -> usize {
        self.orchestrator
            .sync
            .connections()
            .address_manager()
            .manual_peers()
            .len()
    }

    pub fn p2p_has_peer(&self, remote_addr: &str) -> bool {
        self.orchestrator.sync.has_peer(remote_addr)
    }

    pub(crate) fn p2p_preflight_inbound(&self, remote_addr: &str) -> Result<(), NodeError> {
        self.orchestrator
            .sync
            .connections()
            .preflight_inbound(remote_addr)
            .map_err(NodeSyncError::from)
            .map_err(sync_error_into_node)
    }

    pub(crate) fn p2p_peer_ban_remaining_secs(&self, remote_addr: &str) -> Option<u64> {
        self.orchestrator.sync.peer_ban_remaining_secs(remote_addr)
    }

    pub fn p2p_sync_best_height(&self) -> u64 {
        self.orchestrator.sync.sync_state().best_height
    }

    pub fn p2p_headers_synced(&self) -> bool {
        self.orchestrator.sync.sync_state().headers_synced
    }

    pub fn p2p_transaction_relay_ready(&self) -> bool {
        Self::chain_synced(&self.node_status())
    }

    pub fn p2p_block_relay_ready(&self) -> bool {
        Self::chain_synced(&self.node_status())
    }

    pub(crate) fn p2p_peer_selected_for_block_relay(&self, remote_addr: &str) -> bool {
        self.orchestrator.sync.selected_for_block_relay(remote_addr)
    }

    pub(crate) fn p2p_peer_selected_for_transaction_relay(&self, remote_addr: &str) -> bool {
        self.orchestrator
            .sync
            .selected_for_transaction_relay(remote_addr)
    }

    pub fn p2p_mempool_fingerprint(&self) -> [u8; 32] {
        self.orchestrator.runtime.node.mempool_fingerprint()
    }

    pub fn p2p_mempool_txids(&self) -> Vec<[u8; 48]> {
        self.orchestrator.runtime.node.mempool_txids()
    }

    pub(crate) fn p2p_mempool_relay_snapshot_since(
        &self,
        cursor: Option<u64>,
    ) -> MempoolRelaySnapshot {
        self.orchestrator
            .runtime
            .node
            .mempool_relay_snapshot_since(cursor)
    }

    pub fn p2p_peer_health(&mut self, remote_addr: &str) -> Option<PeerHealthRecord> {
        if let Some(record) = self.peer_health_cache.get(remote_addr) {
            return Some(record.clone());
        }
        let record = self
            .orchestrator
            .runtime
            .node
            .load_peer_health(remote_addr)
            .ok()
            .flatten();
        if let Some(record) = record.as_ref() {
            self.peer_health_cache
                .insert(remote_addr.to_string(), record.clone());
        }
        record
    }

    pub fn p2p_save_peer_health(&mut self, record: &PeerHealthRecord) {
        self.peer_health_cache
            .insert(record.remote_addr.clone(), record.clone());
        if let Err(err) = self.orchestrator.runtime.node.save_peer_health(record) {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "peer health persist failed peer={} error={err}",
                    record.remote_addr
                ),
            );
        }
    }

    pub(crate) fn p2p_build_peer_auth(
        &self,
        role: TransportAuthRole,
        transport_transcript: [u8; 32],
    ) -> Result<PeerAuthMessage, String> {
        self.local_node_identity()?
            .sign_peer_auth(role, transport_transcript)
    }

    pub(crate) fn p2p_warm_node_identity(&self) -> Result<(), String> {
        self.local_node_identity().map(|_| ())
    }

    pub(crate) fn p2p_observe_external_ip(
        &mut self,
        observer_addr: &str,
        observer_ip: IpAddr,
        observed_ip: IpAddr,
    ) -> Option<String> {
        let node_id = self
            .network_runtime
            .peers
            .get(observer_addr)
            .and_then(|peer| peer.node_id_hex.clone())?;
        let port = self
            .inbound_connectivity
            .mapped_external_address
            .as_deref()
            .and_then(|value| value.parse::<SocketAddr>().ok())
            .map(|address| address.port())
            .or_else(|| {
                self.inbound_connectivity
                    .listen_address
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|address| address.port())
            })?;
        let endpoint = SocketAddr::new(observed_ip, port).to_string();
        self.external_address_manager
            .observe(
                endpoint.clone(),
                node_id,
                observer_ip,
                true,
                unix_timestamp(),
            )
            .then_some(endpoint)
    }

    pub(crate) fn p2p_confirm_external_endpoint(
        &mut self,
        verifier_addr: &str,
        verifier_ip: IpAddr,
        endpoint: &str,
    ) -> Result<Option<EndpointAnnouncement>, String> {
        let Some(node_id) = self
            .network_runtime
            .peers
            .get(verifier_addr)
            .and_then(|peer| peer.node_id_hex.clone())
        else {
            return Ok(None);
        };
        let now = unix_timestamp();
        if !self
            .external_address_manager
            .confirm_reachable(endpoint, node_id, verifier_ip, now)
        {
            return Ok(None);
        }
        if let Some(address) = parse_remote_addr(endpoint, self.network().p2p_port()) {
            let _ = self.p2p_seed_advertised_addresses(&[address]);
        }
        let announcement = self.local_node_identity()?.sign_endpoint_announcement(
            endpoint.to_string(),
            unix_timestamp_nanos(),
            now,
            now.saturating_add(AUTO_ENDPOINT_TTL_SECS),
        )?;
        self.external_address_manager.accept_announcement(
            self.network(),
            announcement.clone(),
            now,
        );
        self.remove_retired_endpoint_addresses();
        Ok(Some(announcement))
    }

    pub(crate) fn p2p_endpoint_challenge_target(&self) -> Option<String> {
        self.external_address_manager.challenge_target()
    }

    pub(crate) fn p2p_add_auto_endpoint_candidate(
        &mut self,
        endpoint: String,
        source: EndpointSource,
    ) {
        self.external_address_manager
            .add_auto_candidate(endpoint, source, unix_timestamp());
    }

    pub(crate) fn p2p_accept_endpoint_announcement(
        &mut self,
        announcement: EndpointAnnouncement,
    ) -> bool {
        let endpoint = announcement.endpoint.clone();
        if !self.external_address_manager.accept_announcement(
            self.network(),
            announcement,
            unix_timestamp(),
        ) {
            return false;
        }
        self.remove_retired_endpoint_addresses();
        parse_remote_addr(&endpoint, self.network().p2p_port())
            .and_then(|address| self.p2p_seed_advertised_addresses(&[address]).ok())
            .is_some()
    }

    pub(crate) fn p2p_endpoint_announcements(&self) -> Vec<EndpointAnnouncement> {
        self.external_address_manager.announcements()
    }

    fn remove_retired_endpoint_addresses(&mut self) {
        for endpoint in self.external_address_manager.take_retired_endpoints() {
            self.orchestrator.sync.remove_peer_address(&endpoint);
        }
    }

    pub(crate) fn p2p_peer_auth_is_local(&self, auth: &PeerAuthMessage) -> Result<bool, String> {
        let remote_id = node_identity_id_hex(self.network(), &auth.node_public_key);
        Ok(self.local_node_identity()?.id_hex() == remote_id)
    }

    pub(crate) fn p2p_note_verified_peer_auth(
        &mut self,
        remote_addr: &str,
        auth: &PeerAuthMessage,
        remember_identity: bool,
    ) {
        let now = unix_timestamp();
        let node_id_hex = node_identity_id_hex(self.network(), &auth.node_public_key);
        let public_key_hex = hex::encode(&auth.node_public_key);
        let mut identity_status = if remember_identity {
            String::from("first-seen")
        } else {
            String::from("session")
        };
        let mut identity_changed = false;

        if remember_identity {
            let record = match self.peer_identity_cache.get(remote_addr).cloned() {
                Some(mut record)
                    if record.node_id_hex == node_id_hex
                        && record.public_key_hex == public_key_hex =>
                {
                    record.last_seen_unix = now;
                    identity_status = String::from("recognized");
                    record
                }
                Some(mut record) => {
                    record.node_id_hex = node_id_hex.clone();
                    record.public_key_hex = public_key_hex.clone();
                    record.last_seen_unix = now;
                    record.identity_change_count = record.identity_change_count.saturating_add(1);
                    identity_status = String::from("changed");
                    identity_changed = true;
                    record
                }
                None => PeerIdentityRecord {
                    remote_addr: remote_addr.to_string(),
                    node_id_hex: node_id_hex.clone(),
                    public_key_hex: public_key_hex.clone(),
                    first_seen_unix: now,
                    last_seen_unix: now,
                    identity_change_count: 0,
                },
            };
            let identity_limit = network_params(self.network()).limits.max_known_peers.max(1);
            if !self.peer_identity_cache.contains_key(remote_addr)
                && self.peer_identity_cache.len() >= identity_limit
            {
                if let Some(oldest) = self
                    .peer_identity_cache
                    .values()
                    .min_by_key(|record| record.last_seen_unix)
                    .map(|record| record.remote_addr.clone())
                {
                    self.peer_identity_cache.remove(&oldest);
                }
            }
            self.peer_identity_cache
                .insert(remote_addr.to_string(), record);
            if self.persistent_node_identity {
                if let Err(err) =
                    save_peer_identity_records(self.network(), &self.peer_identity_cache)
                {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "peer identity book persist failed peer={remote_addr} error={err}"
                        ),
                    );
                }
            }
        }

        let traffic = self
            .network_runtime
            .peers
            .entry(remote_addr.to_string())
            .or_default();
        traffic.node_id_hex = Some(node_id_hex.clone());
        traffic.node_public_key_hex = Some(public_key_hex);
        traffic.identity_status = Some(identity_status.clone());

        if identity_changed {
            let mut health = self
                .p2p_peer_health(remote_addr)
                .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
            health.quality_score = health.quality_score.saturating_sub(10);
            health.last_failure_unix = Some(now);
            self.p2p_save_peer_health(&health);
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "peer node identity changed peer={remote_addr} node_id={node_id_hex} quality={}",
                    health.quality_score
                ),
            );
        }
    }

    pub fn network_privacy_status(&self) -> NetworkPrivacyStatus {
        let features = default_transport_features();
        let encryption_required = encrypted_transport_required(self.network());
        let identity = self.local_node_identity();
        let (identity_info, warning) = match identity {
            Ok(identity) => (Some(identity.info()), None),
            Err(err) => (None, Some(err)),
        };
        let feature_enabled = |flag| features.feature_flags & flag != 0;
        let authenticated_peer_count = self
            .network_runtime
            .peers
            .values()
            .filter(|peer| peer.node_id_hex.is_some())
            .count();
        let status = if !encryption_required {
            String::from("plaintext override")
        } else if warning.is_some() {
            String::from("identity unavailable")
        } else {
            String::from("active")
        };
        let fallback_info = LocalNodeIdentityInfo {
            id_hex: String::new(),
            public_key_hex: String::new(),
            path: String::new(),
            created_at_unix: 0,
            secret_exportable: false,
        };
        let info = identity_info.as_ref().unwrap_or(&fallback_info);

        let mut inbound_connectivity = self.inbound_connectivity.clone();
        apply_external_address_status(
            &mut inbound_connectivity,
            self.external_address_manager.status(),
        );
        inbound_connectivity.observed_public_inbound = self
            .orchestrator
            .sync
            .connections()
            .peer_snapshots()
            .iter()
            .any(|peer| {
                peer.handshake_ready
                    && peer.direction == ConnectionDirection::Inbound
                    && peer
                        .remote_addr
                        .parse::<SocketAddr>()
                        .ok()
                        .is_some_and(|addr| is_public_inbound_ip(addr.ip()))
            });

        NetworkPrivacyStatus {
            transport_encryption_required: encryption_required,
            transport_version: ENCRYPTED_TRANSPORT_VERSION,
            node_identity_auth_enabled: encryption_required
                && feature_enabled(P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH)
                && warning.is_none(),
            node_id_hex: info.id_hex.clone(),
            node_public_key_hex: info.public_key_hex.clone(),
            node_identity_path: info.path.clone(),
            node_identity_created_at_unix: info.created_at_unix,
            private_identity_exportable: info.secret_exportable,
            directional_rekey_enabled: feature_enabled(P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY),
            rekey_after_records: features.rekey_after_records,
            rekey_after_bytes: features.rekey_after_bytes,
            encrypted_feature_negotiation: encryption_required
                && feature_enabled(P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES),
            tx_origin_batching_enabled: feature_enabled(P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING),
            tx_relay_jitter_ms: features.tx_relay_jitter_ms,
            authenticated_peer_count,
            known_peer_identity_count: self.peer_identity_cache.len(),
            status,
            warning,
            inbound_connectivity,
        }
    }

    pub fn set_p2p_listen_address(&mut self, address: String) {
        self.inbound_connectivity.listen_address = address;
        self.inbound_connectivity.mapping_state = if self.inbound_connectivity.auto_port_mapping {
            String::from("pending")
        } else {
            String::from("disabled")
        };
    }

    pub fn set_port_mapping_result(&mut self, state: &str, external_address: Option<String>) {
        self.inbound_connectivity.mapping_state = state.to_string();
        self.inbound_connectivity.mapped_external_address = external_address;
        if let Some(endpoint) = self.inbound_connectivity.mapped_external_address.clone() {
            self.external_address_manager.add_auto_candidate(
                endpoint,
                EndpointSource::PortMapping,
                unix_timestamp(),
            );
        }
    }

    fn local_node_identity(&self) -> Result<&NodeIdentity, String> {
        let network = self.network();
        self.node_identity
            .get_or_init(|| {
                if self.persistent_node_identity {
                    NodeIdentity::load_or_create(network)
                } else {
                    NodeIdentity::generate_ephemeral(network)
                }
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub(crate) fn p2p_penalize_peer_failure(&mut self, remote_addr: &str, reason: &str) {
        let now = unix_timestamp();
        let mut health = self
            .p2p_peer_health(remote_addr)
            .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        health.quality_score = health.quality_score.saturating_sub(15);
        health.last_failure_unix = Some(now);
        let retry_delay = next_outbound_retry_delay(health.consecutive_failures);
        health.backoff_until_unix = now.saturating_add(retry_delay.as_secs().max(1));
        self.p2p_save_peer_health(&health);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "peer health penalized peer={} reason={} retry_in_secs={} failures={} quality={}",
                remote_addr,
                reason,
                retry_delay.as_secs().max(1),
                health.consecutive_failures,
                health.quality_score
            ),
        );
    }

    pub(crate) fn p2p_note_peer_unavailable(&mut self, remote_addr: &str) {
        let now = unix_timestamp();
        let mut health = self
            .p2p_peer_health(remote_addr)
            .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        health.last_failure_unix = Some(now);
        let retry_delay = next_outbound_retry_delay(health.consecutive_failures);
        health.backoff_until_unix = now.saturating_add(retry_delay.as_secs().max(1));
        // Availability is not evidence of bad protocol behavior. Preserve both
        // the quality score and the separate misbehavior/ban accounting.
        self.p2p_save_peer_health(&health);
    }

    pub(crate) fn p2p_note_peer_sync_stalled(&mut self, remote_addr: &str) {
        self.p2p_note_peer_unavailable(remote_addr);
        let now = unix_timestamp();
        let mut health = self
            .p2p_peer_health(remote_addr)
            .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
        // A one-second retry would reconnect to the same non-serving source
        // before discovery has a chance to try a different peer.
        health.backoff_until_unix = health.backoff_until_unix.max(now.saturating_add(30));
        self.p2p_save_peer_health(&health);
    }

    pub(crate) fn p2p_note_peer_ready(
        &mut self,
        remote_addr: &str,
        remember_as_anchor: bool,
        handshake_latency_ms: u64,
    ) {
        let now = unix_timestamp();
        let mut health = self
            .p2p_peer_health(remote_addr)
            .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
        health.last_success_unix = Some(now);
        health.successful_sessions = health.successful_sessions.saturating_add(1);
        health.is_anchor |= remember_as_anchor;
        // A completed authenticated handshake proves current availability.
        // Protocol-quality and ban scores remain untouched.
        health.consecutive_failures = 0;
        health.backoff_until_unix = 0;
        health.validation_latency_ms_total = health
            .validation_latency_ms_total
            .saturating_add(handshake_latency_ms);
        health.validation_samples = health.validation_samples.saturating_add(1);
        self.p2p_save_peer_health(&health);
    }

    pub(crate) fn p2p_record_session_performance(
        &mut self,
        remote_addr: &str,
        performance: PeerSessionPerformance,
    ) {
        if performance == PeerSessionPerformance::default() {
            return;
        }
        let mut health = self
            .p2p_peer_health(remote_addr)
            .unwrap_or_else(|| PeerHealthRecord::new(self.network(), remote_addr));
        health.useful_blocks = health
            .useful_blocks
            .saturating_add(performance.useful_blocks);
        health.useful_headers = health
            .useful_headers
            .saturating_add(performance.useful_headers);
        health.useful_transactions = health
            .useful_transactions
            .saturating_add(performance.useful_transactions);
        if performance.useful_blocks > 0
            || performance.useful_headers > 0
            || performance.useful_transactions > 0
        {
            health.last_useful_unix = Some(unix_timestamp());
            health.consecutive_failures = 0;
            health.backoff_until_unix = 0;
        }
        health.invalid_responses = health
            .invalid_responses
            .saturating_add(performance.invalid_responses);
        health.stalled_requests = health
            .stalled_requests
            .saturating_add(performance.stalled_requests);
        health.resource_limit_hits = health
            .resource_limit_hits
            .saturating_add(performance.resource_limit_hits);
        health.dropped_outbound_messages = health
            .dropped_outbound_messages
            .saturating_add(performance.dropped_outbound_messages);
        health.validation_latency_ms_total = health
            .validation_latency_ms_total
            .saturating_add(performance.validation_latency_ms_total);
        health.validation_samples = health
            .validation_samples
            .saturating_add(performance.validation_samples);

        // Reward demonstrated useful protocol work, never raw traffic volume.
        let reward = u32::from(performance.useful_blocks > 0)
            .saturating_mul(3)
            .saturating_add(u32::from(performance.useful_headers > 0).saturating_mul(2))
            .saturating_add(u32::from(performance.useful_transactions > 0));
        let penalty = u32::try_from(performance.invalid_responses)
            .unwrap_or(u32::MAX)
            .saturating_mul(10)
            .saturating_add(
                u32::try_from(performance.stalled_requests)
                    .unwrap_or(u32::MAX)
                    .saturating_mul(5),
            )
            .saturating_add(
                u32::try_from(performance.resource_limit_hits)
                    .unwrap_or(u32::MAX)
                    .saturating_mul(25),
            );
        health.quality_score = health
            .quality_score
            .saturating_add(reward.min(6))
            .min(100)
            .saturating_sub(penalty);
        self.p2p_save_peer_health(&health);
    }

    pub fn p2p_note_bytes_sent(&mut self, remote_addr: &str, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = unix_timestamp();
        let bytes = bytes as u64;
        self.network_runtime.bytes_sent = self.network_runtime.bytes_sent.saturating_add(bytes);
        let peer = self
            .network_runtime
            .peers
            .entry(remote_addr.to_string())
            .or_default();
        peer.bytes_sent = peer.bytes_sent.saturating_add(bytes);
        peer.last_send_unix = Some(now);
    }

    pub fn p2p_note_bytes_received(&mut self, remote_addr: &str, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = unix_timestamp();
        let bytes = bytes as u64;
        self.network_runtime.bytes_received =
            self.network_runtime.bytes_received.saturating_add(bytes);
        let peer = self
            .network_runtime
            .peers
            .entry(remote_addr.to_string())
            .or_default();
        peer.bytes_received = peer.bytes_received.saturating_add(bytes);
        peer.last_receive_unix = Some(now);
    }

    pub fn p2p_relay_compact_tip_messages_since(
        &self,
        last_announced_tip: [u8; 48],
    ) -> Vec<NetworkMessage> {
        self.p2p_relay_tip_messages_since(last_announced_tip, true)
    }

    pub fn p2p_relay_tip_inventory_messages_since(
        &self,
        last_announced_tip: [u8; 48],
    ) -> Vec<NetworkMessage> {
        self.p2p_relay_tip_messages_since(last_announced_tip, false)
    }

    fn p2p_relay_tip_messages_since(
        &self,
        last_announced_tip: [u8; 48],
        compact: bool,
    ) -> Vec<NetworkMessage> {
        let blocks = self.orchestrator.runtime.node.blocks();
        if blocks.len() <= 1 {
            return Vec::new();
        }

        let start_index = blocks
            .iter()
            .position(|block| block.header.block_hash() == last_announced_tip)
            .map(|index| index.saturating_add(1))
            .unwrap_or(1);

        let announce_from = blocks
            .len()
            .saturating_sub(MAX_TIP_COMPACT_ANNOUNCEMENT_BLOCKS)
            .max(start_index);

        blocks
            .iter()
            .skip(announce_from)
            .map(|block| {
                if compact {
                    self.orchestrator.sync.relay_compact_block_message(block)
                } else {
                    self.orchestrator.sync.relay_block_message(block)
                }
            })
            .collect()
    }

    pub fn p2p_accept_inbound(&mut self, remote_addr: impl Into<String>) -> Result<(), NodeError> {
        self.orchestrator
            .sync
            .accept_inbound(remote_addr)
            .map_err(sync_error_into_node)?;
        self.refresh_runtime_status_views();
        Ok(())
    }

    pub fn p2p_open_outbound(
        &mut self,
        remote_addr: impl Into<String>,
    ) -> Result<Vec<ConnectionEvent>, NodeError> {
        let events = self
            .orchestrator
            .sync
            .open_outbound(remote_addr, &self.orchestrator.runtime.node)
            .map_err(sync_error_into_node)?;
        self.refresh_runtime_status_views();
        Ok(events)
    }

    pub fn p2p_open_feeler_outbound(
        &mut self,
        remote_addr: impl Into<String>,
    ) -> Result<Vec<ConnectionEvent>, NodeError> {
        let events = self
            .orchestrator
            .sync
            .open_feeler_outbound(remote_addr, &self.orchestrator.runtime.node)
            .map_err(sync_error_into_node)?;
        self.refresh_runtime_status_views();
        Ok(events)
    }

    pub fn p2p_receive(
        &mut self,
        remote_addr: &str,
        message: NetworkMessage,
    ) -> Result<(Vec<ConnectionEvent>, Vec<SyncNotice>), NodeError> {
        let previous_height = self.orchestrator.runtime.node.height();
        let previous_tip_hash = self.orchestrator.runtime.node.tip_hash();
        let previous_mempool_fingerprint = self.orchestrator.runtime.node.mempool_fingerprint();
        let result = self
            .orchestrator
            .sync
            .receive(remote_addr, message, &mut self.orchestrator.runtime.node)
            .map_err(sync_error_into_node)?;
        if self.orchestrator.runtime.node.height() != previous_height
            || self.orchestrator.runtime.node.tip_hash() != previous_tip_hash
            || self.orchestrator.runtime.node.mempool_fingerprint() != previous_mempool_fingerprint
        {
            self.refresh_runtime_views();
        } else {
            self.refresh_runtime_status_views();
        }
        Ok(result)
    }

    pub fn p2p_maintain_peer_sync(
        &mut self,
        remote_addr: &str,
    ) -> Result<Vec<ConnectionEvent>, NodeError> {
        for endpoint in self.external_address_manager.expire(unix_timestamp()) {
            self.orchestrator.sync.remove_peer_address(&endpoint);
        }
        let previous_height = self.orchestrator.runtime.node.height();
        let previous_tip_hash = self.orchestrator.runtime.node.tip_hash();
        let events = self
            .orchestrator
            .sync
            .maintain_peer_sync(remote_addr, &mut self.orchestrator.runtime.node)
            .map_err(sync_error_into_node)?;
        if self.orchestrator.runtime.node.height() != previous_height
            || self.orchestrator.runtime.node.tip_hash() != previous_tip_hash
        {
            self.refresh_runtime_views();
        } else {
            self.refresh_runtime_status_views();
        }
        Ok(events)
    }

    pub fn p2p_disconnect_peer(&mut self, remote_addr: &str, reason: String) -> Option<SyncNotice> {
        let notice = self.orchestrator.sync.disconnect_peer(
            remote_addr,
            reason.clone(),
            &self.orchestrator.runtime.node,
        );
        self.network_runtime.peers.remove(remote_addr);
        if notice.is_some() && disconnect_is_peer_fault(&reason) {
            self.p2p_penalize_peer_failure(remote_addr, &reason);
        }
        self.peer_health_cache.remove(remote_addr);
        self.refresh_runtime_status_views();
        notice
    }

    pub fn p2p_prime(&mut self) {
        self.orchestrator
            .sync
            .prime(&self.orchestrator.runtime.node);
        self.seed_peer_graph();
        self.refresh_runtime_views();
    }

    pub fn p2p_seed_advertised_addresses(
        &mut self,
        addresses: &[PeerAddress],
    ) -> Result<usize, NodeError> {
        let accepted = self
            .orchestrator
            .sync
            .seed_peer_addresses(addresses)
            .map_err(sync_error_into_node)?;
        if !accepted.is_empty() {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "seeded {} local advertised peer address(es) into discovery graph",
                    accepted.len()
                ),
            );
        }
        self.refresh_runtime_status_views();
        Ok(accepted.len())
    }

    #[cfg(test)]
    pub fn p2p_mine_local_block(&mut self) -> Result<[u8; 48], NodeError> {
        let block = self
            .orchestrator
            .runtime
            .node
            .mine_and_connect_candidate_block(&Miner::new(1))?;
        self.orchestrator
            .sync
            .prime(&self.orchestrator.runtime.node);
        self.refresh_runtime_views();
        Ok(block.header.block_hash())
    }

    fn refresh_runtime_status_views(&mut self) {
        self.orchestrator.rpc_server.block_count = self.orchestrator.runtime.node.height();
        self.orchestrator.rpc_server.tip_hash = self.orchestrator.runtime.node.tip_hash();
        self.orchestrator.rpc_server.mempool_count = self.orchestrator.runtime.node.mempool_len();
        self.orchestrator.rpc_server.mempool_total_fee_atoms =
            self.orchestrator.runtime.node.mempool_total_fee_atoms();
        self.orchestrator.rpc_server.running = self.orchestrator.runtime.running;
        self.orchestrator.rpc_server.headers_synced =
            self.orchestrator.sync.sync_state().headers_synced;
        self.orchestrator.rpc_server.sync_best_height =
            self.orchestrator.sync.sync_state().best_height;
    }

    fn refresh_runtime_views(&mut self) {
        self.refresh_runtime_status_views();
        self.refresh_api_views();
    }

    pub(crate) fn refresh_api_views(&mut self) {
        self.refresh_explorer_index();
        self.refresh_mempool_summary();
        self.refresh_chain_stats();
        self.persist_api_snapshot_if_enabled(false);
    }

    fn refresh_explorer_index(&mut self) {
        if !self.explorer_index_enabled() {
            self.explorer_index_ready = false;
            self.explorer_index_source = "disabled";
            return;
        }
        let node = &self.orchestrator.runtime.node;
        let tip_height = node.height();
        let tip_hash = node.tip_hash();
        if !self
            .explorer_index
            .needs_refresh(self.network(), tip_height, tip_hash)
        {
            return;
        }
        match self.explorer_index.try_refresh_incremental(node) {
            Ok(true) => {
                self.explorer_index_ready = true;
                self.explorer_index_source = "incremental";
                return;
            }
            Ok(false) => {}
            Err(err) => {
                let _ = dev::append_log(
                    "api",
                    &format!(
                        "explorer index incremental refresh failed network={} height={} error={err}",
                        self.network().id(),
                        tip_height
                    ),
                );
            }
        }
        self.rebuild_explorer_index();
    }

    fn refresh_mempool_summary(&mut self) {
        let node = &self.orchestrator.runtime.node;
        let network = self.network();
        let fingerprint = node.mempool_fingerprint();
        if self.mempool_summary.network == Some(network)
            && self.mempool_summary.fingerprint == fingerprint
        {
            return;
        }

        let mut transaction_count = 0usize;
        let mut recent_transactions = Vec::with_capacity(10);
        let mut highest_fee: Option<CachedPendingTransaction> = None;
        let mut lowest_fee: Option<CachedPendingTransaction> = None;
        for entry in node.mempool_entries_iter() {
            transaction_count = transaction_count.saturating_add(1);
            let transaction = CachedPendingTransaction {
                txid: entry.txid(),
                fee_atoms: entry.fee_atoms,
                size_bytes: entry.full_size_bytes() as u64,
                size_vbytes: entry.vsize_bytes() as u64,
                feerate_atoms_per_vbyte: entry.feerate_atoms_per_vbyte(),
                received_at_unix: entry.received_at_unix(),
            };

            let fee_order = |left: &CachedPendingTransaction, right: &CachedPendingTransaction| {
                left.fee_atoms
                    .cmp(&right.fee_atoms)
                    .then(
                        left.feerate_atoms_per_vbyte
                            .cmp(&right.feerate_atoms_per_vbyte),
                    )
                    .then(right.received_at_unix.cmp(&left.received_at_unix))
            };
            if highest_fee
                .as_ref()
                .is_none_or(|current| fee_order(current, &transaction).is_lt())
            {
                highest_fee = Some(transaction.clone());
            }
            if lowest_fee
                .as_ref()
                .is_none_or(|current| fee_order(current, &transaction).is_gt())
            {
                lowest_fee = Some(transaction.clone());
            }

            let recent_order = |left: &CachedPendingTransaction,
                                right: &CachedPendingTransaction| {
                right
                    .received_at_unix
                    .cmp(&left.received_at_unix)
                    .then(right.fee_atoms.cmp(&left.fee_atoms))
                    .then(left.txid.cmp(&right.txid))
            };
            let position = recent_transactions
                .partition_point(|current| recent_order(current, &transaction).is_lt());
            if position < 10 {
                recent_transactions.insert(position, transaction);
                recent_transactions.truncate(10);
            }
        }

        let mempool_size_bytes = node.mempool_total_raw_bytes() as u64;
        let mempool_vsize_bytes = node.mempool_total_vbytes() as u64;
        let total_fee_atoms = node.mempool_total_fee_atoms();
        let average_fee_atoms = if transaction_count == 0 {
            0
        } else {
            total_fee_atoms / transaction_count as u64
        };
        self.mempool_summary = MempoolSummaryCache {
            network: Some(network),
            fingerprint,
            transaction_count,
            mempool_size_bytes,
            mempool_vsize_bytes,
            total_fee_atoms,
            average_fee_atoms,
            highest_fee,
            lowest_fee,
            estimated_next_block_tx_count: transaction_count,
            status: mempool_status_label(transaction_count, mempool_vsize_bytes),
            recent_transactions,
        };
    }

    fn refresh_chain_stats(&mut self) {
        let node = &self.orchestrator.runtime.node;
        let network = self.network();
        let tip_height = node.height();
        let tip_hash = node.tip_hash();
        if self.chain_stats.network == Some(network)
            && self.chain_stats.tip_height == tip_height
            && self.chain_stats.tip_hash == tip_hash
        {
            return;
        }

        let tip_record = self
            .block_record_by_height(tip_height)
            .ok()
            .flatten()
            .or_else(|| node.block_record_by_hash(tip_hash));
        let Some(tip_record) = tip_record else {
            let _ = dev::append_log(
                "api",
                &format!(
                    "chain stats refresh failed network={} height={} error=missing_tip_record",
                    network.id(),
                    tip_height
                ),
            );
            return;
        };
        let recent_records = match load_recent_block_records(
            node,
            tip_height,
            HASHRATE_WINDOW_BLOCKS.max(FEE_WINDOW_BLOCKS),
        ) {
            Some(records) => records,
            None => {
                let _ = dev::append_log(
                    "api",
                    &format!(
                        "chain stats refresh failed network={} height={} error=missing_recent_window",
                        network.id(),
                        tip_height
                    ),
                );
                return;
            }
        };
        let total_transactions = self
            .incremental_total_transactions(&tip_record)
            .unwrap_or_else(|| full_transaction_count(node, tip_height).unwrap_or_default());
        let total_blocks = u64::try_from(total_block_count_at_tip(tip_height)).unwrap_or(u64::MAX);
        let available_block_intervals = recent_records.len().saturating_sub(1);
        let hashrate_window_blocks = available_block_intervals.min(HASHRATE_WINDOW_BLOCKS);
        let estimated_hashrate_hps =
            estimated_hashrate_from_records(&recent_records, hashrate_window_blocks);

        let blocktime_window_blocks = available_block_intervals.min(BLOCKTIME_WINDOW_BLOCKS);
        let average_block_time_millis =
            average_block_time_from_records(&recent_records, blocktime_window_blocks);
        let difficulty_ratio_scaled = pow::difficulty_ratio_scaled(
            &tip_record.difficulty_target_or_bits,
            DIFFICULTY_DISPLAY_SCALE,
        );
        let current_block_reward_atoms = subsidy::block_subsidy_atoms_for_network(
            network,
            next_reward_reference_height(tip_height),
        );
        let total_mined_supply_atoms =
            subsidy::cumulative_issued_through_height_for_network(network, tip_height);
        let coinbase_maturity_blocks =
            consensus_params_for_network(network).coinbase_maturity_blocks;
        let circulating_supply_atoms =
            circulating_supply_at_tip(network, tip_height, coinbase_maturity_blocks);

        let mut average_fee_window_transactions = 0u64;
        let mut average_fee_window_blocks = 0usize;
        let mut average_fee_total_atoms = 0u64;
        for record in recent_records.iter().rev().take(FEE_WINDOW_BLOCKS) {
            let non_coinbase_txs = record.tx_count.saturating_sub(1) as u64;
            if non_coinbase_txs == 0 {
                continue;
            }
            average_fee_total_atoms =
                average_fee_total_atoms.saturating_add(record.fees_total_atoms);
            average_fee_window_transactions =
                average_fee_window_transactions.saturating_add(non_coinbase_txs);
            average_fee_window_blocks = average_fee_window_blocks.saturating_add(1);
            if average_fee_window_transactions >= FEE_WINDOW_TRANSACTIONS {
                break;
            }
        }
        let average_confirmed_fee_atoms = average_fee_total_atoms
            .checked_div(average_fee_window_transactions)
            .unwrap_or(0);

        let genesis_timestamp = node
            .block_record_by_height(0)
            .map(|record| record.timestamp)
            .or_else(|| {
                node.blocks()
                    .first()
                    .filter(|block| block.header.height == 0)
                    .map(|block| block.header.timestamp)
            })
            .unwrap_or_else(|| genesis::genesis_state(network).block.header.timestamp);

        self.chain_stats = ChainStatsCache {
            network: Some(network),
            tip_height,
            tip_hash,
            total_transactions,
            total_blocks,
            hashrate_window_blocks,
            estimated_hashrate_hps,
            blocktime_window_blocks,
            average_block_time_millis,
            difficulty_ratio_scaled,
            current_block_reward_atoms,
            total_mined_supply_atoms,
            circulating_supply_atoms,
            average_confirmed_fee_atoms,
            average_fee_window_transactions,
            average_fee_window_blocks,
            genesis_timestamp,
        };
    }

    fn rebuild_explorer_index(&mut self) {
        let node = &self.orchestrator.runtime.node;
        let tip_height = node.height();
        match ExplorerIndex::rebuild(node) {
            Ok(index) => {
                self.explorer_index = index;
                self.explorer_index_ready = true;
                self.explorer_index_source = "rebuilt";
            }
            Err(err) => {
                self.explorer_index_ready = false;
                let _ = dev::append_log(
                    "api",
                    &format!(
                        "explorer index refresh failed network={} height={} error={err}",
                        self.network().id(),
                        tip_height
                    ),
                );
            }
        }
    }

    fn incremental_total_transactions(&self, tip_record: &BlockArchiveRecord) -> Option<u64> {
        if self.chain_stats.network != Some(self.network()) {
            return None;
        }
        if self.chain_stats.tip_height >= tip_record.height {
            return None;
        }
        let old_tip = self
            .node_ref()
            .block_record_by_height(self.chain_stats.tip_height)?;
        if self.chain_stats.tip_hash != old_tip.block_hash {
            return None;
        }
        let mut total = self.chain_stats.total_transactions;
        for height in self.chain_stats.tip_height.saturating_add(1)..=tip_record.height {
            total = total
                .saturating_add(self.node_ref().block_record_by_height(height)?.tx_count as u64);
        }
        Some(total)
    }

    fn restore_api_snapshot_if_valid(&mut self) {
        if !self.explorer_index_enabled() || !self.explorer_snapshot_enabled() {
            return;
        }
        let path = explorer_api_snapshot_path(self.network());
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                let _ = dev::append_log(
                    "api",
                    &format!(
                        "explorer snapshot read failed network={} path={} error={err}",
                        self.network().id(),
                        path.display()
                    ),
                );
                return;
            }
        };
        let snapshot: ExplorerApiSnapshot = match bincode::deserialize(&bytes) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let _ = dev::append_log(
                    "api",
                    &format!(
                        "explorer snapshot decode failed network={} path={} error={err}",
                        self.network().id(),
                        path.display()
                    ),
                );
                return;
            }
        };
        if !self.snapshot_matches_current_chain(&snapshot) {
            let _ = dev::append_log(
                "api",
                &format!(
                    "explorer snapshot ignored network={} height={} reason=mismatch",
                    self.network().id(),
                    snapshot.indexed_height
                ),
            );
            return;
        }

        self.explorer_index = snapshot.explorer_index;
        self.chain_stats = snapshot.chain_stats;
        self.explorer_index_ready = true;
        self.explorer_index_source = "snapshot";
        self.explorer_snapshot_persisted_unix = Some(snapshot.saved_at_unix);
        self.explorer_snapshot_height = Some(snapshot.indexed_height);
        self.explorer_snapshot_tip_hash = Some(snapshot.indexed_tip_hash);
    }

    fn persist_api_snapshot_if_enabled(&mut self, force: bool) {
        if !self.explorer_index_enabled()
            || !self.explorer_snapshot_enabled()
            || !self.explorer_index_ready
        {
            return;
        }
        let index_tip_height = self.explorer_index.tip_height();
        let index_tip_hash = self.explorer_index.tip_hash();
        if self.chain_stats.network != Some(self.network())
            || self.chain_stats.tip_height != index_tip_height
            || self.chain_stats.tip_hash != index_tip_hash
        {
            return;
        }
        if self.explorer_snapshot_height == Some(index_tip_height)
            && self.explorer_snapshot_tip_hash == Some(index_tip_hash)
        {
            return;
        }

        let saved_at_unix = unix_timestamp();
        if !force {
            if let (Some(saved_height), Some(saved_hash), Some(saved_unix)) = (
                self.explorer_snapshot_height,
                self.explorer_snapshot_tip_hash,
                self.explorer_snapshot_persisted_unix,
            ) {
                let checkpoint_is_ancestor = self
                    .node_ref()
                    .block_record_by_height(saved_height)
                    .is_some_and(|record| record.block_hash == saved_hash);
                if checkpoint_is_ancestor
                    && index_tip_height.saturating_sub(saved_height)
                        < EXPLORER_API_SNAPSHOT_MAX_LAG_BLOCKS
                    && saved_at_unix.saturating_sub(saved_unix) < 60
                {
                    return;
                }
            }
        }
        let snapshot = ExplorerApiSnapshot {
            version: EXPLORER_API_SNAPSHOT_VERSION,
            network: self.network(),
            genesis_hash: genesis::genesis_hash(self.network()),
            indexed_height: index_tip_height,
            indexed_tip_hash: index_tip_hash,
            explorer_index: self.explorer_index.clone(),
            chain_stats: self.chain_stats.clone(),
            saved_at_unix,
        };
        let path = explorer_api_snapshot_path(self.network());
        if let Err(err) = write_explorer_api_snapshot(&path, &snapshot) {
            let _ = dev::append_log(
                "api",
                &format!(
                    "explorer snapshot persist failed network={} path={} error={err}",
                    self.network().id(),
                    path.display()
                ),
            );
            return;
        }
        self.explorer_snapshot_persisted_unix = Some(saved_at_unix);
        self.explorer_snapshot_height = Some(index_tip_height);
        self.explorer_snapshot_tip_hash = Some(index_tip_hash);
    }

    fn snapshot_matches_current_chain(&self, snapshot: &ExplorerApiSnapshot) -> bool {
        if snapshot.version != EXPLORER_API_SNAPSHOT_VERSION
            || snapshot.network != self.network()
            || snapshot.genesis_hash != genesis::genesis_hash(self.network())
            || snapshot.explorer_index.network() != Some(self.network())
            || snapshot.explorer_index.tip_height() != snapshot.indexed_height
            || snapshot.explorer_index.tip_hash() != snapshot.indexed_tip_hash
            || snapshot.chain_stats.network != Some(self.network())
            || snapshot.chain_stats.tip_height != snapshot.indexed_height
            || snapshot.chain_stats.tip_hash != snapshot.indexed_tip_hash
        {
            return false;
        }
        if snapshot.indexed_height > self.node_ref().height() {
            return false;
        }
        self.node_ref()
            .block_record_by_height(snapshot.indexed_height)
            .map(|record| record.block_hash == snapshot.indexed_tip_hash)
            .unwrap_or(false)
    }

    pub fn p2p_bootstrap_peers(&mut self, max: usize) -> Vec<String> {
        let now = unix_timestamp();
        let limits = network_params(self.network()).limits;
        let connected_peers = self
            .orchestrator
            .sync
            .connections()
            .peer_snapshots()
            .into_iter()
            .map(|peer| peer.remote_addr)
            .collect::<BTreeSet<_>>();
        // Anchors may be older than thousands of recently gossiped addresses.
        // Scan the bounded address book so restart priority cannot depend on
        // where an anchor happened to land in the address-manager ordering.
        let candidate_scan_limit = limits.max_known_peers;
        let mut candidates = self
            .orchestrator
            .sync
            .connections()
            .address_manager()
            .advertisable_addresses(candidate_scan_limit);
        let manual_peers = self
            .orchestrator
            .sync
            .connections()
            .address_manager()
            .manual_peers()
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut scored = Vec::new();
        let mut backed_off = Vec::new();
        let mut stale_failures = Vec::new();

        for address in candidates.drain(..) {
            let remote_addr = format_remote_addr(&address);
            if connected_peers.contains(&remote_addr)
                || self.inbound_connectivity.mapped_external_address.as_deref()
                    == Some(remote_addr.as_str())
            {
                continue;
            }
            let health = self.p2p_peer_health(&remote_addr);
            if !manual_peers.contains(&remote_addr)
                && peer_health_has_stale_repeated_failures(health.as_ref(), now)
            {
                stale_failures.push((address, remote_addr, health));
                continue;
            }
            if health
                .as_ref()
                .is_some_and(|record| record.backoff_until_unix > now)
            {
                backed_off.push((address, remote_addr, health));
                continue;
            }
            scored.push((address, remote_addr, health));
        }

        scored.sort_by(|left, right| {
            let left_health = left.2.as_ref();
            let right_health = right.2.as_ref();
            peer_health_is_active_anchor(right_health, now, limits.anchor_max_age_secs)
                .cmp(&peer_health_is_active_anchor(
                    left_health,
                    now,
                    limits.anchor_max_age_secs,
                ))
                .then(
                    right_health
                        .map(|record| record.quality_score)
                        .cmp(&left_health.map(|record| record.quality_score)),
                )
                .then(
                    left_health
                        .map(|record| record.consecutive_failures)
                        .cmp(&right_health.map(|record| record.consecutive_failures)),
                )
                .then(
                    right_health
                        .and_then(|record| record.last_success_unix)
                        .cmp(&left_health.and_then(|record| record.last_success_unix)),
                )
                .then(right.0.last_seen_unix.cmp(&left.0.last_seen_unix))
                .then(left.0.host.cmp(&right.0.host))
                .then(left.0.port.cmp(&right.0.port))
        });

        let mut seen = BTreeSet::new();
        let mut seen_groups = BTreeSet::new();
        let mut seen_families = BTreeSet::new();
        let mut peers = Vec::new();

        for (_, remote_addr, health) in &scored {
            if !peer_health_is_active_anchor(health.as_ref(), now, limits.anchor_max_age_secs)
                || peers.len() >= limits.max_anchor_peers.min(max)
            {
                continue;
            }
            let group = diagnostic_peer_group(remote_addr, self.network().p2p_port());
            if !seen_groups.insert(group) {
                continue;
            }
            seen_families.insert(diagnostic_peer_family(
                remote_addr,
                self.network().p2p_port(),
            ));
            if seen.insert(remote_addr.clone()) {
                peers.push(remote_addr.clone());
            }
            if peers.len() >= max {
                return peers;
            }
        }

        for (_, remote_addr, _) in &scored {
            let family = diagnostic_peer_family(remote_addr, self.network().p2p_port());
            if !seen_families.insert(family) {
                continue;
            }
            let group = diagnostic_peer_group(remote_addr, self.network().p2p_port());
            seen_groups.insert(group);
            if seen.insert(remote_addr.clone()) {
                peers.push(remote_addr.clone());
            }
            if peers.len() >= max {
                return peers;
            }
        }

        for (_, remote_addr, _) in &scored {
            let group = diagnostic_peer_group(remote_addr, self.network().p2p_port());
            if !seen_groups.insert(group) {
                continue;
            }
            if seen.insert(remote_addr.clone()) {
                peers.push(remote_addr.clone());
            }
            if peers.len() >= max {
                return peers;
            }
        }

        for (_, remote_addr, _) in scored {
            if seen.insert(remote_addr.clone()) {
                peers.push(remote_addr);
            }
            if peers.len() >= max {
                return peers;
            }
        }

        if peers.is_empty() && connected_peers.is_empty() {
            // Keep one recovery probe available if all discovered peers are
            // stale. Do not launch sticky retry threads for every old inbound
            // ephemeral port when no live endpoint has yet been found.
            stale_failures.sort_by(|left, right| {
                left.2
                    .as_ref()
                    .map(|record| record.consecutive_failures)
                    .cmp(&right.2.as_ref().map(|record| record.consecutive_failures))
                    .then(right.0.last_seen_unix.cmp(&left.0.last_seen_unix))
            });
            if backed_off.is_empty() {
                if let Some((_, remote_addr, _)) = stale_failures.into_iter().next() {
                    peers.push(remote_addr);
                }
            }
            backed_off.sort_by(|left, right| {
                let left_health = left.2.as_ref();
                let right_health = right.2.as_ref();
                left_health
                    .map(|record| record.backoff_until_unix)
                    .cmp(&right_health.map(|record| record.backoff_until_unix))
                    .then(
                        right_health
                            .map(|record| record.quality_score)
                            .cmp(&left_health.map(|record| record.quality_score)),
                    )
                    .then(
                        right_health
                            .and_then(|record| record.last_success_unix)
                            .cmp(&left_health.and_then(|record| record.last_success_unix)),
                    )
                    .then(right.0.last_seen_unix.cmp(&left.0.last_seen_unix))
                    .then(left.0.host.cmp(&right.0.host))
                    .then(left.0.port.cmp(&right.0.port))
            });
            for (_, remote_addr, _) in backed_off {
                if seen.insert(remote_addr.clone()) {
                    peers.push(remote_addr);
                }
                if peers.len() >= max {
                    break;
                }
            }
        }

        peers
    }

    pub fn p2p_feeler_peer(&mut self) -> Option<String> {
        let now = unix_timestamp();
        let limits = network_params(self.network()).limits;
        let connected = self
            .orchestrator
            .sync
            .connections()
            .peer_snapshots()
            .into_iter()
            .map(|peer| peer.remote_addr)
            .collect::<BTreeSet<_>>();
        let connected_groups = connected
            .iter()
            .map(|peer| diagnostic_peer_group(peer, self.network().p2p_port()))
            .collect::<BTreeSet<_>>();
        let candidates = self
            .orchestrator
            .sync
            .connections()
            .address_manager()
            .advertisable_addresses(limits.max_known_peers.min(512));
        let mut candidates = candidates
            .into_iter()
            .filter_map(|address| {
                let remote_addr = format_remote_addr(&address);
                if connected.contains(&remote_addr)
                    || self.inbound_connectivity.mapped_external_address.as_deref()
                        == Some(remote_addr.as_str())
                {
                    return None;
                }
                let health = self.p2p_peer_health(&remote_addr);
                if health.as_ref().is_some_and(|record| {
                    record.backoff_until_unix > now
                        || peer_health_is_active_anchor(
                            Some(record),
                            now,
                            limits.anchor_max_age_secs,
                        )
                }) {
                    return None;
                }
                let novel_group = !connected_groups.contains(&diagnostic_peer_group(
                    &remote_addr,
                    self.network().p2p_port(),
                ));
                Some((remote_addr, health, novel_group, address.last_seen_unix))
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            right
                .2
                .cmp(&left.2)
                .then(
                    left.1
                        .as_ref()
                        .and_then(|record| record.last_success_unix)
                        .cmp(&right.1.as_ref().and_then(|record| record.last_success_unix)),
                )
                .then(right.3.cmp(&left.3))
                .then(left.0.cmp(&right.0))
        });
        candidates.into_iter().next().map(|candidate| candidate.0)
    }

    #[doc(hidden)]
    pub fn sandbox_with_node_mut<T>(&mut self, f: impl FnOnce(&mut crate::node::Node) -> T) -> T {
        let result = f(&mut self.orchestrator.runtime.node);
        self.orchestrator
            .sync
            .prime(&self.orchestrator.runtime.node);
        self.rebuild_explorer_index();
        self.refresh_runtime_views();
        result
    }

    pub(crate) fn node_ref(&self) -> &crate::node::Node {
        &self.orchestrator.runtime.node
    }

    pub(crate) fn explorer_index(&self) -> &ExplorerIndex {
        &self.explorer_index
    }

    pub(crate) fn explorer_index_ready(&self) -> bool {
        self.explorer_index_ready
    }

    pub(crate) fn explorer_index_source(&self) -> &'static str {
        self.explorer_index_source
    }

    pub(crate) fn explorer_snapshot_persisted_unix(&self) -> Option<u64> {
        self.explorer_snapshot_persisted_unix
    }

    pub(crate) fn explorer_index_enabled(&self) -> bool {
        self.orchestrator
            .runtime
            .node
            .config
            .api
            .explorer
            .index_enabled
    }

    pub(crate) fn explorer_snapshot_enabled(&self) -> bool {
        self.orchestrator
            .runtime
            .node
            .config
            .api
            .explorer
            .snapshot_enabled
    }

    pub(crate) fn mempool_summary(&self) -> &MempoolSummaryCache {
        &self.mempool_summary
    }

    pub(crate) fn chain_stats(&self) -> &ChainStatsCache {
        &self.chain_stats
    }

    pub(crate) fn metrics_snapshot_value(&self) -> Value {
        let status = self.node_status();
        let diagnostics = &status.network_diagnostics;
        let mempool = self.mempool_summary();
        let chain = self.chain_stats();
        let node = self.node_ref();
        let next_height = next_reward_reference_height(status.block_count);
        let reward_atoms = subsidy::block_subsidy_atoms_for_network(self.network(), next_height);
        let current_annualized_issuance_atoms =
            subsidy::annualized_issuance_atoms_at_height(next_height);
        let (inflation_ratio, inflation_percent) = annualized_inflation_strings(
            current_annualized_issuance_atoms,
            chain.circulating_supply_atoms,
        );
        let current_limit = node.active_block_limit_vbytes_for_next_block();
        let previous_epoch_usage_bps = node.previous_epoch_block_usage_bps();
        let current_epoch_usage_bps = node.current_epoch_block_usage_bps();

        json!({
            "timestamp_unix": current_unix_timestamp_seconds(),
            "node": {
                "network": self.network().id(),
                "version": atho_core::version::VERSION,
                "build_profile": atho_core::version::BUILD_PROFILE,
                "production_build": atho_core::version::PRODUCTION_BUILD,
                "running": status.running,
                "local_height": status.block_count,
                "sync_target_height": status.sync_best_height,
                "headers_synced": status.headers_synced,
                "chain_synced": Self::chain_synced(&status),
                "tip_hash": hex::encode(status.tip_hash),
                "tip_timestamp": status.tip_timestamp,
                "timestamp_status": {
                    "local_time_unix": status.timestamp_status.local_time_unix,
                    "local_max_timestamp": status.timestamp_status.local_max_timestamp,
                    "median_time_past": status.timestamp_status.median_time_past,
                    "next_block_min_timestamp": status.timestamp_status.next_block_min_timestamp,
                    "next_block_max_timestamp": status.timestamp_status.next_block_max_timestamp,
                    "clock_safe_to_mine": status.timestamp_status.clock_safe_to_mine,
                },
                "chainwork": render_chainwork_hex(&self.node_ref().chainwork_bytes()),
            },
            "peers": {
                "connected": diagnostics.peer_count,
                "inbound": diagnostics.inbound_peer_count,
                "outbound": diagnostics.outbound_peer_count,
                "connecting": diagnostics.connecting_peer_count,
                "known": diagnostics.known_peer_count,
                "healthy": diagnostics.healthy_peer_count,
                "stale": diagnostics.stale_peer_count,
                "banned": diagnostics.banned_peer_count,
                "best_header_height": diagnostics.best_header_height,
                "best_downloaded_body_height": diagnostics.best_downloaded_body_height,
                "best_validated_height": diagnostics.best_validated_height,
                "best_connected_height": diagnostics.best_connected_height,
                "latest_finalized_height": diagnostics.latest_finalized_height,
                "safe_to_mine": diagnostics.safe_to_mine
                    && status.timestamp_status.clock_safe_to_mine,
                "safe_to_serve": diagnostics.safe_to_serve,
                "validation_lag_blocks": diagnostics.validation_lag_blocks,
                "sync_elapsed_secs": diagnostics.sync_elapsed_secs,
                "downloaded_blocks_total": diagnostics.downloaded_blocks_total,
                "downloaded_blocks_per_second_milli": diagnostics.downloaded_blocks_per_second_milli,
                "connected_blocks_total": diagnostics.connected_blocks_total,
                "connected_blocks_per_second_milli": diagnostics.connected_blocks_per_second_milli,
                "chainstate_commit_latency_ewma_ms": diagnostics.chainstate_commit_latency_ewma_ms,
                "pending_download_blocks": diagnostics.pending_download_blocks,
                "inflight_download_blocks": diagnostics.inflight_download_blocks,
                "pending_header_heights": diagnostics.pending_header_heights,
                "topology_health_score": diagnostics.topology_health_score,
            },
            "mempool": {
                "transaction_count": mempool.transaction_count,
                "size_bytes": mempool.mempool_size_bytes,
                "vsize_bytes": mempool.mempool_vsize_bytes,
                "total_fee_atoms": mempool.total_fee_atoms,
                "fingerprint": hex::encode(mempool.fingerprint),
                "status": mempool.status,
            },
            "chain": {
                "estimated_hashrate_hps": chain.estimated_hashrate_hps,
                "hashrate_window_blocks": chain.hashrate_window_blocks,
                "average_block_time_millis": chain.average_block_time_millis,
                "blocktime_window_blocks": chain.blocktime_window_blocks,
                "difficulty_ratio_scaled": chain.difficulty_ratio_scaled,
                "total_blocks": chain.total_blocks,
                "total_transactions": chain.total_transactions,
            },
            "mining": {
                "mining_api_enabled": node.config.api.mining_enabled,
                "reward_address": node.config.mining_reward_address,
                "reward_address_typo_check": address_typo_check(
                    &node.config.mining_reward_address,
                ).ok(),
                "next_target": hex::encode(node.difficulty_target_for_next_block()),
                "next_block_reward_atoms": reward_atoms,
                "next_block_reward_atho": format_atoms_decimal(self.network(), reward_atoms),
                "active_block_limit_vbytes": current_limit,
                "min_block_limit_vbytes": MIN_BLOCK_LIMIT_VBYTES as u64,
                "max_block_limit_vbytes": MAX_BLOCK_LIMIT_VBYTES as u64,
                "previous_epoch_usage_bps": previous_epoch_usage_bps,
                "current_epoch_usage_bps": current_epoch_usage_bps,
                "next_epoch_direction_if_closed_now": adaptive_direction_label(
                    node.next_epoch_direction_if_closed_now(),
                ),
            },
            "emission": {
                "emission_model": subsidy::EMISSION_MODEL,
                "base_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
                "base_block_reward_atho": format_atoms_decimal(self.network(), subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
                "halving_interval_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
                "has_halvings": subsidy::EMISSION_SCHEDULE.has_halvings,
                "has_tail_emission": subsidy::EMISSION_SCHEDULE.has_tail_emission,
                "has_supply_cap": subsidy::EMISSION_SCHEDULE.has_supply_cap,
                "maximum_supply_atoms": subsidy::EMISSION_SCHEDULE.max_supply_atoms.map(|value| value.to_string()),
                "maximum_supply_atho": subsidy::EMISSION_SCHEDULE.max_supply_atoms.map(format_u128_atoms_decimal),
                "final_subsidy_height": subsidy::EMISSION_SCHEDULE.final_subsidy_height,
                "annual_base_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms.to_string(),
                "annual_base_issuance_atho": format_u128_atoms_decimal(
                    subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms,
                ),
                "annual_tail_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms.to_string(),
                "annual_tail_issuance_atho": format_u128_atoms_decimal(
                    subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms,
                ),
                "bootstrap_supply_atoms": subsidy::bootstrap_supply_atoms_for_network(self.network()).to_string(),
                "bootstrap_supply_atho": format_u128_atoms_decimal(
                    subsidy::bootstrap_supply_atoms_for_network(self.network()),
                ),
                "soft_cap_display": "15.875 million ATHO",
                "soft_cap_exact_atoms": subsidy::bootstrap_supply_atoms_for_network(self.network()).to_string(),
                "soft_cap_exact_atho": format_u128_atoms_decimal(
                    subsidy::bootstrap_supply_atoms_for_network(self.network()),
                ),
                "soft_cap_height": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
                "soft_cap_excludes_tail_issuance": true,
                "has_hard_supply_cap": false,
                "remaining_bootstrap_supply_atoms": subsidy::remaining_bootstrap_supply_before_height(next_height).to_string(),
                "remaining_bootstrap_supply_atho": format_u128_atoms_decimal(
                    subsidy::remaining_bootstrap_supply_before_height(next_height),
                ),
                "tail_start_height": subsidy::tail_start_height_for_network(self.network()),
                "tail_reward_atoms": subsidy::EMISSION_SCHEDULE.tail_reward_atoms,
                "tail_reward_atho": format_atoms_decimal(self.network(), subsidy::EMISSION_SCHEDULE.tail_reward_atoms),
                "tail_active": subsidy::tail_emission_active_at_height(next_height),
                "circulating_supply_atoms": chain.circulating_supply_atoms.to_string(),
                "circulating_supply_atho": format_u128_atoms_decimal(chain.circulating_supply_atoms),
                "current_annualized_issuance_atoms": current_annualized_issuance_atoms.to_string(),
                "current_annualized_issuance_atho": format_u128_atoms_decimal(
                    current_annualized_issuance_atoms,
                ),
                "annualized_inflation_rate_ratio": inflation_ratio,
                "annualized_inflation_rate_percent": inflation_percent,
            },
            "traffic": {
                "bytes_sent_total": diagnostics.bytes_sent,
                "bytes_received_total": diagnostics.bytes_received,
            },
        })
    }

    pub(crate) fn known_node_count(&self) -> usize {
        self.orchestrator
            .runtime
            .node
            .peer_addresses()
            .map(|peers| peers.len())
            .unwrap_or_else(|_| self.network_diagnostics().peer_count)
    }

    fn command_help(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "help accepts at most one query",
            ));
        }
        help_payload(args.first().map(String::as_str))
            .map_err(atho_rpc::error::RpcError::invalid_request)
    }

    fn command_getstatus(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getstatus", args)?;
        Ok(Self::render_status_value(&self.node_status()))
    }

    fn command_gethealth(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("gethealth", args)?;
        let status = self.node_status();
        let chain_synced = Self::chain_synced(&status);
        let warnings = Self::health_warnings(&status);
        Ok(json!({
            "network": status.network.id(),
            "version": atho_core::version::VERSION,
            "build_profile": atho_core::version::BUILD_PROFILE,
            "production_build": atho_core::version::PRODUCTION_BUILD,
            "running": status.running,
            "synced": chain_synced,
            "headers_synced": status.headers_synced,
            "height": status.block_count,
            "sync_target_height": status.sync_best_height,
            "best_block_hash": hex::encode(status.tip_hash),
            "best_block_time": status.tip_timestamp,
            "timestamp_status": {
                "local_time_unix": status.timestamp_status.local_time_unix,
                "local_max_timestamp": status.timestamp_status.local_max_timestamp,
                "median_time_past": status.timestamp_status.median_time_past,
                "next_block_min_timestamp": status.timestamp_status.next_block_min_timestamp,
                "next_block_max_timestamp": status.timestamp_status.next_block_max_timestamp,
                "clock_safe_to_mine": status.timestamp_status.clock_safe_to_mine,
            },
            "peer_count": status.network_diagnostics.peer_count,
            "mempool_count": status.mempool_count,
            "pruned": false,
            "warning_count": warnings.len(),
            "warnings": warnings,
        }))
    }

    fn command_getversion(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getversion", args)?;
        Ok(json!({
            "client_name": "Atho",
            "version": atho_core::version::VERSION,
            "protocol_version": rules::PROTOCOL_VERSION,
            "storage_schema_version": rules::STORAGE_SCHEMA_VERSION,
            "network": self.network().id(),
        }))
    }

    fn command_geterrorcodes(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "geterrorcodes accepts at most one optional error code",
            ));
        }
        if let Some(query) = args.first() {
            let normalized = query.trim().to_ascii_uppercase();
            let descriptor = atho_errors::REGISTRY
                .iter()
                .find(|descriptor| descriptor.code.as_str().eq_ignore_ascii_case(&normalized))
                .ok_or_else(|| {
                    atho_rpc::error::RpcError::invalid_request(format!(
                        "unknown Atho error code {query}"
                    ))
                })?;
            return serde_json::to_value(descriptor)
                .map_err(|err| atho_rpc::error::RpcError::invalid_request(err.to_string()));
        }
        let rendered = atho_errors::render_json_registry()
            .map_err(|err| atho_rpc::error::RpcError::invalid_request(err.to_string()))?;
        serde_json::from_str(&rendered)
            .map_err(|err| atho_rpc::error::RpcError::invalid_request(err.to_string()))
    }

    fn command_getrpcinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getrpcinfo", args)?;
        Ok(json!({
            "network": self.network().id(),
            "rpc_bind_address": crate::runtime::rpc_bind_address(self.network()),
            "public_rpc_enabled": false,
            "command_count": atho_rpc::command::COMMANDS.len(),
            "transport": "loopback_tcp",
            "remote_access": "disabled_plaintext_transport",
        }))
    }

    fn command_getmemoryinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getmemoryinfo", args)?;
        let node = self.node_ref();
        let mempool_bytes = node.mempool_total_raw_bytes();
        let chain_bytes = node
            .canonical_chain_size_bytes()
            .map_err(rpc_error_from_node)?;
        Ok(json!({
            "network": self.network().id(),
            "mempool_transactions": node.mempool_len(),
            "mempool_estimated_bytes": mempool_bytes,
            "canonical_blocks": node.height().saturating_add(1),
            "canonical_chain_estimated_bytes": chain_bytes,
            "utxo_count": node.utxo_count(),
            "peer_count": self.network_diagnostics().peer_count,
        }))
    }

    fn command_uptime(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("uptime", args)?;
        let now = unix_timestamp();
        let started_at = self.orchestrator.runtime.started_at_unix.unwrap_or(now);
        Ok(json!({
            "network": self.network().id(),
            "running": self.orchestrator.runtime.running,
            "started_at_unix": self.orchestrator.runtime.started_at_unix,
            "uptime_seconds": if self.orchestrator.runtime.running {
                now.saturating_sub(started_at)
            } else {
                0
            },
        }))
    }

    fn command_stop(&mut self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("stop", args)?;
        let network = self.network().id().to_string();
        let height = self.orchestrator.runtime.node.height();
        self.stop();
        Ok(json!({
            "stopping": true,
            "network": network,
            "height": height,
        }))
    }

    fn command_getblockcount(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getblockcount", args)?;
        Ok(json!({
            "height": self.orchestrator.runtime.node.height(),
        }))
    }

    fn command_getbestblockhash(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getbestblockhash", args)?;
        Ok(json!({
            "best_block_hash": hex::encode(self.orchestrator.runtime.node.tip_hash()),
        }))
    }

    fn command_getblockhash(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let height = self.parse_single_u64_arg("getblockhash", args, "height")?;
        let block = self.block_record_by_height(height)?.ok_or_else(|| {
            atho_rpc::error::RpcError::invalid_request(format!("unknown block height {height}"))
        })?;
        Ok(json!({
            "height": height,
            "block_hash": hex::encode(block.block_hash),
        }))
    }

    fn command_getblock(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let block = self.parse_single_block_arg("getblock", args)?;
        Ok(self.render_block_value_with_fees(&block))
    }

    fn command_getblockheader(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let block = self.parse_single_block_arg("getblockheader", args)?;
        Ok(render_block_header_value(&block.header))
    }

    fn command_getblockchaininfo(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getblockchaininfo", args)?;
        let status = self.node_status();
        let tip = self
            .block_record_by_height(status.block_count)?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        let ruleset = rules::rules_at_height(status.block_count);
        let prune = self.orchestrator.runtime.node.prune_state();
        let verification_progress =
            if status.sync_best_height == 0 || status.block_count >= status.sync_best_height {
                1.0
            } else {
                status.block_count as f64 / status.sync_best_height as f64
            };
        Ok(json!({
            "network": status.network.id(),
            "height": status.block_count,
            "best_block_hash": hex::encode(status.tip_hash),
            "best_block_time": tip.timestamp,
            "difficulty_target": hex::encode(tip.difficulty_target_or_bits),
            "next_target": hex::encode(self.orchestrator.runtime.node.difficulty_target_for_next_block()),
            "chainwork": render_chainwork_hex(&tip.chainwork),
            "ruleset_id": format!("atho-ruleset-v{}", ruleset.ruleset_version),
            "ruleset_version": ruleset.ruleset_version,
            "genesis_hash": hex::encode(genesis::genesis_hash(status.network)),
            "archive_mode": self.orchestrator.runtime.node.archive_mode(),
            "pruned": self.orchestrator.runtime.node.has_pruned_history(),
            "prune_depth_blocks": self.orchestrator.runtime.node.prune_depth(),
            "tip_raw_block_pruned": tip.pruned,
            "pruning": {
                "healthy": prune.healthy(),
                "eligible_height": prune.eligible_height,
                "highest_pruned_height": prune.highest_pruned_height,
                "retained_raw_bytes": prune.retained_raw_bytes,
                "pruned_blocks_total": prune.pruned_blocks_total,
                "reclaimed_bytes_total": prune.reclaimed_bytes_total,
                "pending_delete_files": &prune.pending_delete_files,
                "last_attempt_tip_height": prune.last_attempt_tip_height,
                "last_success_tip_height": prune.last_success_tip_height,
                "last_attempt_unix": prune.last_attempt_unix,
                "last_success_unix": prune.last_success_unix,
                "last_error": prune.last_error.as_deref(),
            },
            "verification_progress": verification_progress,
            "reorg": self.reorg_status_value(0),
        }))
    }

    fn command_getinflationinfo(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getinflationinfo", args)?;
        let network = self.network();
        let height = self.orchestrator.runtime.node.height();
        let reward_height = next_reward_reference_height(height);
        let chain = self.chain_stats();
        let params = consensus_params_for_network(network);
        let total_mined_supply_atoms =
            subsidy::cumulative_issued_through_height_for_network(network, height);
        let circulating_supply_atoms = chain.circulating_supply_atoms;
        let current_block_reward_atoms =
            subsidy::block_subsidy_atoms_for_network(network, reward_height);
        let current_annualized_issuance_atoms =
            subsidy::annualized_issuance_atoms_at_height(reward_height);
        let current_daily_issuance_atoms = u128::from(current_block_reward_atoms)
            .saturating_mul(u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_day));
        let bootstrap_supply_atoms = subsidy::bootstrap_supply_atoms_for_network(network);
        let remaining_bootstrap_supply_atoms =
            subsidy::remaining_bootstrap_supply_before_height(reward_height);
        let estimated_blocks_to_tail_activation =
            subsidy::estimated_blocks_to_tail_after_height(height);
        let (annualized_inflation_rate_ratio, annualized_inflation_rate_percent) =
            annualized_inflation_strings(
                current_annualized_issuance_atoms,
                circulating_supply_atoms,
            );

        Ok(json!({
            "network": network.id(),
            "height": height,
            "genesis_hash": hex::encode(genesis::genesis_hash(network)),
            "emission_model": subsidy::EMISSION_MODEL,
            "decimal_places": atho_core::constants::decimals_for_network(network),
            "atoms_per_coin": atho_core::constants::atoms_per_atho_for_network(network),
            "coinbase_maturity_blocks": params.coinbase_maturity_blocks,
            "target_block_time_seconds": params.block_time_seconds,
            "blocks_per_day": subsidy::EMISSION_SCHEDULE.blocks_per_day,
            "blocks_per_year": subsidy::EMISSION_SCHEDULE.blocks_per_year,
            "block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
            "block_reward_atho": format_atoms_decimal(network, subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
            "base_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
            "base_block_reward_atho": format_atoms_decimal(network, subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
            "bootstrap_supply_atoms": bootstrap_supply_atoms.to_string(),
            "bootstrap_supply_atho": format_u128_scaled_decimal(
                bootstrap_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "soft_cap_display": "15.875 million ATHO",
            "soft_cap_exact_atoms": bootstrap_supply_atoms.to_string(),
            "soft_cap_exact_atho": format_u128_scaled_decimal(
                bootstrap_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "soft_cap_height": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
            "soft_cap_excludes_tail_issuance": true,
            "has_hard_supply_cap": false,
            "remaining_bootstrap_supply_atoms": remaining_bootstrap_supply_atoms.to_string(),
            "remaining_bootstrap_supply_atho": format_u128_scaled_decimal(
                remaining_bootstrap_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "tail_start_height": subsidy::tail_start_height_for_network(network),
            "tail_reward_atoms": subsidy::EMISSION_SCHEDULE.tail_reward_atoms,
            "tail_reward_atho": format_atoms_decimal(network, subsidy::EMISSION_SCHEDULE.tail_reward_atoms),
            "tail_active": subsidy::tail_emission_active_at_height(reward_height),
            "halving_interval_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
            "has_halvings": subsidy::EMISSION_SCHEDULE.has_halvings,
            "has_tail_emission": subsidy::EMISSION_SCHEDULE.has_tail_emission,
            "has_supply_cap": subsidy::EMISSION_SCHEDULE.has_supply_cap,
            "maximum_supply_atoms": subsidy::EMISSION_SCHEDULE.max_supply_atoms.map(|value| value.to_string()),
            "maximum_supply_atho": subsidy::EMISSION_SCHEDULE.max_supply_atoms.map(|value| format_u128_scaled_decimal(
                value,
                atho_core::constants::decimals_for_network(network) as usize,
            )),
            "remaining_issuance_atoms": subsidy::EMISSION_SCHEDULE.max_supply_atoms.map(|value| value.saturating_sub(total_mined_supply_atoms).to_string()),
            "final_subsidy_height": subsidy::EMISSION_SCHEDULE.final_subsidy_height,
            "current_block_reward_atoms": current_block_reward_atoms,
            "current_block_reward_atho": format_atoms_decimal(network, current_block_reward_atoms),
            "daily_emission_atoms": current_daily_issuance_atoms.to_string(),
            "daily_emission_atho": format_u128_scaled_decimal(
                current_daily_issuance_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "annual_base_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms.to_string(),
            "annual_base_issuance_atho": format_u128_scaled_decimal(
                subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "annual_tail_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms.to_string(),
            "annual_tail_issuance_atho": format_u128_scaled_decimal(
                subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "current_annualized_issuance_atoms": current_annualized_issuance_atoms.to_string(),
            "current_annualized_issuance_atho": format_u128_scaled_decimal(
                current_annualized_issuance_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "total_mined_supply_atoms": total_mined_supply_atoms.to_string(),
            "total_mined_supply_atho": format_u128_scaled_decimal(
                total_mined_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "current_supply_atoms": total_mined_supply_atoms.to_string(),
            "current_supply_atho": format_u128_scaled_decimal(
                total_mined_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "circulating_supply_atoms": circulating_supply_atoms.to_string(),
            "circulating_supply_atho": format_u128_scaled_decimal(
                circulating_supply_atoms,
                atho_core::constants::decimals_for_network(network) as usize,
            ),
            "estimated_blocks_to_tail_activation": estimated_blocks_to_tail_activation,
            "estimated_years_to_tail_activation": format_u128_scaled_decimal(
                u128::from(estimated_blocks_to_tail_activation)
                    .saturating_mul(1_000_000_000_000u128)
                    / u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_year.max(1)),
                12,
            ),
            "inflation_rate_basis": "annualized_issuance_divided_by_circulating_supply",
            "annualized_inflation_defined": annualized_inflation_rate_ratio.is_some(),
            "annualized_inflation_rate_ratio": annualized_inflation_rate_ratio,
            "annualized_inflation_rate_percent": annualized_inflation_rate_percent,
            "required_fee_atoms": MIN_TX_FEE_ATOMS,
            "minimum_fee_floor_atoms_per_serialized_byte": MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
            "optional_tips_enabled": true,
        }))
    }

    fn command_getblockstats(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let block = self.parse_single_block_arg("getblockstats", args)?;
        let transaction_count = block.transactions.len();
        let input_count: usize = block.transactions.iter().map(|tx| tx.inputs.len()).sum();
        let output_count: usize = block.transactions.iter().map(|tx| tx.outputs.len()).sum();
        let total_output_atoms: u64 = block
            .transactions
            .iter()
            .flat_map(|tx| tx.outputs.iter())
            .map(|output| output.value_atoms)
            .sum();
        Ok(json!({
            "hash": hex::encode(block.header.block_hash()),
            "height": block.header.height,
            "time": block.header.timestamp,
            "txs": transaction_count,
            "inputs": input_count,
            "outputs": output_count,
            "size_bytes": block.size_bytes(),
            "weight_bytes": block.weight_bytes(),
            "vsize_bytes": block.vsize_bytes(),
            "subsidy_atoms": subsidy::block_subsidy_atoms_for_network(
                block.header.network_id,
                block.header.height,
            ),
            "fees_atoms": block.fees_total_atoms,
            "total_output_atoms": total_output_atoms,
            "avg_tx_size_bytes": block.size_bytes().checked_div(transaction_count).unwrap_or(0),
        }))
    }

    fn command_getchaintips(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getchaintips", args)?;
        let block = self
            .block_record_by_height(self.orchestrator.runtime.node.height())?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        Ok(json!([{
            "height": block.height,
            "hash": hex::encode(block.block_hash),
            "branchlen": 0,
            "status": "active",
        }]))
    }

    fn command_getreorginfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getreorginfo", args)?;
        Ok(self.reorg_status_value(0))
    }

    fn command_getreorghistory(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getreorghistory accepts at most [limit]",
            ));
        }
        let limit = match args.first() {
            Some(value) => value.parse::<usize>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "getreorghistory limit must be an unsigned integer",
                )
            })?,
            None => 20,
        };
        if !(1..=atho_storage::reorg::MAX_REORG_HISTORY_EVENTS).contains(&limit) {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "getreorghistory limit must be between 1 and {}",
                atho_storage::reorg::MAX_REORG_HISTORY_EVENTS
            )));
        }
        Ok(self.reorg_status_value(limit))
    }

    fn command_getchainchanges(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 3 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getchainchanges accepts [after_sequence] [limit] [known_tip_hash]",
            ));
        }
        let after_sequence = args
            .first()
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "getchainchanges after_sequence must be an unsigned integer",
                    )
                })
            })
            .transpose()?
            .unwrap_or(0);
        let limit = args
            .get(1)
            .map(|value| {
                value.parse::<usize>().map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "getchainchanges limit must be an unsigned integer",
                    )
                })
            })
            .transpose()?
            .unwrap_or(100);
        if !(1..=1_000).contains(&limit) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getchainchanges limit must be between 1 and 1000",
            ));
        }
        let known_tip = args.get(2).map(|value| parse_hash48(value)).transpose()?;
        let node = &self.orchestrator.runtime.node;
        let history = node.chain_event_history();
        let oldest_sequence = history
            .events
            .first()
            .map(|event| event.sequence)
            .unwrap_or(history.next_sequence);
        let latest_sequence = history.next_sequence.saturating_sub(1);
        let cursor_ahead = after_sequence > latest_sequence;
        let gap_detected = after_sequence.saturating_add(1) < oldest_sequence || cursor_ahead;
        let known_tip_is_canonical = known_tip.map(|hash| node.is_canonical_block(&hash));
        let selected_events = history
            .events
            .iter()
            .filter(|event| event.sequence > after_sequence)
            .take(limit)
            .collect::<Vec<_>>();
        let next_after_sequence = selected_events
            .last()
            .map(|event| event.sequence)
            .unwrap_or(after_sequence);
        let has_more = latest_sequence > next_after_sequence;
        let applied_tip = known_tip
            .and_then(|hash| replay_chain_events_from_tip(node, hash, &selected_events, has_more));
        let feed_continuous_from_known_tip = known_tip.map(|_| applied_tip.is_some());
        let events = selected_events
            .into_iter()
            .map(render_chain_event_value)
            .collect::<Vec<_>>();
        let incomplete_reorg = node.pending_reorg_guard().is_some();
        Ok(json!({
            "network": node.network().id(),
            "oldest_sequence": oldest_sequence,
            "latest_sequence": latest_sequence,
            "after_sequence": after_sequence,
            "next_after_sequence": next_after_sequence,
            "has_more": has_more,
            "gap_detected": gap_detected,
            "cursor_ahead": cursor_ahead,
            "known_tip_is_canonical": known_tip_is_canonical,
            "feed_continuous_from_known_tip": feed_continuous_from_known_tip,
            "applied_tip": applied_tip.map(|(height, hash)| json!({
                "height": height,
                "hash": hex::encode(hash),
            })),
            "rescan_required": gap_detected
                || feed_continuous_from_known_tip == Some(false)
                || incomplete_reorg,
            "journal_complete": !incomplete_reorg,
            "canonical_tip": {
                "height": node.height(),
                "hash": hex::encode(node.tip_hash()),
            },
            "events": events,
        }))
    }

    fn command_getsettlementassurance(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.is_empty() || args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getsettlementassurance expects <txid> [exposure_atoms]",
            ));
        }
        let txid = parse_hash48(&args[0])?;
        let exposure_atoms = args
            .get(1)
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "getsettlementassurance exposure_atoms must be an unsigned integer",
                    )
                })
            })
            .transpose()?;
        serde_json::to_value(self.settlement_assurance(txid, exposure_atoms))
            .map_err(|_| atho_rpc::error::RpcError::internal())
    }

    fn command_getsettlementevidence(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getsettlementevidence accepts at most [limit]",
            ));
        }
        let limit = args
            .first()
            .map(|value| {
                value.parse::<usize>().map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "getsettlementevidence limit must be an unsigned integer",
                    )
                })
            })
            .transpose()?
            .unwrap_or(20);
        if !(1..=128).contains(&limit) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getsettlementevidence limit must be between 1 and 128",
            ));
        }
        let node = &self.orchestrator.runtime.node;
        let evidence = node.settlement_evidence();
        let now = unix_timestamp();
        Ok(json!({
            "network": node.network().id(),
            "next_sequence": evidence.next_sequence,
            "competing_forks": evidence.competing_forks.iter().rev().take(limit).map(|record| json!({
                "sequence": record.sequence,
                "first_seen_unix": record.first_seen_unix,
                "last_seen_unix": record.last_seen_unix,
                "expires_at_unix": record.expires_at_unix,
                "expired": record.expires_at_unix <= now,
                "fork_height": record.fork_height,
                "tip_height": record.tip_height,
                "tip_hash": hex::encode(record.tip_hash),
                "branch_chainwork": render_chainwork_hex(&record.branch_chainwork),
                "active_suffix_chainwork": render_chainwork_hex(&record.active_suffix_chainwork),
                "block_count": record.block_count,
                "source_fingerprints": record.source_fingerprints,
                "status": match record.status {
                    CompetingForkStatus::BodyReceived => "body_received",
                    CompetingForkStatus::ContextuallyInvalid => "contextually_invalid",
                },
                "currently_canonical": node.is_canonical_block(&record.tip_hash),
            })).collect::<Vec<_>>(),
            "rejected_conflicts": evidence.rejected_conflicts.iter().rev().take(limit).map(|record| json!({
                "sequence": record.sequence,
                "observed_at_unix": record.observed_at_unix,
                "expires_at_unix": record.expires_at_unix,
                "expired": record.expires_at_unix <= now,
                "candidate_txid": hex::encode(record.candidate_txid),
                "accepted_txid": hex::encode(record.accepted_txid),
                "shared_inputs": record.shared_inputs.iter().map(render_evidence_outpoint).collect::<Vec<_>>(),
                "inputs_truncated": record.inputs_truncated,
                "source": record.source,
            })).collect::<Vec<_>>(),
            "observer_reports": evidence.observer_reports.iter().rev().take(limit).map(|report| json!({
                "sequence": report.sequence,
                "observer_id": report.observer_id,
                "observed_at_unix": report.observed_at_unix,
                "expires_at_unix": report.expires_at_unix,
                "expired": report.expires_at_unix <= now,
                "txid": hex::encode(report.txid),
                "block_height": report.block_height,
                "block_hash": hex::encode(report.block_hash),
                "tip_height": report.tip_height,
                "tip_hash": hex::encode(report.tip_hash),
                "conflict_observed": report.conflict_observed,
                "reorg_guard_safe": report.reorg_guard_safe,
            })).collect::<Vec<_>>(),
            "partial_work_receipts": evidence.partial_work_receipts.iter().rev().take(limit).map(|receipt| json!({
                "sequence": receipt.sequence,
                "pool_id": receipt.pool_id,
                "worker_fingerprint": receipt.worker_fingerprint,
                "observed_at_unix": receipt.observed_at_unix,
                "expires_at_unix": receipt.expires_at_unix,
                "expired": receipt.expires_at_unix <= now,
                "height": receipt.header.height,
                "previous_block_hash": hex::encode(receipt.header.previous_block_hash),
                "share_target": hex::encode(receipt.share_target),
                "share_hash": hex::encode(receipt.share_hash),
                "parent_currently_canonical": node.is_canonical_block(&receipt.header.previous_block_hash),
                "advisory_only": true,
            })).collect::<Vec<_>>(),
        }))
    }

    fn command_submitobserverreport(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let raw = self.parse_single_string_arg("submitobserverreport", args, "report_json")?;
        let mut report = serde_json::from_str::<ObserverReport>(&raw).map_err(|_| {
            atho_rpc::error::RpcError::invalid_request("invalid observer report JSON")
        })?;
        report.sequence = 0;
        let now = unix_timestamp();
        let policy = SettlementPolicy::from_env();
        let observer = verify_observer_report(&report, self.network(), now, &policy)
            .map_err(atho_rpc::error::RpcError::invalid_request)?;
        let node = &self.orchestrator.runtime.node;
        let transaction = node
            .canonical_transaction_record_by_txid(report.txid)
            .ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request(
                    "observer report transaction is not canonical locally",
                )
            })?;
        let canonical_tip = node.block_record_by_height(report.tip_height);
        if transaction.height != report.block_height
            || transaction.block_hash != report.block_hash
            || !canonical_tip.as_ref().is_some_and(|tip| {
                tip.main_chain
                    && tip.block_hash == report.tip_hash
                    && tip.chainwork == report.chainwork
            })
        {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "observer report does not match the local canonical chain",
            ));
        }
        if node
            .settlement_evidence()
            .observer_reports
            .iter()
            .any(|existing| {
                existing.observer_id == report.observer_id
                    && existing.txid == report.txid
                    && existing.observed_at_unix >= report.observed_at_unix
            })
        {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "observer report is not newer than the retained signed view",
            ));
        }
        self.orchestrator
            .runtime
            .node
            .record_observer_report(report.clone())
            .map_err(rpc_error_from_node)?;
        Ok(json!({
            "accepted": true,
            "observer_id": observer.observer_id,
            "network_group": observer.network_group,
            "txid": hex::encode(report.txid),
            "expires_at_unix": report.expires_at_unix,
        }))
    }

    fn command_submitworkreceipt(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let raw = self.parse_single_string_arg("submitworkreceipt", args, "receipt_json")?;
        let mut receipt = serde_json::from_str::<PartialWorkReceipt>(&raw).map_err(|_| {
            atho_rpc::error::RpcError::invalid_request("invalid partial-work receipt JSON")
        })?;
        receipt.sequence = 0;
        let policy = SettlementPolicy::from_env();
        verify_partial_work_receipt_shape(
            &receipt,
            self.network(),
            unix_timestamp(),
            policy.min_partial_work_leading_zero_bits,
        )
        .map_err(atho_rpc::error::RpcError::invalid_request)?;
        let node = &self.orchestrator.runtime.node;
        let parent_height = node
            .known_block_height(&receipt.header.previous_block_hash)
            .filter(|_| node.is_canonical_block(&receipt.header.previous_block_hash))
            .ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request(
                    "work receipt parent is not on the local canonical chain",
                )
            })?;
        if receipt.header.height != parent_height.saturating_add(1) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "work receipt height does not follow its canonical parent",
            ));
        }
        self.orchestrator
            .runtime
            .node
            .record_partial_work_receipt(receipt.clone())
            .map_err(rpc_error_from_node)?;
        Ok(json!({
            "accepted": true,
            "advisory_only": true,
            "pool_id": receipt.pool_id,
            "share_hash": hex::encode(receipt.share_hash),
            "expires_at_unix": receipt.expires_at_unix,
        }))
    }

    pub fn settlement_assurance(
        &self,
        txid: [u8; 48],
        exposure_atoms: Option<u64>,
    ) -> SettlementAssurance {
        let now = unix_timestamp();
        let node = &self.orchestrator.runtime.node;
        let policy = SettlementPolicy::from_env();
        let transaction_record = node.transaction_record_by_txid(txid).filter(|record| {
            node.block_record_by_height(record.height)
                .is_some_and(|block| block.block_hash == record.block_hash)
        });
        let canonical = transaction_record.is_some();
        let confirmations = transaction_record
            .as_ref()
            .map(|record| {
                node.height()
                    .saturating_sub(record.height)
                    .saturating_add(1)
            })
            .unwrap_or(0);
        let assessed_exposure_atoms = exposure_atoms.unwrap_or_else(|| {
            transaction_record
                .as_ref()
                .and_then(|record| record.transaction.checked_output_value_atoms())
                .unwrap_or(0)
        });
        let network = self.network();
        let evidence = node.settlement_evidence();

        let transaction_inputs = transaction_record
            .as_ref()
            .map(|record| {
                record
                    .transaction
                    .inputs
                    .iter()
                    .map(|input| EvidenceOutpoint {
                        txid: input.previous_txid,
                        output_index: input.output_index,
                    })
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        let matching_rejected_conflicts = evidence
            .rejected_conflicts
            .iter()
            .filter(|record| record.expires_at_unix > now)
            .filter(|record| {
                record
                    .shared_inputs
                    .iter()
                    .any(|outpoint| transaction_inputs.contains(outpoint))
            })
            .count();
        let tx_height = transaction_record.as_ref().map(|record| record.height);
        let active_competing_forks = evidence
            .competing_forks
            .iter()
            .filter(|record| {
                record.expires_at_unix > now
                    && record.status == CompetingForkStatus::BodyReceived
                    && !node.is_canonical_block(&record.tip_hash)
                    && tx_height.is_some_and(|height| record.fork_height < height)
            })
            .count();
        let block_hash = transaction_record
            .as_ref()
            .map(|record| record.block_hash)
            .unwrap_or([0; 48]);
        let (agreeing_observers, independent_observer_groups) = agreeing_observer_groups(
            evidence,
            &policy,
            txid,
            block_hash,
            now,
            |tip_hash, tip_height| {
                node.known_block_height(&tip_hash) == Some(tip_height)
                    && node.is_canonical_block(&tip_hash)
            },
        );
        let mut aligned_pools = BTreeSet::new();
        let mut conflicting_partial_work_receipts = 0usize;
        for receipt in evidence
            .partial_work_receipts
            .iter()
            .filter(|receipt| receipt.expires_at_unix > now)
        {
            let follows_transaction =
                tx_height.is_some_and(|height| receipt.header.height > height);
            if !follows_transaction {
                continue;
            }
            if node.is_canonical_block(&receipt.header.previous_block_hash) {
                aligned_pools.insert(receipt.pool_id.clone());
            } else {
                conflicting_partial_work_receipts =
                    conflicting_partial_work_receipts.saturating_add(1);
            }
        }

        let diagnostics = self.network_diagnostics();
        let peer_network_groups = diagnostics
            .peers
            .iter()
            .filter(|peer| peer.handshake_ready)
            .filter(|peer| peer.roles.iter().any(|role| role == "BLOCK_RELAY_PEER"))
            .map(|peer| diagnostic_peer_group(&peer.remote_addr, network.p2p_port()))
            .collect::<BTreeSet<_>>()
            .len();
        let chain = self.chain_stats();
        let (mining_sample_blocks, largest_miner_share_bps) =
            self.settlement_mining_concentration();
        let tip_stable_seconds = self.orchestrator.sync.tip_stable_seconds();
        let propagation_p99_ms = self.orchestrator.sync.propagation_p99_ms();
        let convergence_required_seconds = self.orchestrator.sync.convergence_required_seconds(
            policy.base_convergence_secs,
            policy.max_convergence_secs,
        );
        let recent_reorg = node.reorg_events().iter().rev().any(|event| {
            node.height().saturating_sub(event.new_tip.height) < policy.recent_reorg_blocks
        });
        let reorg_guard_active =
            node.pending_reorg_guard().is_some() || node.active_settlement_pause().is_some();
        let health = SettlementHealthSnapshot {
            node_safe_to_serve: diagnostics.safe_to_serve,
            peer_network_groups,
            estimated_hashrate_hps: chain.estimated_hashrate_hps,
            mining_sample_blocks,
            largest_miner_share_bps,
            tip_stable_seconds,
            propagation_p99_ms,
            convergence_required_seconds,
            recent_reorg,
            reorg_guard_active,
        };
        let evidence_summary = SettlementEvidenceSummary {
            active_competing_forks,
            matching_rejected_conflicts,
            agreeing_observers,
            independent_observer_groups,
            aligned_partial_work_pools: aligned_pools.len(),
            conflicting_partial_work_receipts,
        };

        let mut blockers = Vec::new();
        if !policy.enabled {
            blockers.push(String::from("fast_settlement_disabled"));
        }
        blockers.extend(policy.configuration_errors.iter().cloned());
        if !canonical {
            blockers.push(String::from("transaction_not_canonical"));
        } else if confirmations == 0 {
            blockers.push(String::from("transaction_unconfirmed"));
        }
        if transaction_record
            .as_ref()
            .is_some_and(|record| record.transaction.is_coinbase())
        {
            blockers.push(String::from("coinbase_not_fast_settlement_eligible"));
        }
        if policy.max_exposure_atoms == 0 {
            blockers.push(String::from("maximum_exposure_not_configured"));
        } else if assessed_exposure_atoms > policy.max_exposure_atoms {
            blockers.push(String::from("exposure_above_fast_settlement_limit"));
        }
        if policy.min_hashrate_hps == 0 {
            blockers.push(String::from("minimum_hashrate_not_configured"));
        } else if health.estimated_hashrate_hps < policy.min_hashrate_hps {
            blockers.push(String::from("network_hashrate_below_policy_minimum"));
        }
        if !health.node_safe_to_serve {
            blockers.push(String::from("node_not_fully_synced"));
        }
        if health.peer_network_groups < policy.min_peer_groups {
            blockers.push(String::from("insufficient_peer_network_diversity"));
        }
        if health.mining_sample_blocks < policy.min_mining_sample_blocks {
            blockers.push(String::from("insufficient_mining_concentration_sample"));
        } else if health.largest_miner_share_bps > policy.max_miner_share_bps {
            blockers.push(String::from("observed_mining_concentration_above_limit"));
        }
        if health.tip_stable_seconds < health.convergence_required_seconds {
            blockers.push(String::from("tip_convergence_window_incomplete"));
        }
        if health.recent_reorg {
            blockers.push(String::from("recent_reorg_within_policy_window"));
        }
        if health.reorg_guard_active {
            blockers.push(String::from("reorg_settlement_guard_active"));
        }
        if evidence_summary.active_competing_forks > 0 {
            blockers.push(String::from("active_competing_fork_observed"));
        }
        if evidence_summary.matching_rejected_conflicts > 0 {
            blockers.push(String::from("validated_conflicting_transaction_observed"));
        }
        if evidence_summary.agreeing_observers < policy.observer_quorum
            || evidence_summary.independent_observer_groups < policy.observer_quorum
        {
            blockers.push(String::from("independent_observer_quorum_not_met"));
        }
        if evidence_summary.conflicting_partial_work_receipts > 0 {
            blockers.push(String::from("partial_work_observed_off_canonical_chain"));
        }
        blockers.sort();
        blockers.dedup();

        let fast_settlement_eligible = blockers.is_empty() && confirmations >= 1;
        let wallet_settlement_eligible = canonical
            && confirmations >= atho_core::constants::DEFAULT_WALLET_MIN_CONFIRMATIONS
            && !reorg_guard_active;
        let status = if !canonical {
            if node.mempool_contains(&txid) {
                "pending"
            } else {
                "unknown"
            }
        } else if fast_settlement_eligible {
            "fast_eligible"
        } else if wallet_settlement_eligible {
            "wallet_confirmed"
        } else {
            "confirmed_conservative"
        };
        let mut warnings = vec![String::from(
            "fast settlement is advisory and does not create consensus finality",
        )];
        if evidence_summary.aligned_partial_work_pools > 0 {
            warnings.push(String::from(
                "partial-work receipts are unauthenticated advisory evidence only",
            ));
        }
        SettlementAssurance {
            network: network.id().to_string(),
            txid: hex::encode(txid),
            status: status.to_string(),
            canonical,
            confirmations,
            wallet_confirmations_required: atho_core::constants::DEFAULT_WALLET_MIN_CONFIRMATIONS,
            wallet_settlement_eligible,
            fast_settlement_enabled: policy.enabled,
            fast_settlement_eligible,
            consensus_finality: false,
            assessed_exposure_atoms,
            blockers,
            warnings,
            evidence: evidence_summary,
            health,
        }
    }

    fn settlement_mining_concentration(&self) -> (u64, u64) {
        let node = &self.orchestrator.runtime.node;
        let window_limit = atho_core::constants::BLOCKS_PER_DAY as usize;
        let start_height = node
            .height()
            .saturating_sub(window_limit.saturating_sub(1) as u64)
            .max(1);
        let mut destinations = BTreeMap::<Vec<u8>, u64>::new();
        let mut sampled_blocks = 0u64;
        for height in start_height..=node.height() {
            let Some(block) = node.block_by_height(height) else {
                continue;
            };
            let Some(output) = block
                .transactions
                .first()
                .and_then(|coinbase| coinbase.outputs.first())
            else {
                continue;
            };
            *destinations
                .entry(output.locking_script.clone())
                .or_default() += 1;
            sampled_blocks = sampled_blocks.saturating_add(1);
        }
        let largest = destinations.values().copied().max().unwrap_or(0);
        let share_bps = if sampled_blocks == 0 {
            0
        } else {
            (u128::from(largest) * 10_000 / u128::from(sampled_blocks)) as u64
        };
        (sampled_blocks, share_bps)
    }

    fn command_acknowledge_reorg(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let sequence = self.parse_single_u64_arg("acknowledgereorg", args, "sequence")?;
        if self
            .orchestrator
            .runtime
            .node
            .pending_reorg_guard()
            .is_some_and(|guard| guard.sequence == sequence)
        {
            let guard = self
                .orchestrator
                .runtime
                .node
                .acknowledge_pending_reorg_guard(sequence)
                .map_err(rpc_error_from_node)?
                .ok_or_else(|| {
                    atho_rpc::error::RpcError::invalid_request(format!(
                        "pending reorg sequence {sequence} is not retained"
                    ))
                })?;
            let settlement = self.reorg_status_value(0)["settlement"].clone();
            return Ok(json!({
                "acknowledged": true,
                "pending_guard": render_pending_reorg_guard_value(
                    &guard,
                    self.orchestrator.runtime.node.height(),
                ),
                "settlement": settlement,
            }));
        }
        let Some(existing) = self
            .orchestrator
            .runtime
            .node
            .reorg_events()
            .iter()
            .find(|event| event.sequence == sequence)
        else {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "reorg sequence {sequence} is not retained"
            )));
        };
        if existing.settlement_pause_until_height.is_none() {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "reorg sequence {sequence} did not trigger a settlement guard"
            )));
        }
        let event = self
            .orchestrator
            .runtime
            .node
            .acknowledge_reorg_event(sequence)
            .map_err(rpc_error_from_node)?
            .ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request(format!(
                    "reorg sequence {sequence} is not retained"
                ))
            })?;
        let settlement = self.reorg_status_value(0)["settlement"].clone();
        Ok(json!({
            "acknowledged": true,
            "event": render_reorg_event_value(
                &event,
                self.orchestrator.runtime.node.height(),
            ),
            "settlement": settlement,
        }))
    }

    fn reorg_status_value(&self, history_limit: usize) -> Value {
        let node = &self.orchestrator.runtime.node;
        let events = node.reorg_events();
        let last = node.last_reorg_event();
        let active_pause = node.active_settlement_pause();
        let current_height = node.height();
        let pending_guard = node.pending_reorg_guard();
        let settlement_status = match (pending_guard, active_pause) {
            (Some(guard), _)
                if guard.reviewed_at_unix.is_none()
                    && guard.confirmations_remaining(current_height) > 0 =>
            {
                "paused_for_incomplete_reorg_and_confirmations"
            }
            (Some(guard), _) if guard.reviewed_at_unix.is_none() => {
                "paused_for_incomplete_reorg_review"
            }
            (Some(guard), _) if guard.confirmations_remaining(current_height) > 0 => {
                "incomplete_reorg_confirmations_pending"
            }
            (Some(_), _) => "paused_for_incomplete_reorg",
            (None, None) => "ready",
            (None, Some(event))
                if event.settlement_review_required()
                    && event.settlement_confirmations_remaining(current_height) > 0 =>
            {
                "paused_for_review_and_confirmations"
            }
            (None, Some(event)) if event.settlement_review_required() => "paused_for_review",
            (None, Some(_)) => "confirmations_pending",
        };
        let history = events
            .iter()
            .rev()
            .take(history_limit)
            .map(|event| render_reorg_event_value(event, current_height))
            .collect::<Vec<_>>();

        json!({
            "network": node.network().id(),
            "current_height": current_height,
            "reorg_count": last.map(|event| event.sequence).unwrap_or(0),
            "retained_event_count": events.len(),
            "last_reorg": last.map(|event| render_reorg_event_value(event, current_height)),
            "pending_reorg_guard": node.pending_reorg_guard().map(|guard| render_pending_reorg_guard_value(guard, current_height)),
            "history": history,
            "settlement": {
                "automated_settlement_safe": pending_guard.is_none() && active_pause.is_none(),
                "status": settlement_status,
                "trigger_depth": 2,
                "clear_confirmations": atho_core::constants::HIGH_VALUE_CONFIRMATIONS,
                "pause_until_height": pending_guard.map(|guard| guard.pause_until_height).or_else(|| active_pause.and_then(|event| event.settlement_pause_until_height)),
                "triggering_reorg_sequence": pending_guard.map(|guard| guard.sequence).or_else(|| active_pause.map(|event| event.sequence)),
                "operator_review_required": pending_guard.is_some_and(|guard| guard.reviewed_at_unix.is_none()) || active_pause.is_some_and(|event| event.settlement_review_required()),
                "reviewed_at_unix": pending_guard.and_then(|guard| guard.reviewed_at_unix).or_else(|| active_pause.and_then(|event| event.settlement_reviewed_at_unix)),
                "confirmations_remaining": pending_guard.map(|guard| guard.confirmations_remaining(current_height)).or_else(|| active_pause.map(|event| event.settlement_confirmations_remaining(current_height))).unwrap_or(0),
                "journal_complete": pending_guard.is_none(),
            },
        })
    }

    fn command_getchaintxstats(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getchaintxstats accepts at most [nblocks] [blockhash]",
            ));
        }
        let node = self.node_ref();
        let tip_height = node.height();
        let mut end_record = self
            .block_record_by_height(tip_height)?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        let mut window_blocks = tip_height.min(30) as usize;
        if let Some(value) = args.first() {
            window_blocks = value.parse::<usize>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "getchaintxstats expected nblocks as unsigned integer",
                )
            })?;
        }
        if let Some(value) = args.get(1) {
            let hash = parse_hash48(value)?;
            let unknown_hash = || {
                atho_rpc::error::RpcError::invalid_request(format!("unknown block hash {value}"))
            };
            let candidate = node.block_record_by_hash(hash).ok_or_else(unknown_hash)?;
            end_record = self
                .block_record_by_height(candidate.height)?
                .filter(|record| record.block_hash == hash)
                .ok_or_else(unknown_hash)?;
        }
        let end_height = end_record.height;
        let txcount = if end_height == tip_height
            && self.chain_stats.network == Some(self.network())
            && self.chain_stats.tip_height == tip_height
            && self.chain_stats.tip_hash == end_record.block_hash
        {
            self.chain_stats.total_transactions
        } else {
            full_transaction_count(node, end_height)
                .ok_or_else(atho_rpc::error::RpcError::internal)?
        };
        let start_height = end_height
            .saturating_sub(u64::try_from(window_blocks.saturating_sub(1)).unwrap_or(u64::MAX));
        let mut window_tx_count = 0u64;
        let mut start_timestamp = 0u64;
        for height in start_height..=end_height {
            let record = self
                .block_record_by_height(height)?
                .ok_or_else(atho_rpc::error::RpcError::internal)?;
            if height == start_height {
                start_timestamp = record.timestamp;
            }
            window_tx_count = window_tx_count.saturating_add(u64::from(record.tx_count));
        }
        let window_interval = end_record.timestamp.saturating_sub(start_timestamp);
        Ok(json!({
            "time": end_record.timestamp,
            "txcount": txcount,
            "window_final_block_hash": hex::encode(end_record.block_hash),
            "window_final_block_height": end_height,
            "window_block_count": end_height.saturating_sub(start_height).saturating_add(1),
            "window_tx_count": window_tx_count,
            "window_interval_seconds": window_interval,
            "txrate": if window_interval == 0 {
                0.0
            } else {
                window_tx_count as f64 / window_interval as f64
            },
        }))
    }

    fn command_getdifficulty(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getdifficulty", args)?;
        let tip = self
            .block_record_by_height(self.orchestrator.runtime.node.height())?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        let scaled =
            pow::difficulty_ratio_scaled(&tip.difficulty_target_or_bits, DIFFICULTY_DISPLAY_SCALE);
        Ok(json!({
            "network": self.network().id(),
            "height": tip.height,
            "target": hex::encode(tip.difficulty_target_or_bits),
            "next_target": hex::encode(self.orchestrator.runtime.node.difficulty_target_for_next_block()),
            "difficulty": format_scaled_decimal(scaled, 8),
        }))
    }

    fn command_gettxout(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() < 2 || args.len() > 3 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "gettxout expects <txid> <vout> [include_mempool]",
            ));
        }
        let txid = parse_hash48(&args[0])?;
        let output_index = args[1].parse::<u32>().map_err(|_| {
            atho_rpc::error::RpcError::invalid_request("gettxout expected vout as unsigned integer")
        })?;
        let include_mempool = self.parse_optional_bool_arg(args.get(2), true)?;
        let entry = self
            .orchestrator
            .runtime
            .node
            .utxo_entry(txid, output_index);
        let Some(entry) = entry else {
            return Ok(Value::Null);
        };
        let spent_in_mempool = include_mempool
            && self
                .orchestrator
                .runtime
                .node
                .mempool_spent_inputs()
                .into_iter()
                .any(|(spent_txid, spent_index)| spent_txid == txid && spent_index == output_index);
        if spent_in_mempool {
            return Ok(Value::Null);
        }
        Ok(render_utxo_value(
            self.orchestrator.runtime.node.height(),
            &entry,
        ))
    }

    fn command_gettxoutsetinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("gettxoutsetinfo", args)?;
        let stats = utxo_set_stats(self.orchestrator.runtime.node.utxo_entries());
        Ok(json!({
            "height": self.orchestrator.runtime.node.height(),
            "best_block_hash": hex::encode(self.orchestrator.runtime.node.tip_hash()),
            "txouts": stats.txouts,
            "bogosize": stats.bogosize,
            "total_amount_atoms": stats.total_amount_atoms,
            "total_amount_atho": format_atoms_decimal(self.network(), stats.total_amount_atoms),
            "utxo_set_hash": hex::encode(stats.hash),
        }))
    }

    fn command_verifychain(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "verifychain accepts optional [checklevel] [nblocks]",
            ));
        }
        let checklevel = match args.first() {
            Some(value) => value.parse::<u8>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "verifychain expected checklevel 0, 1, or 3",
                )
            })?,
            None => 1,
        };
        if !matches!(checklevel, 0 | 1 | 3) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "verifychain checklevel must be 0 (headers), 1 (retained bodies), or 3 (full UTXO replay)",
            ));
        }
        let requested_nblocks = match args.get(1) {
            Some(value) => Some(value.parse::<usize>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "verifychain expected nblocks as unsigned integer",
                )
            })?),
            None => None,
        };
        let node = &self.orchestrator.runtime.node;
        let network = self.network();
        let tip_height = node.height();
        let total_blocks = tip_height.checked_add(1).ok_or_else(|| {
            atho_rpc::error::RpcError::invalid_request("chain height exceeds verifier range")
        })?;
        // Zero means all blocks; absent means the bounded recent default.
        let count = match requested_nblocks {
            Some(0) => total_blocks,
            Some(value) => u64::try_from(value).unwrap_or(u64::MAX).min(total_blocks),
            None => total_blocks.min(6),
        };
        let start_height = total_blocks - count;
        if checklevel == 3 && start_height != 0 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "full UTXO replay requires genesis; use verifychain 3 0, or checklevel 1 for a bounded recent window",
            ));
        }
        if checklevel == 3
            && node
                .checked_has_pruned_history()
                .map_err(rpc_error_from_node)?
        {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "full UTXO replay is unavailable on a pruned node; use verifychain 0 0 for all retained headers or verifychain 1 <nblocks> for retained bodies",
            ));
        }
        let context_len = (POW_AVERAGING_WINDOW_BLOCKS + POW_MEDIAN_WINDOW_BLOCKS) as usize;
        let context_start = start_height.saturating_sub(context_len as u64);
        let mut recent_headers = Vec::<Block>::with_capacity(context_len);
        for height in context_start..start_height {
            let record = node
                .checked_block_record_by_height(height)
                .map_err(rpc_error_from_node)?
                .ok_or_else(verifychain_incomplete_history_error)?;
            recent_headers.push(Block {
                header: record.header(),
                ..Block::default()
            });
        }
        let mut prior_record = if start_height > 0 {
            Some(
                node.checked_block_record_by_height(start_height - 1)
                    .map_err(rpc_error_from_node)?
                    .ok_or_else(verifychain_incomplete_history_error)?,
            )
        } else {
            None
        };
        let mut replay_utxos = if checklevel == 3 {
            Some(
                ReplayUtxoStore::new_in(network, &atho_storage::path::data_root())
                    .map_err(|error| rpc_error_from_node(NodeError::Storage(error)))?,
            )
        } else {
            None
        };
        let mut adaptive_limit = initial_limit_state();
        for height in start_height..=tip_height {
            let record = node
                .checked_block_record_by_height(height)
                .map_err(rpc_error_from_node)?
                .ok_or_else(verifychain_incomplete_history_error)?;
            let header = record.header();
            let expected_parent = prior_record
                .as_ref()
                .map(|prior| prior.block_hash)
                .unwrap_or([0; 48]);
            let expected_target = if height == 0 {
                // Genesis is a frozen network commitment. Testnet and prunetest
                // do not use the generic difficulty profile's genesis target.
                genesis::genesis_state(network)
                    .block
                    .header
                    .difficulty_target_or_bits
            } else {
                pow::target_for_next_block_with_timestamp(
                    network,
                    &recent_headers,
                    header.timestamp,
                )
            };
            let prior_work = prior_record
                .as_ref()
                .map(|prior| num_bigint::BigUint::from_bytes_be(&prior.chainwork))
                .unwrap_or_default();
            let expected_work = prior_work + pow::block_proof(&header.difficulty_target_or_bits);
            if !record.main_chain
                || record.network != network
                || record.height != height
                || record.block_hash != header.block_hash()
                || header.previous_block_hash != expected_parent
                || !pow::target_within_bounds(&header.difficulty_target_or_bits)
                || header.difficulty_target_or_bits != expected_target
                || !pow::meets_target(&record.block_hash, &expected_target)
                || (height == 0 && header != genesis::genesis_state(network).block.header)
                || (height > 0
                    && !pow::next_block_timestamp_is_valid(&recent_headers, header.timestamp))
                || num_bigint::BigUint::from_bytes_be(&record.chainwork) != expected_work
            {
                return Err(verifychain_corrupt_data_error());
            }
            if checklevel >= 1 {
                if record.pruned {
                    return Err(atho_rpc::error::RpcError::invalid_request(
                        "requested window includes a pruned block body; use checklevel 0 or select a shorter retained-body window",
                    ));
                }
                let block = node
                    .checked_block_by_height(height)
                    .map_err(rpc_error_from_node)?
                    .ok_or_else(verifychain_incomplete_history_error)?;
                let metrics = block.size_metrics();
                if block.header != header
                    || u32::try_from(metrics.raw_size_bytes).ok() != Some(record.raw_block_size)
                    || u32::try_from(metrics.weight_bytes).ok() != Some(record.weight_bytes)
                    || u32::try_from(metrics.vsize_bytes).ok() != Some(record.vsize_bytes)
                    || u32::try_from(block.transactions.len()).ok() != Some(record.tx_count)
                {
                    return Err(verifychain_corrupt_data_error());
                }
                if let Some(utxos) = replay_utxos.as_mut() {
                    let input_view = utxos
                        .input_view(&block)
                        .map_err(|error| rpc_error_from_node(NodeError::Storage(error)))?;
                    atho_storage::validation::validate_block_with_context_and_active_limit(
                        &block,
                        height,
                        network,
                        expected_parent,
                        expected_target,
                        &recent_headers,
                        adaptive_limit.current_limit_vbytes,
                        &input_view,
                    )
                    .map_err(|error| rpc_error_from_node(NodeError::Validation(error)))?;
                    utxos
                        .apply_validated_block(&block)
                        .map_err(|error| rpc_error_from_node(NodeError::Storage(error)))?;
                    adaptive_limit =
                        atho_core::consensus::block_size::update_limit_state_for_block(
                            adaptive_limit,
                            &block,
                        )
                        .map_err(|_| {
                            rpc_error_from_node(NodeError::Storage(
                                atho_storage::error::StorageError::CorruptData,
                            ))
                        })?;
                } else {
                    atho_storage::validation::validate_block_stateless_with_active_limit(
                        &block,
                        height,
                        network,
                        MAX_BLOCK_LIMIT_VBYTES as u64,
                    )
                    .map_err(|error| rpc_error_from_node(NodeError::Validation(error)))?;
                }
            }
            recent_headers.push(Block {
                header,
                ..Block::default()
            });
            if recent_headers.len() > context_len {
                recent_headers.remove(0);
            }
            prior_record = Some(record);
        }
        if prior_record.as_ref().map(|record| record.block_hash) != Some(node.tip_hash()) {
            return Err(verifychain_corrupt_data_error());
        }
        if let Some(replay) = &replay_utxos {
            if adaptive_limit != node.adaptive_block_limit_state() {
                return Err(verifychain_corrupt_data_error());
            }
            let matches = replay
                .matches_entries(node.utxo_entries())
                .map_err(|error| rpc_error_from_node(NodeError::Storage(error)))?;
            if !matches {
                return Err(verifychain_corrupt_data_error());
            }
        }
        Ok(json!({
            "verified": true,
            "height": tip_height,
            "start_height": start_height,
            "end_height": tip_height,
            "checklevel": checklevel,
            "scope": match checklevel {
                0 => "headers_chainwork",
                1 => "retained_bodies_stateless",
                _ => "full_contextual_replay",
            },
            "contextual_utxo_verified": checklevel == 3,
            "adaptive_limit_verified": checklevel == 3,
            "utxo_backend": if checklevel == 3 { "disk_scratch" } else { "none" },
            "live_utxo_match": if checklevel == 3 { Some(true) } else { None },
            "blocks_checked": count,
            "requested_blocks": requested_nblocks,
            "canonical_blocks": total_blocks,
        }))
    }

    fn command_getchainwork(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getchainwork", args)?;
        let tip = self
            .block_record_by_height(self.orchestrator.runtime.node.height())?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        Ok(json!({
            "height": self.orchestrator.runtime.node.height(),
            "chainwork": render_chainwork_hex(&tip.chainwork),
        }))
    }

    fn command_getrulesetinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getrulesetinfo", args)?;
        let active = rules::rules_at_height(self.orchestrator.runtime.node.height());
        Ok(json!({
            "network": self.network().id(),
            "active": {
                "protocol_version": active.protocol_version,
                "ruleset_version": active.ruleset_version,
                "block_version": active.block_version,
                "transaction_version": active.transaction_version,
                "activation_height": active.activation_height,
            },
            "scheduled": rules::SCHEDULED_ACTIVATIONS.iter().map(|activation| json!({
                "name": activation.name,
                "ruleset_version": activation.ruleset_version,
                "block_version": activation.block_version,
                "transaction_version": activation.transaction_version,
                "activation_height": activation.activation_height,
            })).collect::<Vec<_>>(),
        }))
    }

    fn command_getconsensusstatus(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getconsensusstatus", args)?;
        let height = self.orchestrator.runtime.node.height();
        let ruleset = rules::rules_at_height(height);
        let next_target = self
            .orchestrator
            .runtime
            .node
            .difficulty_target_for_next_block();
        Ok(json!({
            "network": self.network().id(),
            "height": height,
            "best_block_hash": hex::encode(self.orchestrator.runtime.node.tip_hash()),
            "chainwork": num_bigint::BigUint::from_bytes_be(
                &self.orchestrator.runtime.node.chainwork_bytes()
            ).to_str_radix(16),
            "ruleset_version": ruleset.ruleset_version,
            "protocol_version": ruleset.protocol_version,
            "block_version": ruleset.block_version,
            "transaction_version": ruleset.transaction_version,
            "next_target": hex::encode(next_target),
            "difficulty": format_scaled_decimal(
                pow::difficulty_ratio_scaled(&next_target, DIFFICULTY_DISPLAY_SCALE),
                8
            ),
        }))
    }

    fn command_getnetworkinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getnetworkinfo", args)?;
        let status = self.node_status();
        let params = network_params(status.network);
        let outbound_network_groups = status
            .network_diagnostics
            .peers
            .iter()
            .filter(|peer| peer.direction == NetworkPeerDirection::Outbound)
            .map(|peer| diagnostic_peer_group(&peer.remote_addr, status.network.p2p_port()))
            .collect::<BTreeSet<_>>();
        let outbound_address_families = status
            .network_diagnostics
            .peers
            .iter()
            .filter(|peer| peer.direction == NetworkPeerDirection::Outbound)
            .map(|peer| diagnostic_peer_family(&peer.remote_addr, status.network.p2p_port()))
            .collect::<BTreeSet<_>>();
        Ok(json!({
            "network": status.network.id(),
            "network_magic": hex::encode(params.magic),
            "default_port": params.default_port,
            "protocol_version": params.protocol_version,
            "min_supported_protocol_version": params.min_supported_protocol_version,
            "peer_count": status.network_diagnostics.peer_count,
            "inbound_peer_count": status.network_diagnostics.inbound_peer_count,
            "outbound_peer_count": status.network_diagnostics.outbound_peer_count,
            "outbound_network_group_count": outbound_network_groups.len(),
            "outbound_network_groups": outbound_network_groups,
            "outbound_address_family_count": outbound_address_families.len(),
            "outbound_address_families": outbound_address_families,
            "manual_peer_count": self.manual_peer_count(),
            "full_relay_peer_count": status.network_diagnostics.full_relay_peer_count,
            "block_relay_peer_count": status.network_diagnostics.block_relay_peer_count,
            "sync_peer_count": status.network_diagnostics.sync_peer_count,
            "tx_relay_peer_count": status.network_diagnostics.tx_relay_peer_count,
            "addr_relay_peer_count": status.network_diagnostics.addr_relay_peer_count,
            "connecting_peer_count": status.network_diagnostics.connecting_peer_count,
            "known_peer_count": status.network_diagnostics.known_peer_count,
            "healthy_peer_count": status.network_diagnostics.healthy_peer_count,
            "stale_peer_count": status.network_diagnostics.stale_peer_count,
            "banned_peer_count": status.network_diagnostics.banned_peer_count,
            "dns_seed_status": status.network_diagnostics.dns_seed_status,
            "bootstrap_status": status.network_diagnostics.bootstrap_status,
            "peer_discovery_status": status.network_diagnostics.peer_discovery_status,
            "last_getaddr_time_unix": status.network_diagnostics.last_getaddr_time_unix,
            "last_addr_received_time_unix": status.network_diagnostics.last_addr_received_time_unix,
            "peer_db_path": status.network_diagnostics.peer_db_path,
            "topology_health_score": status.network_diagnostics.topology_health_score,
            "topology_warnings": status.network_diagnostics.topology_warnings.clone(),
            "best_advertised_peer_height": status.network_diagnostics.best_advertised_peer_height,
            "best_serviceable_peer_height": status.network_diagnostics.best_serviceable_peer_height,
            "unresolved_advertised_height": status.network_diagnostics.unresolved_advertised_height,
            "inconsistent_peer_count": status.network_diagnostics.inconsistent_peer_count,
            "healthy_sync_peer_count": status.network_diagnostics.healthy_sync_peer_count,
            "sync_warning": status.network_diagnostics.sync_warning.clone(),
            "sync_mode": status.network_diagnostics.sync_mode.clone(),
            "chain_validation_status": status.network_diagnostics.chain_validation_status.clone(),
            "best_header_height": status.network_diagnostics.best_header_height,
            "best_downloaded_body_height": status.network_diagnostics.best_downloaded_body_height,
            "best_validated_height": status.network_diagnostics.best_validated_height,
            "best_connected_height": status.network_diagnostics.best_connected_height,
            "latest_finalized_height": status.network_diagnostics.latest_finalized_height,
            "latest_finalized_hash": hex::encode(status.network_diagnostics.latest_finalized_hash),
            "pending_validation_blocks": status.network_diagnostics.pending_validation_blocks,
            "sync_elapsed_secs": status.network_diagnostics.sync_elapsed_secs,
            "downloaded_blocks_total": status.network_diagnostics.downloaded_blocks_total,
            "downloaded_blocks_per_second_milli": status.network_diagnostics.downloaded_blocks_per_second_milli,
            "connected_blocks_total": status.network_diagnostics.connected_blocks_total,
            "connected_blocks_per_second_milli": status.network_diagnostics.connected_blocks_per_second_milli,
            "chainstate_commit_latency_ewma_ms": status.network_diagnostics.chainstate_commit_latency_ewma_ms,
            "pending_download_blocks": status.network_diagnostics.pending_download_blocks,
            "inflight_download_blocks": status.network_diagnostics.inflight_download_blocks,
            "pending_header_heights": status.network_diagnostics.pending_header_heights,
            "untrusted_downloaded_blocks": status.network_diagnostics.untrusted_downloaded_blocks,
            "untrusted_downloaded_bytes": status.network_diagnostics.untrusted_downloaded_bytes,
            "fast_download_enabled": status.network_diagnostics.fast_download_enabled,
            "checkpoint_anchored_sync_enabled": status.network_diagnostics.checkpoint_anchored_sync_enabled,
            "background_validation_enabled": status.network_diagnostics.background_validation_enabled,
            "safe_to_mine": status.network_diagnostics.safe_to_mine
                && status.timestamp_status.clock_safe_to_mine,
            "safe_to_serve": status.network_diagnostics.safe_to_serve,
            "validation_lag_blocks": status.network_diagnostics.validation_lag_blocks,
            "max_fast_download_ahead": status.network_diagnostics.max_fast_download_ahead,
            "max_untrusted_block_cache": status.network_diagnostics.max_untrusted_block_cache,
            "max_pending_validation_blocks": status.network_diagnostics.max_pending_validation_blocks,
            "bytes_sent": status.network_diagnostics.bytes_sent,
            "bytes_received": status.network_diagnostics.bytes_received,
            "dns_seeds": params.dns_seeds,
            "network_active": status.running,
        }))
    }

    fn command_getconnectioncount(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getconnectioncount", args)?;
        Ok(json!({
            "connection_count": self.network_diagnostics().peer_count,
        }))
    }

    fn command_getnettotals(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getnettotals", args)?;
        let diagnostics = self.network_diagnostics();
        Ok(json!({
            "totalbytesrecv": diagnostics.bytes_received,
            "totalbytessent": diagnostics.bytes_sent,
            "timemillis": unix_timestamp().saturating_mul(1_000),
        }))
    }

    fn command_getnodeaddresses(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getnodeaddresses accepts at most one count argument",
            ));
        }
        let limit = match args.first() {
            Some(value) => Some(value.parse::<usize>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "getnodeaddresses expected count as unsigned integer",
                )
            })?),
            None => None,
        };
        let mut peers = self
            .orchestrator
            .runtime
            .node
            .peer_addresses()
            .map_err(rpc_error_from_node)?
            .into_iter()
            .map(|address| {
                json!({
                    "address": format_remote_addr(&address),
                    "host": address.host,
                    "port": address.port,
                    "services": address.services,
                    "last_seen_unix": address.last_seen_unix,
                })
            })
            .collect::<Vec<_>>();
        if let Some(limit) = limit {
            peers.truncate(limit);
        }
        Ok(Value::Array(peers))
    }

    fn command_getaddednodeinfo(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getaddednodeinfo", args)?;
        let peers = self
            .orchestrator
            .sync
            .connections()
            .address_manager()
            .manual_peers()
            .into_iter()
            .map(|peer| {
                json!({
                    "address": peer,
                    "connected": self.p2p_has_peer(&peer),
                })
            })
            .collect::<Vec<_>>();
        Ok(Value::Array(peers))
    }

    fn command_getpeerinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getpeerinfo", args)?;
        let diagnostics = self.network_diagnostics();
        serde_json::to_value(json!({
            "connected_peers": diagnostics.peers,
            "connecting_peers": diagnostics.connecting_peers,
        }))
        .map_err(|err| atho_rpc::error::RpcError::invalid_request(err.to_string()))
    }

    fn command_getmempoolinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getmempoolinfo", args)?;
        Ok(json!({
            "transaction_count": self.orchestrator.runtime.node.mempool_len(),
            "total_fee_atoms": self.orchestrator.runtime.node.mempool_total_fee_atoms(),
            "spent_inputs_count": self.orchestrator.runtime.node.mempool_spent_inputs().len(),
            "dust_relay_value_atoms": atho_core::constants::DUST_RELAY_VALUE_ATOMS,
            "min_fee_rate_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
            "replacement_policy": "disabled_first_seen",
            "zero_confirmation_safe": false,
        }))
    }

    fn command_getmempoolfeeestimate(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getmempoolfeeestimate accepts at most one [tx_vsize] argument",
            ));
        }
        let tx_vsize = args
            .first()
            .map(|value| {
                value.parse::<u64>().map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "tx_vsize must be a positive integer",
                    )
                })
            })
            .transpose()?
            .unwrap_or(DEFAULT_FEE_ESTIMATE_TX_VSIZE);
        serde_json::to_value(self.mempool_fee_estimate(tx_vsize))
            .map_err(|_| atho_rpc::error::RpcError::internal())
    }

    fn command_getrawmempool(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getrawmempool accepts at most one [verbose] argument",
            ));
        }
        let verbose = self.parse_optional_bool_arg(args.first(), false)?;
        let node = &self.orchestrator.runtime.node;
        if !verbose {
            return Ok(Value::Array(
                node.mempool_txids()
                    .into_iter()
                    .map(|txid| Value::String(hex::encode(txid)))
                    .collect(),
            ));
        }
        let map = node
            .mempool_entries_iter()
            .map(|entry| {
                let depends = node
                    .mempool_dependency_txids(&entry.txid())
                    .unwrap_or_default()
                    .into_iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>();
                let descendants = node
                    .mempool_descendant_txids(&entry.txid())
                    .unwrap_or_default()
                    .into_iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>();
                (
                    hex::encode(entry.txid()),
                    render_mempool_entry_value(self.network(), entry, &depends, &descendants),
                )
            })
            .collect::<serde_json::Map<String, Value>>();
        Ok(Value::Object(map))
    }

    fn command_getmempoolentry(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let txid = parse_hash48(&self.parse_single_string_arg("getmempoolentry", args, "txid")?)?;
        let entry = self
            .orchestrator
            .runtime
            .node
            .mempool_entry(&txid)
            .ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request("transaction is not in the mempool")
            })?;
        let depends = self
            .orchestrator
            .runtime
            .node
            .mempool_dependency_txids(&txid)
            .unwrap_or_default()
            .into_iter()
            .map(hex::encode)
            .collect::<Vec<_>>();
        let descendants = self
            .orchestrator
            .runtime
            .node
            .mempool_descendant_txids(&txid)
            .unwrap_or_default()
            .into_iter()
            .map(hex::encode)
            .collect::<Vec<_>>();
        Ok(render_mempool_entry_value(
            self.network(),
            &entry,
            &depends,
            &descendants,
        ))
    }

    fn command_gettxspendingprevout(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() != 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "gettxspendingprevout expects <txid> <output_index>",
            ));
        }
        let previous_txid = parse_hash48(&args[0])?;
        let output_index = args[1].parse::<u32>().map_err(|_| {
            atho_rpc::error::RpcError::invalid_request(
                "gettxspendingprevout output_index must be an unsigned 32-bit integer",
            )
        })?;
        let node = &self.orchestrator.runtime.node;
        let mempool_spender = node.mempool_spending_txid(&previous_txid, output_index);
        let chainstate_unspent = node.utxo_entry(previous_txid, output_index).is_some();
        let source_output_known = node
            .mempool_transaction(&previous_txid)
            .and_then(|tx| tx.outputs.get(output_index as usize).cloned())
            .or_else(|| {
                node.transaction_record_by_txid(previous_txid)
                    .and_then(|record| {
                        record
                            .transaction
                            .outputs
                            .get(output_index as usize)
                            .cloned()
                    })
            })
            .is_some();
        // FABLE-080: finding a confirmed spender reads every block of the
        // chain while the node's read lock is held. That used to run on
        // every call, including for a made-up txid. It now runs only when
        // it can find something: the output exists, is gone from the UTXO
        // set, and is not merely spent in the mempool. An unspent or
        // mempool-spent output has no confirmed spender; for an output this
        // node does not know, the lookup is reported as not done.
        let (confirmed_spender, confirmed_lookup_complete) =
            if mempool_spender.is_none() && !chainstate_unspent && source_output_known {
                node.confirmed_spending_txid(&previous_txid, output_index)
            } else {
                (None, mempool_spender.is_some() || chainstate_unspent)
            };
        let (status, spending_txid) = if let Some(txid) = mempool_spender {
            ("spent_in_mempool", Some(txid))
        } else if let Some(txid) = confirmed_spender {
            ("spent_on_canonical_chain", Some(txid))
        } else if chainstate_unspent {
            ("unspent", None)
        } else if source_output_known && !confirmed_lookup_complete {
            ("unknown_pruned_history", None)
        } else if source_output_known {
            ("not_in_active_utxo_set", None)
        } else {
            ("unknown_prevout", None)
        };
        Ok(json!({
            "network": node.network().id(),
            "txid": hex::encode(previous_txid),
            "output_index": output_index,
            "status": status,
            "spending_txid": spending_txid.map(hex::encode),
            "mempool_spending_txid": mempool_spender.map(hex::encode),
            "confirmed_spending_txid": confirmed_spender.map(hex::encode),
            "source_output_known": source_output_known,
            "chainstate_unspent": chainstate_unspent,
            "confirmed_lookup_complete": confirmed_lookup_complete,
            "replacement_policy": "disabled_first_seen",
            "zero_confirmation_safe": false,
        }))
    }

    fn command_getmempoolancestors(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.is_empty() || args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getmempoolancestors expects <txid> [verbose]",
            ));
        }
        let txid = parse_hash48(&args[0])?;
        let verbose = self.parse_optional_bool_arg(args.get(1), false)?;
        if !self.orchestrator.runtime.node.mempool_contains(&txid) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "transaction is not in the mempool",
            ));
        }
        let ancestors = self
            .orchestrator
            .runtime
            .node
            .mempool_dependency_txids(&txid)
            .unwrap_or_default();
        Ok(render_mempool_relation_value(
            self.network(),
            &self.orchestrator.runtime.node,
            &ancestors,
            verbose,
        ))
    }

    fn command_getmempooldescendants(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.is_empty() || args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getmempooldescendants expects <txid> [verbose]",
            ));
        }
        let txid = parse_hash48(&args[0])?;
        let verbose = self.parse_optional_bool_arg(args.get(1), false)?;
        if !self.orchestrator.runtime.node.mempool_contains(&txid) {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "transaction is not in the mempool",
            ));
        }
        let descendants = self
            .orchestrator
            .runtime
            .node
            .mempool_descendant_txids(&txid)
            .unwrap_or_default();
        Ok(render_mempool_relation_value(
            self.network(),
            &self.orchestrator.runtime.node,
            &descendants,
            verbose,
        ))
    }

    fn command_getblocktemplate(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getblocktemplate", args)?;
        if let Some(reason) = Self::mining_template_sync_block_reason(&self.node_status()) {
            return Err(atho_rpc::error::RpcError::node_not_ready(reason));
        }
        let block = self
            .orchestrator
            .runtime
            .node
            .build_candidate_block()
            .map_err(rpc_error_from_node)?;
        let template = self.block_template(block);
        Ok(render_block_template_value(&template))
    }

    fn command_gettemplateinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("gettemplateinfo", args)?;
        if let Some(reason) = Self::mining_template_sync_block_reason(&self.node_status()) {
            return Err(atho_rpc::error::RpcError::node_not_ready(reason));
        }
        let active_block_limit_vbytes = self
            .orchestrator
            .runtime
            .node
            .active_block_limit_vbytes_for_next_block();
        let block = self
            .orchestrator
            .runtime
            .node
            .build_candidate_block()
            .map_err(rpc_error_from_node)?;
        let template = self.block_template(block.clone());
        Ok(json!({
            "network": template.network.id(),
            "height": template.height,
            "previous_block_hash": hex::encode(template.previous_block_hash),
            "target": hex::encode(template.target),
            "transaction_count": template.transaction_count,
            "fees_atoms": template.fees_atoms,
            "header_bytes_without_nonce": hex::encode(template.header_bytes_without_nonce()),
            "nonce_offset_bytes": template.nonce_offset_bytes(),
            "coinbase_txid": hex::encode(block.transactions.first().map(|tx| tx.txid()).unwrap_or([0; 48])),
            "active_block_limit_vbytes": active_block_limit_vbytes,
            "block_size_bytes": block.full_size_bytes(),
            "block_vsize_bytes": block.vsize_bytes(),
            "signature_work_rule": atho_core::consensus::signature_work::RESOURCE_RULE_ID,
            "signature_work_budget": atho_core::consensus::signature_work::work_budget(active_block_limit_vbytes).ok(),
            "signature_work_used": atho_core::consensus::signature_work::ResourceUsage::from_block(&block).ok().map(|r| r.work),
            "block_usage_bps": if active_block_limit_vbytes == 0 {
                0
            } else {
                (u128::from(block.vsize_bytes() as u64) * u128::from(BPS_DENOMINATOR)
                    / u128::from(active_block_limit_vbytes)) as u64
            },
        }))
    }

    fn command_getmininginfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getmininginfo", args)?;
        let node = &self.orchestrator.runtime.node;
        let fast = self.orchestrator.sync.fast_download_diagnostics(node);
        let status = self.node_status();
        let mining_blocked_reason = Self::mining_template_sync_block_reason(&status);
        let active_block_limit_vbytes = node.active_block_limit_vbytes_for_next_block();
        Ok(json!({
            "network": self.network().id(),
            "height": node.height(),
            "best_block_hash": hex::encode(node.tip_hash()),
            "next_target": hex::encode(node.difficulty_target_for_next_block()),
            "mempool_transaction_count": node.mempool_len(),
            "mempool_total_fee_atoms": node.mempool_total_fee_atoms(),
            "mining_reward_address": node.config.mining_reward_address.as_str(),
            "mining_reward_address_typo_check": address_typo_check(
                &node.config.mining_reward_address,
            ).ok(),
            "headers_synced": self.orchestrator.sync.sync_state().headers_synced,
            "chain_synced": Self::chain_synced(&status),
            "safe_to_mine": status.network_diagnostics.safe_to_mine,
            "mining_allowed": mining_blocked_reason.is_none(),
            "mining_blocked_reason": mining_blocked_reason,
            "chain_validation_status": fast.chain_validation_status,
            "sync_mode": fast.sync_mode,
            "validation_lag_blocks": fast.validation_lag_blocks,
            "pending_validation_blocks": fast.pending_validation_blocks,
            "best_downloaded_body_height": fast.best_downloaded_body_height,
            "best_validated_height": fast.best_validated_height,
            "active_block_limit_vbytes": active_block_limit_vbytes,
            "min_block_limit_vbytes": MIN_BLOCK_LIMIT_VBYTES as u64,
            "signature_work_rule": atho_core::consensus::signature_work::RESOURCE_RULE_ID,
            "active_signature_work_budget": atho_core::consensus::signature_work::work_budget(active_block_limit_vbytes).ok(),
            "max_signature_work_budget": atho_core::consensus::signature_work::ABSOLUTE_WORK_LIMIT,
            "epoch_work_numerator": node.adaptive_block_limit_state().work_epoch.numerator.to_string(),
            "epoch_blocks": node.adaptive_block_limit_state().work_epoch.blocks_in_epoch,
            "last_block_signature_work": node.adaptive_block_limit_state().last_block_work_units,
            "mempool_signature_work": node.mempool_verification_work(),
            "max_block_limit_vbytes": MAX_BLOCK_LIMIT_VBYTES as u64,
            "previous_epoch_usage_bps": node.previous_epoch_block_usage_bps(),
            "current_epoch_usage_bps": node.current_epoch_block_usage_bps(),
            "next_epoch_direction_if_closed_now": adaptive_direction_label(
                node.next_epoch_direction_if_closed_now(),
            ),
            "recent_coinbase_concentration": self.mining_destination_concentration_value(),
        }))
    }

    fn mining_destination_concentration_value(&self) -> Value {
        let node = &self.orchestrator.runtime.node;
        let window_limit = atho_core::constants::BLOCKS_PER_DAY as usize;
        let start_height = node
            .height()
            .saturating_sub(window_limit.saturating_sub(1) as u64)
            .max(1);
        let mut destinations = BTreeMap::<String, u64>::new();
        let mut sampled_blocks = 0u64;
        for height in start_height..=node.height() {
            let Some(block) = node.block_by_height(height) else {
                continue;
            };
            let Some(output) = block
                .transactions
                .first()
                .and_then(|coinbase| coinbase.outputs.first())
            else {
                continue;
            };
            *destinations
                .entry(hex::encode(&output.locking_script))
                .or_default() += 1;
            sampled_blocks = sampled_blocks.saturating_add(1);
        }
        let mut ranked = destinations.into_iter().collect::<Vec<_>>();
        ranked.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
        let top_share_bps = ranked
            .first()
            .map(|(_, blocks)| {
                (u128::from(*blocks) * u128::from(BPS_DENOMINATOR)
                    / u128::from(sampled_blocks.max(1))) as u64
            })
            .unwrap_or(0);
        let status = if sampled_blocks < 20 {
            "insufficient_sample"
        } else if top_share_bps >= 5_000 {
            "critical_observed_concentration"
        } else if top_share_bps >= 3_500 {
            "elevated_observed_concentration"
        } else {
            "no_obvious_concentration"
        };

        json!({
            "heuristic": "coinbase_destination_lower_bound",
            "window_limit_blocks": window_limit,
            "sampled_blocks": sampled_blocks,
            "distinct_coinbase_destinations": ranked.len(),
            "largest_destination_share_bps": top_share_bps,
            "concern_threshold_bps": 3_500,
            "critical_threshold_bps": 5_000,
            "status": status,
            "top_destinations": ranked.into_iter().take(5).map(|(locking_script, blocks)| json!({
                "locking_script": locking_script,
                "blocks": blocks,
                "share_bps": (u128::from(blocks) * u128::from(BPS_DENOMINATOR)
                    / u128::from(sampled_blocks.max(1))) as u64,
            })).collect::<Vec<_>>(),
            "caveat": "miners can rotate coinbase destinations, so this can understate common control",
        })
    }

    fn command_submitblock(&mut self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let raw_block_hex = self.parse_single_string_arg("submitblock", args, "raw_block_hex")?;
        self.submit_raw_block_hex_value(&raw_block_hex)
    }

    fn command_submitheader(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let raw_header_hex =
            self.parse_single_string_arg("submitheader", args, "raw_header_hex")?;
        self.submit_raw_header_hex_value(&raw_header_hex)
    }

    fn command_setminingrewardaddress(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let address = self.parse_single_string_arg("setminingrewardaddress", args, "address")?;
        let address = address.trim();
        if address.is_empty() {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "setminingrewardaddress expects a non-empty address",
            ));
        }
        let decoded = decode_payment_address_auto(address).map_err(|err| {
            atho_rpc::error::RpcError::invalid_request(format!(
                "mining reward address is not a valid Atho address: {err}"
            ))
        })?;
        if decoded.network != self.network() {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "mining reward address targets {} but node is on {}",
                decoded.network.id(),
                self.network().id()
            )));
        }
        let typo_check = address_typo_check(address).map_err(|err| {
            atho_rpc::error::RpcError::invalid_request(format!(
                "mining reward address typo check failed: {err}"
            ))
        })?;
        // Retain the original Standard-address response field for RPC clients
        // while exposing the full typed lock required by Atho Hash.
        let payment_digest =
            atho_core::address::payment_lock_identifier(&decoded.locking_script).map(hex::encode);

        if self.orchestrator.runtime.node.config.mining_reward_address == address {
            return Ok(json!({
                "address": address,
                "address_typo_check": typo_check,
                "network": decoded.network.id(),
                "authorization_profile": format!("{:?}", decoded.profile),
                "payment_digest": payment_digest,
                "locking_script": hex::encode(&decoded.locking_script),
                "updated": false,
            }));
        }

        self.orchestrator.runtime.node.config.mining_reward_address = address.to_string();
        let _ = dev::append_log(
            "athod",
            &format!(
                "updated runtime mining reward address network={} address={}",
                decoded.network.id(),
                address
            ),
        );
        Ok(json!({
            "address": address,
            "address_typo_check": typo_check,
            "network": decoded.network.id(),
            "authorization_profile": format!("{:?}", decoded.profile),
            "payment_digest": payment_digest,
            "locking_script": hex::encode(&decoded.locking_script),
            "updated": true,
        }))
    }

    fn command_getnetworkhashps(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        if args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "getnetworkhashps accepts [nblocks] [height]",
            ));
        }
        let tip_height = self.node_ref().height();
        let mut end_height = tip_height;
        let mut window_blocks = tip_height.min(120) as usize;
        if let Some(value) = args.first() {
            window_blocks = value.parse::<usize>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "getnetworkhashps expected nblocks as unsigned integer",
                )
            })?;
        }
        if let Some(value) = args.get(1) {
            let height = value.parse::<u64>().map_err(|_| {
                atho_rpc::error::RpcError::invalid_request(
                    "getnetworkhashps expected height as unsigned integer",
                )
            })?;
            if height > tip_height {
                return Err(atho_rpc::error::RpcError::invalid_request(format!(
                    "unknown block height {height}"
                )));
            }
            end_height = height;
        }
        let end_record = self
            .block_record_by_height(end_height)?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        let start_height = end_height
            .saturating_sub(u64::try_from(window_blocks.saturating_sub(1)).unwrap_or(u64::MAX));
        let start_record = self
            .block_record_by_height(start_height)?
            .ok_or_else(atho_rpc::error::RpcError::internal)?;
        let window_block_count = end_height.saturating_sub(start_height).saturating_add(1);
        let elapsed = end_record.timestamp.saturating_sub(start_record.timestamp);
        let hashes_per_second = if window_block_count < 2 || elapsed == 0 {
            0
        } else {
            let before_window = if start_height == 0 {
                num_bigint::BigUint::from(0u8)
            } else {
                let previous = self
                    .block_record_by_height(start_height - 1)?
                    .ok_or_else(atho_rpc::error::RpcError::internal)?;
                num_bigint::BigUint::from_bytes_be(&previous.chainwork)
            };
            let end_work = num_bigint::BigUint::from_bytes_be(&end_record.chainwork);
            if end_work < before_window {
                return Err(atho_rpc::error::RpcError::internal());
            }
            let work_per_second = (end_work - before_window) / num_bigint::BigUint::from(elapsed);
            u64::try_from(work_per_second).unwrap_or(u64::MAX)
        };
        Ok(json!({
            "height": end_height,
            "window_block_count": window_block_count,
            "window_start_height": start_height,
            "window_end_height": end_height,
            "network_hashes_per_second": hashes_per_second,
        }))
    }

    fn command_getnetworkparams(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getnetworkparams", args)?;
        let network = self.network();
        let params = network_params(network);
        Ok(json!({
            "network": network.id(),
            "consensus_id": network.consensus_id(),
            "domain_tag": network.domain_tag(),
            "p2p_port": network.p2p_port(),
            "rpc_port": network.rpc_port(),
            "visible_prefix": network.visible_prefix().to_string(),
            "internal_hpk_prefix": network.internal_hpk_prefix(),
            "utxo_flag": network.utxo_flag(),
            "magic": hex::encode(params.magic),
            "protocol_version": params.protocol_version,
            "min_supported_protocol_version": params.min_supported_protocol_version,
            "dns_seeds": params.dns_seeds,
        }))
    }

    fn command_getgenesisinfo(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        self.expect_no_args("getgenesisinfo", args)?;
        let state = genesis::genesis_state(self.network());
        Ok(json!({
            "network": state.network.id(),
            "genesis_hash": hex::encode(state.block_hash),
            "coinbase_txid": hex::encode(state.coinbase_txid),
            "reward_address": state.reward_address,
            "message": if state.network == Network::Mainnet {
                Some(genesis::MAINNET_GENESIS_MESSAGE)
            } else {
                None
            },
            "message_output_index": if state.network == Network::Mainnet { Some(1u32) } else { None },
            "reward_address_typo_check": address_typo_check(&state.reward_address).ok(),
            "utxo_flag": state.utxo_flag,
            "timestamp": state.block.header.timestamp,
            "target": hex::encode(state.block.header.difficulty_target_or_bits),
            "nonce": state.block.header.nonce,
            "founders_hash_sha3_384": hex::encode(state.block.header.founders_hash_sha3_384),
            "founders_hash_sha3_512": hex::encode(state.block.header.founders_hash_sha3_512),
        }))
    }

    fn command_getrawtransaction(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let txid =
            parse_hash48(&self.parse_single_string_arg("getrawtransaction", args, "txid")?)?;
        if let Some(entry) = self.orchestrator.runtime.node.mempool_entry(&txid) {
            let fee_atoms = entry.fee_atoms;
            return Ok(json!({
                "source": "mempool",
                "fee_atoms": fee_atoms,
                "fee_atho": format_atoms_decimal(self.network(), fee_atoms),
                "transaction": render_transaction_value_with_fee(self.network(), 0, &entry.transaction, Some(entry.fee_atoms)),
            }));
        }
        let node = &self.orchestrator.runtime.node;
        if let Some(record) = node.transaction_record_by_txid(txid) {
            // Storage keeps the records of blocks a reorg disconnected. Only a
            // record whose block is on the active chain is "chain"; reporting
            // a stale one would show a double-spend that lost a reorg as
            // confirmed (FABLE-064).
            if !node.is_canonical_block(&record.block_hash) {
                return Err(atho_rpc::error::RpcError::invalid_request(
                    "transaction is not on the active chain: its block was reorganized out",
                ));
            }
            let fee_atoms = self.estimate_transaction_fee_atoms(&record.transaction);
            let mut response = json!({
                "source": "chain",
                "block_hash": hex::encode(record.block_hash),
                "height": record.height,
                "transaction": render_transaction_value_with_fee(
                    self.network(),
                    record.tx_index as usize,
                    &record.transaction,
                    fee_atoms,
                ),
            });
            if let Some(fee_atoms) = fee_atoms {
                response["fee_atoms"] = json!(fee_atoms);
                response["fee_atho"] = json!(format_atoms_decimal(self.network(), fee_atoms));
            }
            return Ok(response);
        }
        Err(atho_rpc::error::RpcError::invalid_request(
            "unknown transaction txid",
        ))
    }

    fn command_sendrawtransaction(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let raw_tx_hex = self.parse_single_string_arg("sendrawtransaction", args, "raw_tx_hex")?;
        self.broadcast_raw_transaction_hex_value(&raw_tx_hex)
    }

    pub(crate) fn submit_raw_block_hex_value(
        &mut self,
        raw_block_hex: &str,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let block = parse_raw_block_hex(raw_block_hex)?;
        self.submit_block_value(block)
    }

    pub(crate) fn submit_raw_header_hex_value(
        &mut self,
        raw_header_hex: &str,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let header = parse_raw_block_header_hex(raw_header_hex)?;
        self.submit_header_value(header)
    }

    fn submit_block_value(&mut self, block: Block) -> Result<Value, atho_rpc::error::RpcError> {
        let block_hash = block.header.block_hash();
        let status = self.node_status();
        if let Some(error) = Self::stale_mined_block_error(&block, &status) {
            let block_summary = dev::summarize_block(&block);
            let _ = dev::append_log(
                "athod",
                &format!("raw block rejected stale=true {block_summary}"),
            );
            return Err(error);
        }

        match self.orchestrator.runtime.node.submit_block(&block) {
            Ok(()) => {
                self.orchestrator
                    .sync
                    .prime(&self.orchestrator.runtime.node);
                self.refresh_runtime_views();
                let new_tip_hash = self.orchestrator.runtime.node.tip_hash();
                let new_height = self.orchestrator.runtime.node.height();
                let reward_atoms = block
                    .transactions
                    .first()
                    .and_then(|transaction| transaction.checked_output_value_atoms())
                    .unwrap_or(0);
                let _ = notifications::notify_block_mined(
                    self.network(),
                    block.header.height,
                    block_hash,
                    reward_atoms,
                );
                if dev::trace_logs_enabled() {
                    let block_summary = dev::summarize_block(&block);
                    let _ = dev::append_log(
                        "athod",
                        &format!(
                            "raw block submitted hash={} new_height={} {block_summary}",
                            hex::encode(block_hash),
                            new_height
                        ),
                    );
                }
                Ok(json!({
                    "accepted": true,
                    "block_hash": hex::encode(block_hash),
                    "height": block.header.height,
                    "previous_block_hash": hex::encode(block.header.previous_block_hash),
                    "transaction_count": block.transactions.len(),
                    "size_bytes": block.size_bytes(),
                    "weight_bytes": block.weight_bytes(),
                    "vsize_bytes": block.vsize_bytes(),
                    "chain_height": new_height,
                    "chain_tip_hash": hex::encode(new_tip_hash),
                }))
            }
            Err(error) => {
                let block_summary = dev::summarize_block(&block);
                let _ = dev::append_log(
                    "athod",
                    &format!("raw block rejected error={error} {block_summary}"),
                );
                Err(rpc_error_from_node(error))
            }
        }
    }

    fn submit_header_value(
        &mut self,
        header: BlockHeader,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let header_hash = header.block_hash();
        self.orchestrator
            .sync
            .accept_local_submitted_header(&self.orchestrator.runtime.node, &header)
            .map_err(sync_error_into_node)
            .map_err(rpc_error_from_node)?;
        self.refresh_runtime_views();
        let sync_state = self.orchestrator.sync.sync_state();
        let _ = dev::append_log(
            "athod",
            &format!(
                "raw header accepted hash={} height={} best_header_height={}",
                hex::encode(header_hash),
                header.height,
                sync_state.best_height
            ),
        );
        Ok(json!({
            "accepted": true,
            "header_hash": hex::encode(header_hash),
            "height": header.height,
            "previous_block_hash": hex::encode(header.previous_block_hash),
            "target": hex::encode(header.difficulty_target_or_bits),
            "best_header_height": sync_state.best_height,
            "headers_synced": sync_state.headers_synced,
            "note": "Header-level validation updates the local sync view. Full chain advancement still requires a valid block body submission.",
        }))
    }

    pub(crate) fn broadcast_raw_transaction_hex_value(
        &mut self,
        raw_tx_hex: &str,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let transaction = parse_raw_transaction_hex(raw_tx_hex)?;
        self.broadcast_transaction_value(transaction)
    }

    /// Performs the same admission validation as broadcast while leaving the
    /// node and mempool untouched. A policy/consensus rejection is a successful
    /// query with `allowed=false`; malformed encodings and an unsynced node are
    /// request-level errors.
    pub(crate) fn test_raw_transaction_acceptance_value(
        &self,
        raw_tx_hex: &str,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let transaction = parse_raw_transaction_hex(raw_tx_hex)?;
        let txid = transaction.txid();
        let wtxid = transaction.wtxid();
        let size_bytes = transaction.full_size_bytes();
        let vsize_bytes = transaction.vsize_bytes().max(1);
        let status = self.node_status();
        if let Some(reason) = Self::transaction_submission_sync_block_reason(&status) {
            return Err(atho_rpc::error::RpcError::node_not_ready(reason));
        }
        match self
            .orchestrator
            .runtime
            .node
            .test_transaction_acceptance(&transaction)
        {
            Ok(fee_atoms) => Ok(json!({
                "allowed": true,
                "txid": hex::encode(txid),
                "wtxid": hex::encode(wtxid),
                "fee_atoms": fee_atoms,
                "fee_atho": format_atoms_decimal(self.network(), fee_atoms),
                "size_bytes": size_bytes,
                "vsize_bytes": vsize_bytes,
                "feerate_atoms_per_vbyte": fee_atoms / vsize_bytes as u64,
                "observed_tip_height": self.orchestrator.runtime.node.height(),
                "observed_tip_hash": hex::encode(self.orchestrator.runtime.node.tip_hash()),
                "mempool_fingerprint": hex::encode(
                    self.orchestrator.runtime.node.mempool_fingerprint()
                ),
            })),
            Err(error) => {
                let rejection = rpc_error_from_node(error);
                Ok(json!({
                    "allowed": false,
                    "txid": hex::encode(txid),
                    "wtxid": hex::encode(wtxid),
                    "size_bytes": size_bytes,
                    "vsize_bytes": vsize_bytes,
                    "reject_code": rejection.code,
                    "reject_title": rejection.title,
                    "reject_message": rejection.message,
                    "reject_details": rejection.details,
                    "observed_tip_height": self.orchestrator.runtime.node.height(),
                    "observed_tip_hash": hex::encode(self.orchestrator.runtime.node.tip_hash()),
                    "mempool_fingerprint": hex::encode(
                        self.orchestrator.runtime.node.mempool_fingerprint()
                    ),
                }))
            }
        }
    }

    fn broadcast_transaction_value(
        &mut self,
        transaction: Transaction,
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let txid = transaction.txid();
        let wtxid = transaction.wtxid();
        let size_bytes = transaction.full_size_bytes();
        let vsize_bytes = transaction.vsize_bytes().max(1);
        let status = self.node_status();
        if let Some(reason) = Self::transaction_submission_sync_block_reason(&status) {
            let _ = dev::append_log(
                "athod",
                &format!(
                    "raw tx rejected before admission txid={} wtxid={} size={} error={reason}",
                    hex::encode(txid),
                    hex::encode(wtxid),
                    size_bytes
                ),
            );
            return Err(atho_rpc::error::RpcError::node_not_ready(reason));
        }

        match self
            .orchestrator
            .runtime
            .node
            .accept_relayed_transaction(transaction)
        {
            Ok(submitted) => {
                self.refresh_runtime_views();
                let entry = self
                    .orchestrator
                    .runtime
                    .node
                    .mempool_entry(&submitted)
                    .ok_or_else(atho_rpc::error::RpcError::internal)?;
                let fee_atoms = entry.fee_atoms;
                let feerate_atoms_per_vbyte = entry.feerate_atoms_per_vbyte();
                let relay_ready = self.p2p_transaction_relay_ready();
                let _ =
                    notifications::notify_sent_transaction(self.network(), submitted, fee_atoms);
                if dev::trace_logs_enabled() {
                    let _ = dev::append_log(
                        "athod",
                        &format!(
                            "raw tx submitted txid={} fee_atoms={} mempool={} relay_ready={}",
                            hex::encode(submitted),
                            fee_atoms,
                            self.orchestrator.runtime.node.mempool_len(),
                            relay_ready
                        ),
                    );
                }
                Ok(json!({
                    "accepted": true,
                    "txid": hex::encode(txid),
                    "wtxid": hex::encode(wtxid),
                    "fee_atoms": fee_atoms,
                    "fee_atho": format_atoms_decimal(self.network(), fee_atoms),
                    "size_bytes": size_bytes,
                    "vsize_bytes": vsize_bytes,
                    "feerate_atoms_per_vbyte": feerate_atoms_per_vbyte,
                    "mempool_count": self.orchestrator.runtime.node.mempool_len(),
                    "relay_ready": relay_ready,
                    "relay_status": if relay_ready { "ready" } else { "accepted_pending_sync" },
                }))
            }
            Err(err) => {
                let rpc_error = rpc_error_from_node(err);
                let _ = dev::append_log(
                    "athod",
                    &format!(
                        "raw tx rejected txid={} wtxid={} size={} error={rpc_error}",
                        hex::encode(txid),
                        hex::encode(wtxid),
                        size_bytes
                    ),
                );
                Err(rpc_error)
            }
        }
    }

    fn estimate_transaction_fee_atoms(&self, tx: &Transaction) -> Option<u64> {
        if tx.is_coinbase() {
            return Some(0);
        }
        if tx.inputs.len() > 64 {
            return None;
        }

        let mut input_total_atoms = 0u128;
        for input in &tx.inputs {
            let previous = self
                .orchestrator
                .runtime
                .node
                .transaction_record_by_txid(input.previous_txid)?;
            let output = previous
                .transaction
                .outputs
                .get(input.output_index as usize)?;
            input_total_atoms = input_total_atoms.checked_add(output.value_atoms as u128)?;
        }

        let output_total_atoms = tx.outputs.iter().fold(0u128, |acc, output| {
            acc.saturating_add(output.value_atoms as u128)
        });
        let fee_atoms = input_total_atoms.checked_sub(output_total_atoms)?;
        fee_atoms.try_into().ok()
    }

    fn render_block_value_with_fees(&self, block: &Block) -> Value {
        let transactions = block
            .transactions
            .iter()
            .enumerate()
            .map(|(index, tx)| {
                let fee_atoms = self.estimate_transaction_fee_atoms(tx);
                render_transaction_value_with_fee(block.header.network_id, index, tx, fee_atoms)
            })
            .collect::<Vec<_>>();
        render_block_value_with_transactions(block, transactions, Some(block.fees_total_atoms))
    }

    fn command_validate_athoaddress(
        &self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let address = self.parse_single_string_arg("validateathoaddress", args, "address")?;
        match decode_payment_address_auto(&address) {
            Ok(decoded) => {
                let payment_digest =
                    atho_core::address::payment_lock_identifier(&decoded.locking_script)
                        .map(hex::encode);
                Ok(json!({
                "is_valid": true,
                "address": address,
                "address_typo_check": address_typo_check(&address).ok(),
                "network": decoded.network.id(),
                "visible_prefix": address.chars().next().map(|c| c.to_string()),
                "authorization_profile": format!("{:?}", decoded.profile),
                "payment_digest": payment_digest,
                "locking_script": hex::encode(&decoded.locking_script),
                "matches_active_network": decoded.network == self.network(),
                }))
            }
            Err(err) => Ok(json!({
                "is_valid": false,
                "address": address,
                "error": err.to_string(),
                "active_network": self.network().id(),
            })),
        }
    }

    fn command_sha3_384(&self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        let input = self.parse_single_string_arg("sha3_384", args, "input")?;
        let (input_format, bytes) = if let Some(hex_input) = input.strip_prefix("0x") {
            (
                "hex",
                hex::decode(hex_input).map_err(|_| {
                    atho_rpc::error::RpcError::invalid_request(
                        "sha3_384 expected valid hex after 0x prefix",
                    )
                })?,
            )
        } else {
            ("utf8", input.as_bytes().to_vec())
        };
        Ok(json!({
            "input_format": input_format,
            "digest": hex::encode(sha3_384(&bytes)),
        }))
    }

    fn command_addnode(&mut self, args: &[String]) -> Result<Value, atho_rpc::error::RpcError> {
        if args.is_empty() || args.len() > 2 {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "addnode expects <address> [add|onetry]",
            ));
        }
        let address = args[0].clone();
        let mode = args.get(1).map(String::as_str).unwrap_or("add");
        if !matches!(mode, "add" | "onetry") {
            return Err(atho_rpc::error::RpcError::invalid_request(
                "addnode mode must be add or onetry",
            ));
        }
        let retained = mode == "add";
        if retained {
            self.orchestrator.sync.add_manual_peer(address.clone());
        }
        self.p2p_open_outbound(address.clone())
            .map_err(rpc_error_from_node)?;
        let connected = self.p2p_has_peer(&address);
        Ok(json!({
            "address": address,
            "mode": mode,
            "retained": retained,
            "connected": connected,
        }))
    }

    fn command_disconnectnode(
        &mut self,
        args: &[String],
    ) -> Result<Value, atho_rpc::error::RpcError> {
        let address = self.parse_single_string_arg("disconnectnode", args, "address")?;
        let disconnected = self
            .p2p_disconnect_peer(&address, String::from("operator disconnect"))
            .is_some();
        Ok(json!({
            "address": address,
            "disconnected": disconnected,
        }))
    }

    fn expect_no_args(
        &self,
        command: &str,
        args: &[String],
    ) -> Result<(), atho_rpc::error::RpcError> {
        if args.is_empty() {
            Ok(())
        } else {
            Err(atho_rpc::error::RpcError::invalid_request(format!(
                "{command} does not accept arguments"
            )))
        }
    }

    fn parse_single_string_arg(
        &self,
        command: &str,
        args: &[String],
        label: &str,
    ) -> Result<String, atho_rpc::error::RpcError> {
        if args.len() != 1 {
            return Err(atho_rpc::error::RpcError::invalid_request(format!(
                "{command} expects exactly one {label} argument"
            )));
        }
        Ok(args[0].clone())
    }

    fn parse_single_u64_arg(
        &self,
        command: &str,
        args: &[String],
        label: &str,
    ) -> Result<u64, atho_rpc::error::RpcError> {
        let value = self.parse_single_string_arg(command, args, label)?;
        value.parse::<u64>().map_err(|_| {
            atho_rpc::error::RpcError::invalid_request(format!(
                "{command} expected {label} as unsigned integer"
            ))
        })
    }

    fn parse_optional_bool_arg(
        &self,
        value: Option<&String>,
        default: bool,
    ) -> Result<bool, atho_rpc::error::RpcError> {
        let Some(value) = value else {
            return Ok(default);
        };
        match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "verbose" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(atho_rpc::error::RpcError::invalid_request(
                "expected bool value",
            )),
        }
    }

    fn parse_single_block_arg(
        &self,
        command: &str,
        args: &[String],
    ) -> Result<Block, atho_rpc::error::RpcError> {
        let value = self.parse_single_string_arg(command, args, "hash|height")?;
        if let Ok(height) = value.parse::<u64>() {
            return self.canonical_block_by_height(height)?.ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request(format!("unknown block height {height}"))
            });
        }
        let hash = parse_hash48(&value)?;
        self.orchestrator
            .runtime
            .node
            .block_by_hash(hash)
            .ok_or_else(|| {
                atho_rpc::error::RpcError::invalid_request(format!("unknown block hash {value}"))
            })
    }

    fn canonical_block_by_height(
        &self,
        height: u64,
    ) -> Result<Option<Block>, atho_rpc::error::RpcError> {
        Ok(self.orchestrator.runtime.node.block_by_height(height))
    }

    fn block_record_by_height(
        &self,
        height: u64,
    ) -> Result<Option<atho_storage::db::BlockArchiveRecord>, atho_rpc::error::RpcError> {
        Ok(self
            .orchestrator
            .runtime
            .node
            .block_record_by_height(height))
    }
}

impl NodeService {
    fn seed_peer_graph(&mut self) {
        let network = self.network();
        let public_source = !matches!(network, Network::Regnet);
        let bootstrap_addresses = configured_bootstrap_peers(network)
            .into_iter()
            .filter_map(|peer| parse_remote_addr(&peer, network.p2p_port()))
            .collect::<Vec<_>>();
        for address in &bootstrap_addresses {
            self.orchestrator
                .sync
                .add_manual_peer(format_remote_addr(address));
        }
        if !bootstrap_addresses.is_empty() {
            match self
                .orchestrator
                .sync
                .seed_peer_addresses(&bootstrap_addresses)
            {
                Ok(accepted) if !accepted.is_empty() && public_source => {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "seeded {} configured bootstrap peer address(es) into discovery graph",
                            accepted.len()
                        ),
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "bootstrap peer seed failed network={} error={err}",
                            network.id()
                        ),
                    );
                }
            }
        }

        let peer_addresses = match self.orchestrator.runtime.node.peer_addresses() {
            Ok(peer_addresses) => peer_addresses,
            Err(err) => {
                let _ = dev::append_log(
                    "p2p",
                    &format!("peer seed load failed network={} error={err}", network.id()),
                );
                return;
            }
        };
        let accepted = match self.orchestrator.sync.seed_peer_addresses(&peer_addresses) {
            Ok(accepted) => accepted,
            Err(err) => {
                let _ = dev::append_log(
                    "p2p",
                    &format!("peer seed failed network={} error={err}", network.id()),
                );
                return;
            }
        };
        if !accepted.is_empty() && public_source {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "seeded {} persisted peer address(es) into discovery graph",
                    accepted.len()
                ),
            );
        }
    }
}

fn render_block_template_value(template: &BlockTemplate) -> Value {
    json!({
        "network": template.network.id(),
        "height": template.height,
        "previous_block_hash": hex::encode(template.previous_block_hash),
        "target": hex::encode(template.target),
        "active_block_limit_vbytes": template.active_block_limit_vbytes,
        "transaction_count": template.transaction_count,
        "fees_atoms": template.fees_atoms,
        "header_bytes_without_nonce": hex::encode(template.header_bytes_without_nonce()),
        "nonce_offset_bytes": template.nonce_offset_bytes(),
        "block": render_block_value(&template.block),
    })
}

fn render_chainwork_hex(bytes: &[u8]) -> String {
    let rendered = hex::encode(bytes);
    let trimmed = rendered.trim_start_matches('0');
    if trimmed.is_empty() {
        String::from("0")
    } else {
        trimmed.to_string()
    }
}

fn render_reorg_event_value(event: &atho_storage::reorg::ReorgEvent, current_height: u64) -> Value {
    let mut outcome_counts = BTreeMap::<&'static str, u64>::new();
    let transactions = event
        .transactions
        .iter()
        .map(|record| {
            let outcome = reorg_outcome_label(record.outcome);
            *outcome_counts.entry(outcome).or_default() += 1;
            json!({
                "txid": hex::encode(record.txid),
                "original_height": record.original_height,
                "outcome": outcome,
                "replacement_txid": record.replacement.as_ref().map(|replacement| hex::encode(replacement.txid)),
                "reason": record.reason,
                "input_count": record.inputs.len(),
                "output_count": record.outputs.len(),
                "details_truncated": record.details_truncated,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "sequence": event.sequence,
        "observed_at_unix": event.observed_at_unix,
        "network": event.network.id(),
        "depth": event.depth,
        "fork_height": event.fork_height,
        "old_tip": {
            "height": event.old_tip.height,
            "hash": hex::encode(event.old_tip.block_hash),
            "chainwork": render_chainwork_hex(&event.old_tip.chainwork),
        },
        "new_tip": {
            "height": event.new_tip.height,
            "hash": hex::encode(event.new_tip.block_hash),
            "chainwork": render_chainwork_hex(&event.new_tip.chainwork),
        },
        "disconnected_blocks": event.disconnected_blocks.iter().map(|block| json!({
            "height": block.height,
            "hash": hex::encode(block.block_hash),
        })).collect::<Vec<_>>(),
        "connected_blocks": event.connected_blocks.iter().map(|block| json!({
            "height": block.height,
            "hash": hex::encode(block.block_hash),
        })).collect::<Vec<_>>(),
        "block_records_truncated": event.block_records_truncated,
        "total_disconnected_transactions": event.total_disconnected_transactions,
        "recorded_transaction_count": event.transactions.len(),
        "transaction_records_truncated": event.transaction_records_truncated,
        "outcome_counts": outcome_counts,
        "transactions": transactions,
        "settlement_paused": event.settlement_paused_at(current_height),
        "settlement_pause_until_height": event.settlement_pause_until_height,
        "settlement_review_required": event.settlement_review_required(),
        "settlement_reviewed_at_unix": event.settlement_reviewed_at_unix,
        "settlement_confirmations_remaining": event.settlement_confirmations_remaining(current_height),
    })
}

fn render_pending_reorg_guard_value(
    guard: &atho_storage::reorg::PendingReorgGuard,
    current_height: u64,
) -> Value {
    json!({
        "sequence": guard.sequence,
        "observed_at_unix": guard.observed_at_unix,
        "network": guard.network.id(),
        "depth": guard.depth,
        "fork_height": guard.fork_height,
        "old_tip": {
            "height": guard.old_tip.height,
            "hash": hex::encode(guard.old_tip.block_hash),
            "chainwork": render_chainwork_hex(&guard.old_tip.chainwork),
        },
        "candidate_tip": {
            "height": guard.candidate_tip.height,
            "hash": hex::encode(guard.candidate_tip.block_hash),
        },
        "journal_complete": false,
        "settlement_paused": guard.settlement_paused_at(current_height),
        "pause_until_height": guard.pause_until_height,
        "operator_review_required": guard.reviewed_at_unix.is_none(),
        "reviewed_at_unix": guard.reviewed_at_unix,
        "confirmations_remaining": guard.confirmations_remaining(current_height),
    })
}

fn replay_chain_events_from_tip(
    node: &crate::node::Node,
    known_tip: [u8; 48],
    events: &[&atho_storage::chain_events::ChainEvent],
    has_more: bool,
) -> Option<(u64, [u8; 48])> {
    use atho_storage::chain_events::ChainEventKind;

    // A correct consumer tip is often no longer canonical after a reorg. Its
    // height can still be recovered from the first matching disconnect event
    // even when an ephemeral or pruned node no longer retains that block.
    let mut height = node.known_block_height(&known_tip);
    let mut tip_hash = known_tip;
    for event in events {
        match event.kind {
            ChainEventKind::BlockConnected => {
                let event_height = event.block_height?;
                let current_height = height.or_else(|| {
                    (event.previous_block_hash == tip_hash)
                        .then(|| event_height.checked_sub(1))
                        .flatten()
                })?;
                if event_height != current_height.saturating_add(1)
                    || event.previous_block_hash != tip_hash
                {
                    return None;
                }
                height = Some(event_height);
                tip_hash = event.block_hash;
            }
            ChainEventKind::BlockDisconnected => {
                let event_height = event.block_height?;
                let current_height =
                    height.or_else(|| (event.block_hash == tip_hash).then_some(event_height))?;
                if current_height == 0
                    || event_height != current_height
                    || event.block_hash != tip_hash
                {
                    return None;
                }
                height = Some(current_height.saturating_sub(1));
                tip_hash = event.previous_block_hash;
            }
            ChainEventKind::MempoolReset
            | ChainEventKind::MempoolTransactionAdded
            | ChainEventKind::MempoolTransactionRemoved => {}
        }
    }
    let height = height.or_else(|| (tip_hash == node.tip_hash()).then_some(node.height()))?;
    if !has_more && (height != node.height() || tip_hash != node.tip_hash()) {
        return None;
    }
    Some((height, tip_hash))
}

fn render_evidence_outpoint(outpoint: &EvidenceOutpoint) -> Value {
    json!({
        "txid": hex::encode(outpoint.txid),
        "output_index": outpoint.output_index,
    })
}

fn render_chain_event_value(event: &atho_storage::chain_events::ChainEvent) -> Value {
    use atho_storage::chain_events::ChainEventKind;
    let kind = match event.kind {
        ChainEventKind::BlockConnected => "block_connected",
        ChainEventKind::BlockDisconnected => "block_disconnected",
        ChainEventKind::MempoolReset => "mempool_reset",
        ChainEventKind::MempoolTransactionAdded => "mempool_transaction_added",
        ChainEventKind::MempoolTransactionRemoved => "mempool_transaction_removed",
    };
    json!({
        "sequence": event.sequence,
        "observed_at_unix": event.observed_at_unix,
        "network": event.network.id(),
        "kind": kind,
        "block_height": event.block_height,
        "block_hash": (event.block_hash != [0; 48]).then(|| hex::encode(event.block_hash)),
        "previous_block_hash": (event.previous_block_hash != [0; 48])
            .then(|| hex::encode(event.previous_block_hash)),
        "txid": (event.txid != [0; 48]).then(|| hex::encode(event.txid)),
        "reason": event.reason,
        "related_txid": (event.related_txid != [0; 48]).then(|| hex::encode(event.related_txid)),
    })
}

fn reorg_outcome_label(outcome: atho_storage::reorg::ReorgTransactionOutcome) -> &'static str {
    use atho_storage::reorg::ReorgTransactionOutcome;
    match outcome {
        ReorgTransactionOutcome::ConfirmedOnWinningBranch => "confirmed_on_winning_branch",
        ReorgTransactionOutcome::RestoredToMempool => "restored_to_mempool",
        ReorgTransactionOutcome::Conflicted => "conflicted",
        ReorgTransactionOutcome::Inactive => "inactive",
        ReorgTransactionOutcome::RemovedCoinbase => "removed_coinbase",
    }
}

fn render_block_value(block: &Block) -> Value {
    let transactions = block
        .transactions
        .iter()
        .enumerate()
        .map(|(index, tx)| {
            render_transaction_value_with_fee(block.header.network_id, index, tx, None)
        })
        .collect::<Vec<_>>();
    render_block_value_with_transactions(block, transactions, None)
}

fn render_block_value_with_transactions(
    block: &Block,
    transactions: Vec<Value>,
    total_fee_atoms: Option<u64>,
) -> Value {
    let total_fee_atoms = total_fee_atoms.unwrap_or_default();
    json!({
        "hash": hex::encode(block.header.block_hash()),
        "header": render_block_header_value(&block.header),
        "transaction_count": block.transactions.len(),
        "size_bytes": block.size_bytes(),
        "weight_bytes": block.weight_bytes(),
        "vsize_bytes": block.vsize_bytes(),
        "coinbase_txid": block.transactions.first().map(|tx| hex::encode(tx.txid())).unwrap_or_default(),
        "fees_total_atoms": total_fee_atoms,
        "fees_total_atho": format_atoms_decimal(block.header.network_id, total_fee_atoms),
        "transactions": transactions,
    })
}

fn render_block_header_value(header: &BlockHeader) -> Value {
    json!({
        "hash": hex::encode(header.block_hash()),
        "version": header.version,
        "network": header.network_id.id(),
        "height": header.height,
        "previous_block_hash": hex::encode(header.previous_block_hash),
        "merkle_root": hex::encode(header.merkle_root),
        "witness_root": hex::encode(header.witness_root),
        "timestamp": header.timestamp,
        "difficulty_target": hex::encode(header.difficulty_target_or_bits),
        "nonce": header.nonce,
    })
}

fn render_transaction_value(network: Network, index: usize, tx: &Transaction) -> Value {
    json!({
        "index": index,
        "txid": hex::encode(tx.txid()),
        "wtxid": hex::encode(tx.wtxid()),
        "version": tx.version,
        "is_coinbase": tx.is_coinbase(),
        "lock_time": tx.lock_time,
        "size_bytes": tx.full_size_bytes(),
        "weight_bytes": tx.weight_bytes(),
        "vsize_bytes": tx.vsize_bytes(),
        "has_witness": !tx.witness.is_empty(),
        "inputs": tx.inputs.iter().map(render_transaction_input_value).collect::<Vec<_>>(),
        "outputs": tx
            .outputs
            .iter()
            .enumerate()
            .map(|(output_index, output)| {
                render_transaction_output_value(network, output_index, output)
            })
            .collect::<Vec<_>>(),
    })
}

fn render_transaction_value_with_fee(
    network: Network,
    index: usize,
    tx: &Transaction,
    fee_atoms: Option<u64>,
) -> Value {
    let mut rendered = render_transaction_value(network, index, tx);
    if let Value::Object(ref mut object) = rendered {
        if let Some(fee_atoms) = fee_atoms {
            object.insert(String::from("fee_atoms"), json!(fee_atoms));
            object.insert(
                String::from("fee_atho"),
                json!(format_atoms_decimal(network, fee_atoms)),
            );
        }
    }
    rendered
}

fn render_transaction_input_value(input: &TxInput) -> Value {
    json!({
        "previous_txid": hex::encode(input.previous_txid),
        "output_index": input.output_index,
        "unlocking_script_bytes": input.unlocking_script.len(),
        "unlocking_script_hex": hex::encode(&input.unlocking_script),
    })
}

fn render_transaction_output_value(
    network: Network,
    output_index: usize,
    output: &TxOutput,
) -> Value {
    let address_typo_check = script_address_typo_check(network, &output.locking_script);
    json!({
        "index": output_index,
        "value_atoms": output.value_atoms,
        "value_atho": format_atoms_decimal(network, output.value_atoms),
        "locking_script_bytes": output.locking_script.len(),
        "locking_script_hex": hex::encode(&output.locking_script),
        "address_hint": script_address_hint(network, &output.locking_script),
        "address_typo_check": address_typo_check,
    })
}

fn script_address_hint(network: Network, locking_script: &[u8]) -> Option<String> {
    if let Some(digest) = atho_core::address::payment_digest_from_locking_script(locking_script) {
        return Some(encode_base56_address(network, &digest));
    }
    slh_commitment_from_locking_script(locking_script)
        .map(|commitment| encode_slh_address(network, &commitment))
}

fn script_address_typo_check(network: Network, locking_script: &[u8]) -> Option<String> {
    let address = script_address_hint(network, locking_script)?;
    address_typo_check(&address).ok()
}

fn format_atoms_decimal(network: Network, atoms: u64) -> String {
    let scale = atho_core::constants::atoms_per_atho_for_network(network);
    let decimals = atho_core::constants::decimals_for_network(network);
    let whole = atoms / scale;
    let fractional = atoms % scale;
    format!("{whole}.{fractional:0decimals$}")
}

fn format_scaled_decimal(value: u64, scale_digits: usize) -> String {
    if scale_digits == 0 {
        return value.to_string();
    }
    let divisor = 10u64.saturating_pow(scale_digits as u32).max(1);
    let whole = value / divisor;
    let fractional = value % divisor;
    format!("{whole}.{fractional:0scale_digits$}")
}

fn render_utxo_value(spend_height: u64, entry: &UtxoEntry) -> Value {
    let confirmations = entry.confirmation_count(spend_height);
    let required_confirmations = entry.required_confirmations();
    json!({
        "txid": hex::encode(entry.txid),
        "vout": entry.output_index,
        "value_atoms": entry.value_atoms,
        "value_atho": format_atoms_decimal(entry.network, entry.value_atoms),
        "confirmations": confirmations,
        "coinbase": entry.is_coinbase,
        "required_confirmations": required_confirmations,
        "remaining_confirmations": required_confirmations.saturating_sub(confirmations),
        "spendable": entry.is_spendable_at(spend_height),
        "locking_script_hex": hex::encode(&entry.locking_script),
        "address_hint": script_address_hint(entry.network, &entry.locking_script),
        "address_typo_check": script_address_typo_check(entry.network, &entry.locking_script),
        "created_height": entry.created_height,
    })
}

#[derive(Debug, Clone, Copy)]
struct UtxoSetStats {
    txouts: usize,
    bogosize: usize,
    total_amount_atoms: u64,
    hash: [u8; 48],
}

fn utxo_set_stats<'a, I>(entries: I) -> UtxoSetStats
where
    I: IntoIterator<Item = &'a UtxoEntry>,
{
    let mut txouts = 0usize;
    let mut bogosize = 0usize;
    let mut total_amount_atoms = 0u64;
    let mut bytes = Vec::new();
    for entry in entries {
        txouts = txouts.saturating_add(1);
        bogosize = bogosize.saturating_add(48usize + 4 + 8 + entry.locking_script.len());
        total_amount_atoms = total_amount_atoms.saturating_add(entry.value_atoms);
        bytes.extend_from_slice(&entry.txid);
        bytes.extend_from_slice(&entry.output_index.to_le_bytes());
        bytes.extend_from_slice(&entry.value_atoms.to_le_bytes());
        bytes.extend_from_slice(&(entry.locking_script.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&entry.locking_script);
        bytes.extend_from_slice(&entry.created_height.to_le_bytes());
        bytes.push(u8::from(entry.is_coinbase));
        bytes.push(entry.network.consensus_id());
    }
    UtxoSetStats {
        txouts,
        bogosize,
        total_amount_atoms,
        hash: sha3_384(&bytes),
    }
}

fn render_mempool_entry_value(
    network: Network,
    entry: &MempoolEntry,
    depends: &[String],
    descendants: &[String],
) -> Value {
    json!({
        "txid": hex::encode(entry.txid()),
        "wtxid": hex::encode(entry.wtxid()),
        "fee_atoms": entry.fee_atoms,
        "fee_atho": format_atoms_decimal(network, entry.fee_atoms),
        "base_size_bytes": entry.base_size_bytes(),
        "size_bytes": entry.raw_size_bytes(),
        "vsize_bytes": entry.vsize_bytes(),
        "feerate_atoms_per_vbyte": entry.feerate_atoms_per_vbyte(),
        "received_at_unix": entry.received_at_unix(),
        "depends": depends,
        "ancestor_count": depends.len(),
        "descendant_count": descendants.len(),
        "descendants": descendants,
    })
}

fn mempool_status_label(transaction_count: usize, mempool_vsize_bytes: u64) -> &'static str {
    if transaction_count == 0 {
        "Empty"
    } else if transaction_count >= 100 || mempool_vsize_bytes >= 250_000 {
        "Busy"
    } else {
        "Normal"
    }
}

fn render_mempool_relation_value(
    network: Network,
    node: &crate::node::Node,
    txids: &[[u8; 48]],
    verbose: bool,
) -> Value {
    if !verbose {
        return Value::Array(
            txids
                .iter()
                .map(|txid| Value::String(hex::encode(txid)))
                .collect(),
        );
    }
    let map = txids
        .iter()
        .filter_map(|txid| {
            node.mempool_entry(txid).map(|entry| {
                let depends = node
                    .mempool_dependency_txids(&entry.txid())
                    .unwrap_or_default()
                    .into_iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>();
                let descendants = node
                    .mempool_descendant_txids(&entry.txid())
                    .unwrap_or_default()
                    .into_iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>();
                (
                    hex::encode(txid),
                    render_mempool_entry_value(network, &entry, &depends, &descendants),
                )
            })
        })
        .collect::<serde_json::Map<String, Value>>();
    Value::Object(map)
}

fn verifychain_corrupt_data_error() -> atho_rpc::error::RpcError {
    rpc_error_from_node(NodeError::Storage(StorageError::CorruptData))
}

fn verifychain_incomplete_history_error() -> atho_rpc::error::RpcError {
    rpc_error_from_node(NodeError::Storage(StorageError::IncompleteBlockHistory))
}

impl Drop for NodeService {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use crate::mempool::MempoolEntry;
    use crate::test_support::acquire_global_test_lock;
    use atho_core::address::encode_base56_address;
    use atho_core::consensus::rules;
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::constants::ADDRESS_DIGEST_BYTES;
    use atho_core::genesis;
    use atho_core::network::Network;
    use atho_core::transaction::Transaction;
    use atho_p2p::config::MIN_SUPPORTED_PROTOCOL_VERSION;
    use atho_p2p::protocol::{Hash48, MessagePayload, VersionMessage, LOCAL_NODE_SERVICES};
    use atho_rpc::request::RpcRequest;
    use atho_rpc::response::{RpcResponse, WalletActivityKind};
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use std::ffi::OsString;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn public_inbound_proof_excludes_local_and_shared_address_ranges() {
        for address in [
            "127.0.0.1",
            "192.168.1.4",
            "100.64.2.3",
            "198.18.0.1",
            "::1",
            "fc00::1",
        ] {
            assert!(
                !is_public_inbound_ip(address.parse().expect("ip")),
                "{address}"
            );
        }
        assert!(is_public_inbound_ip("8.8.8.8".parse().expect("public ip")));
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

    fn temp_data_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "atho-service-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn test_version_message(network: Network, best_height: u64) -> NetworkMessage {
        NetworkMessage::new(
            network,
            MessagePayload::Version(VersionMessage {
                protocol_version: rules::PROTOCOL_VERSION,
                min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                services: LOCAL_NODE_SERVICES,
                timestamp_unix: unix_timestamp() as i64,
                network,
                user_agent: atho_core::version::user_agent("Atho-Test"),
                best_height,
                ruleset_version: rules::RULESET_VERSION_V1,
                relay: true,
                genesis_hash: Hash48::from(genesis::genesis_hash(network)),
                tip_hash: Hash48::ZERO,
                chainwork: Hash48::ZERO,
            }),
        )
    }

    #[test]
    fn network_privacy_status_reports_public_node_identity_only() {
        let root = temp_data_dir("network-privacy-status");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let service = NodeService::new(NodeConfig::new(Network::Regnet));

        let status = service.network_privacy_status();

        assert_eq!(status.status, "active");
        assert!(status.transport_encryption_required);
        assert!(status.node_identity_auth_enabled);
        assert!(!status.node_id_hex.is_empty());
        assert!(!status.node_public_key_hex.is_empty());
        assert!(status.node_identity_path.ends_with("node-identity.json"));
        assert!(!status.private_identity_exportable);
        assert_eq!(status.warning, None);
        assert!(std::path::Path::new(&status.node_identity_path).is_file());
    }

    #[test]
    fn node_status_reports_complete_current_network_storage() {
        let root = temp_data_dir("complete-network-storage");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let service = NodeService::new(NodeConfig::new(Network::Regnet));

        let initial_size = service.node_status().blockchain_size_bytes;
        let index_dir = database_dir(Network::Regnet).join("indexes");
        fs::create_dir_all(&index_dir).expect("index directory");
        fs::write(index_dir.join("test-index.bin"), vec![7_u8; 4_096]).expect("index fixture");

        let updated_size = service.node_status().blockchain_size_bytes;
        assert_eq!(updated_size, network_storage_size_bytes(Network::Regnet));
        assert!(updated_size >= initial_size + 4_096);
    }

    #[test]
    fn router_mapping_status_does_not_claim_verified_inbound_reachability() {
        let root = temp_data_dir("router-mapping-unverified");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut config = NodeConfig::new(Network::Regnet);
        config.peers.auto_port_mapping = true;
        let mut service = NodeService::new(config);
        service.set_p2p_listen_address(String::from("0.0.0.0:9200"));
        service.set_port_mapping_result("mapped", Some(String::from("8.8.8.8:39200")));

        let status = service.network_privacy_status().inbound_connectivity;
        assert!(status.auto_port_mapping);
        assert_eq!(status.listen_address, "0.0.0.0:9200");
        assert_eq!(status.mapping_state, "mapped");
        assert_eq!(
            status.mapped_external_address.as_deref(),
            Some("8.8.8.8:39200")
        );
        assert!(!status.observed_public_inbound);
    }

    #[test]
    fn public_network_privacy_status_ignores_plaintext_override() {
        let root = temp_data_dir("network-privacy-status-public");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _transport =
            EnvVarGuard::set_value(atho_p2p::config::ATHO_P2P_TRANSPORT_ENCRYPTION_ENV, "off");
        let service = NodeService::new(NodeConfig::new(Network::Testnet));

        let status = service.network_privacy_status();

        assert_eq!(status.status, "active");
        assert!(status.transport_encryption_required);
        assert!(status.node_identity_auth_enabled);
        assert!(status.encrypted_feature_negotiation);
    }

    fn synthetic_block_record(height: u64, timestamp: u64) -> BlockArchiveRecord {
        BlockArchiveRecord {
            height,
            block_hash: [height as u8; 48],
            previous_block_hash: [height.saturating_sub(1) as u8; 48],
            network: Network::Mainnet,
            version: 1,
            merkle_root: [0; 48],
            witness_root: [0; 48],
            timestamp,
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
            nonce: height,
            file_number: 0,
            record_offset: 0,
            payload_length: 0,
            raw_block_size: 0,
            weight_bytes: 0,
            vsize_bytes: 0,
            tx_count: 1,
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
            compact_filter: Vec::new(),
            compact_filter_hash: [0; 48],
            compact_filter_header: [0; 48],
            compact_filter_element_count: 0,
            chainwork: Vec::new(),
            fully_validated: true,
            main_chain: true,
            pruned: false,
            persisted_unix: timestamp,
        }
    }

    fn sign_seed_spend_with_output_lock(
        network: Network,
        seed_txid: [u8; 48],
        seed_value: u64,
        seed_script: Vec<u8>,
        output_locking_script: Vec<u8>,
    ) -> Transaction {
        let output_locking_script =
            if let Ok(digest) = <[u8; 32]>::try_from(output_locking_script.as_slice()) {
                atho_core::address::falcon_locking_script(&digest).to_vec()
            } else {
                output_locking_script
            };
        let mut seed = Vec::with_capacity(network.id().len() + seed_txid.len());
        seed.extend_from_slice(network.id().as_bytes());
        seed.extend_from_slice(&seed_txid);
        let keypair = atho_crypto::falcon::generate_from_seed(&seed).expect("seed keypair");
        let mut output_atoms = seed_value.saturating_sub(1);

        for _ in 0..4 {
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: seed_txid,
                    output_index: 0,
                    unlocking_script: seed_script.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: output_atoms,
                    locking_script: output_locking_script.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            let digest = atho_core::consensus::signatures::transaction_signing_digest(network, &tx);
            let signature = atho_crypto::falcon::sign(
                atho_core::consensus::signatures::AthoSignatureDomain::Transaction,
                &keypair.secret_key,
                &digest,
            )
            .expect("signature");
            let sig_bytes = signature.0.clone();
            tx.witness = atho_core::transaction::TxWitness {
                signature: sig_bytes.clone(),
                pubkey: keypair.public_key.0.clone(),
                input_refs: vec![atho_core::transaction::WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: crate::validation::derive_sig_ref_short(
                        &tx.txid(),
                        &sig_bytes,
                        0,
                    ),
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes();
            let fee_atoms = minimum_required_fee_atoms(network, &tx);
            if seed_value.saturating_sub(fee_atoms) == output_atoms {
                let txid = tx.txid();
                let witness_root = tx.witness_commitment_hash();
                tx.witness = atho_core::transaction::TxWitness {
                    signature: sig_bytes.clone(),
                    pubkey: keypair.public_key.0.clone(),
                    input_refs: vec![atho_core::transaction::WitnessInputRef {
                        input_index: 0,
                        sig_ref_short: crate::validation::derive_sig_ref_short(
                            &txid, &sig_bytes, 0,
                        ),
                        witness_commit_ref: crate::validation::derive_witness_commit_ref(
                            &txid,
                            &witness_root,
                            0,
                        ),
                    }],
                    additional_signers: vec![],
                }
                .canonical_bytes();
                return tx;
            }
            output_atoms = seed_value.saturating_sub(fee_atoms);
        }

        panic!("failed to stabilize legacy-lock test spend fee");
    }

    #[test]
    fn chain_stats_hashrate_uses_completed_block_intervals() {
        let records = vec![
            synthetic_block_record(0, 1_000),
            synthetic_block_record(1, 1_010),
            synthetic_block_record(2, 1_020),
        ];
        let mined_blocks = records[1..]
            .iter()
            .map(|record| Block {
                header: record.header(),
                transactions: Vec::new(),
                witnesses: Default::default(),
                fees_total_atoms: 0,
                fees_miner_atoms: 0,
            })
            .collect::<Vec<_>>();
        let expected =
            pow::accumulated_chain_work(&mined_blocks) / num_bigint::BigUint::from(20u64);

        assert_eq!(
            estimated_hashrate_from_records(&records, 2),
            u64::try_from(expected).unwrap_or(u64::MAX)
        );
        assert_eq!(average_block_time_from_records(&records, 2), 10_000);
    }

    #[test]
    fn emission_reporting_helpers_handle_u64_max_height_exactly() {
        let maturity = consensus_params_for_network(Network::Regnet).coinbase_maturity_blocks;

        assert_eq!(next_reward_reference_height(0), 1);
        assert_eq!(next_reward_reference_height(u64::MAX), u64::MAX);

        assert_eq!(total_block_count_at_tip(0), 1);
        assert_eq!(total_block_count_at_tip(99), 100);
        assert_eq!(total_block_count_at_tip(u64::MAX), u128::from(u64::MAX) + 1);

        assert_eq!(
            circulating_supply_at_tip(Network::Regnet, maturity - 2, maturity),
            0
        );
        assert_eq!(
            circulating_supply_at_tip(Network::Regnet, maturity - 1, maturity),
            subsidy::cumulative_issued_through_height_for_network(Network::Regnet, 0)
        );
        let expected_mature_height = u64::MAX - (maturity - 1);
        assert_eq!(
            circulating_supply_at_tip(Network::Regnet, u64::MAX, maturity),
            subsidy::cumulative_issued_through_height_for_network(
                Network::Regnet,
                expected_mature_height
            )
        );
    }

    #[test]
    fn explorer_snapshot_restores_cached_index_and_stats_on_restart() {
        let root = temp_data_dir("explorer-snapshot-restore");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        let miner = Miner::new(1);
        service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine cached block");
        });

        let snapshot_path = explorer_api_snapshot_path(Network::Regnet);
        assert_eq!(
            snapshot_path.file_name().and_then(|name| name.to_str()),
            Some("explorer-api-snapshot-v1.bin")
        );
        assert!(snapshot_path.exists(), "snapshot should be persisted");
        let snapshot: ExplorerApiSnapshot = bincode::deserialize(
            &fs::read(&snapshot_path).expect("read versioned explorer snapshot"),
        )
        .expect("decode versioned explorer snapshot");
        assert_eq!(snapshot.version, 1);
        let expected_height = service.node_ref().height();
        let expected_tip_hash = service.node_ref().tip_hash();
        let expected_total_transactions = service.chain_stats().total_transactions;

        drop(service);

        let mut restored = NodeService::new(NodeConfig::new(Network::Regnet));
        restored.start();
        assert!(restored.explorer_index_ready());
        assert_eq!(restored.explorer_index_source(), "snapshot");
        assert_eq!(restored.explorer_index().tip_height(), expected_height);
        assert_eq!(restored.explorer_index().tip_hash(), expected_tip_hash);
        assert_eq!(restored.chain_stats().tip_hash, expected_tip_hash);
        assert_eq!(
            restored.chain_stats().total_transactions,
            expected_total_transactions
        );
        assert!(restored.explorer_snapshot_persisted_unix().is_some());
    }

    #[test]
    fn stale_explorer_checkpoint_replays_canonical_tip_on_restart() {
        let root = temp_data_dir("explorer-snapshot-replay");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        let miner = Miner::new(1);
        service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine checkpoint block");
        });
        let snapshot_path = explorer_api_snapshot_path(Network::Regnet);
        let checkpoint: ExplorerApiSnapshot =
            bincode::deserialize(&fs::read(&snapshot_path).expect("checkpoint bytes"))
                .expect("decode checkpoint");
        service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine after checkpoint");
        });
        let expected_height = service.node_ref().height();
        let expected_hash = service.node_ref().tip_hash();
        let expected_count = service.chain_stats().total_transactions;
        assert_eq!(checkpoint.indexed_height + 1, expected_height);
        let still_old: ExplorerApiSnapshot =
            bincode::deserialize(&fs::read(&snapshot_path).expect("checkpoint bytes"))
                .expect("decode checkpoint");
        assert_eq!(still_old.indexed_height, checkpoint.indexed_height);
        drop(service);

        let mut restored = NodeService::new(NodeConfig::new(Network::Regnet));
        restored.start();
        assert!(restored.explorer_index_ready());
        assert_eq!(restored.explorer_index().tip_height(), expected_height);
        assert_eq!(restored.explorer_index().tip_hash(), expected_hash);
        assert_eq!(restored.chain_stats().total_transactions, expected_count);
    }

    #[test]
    fn invalid_explorer_snapshot_is_ignored_and_live_views_rebuild() {
        let root = temp_data_dir("explorer-snapshot-invalid");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        let miner = Miner::new(1);
        service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine cached block");
        });

        let snapshot_path = explorer_api_snapshot_path(Network::Regnet);
        let bytes = fs::read(&snapshot_path).expect("snapshot bytes");
        let mut snapshot: ExplorerApiSnapshot =
            bincode::deserialize(&bytes).expect("decode snapshot");
        snapshot.genesis_hash = [0xAA; 48];
        write_explorer_api_snapshot(&snapshot_path, &snapshot).expect("rewrite corrupted snapshot");

        drop(service);

        let mut restored = NodeService::new(NodeConfig::new(Network::Regnet));
        restored.start();
        assert!(restored.explorer_index_ready());
        assert_eq!(restored.explorer_index_source(), "rebuilt");
    }

    #[test]
    fn p2p_status_refresh_does_not_rebuild_explorer_index_on_hot_path() {
        let root = temp_data_dir("p2p-status-refresh-no-explorer-rebuild");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.refresh_api_views();
        assert!(service.explorer_index_ready());
        assert_eq!(service.explorer_index_source(), "rebuilt");
        let indexed_tip = service.explorer_index().tip_hash();

        service
            .orchestrator
            .runtime
            .node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine block without API refresh");
        let new_tip = service.orchestrator.runtime.node.tip_hash();
        assert_ne!(indexed_tip, new_tip);

        service.refresh_runtime_status_views();
        assert_eq!(
            service.explorer_index().tip_hash(),
            indexed_tip,
            "P2P status refresh must not rebuild the full explorer index"
        );
        assert_eq!(service.orchestrator.rpc_server.block_count, 1);

        service.refresh_api_views();
        assert_eq!(service.explorer_index().tip_hash(), new_tip);
        assert_eq!(service.explorer_index_source(), "incremental");
    }

    #[test]
    fn p2p_tip_extension_refreshes_explorer_index_incrementally() {
        let root = temp_data_dir("p2p-tip-extension-refreshes-explorer");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.refresh_api_views();
        assert!(service.explorer_index_ready());
        assert_eq!(service.explorer_index_source(), "rebuilt");
        let indexed_tip = service.explorer_index().tip_hash();

        let remote = "127.0.0.1:19200";
        service.p2p_accept_inbound(remote).expect("accept inbound");
        service
            .p2p_receive(remote, test_version_message(Network::Regnet, 1))
            .expect("receive version");
        service
            .p2p_receive(
                remote,
                NetworkMessage::new(Network::Regnet, MessagePayload::Verack),
            )
            .expect("receive verack");

        let block = service
            .node_ref()
            .mine_candidate_block(&Miner::new(1))
            .expect("mine peer block");
        let block_hash = block.header.block_hash();
        assert_ne!(indexed_tip, block_hash);

        service
            .p2p_receive(
                remote,
                NetworkMessage::new(Network::Regnet, MessagePayload::Block(block)),
            )
            .expect("receive p2p block");

        assert_eq!(service.node_ref().tip_hash(), block_hash);
        assert_eq!(service.explorer_index().tip_hash(), block_hash);
        assert_eq!(service.explorer_index().tip_height(), 1);
        assert_eq!(service.explorer_index_source(), "incremental");
    }

    #[test]
    fn p2p_transaction_refreshes_cached_mempool_summary_without_a_block() {
        let root = temp_data_dir("p2p-transaction-refreshes-mempool-summary");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                6,
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    seed_txid,
                    0,
                    seed_value,
                    seed_script.clone(),
                    0,
                    false,
                )],
            )
            .expect("seed chainstate");
        });
        service.p2p_prime();
        assert_eq!(service.mempool_summary().transaction_count, 0);
        let original_height = service.node_ref().height();

        let remote = "127.0.0.1:19201";
        service.p2p_accept_inbound(remote).expect("accept inbound");
        service
            .p2p_receive(
                remote,
                test_version_message(Network::Regnet, original_height),
            )
            .expect("receive version");
        service
            .p2p_receive(
                remote,
                NetworkMessage::new(Network::Regnet, MessagePayload::Verack),
            )
            .expect("receive verack");

        let transaction = sign_seed_spend_with_output_lock(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
            vec![2; ADDRESS_DIGEST_BYTES],
        );
        let txid = transaction.txid();
        let output_amount_atoms = transaction
            .checked_output_value_atoms()
            .expect("valid transaction output sum");
        service
            .p2p_receive(
                remote,
                NetworkMessage::new(Network::Regnet, MessagePayload::Tx(transaction)),
            )
            .expect("receive transaction");

        assert_eq!(service.node_ref().height(), original_height);
        assert!(service.node_ref().mempool_contains(&txid));
        assert_eq!(service.mempool_summary().transaction_count, 1);
        assert_eq!(service.mempool_summary().recent_transactions[0].txid, txid);

        let page = match service.handle(RpcRequest::GetMempoolPage {
            cursor: 0,
            limit: usize::MAX,
        }) {
            RpcResponse::MempoolPage(page) => page,
            other => panic!("unexpected mempool page response: {other:?}"),
        };
        assert_eq!(page.total_transactions, 1);
        assert_eq!(page.cursor, 0);
        assert_eq!(page.next_cursor, None);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].txid, txid);
        assert_eq!(page.entries[0].output_amount_atoms, output_amount_atoms);
        assert!(page.entries[0].fee_atoms > 0);
        assert!(page.entries[0].vsize_bytes > 0);

        let exhausted = match service.handle(RpcRequest::GetMempoolPage {
            cursor: 1,
            limit: 100,
        }) {
            RpcResponse::MempoolPage(page) => page,
            other => panic!("unexpected exhausted mempool page response: {other:?}"),
        };
        assert_eq!(exhausted.cursor, 1);
        assert!(exhausted.entries.is_empty());
    }

    #[test]
    fn explorer_index_incremental_refresh_matches_full_rebuild() {
        let root = temp_data_dir("explorer-incremental-refresh");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.refresh_api_views();
        assert!(service.explorer_index_ready());
        assert_eq!(service.explorer_index_source(), "rebuilt");

        service
            .orchestrator
            .runtime
            .node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine block");

        service.refresh_api_views();
        assert_eq!(service.explorer_index_source(), "incremental");

        let rebuilt = ExplorerIndex::rebuild(service.node_ref()).expect("rebuild");
        assert_eq!(service.explorer_index(), &rebuilt);
    }

    #[test]
    fn gettxoutsetinfo_matches_listed_utxo_stats() {
        let root = temp_data_dir("gettxoutsetinfo-stats");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service
            .orchestrator
            .runtime
            .node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine block");

        let listed = service.list_utxos();
        let stats = utxo_set_stats(listed.iter());
        let value = service
            .command_gettxoutsetinfo(&[])
            .expect("gettxoutsetinfo");

        assert_eq!(value["txouts"], stats.txouts);
        assert_eq!(value["bogosize"], stats.bogosize);
        assert_eq!(value["total_amount_atoms"], stats.total_amount_atoms);
        assert_eq!(value["utxo_set_hash"], hex::encode(stats.hash));
    }

    #[test]
    fn bootstrap_peers_include_persisted_peer_records() {
        let root = temp_data_dir("bootstrap-peers");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("peer observation");
        });
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(8);
        assert!(peers.iter().any(|peer| peer == "8.8.8.8:9200"));
    }

    #[test]
    fn bootstrap_selection_skips_old_failed_ports_but_keeps_live_candidates() {
        let root = temp_data_dir("bootstrap-stale-ports");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let now = unix_timestamp();
        let stale = "8.8.8.8:41001";
        let live = "1.1.1.1:9200";
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            for address in [stale, live] {
                node.observe_peer(address, 12, now)
                    .expect("peer observation");
            }
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: stale.to_string(),
            consecutive_failures: 500,
            last_success_unix: Some(now.saturating_sub(2 * 60 * 60)),
            last_failure_unix: Some(now.saturating_sub(1)),
            is_anchor: true,
            ..PeerHealthRecord::new(Network::Regnet, stale)
        });
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(8);
        assert!(peers.contains(&live.to_string()));
        assert!(!peers.contains(&stale.to_string()));
    }

    #[test]
    fn inbound_session_identity_is_not_added_to_persistent_identity_book() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let auth = service
            .p2p_build_peer_auth(TransportAuthRole::Initiator, [7u8; 32])
            .expect("build authenticated identity");

        service.p2p_note_verified_peer_auth("127.0.0.1:41001", &auth, false);

        assert!(service.peer_identity_cache.is_empty());
        assert_eq!(
            service
                .network_runtime
                .peers
                .get("127.0.0.1:41001")
                .and_then(|peer| peer.identity_status.as_deref()),
            Some("session")
        );

        service.p2p_note_verified_peer_auth("127.0.0.1:9200", &auth, true);
        assert_eq!(service.peer_identity_cache.len(), 1);
    }

    #[test]
    fn peer_auth_identifies_the_local_node_identity() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let local_auth = service
            .p2p_build_peer_auth(TransportAuthRole::Initiator, [9u8; 32])
            .expect("build local authenticated identity");
        assert!(service
            .p2p_peer_auth_is_local(&local_auth)
            .expect("compare local identity"));

        let other = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let other_auth = other
            .p2p_build_peer_auth(TransportAuthRole::Initiator, [9u8; 32])
            .expect("build other authenticated identity");
        assert!(!service
            .p2p_peer_auth_is_local(&other_auth)
            .expect("compare remote identity"));
    }

    #[test]
    fn disconnect_drops_runtime_health_cache_entry() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "127.0.0.1:42001";
        service.peer_health_cache.insert(
            peer.to_string(),
            PeerHealthRecord::new(Network::Regnet, peer),
        );

        let _ = service.p2p_disconnect_peer(peer, String::from("operator disconnect"));

        assert!(!service.peer_health_cache.contains_key(peer));
    }

    #[test]
    fn p2p_prime_seeds_configured_mainnet_bootstrap_peers_for_relay() {
        let root = temp_data_dir("configured-mainnet-bootstrap-peers");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Mainnet));
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(16);
        assert!(peers.iter().any(|peer| peer == "74.208.219.116:56000"));
        assert!(peers.iter().any(|peer| peer == "18.226.219.140:56000"));
    }

    #[test]
    fn bootstrap_peers_prefer_healthy_records_and_skip_backed_off_peers() {
        let root = temp_data_dir("bootstrap-health");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("9.9.9.9:9200", 12, 1_700_000_000)
                .expect("peer observation");
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("peer observation");
            node.observe_peer("7.7.7.7:9200", 12, 1_700_000_000)
                .expect("peer observation");
        });

        let now = unix_timestamp();
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("9.9.9.9:9200"),
            quality_score: 40,
            consecutive_failures: 2,
            backoff_until_unix: 0,
            last_failure_unix: Some(now.saturating_sub(60)),
            last_success_unix: Some(now.saturating_sub(120)),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("8.8.8.8:9200"),
            quality_score: 95,
            consecutive_failures: 0,
            backoff_until_unix: 0,
            last_failure_unix: None,
            last_success_unix: Some(now.saturating_sub(5)),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("7.7.7.7:9200"),
            quality_score: 100,
            consecutive_failures: 8,
            backoff_until_unix: now.saturating_add(3_600),
            last_failure_unix: Some(now),
            last_success_unix: None,
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });

        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(8);
        assert_eq!(peers.first().map(String::as_str), Some("8.8.8.8:9200"));
        assert!(peers.iter().any(|peer| peer == "9.9.9.9:9200"));
        assert!(!peers.iter().any(|peer| peer == "7.7.7.7:9200"));
    }

    #[test]
    fn bootstrap_peers_rescue_backed_off_records_when_no_other_peer_is_available() {
        let root = temp_data_dir("bootstrap-health-rescue");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("6.6.6.6:9200", 12, 1_700_000_000)
                .expect("peer observation");
        });

        let now = unix_timestamp();
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("6.6.6.6:9200"),
            quality_score: 40,
            consecutive_failures: 8,
            backoff_until_unix: now.saturating_add(3_600),
            last_failure_unix: Some(now),
            last_success_unix: Some(now.saturating_sub(600)),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(8);
        assert!(
            peers.iter().any(|peer| peer == "6.6.6.6:9200"),
            "a node with no live peers must keep a rescue dial path even if every known peer is backed off"
        );
    }

    #[test]
    fn bootstrap_peers_prefer_subnet_diversity_before_same_subnet_fill() {
        let root = temp_data_dir("bootstrap-subnet-diversity");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.1.1:9200", 12, 1_700_000_010)
                .expect("peer observation");
            node.observe_peer("8.8.1.2:9200", 12, 1_700_000_009)
                .expect("peer observation");
            node.observe_peer("9.9.9.9:9200", 12, 1_700_000_008)
                .expect("peer observation");
        });

        let now = unix_timestamp();
        for (remote_addr, quality_score) in [
            ("8.8.1.1:9200", 100),
            ("8.8.1.2:9200", 99),
            ("9.9.9.9:9200", 80),
        ] {
            service.p2p_save_peer_health(&PeerHealthRecord {
                network: Network::Regnet,
                remote_addr: String::from(remote_addr),
                quality_score,
                consecutive_failures: 0,
                backoff_until_unix: 0,
                last_failure_unix: None,
                last_success_unix: Some(now),
                ..PeerHealthRecord::new(Network::Regnet, String::new())
            });
        }

        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(3);
        assert_eq!(peers.first().map(String::as_str), Some("8.8.1.1:9200"));
        assert_eq!(peers.get(1).map(String::as_str), Some("9.9.9.9:9200"));
        assert_eq!(peers.get(2).map(String::as_str), Some("8.8.1.2:9200"));
    }

    #[test]
    fn bootstrap_peers_prioritize_recent_persisted_anchors() {
        let root = temp_data_dir("bootstrap-anchor-priority");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("anchor observation");
            node.observe_peer("9.9.9.9:9200", 12, 1_700_000_001)
                .expect("healthy observation");
        });
        let now = unix_timestamp();
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("8.8.8.8:9200"),
            quality_score: 70,
            last_success_unix: Some(now),
            is_anchor: true,
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("9.9.9.9:9200"),
            quality_score: 100,
            last_success_unix: Some(now),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(2);
        assert_eq!(peers.first().map(String::as_str), Some("8.8.8.8:9200"));
    }

    #[test]
    fn bootstrap_peers_restore_anchor_priority_after_restart() {
        let root = temp_data_dir("bootstrap-anchor-restart");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        {
            let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
            service.sandbox_with_node_mut(|node| {
                node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                    .expect("anchor observation");
                node.observe_peer("9.9.9.9:9200", 12, 1_700_000_001)
                    .expect("candidate observation");
            });
            service.p2p_save_peer_health(&PeerHealthRecord {
                network: Network::Regnet,
                remote_addr: String::from("8.8.8.8:9200"),
                quality_score: 80,
                last_success_unix: Some(unix_timestamp()),
                is_anchor: true,
                ..PeerHealthRecord::new(Network::Regnet, String::new())
            });
        }

        let mut reloaded = NodeService::new(NodeConfig::new(Network::Regnet));
        reloaded.p2p_prime();
        assert_eq!(
            reloaded.p2p_bootstrap_peers(2).first().map(String::as_str),
            Some("8.8.8.8:9200")
        );
    }

    #[test]
    fn bootstrap_anchor_scan_is_not_hidden_by_a_busy_address_book() {
        let root = temp_data_dir("bootstrap-anchor-deep-scan");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("anchor observation");
            for index in 1..=40u8 {
                node.observe_peer(
                    format!("11.{index}.0.1:9200"),
                    12,
                    1_700_001_000 + u64::from(index),
                )
                .expect("candidate observation");
            }
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("8.8.8.8:9200"),
            quality_score: 70,
            last_success_unix: Some(unix_timestamp()),
            is_anchor: true,
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_prime();

        assert_eq!(
            service.p2p_bootstrap_peers(1),
            vec![String::from("8.8.8.8:9200")]
        );
    }

    #[test]
    fn bootstrap_selection_uses_ipv4_ipv6_and_dns_families_when_available() {
        let root = temp_data_dir("bootstrap-family-diversity");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            for remote_addr in [
                "8.8.8.8:9200",
                "[2606:4700:4700::1111]:9200",
                "seed.example.com:9200",
            ] {
                node.observe_peer(remote_addr, 12, 1_700_000_000)
                    .expect("peer observation");
            }
        });
        service.p2p_prime();

        let peers = service.p2p_bootstrap_peers(3);
        let families = peers
            .iter()
            .map(|peer| diagnostic_peer_family(peer, Network::Regnet.p2p_port()))
            .collect::<BTreeSet<_>>();
        assert_eq!(families, BTreeSet::from(["dns", "ipv4", "ipv6"]));
    }

    #[test]
    fn mapped_external_address_is_not_selected_as_a_peer() {
        let root = temp_data_dir("mapped-address-not-outbound");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("peer observation");
        });
        service.p2p_prime();
        assert!(service
            .p2p_bootstrap_peers(8)
            .contains(&String::from("8.8.8.8:9200")));

        service.set_port_mapping_result("mapped", Some(String::from("8.8.8.8:9200")));
        assert!(!service
            .p2p_bootstrap_peers(8)
            .contains(&String::from("8.8.8.8:9200")));
        assert_ne!(service.p2p_feeler_peer().as_deref(), Some("8.8.8.8:9200"));
    }

    #[test]
    fn feeler_selection_skips_recent_anchors_and_prefers_a_new_group() {
        let root = temp_data_dir("feeler-selection");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.observe_peer("8.8.8.8:9200", 12, 1_700_000_000)
                .expect("anchor observation");
            node.observe_peer("9.9.9.9:9200", 12, 1_700_000_001)
                .expect("fresh observation");
        });
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("8.8.8.8:9200"),
            is_anchor: true,
            last_success_unix: Some(unix_timestamp()),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });
        service.p2p_prime();

        assert_eq!(service.p2p_feeler_peer().as_deref(), Some("9.9.9.9:9200"));
    }

    #[test]
    fn peer_quality_rewards_useful_work_and_records_abuse_without_using_byte_volume() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "9.9.9.9:9200";
        service.p2p_note_peer_ready(peer, true, 25);
        service.p2p_note_bytes_received(peer, 100_000_000);
        let after_bytes = service.p2p_peer_health(peer).expect("health after ready");
        assert_eq!(after_bytes.quality_score, 100);

        service.p2p_record_session_performance(
            peer,
            PeerSessionPerformance {
                useful_blocks: 2,
                useful_headers: 10,
                useful_transactions: 3,
                invalid_responses: 1,
                validation_latency_ms_total: 75,
                validation_samples: 3,
                ..PeerSessionPerformance::default()
            },
        );
        let health = service.p2p_peer_health(peer).expect("updated health");
        assert!(health.is_anchor);
        assert_eq!(health.useful_blocks, 2);
        assert_eq!(health.useful_headers, 10);
        assert_eq!(health.useful_transactions, 3);
        assert_eq!(health.invalid_responses, 1);
        assert_eq!(health.average_validation_latency_ms(), Some(25));
        assert_eq!(health.quality_score, 90);
    }

    #[test]
    fn authenticated_handshake_clears_availability_backoff_without_rewarding_quality() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "9.9.9.9:9200";
        service.p2p_save_peer_health(&PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from(peer),
            quality_score: 70,
            consecutive_failures: 2,
            backoff_until_unix: unix_timestamp().saturating_add(30),
            ..PeerHealthRecord::new(Network::Regnet, String::new())
        });

        service.p2p_note_peer_ready(peer, true, 10);
        let handshake_only = service.p2p_peer_health(peer).expect("handshake health");
        assert_eq!(handshake_only.consecutive_failures, 0);
        assert_eq!(handshake_only.backoff_until_unix, 0);
        assert_eq!(handshake_only.quality_score, 70);

        service.p2p_record_session_performance(
            peer,
            PeerSessionPerformance {
                useful_headers: 1,
                ..PeerSessionPerformance::default()
            },
        );
        let useful = service.p2p_peer_health(peer).expect("useful health");
        assert_eq!(useful.consecutive_failures, 0);
        assert_eq!(useful.backoff_until_unix, 0);
        assert_eq!(useful.quality_score, 72);
    }

    #[test]
    fn stalled_sync_peer_gets_rotation_backoff_without_quality_penalty() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "9.9.9.9:9200";
        service.p2p_note_peer_ready(peer, true, 10);

        let now = unix_timestamp();
        service.p2p_note_peer_sync_stalled(peer);
        let health = service.p2p_peer_health(peer).expect("stalled peer health");
        assert!(health.backoff_until_unix >= now.saturating_add(30));
        assert_eq!(health.quality_score, 100);
    }

    #[test]
    fn disconnect_fault_classification_does_not_blame_network_churn() {
        assert!(!disconnect_is_peer_fault(
            "peer inbound stalled peer=8.8.8.8:9200 idle_secs=90"
        ));
        assert!(!disconnect_is_peer_fault(
            "peer read failed peer=8.8.8.8:9200 error=connection reset"
        ));
        assert!(!disconnect_is_peer_fault("runtime stopping"));
        assert!(disconnect_is_peer_fault(
            "peer receive failed peer=8.8.8.8:9200 error=malformed payload"
        ));
        assert!(disconnect_is_peer_fault(
            "peer resource limit exceeded peer=8.8.8.8:9200 limit=messages"
        ));
        // FABLE-071: the node-wide ceiling is spent by every peer together,
        // so the one that happens to hit it is not at fault.
        assert!(!disconnect_is_peer_fault(
            "node-wide resource limit exceeded peer=8.8.8.8:9200 limit=headers"
        ));
    }

    #[test]
    fn topology_roles_classify_fast_ready_outbound_peer() {
        let roles = NodeService::classify_peer_roles(
            NetworkPeerDirection::Outbound,
            true,
            Some(128),
            Some(NODE_NETWORK),
            None,
            64,
            128,
            false,
        );

        for role in [
            "OUTBOUND_PEER",
            "FULL_RELAY_PEER",
            "SYNC_PEER",
            "BLOCK_RELAY_PEER",
            "TX_RELAY_PEER",
            "ADDR_RELAY_PEER",
        ] {
            assert!(roles.iter().any(|value| value == role), "missing {role}");
        }
    }

    #[test]
    fn topology_health_score_warns_on_weak_peer_shape() {
        let (score, warnings) =
            NodeService::topology_health(Network::Mainnet, &[], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, None);

        assert!(score < 60);
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("low outbound peer count")));
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("peer database")));
    }

    #[test]
    fn block_template_exposes_canonical_header_bytes_for_miners() {
        let root = temp_data_dir("block-template");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let response = service.handle(RpcRequest::GetBlockTemplate);
        let RpcResponse::BlockTemplate(template) = response else {
            panic!("unexpected response: {response:?}");
        };

        assert_eq!(
            template.header_bytes_without_nonce(),
            template.block.header.canonical_bytes_without_nonce()
        );
        assert_eq!(
            template.nonce_offset_bytes(),
            template.block.header.canonical_size_bytes_without_nonce()
        );
        assert_eq!(
            template.transaction_count,
            template.block.transactions.len()
        );
        assert_eq!(template.fees_atoms, template.block.fees_total_atoms);
    }

    #[test]
    fn getblocktemplate_pauses_until_public_node_has_ready_peer() {
        let root = temp_data_dir("block-template-public-sync");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Testnet));
        service.start();

        let response = service.handle(RpcRequest::GetBlockTemplate);
        let RpcResponse::Error(error) = response else {
            panic!("expected getblocktemplate sync error, got {response:?}");
        };
        assert_eq!(error.code, atho_errors::RPC_NODE_NOT_READY.code.as_str());
        assert!(error
            .details
            .unwrap_or_default()
            .contains("no ready network peers"));
        let info = service
            .command_getmininginfo(&[])
            .expect("mining diagnostics");
        assert_eq!(info["safe_to_mine"], false);
        assert_eq!(info["mining_allowed"], false);
    }

    #[test]
    fn exact_tip_mined_block_survives_transient_public_peer_loss() {
        let root = temp_data_dir("exact-tip-rpc-mined-block");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut config = NodeConfig::new(Network::Testnet);
        config.mining_reward_address = encode_base56_address(Network::Testnet, &[7u8; 32]);
        let mut service = NodeService::new(config);
        service.start();
        let candidate = service
            .node_ref()
            .build_candidate_block()
            .expect("candidate without peer");
        let solved = Miner::new(1).solve_block(candidate);

        let response = service.handle_mut(RpcRequest::SubmitBlock(solved));
        assert!(matches!(
            response,
            RpcResponse::BlockSubmitted { accepted: true, .. }
        ));
        assert_eq!(service.node_ref().height(), 1);
    }

    #[test]
    fn stale_mined_block_submit_is_rejected_before_creating_rpc_fork() {
        let root = temp_data_dir("stale-rpc-mined-block");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let response = service.handle(RpcRequest::GetBlockTemplate);
        let RpcResponse::BlockTemplate(template) = response else {
            panic!("expected block template, got {response:?}");
        };
        let stale_block = Miner::new(1).solve_block(template.block);

        service
            .p2p_mine_local_block()
            .expect("competing local block");
        assert_eq!(service.node_ref().height(), 1);

        let response = service.handle_mut(RpcRequest::SubmitBlock(stale_block));
        let RpcResponse::Error(error) = response else {
            panic!("expected stale block submit error, got {response:?}");
        };
        assert_eq!(error.code, atho_errors::BLK_INVALID_HEIGHT.code.as_str());
        assert!(error
            .details
            .unwrap_or_default()
            .contains("stale mining template"));
        assert_eq!(service.node_ref().height(), 1);
    }

    #[test]
    fn execute_command_help_returns_registry_data() {
        let root = temp_data_dir("command-help");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "help",
            Vec::new(),
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "help");
        assert!(command.data["count"].as_u64().unwrap_or_default() > 0);
        assert!(command.data["groups"].is_object());
    }

    #[test]
    fn execute_command_geterrorcodes_can_explain_one_code() {
        let root = temp_data_dir("command-errorcodes");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "geterrorcodes",
            vec![String::from("ATHO-RPC-002")],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "geterrorcodes");
        assert_eq!(command.data["code"], "ATHO-RPC-002");
        assert_eq!(command.data["category"], "rpc");
    }

    #[test]
    fn execute_command_getblockchaininfo_reports_active_network() {
        let root = temp_data_dir("command-blockchaininfo");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "getblockchaininfo",
            Vec::new(),
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "getblockchaininfo");
        assert_eq!(command.data["network"], "atho-regnet");
        assert_eq!(command.data["height"], 0);
        assert_eq!(command.data["prune_depth_blocks"], 500_000);
        assert_eq!(command.data["pruning"]["healthy"], true);
        assert!(command.data["pruning"]["retained_raw_bytes"]
            .as_u64()
            .is_some());
        assert!(command.data["pruning"]["pending_delete_files"]
            .as_array()
            .is_some_and(Vec::is_empty));
    }

    #[test]
    fn chain_diagnostics_match_canonical_blocks_without_loading_history() {
        let root = temp_data_dir("bounded-chain-diagnostics");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine one block");
        });

        let blocks = service.node_ref().canonical_blocks().expect("test history");
        let expected_bytes = blocks
            .iter()
            .map(|block| block.full_size_bytes() as u64)
            .sum::<u64>();
        let expected_transactions = blocks
            .iter()
            .map(|block| block.transactions.len() as u64)
            .sum::<u64>();
        let memory = service.command_getmemoryinfo(&[]).expect("memory info");
        assert_eq!(memory["canonical_blocks"], blocks.len() as u64);
        assert_eq!(memory["canonical_chain_estimated_bytes"], expected_bytes);

        let args = vec![String::from("2")];
        let tx_stats = service
            .command_getchaintxstats(&args)
            .expect("chain tx stats");
        assert_eq!(tx_stats["txcount"], expected_transactions);
        assert_eq!(tx_stats["window_tx_count"], expected_transactions);
        let hash_rate = service.command_getnetworkhashps(&args).expect("hash rate");
        assert_eq!(hash_rate["window_block_count"], blocks.len() as u64);
        assert_eq!(
            hash_rate["network_hashes_per_second"],
            pow::estimated_hashes_per_second(&blocks)
        );

        let verification = service
            .command_verifychain(&[String::from("1"), String::from("1")])
            .expect("bounded body verification");
        assert_eq!(verification["blocks_checked"], 1);
        assert_eq!(verification["requested_blocks"], 1);
        assert_eq!(verification["scope"], "retained_bodies_stateless");
        assert_eq!(verification["contextual_utxo_verified"], false);
        assert_eq!(verification["start_height"], service.node_ref().height());
        let headers = service
            .command_verifychain(&[String::from("0"), String::from("1")])
            .expect("bounded header verification");
        assert_eq!(headers["blocks_checked"], 1);
        assert_eq!(headers["scope"], "headers_chainwork");
        let default = service
            .command_verifychain(&[])
            .expect("default verification");
        assert_eq!(default["blocks_checked"], blocks.len() as u64);
        assert_eq!(default["scope"], "retained_bodies_stateless");
        assert!(service
            .command_verifychain(&[String::from("3"), String::from("1")])
            .is_err());
        let full = service
            .command_verifychain(&[String::from("3"), String::from("0")])
            .expect("explicit full replay");
        assert_eq!(full["blocks_checked"], blocks.len() as u64);
        assert_eq!(full["contextual_utxo_verified"], true);
        assert_eq!(full["utxo_backend"], "disk_scratch");
        assert_eq!(full["live_utxo_match"], true);
        service.sandbox_with_node_mut(|node| {
            let height = node.height();
            let tip_hash = node.tip_hash();
            node.dev_seed_chainstate(
                height,
                tip_hash,
                [UtxoEntry::new(
                    Network::Regnet,
                    [0x5a; 48],
                    0,
                    42,
                    vec![0x11; ADDRESS_DIGEST_BYTES],
                    0,
                    false,
                )],
            )
            .expect("inject test-only divergent UTXO");
        });
        assert!(service
            .command_verifychain(&[String::from("3"), String::from("0")])
            .is_err());
    }

    #[test]
    fn verifychain_replays_frozen_genesis_for_every_network() {
        let root = temp_data_dir("verify-frozen-genesis");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let service = NodeService::new_ephemeral(NodeConfig::new(network));
            for level in ["0", "1", "3"] {
                let result = service
                    .command_verifychain(&[level.to_owned(), "0".to_owned()])
                    .unwrap_or_else(|error| panic!("{network:?} level {level}: {error:?}"));
                assert_eq!(result["verified"], true);
            }
        }
    }

    #[test]
    fn execute_command_getinflationinfo_reports_current_policy_snapshot() {
        let root = temp_data_dir("command-inflationinfo");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "getinflationinfo",
            Vec::new(),
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "getinflationinfo");
        assert_eq!(command.data["network"], "atho-regnet");
        assert_eq!(command.data["height"], 0);
        assert_eq!(command.data["current_block_reward_atoms"], 800_000_000u64);
        assert_eq!(command.data["base_block_reward_atoms"], 800_000_000u64);
        assert_eq!(command.data["halving_interval_blocks"], 1_000_000u64);
        assert_eq!(command.data["has_halvings"], true);
        assert_eq!(command.data["has_tail_emission"], true);
        assert_eq!(command.data["soft_cap_display"], "15.875 million ATHO");
        assert_eq!(command.data["soft_cap_exact_atoms"], "1587500000000000");
        assert_eq!(command.data["soft_cap_exact_atho"], "15875000.00000000");
        assert_eq!(command.data["soft_cap_height"], 7_000_000u64);
        assert_eq!(command.data["soft_cap_excludes_tail_issuance"], true);
        assert_eq!(command.data["has_hard_supply_cap"], false);
        assert_eq!(command.data["has_supply_cap"], false);
        assert_eq!(command.data["maximum_supply_atoms"], Value::Null);
        assert_eq!(
            command.data["final_subsidy_height"],
            serde_json::Value::Null
        );
        assert_eq!(command.data["tail_start_height"], 7_000_001u64);
        assert_eq!(command.data["tail_reward_atoms"], 6_250_000u64);
        assert_eq!(
            command.data["current_annualized_issuance_atoms"],
            "720656000000000"
        );
        assert_eq!(
            command.data["inflation_rate_basis"],
            "annualized_issuance_divided_by_circulating_supply"
        );
        assert_eq!(command.data["annualized_inflation_defined"], false);
        assert_eq!(command.data["annualized_inflation_rate_ratio"], Value::Null);
        assert_eq!(
            command.data["annualized_inflation_rate_percent"],
            Value::Null
        );
    }

    #[test]
    fn execute_command_validate_address_reports_matching_network() {
        let root = temp_data_dir("command-validate-address");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let address = encode_base56_address(Network::Regnet, &[7u8; 32]);
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "validateathoaddress",
            vec![address.clone()],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "validateathoaddress");
        assert_eq!(command.data["is_valid"], true);
        assert_eq!(command.data["address"], address);
        assert_eq!(
            command.data["address_typo_check"],
            address_typo_check(&address).expect("address check")
        );
        assert_eq!(command.data["matches_active_network"], true);
    }

    #[test]
    fn execute_command_addnode_onetry_does_not_retain_manual_peer() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "127.0.0.1:19500";
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "addnode",
            vec![String::from(peer), String::from("onetry")],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };

        assert_eq!(command.data["connected"], true);
        assert_eq!(command.data["retained"], false);
        assert_eq!(service.manual_peer_count(), 0);
    }

    #[test]
    fn execute_command_addnode_add_retains_manual_peer() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let peer = "node.example.org:19500";
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "addnode",
            vec![String::from(peer), String::from("add")],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };

        assert_eq!(command.data["connected"], true);
        assert_eq!(command.data["retained"], true);
        assert_eq!(service.manual_peer_count(), 1);
        assert_eq!(
            service
                .orchestrator
                .sync
                .connections()
                .address_manager()
                .manual_peers(),
            vec![String::from(peer)]
        );
    }

    #[test]
    fn execute_command_setminingrewardaddress_updates_runtime_config() {
        let root = temp_data_dir("command-set-mining-reward-address");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Testnet));
        let address = encode_base56_address(Network::Testnet, &[8u8; 32]);
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "setminingrewardaddress",
            vec![address.clone()],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };

        assert_eq!(command.command, "setminingrewardaddress");
        assert_eq!(command.data["address"], address);
        assert_eq!(
            command.data["address_typo_check"],
            address_typo_check(&address).expect("reward address check")
        );
        assert_eq!(command.data["updated"], true);
        assert_eq!(
            service
                .orchestrator
                .runtime
                .node
                .config
                .mining_reward_address,
            address
        );

        let repeated = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "setminingrewardaddress",
            vec![address],
        )));
        let RpcResponse::Command(repeated) = repeated else {
            panic!("unexpected response: {repeated:?}");
        };
        assert_eq!(repeated.data["updated"], false);
    }

    #[test]
    fn format_atoms_decimal_keeps_exact_integer_scale() {
        assert_eq!(format_atoms_decimal(Network::Mainnet, 1), "0.00000001");
        assert_eq!(format_atoms_decimal(Network::Mainnet, 100), "0.00000100");
        assert_eq!(
            format_atoms_decimal(Network::Mainnet, 100_000_000),
            "1.00000000"
        );
        assert_eq!(
            format_atoms_decimal(Network::Mainnet, 1_234_567_800),
            "12.34567800"
        );
    }

    #[test]
    fn annualized_inflation_strings_render_exact_ratio_and_percent() {
        let (ratio, percent) =
            annualized_inflation_strings(1_009_152_000_000_000, 100_000_000u128 * 100_000_000u128);
        assert_eq!(ratio.as_deref(), Some("0.100915200000"));
        assert_eq!(percent.as_deref(), Some("10.091520"));

        let (ratio, percent) = annualized_inflation_strings(15_768_000_000_000, 0);
        assert!(ratio.is_none());
        assert!(percent.is_none());
    }

    #[test]
    fn rendered_status_marks_peer_target_above_local_height_as_not_synced() {
        let status = NodeStatus {
            network: Network::Mainnet,
            block_count: 0,
            blockchain_size_bytes: 12_345,
            wallet_scan_result_pagination: true,
            tip_hash: [0x11; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x22; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 128,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let rendered = NodeService::render_status_value(&status);
        assert_eq!(rendered["local_height"], 0);
        assert_eq!(rendered["blockchain_size_bytes"], 12_345);
        assert_eq!(rendered["sync_target_height"], 128);
        assert_eq!(rendered["chain_synced"], false);
        assert_eq!(rendered["headers_synced"], true);
    }

    #[test]
    fn rendered_status_marks_validation_lag_as_not_synced_or_safe_to_mine() {
        let status = NodeStatus {
            network: Network::Mainnet,
            block_count: 128,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x12; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x23; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 128,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                best_header_height: 130,
                best_downloaded_body_height: 130,
                best_validated_height: 128,
                best_connected_height: 128,
                pending_validation_blocks: 2,
                untrusted_downloaded_blocks: 2,
                chain_validation_status: String::from("body_download_ahead"),
                sync_mode: String::from("checkpoint_anchored_downloading"),
                safe_to_mine: false,
                safe_to_serve: false,
                validation_lag_blocks: 2,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let rendered = NodeService::render_status_value(&status);

        assert_eq!(rendered["chain_synced"], false);
        assert_eq!(rendered["safe_to_mine"], false);
        assert_eq!(rendered["safe_to_serve"], false);
        assert_eq!(rendered["chain_validation_status"], "body_download_ahead");
        assert_eq!(rendered["validation_lag_blocks"], 2);
        assert!(NodeService::health_warnings(&status)
            .contains(&"block bodies are downloaded ahead of validation"));
    }

    #[test]
    fn clock_status_blocks_mining_and_is_visible_to_operators() {
        let status = NodeStatus {
            network: Network::Mainnet,
            block_count: 128,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x13; 48],
            tip_timestamp: 12_000,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x24; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 128,
            timestamp_status: BlockTimestampStatus {
                local_time_unix: 9_999,
                local_max_timestamp: 11_799,
                median_time_past: 12_000,
                next_block_min_timestamp: 12_001,
                next_block_max_timestamp: 13_800,
                clock_safe_to_mine: false,
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                safe_to_mine: true,
                safe_to_serve: true,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let reason = NodeService::mining_template_sync_block_reason(&status)
            .expect("unsafe clock must block templates");
        assert!(reason.contains("local clock is too far behind"));
        assert!(NodeService::health_warnings(&status)
            .contains(&"local clock is too far behind median time past"));
        let rendered = NodeService::render_status_value(&status);
        assert_eq!(rendered["safe_to_mine"], false);
        assert_eq!(rendered["timestamp_status"]["clock_safe_to_mine"], false);
        assert_eq!(
            rendered["timestamp_status"]["next_block_min_timestamp"],
            12_001
        );
    }

    #[test]
    fn transaction_submission_is_paused_until_chain_is_synced() {
        let mut status = NodeStatus {
            network: Network::Mainnet,
            block_count: 7,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x21; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x55; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 9,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let reason = NodeService::transaction_submission_sync_block_reason(&status)
            .expect("stale node should block tx submission");
        assert!(reason.contains("local_height=7"));
        assert!(reason.contains("sync_target_height=9"));

        status.block_count = 9;
        status.network_diagnostics.safe_to_mine = true;
        status.network_diagnostics.safe_to_serve = true;
        status.network_diagnostics.chain_validation_status.clear();
        assert!(NodeService::transaction_submission_sync_block_reason(&status).is_none());

        status.headers_synced = false;
        let reason = NodeService::transaction_submission_sync_block_reason(&status)
            .expect("header sync should block tx submission");
        assert!(reason.contains("headers are still synchronizing"));
    }

    #[test]
    fn mining_template_is_paused_when_peer_target_is_above_local_tip() {
        let status = NodeStatus {
            network: Network::Testnet,
            block_count: 7,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x2a; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x58; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 9,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                safe_to_mine: true,
                safe_to_serve: true,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        let reason = NodeService::mining_template_sync_block_reason(&status)
            .expect("stale public node should not receive mining templates");
        assert!(reason.contains("local chain tip is behind"));
        assert!(reason.contains("local_height=7"));
        assert!(reason.contains("sync_target_height=9"));
    }

    #[test]
    fn transaction_submission_requires_ready_peer_on_public_networks() {
        let status = NodeStatus {
            network: Network::Testnet,
            block_count: 9,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x25; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x57; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 9,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics::default(),
            network_privacy: Default::default(),
        };

        let reason = NodeService::transaction_submission_sync_block_reason(&status)
            .expect("public network without ready peers should block tx submission");
        assert!(reason.contains("no ready network peers"));
        assert!(reason.contains("peer_count=0"));

        let mut regnet = status;
        regnet.network = Network::Regnet;
        regnet.network_diagnostics.safe_to_mine = true;
        regnet.network_diagnostics.safe_to_serve = true;
        regnet.network_diagnostics.chain_validation_status.clear();
        assert!(NodeService::transaction_submission_sync_block_reason(&regnet).is_none());
    }

    #[test]
    fn explicit_isolated_testnet_bootstrap_can_break_fresh_reset_deadlock() {
        let status = NodeStatus {
            network: Network::Testnet,
            block_count: 0,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x26; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x59; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 0,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                chain_validation_status: String::from("peer_tip_verification_wait"),
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };

        assert!(!NodeService::isolated_testnet_bootstrap_ready_with_override(&status, false));
        assert!(NodeService::isolated_testnet_bootstrap_ready_with_override(
            &status, true
        ));

        let mut unsafe_status = status;
        unsafe_status.network_diagnostics.pending_validation_blocks = 1;
        assert!(!NodeService::isolated_testnet_bootstrap_ready_with_override(&unsafe_status, true));
    }

    #[test]
    fn sendrawtransaction_accepts_canonical_raw_transaction_and_computes_fee() {
        let root = temp_data_dir("sendrawtransaction-accept");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                6,
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    seed_txid,
                    0,
                    seed_value,
                    seed_script.clone(),
                    0,
                    false,
                )],
            )
            .expect("seed spendable utxo");
        });

        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed raw transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        let raw_tx_hex = hex::encode(transaction.full_bytes());
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "sendrawtransaction",
            vec![raw_tx_hex],
        )));

        let RpcResponse::Command(command) = response else {
            panic!("unexpected sendrawtransaction response: {response:?}");
        };
        assert_eq!(command.command, "sendrawtransaction");
        assert_eq!(command.data["accepted"], true);
        assert_eq!(command.data["txid"], hex::encode(txid));
        assert_eq!(command.data["fee_atoms"], fee_atoms);
        assert_eq!(service.node_ref().mempool_len(), 1);
        assert!(service.node_ref().mempool_contains(&txid));
        let events = crate::notifications::recent_operator_events(Network::Regnet, 10)
            .expect("read transaction events");
        let event = events.last().expect("sent transaction event");
        assert_eq!(
            event.kind,
            crate::notifications::OperatorEventKind::SentTransaction
        );
        assert_eq!(
            event.detail_command.as_deref(),
            Some(format!("getrawtransaction {}", hex::encode(txid)).as_str())
        );
    }

    #[test]
    fn wallet_scan_snapshot_filters_server_side_and_excludes_mempool_spends() {
        let root = temp_data_dir("wallet-scan-snapshot");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        let wallet_digest = atho_core::address::payment_digest_from_locking_script(&seed_script)
            .expect("seed lock is a typed Lattice commitment");
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                6,
                node.tip_hash(),
                [
                    UtxoEntry::new(
                        Network::Regnet,
                        seed_txid,
                        0,
                        seed_value,
                        seed_script.clone(),
                        0,
                        false,
                    ),
                    UtxoEntry::new(
                        Network::Regnet,
                        [0x91; 48],
                        1,
                        123_456,
                        atho_core::address::falcon_locking_script(&[0x92; 32]).to_vec(),
                        0,
                        false,
                    ),
                ],
            )
            .expect("seed wallet and unrelated UTXOs");
        });
        let addresses = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: encode_base56_address(Network::Regnet, &wallet_digest),
        }];

        let RpcResponse::WalletScanSnapshot(before) =
            service.handle(RpcRequest::GetWalletScanSnapshot {
                addresses: addresses.clone(),
            })
        else {
            panic!("wallet snapshot response expected");
        };
        assert_eq!(before.height, 6);
        assert_eq!(before.scan_cursor, 0);
        assert_eq!(before.next_scan_cursor, None);
        assert_eq!(before.scanned_address_count, 1);
        assert_eq!(before.total_address_count, 1);
        assert_eq!(before.owned_unspent_outputs.len(), 1);
        assert_eq!(before.owned_unspent_outputs[0].txid, seed_txid);

        let unrelated_digest = [0x92; 32];
        let paged_addresses = [
            WalletHistoryAddress {
                payment_digest: unrelated_digest,
                address: encode_base56_address(Network::Regnet, &unrelated_digest),
            },
            WalletHistoryAddress {
                payment_digest: wallet_digest,
                address: encode_base56_address(Network::Regnet, &wallet_digest),
            },
        ];
        let RpcResponse::WalletScanSnapshot(first_page) =
            service.handle(RpcRequest::GetWalletScanSnapshotPage {
                addresses: paged_addresses[0..1].to_vec(),
                cursor: 0,
                limit: 1,
                total_address_count: paged_addresses.len(),
                result_cursor: 0,
                result_limit: WALLET_SCAN_RESULT_PAGE_LIMIT,
            })
        else {
            panic!("wallet page response expected");
        };
        assert_eq!(first_page.scan_cursor, 0);
        assert_eq!(first_page.next_scan_cursor, Some(1));
        assert_eq!(first_page.scanned_address_count, 1);
        assert_eq!(first_page.total_address_count, 2);
        assert_eq!(first_page.owned_unspent_outputs.len(), 1);
        assert_eq!(first_page.owned_unspent_outputs[0].txid, [0x91; 48]);

        let RpcResponse::WalletScanSnapshot(second_page) =
            service.handle(RpcRequest::GetWalletScanSnapshotPage {
                addresses: paged_addresses[1..2].to_vec(),
                cursor: first_page.next_scan_cursor.expect("second page"),
                limit: 1,
                total_address_count: 2,
                result_cursor: 0,
                result_limit: WALLET_SCAN_RESULT_PAGE_LIMIT,
            })
        else {
            panic!("wallet second page response expected");
        };
        assert_eq!(second_page.scan_cursor, 1);
        assert_eq!(second_page.next_scan_cursor, None);
        assert_eq!(second_page.owned_unspent_outputs.len(), 1);
        assert_eq!(second_page.owned_unspent_outputs[0].txid, seed_txid);

        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed wallet spend");
        let pending_txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        service.sandbox_with_node_mut(|node| {
            node.submit_transaction(MempoolEntry::new(transaction, fee_atoms))
                .expect("admit wallet spend");
        });

        let RpcResponse::WalletScanSnapshot(after) =
            service.handle(RpcRequest::GetWalletScanSnapshot { addresses })
        else {
            panic!("wallet snapshot response expected after mempool spend");
        };
        assert!(after.owned_unspent_outputs.is_empty());
        assert_ne!(after.mempool_fingerprint, before.mempool_fingerprint);
        assert_eq!(after.height, before.height);
        assert_eq!(after.tip_hash, before.tip_hash);
        assert!(after.activity.iter().any(|entry| {
            entry.pending && entry.kind == WalletActivityKind::Sent && entry.txid == pending_txid
        }));
    }

    #[test]
    fn wallet_scan_snapshot_pages_results_for_one_large_address() {
        let root = temp_data_dir("wallet-scan-result-pages");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let wallet_digest = [0xa5; 32];
        let utxos = (0..=WALLET_SCAN_RESULT_PAGE_LIMIT)
            .map(|index| {
                let mut txid = [0xa5; 48];
                txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
                UtxoEntry::new(
                    Network::Regnet,
                    txid,
                    0,
                    1_000,
                    atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
                    0,
                    false,
                )
            })
            .collect::<Vec<_>>();
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(6, node.tip_hash(), utxos)
                .expect("seed large wallet UTXO set");
        });
        let addresses = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: encode_base56_address(Network::Regnet, &wallet_digest),
        }];

        let RpcResponse::WalletScanSnapshot(first) =
            service.handle(RpcRequest::GetWalletScanSnapshotPage {
                addresses: addresses.clone(),
                cursor: 0,
                limit: 1,
                total_address_count: 1,
                result_cursor: 0,
                result_limit: WALLET_SCAN_RESULT_PAGE_LIMIT,
            })
        else {
            panic!("first wallet result page expected");
        };
        assert_eq!(
            first.owned_unspent_outputs.len(),
            WALLET_SCAN_RESULT_PAGE_LIMIT
        );
        assert_eq!(
            first.next_result_cursor,
            Some(WALLET_SCAN_RESULT_PAGE_LIMIT)
        );
        assert_eq!(first.next_scan_cursor, None);
        assert_eq!(
            first.total_owned_unspent_output_count,
            WALLET_SCAN_RESULT_PAGE_LIMIT + 1
        );
        assert_eq!(first.total_owned_unspent_atoms, 1_025_000);
        assert_eq!(first.total_consensus_spendable_atoms, 1_025_000);
        assert_eq!(first.total_default_policy_spendable_atoms, 1_025_000);

        let RpcResponse::WalletScanSnapshot(second) =
            service.handle(RpcRequest::GetWalletScanSnapshotPage {
                addresses,
                cursor: 0,
                limit: 1,
                total_address_count: 1,
                result_cursor: first.next_result_cursor.expect("second result page"),
                result_limit: WALLET_SCAN_RESULT_PAGE_LIMIT,
            })
        else {
            panic!("second wallet result page expected");
        };
        assert_eq!(second.owned_unspent_outputs.len(), 1);
        assert_eq!(second.result_cursor, WALLET_SCAN_RESULT_PAGE_LIMIT);
        assert_eq!(second.next_result_cursor, None);
        assert_eq!(second.total_owned_unspent_output_count, 1_025);
        assert_eq!(second.total_owned_unspent_atoms, 1_025_000);
    }

    #[test]
    fn parse_raw_transaction_hex_rejects_trailing_bytes_noncanonical_encoding() {
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed transaction");
        let mut raw = transaction.full_bytes();
        raw.push(0);

        let error = parse_raw_transaction_hex(&hex::encode(raw)).unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("not valid canonical full transaction bytes")
                || rendered.contains("not canonical full transaction encoding"),
            "unexpected raw transaction parse error: {rendered}"
        );
    }

    #[test]
    fn sendrawtransaction_rejects_noncanonical_raw_transaction_bytes() {
        let root = temp_data_dir("sendrawtransaction-reject");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "sendrawtransaction",
            vec![String::from("0001")],
        )));

        let RpcResponse::Error(error) = response else {
            panic!("unexpected noncanonical tx response: {response:?}");
        };
        assert!(error
            .details
            .as_deref()
            .unwrap_or_default()
            .contains("raw transaction"));
        assert_eq!(service.node_ref().mempool_len(), 0);
    }

    #[test]
    fn sendrawtransaction_rejects_legacy_lock_format() {
        let root = temp_data_dir("sendrawtransaction-legacy-lock");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                6,
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    seed_txid,
                    0,
                    seed_value,
                    seed_script.clone(),
                    0,
                    false,
                )],
            )
            .expect("seed spendable utxo");
        });

        let transaction = sign_seed_spend_with_output_lock(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
            vec![0x99],
        );
        let raw_tx_hex = hex::encode(transaction.full_bytes());
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "sendrawtransaction",
            vec![raw_tx_hex],
        )));

        let RpcResponse::Error(error) = response else {
            panic!("unexpected legacy-lock response: {response:?}");
        };
        let details = error.details.as_deref().unwrap_or_default();
        assert!(
            details.contains("ATHO-TX-015")
                || details.contains("legacy lock format rejected")
                || details.contains("Legacy Lock Format Rejected"),
            "unexpected legacy-lock rejection details: {details}"
        );
        assert_eq!(service.node_ref().mempool_len(), 0);
    }

    #[test]
    fn submitblock_accepts_canonical_raw_block_and_advances_tip() {
        let root = temp_data_dir("submitblock-accept");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();

        let candidate = service
            .node_ref()
            .build_candidate_block()
            .expect("candidate block");
        let block = Miner::new(1).solve_block(candidate);
        let block_hash = block.header.block_hash();
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitblock",
            vec![hex::encode(block.full_bytes())],
        )));

        let RpcResponse::Command(command) = response else {
            panic!("unexpected submitblock response: {response:?}");
        };
        assert_eq!(command.command, "submitblock");
        assert_eq!(command.data["accepted"], true);
        assert_eq!(command.data["block_hash"], hex::encode(block_hash));
        assert_eq!(service.node_ref().height(), 1);
        assert_eq!(service.node_ref().tip_hash(), block_hash);
        let events = crate::notifications::recent_operator_events(Network::Regnet, 10)
            .expect("read block events");
        let event = events.last().expect("mined block event");
        assert_eq!(
            event.kind,
            crate::notifications::OperatorEventKind::BlockMined
        );
        assert_eq!(
            event.detail_command.as_deref(),
            Some(format!("getblock {}", hex::encode(block_hash)).as_str())
        );
    }

    #[test]
    fn parse_raw_block_hex_rejects_trailing_bytes_noncanonical_encoding() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let candidate = service
            .node_ref()
            .build_candidate_block()
            .expect("candidate block");
        let block = Miner::new(1).solve_block(candidate);
        let mut raw = block.full_bytes();
        raw.push(0);

        let error = parse_raw_block_hex(&hex::encode(raw)).unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("not valid canonical full block bytes")
                || rendered.contains("not canonical full block encoding"),
            "unexpected raw block parse error: {rendered}"
        );
    }

    #[test]
    fn submitheader_accepts_next_header_against_known_parent() {
        let root = temp_data_dir("submitheader-accept");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();

        let candidate = service
            .node_ref()
            .build_candidate_block()
            .expect("candidate block");
        let header = Miner::new(1).solve_block(candidate).header;
        let header_hash = header.block_hash();
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitheader",
            vec![hex::encode(header.canonical_bytes())],
        )));

        let RpcResponse::Command(command) = response else {
            panic!("unexpected submitheader response: {response:?}");
        };
        assert_eq!(command.command, "submitheader");
        assert_eq!(command.data["accepted"], true);
        assert_eq!(command.data["header_hash"], hex::encode(header_hash));
        assert_eq!(command.data["best_header_height"], 1);
    }

    #[test]
    fn gethealth_warns_when_local_tip_is_behind_sync_target() {
        let status = NodeStatus {
            network: Network::Mainnet,
            block_count: 0,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [0x33; 48],
            tip_timestamp: 1_777_416_445,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0x44; 32],
            running: true,
            headers_synced: true,
            sync_best_height: 128,
            timestamp_status: BlockTimestampStatus {
                clock_safe_to_mine: true,
                ..BlockTimestampStatus::default()
            },
            network_diagnostics: NetworkDiagnostics {
                peer_count: 1,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        };
        assert!(!NodeService::chain_synced(&status));
        let warnings = NodeService::health_warnings(&status);
        assert_eq!(
            warnings,
            vec!["local chain tip is behind the advertised network target"]
        );
    }

    #[test]
    fn network_diagnostics_excludes_pending_outbound_sessions_from_connected_peer_counts() {
        let root = temp_data_dir("pending-peer-diagnostics");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service
            .p2p_open_outbound("8.8.8.8:9200")
            .expect("open pending outbound");

        let diagnostics = service.network_diagnostics();
        assert_eq!(diagnostics.peer_count, 0);
        assert_eq!(diagnostics.inbound_peer_count, 0);
        assert_eq!(diagnostics.outbound_peer_count, 0);
        assert_eq!(diagnostics.connecting_peer_count, 1);
        assert!(diagnostics.peers.is_empty());
        assert_eq!(diagnostics.connecting_peers.len(), 1);
        assert_eq!(diagnostics.connecting_peers[0].remote_addr, "8.8.8.8:9200");
        assert_eq!(
            diagnostics.connecting_peers[0].direction,
            NetworkPeerDirection::Outbound
        );
        assert!(!diagnostics.connecting_peers[0].handshake_ready);
    }

    #[test]
    fn execute_command_getblock_returns_human_readable_block_shape() {
        let root = temp_data_dir("command-getblock-shape");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let service = NodeService::new(NodeConfig::new(Network::Regnet));
        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "getblock",
            vec![String::from("0")],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "getblock");
        assert_eq!(command.data["header"]["network"], "atho-regnet");
        assert_eq!(command.data["transaction_count"], 1);
        assert!(command.data.get("fees_burned_atoms").is_none());
        assert!(command.data["transactions"][0]["outputs"][0]["locking_script_hex"].is_string());
    }

    #[test]
    fn execute_command_getblocktemplate_survives_invalid_mempool_entries() {
        let root = temp_data_dir("command-getblocktemplate-stale");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        service
            .orchestrator
            .runtime
            .node
            .mempool
            .insert_unchecked(MempoolEntry::new(
                Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![],
                    lock_time: 0,
                    witness: vec![],
                },
                0,
            ));

        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "getblocktemplate",
            Vec::new(),
        )));
        let RpcResponse::Command(command) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(command.command, "getblocktemplate");
        assert_eq!(command.data["block"]["transaction_count"], 1);
    }

    #[test]
    fn getgenesisinfo_exposes_founder_hash_metadata() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let response = service.execute_command(CommandInvocation::new("getgenesisinfo", vec![]));
        let RpcResponse::Command(command) = response else {
            panic!("expected command response");
        };
        let state = genesis::genesis_state(Network::Regnet);

        assert_eq!(command.data["network"], Network::Regnet.id());
        assert_eq!(command.data["genesis_hash"], hex::encode(state.block_hash));
        assert_eq!(
            command.data["coinbase_txid"],
            hex::encode(state.coinbase_txid)
        );
        assert_eq!(command.data["nonce"], state.block.header.nonce);
        assert!(command.data["message"].is_null());
        assert!(command.data["message_output_index"].is_null());
        assert_eq!(
            command.data["founders_hash_sha3_384"],
            hex::encode(BlockHeader::consensus_founders_hash_sha3_384())
        );
        assert_eq!(
            command.data["founders_hash_sha3_512"],
            hex::encode(BlockHeader::consensus_founders_hash_sha3_512())
        );
    }

    #[test]
    fn getgenesisinfo_exposes_the_complete_mainnet_inscription() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Mainnet));
        let value = service.command_getgenesisinfo(&[]).expect("genesis info");
        assert_eq!(value["message"], genesis::MAINNET_GENESIS_MESSAGE);
        assert_eq!(value["message_output_index"], 1);
        assert_eq!(
            value["genesis_hash"],
            hex::encode(genesis::genesis_hash(Network::Mainnet))
        );
        assert_eq!(
            genesis::genesis_block(Network::Mainnet).transactions[0].outputs[1].locking_script[4..],
            *genesis::MAINNET_GENESIS_MESSAGE.as_bytes()
        );
    }

    #[test]
    fn getreorginfo_reports_safe_baseline_without_events() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let response = service.execute_command(CommandInvocation::new("getreorginfo", vec![]));
        let RpcResponse::Command(command) = response else {
            panic!("expected command response");
        };

        assert_eq!(command.data["reorg_count"], 0);
        assert_eq!(command.data["retained_event_count"], 0);
        assert_eq!(
            command.data["settlement"]["automated_settlement_safe"],
            true
        );
        assert_eq!(command.data["settlement"]["status"], "ready");
        assert_eq!(
            command.data["settlement"]["operator_review_required"],
            false
        );
        assert_eq!(command.data["settlement"]["confirmations_remaining"], 0);
    }

    #[test]
    fn getchainchanges_advances_cursor_and_detects_stale_tip() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let block = service
            .orchestrator
            .runtime
            .node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine block for change feed");
        let response = service.execute_command(CommandInvocation::new("getchainchanges", vec![]));
        let RpcResponse::Command(command) = response else {
            panic!("expected chain change response");
        };

        assert_eq!(command.data["gap_detected"], false);
        assert_eq!(command.data["rescan_required"], false);
        assert_eq!(command.data["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(command.data["events"][0]["sequence"], 1);
        assert_eq!(command.data["events"][0]["kind"], "block_connected");
        assert_eq!(
            command.data["events"][0]["block_hash"],
            hex::encode(block.header.block_hash())
        );
        assert_eq!(command.data["next_after_sequence"], 1);

        let genesis_tip = hex::encode(genesis::genesis_hash(Network::Regnet));
        let response = service.execute_command(CommandInvocation::new(
            "getchainchanges",
            vec![String::from("0"), String::from("100"), genesis_tip],
        ));
        let RpcResponse::Command(command) = response else {
            panic!("expected continuity-checked change response");
        };
        assert_eq!(command.data["feed_continuous_from_known_tip"], true);
        assert_eq!(command.data["rescan_required"], false);
        assert_eq!(
            command.data["applied_tip"]["hash"],
            hex::encode(block.header.block_hash())
        );

        let stale_tip = hex::encode([0x55; 48]);
        let response = service.execute_command(CommandInvocation::new(
            "getchainchanges",
            vec![String::from("1"), String::from("100"), stale_tip],
        ));
        let RpcResponse::Command(command) = response else {
            panic!("expected stale-tip change response");
        };
        assert_eq!(command.data["events"].as_array().map(Vec::len), Some(0));
        assert_eq!(command.data["known_tip_is_canonical"], false);
        assert_eq!(command.data["feed_continuous_from_known_tip"], false);
        assert_eq!(command.data["rescan_required"], true);

        let response = service.execute_command(CommandInvocation::new(
            "getchainchanges",
            vec![
                String::from("99"),
                String::from("100"),
                hex::encode(block.header.block_hash()),
            ],
        ));
        let RpcResponse::Command(command) = response else {
            panic!("expected ahead-cursor change response");
        };
        assert_eq!(command.data["cursor_ahead"], true);
        assert_eq!(command.data["gap_detected"], true);
        assert_eq!(command.data["rescan_required"], true);
    }

    #[test]
    fn chain_change_replay_rejects_a_missing_connected_block() {
        use atho_storage::chain_events::{ChainEvent, ChainEventKind};

        let mut node = crate::node::Node::new(NodeConfig::new(Network::Regnet));
        let first = node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine first block");
        let second = node
            .mine_and_connect_candidate_block(&Miner::new(2))
            .expect("mine second block");
        let event = ChainEvent {
            sequence: 2,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            kind: ChainEventKind::BlockConnected,
            block_height: Some(second.header.height),
            block_hash: second.header.block_hash(),
            previous_block_hash: first.header.block_hash(),
            txid: [0; 48],
            reason: None,
            related_txid: [0; 48],
        };

        assert_eq!(
            replay_chain_events_from_tip(
                &node,
                genesis::genesis_hash(Network::Regnet),
                &[&event],
                false,
            ),
            None
        );
    }

    #[test]
    fn chain_change_replay_accepts_a_former_tip_through_disconnect_and_connect() {
        use atho_storage::chain_events::{ChainEvent, ChainEventKind};

        let mut node = crate::node::Node::new(NodeConfig::new(Network::Regnet));
        let winning = node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine winning block");
        let genesis_hash = genesis::genesis_hash(Network::Regnet);
        let former_tip = [0x92; 48];
        let disconnected = ChainEvent {
            sequence: 1,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            kind: ChainEventKind::BlockDisconnected,
            block_height: Some(1),
            block_hash: former_tip,
            previous_block_hash: genesis_hash,
            txid: [0; 48],
            reason: None,
            related_txid: [0; 48],
        };
        let connected = ChainEvent {
            sequence: 2,
            observed_at_unix: 1_700_000_001,
            network: Network::Regnet,
            kind: ChainEventKind::BlockConnected,
            block_height: Some(1),
            block_hash: winning.header.block_hash(),
            previous_block_hash: genesis_hash,
            txid: [0; 48],
            reason: None,
            related_txid: [0; 48],
        };

        assert_eq!(
            replay_chain_events_from_tip(&node, former_tip, &[&disconnected, &connected], false,),
            Some((1, winning.header.block_hash()))
        );
    }

    #[test]
    fn gettxspendingprevout_reports_mempool_spender_and_zero_conf_policy() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let previous_txid = [0x61; 48];
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                output_index: 7,
                unlocking_script: vec![0x11; atho_core::constants::ADDRESS_DIGEST_BYTES],
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![0x22; atho_core::constants::ADDRESS_DIGEST_BYTES],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let spending_txid = transaction.txid();
        service
            .orchestrator
            .runtime
            .node
            .mempool
            .insert_unchecked(MempoolEntry::new(transaction, 600));

        let response = service.execute_command(CommandInvocation::new(
            "gettxspendingprevout",
            vec![hex::encode(previous_txid), String::from("7")],
        ));
        let RpcResponse::Command(command) = response else {
            panic!("expected prevout-spender response");
        };
        assert_eq!(command.data["status"], "spent_in_mempool");
        assert_eq!(command.data["spending_txid"], hex::encode(spending_txid));
        assert_eq!(command.data["replacement_policy"], "disabled_first_seen");
        assert_eq!(command.data["zero_confirmation_safe"], false);
    }

    #[test]
    fn settlement_assurance_is_fail_closed_and_never_calls_coinbase_final() {
        let _enabled = EnvVarGuard::set_value(
            crate::settlement::ATHO_SETTLEMENT_ASSURANCE_ENABLED_ENV,
            "false",
        );
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let genesis = genesis::genesis_state(Network::Regnet);
        let assurance = service.settlement_assurance(genesis.coinbase_txid, None);

        assert!(assurance.canonical);
        assert_eq!(assurance.confirmations, 1);
        assert!(!assurance.fast_settlement_eligible);
        assert!(!assurance.consensus_finality);
        assert!(assurance
            .blockers
            .iter()
            .any(|blocker| blocker == "fast_settlement_disabled"));
        assert!(assurance
            .blockers
            .iter()
            .any(|blocker| blocker == "coinbase_not_fast_settlement_eligible"));

        let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "getsettlementassurance",
            vec![hex::encode(genesis.coinbase_txid)],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("expected settlement assurance command response");
        };
        assert_eq!(command.data["consensus_finality"], false);
        assert_eq!(command.data["fast_settlement_eligible"], false);
    }

    #[test]
    fn partial_work_receipt_is_verified_but_never_changes_chainwork() {
        let _share_bits =
            EnvVarGuard::set_value(crate::settlement::ATHO_SETTLEMENT_MIN_SHARE_BITS_ENV, "12");
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let original_tip = service.node_ref().tip_hash();
        let original_chainwork = service.node_ref().chainwork_bytes();
        let mut candidate = service
            .node_ref()
            .build_candidate_block()
            .expect("candidate");
        let share_target = crate::pool::share_target_from_leading_zero_bits(12).unwrap();
        loop {
            if pow::meets_target(&candidate.header.block_hash(), &share_target) {
                break;
            }
            candidate.header.nonce = candidate.header.nonce.saturating_add(1);
        }
        let now = unix_timestamp();
        let receipt = PartialWorkReceipt {
            sequence: 0,
            receipt_version: 1,
            observed_at_unix: now,
            expires_at_unix: now + 120,
            network: Network::Regnet,
            pool_id: String::from("pool-test"),
            worker_fingerprint: String::from("worker-test"),
            share_hash: candidate.header.block_hash(),
            share_target,
            header: candidate.header,
        };
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitworkreceipt",
            vec![serde_json::to_string(&receipt).unwrap()],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("expected accepted work receipt: {response:?}");
        };
        assert_eq!(command.data["accepted"], true);
        assert_eq!(service.node_ref().tip_hash(), original_tip);
        assert_eq!(service.node_ref().chainwork_bytes(), original_chainwork);
        assert_eq!(
            service
                .node_ref()
                .settlement_evidence()
                .partial_work_receipts
                .len(),
            1
        );
    }

    #[test]
    fn observer_submission_enforces_allowlist_signature_and_canonical_view() {
        let keypair = atho_crypto::falcon::generate_from_seed(b"service-observer-test")
            .expect("observer keypair");
        let observer_config = serde_json::json!([{
            "observer_id": "observer-a",
            "network_group": "operator-a",
            "public_key_hex": hex::encode(keypair.public_key.as_bytes()),
        }])
        .to_string();
        let _observers = EnvVarGuard::set_value(
            crate::settlement::ATHO_SETTLEMENT_OBSERVERS_JSON_ENV,
            &observer_config,
        );
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let genesis = genesis::genesis_state(Network::Regnet);
        let now = unix_timestamp();
        let report = crate::settlement::sign_observer_report(
            ObserverReport {
                sequence: 0,
                report_version: 1,
                observed_at_unix: now,
                expires_at_unix: now + 120,
                network: Network::Regnet,
                observer_id: String::from("observer-a"),
                txid: genesis.coinbase_txid,
                block_height: 0,
                block_hash: genesis.block_hash,
                tip_height: 0,
                tip_hash: genesis.block_hash,
                chainwork: service
                    .node_ref()
                    .block_record_by_height(0)
                    .expect("genesis record")
                    .chainwork,
                conflict_observed: false,
                reorg_guard_safe: true,
                public_key: Vec::new(),
                signature: Vec::new(),
            },
            &keypair,
        )
        .expect("signed report");
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitobserverreport",
            vec![serde_json::to_string(&report).unwrap()],
        )));
        let RpcResponse::Command(command) = response else {
            panic!("expected accepted observer report: {response:?}");
        };
        assert_eq!(command.data["accepted"], true);
        assert_eq!(
            service
                .node_ref()
                .settlement_evidence()
                .observer_reports
                .len(),
            1
        );

        let replay = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitobserverreport",
            vec![serde_json::to_string(&report).unwrap()],
        )));
        assert!(matches!(replay, RpcResponse::Error(_)));

        let mut wrong_work = report.clone();
        wrong_work.observed_at_unix = wrong_work.observed_at_unix.saturating_add(1);
        wrong_work.expires_at_unix = wrong_work.expires_at_unix.saturating_add(1);
        wrong_work.chainwork[0] ^= 0x01;
        let wrong_work = crate::settlement::sign_observer_report(wrong_work, &keypair)
            .expect("signed mismatched chainwork report");
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitobserverreport",
            vec![serde_json::to_string(&wrong_work).unwrap()],
        )));
        assert!(matches!(response, RpcResponse::Error(_)));

        let mut tampered = report;
        tampered.reorg_guard_safe = false;
        let response = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitobserverreport",
            vec![serde_json::to_string(&tampered).unwrap()],
        )));
        assert!(matches!(response, RpcResponse::Error(_)));
        assert_eq!(
            service
                .node_ref()
                .settlement_evidence()
                .observer_reports
                .len(),
            1
        );
    }

    #[test]
    fn acknowledgereorg_requires_confirmation_and_mutable_dispatch() {
        let mut service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let unconfirmed = service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
            "acknowledgereorg",
            vec![String::from("1")],
        )));
        let RpcResponse::Error(error) = unconfirmed else {
            panic!("unconfirmed acknowledgement must fail");
        };
        assert!(error
            .details
            .as_deref()
            .is_some_and(|details| details.contains("requires confirmation")));

        let mut confirmed = CommandInvocation::new("acknowledgereorg", vec![String::from("1")]);
        confirmed.confirmed = true;
        let response = service.handle_mut(RpcRequest::ExecuteCommand(confirmed));
        let RpcResponse::Error(error) = response else {
            panic!("missing event must fail through mutable command dispatch");
        };
        assert!(error
            .details
            .as_deref()
            .is_some_and(|details| details.contains("is not retained")));
    }
}

fn sync_error_into_node(error: NodeSyncError) -> NodeError {
    match error {
        NodeSyncError::Node(error) => error,
        NodeSyncError::Protocol(error) => NodeError::P2pProtocol(error),
        NodeSyncError::Connection(error) => NodeError::P2pConnection(error),
    }
}

fn explorer_api_snapshot_path(network: Network) -> PathBuf {
    database_dir(network).join(EXPLORER_API_SNAPSHOT_FILENAME)
}

fn write_explorer_api_snapshot(
    path: &Path,
    snapshot: &ExplorerApiSnapshot,
) -> Result<(), std::io::Error> {
    let bytes = bincode::serialize(snapshot)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "snapshot_encode"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp_path = path.with_extension("tmp");
    let mut file = File::create(&temp_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(&temp_path, path)?;
    Ok(())
}

fn load_recent_block_records(
    node: &crate::node::Node,
    tip_height: u64,
    limit: usize,
) -> Option<Vec<BlockArchiveRecord>> {
    let span = limit.max(1) as u64;
    let start_height = tip_height.saturating_add(1).saturating_sub(span);
    let mut records = Vec::with_capacity((tip_height.saturating_sub(start_height) + 1) as usize);
    for height in start_height..=tip_height {
        records.push(node.block_record_by_height(height)?);
    }
    Some(records)
}

fn full_transaction_count(node: &crate::node::Node, tip_height: u64) -> Option<u64> {
    let mut total = 0u64;
    for height in 0..=tip_height {
        total = total.saturating_add(node.block_record_by_height(height)?.tx_count as u64);
    }
    Some(total)
}

fn estimated_hashrate_from_records(records: &[BlockArchiveRecord], window_blocks: usize) -> u64 {
    if window_blocks == 0 || records.len() < 2 {
        return 0;
    }
    let start = records
        .len()
        .saturating_sub(window_blocks.saturating_add(1));
    let window = &records[start..];
    if window.len() < 2 {
        return 0;
    }
    let elapsed = window
        .last()
        .map(|record| record.timestamp)
        .unwrap_or_default()
        .saturating_sub(
            window
                .first()
                .map(|record| record.timestamp)
                .unwrap_or_default(),
        );
    if elapsed == 0 {
        return 0;
    }
    let blocks = window
        .iter()
        .skip(1)
        .map(|record| Block {
            header: record.header(),
            transactions: Vec::new(),
            witnesses: Default::default(),
            fees_total_atoms: record.fees_total_atoms,
            fees_miner_atoms: record.fees_miner_atoms,
        })
        .collect::<Vec<_>>();
    let work_per_second = pow::accumulated_chain_work(&blocks) / num_bigint::BigUint::from(elapsed);
    u64::try_from(work_per_second).unwrap_or(u64::MAX)
}

fn average_block_time_from_records(records: &[BlockArchiveRecord], window_blocks: usize) -> u64 {
    if window_blocks == 0 || records.len() < 2 {
        return 0;
    }
    let start = records
        .len()
        .saturating_sub(window_blocks.saturating_add(1));
    let window = &records[start..];
    if window.len() < 2 {
        return 0;
    }
    let elapsed = window
        .last()
        .map(|record| record.timestamp)
        .unwrap_or_default()
        .saturating_sub(
            window
                .first()
                .map(|record| record.timestamp)
                .unwrap_or_default(),
        );
    ((elapsed as u128 * 1_000) / (window_blocks as u128)) as u64
}

fn diagnostic_peer_group(remote_addr: &str, default_port: u16) -> String {
    let Some(address) = parse_remote_addr(remote_addr, default_port) else {
        return remote_addr.to_ascii_lowercase();
    };
    let host = address.host.to_ascii_lowercase();
    let Ok(ip) = host.parse::<IpAddr>() else {
        return host;
    };
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("{}.{}.0.0/16", octets[0], octets[1])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!("{:x}:{:x}::/32", segments[0], segments[1])
        }
    }
}

fn diagnostic_peer_family(remote_addr: &str, default_port: u16) -> &'static str {
    let Some(address) = parse_remote_addr(remote_addr, default_port) else {
        return "dns";
    };
    match address.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "ipv4",
        Ok(IpAddr::V6(_)) => "ipv6",
        Err(_) => "dns",
    }
}

fn peer_health_is_active_anchor(
    health: Option<&PeerHealthRecord>,
    now_unix: u64,
    max_age_secs: u64,
) -> bool {
    health.is_some_and(|record| {
        record.is_anchor
            && record.quality_score >= 50
            && record
                .last_success_unix
                .is_some_and(|last| now_unix.saturating_sub(last) <= max_age_secs)
    })
}

fn peer_health_has_stale_repeated_failures(
    health: Option<&PeerHealthRecord>,
    now_unix: u64,
) -> bool {
    health.is_some_and(|record| {
        record.consecutive_failures >= 32
            && record.last_failure_unix.is_some_and(|failed_at| {
                record
                    .last_success_unix
                    .is_none_or(|succeeded_at| failed_at >= succeeded_at)
            })
            && record
                .last_success_unix
                .is_none_or(|last| now_unix.saturating_sub(last) >= 60 * 60)
    })
}

fn disconnect_is_peer_fault(reason: &str) -> bool {
    reason.starts_with("peer receive failed")
        || reason.starts_with("protocol disconnect")
        || reason.starts_with("peer resource limit exceeded")
}

fn external_address_manager_from_config(config: &NodeConfig) -> ExternalAddressManager {
    let mut manager = ExternalAddressManager::new(config.peers.advertise_mode);
    let now = unix_timestamp();
    if config.peers.advertise_mode == AdvertiseMode::Explicit {
        for endpoint in &config.peers.advertise_addresses {
            if endpoint.parse::<SocketAddr>().is_ok() {
                manager.add_explicit(endpoint.clone(), now);
            } else {
                manager.add_dns(endpoint.clone(), now);
            }
        }
    }
    manager
}

fn apply_external_address_status(
    output: &mut InboundConnectivityStatus,
    status: ExternalAddressStatus,
) {
    output.advertise_mode = status.advertise_mode.to_string();
    output.advertised_endpoint = status.advertised_endpoint;
    output.endpoint_source = status
        .endpoint_source
        .map(|source| source.as_str().to_string());
    output.endpoint_verified = status.endpoint_verified;
    output.endpoint_observers = status.endpoint_observers;
    output.last_verified_unix = status.last_verified_unix;
    output.endpoint_expires_at_unix = status.expires_at_unix;
}

fn unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_timestamp_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn parse_hash48(value: &str) -> Result<[u8; 48], atho_rpc::error::RpcError> {
    let bytes = hex::decode(value)
        .map_err(|_| atho_rpc::error::RpcError::invalid_request("expected 48-byte hex hash"))?;
    if bytes.len() != 48 {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "expected 48-byte hex hash",
        ));
    }
    let mut hash = [0u8; 48];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn parse_raw_transaction_hex(raw_tx_hex: &str) -> Result<Transaction, atho_rpc::error::RpcError> {
    let trimmed = raw_tx_hex.trim();
    let hex_value = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_value.is_empty() {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw transaction hex is empty",
        ));
    }
    if !hex_value.len().is_multiple_of(2) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw transaction hex must contain whole bytes",
        ));
    }
    if hex_value.len() / 2 > MAX_TRANSACTION_RAW_BYTES {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw transaction exceeds maximum standard transaction size",
        ));
    }
    if !hex_value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw transaction contains non-hex characters",
        ));
    }

    let bytes = hex::decode(hex_value).map_err(|_| {
        atho_rpc::error::RpcError::invalid_request("raw transaction contains invalid hex")
    })?;
    let transaction = Transaction::from_full_bytes(&bytes).ok_or_else(|| {
        atho_rpc::error::RpcError::invalid_request(
            "raw transaction is not valid canonical full transaction bytes",
        )
    })?;
    if transaction.full_bytes() != bytes {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw transaction is not canonical full transaction encoding",
        ));
    }
    Ok(transaction)
}

fn parse_raw_block_hex(raw_block_hex: &str) -> Result<Block, atho_rpc::error::RpcError> {
    let trimmed = raw_block_hex.trim();
    let hex_value = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_value.is_empty() {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw block hex is empty",
        ));
    }
    if !hex_value.len().is_multiple_of(2) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw block hex must contain whole bytes",
        ));
    }
    if hex_value.len() / 2 > MAX_BLOCK_RAW_BYTES {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw block exceeds maximum canonical block size",
        ));
    }
    if !hex_value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw block contains non-hex characters",
        ));
    }

    let bytes = hex::decode(hex_value).map_err(|_| {
        atho_rpc::error::RpcError::invalid_request("raw block contains invalid hex")
    })?;
    let block = Block::from_canonical_bytes(&bytes).ok_or_else(|| {
        atho_rpc::error::RpcError::invalid_request(
            "raw block is not valid canonical full block bytes",
        )
    })?;
    if block.full_bytes() != bytes {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw block is not canonical full block encoding",
        ));
    }
    Ok(block)
}

fn parse_raw_block_header_hex(
    raw_header_hex: &str,
) -> Result<BlockHeader, atho_rpc::error::RpcError> {
    let trimmed = raw_header_hex.trim();
    let hex_value = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex_value.is_empty() {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw header hex is empty",
        ));
    }
    if !hex_value.len().is_multiple_of(2) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw header hex must contain whole bytes",
        ));
    }
    if !hex_value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw header contains non-hex characters",
        ));
    }

    let bytes = hex::decode(hex_value).map_err(|_| {
        atho_rpc::error::RpcError::invalid_request("raw header contains invalid hex")
    })?;
    let header = BlockHeader::from_canonical_bytes(&bytes).ok_or_else(|| {
        atho_rpc::error::RpcError::invalid_request(
            "raw header is not valid canonical block header bytes",
        )
    })?;
    if header.canonical_bytes() != bytes {
        return Err(atho_rpc::error::RpcError::invalid_request(
            "raw header is not canonical block header encoding",
        ));
    }
    Ok(header)
}

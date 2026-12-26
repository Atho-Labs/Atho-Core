// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! RPC response payloads returned by the Atho node service.
use crate::command::CommandResponse;
use crate::error::RpcError;
use atho_core::block::Block;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_storage::utxo::UtxoEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTemplate {
    pub network: Network,
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub target: [u8; 48],
    pub active_block_limit_vbytes: u64,
    pub transaction_count: usize,
    pub fees_atoms: u64,
    pub block: Block,
}

impl BlockTemplate {
    pub fn header_bytes_without_nonce(&self) -> Vec<u8> {
        self.block.header.canonical_bytes_without_nonce()
    }

    pub fn nonce_offset_bytes(&self) -> usize {
        self.block.header.canonical_size_bytes_without_nonce()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolInfo {
    pub transaction_count: usize,
    pub total_fee_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolTransactionSummary {
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    /// Sum of every transaction output. This is chain-visible transaction
    /// volume, not a claim about the sender's net wallet debit.
    pub output_amount_atoms: u64,
    pub fee_atoms: u64,
    pub vsize_bytes: u64,
    pub received_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolPage {
    #[serde(with = "serde_big_array::BigArray")]
    pub fingerprint: [u8; 32],
    pub cursor: usize,
    pub next_cursor: Option<usize>,
    pub total_transactions: usize,
    pub entries: Vec<MempoolTransactionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolFeeEstimate {
    pub min_fee_rate_atoms_per_vbyte: u64,
    pub sample_size: usize,
    pub sample_limit: usize,
    pub block_vbytes: u64,
    pub max_lookahead_blocks: u64,
    pub max_scanned_vbytes: u64,
    pub mempool_tx_count: usize,
    pub mempool_vbytes_total: u64,
    pub mempool_blocks_estimated: u64,
    pub scanned_tx_count: usize,
    pub scanned_vbytes: u64,
    pub scan_limited_by: String,
    pub network_pressure: String,
    pub fee_rate_by_depth: FeeRateByDepth,
    pub suggestions: FeeSuggestions,
    pub avg_top_fee_rate_atoms_per_vbyte: u64,
    pub median_top_fee_rate_atoms_per_vbyte: u64,
    pub suggested_fee_rate_atoms_per_vbyte: u64,
    pub suggested_total_fee_atoms_for_vsize: u64,
    pub minimum_total_fee_atoms_for_vsize: u64,
    pub tx_vsize_used_for_estimate: u64,
    pub cache_age_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeRateByDepth {
    pub quarter_block: u64,
    pub half_block: u64,
    pub one_block: u64,
    pub two_blocks: u64,
    pub three_blocks: u64,
    pub six_blocks: u64,
    pub twelve_blocks: u64,
    pub twenty_five_blocks: u64,
    pub fifty_blocks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSuggestion {
    pub label: String,
    pub fee_rate_atoms_per_vbyte: u64,
    pub total_fee_atoms: u64,
    pub estimated_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSuggestions {
    pub minimum: FeeSuggestion,
    pub economy: FeeSuggestion,
    pub normal: FeeSuggestion,
    pub priority: FeeSuggestion,
    pub fast: FeeSuggestion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolSpentInput {
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub output_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletActivityKind {
    Mined,
    Received,
    Sent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalletActivityStatus {
    Pending,
    #[default]
    Confirmed,
    Reorged,
    Conflicted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletActivityOutput {
    pub address: String,
    pub amount_atoms: u64,
    pub wallet_owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletActivityEntry {
    pub height: u64,
    /// Block time for confirmed entries; first-seen or reorg-observed time otherwise.
    #[serde(default)]
    pub timestamp_unix: Option<u64>,
    /// Wallet-owned receiving addresses involved in this transaction.
    #[serde(default)]
    pub wallet_addresses: Vec<String>,
    /// Known output addresses outside this wallet. A UTXO has no single authenticated sender.
    #[serde(default)]
    pub external_output_addresses: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<WalletActivityOutput>,
    #[serde(default)]
    pub fee_atoms: Option<u64>,
    #[serde(default)]
    pub reorg_details: Option<String>,
    #[serde(default)]
    pub pending: bool,
    #[serde(default)]
    pub status: WalletActivityStatus,
    #[serde(default)]
    pub confirmations: u64,
    #[serde(default = "default_wallet_settlement_confirmations")]
    pub settlement_confirmations_required: u64,
    #[serde(default)]
    pub settlement_eligible: bool,
    #[serde(default)]
    pub settlement_quarantined: bool,
    #[serde(default)]
    pub settlement_quarantine_reason: Option<String>,
    #[serde(default)]
    pub fast_settlement_eligible: bool,
    #[serde(default)]
    pub fast_settlement_status: Option<String>,
    pub kind: WalletActivityKind,
    pub label: String,
    pub amount_atoms: i128,
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
}

fn default_wallet_settlement_confirmations() -> u64 {
    atho_core::constants::DEFAULT_WALLET_MIN_CONFIRMATIONS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletScanSnapshot {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub tip_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub mempool_fingerprint: [u8; 32],
    pub scan_cursor: usize,
    pub next_scan_cursor: Option<usize>,
    #[serde(default)]
    pub result_cursor: usize,
    #[serde(default)]
    pub next_result_cursor: Option<usize>,
    pub scanned_address_count: usize,
    pub total_address_count: usize,
    /// Confirmed addresses in this scan page that have ever received an
    /// on-chain output, including outputs that have since been spent.
    #[serde(default)]
    pub used_payment_digests: Vec<[u8; 32]>,
    /// Totals for the complete scanned address page, before result pagination.
    #[serde(default)]
    pub total_owned_unspent_output_count: usize,
    #[serde(default)]
    pub total_owned_unspent_atoms: u128,
    #[serde(default)]
    pub total_consensus_spendable_atoms: u128,
    #[serde(default)]
    pub total_default_policy_spendable_atoms: u128,
    #[serde(default)]
    pub total_activity_count: usize,
    pub owned_unspent_outputs: Vec<UtxoEntry>,
    pub activity: Vec<WalletActivityEntry>,
    pub activity_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkPeerDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkPeerDiagnostics {
    pub remote_addr: String,
    pub direction: NetworkPeerDirection,
    pub roles: Vec<String>,
    pub handshake_ready: bool,
    pub best_height: Option<u64>,
    pub protocol_version: Option<u32>,
    pub services: Option<u64>,
    pub user_agent: Option<String>,
    pub ruleset_version: Option<u32>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub last_send_unix: Option<u64>,
    pub last_receive_unix: Option<u64>,
    pub node_id_hex: Option<String>,
    pub node_public_key_hex: Option<String>,
    pub node_identity_status: Option<String>,
    pub quality_score: Option<u32>,
    pub consecutive_failures: Option<u32>,
    pub is_anchor: bool,
    pub successful_sessions: u64,
    pub useful_blocks: u64,
    pub useful_headers: u64,
    pub useful_transactions: u64,
    pub invalid_responses: u64,
    pub stalled_requests: u64,
    pub resource_limit_hits: u64,
    pub dropped_outbound_messages: u64,
    pub average_validation_latency_ms: Option<u64>,
}

impl Default for NetworkPeerDiagnostics {
    fn default() -> Self {
        Self {
            remote_addr: String::new(),
            direction: NetworkPeerDirection::Inbound,
            roles: Vec::new(),
            handshake_ready: false,
            best_height: None,
            protocol_version: None,
            services: None,
            user_agent: None,
            ruleset_version: None,
            bytes_sent: 0,
            bytes_received: 0,
            last_send_unix: None,
            last_receive_unix: None,
            node_id_hex: None,
            node_public_key_hex: None,
            node_identity_status: None,
            quality_score: None,
            consecutive_failures: None,
            is_anchor: false,
            successful_sessions: 0,
            useful_blocks: 0,
            useful_headers: 0,
            useful_transactions: 0,
            invalid_responses: 0,
            stalled_requests: 0,
            resource_limit_hits: 0,
            dropped_outbound_messages: 0,
            average_validation_latency_ms: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDiagnostics {
    pub peer_count: usize,
    pub inbound_peer_count: usize,
    pub outbound_peer_count: usize,
    pub full_relay_peer_count: usize,
    pub block_relay_peer_count: usize,
    pub sync_peer_count: usize,
    pub tx_relay_peer_count: usize,
    pub addr_relay_peer_count: usize,
    pub connecting_peer_count: usize,
    pub known_peer_count: usize,
    pub healthy_peer_count: usize,
    pub stale_peer_count: usize,
    pub banned_peer_count: usize,
    pub dns_seed_status: String,
    pub bootstrap_status: String,
    pub peer_discovery_status: String,
    pub last_getaddr_time_unix: Option<u64>,
    pub last_addr_received_time_unix: Option<u64>,
    pub peer_db_path: String,
    pub topology_health_score: u8,
    pub topology_warnings: Vec<String>,
    pub best_advertised_peer_height: u64,
    pub best_serviceable_peer_height: u64,
    pub unresolved_advertised_height: bool,
    pub inconsistent_peer_count: usize,
    pub healthy_sync_peer_count: usize,
    pub sync_warning: Option<String>,
    pub best_header_height: u64,
    pub best_downloaded_body_height: u64,
    pub best_validated_height: u64,
    pub best_connected_height: u64,
    pub latest_finalized_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub latest_finalized_hash: [u8; 48],
    pub pending_validation_blocks: usize,
    pub untrusted_downloaded_blocks: usize,
    pub untrusted_downloaded_bytes: usize,
    pub fast_download_enabled: bool,
    pub checkpoint_anchored_sync_enabled: bool,
    pub background_validation_enabled: bool,
    pub chain_validation_status: String,
    pub sync_mode: String,
    pub safe_to_mine: bool,
    pub safe_to_serve: bool,
    pub validation_lag_blocks: u64,
    pub max_fast_download_ahead: u64,
    pub max_untrusted_block_cache: usize,
    pub max_pending_validation_blocks: usize,
    pub sync_elapsed_secs: u64,
    pub downloaded_blocks_total: u64,
    pub downloaded_blocks_per_second_milli: u64,
    pub connected_blocks_total: u64,
    pub connected_blocks_per_second_milli: u64,
    pub chainstate_commit_latency_ewma_ms: u64,
    pub pending_download_blocks: usize,
    pub inflight_download_blocks: usize,
    pub pending_header_heights: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub peers: Vec<NetworkPeerDiagnostics>,
    pub connecting_peers: Vec<NetworkPeerDiagnostics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkPrivacyStatus {
    pub transport_encryption_required: bool,
    pub transport_version: u8,
    pub node_identity_auth_enabled: bool,
    pub node_id_hex: String,
    pub node_public_key_hex: String,
    pub node_identity_path: String,
    pub node_identity_created_at_unix: u64,
    pub private_identity_exportable: bool,
    pub directional_rekey_enabled: bool,
    pub rekey_after_records: u64,
    pub rekey_after_bytes: u64,
    pub encrypted_feature_negotiation: bool,
    pub tx_origin_batching_enabled: bool,
    pub tx_relay_jitter_ms: u64,
    pub authenticated_peer_count: usize,
    pub known_peer_identity_count: usize,
    pub status: String,
    pub warning: Option<String>,
    #[serde(default)]
    pub inbound_connectivity: InboundConnectivityStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InboundConnectivityStatus {
    pub listen_address: String,
    pub auto_port_mapping: bool,
    pub mapping_state: String,
    pub mapped_external_address: Option<String>,
    pub observed_public_inbound: bool,
    pub advertise_mode: String,
    pub advertised_endpoint: Option<String>,
    pub endpoint_source: Option<String>,
    pub endpoint_verified: bool,
    pub endpoint_observers: usize,
    pub last_verified_unix: Option<u64>,
    pub endpoint_expires_at_unix: Option<u64>,
}

impl Default for NetworkPrivacyStatus {
    fn default() -> Self {
        Self {
            transport_encryption_required: true,
            transport_version: 1,
            node_identity_auth_enabled: true,
            node_id_hex: String::new(),
            node_public_key_hex: String::new(),
            node_identity_path: String::new(),
            node_identity_created_at_unix: 0,
            private_identity_exportable: false,
            directional_rekey_enabled: true,
            rekey_after_records: 0,
            rekey_after_bytes: 0,
            encrypted_feature_negotiation: true,
            tx_origin_batching_enabled: true,
            tx_relay_jitter_ms: 0,
            authenticated_peer_count: 0,
            known_peer_identity_count: 0,
            status: String::from("unknown"),
            warning: None,
            inbound_connectivity: InboundConnectivityStatus::default(),
        }
    }
}

impl Default for NetworkDiagnostics {
    fn default() -> Self {
        Self {
            peer_count: 0,
            inbound_peer_count: 0,
            outbound_peer_count: 0,
            full_relay_peer_count: 0,
            block_relay_peer_count: 0,
            sync_peer_count: 0,
            tx_relay_peer_count: 0,
            addr_relay_peer_count: 0,
            connecting_peer_count: 0,
            known_peer_count: 0,
            healthy_peer_count: 0,
            stale_peer_count: 0,
            banned_peer_count: 0,
            dns_seed_status: String::new(),
            bootstrap_status: String::new(),
            peer_discovery_status: String::new(),
            last_getaddr_time_unix: None,
            last_addr_received_time_unix: None,
            peer_db_path: String::new(),
            topology_health_score: 0,
            topology_warnings: Vec::new(),
            best_advertised_peer_height: 0,
            best_serviceable_peer_height: 0,
            unresolved_advertised_height: false,
            inconsistent_peer_count: 0,
            healthy_sync_peer_count: 0,
            sync_warning: None,
            best_header_height: 0,
            best_downloaded_body_height: 0,
            best_validated_height: 0,
            best_connected_height: 0,
            latest_finalized_height: 0,
            latest_finalized_hash: [0; 48],
            pending_validation_blocks: 0,
            untrusted_downloaded_blocks: 0,
            untrusted_downloaded_bytes: 0,
            fast_download_enabled: false,
            checkpoint_anchored_sync_enabled: false,
            background_validation_enabled: false,
            chain_validation_status: String::new(),
            sync_mode: String::new(),
            safe_to_mine: false,
            safe_to_serve: false,
            validation_lag_blocks: 0,
            max_fast_download_ahead: 0,
            max_untrusted_block_cache: 0,
            max_pending_validation_blocks: 0,
            sync_elapsed_secs: 0,
            downloaded_blocks_total: 0,
            downloaded_blocks_per_second_milli: 0,
            connected_blocks_total: 0,
            connected_blocks_per_second_milli: 0,
            chainstate_commit_latency_ewma_ms: 0,
            pending_download_blocks: 0,
            inflight_download_blocks: 0,
            pending_header_heights: 0,
            bytes_sent: 0,
            bytes_received: 0,
            peers: Vec::new(),
            connecting_peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTimestampStatus {
    pub local_time_unix: u64,
    pub local_max_timestamp: u64,
    pub median_time_past: u64,
    pub next_block_min_timestamp: u64,
    pub next_block_max_timestamp: u64,
    pub clock_safe_to_mine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub network: Network,
    pub block_count: u64,
    /// Total bytes occupied by this network's node data directory.
    #[serde(default)]
    pub blockchain_size_bytes: u64,
    /// Whether this node supports bounded result pagination within a wallet
    /// address page. Older nodes decode as `false` and must not be reused by a
    /// current managed desktop client.
    #[serde(default)]
    pub wallet_scan_result_pagination: bool,
    #[serde(with = "serde_big_array::BigArray")]
    pub tip_hash: [u8; 48],
    pub tip_timestamp: u64,
    pub estimated_hashrate_hps: u64,
    pub mempool_count: usize,
    pub mempool_total_fee_atoms: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub mempool_fingerprint: [u8; 32],
    pub running: bool,
    pub headers_synced: bool,
    pub sync_best_height: u64,
    #[serde(default)]
    pub timestamp_status: BlockTimestampStatus,
    pub network_diagnostics: NetworkDiagnostics,
    pub network_privacy: NetworkPrivacyStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Keep response payloads inline to preserve the established serialized RPC shape.
#[allow(clippy::large_enum_variant)]
pub enum RpcResponse {
    BlockCount(u64),
    Network(String),
    NodeStatus(NodeStatus),
    BlockTemplate(BlockTemplate),
    BlockSubmitted {
        accepted: bool,
        #[serde(with = "serde_big_array::BigArray")]
        block_hash: [u8; 48],
    },
    TransactionSubmitted(#[serde(with = "serde_big_array::BigArray")] [u8; 48]),
    Utxos(Vec<UtxoEntry>),
    WalletActivity(Vec<WalletActivityEntry>),
    WalletScanSnapshot(WalletScanSnapshot),
    MempoolInfo(MempoolInfo),
    MempoolPage(MempoolPage),
    MempoolFeeEstimate(MempoolFeeEstimate),
    MempoolSpentInputs(Vec<MempoolSpentInput>),
    Transaction(Option<Transaction>),
    Command(CommandResponse),
    Error(RpcError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_status_decodes_before_inbound_connectivity_was_reported() {
        let mut value = serde_json::to_value(NetworkPrivacyStatus::default()).expect("serialize");
        value
            .as_object_mut()
            .expect("object")
            .remove("inbound_connectivity");
        let decoded: NetworkPrivacyStatus = serde_json::from_value(value).expect("old status");
        assert_eq!(
            decoded.inbound_connectivity,
            InboundConnectivityStatus::default()
        );
    }

    #[test]
    fn typed_error_response_is_stable() {
        assert_eq!(
            RpcResponse::Error(RpcError::invalid_request("bad request")),
            RpcResponse::Error(RpcError::invalid_request("bad request"))
        );
    }

    #[test]
    fn block_template_exposes_canonical_header_bytes() {
        let template = BlockTemplate {
            network: Network::Mainnet,
            height: 0,
            previous_block_hash: [0; 48],
            target: [0; 48],
            active_block_limit_vbytes: 1_000_000,
            transaction_count: 0,
            fees_atoms: 0,
            block: Block::default(),
        };

        assert_eq!(
            template.header_bytes_without_nonce(),
            template.block.header.canonical_bytes_without_nonce()
        );
        assert_eq!(
            template.nonce_offset_bytes(),
            template.block.header.canonical_size_bytes_without_nonce()
        );

        let json = serde_json::to_value(&template).expect("serialize block template");
        assert_eq!(json["active_block_limit_vbytes"], 1_000_000);
        assert!(json.get("active_block_limit_bytes").is_none());
    }

    #[test]
    fn peer_diagnostics_decode_responses_from_before_quality_metrics() {
        let json = r#"{
            "remote_addr":"127.0.0.1:9200",
            "direction":"Outbound",
            "roles":["SYNC_PEER"],
            "handshake_ready":true,
            "best_height":12,
            "protocol_version":1,
            "services":3,
            "user_agent":"Atho/1.0.0",
            "ruleset_version":1,
            "bytes_sent":100,
            "bytes_received":200,
            "last_send_unix":1700000000,
            "last_receive_unix":1700000001,
            "quality_score":90,
            "consecutive_failures":0
        }"#;

        let decoded: NetworkPeerDiagnostics =
            serde_json::from_str(json).expect("decode legacy diagnostics");
        assert_eq!(decoded.remote_addr, "127.0.0.1:9200");
        assert!(decoded.handshake_ready);
        assert!(!decoded.is_anchor);
        assert_eq!(decoded.useful_blocks, 0);
        assert_eq!(decoded.average_validation_latency_ms, None);
    }
}

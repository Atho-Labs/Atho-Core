// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Node sync notices and background synchronization bookkeeping.
use crate::dev;
use crate::error::NodeError;
use crate::mempool::MempoolEntry;
use crate::node::Node;
use crate::notifications;
use crate::validation::{finalize_witness_commit_refs, ValidationError};
use atho_core::block::{merkle_root_with_mutation, witness_root_with_mutation, Block, BlockHeader};
use atho_core::consensus::{pow, rules};
#[cfg(test)]
use atho_core::constants::{ADDRESS_DIGEST_BYTES, EXPAND_STEP_VBYTES, MIN_BLOCK_LIMIT_VBYTES};
use atho_core::constants::{
    MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT, MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS,
    POW_AVERAGING_WINDOW_BLOCKS, POW_MEDIAN_WINDOW_BLOCKS,
};
use atho_core::crypto::hash::sha3_384;
use atho_core::network::Network;
use atho_p2p::address_manager::normalized_peer_host;
use atho_p2p::config::network_params;
use atho_p2p::connection::{ConnectionDirection, ConnectionEvent, ConnectionManager};
use atho_p2p::downloader::{BlockDownloadScheduler, DownloadAssignment};
use atho_p2p::protocol::{
    compact_block_from_block, compact_short_id_key, compact_short_id_with_key, mempool_short_id,
    reconstruct_compact_block, serves_full_history, BlockTxnMessage, CompactBlockMessage,
    CompactBlockReconstruction, CompactTransactionLookup, GetBlockTxnMessage, Hash48,
    InventoryKind, InventoryVector, MempoolReconcileMessage, MessagePayload, NetworkMessage,
    PeerAddress, ProtocolError, LIMITED_HISTORY_MIN_BLOCKS, NODE_MEMPOOL_RECONCILIATION,
    NODE_NETWORK_LIMITED,
};
use atho_p2p::relay::RelayLoop;
use atho_p2p::sync::SyncState;
use atho_storage::chainstate::ChainSelectionOutcome;
use atho_storage::error::StorageError;
use atho_storage::settlement::CompetingForkStatus;
use bincode::Options;
use getrandom::getrandom;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const SYNC_METRICS_LOG_INTERVAL_SECS: u64 = 10;
const MAX_SIDE_BRANCH_BLOCKS: usize = 4_096;
const DEFAULT_REORG_DISK_CACHE_BYTES: usize = 1024 * 1024 * 1024;
#[cfg_attr(test, allow(dead_code))]
const MAX_REORG_DISK_CACHE_BLOCKS: usize = 16_384;
const MAX_PROPAGATION_SAMPLES: usize = 256;
const MAX_PENDING_COMPACT_BLOCKS: usize = 256;
/// FABLE-072: how many blocks nobody asked for, and that do not connect to
/// any block or header this node knows, may sit in the side-branch buffer.
const MAX_UNATTACHED_UNSOLICITED_BLOCKS: usize = 64;
/// Invalid-block verdicts remembered. Blocks only need PoW against their own
/// in-bounds target to reach validation, and the easiest bound is cheap, so
/// an attacker can mint invalid blocks freely; keep the newest verdicts only.
const MAX_TRACKED_INVALID_BLOCKS: usize = 8_192;
/// Connected/finalized states this far below the newest connected block are
/// dropped: every decision about them consults the node's chain index.
const RETAINED_CONNECTED_STATE_DEPTH: u64 = 2_048;
const CONNECTED_STATE_PRUNE_INTERVAL: usize = 1_024;
const PENDING_COMPACT_BLOCK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS: usize = 256;
const MAX_DATABASE_BATCH_BYTES: usize = 32 * 1024 * 1024;
const HISTORICAL_CONNECT_BATCH_MIN_BLOCKS: usize = 8;
const MAX_ORPHAN_PARENT_REQUESTS_PER_PASS: usize = 16;
const BRIDGE_PARENT_STAGE_LOOKAHEAD: u64 = 128;
const HISTORICAL_SOURCE_BACKOFF_SECS: u64 = 120;
const POST_HANDSHAKE_PROTOCOL_ERROR_SCORE: u32 = 50;
const ADDR_SPAM_MISBEHAVIOR_SCORE: u32 = 10;
const MALFORMED_BLOCK_BODY_MISBEHAVIOR_SCORE: u32 = 50;
const MALFORMED_COMPACT_RESPONSE_MISBEHAVIOR_SCORE: u32 = 25;
const PEER_UNSERVED_ADVERTISED_HEIGHT_REASON: &str = "terminal_headers_below_advertised";
const ADDR_DISCOVERY_INTERVAL_SECS: u64 = 5 * 60;
const ADDR_RELAY_INTERVAL_SECS: u64 = 5 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BlockValidationState {
    HeaderSeen,
    HeaderValidated,
    CheckpointAnchored,
    BodyRequested,
    BodyDownloaded,
    TempStoredUntrusted,
    ValidationQueued,
    FullyValidated,
    Connected,
    Finalized,
    Invalid,
}

impl BlockValidationState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::HeaderSeen => "HEADER_SEEN",
            Self::HeaderValidated => "HEADER_VALIDATED",
            Self::CheckpointAnchored => "CHECKPOINT_ANCHORED",
            Self::BodyRequested => "BODY_REQUESTED",
            Self::BodyDownloaded => "BODY_DOWNLOADED",
            Self::TempStoredUntrusted => "TEMP_STORED_UNTRUSTED",
            Self::ValidationQueued => "VALIDATION_QUEUED",
            Self::FullyValidated => "FULLY_VALIDATED",
            Self::Connected => "CONNECTED",
            Self::Finalized => "FINALIZED",
            Self::Invalid => "INVALID",
        }
    }

    fn is_body_downloaded(self) -> bool {
        matches!(
            self,
            Self::BodyDownloaded
                | Self::TempStoredUntrusted
                | Self::ValidationQueued
                | Self::FullyValidated
                | Self::Connected
                | Self::Finalized
        )
    }

    fn is_untrusted_pending_validation(self) -> bool {
        matches!(
            self,
            Self::BodyDownloaded | Self::TempStoredUntrusted | Self::ValidationQueued
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastDownloadDiagnostics {
    pub best_header_height: u64,
    pub best_downloaded_body_height: u64,
    pub best_validated_height: u64,
    pub best_connected_height: u64,
    pub latest_finalized_height: u64,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerSyncInconsistencySummary {
    pub best_advertised_peer_height: u64,
    pub best_serviceable_peer_height: u64,
    pub unresolved_advertised_height: bool,
    pub inconsistent_peer_count: usize,
    pub healthy_sync_peer_count: usize,
    pub sync_warning: Option<String>,
}

#[derive(Debug, Error)]
pub enum NodeSyncError {
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Connection(#[from] atho_p2p::connection::ConnectionError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncNotice {
    Ready { peer: String, best_height: u64 },
    Disconnected { peer: String, reason: String },
}

#[derive(Debug)]
pub struct NodeSync {
    network: Network,
    relay: RelayLoop,
    connections: ConnectionManager,
    downloader: BlockDownloadScheduler,
    mempool_snapshot_peers: BTreeSet<String>,
    side_branches: SideBranchPool,
    pending_compact_blocks: BTreeMap<[u8; 48], PendingCompactBlock>,
    /// Compact blocks whose missing transactions were requested, by block
    /// hash and peer. One late answer per request is tolerated (FABLE-081).
    compact_transaction_requests: VecDeque<([u8; 48], String)>,
    /// Buffered blocks that were not requested and do not connect to the
    /// known chain. Bounded, and not counted as pending validation work.
    unattached_unsolicited_blocks: BTreeSet<[u8; 48]>,
    compact_relay_performance: BTreeMap<String, CompactRelayPerformance>,
    pending_header_blocks: BTreeMap<u64, BTreeMap<[u8; 48], BTreeSet<String>>>,
    validated_headers: BTreeMap<[u8; 48], BlockHeader>,
    header_requests_started: BTreeMap<String, SystemTime>,
    addr_rate_windows: BTreeMap<String, AddrRateWindow>,
    last_addr_received_unix: Option<u64>,
    getaddr_last_sent_unix: BTreeMap<String, u64>,
    addr_relay_last_sent_unix: BTreeMap<String, u64>,
    last_observed_tip: Option<[u8; 48]>,
    last_block_progress_unix: u64,
    last_block_body_received_unix: u64,
    // Per-session download progress prevents a live peer from hiding another
    // peer that accepts GetData but never serves block bodies.
    peer_request_progress_unix: BTreeMap<String, u64>,
    historical_body_backoff_until: BTreeMap<String, u64>,
    last_sync_metrics_log_unix: u64,
    last_stale_recovery_unix: u64,
    stale_recovery_count: u64,
    last_bridge_gap_reconnect_unix: u64,
    last_bridge_parent_hedge: Option<([u8; 48], Instant)>,
    peer_sync_observations: BTreeMap<String, PeerSyncObservation>,
    block_validation_states: BTreeMap<[u8; 48], BlockValidationState>,
    invalid_block_order: VecDeque<[u8; 48]>,
    connected_marks_since_prune: usize,
    block_validation_heights: BTreeMap<[u8; 48], u64>,
    block_first_seen_at: BTreeMap<[u8; 48], SystemTime>,
    propagation_samples_ms: VecDeque<u64>,
    chainstate_commit_latency_ewma_ms: u64,
    sync_started_unix: u64,
    sync_start_height: u64,
    downloaded_blocks_total: u64,
}

#[derive(Debug, Clone)]
struct PendingCompactBlock {
    peer: String,
    message: CompactBlockMessage,
    /// Header-keyed short-id matches captured during the first reconstruction
    /// pass. This is bounded by the compact block's transaction count and
    /// avoids rescanning the entire mempool when missing transactions arrive.
    mempool_by_short_id: HashMap<u64, CompactMempoolCandidate>,
    overrides: BTreeMap<u32, atho_core::transaction::Transaction>,
    expected_indexes: Vec<u32>,
    received_at: SystemTime,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CompactRelayPerformance {
    attempts: u64,
    direct_reconstructions: u64,
    recovered_reconstructions: u64,
    full_block_fallbacks: u64,
}

impl CompactRelayPerformance {
    fn has_poor_overlap(self) -> bool {
        let successes = self
            .direct_reconstructions
            .saturating_add(self.recovered_reconstructions);
        self.attempts >= 4 && successes.saturating_mul(2) < self.attempts
    }
}

#[derive(Debug, Clone)]
struct SideBranchPool {
    blocks: BTreeMap<[u8; 48], SideBranchBlock>,
    children_by_parent: BTreeMap<[u8; 48], BTreeSet<[u8; 48]>>,
    total_size_bytes: usize,
    next_seen_order: u64,
    max_memory_blocks: usize,
    max_memory_bytes: usize,
    disk_cache: Option<SideBranchDiskCache>,
}

#[derive(Debug, Clone)]
struct SideBranchBlock {
    block: Arc<Block>,
    peers: BTreeSet<String>,
    first_seen_order: u64,
    last_seen_order: u64,
}

#[derive(Debug, Clone)]
struct SideBranchDiskCache {
    root: PathBuf,
    entries: BTreeMap<[u8; 48], SideBranchDiskEntry>,
    total_size_bytes: usize,
    max_size_bytes: usize,
    max_blocks: usize,
    next_access_order: u64,
}

#[derive(Debug, Clone, Copy)]
struct SideBranchDiskEntry {
    size_bytes: usize,
    last_access_order: u64,
}

#[derive(Debug, Clone, Default)]
struct PeerSyncObservation {
    advertised_best_height: Option<u64>,
    served_terminal_height: Option<u64>,
    inconsistency_count: u32,
    last_inconsistency_reason: Option<String>,
}

impl PeerSyncObservation {
    fn has_unserved_advertised_height(&self) -> bool {
        matches!(
            (self.advertised_best_height, self.served_terminal_height),
            (Some(advertised), Some(served)) if advertised > served
        ) && self.last_inconsistency_reason.is_some()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AddrRateWindow {
    window_start_unix: u64,
    messages: u32,
}

impl Default for SideBranchPool {
    fn default() -> Self {
        Self {
            blocks: BTreeMap::new(),
            children_by_parent: BTreeMap::new(),
            total_size_bytes: 0,
            next_seen_order: 0,
            max_memory_blocks: MAX_SIDE_BRANCH_BLOCKS,
            max_memory_bytes: usize::MAX,
            disk_cache: None,
        }
    }
}

impl SideBranchDiskCache {
    fn open(root: PathBuf, max_size_bytes: usize, max_blocks: usize) -> std::io::Result<Self> {
        fs::create_dir_all(&root)?;
        let mut cache = Self {
            root,
            entries: BTreeMap::new(),
            total_size_bytes: 0,
            max_size_bytes: max_size_bytes.max(MAX_BLOCK_RAW_BYTES),
            max_blocks: max_blocks.max(1),
            next_access_order: 0,
        };
        for entry in fs::read_dir(&cache.root)? {
            let entry = entry?;
            let path = entry.path();
            let Some(hash) = side_branch_hash_from_path(&path) else {
                continue;
            };
            let metadata = entry.metadata()?;
            let Ok(size_bytes) = usize::try_from(metadata.len()) else {
                let _ = fs::remove_file(path);
                continue;
            };
            if size_bytes == 0 || size_bytes > MAX_BLOCK_RAW_BYTES.saturating_add(1024 * 1024) {
                let _ = fs::remove_file(path);
                continue;
            }
            cache.next_access_order = cache.next_access_order.saturating_add(1);
            cache.entries.insert(
                hash,
                SideBranchDiskEntry {
                    size_bytes,
                    last_access_order: cache.next_access_order,
                },
            );
            cache.total_size_bytes = cache.total_size_bytes.saturating_add(size_bytes);
        }
        cache.enforce_limits();
        Ok(cache)
    }

    fn store(&mut self, block: &Block) -> std::io::Result<()> {
        let block_hash = block.header.block_hash();
        if self.entries.contains_key(&block_hash) {
            return Ok(());
        }
        let final_path = self.path_for_hash(&block_hash);
        let temporary_path = self.root.join(format!("{}.tmp", hex::encode(block_hash)));
        let file = File::create(&temporary_path)?;
        let mut writer = BufWriter::new(file);
        let encoded = bincode::DefaultOptions::new()
            .with_limit((MAX_BLOCK_RAW_BYTES.saturating_add(1024 * 1024)) as u64)
            .serialize_into(&mut writer, block);
        if let Err(error) = encoded {
            let _ = fs::remove_file(&temporary_path);
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error));
        }
        writer.flush()?;
        drop(writer);
        fs::rename(&temporary_path, &final_path)?;
        let size_bytes = usize::try_from(fs::metadata(&final_path)?.len())
            .map_err(|_| std::io::Error::other("side-branch cache file is too large"))?;
        self.next_access_order = self.next_access_order.saturating_add(1);
        self.entries.insert(
            block_hash,
            SideBranchDiskEntry {
                size_bytes,
                last_access_order: self.next_access_order,
            },
        );
        self.total_size_bytes = self.total_size_bytes.saturating_add(size_bytes);
        self.enforce_limits();
        Ok(())
    }

    fn load(&mut self, block_hash: &[u8; 48]) -> Option<Arc<Block>> {
        if !self.entries.contains_key(block_hash) {
            return None;
        }
        let file = match File::open(self.path_for_hash(block_hash)) {
            Ok(file) => file,
            Err(_) => {
                self.remove(block_hash);
                return None;
            }
        };
        let mut reader = BufReader::new(file);
        let block: Block = match bincode::DefaultOptions::new()
            .with_limit((MAX_BLOCK_RAW_BYTES.saturating_add(1024 * 1024)) as u64)
            .deserialize_from(&mut reader)
        {
            Ok(block) => block,
            Err(_) => {
                self.remove(block_hash);
                return None;
            }
        };
        if block.header.block_hash() != *block_hash || block.full_size_bytes() > MAX_BLOCK_RAW_BYTES
        {
            self.remove(block_hash);
            return None;
        }
        if let Some(entry) = self.entries.get_mut(block_hash) {
            self.next_access_order = self.next_access_order.saturating_add(1);
            entry.last_access_order = self.next_access_order;
        }
        Some(Arc::new(block))
    }

    fn remove(&mut self, block_hash: &[u8; 48]) {
        if let Some(entry) = self.entries.remove(block_hash) {
            self.total_size_bytes = self.total_size_bytes.saturating_sub(entry.size_bytes);
        }
        let _ = fs::remove_file(self.path_for_hash(block_hash));
    }

    fn enforce_limits(&mut self) {
        while self.entries.len() > self.max_blocks || self.total_size_bytes > self.max_size_bytes {
            let Some(oldest_hash) = self
                .entries
                .iter()
                .min_by_key(|(hash, entry)| (entry.last_access_order, **hash))
                .map(|(hash, _)| *hash)
            else {
                break;
            };
            self.remove(&oldest_hash);
        }
    }

    fn path_for_hash(&self, block_hash: &[u8; 48]) -> PathBuf {
        self.root.join(format!("{}.block", hex::encode(block_hash)))
    }
}

fn side_branch_hash_from_path(path: &Path) -> Option<[u8; 48]> {
    let file_name = path.file_name()?.to_str()?;
    let encoded = file_name.strip_suffix(".block")?;
    let decoded = hex::decode(encoded).ok()?;
    decoded.try_into().ok()
}

impl SideBranchPool {
    fn new(network: Network) -> Self {
        let limits = network_params(network).limits;
        let disk_limit = std::env::var("ATHO_REORG_DISK_CACHE_BYTES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(DEFAULT_REORG_DISK_CACHE_BYTES)
            .clamp(MAX_BLOCK_RAW_BYTES, 8 * 1024 * 1024 * 1024usize);
        #[cfg(not(test))]
        let disk_cache = SideBranchDiskCache::open(
            atho_storage::path::database_dir(network).join("reorg-cache"),
            disk_limit,
            MAX_REORG_DISK_CACHE_BLOCKS,
        )
        .map_err(|error| {
            let _ = dev::append_log("storage", &format!("reorg disk cache disabled: {error}"));
        })
        .ok();
        #[cfg(test)]
        let disk_cache = {
            let _ = disk_limit;
            None
        };
        Self {
            max_memory_blocks: limits.max_untrusted_block_cache.min(MAX_SIDE_BRANCH_BLOCKS),
            max_memory_bytes: limits.max_untrusted_block_cache_bytes,
            disk_cache,
            ..Self::default()
        }
    }

    fn insert(&mut self, peer: &str, block: Block) {
        self.insert_shared(peer, Arc::new(block));
    }

    fn insert_shared(&mut self, peer: &str, block: Arc<Block>) {
        let block_hash = block.header.block_hash();
        let previous_hash = block.header.previous_block_hash;
        self.next_seen_order = self.next_seen_order.saturating_add(1);
        let seen_order = self.next_seen_order;

        if let Some(entry) = self.blocks.get_mut(&block_hash) {
            entry.peers.insert(peer.to_string());
            entry.last_seen_order = seen_order;
            return;
        }

        let block_size = block.full_size_bytes();
        self.children_by_parent
            .entry(previous_hash)
            .or_default()
            .insert(block_hash);
        self.blocks.insert(
            block_hash,
            SideBranchBlock {
                block,
                peers: BTreeSet::from([peer.to_string()]),
                first_seen_order: seen_order,
                last_seen_order: seen_order,
            },
        );
        self.total_size_bytes = self.total_size_bytes.saturating_add(block_size);
        self.enforce_limit();
    }

    fn remove(&mut self, block_hash: &[u8; 48]) -> Option<Block> {
        self.remove_memory(block_hash, true)
            .map(|block| Arc::try_unwrap(block).unwrap_or_else(|shared| shared.as_ref().clone()))
    }

    fn remove_memory(&mut self, block_hash: &[u8; 48], remove_disk: bool) -> Option<Arc<Block>> {
        let entry = self.blocks.remove(block_hash)?;
        self.total_size_bytes = self
            .total_size_bytes
            .saturating_sub(entry.block.full_size_bytes());
        let previous_hash = entry.block.header.previous_block_hash;
        let remove_parent_entry =
            if let Some(children) = self.children_by_parent.get_mut(&previous_hash) {
                children.remove(block_hash);
                children.is_empty()
            } else {
                false
            };
        if remove_parent_entry {
            self.children_by_parent.remove(&previous_hash);
        }
        if remove_disk {
            if let Some(cache) = self.disk_cache.as_mut() {
                cache.remove(block_hash);
            }
        }
        Some(entry.block)
    }

    fn get(&self, block_hash: &[u8; 48]) -> Option<&Block> {
        self.blocks
            .get(block_hash)
            .map(|entry| entry.block.as_ref())
    }

    fn get_shared(&self, block_hash: &[u8; 48]) -> Option<Arc<Block>> {
        self.blocks
            .get(block_hash)
            .map(|entry| Arc::clone(&entry.block))
    }

    fn load_spilled(&mut self, block_hash: &[u8; 48]) -> Option<Arc<Block>> {
        self.disk_cache.as_mut()?.load(block_hash)
    }

    fn len(&self) -> usize {
        self.blocks.len()
    }

    fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    fn total_size_bytes(&self) -> usize {
        self.total_size_bytes
    }

    fn max_height(&self) -> Option<u64> {
        self.blocks
            .values()
            .map(|entry| entry.block.header.height)
            .max()
    }

    fn block_hashes(&self) -> Vec<[u8; 48]> {
        self.blocks.keys().copied().collect()
    }

    fn leaf_hashes(&self) -> Vec<[u8; 48]> {
        let leaves = self
            .blocks
            .keys()
            .filter(|hash| {
                self.children_by_parent
                    .get(*hash)
                    .is_none_or(BTreeSet::is_empty)
            })
            .copied()
            .collect::<Vec<_>>();
        if leaves.is_empty() {
            self.block_hashes()
        } else {
            leaves
        }
    }

    fn source_fingerprints_for_shared_branch(&self, branch: &[Arc<Block>]) -> Vec<String> {
        self.source_fingerprints_for_hashes(branch.iter().map(|block| block.header.block_hash()))
    }

    fn source_fingerprints_for_hashes(
        &self,
        hashes: impl IntoIterator<Item = [u8; 48]>,
    ) -> Vec<String> {
        let mut peers = BTreeSet::new();
        for hash in hashes {
            if let Some(entry) = self.blocks.get(&hash) {
                peers.extend(entry.peers.iter().cloned());
            }
        }
        peers
            .into_iter()
            .take(atho_storage::settlement::MAX_EVIDENCE_SOURCES)
            .map(|peer| hex::encode(&sha3_384(peer.as_bytes())[..12]))
            .collect()
    }

    fn remove_canonical_blocks(&mut self, node: &Node) {
        let canonical_hashes = self
            .blocks
            .keys()
            .filter(|hash| node.is_canonical_block(hash))
            .copied()
            .collect::<Vec<_>>();
        for hash in canonical_hashes {
            self.remove(&hash);
        }
    }

    fn remove_descendants_of(&mut self, parent_hash: &[u8; 48]) -> Vec<Block> {
        let mut stack = self
            .children_by_parent
            .get(parent_hash)
            .map(|children| children.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        let mut descendant_hashes = Vec::new();
        let mut visited = BTreeSet::new();
        while let Some(hash) = stack.pop() {
            if !visited.insert(hash) {
                continue;
            }
            if let Some(children) = self.children_by_parent.get(&hash) {
                stack.extend(children.iter().copied());
            }
            descendant_hashes.push(hash);
        }

        descendant_hashes
            .into_iter()
            .filter_map(|hash| self.remove(&hash))
            .collect()
    }

    fn enforce_limit(&mut self) {
        while self.blocks.len() > self.max_memory_blocks
            || self.total_size_bytes > self.max_memory_bytes
        {
            let Some(evict_hash) = self.eviction_candidate() else {
                break;
            };
            if let (Some(cache), Some(entry)) =
                (self.disk_cache.as_mut(), self.blocks.get(&evict_hash))
            {
                if let Err(error) = cache.store(entry.block.as_ref()) {
                    let _ = dev::append_log(
                        "storage",
                        &format!(
                            "failed to spill side-branch block hash={} error={error}",
                            short_hash(&evict_hash)
                        ),
                    );
                }
            }
            self.remove_memory(&evict_hash, false);
        }
    }

    fn eviction_candidate(&self) -> Option<[u8; 48]> {
        self.blocks
            .iter()
            .filter(|(hash, _)| {
                self.children_by_parent
                    .get(*hash)
                    .is_none_or(BTreeSet::is_empty)
            })
            .max_by_key(|(hash, entry)| {
                (
                    entry.block.header.height,
                    entry.last_seen_order,
                    entry.first_seen_order,
                    **hash,
                )
            })
            .map(|(hash, _)| *hash)
            .or_else(|| {
                self.blocks
                    .iter()
                    .max_by_key(|(hash, entry)| {
                        (
                            entry.block.header.height,
                            entry.last_seen_order,
                            entry.first_seen_order,
                            **hash,
                        )
                    })
                    .map(|(hash, _)| *hash)
            })
    }
}

fn shared_branch_work(branch: &[Arc<Block>]) -> num_bigint::BigUint {
    branch
        .iter()
        .fold(num_bigint::BigUint::default(), |work, block| {
            work + pow::block_proof(&block.header.difficulty_target_or_bits)
        })
}

fn shared_branch_is_preferred_over_current(node: &Node, branch: &[Arc<Block>]) -> bool {
    let Some(first) = branch.first() else {
        return false;
    };
    let Some(fork_height) = node.known_block_height(&first.header.previous_block_hash) else {
        return false;
    };
    if node.block_hash_by_height(fork_height) != Some(first.header.previous_block_hash) {
        return false;
    }
    let candidate_work = shared_branch_work(branch);
    node.canonical_suffix_work(fork_height)
        .is_some_and(|current_work| candidate_work > current_work)
}

fn runtime_pressure_divisor_for(used_bytes: usize, budget_bytes: usize) -> usize {
    if budget_bytes == 0 || used_bytes >= budget_bytes {
        16
    } else if used_bytes >= budget_bytes.saturating_mul(9) / 10 {
        8
    } else if used_bytes >= budget_bytes.saturating_mul(3) / 4 {
        4
    } else if used_bytes >= budget_bytes / 2 {
        2
    } else {
        1
    }
}

fn peer_can_serve_download_hash(
    ranges: &BTreeMap<String, (u64, u64)>,
    heights: &BTreeMap<[u8; 48], u64>,
    peer: &str,
    hash: &Hash48,
) -> bool {
    let Some(&(first_height, last_height)) = ranges.get(peer) else {
        // A real peer without an authenticated service snapshot is not a
        // historical source. Synthetic unit-test peers have no connection
        // handshake, so only that test fixture uses the permissive fallback.
        return cfg!(test);
    };
    if first_height == 0 {
        return heights
            .get(&hash.into_inner())
            .is_none_or(|height| *height <= last_height);
    }
    heights
        .get(&hash.into_inner())
        .is_some_and(|height| *height >= first_height && *height <= last_height)
}

fn count_historical_sources(ranges: &BTreeMap<String, (u64, u64)>, height: u64) -> usize {
    ranges
        .values()
        .filter(|&&(first, last)| first <= height && height <= last)
        .count()
}

fn advertised_download_history_range(
    services: Option<u64>,
    best_height: Option<u64>,
) -> (u64, u64) {
    match services {
        Some(services) if serves_full_history(services) => (0, best_height.unwrap_or(u64::MAX)),
        Some(services) if services & NODE_NETWORK_LIMITED != 0 => {
            let best = best_height.unwrap_or(0);
            (
                best.saturating_sub(LIMITED_HISTORY_MIN_BLOCKS)
                    .saturating_add(1),
                best,
            )
        }
        _ => (u64::MAX, 0),
    }
}

impl NodeSync {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            relay: RelayLoop::new(network),
            connections: ConnectionManager::new(network),
            downloader: BlockDownloadScheduler::default(),
            mempool_snapshot_peers: BTreeSet::new(),
            side_branches: SideBranchPool::new(network),
            pending_compact_blocks: BTreeMap::new(),
            compact_transaction_requests: VecDeque::new(),
            unattached_unsolicited_blocks: BTreeSet::new(),
            compact_relay_performance: BTreeMap::new(),
            pending_header_blocks: BTreeMap::new(),
            validated_headers: BTreeMap::new(),
            header_requests_started: BTreeMap::new(),
            addr_rate_windows: BTreeMap::new(),
            last_addr_received_unix: None,
            getaddr_last_sent_unix: BTreeMap::new(),
            addr_relay_last_sent_unix: BTreeMap::new(),
            last_observed_tip: None,
            last_block_progress_unix: 0,
            last_block_body_received_unix: 0,
            peer_request_progress_unix: BTreeMap::new(),
            historical_body_backoff_until: BTreeMap::new(),
            last_sync_metrics_log_unix: 0,
            last_stale_recovery_unix: 0,
            stale_recovery_count: 0,
            last_bridge_gap_reconnect_unix: 0,
            last_bridge_parent_hedge: None,
            peer_sync_observations: BTreeMap::new(),
            block_validation_states: BTreeMap::new(),
            invalid_block_order: VecDeque::new(),
            connected_marks_since_prune: 0,
            block_validation_heights: BTreeMap::new(),
            block_first_seen_at: BTreeMap::new(),
            propagation_samples_ms: VecDeque::new(),
            chainstate_commit_latency_ewma_ms: 0,
            sync_started_unix: now_unix(),
            sync_start_height: 0,
            downloaded_blocks_total: 0,
        }
    }

    pub fn prime(&mut self, node: &Node) {
        self.sync_started_unix = now_unix();
        self.sync_start_height = node.height();
        self.downloaded_blocks_total = 0;
        self.prime_relay_from_node_locator(node);
        self.update_sync_progress_watchdog(node);
    }

    pub fn sync_state(&self) -> &SyncState {
        self.relay.sync_state()
    }

    pub fn tip_stable_seconds(&self) -> u64 {
        if self.last_block_progress_unix == 0 {
            return 0;
        }
        now_unix().saturating_sub(self.last_block_progress_unix)
    }

    pub fn propagation_p99_ms(&self) -> u64 {
        if self.propagation_samples_ms.is_empty() {
            return 0;
        }
        let mut samples = self
            .propagation_samples_ms
            .iter()
            .copied()
            .collect::<Vec<_>>();
        samples.sort_unstable();
        let index = samples
            .len()
            .saturating_mul(99)
            .div_ceil(100)
            .saturating_sub(1);
        samples[index.min(samples.len() - 1)]
    }

    pub fn convergence_required_seconds(&self, base_secs: u64, max_secs: u64) -> u64 {
        let measured_secs = self.propagation_p99_ms().saturating_mul(2).div_ceil(1_000);
        base_secs.max(measured_secs).min(max_secs.max(base_secs))
    }

    pub fn accept_local_submitted_header(
        &mut self,
        node: &Node,
        header: &BlockHeader,
    ) -> Result<(), NodeSyncError> {
        let parent_height = self
            .known_header_height(node, &header.previous_block_hash)
            .ok_or(NodeSyncError::Protocol(
                ProtocolError::InvalidHeadersSequence,
            ))?;
        let expected_height = parent_height.saturating_add(1);
        if header.height != expected_height {
            return Err(NodeSyncError::Protocol(
                ProtocolError::InvalidHeadersSequence,
            ));
        }

        self.validate_contextual_headers(node, std::slice::from_ref(header))?;

        self.relay
            .reseed_locator_hashes(vec![Hash48::from(header.previous_block_hash)]);
        self.relay.accept_headers(std::slice::from_ref(header))?;
        self.mark_block_state(
            header.block_hash(),
            header.height,
            BlockValidationState::HeaderValidated,
        );
        Ok(())
    }

    pub fn connections(&self) -> &ConnectionManager {
        &self.connections
    }

    pub fn remove_peer_address(&mut self, remote_addr: &str) -> bool {
        self.connections.remove_address(remote_addr)
    }

    pub fn last_addr_received_unix(&self) -> Option<u64> {
        self.last_addr_received_unix
    }

    pub fn last_getaddr_time_unix(&self) -> Option<u64> {
        self.connections.last_getaddr_time_unix()
    }

    pub fn known_peer_count(&self) -> usize {
        self.connections.known_peer_count()
    }

    pub fn fresh_peer_count(&self) -> usize {
        self.connections.fresh_peer_count()
    }

    pub fn stale_peer_count(&self) -> usize {
        self.connections.stale_peer_count()
    }

    pub fn banned_peer_count(&self) -> usize {
        self.connections.banned_count()
    }

    pub fn peer_ban_remaining_secs(&self, remote_addr: &str) -> Option<u64> {
        self.connections.remaining_ban_secs(remote_addr)
    }

    pub fn peer_sync_inconsistency_summary(&self) -> PeerSyncInconsistencySummary {
        let mut summary = PeerSyncInconsistencySummary::default();
        let mut best_healthy_height = 0u64;
        for peer in self
            .connections
            .peer_snapshots()
            .into_iter()
            .filter(|peer| peer.handshake_ready)
        {
            let observation = self.peer_sync_observations.get(&peer.remote_addr);
            let advertised_height = observation
                .and_then(|observation| observation.advertised_best_height)
                .or(peer.best_height)
                .unwrap_or(0);
            let served_terminal_height =
                observation.and_then(|observation| observation.served_terminal_height);

            summary.best_advertised_peer_height =
                summary.best_advertised_peer_height.max(advertised_height);
            if let Some(served_terminal_height) = served_terminal_height {
                summary.best_serviceable_peer_height = summary
                    .best_serviceable_peer_height
                    .max(served_terminal_height);
            }

            if observation.is_some_and(PeerSyncObservation::has_unserved_advertised_height) {
                summary.inconsistent_peer_count = summary.inconsistent_peer_count.saturating_add(1);
            } else {
                summary.healthy_sync_peer_count = summary.healthy_sync_peer_count.saturating_add(1);
                best_healthy_height = best_healthy_height.max(advertised_height);
            }
        }

        summary.best_serviceable_peer_height = summary
            .best_serviceable_peer_height
            .max(best_healthy_height);
        summary.unresolved_advertised_height = summary.inconsistent_peer_count > 0
            && summary.best_advertised_peer_height > summary.best_serviceable_peer_height;
        if summary.unresolved_advertised_height {
            summary.sync_warning = Some(String::from("peer_advertised_unserved_height"));
        }
        summary
    }

    pub fn fast_download_diagnostics(&self, node: &Node) -> FastDownloadDiagnostics {
        let limits = network_params(self.network).limits;
        let finalized_checkpoint = node.finalized_checkpoint().ok().flatten();
        let latest_finalized_height = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.height)
            .unwrap_or(0);
        let latest_finalized_hash = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.block_hash)
            .unwrap_or([0; 48]);
        let best_connected_height = node.height();
        let best_downloaded_body_height = self
            .block_validation_states
            .iter()
            .filter(|(_, state)| state.is_body_downloaded())
            .filter_map(|(hash, _)| self.block_validation_heights.get(hash).copied())
            .max()
            .unwrap_or(best_connected_height)
            .max(
                self.side_branches
                    .max_height()
                    .unwrap_or(best_connected_height),
            )
            .max(best_connected_height);
        let pending_validation_blocks = self.pending_attached_validation_blocks(node);
        let validation_lag_blocks =
            best_downloaded_body_height.saturating_sub(best_connected_height);
        let fast_download_enabled = limits.enable_fast_body_download
            && limits.enable_checkpoint_anchored_sync
            && limits.enable_background_validation;
        let background_validation_enabled = limits.enable_background_validation;
        let unresolved_advertised_height = self.has_unresolved_advertised_height(node);
        let sync_peer_tip_verified = self.sync_peer_tip_verified();
        let safe_to_serve = self.chain_synced(node) && pending_validation_blocks == 0;
        let safe_to_mine = if limits.require_full_validation_before_mining {
            safe_to_serve
        } else {
            self.chain_synced(node)
        };
        let chain_validation_status = if unresolved_advertised_height {
            String::from("peer_advertised_unserved_height")
        } else if !sync_peer_tip_verified {
            String::from("peer_tip_verification_wait")
        } else if !self.sync_state().headers_synced {
            String::from("headers_syncing")
        } else if pending_validation_blocks > 0 && validation_lag_blocks > 0 {
            String::from("body_download_ahead")
        } else if best_connected_height < self.sync_state().best_height {
            String::from("validating_local_blocks")
        } else if safe_to_serve {
            String::from("synced")
        } else if !self.checkpoint_anchor_allows_fast_download(node) {
            String::from("checkpoint_anchor_wait")
        } else {
            String::from("partially_validated")
        };
        let sync_mode = if !fast_download_enabled {
            String::from("standard")
        } else if pending_validation_blocks > 0 {
            String::from("checkpoint_anchored_downloading")
        } else if best_connected_height < self.sync_state().best_height {
            String::from("checkpoint_anchored_validating")
        } else {
            String::from("near_tip")
        };
        let download_stats = self.downloader.stats();
        // Freeze the IBD average at the latest connected block so a completed
        // sync does not appear slower merely because the node is idle at tip.
        let rate_end_unix = self.last_block_progress_unix.max(self.sync_started_unix);
        let sync_elapsed_secs = rate_end_unix.saturating_sub(self.sync_started_unix).max(1);
        let connected_blocks_total = node.height().saturating_sub(self.sync_start_height);
        let per_second_milli = |count: u64| {
            count
                .saturating_mul(1_000)
                .saturating_div(sync_elapsed_secs)
        };

        FastDownloadDiagnostics {
            best_header_height: self.sync_state().best_height,
            best_downloaded_body_height,
            best_validated_height: best_connected_height,
            best_connected_height,
            latest_finalized_height,
            latest_finalized_hash,
            pending_validation_blocks,
            untrusted_downloaded_blocks: self.side_branches.len(),
            untrusted_downloaded_bytes: self.side_branches.total_size_bytes(),
            fast_download_enabled,
            checkpoint_anchored_sync_enabled: limits.enable_checkpoint_anchored_sync,
            background_validation_enabled,
            chain_validation_status,
            sync_mode,
            safe_to_mine,
            safe_to_serve,
            validation_lag_blocks,
            max_fast_download_ahead: limits.max_fast_download_ahead,
            max_untrusted_block_cache: limits.max_untrusted_block_cache,
            max_pending_validation_blocks: limits.max_pending_validation_blocks,
            sync_elapsed_secs,
            downloaded_blocks_total: self.downloaded_blocks_total,
            downloaded_blocks_per_second_milli: per_second_milli(self.downloaded_blocks_total),
            connected_blocks_total,
            connected_blocks_per_second_milli: per_second_milli(connected_blocks_total),
            chainstate_commit_latency_ewma_ms: self.chainstate_commit_latency_ewma_ms,
            pending_download_blocks: download_stats.pending_blocks,
            inflight_download_blocks: download_stats.inflight_blocks,
            pending_header_heights: self.pending_header_blocks.len(),
        }
    }

    pub fn has_peer(&self, remote_addr: &str) -> bool {
        self.connections.has_peer(remote_addr)
    }

    pub fn add_manual_peer(&mut self, remote_addr: impl Into<String>) {
        self.connections.add_manual_peer(remote_addr);
    }

    pub fn seed_peer_addresses(
        &mut self,
        addresses: &[PeerAddress],
    ) -> Result<Vec<PeerAddress>, NodeSyncError> {
        let public_source = !matches!(self.network, Network::Regnet);
        Ok(self
            .connections
            .note_gossip_addresses(addresses, public_source)?)
    }

    pub fn accept_inbound(&mut self, remote_addr: impl Into<String>) -> Result<(), NodeSyncError> {
        self.connections.accept_inbound(remote_addr)?;
        Ok(())
    }

    pub fn open_outbound(
        &mut self,
        remote_addr: impl Into<String>,
        node: &Node,
    ) -> Result<Vec<ConnectionEvent>, NodeSyncError> {
        let local_version = self.local_version_message(node);
        Ok(self.connections.open_outbound(remote_addr, local_version)?)
    }

    pub fn open_feeler_outbound(
        &mut self,
        remote_addr: impl Into<String>,
        node: &Node,
    ) -> Result<Vec<ConnectionEvent>, NodeSyncError> {
        let local_version = self.local_version_message(node);
        Ok(self
            .connections
            .open_feeler_outbound(remote_addr, local_version)?)
    }

    pub fn receive(
        &mut self,
        remote_addr: &str,
        message: NetworkMessage,
        node: &mut Node,
    ) -> Result<(Vec<ConnectionEvent>, Vec<SyncNotice>), NodeSyncError> {
        let local_version = self.local_version_message(node);
        let events = match self
            .connections
            .receive(remote_addr, message, &local_version)
        {
            Ok(events) => events,
            Err(atho_p2p::connection::ConnectionError::Protocol(error)) => {
                self.mempool_snapshot_peers.remove(remote_addr);
                self.refresh_sync_target_from_live_peers(node);
                return Ok((
                    Vec::new(),
                    vec![SyncNotice::Disconnected {
                        peer: remote_addr.to_string(),
                        reason: error.to_string(),
                    }],
                ));
            }
            Err(error) => return Err(error.into()),
        };
        match self.expand_events(events, node) {
            Ok(result) => Ok(result),
            Err(NodeSyncError::Protocol(error)) => {
                let banned = self.connections.record_misbehavior(
                    remote_addr.to_string(),
                    POST_HANDSHAKE_PROTOCOL_ERROR_SCORE,
                );
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "post-handshake protocol error peer={} banned={} error={}",
                        remote_addr, banned, error
                    ),
                );
                Err(NodeSyncError::Protocol(error))
            }
            Err(error) => Err(error),
        }
    }

    pub fn relay_block_message(&self, block: &Block) -> NetworkMessage {
        self.relay
            .relay_block(&block.header.block_hash(), block.transactions.len())
    }

    pub fn relay_transaction_message(&self, txid: [u8; 48]) -> NetworkMessage {
        self.relay.relay_transaction(&txid)
    }

    pub fn relay_compact_block_message(&self, block: &Block) -> NetworkMessage {
        NetworkMessage::new(
            self.network,
            MessagePayload::CompactBlock(compact_block_from_block(block)),
        )
    }

    pub fn selected_for_block_relay(&self, remote_addr: &str) -> bool {
        self.connections.selected_for_relay(
            remote_addr,
            network_params(self.network).limits.target_block_relay_peers,
            false,
        )
    }

    pub fn selected_for_transaction_relay(&self, remote_addr: &str) -> bool {
        self.connections.selected_for_relay(
            remote_addr,
            network_params(self.network).limits.target_tx_relay_peers,
            true,
        )
    }

    pub fn disconnect_peer(
        &mut self,
        remote_addr: &str,
        reason: String,
        node: &Node,
    ) -> Option<SyncNotice> {
        if !self.connections.disconnect(remote_addr) {
            return None;
        }
        self.note_peer_disconnected(remote_addr, node);
        Some(SyncNotice::Disconnected {
            peer: remote_addr.to_string(),
            reason,
        })
    }

    pub fn maintain_peer_sync(
        &mut self,
        remote_addr: &str,
        node: &mut Node,
    ) -> Result<Vec<ConnectionEvent>, NodeSyncError> {
        let mut outbound = Vec::new();
        self.prune_pending_compact_blocks();
        self.refresh_sync_target_from_live_peers(node);
        self.update_sync_progress_watchdog(node);
        self.prune_completed_download_work(node);
        // A receive pass intentionally connects only a bounded number of buffered
        // blocks. Keep draining those bounded batches during quiet network periods
        // so sync cannot wait for an unrelated message before making progress.
        self.process_buffered_branches_if_ready(Some(remote_addr), node, &mut outbound)?;
        self.log_sync_metrics_if_due(node);
        if self.maybe_drop_stale_unreachable_sync_target(node) {
            self.refresh_header_locator_from_node_if_needed(node);
        }
        if let Some(event) = self.header_timeout_disconnect_event(remote_addr, node) {
            outbound.push(event);
            return Ok(outbound);
        }
        if self.maybe_trigger_stale_recovery(remote_addr, node, &mut outbound) {
            return Ok(outbound);
        }
        if self.maybe_backoff_unresponsive_historical_source(remote_addr, node, &mut outbound) {
            return Ok(outbound);
        }
        if self.maybe_reconnect_stalled_bridge_peer(remote_addr, node, &mut outbound) {
            return Ok(outbound);
        }
        let stale_downloads = self
            .downloader
            .requeue_stale_inflight_for_peer(remote_addr, self.block_request_retry_timeout());
        if !stale_downloads.is_empty() {
            self.prioritize_pending_downloads_by_height();
            let first_hash = stale_downloads
                .first()
                .map(|download| short_hash(&download.hash.into_inner()))
                .unwrap_or_else(|| String::from("<none>"));
            let stalled_for = self
                .peer_request_progress_unix
                .get(remote_addr)
                .map(|last_progress| now_unix().saturating_sub(*last_progress))
                .unwrap_or_default();
            if stalled_for
                >= self
                    .block_request_retry_timeout()
                    .as_secs()
                    .saturating_mul(2)
            {
                // Timeout is an availability signal, not proof of malicious
                // behavior. Requeue the work and try a fresh connection/peer.
                let reason = format!(
                    "sync body stalled for {stalled_for}s peer={remote_addr} first_hash={first_hash}"
                );
                let _ = dev::append_log("p2p", &reason);
                outbound.push(ConnectionEvent::Disconnect {
                    peer: remote_addr.to_string(),
                    reason,
                });
                return Ok(outbound);
            }
            if self.historical_source_count(node.height().saturating_add(1)) <= 1 {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "sync maintenance retrying stale block requests in low-peer mode peer={} count={} first_hash={}",
                        remote_addr,
                        stale_downloads.len(),
                        first_hash
                    ),
                );
                self.heal_buffered_branch_parents(Some(remote_addr), node, &mut outbound);
                self.push_block_download_work_for_peer(remote_addr, node, &mut outbound);
                if self.should_rehydrate_headers_from_local_tip(remote_addr, node) {
                    self.prepare_header_rehydration_locator(node);
                    self.queue_getheaders(remote_addr, &mut outbound);
                }
                self.push_address_discovery_events(remote_addr, node, &mut outbound);
                return Ok(outbound);
            }
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "sync maintenance retrying timed out block requests peer={} count={} first_hash={}",
                    remote_addr,
                    stale_downloads.len(),
                    first_hash
                ),
            );
            self.heal_buffered_branch_parents(Some(remote_addr), node, &mut outbound);
            self.push_scheduled_block_requests(remote_addr, node, &mut outbound);
            if self.should_rehydrate_headers_from_local_tip(remote_addr, node) {
                self.prepare_header_rehydration_locator(node);
                self.queue_getheaders(remote_addr, &mut outbound);
            }
            self.push_address_discovery_events(remote_addr, node, &mut outbound);
            return Ok(outbound);
        }
        self.heal_buffered_branch_parents(Some(remote_addr), node, &mut outbound);
        self.push_block_download_work_for_peer(remote_addr, node, &mut outbound);
        // A full-history peer can join after a limited peer supplied the
        // headers. Reconsider the shared queue, including blocks originally
        // hinted only by that limited peer.
        self.push_scheduled_block_requests(remote_addr, node, &mut outbound);

        if self.should_rehydrate_headers_from_local_tip(remote_addr, node) {
            self.prepare_header_rehydration_locator(node);
            if self.queue_getheaders(remote_addr, &mut outbound) {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "sync maintenance requesting headers peer={} local_height={} target_height={}",
                        remote_addr,
                        node.height(),
                        self.sync_state().best_height
                    ),
                );
            }
        }
        self.push_address_discovery_events(remote_addr, node, &mut outbound);

        Ok(outbound)
    }

    fn ready_peer_count(&self) -> usize {
        self.connections
            .peer_snapshots()
            .into_iter()
            .filter(|peer| peer.handshake_ready)
            .count()
    }

    fn historical_source_count(&self, next_height: u64) -> usize {
        let ranges = self.available_download_history_ranges(next_height);
        if ranges.is_empty() && cfg!(test) {
            // Synthetic scheduler tests have no connection handshake.
            return self.downloader.stats().ready_peers;
        }
        count_historical_sources(&ranges, next_height)
    }

    fn block_request_retry_timeout(&self) -> Duration {
        Duration::from_millis(network_params(self.network).limits.block_request_timeout_ms)
    }

    fn headers_request_timeout(&self) -> Duration {
        Duration::from_millis(
            network_params(self.network)
                .limits
                .headers_request_timeout_ms,
        )
    }

    fn block_download_lookahead(&self) -> u64 {
        network_params(self.network).limits.block_download_lookahead
    }

    fn prune_completed_download_work(&mut self, node: &Node) {
        let pruned = self.downloader.prune_completed_where(|hash| {
            let hash = (*hash).into_inner();
            node.is_canonical_block(&hash) || node.block_by_hash(hash).is_some()
        });
        if pruned > 0 {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "sync maintenance pruned completed download work count={} local_height={}",
                    pruned,
                    node.height()
                ),
            );
        }
    }

    fn prioritize_pending_downloads_by_height(&mut self) {
        let heights = self.block_validation_heights.clone();
        self.downloader.sort_pending_by_key(|hash| {
            heights.get(&hash.into_inner()).copied().unwrap_or(u64::MAX)
        });
    }

    fn block_request_batch_limit(&self) -> usize {
        let limits = network_params(self.network).limits;
        let response_byte_capacity = limits
            .max_getdata_response_bytes
            .checked_div(MAX_BLOCK_RAW_BYTES)
            .unwrap_or(0)
            .max(1);
        limits
            .block_request_batch_limit
            .min(limits.max_block_responses_per_getdata)
            .min(response_byte_capacity)
            .max(1)
    }

    fn buffered_parent_bridge_active(&self, node: &Node) -> bool {
        if self.side_branches.is_empty()
            || self.pending_tip_validation_blocks(node) == 0
            || self.missing_buffered_parent_hashes(node).is_empty()
        {
            return false;
        }
        let stale_after = self.block_request_retry_timeout().as_secs().clamp(1, 2);
        now_unix().saturating_sub(self.last_block_progress_unix) >= stale_after
    }

    fn effective_max_requests_per_peer(&self, node: &Node) -> usize {
        let limit = network_params(self.network)
            .limits
            .max_requests_per_peer
            .max(1)
            // A large per-peer window lets a single slow response strand a
            // long run of blocks behind one missing parent. Four bounded
            // GetData batches keep serving work and retries responsive.
            .min(self.block_request_batch_limit().saturating_mul(4));
        let limit = if self.buffered_parent_bridge_active(node) {
            limit.min(MAX_ORPHAN_PARENT_REQUESTS_PER_PASS.max(1))
        } else {
            limit
        };
        limit
            .checked_div(self.runtime_pressure_divisor(node))
            .unwrap_or(0)
            .max(1)
    }

    fn effective_block_request_batch_limit(&self, node: &Node) -> usize {
        let limit = self.block_request_batch_limit();
        let limit = if self.buffered_parent_bridge_active(node) {
            limit.min(MAX_ORPHAN_PARENT_REQUESTS_PER_PASS.max(1))
        } else {
            limit
        };
        limit
            .checked_div(self.runtime_pressure_divisor(node))
            .unwrap_or(0)
            .max(1)
    }

    fn effective_scheduled_block_request_batch_limit(&self, node: &Node) -> usize {
        self.effective_block_request_batch_limit(node)
    }

    fn effective_max_blocks_in_flight(&self, node: &Node) -> usize {
        let limit = network_params(self.network)
            .limits
            .max_blocks_in_flight
            .max(1);
        let limit = if self.buffered_parent_bridge_active(node) {
            let peer_count = self
                .historical_source_count(node.height().saturating_add(1))
                .max(1);
            limit.min(self.effective_max_requests_per_peer(node) * peer_count)
        } else {
            limit
        };
        limit
            .checked_div(self.runtime_pressure_divisor(node))
            .unwrap_or(0)
            .max(1)
    }

    fn pending_compact_memory_bytes(&self) -> usize {
        self.pending_compact_blocks
            .values()
            .fold(0usize, |total, pending| {
                let prefilled = pending
                    .message
                    .prefilled_transactions
                    .iter()
                    .fold(0usize, |bytes, entry| {
                        bytes.saturating_add(entry.transaction.full_size_bytes())
                    });
                let overrides = pending
                    .overrides
                    .values()
                    .fold(0usize, |bytes, transaction| {
                        bytes.saturating_add(transaction.full_size_bytes())
                    });
                total
                    .saturating_add(prefilled)
                    .saturating_add(overrides)
                    .saturating_add(
                        pending
                            .message
                            .short_ids
                            .len()
                            .saturating_mul(std::mem::size_of::<u64>()),
                    )
                    .saturating_add(
                        pending
                            .expected_indexes
                            .len()
                            .saturating_mul(std::mem::size_of::<u32>()),
                    )
                    .saturating_add(pending.mempool_by_short_id.len().saturating_mul(
                        std::mem::size_of::<(u64, CompactMempoolCandidate)>().saturating_mul(2),
                    ))
            })
    }

    fn runtime_buffered_bytes(&self, node: &Node) -> usize {
        self.side_branches
            .total_size_bytes()
            .saturating_add(self.pending_compact_memory_bytes())
            .saturating_add(node.mempool_total_raw_bytes())
    }

    fn runtime_pressure_divisor(&self, node: &Node) -> usize {
        let memory_pressure = runtime_pressure_divisor_for(
            self.runtime_buffered_bytes(node),
            network_params(self.network).limits.max_runtime_buffer_bytes,
        );
        let commit_pressure = match self.chainstate_commit_latency_ewma_ms {
            0..=749 => 1,
            750..=1_999 => 2,
            2_000..=4_999 => 4,
            _ => 8,
        };
        memory_pressure.max(commit_pressure)
    }

    fn note_chainstate_commit_latency(&mut self, elapsed: Duration) {
        let sample_ms = elapsed.as_millis().max(1).min(u64::MAX as u128) as u64;
        self.chainstate_commit_latency_ewma_ms = if self.chainstate_commit_latency_ewma_ms == 0 {
            sample_ms
        } else {
            self.chainstate_commit_latency_ewma_ms
                .saturating_mul(7)
                .saturating_add(sample_ms)
                / 8
        };
    }

    fn bridge_parent_request_capacity_for_peer(&self, peer: &str) -> usize {
        let limit = network_params(self.network)
            .limits
            .max_requests_per_peer
            .max(1)
            .min(MAX_ORPHAN_PARENT_REQUESTS_PER_PASS.max(1));
        let inflight = self.downloader.peer_inflight_len(peer);
        limit.saturating_sub(inflight).max(1)
    }

    fn expand_events(
        &mut self,
        events: Vec<ConnectionEvent>,
        node: &mut Node,
    ) -> Result<(Vec<ConnectionEvent>, Vec<SyncNotice>), NodeSyncError> {
        let mut outbound = Vec::new();
        let mut notices = Vec::new();

        for event in events {
            match event {
                ConnectionEvent::Send { .. } => outbound.push(event),
                ConnectionEvent::Disconnect { peer, reason } => {
                    self.note_peer_disconnected(&peer, node);
                    notices.push(SyncNotice::Disconnected { peer, reason });
                }
                ConnectionEvent::Ready { peer, best_height } => {
                    if let Some(version) = self.connections.remote_version(&peer).cloned() {
                        self.relay.accept_version(peer.clone(), &version)?;
                    }
                    self.note_peer_advertised_height(&peer, best_height);
                    self.downloader.note_peer_ready(peer.clone());
                    self.record_peer_observation(node, &peer, best_height)?;
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "sync ready peer={} local_height={} peer_best_height={} target_height={} services={} full_history={}",
                            peer,
                            node.height(),
                            best_height,
                            self.sync_state().best_height,
                            self.connections.remote_version(&peer).map_or(0, |version| version.services),
                            self.connections.remote_version(&peer).is_some_and(|version| serves_full_history(version.services))
                        ),
                    );
                    notices.push(SyncNotice::Ready {
                        peer: peer.clone(),
                        best_height,
                    });
                    self.queue_getheaders(&peer, &mut outbound);
                }
                ConnectionEvent::Message { peer, message } => {
                    self.handle_message(&peer, message, node, &mut outbound)?;
                }
            }
        }

        self.maybe_request_mempool_snapshots(node, &mut outbound);
        Ok((outbound, notices))
    }

    fn refresh_sync_target_from_live_peers(&mut self, node: &Node) {
        self.note_local_tip_if_target_reached(node);
        for peer in self.connections.peer_snapshots() {
            if !peer.handshake_ready {
                continue;
            }
            if let (Some(height), Some(tip_hash)) = (peer.best_height, peer.tip_hash) {
                self.relay
                    .observe_tip_at(height, Some(tip_hash), peer.chainwork);
            }
        }
    }

    fn note_peer_disconnected(&mut self, peer: &str, node: &Node) {
        self.downloader.note_peer_disconnected(peer);
        self.mempool_snapshot_peers.remove(peer);
        self.header_requests_started.remove(peer);
        self.compact_relay_performance.remove(peer);
        self.getaddr_last_sent_unix.remove(peer);
        self.addr_relay_last_sent_unix.remove(peer);
        self.peer_sync_observations.remove(peer);
        self.peer_request_progress_unix.remove(peer);
        self.pending_compact_blocks
            .retain(|_, pending| pending.peer.as_str() != peer);
        // Buffered blocks are already marked received by the downloader. Keep
        // them across disconnects so a reconnect or another peer can still
        // complete the branch instead of leaving an unrecoverable gap.
        self.refresh_sync_target_from_live_peers(node);
    }

    fn note_local_chain_progress(&mut self, node: &Node) {
        self.note_local_tip_if_target_reached(node);
        for peer in self.connections.peer_snapshots() {
            if !peer.handshake_ready {
                continue;
            }
            if let (Some(height), Some(tip_hash)) = (peer.best_height, peer.tip_hash) {
                self.relay
                    .observe_tip_at(height, Some(tip_hash), peer.chainwork);
            }
        }
        self.mark_block_state(
            node.tip_hash(),
            node.height(),
            BlockValidationState::Connected,
        );
        self.mark_finalized_boundary(node);
        self.update_sync_progress_watchdog(node);
    }

    fn note_local_tip_if_target_reached(&mut self, node: &Node) {
        let local_tip = Some(Hash48::from(node.tip_hash()));
        let local_chainwork = Some(Hash48::from(node.chainwork_bytes()));
        if self
            .sync_state()
            .local_tip_satisfies_target(node.height(), local_tip, local_chainwork)
        {
            self.relay
                .note_local_tip_at(node.height(), local_tip, local_chainwork);
            // Keep the next getheaders request anchored at the connected tip.
            // During catch-up this runs only once the validated chain reaches
            // the known target, avoiding per-block locator rebuilds in IBD.
            self.reseed_locator_from_node(node);
        }
    }

    fn note_block_body_progress(&mut self, peer: &str, hash: [u8; 48], requested: bool) {
        self.last_block_body_received_unix = now_unix();
        if requested {
            self.peer_request_progress_unix
                .insert(peer.to_string(), now_unix());
            self.downloaded_blocks_total = self.downloaded_blocks_total.saturating_add(1);
            self.downloader.note_peer_delivery_progress(peer, hash);
        }
    }

    fn update_sync_progress_watchdog(&mut self, node: &Node) {
        let tip = node.tip_hash();
        if self.last_observed_tip != Some(tip) {
            self.last_observed_tip = Some(tip);
            self.last_block_progress_unix = now_unix();
        } else if self.last_block_progress_unix == 0 {
            self.last_block_progress_unix = now_unix();
        }
    }

    fn log_sync_metrics_if_due(&mut self, node: &Node) {
        if !dev::trace_logs_enabled() {
            return;
        }
        let now = now_unix();
        if now.saturating_sub(self.last_sync_metrics_log_unix) < SYNC_METRICS_LOG_INTERVAL_SECS {
            return;
        }

        let stats = self.downloader.stats();
        if self.chain_synced(node)
            && stats.pending_blocks == 0
            && stats.inflight_blocks == 0
            && self.pending_header_blocks.is_empty()
            && self.pending_compact_blocks.is_empty()
        {
            return;
        }

        self.last_sync_metrics_log_unix = now;
        let progress_age = now.saturating_sub(self.last_block_progress_unix);
        let body_age = if self.last_block_body_received_unix == 0 {
            0
        } else {
            now.saturating_sub(self.last_block_body_received_unix)
        };
        let finalized_checkpoint = node.finalized_checkpoint().ok().flatten();
        let finalized_height = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.height)
            .unwrap_or(0);
        let finalized_hash = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| short_hash(&checkpoint.block_hash))
            .unwrap_or_else(|| String::from("<none>"));
        let fast = self.fast_download_diagnostics(node);
        let _ = dev::append_trace_log(
            "p2p",
            &format!(
                "sync metrics local_height={} target_height={} headers_synced={} ready_peers={} pending_blocks={} inflight_blocks={} pending_header_heights={} side_branch_blocks={} pending_compact={} penalized_peers={} stale_recoveries={} last_progress_age_secs={} last_body_age_secs={} max_reorg_depth={} finalized_height={} finalized_hash={} sync_mode={} validation_status={} downloaded_body_height={} validation_lag={} pending_validation={} untrusted_bytes={} safe_to_mine={}",
                node.height(),
                self.sync_state().best_height,
                self.sync_state().headers_synced,
                stats.ready_peers,
                stats.pending_blocks,
                stats.inflight_blocks,
                self.pending_header_blocks.len(),
                self.side_branches.blocks.len(),
                self.pending_compact_blocks.len(),
                stats.penalized_peers,
                self.stale_recovery_count,
                progress_age,
                body_age,
                node.max_reorg_depth(),
                finalized_height,
                finalized_hash,
                fast.sync_mode,
                fast.chain_validation_status,
                fast.best_downloaded_body_height,
                fast.validation_lag_blocks,
                fast.pending_validation_blocks,
                fast.untrusted_downloaded_bytes,
                fast.safe_to_mine,
            ),
        );
    }

    fn maybe_drop_stale_unreachable_sync_target(&mut self, node: &Node) -> bool {
        let target_height = self.sync_state().best_height;
        if node.height() >= target_height {
            return false;
        }

        let live_peer_best_height = self
            .connections
            .peer_snapshots()
            .into_iter()
            .filter(|peer| peer.handshake_ready)
            .filter_map(|peer| peer.best_height)
            .max();
        let Some(live_best_height) = live_peer_best_height else {
            return false;
        };
        if live_best_height >= target_height {
            return false;
        }

        let stats = self.downloader.stats();
        if stats.pending_blocks != 0
            || stats.inflight_blocks != 0
            || !self.pending_header_blocks.is_empty()
            || !self.pending_compact_blocks.is_empty()
            || self.pending_attached_validation_blocks(node) != 0
        {
            return false;
        }

        let now = now_unix();
        let last_network_progress = self
            .last_block_progress_unix
            .max(self.last_block_body_received_unix);
        let stale_after = self
            .block_request_retry_timeout()
            .as_secs()
            .saturating_mul(8)
            .max(60);
        if now.saturating_sub(last_network_progress) < stale_after {
            return false;
        }

        self.relay.reset_sync_target_at(
            node.height(),
            Some(Hash48::from(node.tip_hash())),
            Some(live_best_height),
        );
        self.reseed_locator_from_node(node);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "dropped stale unreachable sync target old_target={} live_peer_target={} local_height={} stale_secs={}",
                target_height,
                live_best_height,
                node.height(),
                now.saturating_sub(last_network_progress)
            ),
        );
        true
    }

    fn live_peer_best_height(&self) -> Option<u64> {
        self.connections
            .peer_snapshots()
            .into_iter()
            .filter(|peer| peer.handshake_ready)
            .filter_map(|peer| peer.best_height)
            .max()
    }

    fn lower_stale_sync_target_to_live_tip(&mut self, node: &Node, terminal_height: u64) -> bool {
        let current_target = self.sync_state().best_height;
        if node.height() >= current_target {
            return false;
        }
        let peer_sync_summary = self.peer_sync_inconsistency_summary();
        if peer_sync_summary.unresolved_advertised_height
            && peer_sync_summary.best_advertised_peer_height > terminal_height
        {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "refusing to lower sync target due to unresolved advertised height current_target={} best_advertised={} best_serviceable={} inconsistent_peers={}",
                    current_target,
                    peer_sync_summary.best_advertised_peer_height,
                    peer_sync_summary.best_serviceable_peer_height,
                    peer_sync_summary.inconsistent_peer_count
                ),
            );
            return false;
        }
        let live_best_height = self
            .live_peer_best_height()
            .unwrap_or(terminal_height)
            .max(terminal_height);
        if live_best_height >= current_target {
            return false;
        }

        self.relay.reset_sync_target_at(
            node.height(),
            Some(Hash48::from(node.tip_hash())),
            Some(live_best_height),
        );
        let pruned_work = self.prune_download_work_above_height(live_best_height);
        if terminal_height >= live_best_height {
            self.relay.mark_headers_synced();
        }
        let _ = dev::append_log(
            "p2p",
            &format!(
                "lowered stale sync target after terminal headers old_target={} live_target={} local_height={} terminal_height={} pruned_work={}",
                current_target,
                live_best_height,
                node.height(),
                terminal_height,
                pruned_work
            ),
        );
        true
    }

    fn prune_download_work_above_height(&mut self, max_height: u64) -> usize {
        let mut hashes = BTreeSet::new();
        let stale_header_heights = self
            .pending_header_blocks
            .range(max_height.saturating_add(1)..)
            .map(|(height, _)| *height)
            .collect::<Vec<_>>();
        let mut pruned = 0usize;
        for height in stale_header_heights {
            if let Some(blocks_at_height) = self.pending_header_blocks.remove(&height) {
                for hash in blocks_at_height.keys().copied() {
                    hashes.insert(hash);
                }
                pruned = pruned.saturating_add(blocks_at_height.len());
            }
        }

        for (hash, height) in self.block_validation_heights.clone() {
            if height <= max_height {
                continue;
            }
            if self
                .block_validation_states
                .get(&hash)
                .is_some_and(|state| {
                    matches!(
                        state,
                        BlockValidationState::Connected | BlockValidationState::Finalized
                    )
                })
            {
                continue;
            }
            hashes.insert(hash);
        }

        let hashes = hashes.into_iter().collect::<Vec<_>>();
        for hash in &hashes {
            self.pending_compact_blocks.remove(hash);
            self.side_branches.remove(hash);
            self.block_validation_states.remove(hash);
            self.block_validation_heights.remove(hash);
            self.block_first_seen_at.remove(hash);
        }
        pruned = pruned.saturating_add(self.downloader.forget_blocks(hashes));
        pruned
    }

    fn maybe_backoff_unresponsive_historical_source(
        &mut self,
        peer: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> bool {
        if self.buffered_parent_bridge_active(node)
            || node.height() >= self.sync_state().best_height
            || self.downloader.peer_inflight_len(peer) == 0
        {
            return false;
        }
        let now = now_unix();
        let completed = self.downloader.peer_performance(peer).completed_blocks;
        let threshold_secs = if completed < 4 { 12 } else { 20 };
        if self
            .downloader
            .oldest_inflight_age_for_peer(peer)
            .is_none_or(|age| age < Duration::from_secs(threshold_secs))
            || self
                .peer_request_progress_unix
                .get(peer)
                .is_some_and(|last| now.saturating_sub(*last) < threshold_secs)
        {
            return false;
        }
        let no_body_progress_secs = self
            .peer_request_progress_unix
            .get(peer)
            .map(|last| now.saturating_sub(*last))
            .or_else(|| {
                self.downloader
                    .oldest_inflight_age_for_peer(peer)
                    .map(|age| age.as_secs())
            })
            .unwrap_or_default();
        let next_height = node.height().saturating_add(1);
        let alternates = self
            .connections
            .peer_snapshots()
            .into_iter()
            .filter(|other| {
                let (first, last) =
                    advertised_download_history_range(other.services, other.best_height);
                other.handshake_ready
                    && other.remote_addr != peer
                    && first <= next_height
                    && next_height <= last
                    && self.downloader.is_peer_ready(&other.remote_addr)
                    && self
                        .historical_body_backoff_until
                        .get(&other.remote_addr)
                        .is_none_or(|until| *until <= now)
            });
        let mut has_alternate = false;
        let mut healthy_alternate = false;
        for other in alternates {
            has_alternate = true;
            if self
                .downloader
                .peer_performance(&other.remote_addr)
                .completed_blocks
                >= 4
                && self
                    .peer_request_progress_unix
                    .get(&other.remote_addr)
                    .is_some_and(|last| now.saturating_sub(*last) <= threshold_secs)
            {
                healthy_alternate = true;
            }
        }
        // A source can stall before an alternate has received any block. Do
        // not wait for the 60-second request timeout in that case: give the
        // unproven alternate a short trial, then allow the original source
        // back quickly if that trial also fails.
        if !has_alternate || (!healthy_alternate && no_body_progress_secs < 20) {
            return false;
        }
        let inflight = self.downloader.peer_inflight_len(peer);
        let cooldown_secs = if healthy_alternate {
            HISTORICAL_SOURCE_BACKOFF_SECS
        } else {
            20
        };
        self.historical_body_backoff_until
            .insert(peer.to_string(), now.saturating_add(cooldown_secs));
        // Keep the P2P link for headers and relay, but release the whole slow
        // batch at once. A bridge-parent-only retry otherwise advances one
        // block at a time while the peer holds the rest of the window.
        self.downloader.note_peer_disconnected(peer);
        self.downloader.note_peer_ready(peer.to_string());
        let _ = dev::append_log(
            "p2p",
            &format!(
                "historical body source backed off peer={} inflight={} no_body_progress_secs={} cooldown_secs={} local_height={} (no ban)",
                peer,
                inflight,
                no_body_progress_secs,
                cooldown_secs,
                node.height(),
            ),
        );
        self.prioritize_pending_downloads_by_height();
        self.push_scheduled_block_requests(peer, node, outbound);
        true
    }

    fn maybe_reconnect_stalled_bridge_peer(
        &mut self,
        remote_addr: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> bool {
        const BRIDGE_GAP_RECONNECT_AFTER_SECS: u64 = 30;
        const SOLE_SOURCE_RECONNECT_AFTER_SECS: u64 = 60;
        let now = now_unix();
        let reconnect_after = if self.historical_source_count(node.height().saturating_add(1)) <= 1
        {
            SOLE_SOURCE_RECONNECT_AFTER_SECS
        } else {
            BRIDGE_GAP_RECONNECT_AFTER_SECS
        };
        if !self.buffered_parent_bridge_active(node)
            || now.saturating_sub(self.last_block_progress_unix) < reconnect_after
            || now.saturating_sub(self.last_bridge_gap_reconnect_unix) < reconnect_after
        {
            return false;
        }
        let next_height = node.height().saturating_add(1);
        let Some(parent_hash) = self
            .bridge_parent_repair_hashes(node)
            .into_iter()
            .find(|hash| self.download_hash_height(*hash) == Some(next_height))
        else {
            return false;
        };
        if self.downloader.inflight_peer(parent_hash) != Some(remote_addr) {
            return false;
        }
        // A hedge does not transfer downloader ownership or reset this age.
        // If neither copy arrives, reconnect the original source so its
        // queued response cannot pin the chain indefinitely.
        if self.downloader.inflight_age(parent_hash) < Some(Duration::from_secs(reconnect_after)) {
            return false;
        }
        self.last_bridge_gap_reconnect_unix = now;
        let reason = format!(
            "sync parent gap stalled {}s at height {} hash {}; reconnecting without peer ban",
            now.saturating_sub(self.last_block_progress_unix),
            next_height,
            short_hash(&parent_hash),
        );
        let _ = dev::append_log("p2p", &format!("peer={} {}", remote_addr, reason));
        outbound.push(ConnectionEvent::Disconnect {
            peer: remote_addr.to_string(),
            reason,
        });
        true
    }

    fn maybe_trigger_stale_recovery(
        &mut self,
        remote_addr: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> bool {
        let target_height = self.sync_state().best_height.max(
            self.connections
                .remote_best_height(remote_addr)
                .unwrap_or(node.height()),
        );
        if node.height() >= target_height || self.ready_peer_count() == 0 {
            return false;
        }

        let now = now_unix();
        let retry_timeout = self.block_request_retry_timeout();
        let stale_after = retry_timeout.as_secs().saturating_mul(4).max(30);
        let last_network_progress = self
            .last_block_progress_unix
            .max(self.last_block_body_received_unix);
        if now.saturating_sub(last_network_progress) < stale_after {
            return false;
        }
        if now.saturating_sub(self.last_stale_recovery_unix) < retry_timeout.as_secs().max(1) {
            return false;
        }

        let stats = self.downloader.stats();
        if stats.pending_blocks == 0
            && stats.inflight_blocks == 0
            && self.pending_header_blocks.is_empty()
            && self.sync_state().headers_synced
        {
            return false;
        }

        self.last_stale_recovery_unix = now;
        self.stale_recovery_count = self.stale_recovery_count.saturating_add(1);
        let requeued = self
            .downloader
            .requeue_stale_inflight_details(retry_timeout);
        if !requeued.is_empty() {
            self.prioritize_pending_downloads_by_height();
        }
        let first_hash = requeued
            .first()
            .map(|download| short_hash(&download.hash.into_inner()))
            .unwrap_or_else(|| String::from("<none>"));
        let finalized_checkpoint = node.finalized_checkpoint().ok().flatten();
        let finalized_height = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.height)
            .unwrap_or(0);
        let finalized_hash = finalized_checkpoint
            .as_ref()
            .map(|checkpoint| short_hash(&checkpoint.block_hash))
            .unwrap_or_else(|| String::from("<none>"));
        let _ = dev::append_log(
            "p2p",
            &format!(
                "sync stale recovery peer={} local_height={} target_height={} requeued={} first_hash={} pending_blocks={} inflight_blocks={} pending_header_heights={} ready_peers={} last_progress_age_secs={} last_body_age_secs={} finalized_height={} finalized_hash={}",
                remote_addr,
                node.height(),
                target_height,
                requeued.len(),
                first_hash,
                stats.pending_blocks,
                stats.inflight_blocks,
                self.pending_header_blocks.len(),
                stats.ready_peers,
                now.saturating_sub(self.last_block_progress_unix),
                if self.last_block_body_received_unix == 0 {
                    0
                } else {
                    now.saturating_sub(self.last_block_body_received_unix)
                },
                finalized_height,
                finalized_hash,
            ),
        );

        self.reseed_locator_from_node(node);
        self.relay.mark_headers_unsynced();
        if self.peer_is_ready(remote_addr) && !self.header_request_inflight(remote_addr) {
            self.queue_getheaders(remote_addr, outbound);
        }
        self.heal_buffered_branch_parents(Some(remote_addr), node, outbound);
        self.push_block_download_work_for_peer(remote_addr, node, outbound);
        self.push_address_discovery_events(remote_addr, node, outbound);
        true
    }

    fn local_version_message(&self, node: &Node) -> NetworkMessage {
        self.relay.build_version_message(
            node.height(),
            node.tip_hash(),
            node.chainwork_bytes(),
            node.archive_mode(),
        )
    }

    fn prime_relay_from_node_locator(&mut self, node: &Node) {
        self.relay.prime_with_locator_and_chainwork(
            node.height(),
            Some(Hash48::from(node.tip_hash())),
            Some(Hash48::from(node.chainwork_bytes())),
            node.block_locator_hashes()
                .into_iter()
                .map(Hash48::from)
                .collect(),
        );
    }

    fn reseed_locator_from_node(&mut self, node: &Node) {
        self.relay.reseed_locator_hashes(
            node.block_locator_hashes()
                .into_iter()
                .map(Hash48::from)
                .collect(),
        );
    }

    fn refresh_header_locator_from_node_if_needed(&mut self, node: &Node) {
        if !self.header_locator_is_ahead_of_local_tip(node) {
            self.reseed_locator_from_node(node);
        }
    }

    fn prepare_header_rehydration_locator(&mut self, node: &Node) {
        if self.sync_state().headers_synced {
            // Header sync completed but the connected chain is still behind. Starting from the
            // connected tip rediscovers any body whose scheduler state was lost or became stale.
            self.reseed_locator_from_node(node);
        } else {
            self.refresh_header_locator_from_node_if_needed(node);
        }
    }

    fn header_locator_is_ahead_of_local_tip(&self, node: &Node) -> bool {
        self.sync_state().locator_hashes.iter().any(|hash| {
            self.block_validation_heights
                .get(&hash.into_inner())
                .is_some_and(|height| *height > node.height())
        })
    }

    fn handle_message(
        &mut self,
        peer: &str,
        message: NetworkMessage,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        match message.payload {
            MessagePayload::Inv { inventory } => {
                let chain_synced = self.chain_synced(node);
                for vector in &inventory {
                    if vector.kind == InventoryKind::Block {
                        self.downloader
                            .note_inventory(peer, vector.hash.into_inner());
                    }
                }
                let requests = self.missing_inventory_requests(node, &inventory, chain_synced);
                if !requests.is_empty() {
                    outbound.push(ConnectionEvent::Send {
                        peer: peer.to_string(),
                        message: NetworkMessage::new(
                            self.network,
                            MessagePayload::GetData {
                                inventory: requests,
                            },
                        ),
                    });
                }
            }
            MessagePayload::GetData { inventory } => {
                self.serve_getdata(peer, &inventory, node, outbound);
            }
            MessagePayload::GetHeaders(request) => {
                let headers = node.headers_after_locator(
                    &request
                        .locator_hashes
                        .iter()
                        .copied()
                        .map(Into::into)
                        .collect::<Vec<[u8; 48]>>(),
                    request.stop_hash.into_inner(),
                    network_params(self.network).limits.max_headers_per_message,
                );
                let first_height = headers.first().map(|header| header.height);
                let last_height = headers.last().map(|header| header.height);
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "serving headers peer={} locator_len={} count={} first_height={:?} last_height={:?}",
                        peer,
                        request.locator_hashes.len(),
                        headers.len(),
                        first_height,
                        last_height
                    ),
                );
                outbound.push(ConnectionEvent::Send {
                    peer: peer.to_string(),
                    message: NetworkMessage::new(self.network, MessagePayload::Headers { headers }),
                });
            }
            MessagePayload::Headers { headers } => {
                self.header_requests_started.remove(peer);
                let first_height = headers.first().map(|header| header.height);
                let last_height = headers.last().map(|header| header.height);
                let header_count = headers.len();
                if let Some(first) = headers.first() {
                    if let Some(parent_height) = node.known_block_height(&first.previous_block_hash)
                    {
                        let expected_height = parent_height.saturating_add(1);
                        if first.height != expected_height {
                            let _ = dev::append_log(
                                "p2p",
                                &format!(
                                    "rejecting headers peer={} first_height={} expected_height={} prev={} target_height={}",
                                    peer,
                                    first.height,
                                    expected_height,
                                    short_hash(&first.previous_block_hash),
                                    self.relay.sync_state().best_height
                                ),
                            );
                            return Err(NodeSyncError::Protocol(
                                ProtocolError::InvalidHeadersSequence,
                            ));
                        }
                    }
                }
                self.validate_contextual_headers(node, &headers)?;
                self.relay.accept_headers_from_peer(peer, &headers)?;
                if header_count == 0 && self.finish_empty_terminal_headers_if_caught_up(peer, node)
                {
                    self.record_getaddr_sent(peer, now_unix());
                    outbound.push(ConnectionEvent::Send {
                        peer: peer.to_string(),
                        message: NetworkMessage::new(self.network, MessagePayload::GetAddr),
                    });
                    return Ok(());
                }
                if header_count == 0 && node.height() < self.relay.sync_state().best_height {
                    if !self.header_sync_work_idle(node) {
                        // An empty response to a locator already at the known header tip is
                        // expected while block bodies are still catching up. The connected
                        // block height is not evidence of the peer's terminal header height.
                        self.push_block_download_work_for_peer(peer, node, outbound);
                        return Ok(());
                    }
                    if self.mark_peer_terminal_below_advertised(peer, node.height()) {
                        self.relay.mark_headers_unsynced();
                        self.reseed_locator_from_node(node);
                        self.push_address_discovery_events(peer, node, outbound);
                        return Ok(());
                    }
                    if self.header_sync_work_idle(node) {
                        self.connections.replace_peer_tip(
                            peer,
                            node.height(),
                            Hash48::from(node.tip_hash()),
                        );
                        self.lower_stale_sync_target_to_live_tip(node, node.height());
                        if node.height() >= self.relay.sync_state().best_height {
                            return Ok(());
                        }
                    }
                    self.reseed_locator_from_node(node);
                    self.relay.mark_headers_unsynced();
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "empty headers while behind peer={} local_height={} target_height={} locator_len={}",
                            peer,
                            node.height(),
                            self.relay.sync_state().best_height,
                            self.relay.sync_state().locator_hashes.len()
                        ),
                    );
                    self.queue_getheaders(peer, outbound);
                    return Ok(());
                }
                if let Some(last_header) = headers.last() {
                    let terminal_batch =
                        header_count < network_params(self.network).limits.max_headers_per_message;
                    let terminal_below_advertised = terminal_batch
                        && self.mark_peer_terminal_below_advertised(peer, last_header.height);
                    if terminal_below_advertised {
                        self.relay.mark_headers_unsynced();
                    } else {
                        self.note_peer_served_terminal_height(peer, last_header.height);
                        self.note_observed_peer_tip(peer, last_header, node, terminal_batch);
                    }
                    if terminal_batch && !terminal_below_advertised {
                        self.lower_stale_sync_target_to_live_tip(node, last_header.height);
                    }
                }
                let headers_synced = self.relay.sync_state().headers_synced;
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "received headers peer={} count={} first_height={:?} last_height={:?} headers_synced={} target_height={}",
                        peer,
                        header_count,
                        first_height,
                        last_height,
                        headers_synced,
                        self.relay.sync_state().best_height
                    ),
                );
                let mut known_noncanonical_blocks = Vec::new();
                for header in &headers {
                    let hash = header.block_hash();
                    if node.is_canonical_block(&hash) {
                        self.remove_pending_header_block(header.height, &hash);
                        continue;
                    }
                    if let Some(block) = node.block_by_hash(hash) {
                        known_noncanonical_blocks.push(block);
                    } else {
                        self.note_pending_header_block(peer, header.height, hash);
                    }
                }
                self.push_block_download_work_for_peer(peer, node, outbound);
                for block in known_noncanonical_blocks {
                    self.handle_received_block(peer, block, node, outbound)?;
                }
                if !self.relay.sync_state().headers_synced {
                    if self.peer_has_unserved_advertised_height(peer) {
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "not re-requesting headers from inconsistent peer={} local_height={} target_height={}",
                                peer,
                                node.height(),
                                self.relay.sync_state().best_height
                            ),
                        );
                    } else {
                        self.queue_getheaders(peer, outbound);
                    }
                } else {
                    self.record_getaddr_sent(peer, now_unix());
                    outbound.push(ConnectionEvent::Send {
                        peer: peer.to_string(),
                        message: NetworkMessage::new(self.network, MessagePayload::GetAddr),
                    });
                }
            }
            MessagePayload::Block(block) => {
                self.handle_received_block(peer, block, node, outbound)?;
            }
            MessagePayload::CompactBlock(message) => {
                self.handle_compact_block(peer, message, node, outbound)?;
            }
            MessagePayload::GetBlockTxn(request) => {
                self.serve_getblocktxn(peer, request, node, outbound);
            }
            MessagePayload::BlockTxn(response) => {
                self.handle_blocktxn(peer, response, node, outbound)?;
            }
            MessagePayload::Tx(transaction) => {
                if !self.chain_synced(node) {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "ignoring relayed tx during catch-up peer={} txid={} local_height={} target_height={}",
                            peer,
                            short_hash(&transaction.txid()),
                            node.height(),
                            self.sync_state().best_height
                        ),
                    );
                    return Ok(());
                }
                let txid = transaction.txid();
                if !node.mempool_contains(&txid) {
                    match node.accept_relayed_transaction(transaction) {
                        Ok(submitted) => {
                            let _ =
                                notifications::notify_incoming_transaction(self.network, submitted);
                        }
                        Err(err) if Self::recoverable_relay_transaction_error(&err) => {
                            let _ = dev::append_log(
                                "p2p",
                                &format!(
                                    "ignoring recoverable relay tx peer={} txid={} error={}",
                                    peer,
                                    hex::encode(txid),
                                    err
                                ),
                            );
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            MessagePayload::MemPool => {
                if !self.chain_synced(node) {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "ignoring mempool snapshot request during catch-up peer={} local_height={} target_height={}",
                            peer,
                            node.height(),
                            self.sync_state().best_height
                        ),
                    );
                    return Ok(());
                }
                let inventory = node
                    .mempool_transactions()
                    .into_iter()
                    .take(network_params(self.network).limits.max_inv_per_message)
                    .map(|transaction| InventoryVector {
                        kind: InventoryKind::Transaction,
                        hash: Hash48::from(transaction.txid()),
                    })
                    .collect::<Vec<_>>();
                if !inventory.is_empty() {
                    outbound.push(ConnectionEvent::Send {
                        peer: peer.to_string(),
                        message: NetworkMessage::new(
                            self.network,
                            MessagePayload::Inv { inventory },
                        ),
                    });
                }
            }
            MessagePayload::MempoolReconcile(message) => {
                if !self.chain_synced(node) {
                    return Ok(());
                }
                let remote_short_ids = message.short_ids.into_iter().collect::<BTreeSet<_>>();
                let mut local_by_short_id = BTreeMap::<u64, Option<[u8; 48]>>::new();
                for txid in node.mempool_txids() {
                    let short_id = mempool_short_id(message.salt, txid);
                    local_by_short_id
                        .entry(short_id)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(txid));
                }
                let inventory = local_by_short_id
                    .into_iter()
                    .filter_map(|(short_id, txid)| {
                        if remote_short_ids.contains(&short_id) {
                            None
                        } else {
                            txid
                        }
                    })
                    .take(network_params(self.network).limits.max_inv_per_message)
                    .map(|txid| InventoryVector {
                        kind: InventoryKind::Transaction,
                        hash: Hash48::from(txid),
                    })
                    .collect::<Vec<_>>();
                if !inventory.is_empty() {
                    outbound.push(ConnectionEvent::Send {
                        peer: peer.to_string(),
                        message: NetworkMessage::new(
                            self.network,
                            MessagePayload::Inv { inventory },
                        ),
                    });
                }
            }
            MessagePayload::NotFound { inventory } => {
                let hashes = inventory
                    .iter()
                    .filter(|vector| vector.kind == InventoryKind::Block)
                    .map(|vector| vector.hash.into_inner())
                    .collect::<Vec<_>>();
                self.downloader.note_not_found(peer, &hashes);
                self.push_block_download_work_for_peer(peer, node, outbound);
            }
            MessagePayload::PeerAuth(_) | MessagePayload::Pong { .. } => {}
            MessagePayload::Version(_)
            | MessagePayload::Verack
            | MessagePayload::Ping { .. }
            | MessagePayload::GetAddr => {
                return Err(NodeSyncError::Protocol(ProtocolError::UnexpectedPayload));
            }
            MessagePayload::Addr { addresses } => {
                if !self.allow_addr_message(peer) {
                    let banned = self
                        .connections
                        .record_misbehavior(peer.to_string(), ADDR_SPAM_MISBEHAVIOR_SCORE);
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "addr relay rate-limited peer={} banned={} count={}",
                            peer,
                            banned,
                            addresses.len()
                        ),
                    );
                    return Ok(());
                }
                self.last_addr_received_unix = Some(now_unix());
                let accepted = self
                    .connections
                    .note_gossip_addresses_from_source(
                        peer,
                        &addresses,
                        !matches!(self.network, Network::Regnet),
                    )
                    .map_err(NodeSyncError::from)?;
                let observed_height = self
                    .connections
                    .remote_best_height(peer)
                    .unwrap_or_else(|| node.height());
                let observed_unix = now_unix();
                node.observe_peer(peer.to_string(), observed_height, observed_unix)?;
                let accepted_count = accepted.len();
                for address in accepted {
                    node.observe_peer_address(&address, observed_height, observed_unix)?;
                }
                if accepted_count > 0 {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "addr accepted peer={} count={} known_peers={}",
                            peer,
                            accepted_count,
                            self.known_peer_count()
                        ),
                    );
                }
            }
            MessagePayload::EndpointObservation(_)
            | MessagePayload::EndpointChallenge(_)
            | MessagePayload::EndpointChallengeResult(_)
            | MessagePayload::EndpointAnnouncement(_) => {
                // These authenticated transport-control messages are handled
                // by the TCP session before consensus dispatch.
            }
        }
        Ok(())
    }

    fn push_address_discovery_events(
        &mut self,
        remote_addr: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        if !self.chain_synced(node) || !self.peer_is_ready(remote_addr) {
            return;
        }

        let now = now_unix();
        if self.should_send_periodic_getaddr(remote_addr, now) {
            self.record_getaddr_sent(remote_addr, now);
            let _ = dev::append_log("p2p", &format!("periodic getaddr peer={remote_addr}"));
            outbound.push(ConnectionEvent::Send {
                peer: remote_addr.to_string(),
                message: NetworkMessage::new(self.network, MessagePayload::GetAddr),
            });
        }

        if !self.should_send_periodic_addr_relay(remote_addr, now)
            || !self.connections.selected_for_relay(
                remote_addr,
                network_params(self.network).limits.target_addr_relay_peers,
                false,
            )
        {
            return;
        }
        let addresses = self.connections.relay_addresses_for_peer(remote_addr);
        if addresses.is_empty() {
            return;
        }
        self.record_addr_relay_sent(remote_addr, now);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "periodic addr relay peer={} count={}",
                remote_addr,
                addresses.len()
            ),
        );
        outbound.push(ConnectionEvent::Send {
            peer: remote_addr.to_string(),
            message: NetworkMessage::new(self.network, MessagePayload::Addr { addresses }),
        });
    }

    fn peer_is_ready(&self, remote_addr: &str) -> bool {
        self.connections
            .peer_snapshots()
            .into_iter()
            .any(|peer| peer.remote_addr == remote_addr && peer.handshake_ready)
    }

    fn should_send_periodic_getaddr(&self, remote_addr: &str, now: u64) -> bool {
        self.getaddr_last_sent_unix
            .get(remote_addr)
            .is_none_or(|last| now.saturating_sub(*last) >= ADDR_DISCOVERY_INTERVAL_SECS)
    }

    fn record_getaddr_sent(&mut self, remote_addr: &str, now: u64) {
        self.getaddr_last_sent_unix
            .insert(remote_addr.to_string(), now);
    }

    fn should_send_periodic_addr_relay(&self, remote_addr: &str, now: u64) -> bool {
        self.addr_relay_last_sent_unix
            .get(remote_addr)
            .is_none_or(|last| now.saturating_sub(*last) >= ADDR_RELAY_INTERVAL_SECS)
    }

    fn record_addr_relay_sent(&mut self, remote_addr: &str, now: u64) {
        self.addr_relay_last_sent_unix
            .insert(remote_addr.to_string(), now);
    }

    fn allow_addr_message(&mut self, peer: &str) -> bool {
        let now = now_unix();
        let limits = network_params(self.network).limits;
        self.addr_rate_windows.retain(|_, window| {
            now.saturating_sub(window.window_start_unix) < limits.addr_rate_limit_window_secs
        });
        let key = normalized_peer_host(peer);
        if !self.addr_rate_windows.contains_key(&key)
            && self.addr_rate_windows.len() >= limits.max_known_peers.max(1)
        {
            let oldest = self
                .addr_rate_windows
                .iter()
                .min_by_key(|(_, window)| window.window_start_unix)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.addr_rate_windows.remove(&oldest);
            }
        }
        let window = self.addr_rate_windows.entry(key).or_default();
        if now.saturating_sub(window.window_start_unix) >= limits.addr_rate_limit_window_secs {
            window.window_start_unix = now;
            window.messages = 0;
        }
        if window.messages >= limits.max_addr_messages_per_window {
            return false;
        }
        window.messages = window.messages.saturating_add(1);
        true
    }

    fn note_observed_peer_tip(
        &mut self,
        peer: &str,
        header: &BlockHeader,
        node: &Node,
        terminal_headers_batch: bool,
    ) {
        if header.network_id != self.network {
            return;
        }
        let observed_tip = header.block_hash();
        if terminal_headers_batch {
            self.connections
                .replace_peer_tip(peer, header.height, Hash48::from(observed_tip));
        } else {
            self.connections
                .note_peer_tip(peer, header.height, Hash48::from(observed_tip));
        }
        let previous_target = self.sync_state().best_height;
        let previous_headers_synced = self.sync_state().headers_synced;
        self.relay.note_observed_tip_at(
            node.height(),
            Some(Hash48::from(node.tip_hash())),
            header.height,
            observed_tip,
        );
        if header.height > node.height()
            && (header.height > previous_target
                || (previous_headers_synced && should_log_block_progress(header.height)))
        {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "observed peer tip peer={} observed_height={} local_height={} target_height={} headers_synced={}",
                    peer,
                    header.height,
                    node.height(),
                    self.sync_state().best_height,
                    self.sync_state().headers_synced
                ),
            );
        }
    }

    fn note_peer_advertised_height(&mut self, peer: &str, advertised_height: u64) {
        let observation = self
            .peer_sync_observations
            .entry(peer.to_string())
            .or_default();
        observation.advertised_best_height = Some(advertised_height);
        if observation
            .served_terminal_height
            .is_some_and(|served| served >= advertised_height)
        {
            observation.last_inconsistency_reason = None;
        }
    }

    fn note_peer_served_terminal_height(&mut self, peer: &str, served_terminal_height: u64) {
        let observation = self
            .peer_sync_observations
            .entry(peer.to_string())
            .or_default();
        observation.served_terminal_height = Some(served_terminal_height);
        if observation
            .advertised_best_height
            .is_none_or(|advertised| served_terminal_height >= advertised)
        {
            observation.last_inconsistency_reason = None;
        }
    }

    fn peer_advertised_height(&self, peer: &str) -> Option<u64> {
        self.peer_sync_observations
            .get(peer)
            .and_then(|observation| observation.advertised_best_height)
            .or_else(|| self.connections.remote_best_height(peer))
    }

    fn peer_has_unserved_advertised_height(&self, peer: &str) -> bool {
        self.peer_sync_observations
            .get(peer)
            .is_some_and(PeerSyncObservation::has_unserved_advertised_height)
    }

    fn has_unresolved_advertised_height(&self, node: &Node) -> bool {
        let summary = self.peer_sync_inconsistency_summary();
        summary.unresolved_advertised_height && summary.best_advertised_peer_height > node.height()
    }

    fn mark_peer_terminal_below_advertised(
        &mut self,
        peer: &str,
        served_terminal_height: u64,
    ) -> bool {
        let advertised_height = self
            .peer_advertised_height(peer)
            .unwrap_or(served_terminal_height);
        if advertised_height <= served_terminal_height {
            self.note_peer_served_terminal_height(peer, served_terminal_height);
            return false;
        }

        {
            let observation = self
                .peer_sync_observations
                .entry(peer.to_string())
                .or_default();
            observation.advertised_best_height = Some(advertised_height);
            observation.served_terminal_height = Some(served_terminal_height);
            observation.inconsistency_count = observation.inconsistency_count.saturating_add(1);
            observation.last_inconsistency_reason =
                Some(String::from(PEER_UNSERVED_ADVERTISED_HEIGHT_REASON));
        }

        let _ = dev::append_log(
            "p2p",
            &format!(
                "peer sync source quarantined peer={} advertised_height={} served_terminal_height={} height_delta={} reason={}",
                peer,
                advertised_height,
                served_terminal_height,
                advertised_height.saturating_sub(served_terminal_height),
                PEER_UNSERVED_ADVERTISED_HEIGHT_REASON
            ),
        );
        true
    }

    fn record_peer_observation(
        &self,
        node: &mut Node,
        peer: &str,
        observed_height: u64,
    ) -> Result<(), NodeSyncError> {
        if matches!(
            self.connections.direction(peer),
            Some(ConnectionDirection::Outbound)
        ) {
            node.observe_peer(peer.to_string(), observed_height, now_unix())?;
        }
        Ok(())
    }

    fn push_scheduled_block_requests(
        &mut self,
        peer: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        if self.buffered_parent_bridge_active(node) {
            self.push_bridge_parent_download_work_for_peer(peer, node, outbound);
            return;
        }

        let max_blocks_in_flight = self.effective_max_blocks_in_flight(node);
        let max_requests_per_peer = self.effective_max_requests_per_peer(node);
        let max_requests_per_batch = self.effective_scheduled_block_request_batch_limit(node);
        let history_ranges = self.peer_download_history_ranges(node.height().saturating_add(1));
        let block_heights = &self.block_validation_heights;
        if let Some(assignment) = self.downloader.assignment_for_peer_filtered_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |candidate, hash| {
                peer_can_serve_download_hash(&history_ranges, block_heights, candidate, hash)
            },
        ) {
            self.push_download_assignment(assignment, outbound);
        }
    }

    fn push_block_download_work_for_peer(
        &mut self,
        peer: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        let bridge_active = self.buffered_parent_bridge_active(node);
        if bridge_active {
            self.push_bridge_parent_download_work_for_peer(peer, node, outbound);
            return;
        }

        self.stage_header_blocks_near_tip(node);
        let max_blocks_in_flight = self.effective_max_blocks_in_flight(node);
        let max_requests_per_peer = self.effective_max_requests_per_peer(node);
        let max_requests_per_batch = self.effective_block_request_batch_limit(node);
        let history_ranges = self.peer_download_history_ranges(node.height().saturating_add(1));
        let block_heights = &self.block_validation_heights;
        if let Some(assignment) = self.downloader.assignment_for_peer_filtered_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |candidate, hash| {
                peer_can_serve_download_hash(&history_ranges, block_heights, candidate, hash)
            },
        ) {
            self.push_download_assignment(assignment, outbound);
        }
    }

    fn push_bridge_parent_download_work_for_peer(
        &mut self,
        peer: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        let missing_parents = self
            .bridge_parent_repair_hashes(node)
            .into_iter()
            .map(Hash48::from)
            .collect::<BTreeSet<_>>();
        if missing_parents.is_empty() {
            return;
        }
        self.hedge_stalled_bridge_parent(peer, node, &missing_parents, outbound);
        self.prioritize_pending_downloads_by_height();
        let peer_inflight = self.downloader.peer_inflight_len(peer);
        let total_inflight = self.downloader.total_inflight_len();
        let bridge_capacity = self.bridge_parent_request_capacity_for_peer(peer);
        let max_blocks_in_flight = total_inflight.saturating_add(bridge_capacity);
        let max_requests_per_peer = peer_inflight.saturating_add(bridge_capacity);
        let history_ranges = self.peer_download_history_ranges(node.height().saturating_add(1));
        let block_heights = &self.block_validation_heights;
        if let Some(assignment) = self.downloader.assignment_for_peer_filtered_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            bridge_capacity,
            |candidate, hash| {
                missing_parents.contains(hash)
                    && peer_can_serve_download_hash(&history_ranges, block_heights, candidate, hash)
            },
        ) {
            if let Some(first) = assignment.inventory.first() {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "requesting bridge parent peer={} count={} first_hash={}",
                        assignment.peer,
                        assignment.inventory.len(),
                        short_hash(&first.hash.into_inner())
                    ),
                );
            }
            self.push_download_assignment(assignment, outbound);
        }
    }

    fn hedge_stalled_bridge_parent(
        &mut self,
        peer: &str,
        node: &Node,
        missing_parents: &BTreeSet<Hash48>,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        const BRIDGE_PARENT_HEDGE_DELAY: Duration = Duration::from_secs(10);
        const BRIDGE_PARENT_HEDGE_INTERVAL: Duration = Duration::from_secs(30);
        if !self.downloader.is_peer_ready(peer) {
            return;
        }
        let next_height = node.height().saturating_add(1);
        let Some(hash) = missing_parents
            .iter()
            .copied()
            .find(|hash| self.download_hash_height(hash.into_inner()) == Some(next_height))
        else {
            return;
        };
        let hash_bytes = hash.into_inner();
        let history_ranges = self.available_download_history_ranges(next_height);
        if !peer_can_serve_download_hash(
            &history_ranges,
            &self.block_validation_heights,
            peer,
            &hash,
        ) {
            return;
        }
        let Some(owner) = self.downloader.inflight_peer(hash_bytes) else {
            return;
        };
        if owner == peer
            || self.downloader.inflight_age(hash_bytes) < Some(BRIDGE_PARENT_HEDGE_DELAY)
            || self
                .last_bridge_parent_hedge
                .is_some_and(|(last_hash, sent_at)| {
                    last_hash == hash_bytes && sent_at.elapsed() < BRIDGE_PARENT_HEDGE_INTERVAL
                })
        {
            return;
        }
        let owner = owner.to_string();
        // One bounded hedge may race the original request, but ownership and
        // its age stay with the original peer. Reassigning the parent here
        // every ten seconds reset the watchdog forever when both peers were
        // slow, leaving a height stalled for minutes.
        self.last_bridge_parent_hedge = Some((hash_bytes, Instant::now()));
        let _ = dev::append_log(
            "p2p",
            &format!(
                "hedging stalled bridge parent from={} to={} height={} hash={}",
                owner,
                peer,
                next_height,
                short_hash(&hash_bytes)
            ),
        );
        outbound.push(ConnectionEvent::Send {
            peer: peer.to_string(),
            message: NetworkMessage::new(
                self.network,
                MessagePayload::GetData {
                    inventory: vec![InventoryVector {
                        kind: InventoryKind::Block,
                        hash,
                    }],
                },
            ),
        });
    }

    fn download_hash_height(&self, hash: [u8; 48]) -> Option<u64> {
        self.block_validation_heights
            .get(&hash)
            .copied()
            .or_else(|| {
                self.side_branches.blocks.values().find_map(|entry| {
                    (entry.block.header.previous_block_hash == hash)
                        .then_some(entry.block.header.height.saturating_sub(1))
                })
            })
    }

    fn peer_download_history_ranges(&self, next_height: u64) -> BTreeMap<String, (u64, u64)> {
        let mut ranges = self.available_download_history_ranges(next_height);
        // Historical bodies are consumed strictly in height order. Splitting
        // adjacent heights between a proven fast archive and a newly joined
        // slow archive strands the whole contiguous batch behind one missing
        // parent. Keep a single productive source until it stops serving;
        // the availability backoff below then makes another source eligible.
        if self.sync_state().best_height.saturating_sub(next_height)
            <= BRIDGE_PARENT_STAGE_LOOKAHEAD
        {
            return ranges;
        }
        let now = now_unix();
        let preferred = ranges
            .iter()
            .filter(|(peer, &(first, last))| {
                first <= next_height && next_height <= last && self.downloader.is_peer_ready(peer)
            })
            // Do not let the first outstanding request reserve the whole
            // historical window. Until a peer has actually returned bodies,
            // every ready archive needs a chance to fill its bounded pipeline.
            // Once a source proves productive, keeping adjacent heights on it
            // avoids stranding a contiguous batch behind a slower peer.
            .filter(|(peer, _)| {
                let completed = self.downloader.peer_performance(peer).completed_blocks;
                completed >= 4
                    && self
                        .peer_request_progress_unix
                        .get(*peer)
                        .is_some_and(|last| now.saturating_sub(*last) <= 20)
            })
            .max_by_key(|(peer, _)| {
                let recent_body = self
                    .peer_request_progress_unix
                    .get(*peer)
                    .is_some_and(|last| now.saturating_sub(*last) <= 20);
                let archive = self
                    .connections
                    .remote_version(peer)
                    .is_some_and(|version| serves_full_history(version.services));
                (
                    recent_body,
                    archive,
                    self.downloader.peer_performance(peer).completed_blocks,
                    self.connections.remote_best_height(peer).unwrap_or(0),
                )
            })
            .map(|(peer, _)| peer.clone());
        if let Some(preferred) = preferred {
            for (peer, range) in &mut ranges {
                if peer != &preferred {
                    *range = (u64::MAX, 0);
                }
            }
        }
        ranges
    }

    fn available_download_history_ranges(&self, next_height: u64) -> BTreeMap<String, (u64, u64)> {
        let now = now_unix();
        let snapshots = self
            .connections
            .peer_snapshots()
            .into_iter()
            .filter(|snapshot| snapshot.handshake_ready)
            .collect::<Vec<_>>();
        // Prefer a continuous archive stream during catch-up. Splitting
        // adjacent bodies with a limited peer can leave one missing parent
        // while later blocks are already buffered, reducing sync to serial
        // bridge-parent retries. A limited peer remains a fallback when no
        // available archive covers the next block.
        let archive_available = snapshots.iter().any(|snapshot| {
            snapshot.services.is_some_and(serves_full_history)
                && snapshot
                    .best_height
                    .is_some_and(|height| height >= next_height)
                && self
                    .historical_body_backoff_until
                    .get(&snapshot.remote_addr)
                    .is_none_or(|until| *until <= now)
        });
        snapshots
            .into_iter()
            .map(|snapshot| {
                let range = if self
                    .historical_body_backoff_until
                    .get(&snapshot.remote_addr)
                    .is_some_and(|until| *until > now)
                    || (archive_available
                        && snapshot.services.is_some_and(|services| {
                            !serves_full_history(services) && services & NODE_NETWORK_LIMITED != 0
                        })) {
                    (u64::MAX, 0)
                } else {
                    advertised_download_history_range(snapshot.services, snapshot.best_height)
                };
                (snapshot.remote_addr, range)
            })
            .collect()
    }

    fn push_download_assignment(
        &mut self,
        assignment: DownloadAssignment,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        self.peer_request_progress_unix
            .entry(assignment.peer.clone())
            .or_insert_with(now_unix);
        if p2p_trace_messages_enabled() {
            let requested = assignment
                .inventory
                .iter()
                .map(|item| short_hash(&item.hash.into_inner()))
                .collect::<Vec<_>>();
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "requesting blocks peer={} count={} hashes=[{}]",
                    assignment.peer,
                    assignment.inventory.len(),
                    requested.join(",")
                ),
            );
        }
        for item in &assignment.inventory {
            if item.kind == InventoryKind::Block {
                let hash = item.hash.into_inner();
                let height = self
                    .block_validation_heights
                    .get(&hash)
                    .copied()
                    .unwrap_or_default();
                self.mark_block_state(hash, height, BlockValidationState::BodyRequested);
            }
        }
        outbound.push(ConnectionEvent::Send {
            peer: assignment.peer,
            message: NetworkMessage::new(
                self.network,
                MessagePayload::GetData {
                    inventory: assignment.inventory,
                },
            ),
        });
    }

    fn should_rehydrate_headers_from_local_tip(&self, remote_addr: &str, node: &Node) -> bool {
        if self.header_request_inflight(remote_addr) {
            return false;
        }
        if self.peer_has_unserved_advertised_height(remote_addr) {
            return false;
        }
        if !self
            .connections
            .peer_snapshots()
            .into_iter()
            .any(|peer| peer.remote_addr == remote_addr && peer.handshake_ready)
        {
            return false;
        }
        let remote_height = self
            .connections
            .remote_best_height(remote_addr)
            .unwrap_or(0);
        let target_height = self.sync_state().best_height.max(remote_height);
        let local_satisfies_remote = self.local_tip_satisfies_peer_observation(remote_addr, node);
        if node.height() >= target_height
            && self.sync_state().local_tip_satisfies_target(
                node.height(),
                Some(Hash48::from(node.tip_hash())),
                Some(Hash48::from(node.chainwork_bytes())),
            )
            && local_satisfies_remote
        {
            return false;
        }
        if !self.sync_state().headers_synced {
            return self.downloader.is_idle() && self.pending_header_blocks.is_empty();
        }
        self.header_sync_work_idle(node)
    }

    fn local_tip_satisfies_peer_observation(&self, remote_addr: &str, node: &Node) -> bool {
        if self.peer_has_unserved_advertised_height(remote_addr) {
            return false;
        }
        let remote_height = self
            .connections
            .remote_best_height(remote_addr)
            .unwrap_or(node.height());
        if node.height() != remote_height {
            return node.height() > remote_height;
        }

        let local_chainwork = Hash48::from(node.chainwork_bytes());
        self.connections
            .remote_chainwork(remote_addr)
            .filter(|work| *work != Hash48::ZERO)
            .is_none_or(|remote_chainwork| local_chainwork >= remote_chainwork)
    }

    fn header_sync_work_idle(&self, node: &Node) -> bool {
        self.downloader.is_idle()
            && self.pending_header_blocks.is_empty()
            && self.pending_compact_blocks.is_empty()
            && self.pending_tip_validation_blocks(node) == 0
    }

    fn finish_empty_terminal_headers_if_caught_up(&mut self, peer: &str, node: &Node) -> bool {
        let target_height = self.sync_state().best_height.max(
            self.connections
                .remote_best_height(peer)
                .unwrap_or(node.height()),
        );
        if node.height() < target_height || !self.header_sync_work_idle(node) {
            return false;
        }

        self.connections
            .replace_peer_tip(peer, node.height(), Hash48::from(node.tip_hash()));
        self.note_peer_served_terminal_height(peer, node.height());
        self.prime_relay_from_node_locator(node);
        self.header_requests_started.remove(peer);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "empty terminal headers completed sync peer={} local_height={} target_height={}",
                peer,
                node.height(),
                self.sync_state().best_height
            ),
        );
        true
    }

    fn header_request_inflight(&self, remote_addr: &str) -> bool {
        self.header_requests_started
            .get(remote_addr)
            .is_some_and(|started| {
                started.elapsed().unwrap_or_default() < self.headers_request_timeout()
            })
    }

    fn header_timeout_disconnect_event(
        &mut self,
        remote_addr: &str,
        node: &Node,
    ) -> Option<ConnectionEvent> {
        let target_height = self.sync_state().best_height.max(
            self.connections
                .remote_best_height(remote_addr)
                .unwrap_or(node.height()),
        );
        if node.height() >= target_height
            && self.sync_state().local_tip_satisfies_target(
                node.height(),
                Some(Hash48::from(node.tip_hash())),
                Some(Hash48::from(node.chainwork_bytes())),
            )
        {
            self.header_requests_started.remove(remote_addr);
            return None;
        }
        let timed_out = self
            .header_requests_started
            .get(remote_addr)
            .is_some_and(|started| {
                started.elapsed().unwrap_or_default() >= self.headers_request_timeout()
            });
        if !timed_out {
            return None;
        }
        let now = now_unix();
        if self.last_block_body_received_unix != 0
            && now.saturating_sub(self.last_block_body_received_unix)
                < self.headers_request_timeout().as_secs().max(1)
        {
            self.header_requests_started
                .insert(remote_addr.to_string(), SystemTime::now());
            return None;
        }
        self.header_requests_started.remove(remote_addr);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "headers request timed out peer={} local_height={} target_height={}",
                remote_addr,
                node.height(),
                target_height
            ),
        );
        None
    }

    fn queue_getheaders(&mut self, peer: &str, outbound: &mut Vec<ConnectionEvent>) -> bool {
        // A single slow peer must not monopolize initial header sync. Hedge one
        // request after a short delay, but bound the duplicate validation work.
        const HEADER_HEDGE_DELAY: Duration = Duration::from_secs(5);
        const MAX_HEADER_REQUEST_PEERS: usize = 2;
        let timeout = self.headers_request_timeout();
        if self.header_request_inflight(peer) {
            return false;
        }
        let mut active_count = 0;
        for (active_peer, started) in &self.header_requests_started {
            let age = started.elapsed().unwrap_or_default();
            if active_peer != peer && age < timeout {
                active_count += 1;
                if active_count >= MAX_HEADER_REQUEST_PEERS || age < HEADER_HEDGE_DELAY {
                    return false;
                }
            }
        }
        self.header_requests_started
            .insert(peer.to_string(), SystemTime::now());
        outbound.push(ConnectionEvent::Send {
            peer: peer.to_string(),
            message: self.relay.build_getheaders(peer.to_string()),
        });
        true
    }

    fn queue_getheaders_if_needed(
        &mut self,
        peer: &str,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        if self.sync_state().headers_synced || self.header_request_inflight(peer) {
            return;
        }
        self.refresh_header_locator_from_node_if_needed(node);
        self.queue_getheaders(peer, outbound);
    }

    fn should_defer_unsolicited_future_block(
        &self,
        header: &BlockHeader,
        node: &Node,
        requested: bool,
    ) -> bool {
        if requested || header.network_id != self.network {
            return false;
        }
        if header.previous_block_hash == node.tip_hash() {
            return false;
        }
        header.height
            > node
                .height()
                .saturating_add(self.block_download_lookahead())
    }

    /// Whether the chain of buffered blocks below `parent` reaches a block
    /// or validated header this node already has.
    fn block_parent_attaches_to_known_chain(&self, parent: [u8; 48], node: &Node) -> bool {
        let mut parent = parent;
        for _ in 0..=self.side_branches.len() {
            if node.is_canonical_block(&parent)
                || self.validated_headers.contains_key(&parent)
                || node.block_by_hash(parent).is_some()
            {
                return true;
            }
            match self.side_branches.get(&parent) {
                Some(block) => parent = block.header.previous_block_hash,
                None => return false,
            }
        }
        false
    }

    fn refresh_unattached_unsolicited_blocks(&mut self, node: &Node) {
        let still_unattached = self
            .unattached_unsolicited_blocks
            .iter()
            .filter(|hash| {
                self.side_branches.get(hash).is_some_and(|block| {
                    !self.block_parent_attaches_to_known_chain(
                        block.header.previous_block_hash,
                        node,
                    )
                })
            })
            .copied()
            .collect();
        self.unattached_unsolicited_blocks = still_unattached;
    }

    /// FABLE-072. A block nobody asked for, whose ancestry does not reach
    /// anything this node knows, costs its sender about 65,000 hashes at the
    /// minimum difficulty it declares for itself. Such blocks used to be
    /// buffered without limit: one above the local height paused mining and
    /// transaction submission, and 4,096 low ones filled the buffer for
    /// good and stopped block download. Only a small number are kept now,
    /// and the rest are treated as a hint to ask for headers.
    fn admit_unsolicited_block_to_buffer(
        &mut self,
        header: &BlockHeader,
        node: &Node,
        requested: bool,
    ) -> bool {
        if requested || self.block_parent_attaches_to_known_chain(header.previous_block_hash, node)
        {
            return true;
        }
        let block_hash = header.block_hash();
        if self.unattached_unsolicited_blocks.contains(&block_hash) {
            return true;
        }
        self.refresh_unattached_unsolicited_blocks(node);
        if self.unattached_unsolicited_blocks.len() >= MAX_UNATTACHED_UNSOLICITED_BLOCKS {
            return false;
        }
        self.unattached_unsolicited_blocks.insert(block_hash);
        true
    }

    fn defer_unsolicited_future_block(
        &mut self,
        peer: &str,
        header: &BlockHeader,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
        source: &str,
        requested: bool,
    ) -> bool {
        if !self.should_defer_unsolicited_future_block(header, node, requested) {
            return false;
        }

        let block_hash = header.block_hash();
        self.note_observed_peer_tip(peer, header, node, false);
        self.queue_getheaders_if_needed(peer, node, outbound);
        let _ = dev::append_log(
            "p2p",
            &format!(
                "deferred far-ahead unsolicited block source={} peer={} height={} hash={} local_height={} target_height={}",
                source,
                peer,
                header.height,
                short_hash(&block_hash),
                node.height(),
                self.sync_state().best_height
            ),
        );
        true
    }

    fn handle_received_block(
        &mut self,
        peer: &str,
        block: Block,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        // FABLE-079: each input's witness commit reference is derived from
        // the txid and the header's witness root, and nothing in the header
        // commits to it. A copy of an honest block with one of those fields
        // changed therefore has the honest block's hash, fails validation
        // and used to get that hash marked invalid. Recompute the field, as
        // the compact-block path already does, so the copy is the same block.
        let block = finalize_compact_block_witness_refs(block);
        let block_hash = block.header.block_hash();
        let block_height = block.header.height;
        let block_size_bytes = block.full_size_bytes();
        let requested = self.downloader.is_inflight(block_hash);
        let active_limit = (block.header.previous_block_hash == node.tip_hash())
            .then(|| node.active_block_limit_vbytes_for_next_block());
        let active_limit_log_suffix = active_limit
            .map(|limit| format!(" active_limit_bytes={limit}"))
            .unwrap_or_default();
        let body_commitments = inspect_block_body_commitments(&block);
        if let Err(validation) = validate_received_block_envelope_with_commitments(
            &block,
            self.network,
            active_limit,
            body_commitments,
        ) {
            if body_commitments.is_unambiguously_committed() {
                self.mark_invalid_block_family(block_hash, block_height);
            } else {
                self.retry_block_after_peer_body_failure(
                    peer, block_hash, requested, node, outbound,
                );
            }
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "rejecting block envelope peer={} height={} hash={} body_committed={} body_ambiguous={} requested={} error={}{}",
                    peer,
                    block.header.height,
                    short_hash(&block_hash),
                    body_commitments.is_unambiguously_committed(),
                    body_commitments.is_ambiguous(),
                    requested,
                    validation,
                    active_limit_log_suffix
                ),
            );
            if !body_commitments.is_unambiguously_committed() {
                return Ok(());
            }
            return Err(NodeError::Validation(validation).into());
        }
        if self.defer_unsolicited_future_block(
            peer,
            &block.header,
            node,
            outbound,
            "block",
            requested,
        ) {
            self.pending_compact_blocks.remove(&block_hash);
            return Ok(());
        }
        if !self.admit_unsolicited_block_to_buffer(&block.header, node, requested) {
            self.note_observed_peer_tip(peer, &block.header, node, false);
            self.queue_getheaders_if_needed(peer, node, outbound);
            self.pending_compact_blocks.remove(&block_hash);
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "not buffering unsolicited block with unknown ancestry peer={} height={} hash={} kept={}",
                    peer,
                    block_height,
                    short_hash(&block_hash),
                    self.unattached_unsolicited_blocks.len()
                ),
            );
            return Ok(());
        }
        self.note_block_body_progress(peer, block_hash, requested);
        self.mark_block_state(
            block_hash,
            block_height,
            BlockValidationState::BodyDownloaded,
        );
        if node.is_canonical_block(&block_hash) {
            if p2p_trace_messages_enabled() {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "received duplicate block peer={} height={} hash={}",
                        peer,
                        block.header.height,
                        short_hash(&block_hash)
                    ),
                );
            }
            self.downloader.note_block_received_from_peer_with_size(
                peer,
                block_hash,
                block_size_bytes,
            );
            self.pending_compact_blocks.remove(&block_hash);
            self.side_branches.remove(&block_hash);
            self.remove_pending_header_block(block.header.height, &block_hash);
            self.mark_block_state(block_hash, block_height, BlockValidationState::Connected);
            self.push_block_download_work_for_peer(peer, node, outbound);
            self.process_buffered_branches(Some(peer), node, outbound)?;
            return Ok(());
        }

        if block.header.previous_block_hash == node.tip_hash() && self.chain_synced(node) {
            let sync_state = self.sync_state();
            let notify_live_block = sync_state.headers_synced
                && sync_state.best_height <= node.height().saturating_add(1);
            self.mark_block_state(
                block_hash,
                block_height,
                BlockValidationState::ValidationQueued,
            );
            let commit_started = Instant::now();
            let submit_result = node.submit_block(&block);
            if submit_result.is_ok() {
                self.note_chainstate_commit_latency(commit_started.elapsed());
            }
            match submit_result {
                Ok(()) => {
                    self.note_observed_peer_tip(peer, &block.header, node, false);
                    self.note_local_chain_progress(node);
                    self.mark_block_state(
                        block_hash,
                        block_height,
                        BlockValidationState::FullyValidated,
                    );
                    self.mark_block_state(
                        block_hash,
                        block_height,
                        BlockValidationState::Connected,
                    );
                    self.mark_finalized_boundary(node);
                    if should_log_block_progress(block.header.height) {
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "accepted block peer={} height={} hash={} new_local_height={} target_height={}",
                                peer,
                                block.header.height,
                                short_hash(&block_hash),
                                node.height(),
                                self.sync_state().best_height
                            ),
                        );
                    }
                    if notify_live_block {
                        let _ = notifications::notify_block_received(
                            self.network,
                            block.header.height,
                            block_hash,
                            block.transactions.len(),
                        );
                    }
                    self.downloader.note_block_received_from_peer_with_size(
                        peer,
                        block_hash,
                        block_size_bytes,
                    );
                    self.pending_compact_blocks.remove(&block_hash);
                    self.side_branches.remove(&block_hash);
                    self.side_branches.remove_canonical_blocks(node);
                    self.remove_pending_header_block(block.header.height, &block_hash);
                    self.push_block_download_work_for_peer(peer, node, outbound);
                    self.process_buffered_branches(Some(peer), node, outbound)?;
                    return Ok(());
                }
                Err(NodeError::Validation(ValidationError::FutureBlockTimestamp)) => {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "buffering future-timestamp block peer={} height={} hash={}",
                            peer,
                            block.header.height,
                            short_hash(&block_hash),
                        ),
                    );
                    self.mark_block_state(
                        block_hash,
                        block_height,
                        BlockValidationState::TempStoredUntrusted,
                    );
                }
                Err(NodeError::Validation(validation))
                    if Self::recoverable_tip_validation(&validation) =>
                {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "buffering recoverable block peer={} height={} hash={} reason={}",
                            peer,
                            block.header.height,
                            short_hash(&block_hash),
                            validation
                        ),
                    );
                    // Keep the block buffered so fork-choice can re-evaluate it once the
                    // branch is complete enough to compare by cumulative work.
                    self.mark_block_state(
                        block_hash,
                        block_height,
                        BlockValidationState::TempStoredUntrusted,
                    );
                }
                Err(err) if is_local_storage_fault(&err) => {
                    // A local disk/database failure says nothing about the block's
                    // validity: do not blacklist it or blame the peer (FABLE-031).
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "local storage fault while connecting block peer={} height={} hash={} error={}",
                            peer,
                            block.header.height,
                            short_hash(&block_hash),
                            err
                        ),
                    );
                    return Ok(());
                }
                Err(err) => {
                    if !body_commitments.is_unambiguously_committed() {
                        self.retry_block_after_peer_body_failure(
                            peer, block_hash, requested, node, outbound,
                        );
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "rejecting ambiguous block body peer={} height={} hash={} error={}",
                                peer,
                                block.header.height,
                                short_hash(&block_hash),
                                err
                            ),
                        );
                        return Ok(());
                    }
                    self.mark_invalid_block_family(block_hash, block_height);
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "rejecting block peer={} height={} hash={} error={}",
                            peer,
                            block.header.height,
                            short_hash(&block_hash),
                            err
                        ),
                    );
                    return Err(err.into());
                }
            }
        }

        self.note_observed_peer_tip(peer, &block.header, node, false);
        self.queue_getheaders_if_needed(peer, node, outbound);
        let previous_hash = block.header.previous_block_hash;
        if p2p_trace_messages_enabled() {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "buffering block peer={} height={} hash={} prev={} local_tip={}",
                    peer,
                    block.header.height,
                    short_hash(&block_hash),
                    short_hash(&block.header.previous_block_hash),
                    short_hash(&node.tip_hash())
                ),
            );
        }
        self.buffer_peer_block_with_known_ancestors(peer, block, node);
        // A block that just arrived may be the missing parent of earlier
        // unattached blocks.
        self.refresh_unattached_unsolicited_blocks(node);
        self.mark_block_state(
            block_hash,
            block_height,
            BlockValidationState::TempStoredUntrusted,
        );
        self.downloader
            .note_block_received_from_peer_with_size(peer, block_hash, block_size_bytes);
        self.pending_compact_blocks.remove(&block_hash);
        self.remove_pending_header_block(block_height, &block_hash);
        if !node.is_canonical_block(&previous_hash)
            && self.side_branches.get(&previous_hash).is_none()
            && p2p_trace_messages_enabled()
        {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "orphan parent needed peer={} parent={} child={}",
                    peer,
                    short_hash(&previous_hash),
                    short_hash(&block_hash)
                ),
            );
        }
        self.heal_buffered_branch_parents(Some(peer), node, outbound);
        self.push_block_download_work_for_peer(peer, node, outbound);
        self.process_buffered_branches_if_ready(Some(peer), node, outbound)?;

        Ok(())
    }

    fn retry_block_after_peer_body_failure(
        &mut self,
        peer: &str,
        block_hash: [u8; 48],
        requested: bool,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        self.connections
            .record_misbehavior(peer.to_string(), MALFORMED_BLOCK_BODY_MISBEHAVIOR_SCORE);
        self.pending_compact_blocks.remove(&block_hash);
        let body_already_stored = node.is_canonical_block(&block_hash)
            || self.side_branches.get(&block_hash).is_some_and(|block| {
                inspect_block_body_commitments(block).is_unambiguously_committed()
            });
        let already_invalid =
            self.block_validation_states.get(&block_hash) == Some(&BlockValidationState::Invalid);
        if body_already_stored || already_invalid {
            self.downloader.note_block_received(block_hash);
            return;
        }
        if !requested {
            return;
        }
        self.downloader.forget_completed(block_hash);
        self.downloader.note_not_found(peer, &[block_hash]);
        // A malformed or ambiguous body is a peer-specific failure. Schedule
        // the reopened hash across all eligible ready sources immediately;
        // asking only the failed socket leaves the scheduler correctly
        // refusing that peer while no alternate maintenance loop is woken.
        let history_ranges = self.peer_download_history_ranges(node.height().saturating_add(1));
        let max_blocks_in_flight = self.effective_max_blocks_in_flight(node);
        let max_requests_per_peer = self.effective_max_requests_per_peer(node);
        let max_requests_per_batch = self.effective_scheduled_block_request_batch_limit(node);
        let block_heights = &self.block_validation_heights;
        let assignments = self.downloader.assignments_filtered_limited(
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |candidate, hash| {
                peer_can_serve_download_hash(&history_ranges, block_heights, candidate, hash)
            },
        );
        for assignment in assignments {
            self.push_download_assignment(assignment, outbound);
        }
    }

    #[cfg(test)]
    fn branch_is_preferred_over_current(branch: &[Block], current_blocks: &[Block]) -> bool {
        let Some(first) = branch.first() else {
            return false;
        };
        let Some(fork_index) = current_blocks
            .iter()
            .position(|block| block.header.block_hash() == first.header.previous_block_hash)
        else {
            return false;
        };
        pow::branch_is_preferred(branch, &current_blocks[fork_index + 1..])
    }

    fn buffer_peer_block_with_known_ancestors(&mut self, peer: &str, block: Block, node: &Node) {
        let mut previous_hash = block.header.previous_block_hash;
        self.side_branches.insert(peer, block);

        let mut visited = BTreeSet::new();
        while !node.is_canonical_block(&previous_hash) && visited.insert(previous_hash) {
            let parent = self
                .side_branches
                .get_shared(&previous_hash)
                .or_else(|| self.side_branches.load_spilled(&previous_hash))
                .or_else(|| node.block_by_hash(previous_hash).map(Arc::new));
            let Some(parent) = parent else {
                break;
            };
            previous_hash = parent.header.previous_block_hash;
            self.side_branches.insert_shared(peer, parent);
        }
    }

    fn heal_buffered_branch_parents(
        &mut self,
        preferred_peer: Option<&str>,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        let mut discovered_local_parent = true;
        while discovered_local_parent {
            discovered_local_parent = false;
            for parent_hash in self.missing_buffered_parent_hashes(node) {
                let (parent, source) =
                    if let Some(parent) = self.side_branches.load_spilled(&parent_hash) {
                        (Some(parent), "reorg-disk-cache")
                    } else {
                        (
                            node.block_by_hash(parent_hash).map(Arc::new),
                            "local-archive",
                        )
                    };
                if let Some(parent) = parent {
                    let parent_peer = preferred_peer.unwrap_or("local-archive");
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "rehydrating buffered branch parent source={source} height={} hash={}",
                            parent.header.height,
                            short_hash(&parent_hash)
                        ),
                    );
                    self.side_branches.insert_shared(parent_peer, parent);
                    self.downloader.note_block_received(parent_hash);
                    discovered_local_parent = true;
                }
            }
        }

        if !self.buffered_parent_bridge_active(node) {
            return;
        }

        let missing_parents = self.bridge_parent_repair_hashes(node);
        let repair_hashes = missing_parents
            .iter()
            .copied()
            .map(Hash48::from)
            .collect::<BTreeSet<_>>();
        let mut queued = 0usize;
        for parent_hash in missing_parents
            .into_iter()
            .take(MAX_ORPHAN_PARENT_REQUESTS_PER_PASS)
            .rev()
        {
            // Repair hashes are already filtered to blocks we still need locally, so any stale
            // "completed" scheduler mark must be cleared before we try to queue the parent again.
            if self.downloader.forget_completed(parent_hash) {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "reopening missing buffered parent download parent={} local_height={}",
                        short_hash(&parent_hash),
                        node.height()
                    ),
                );
            }
            if self
                .downloader
                .queue_priority_block(preferred_peer, parent_hash)
            {
                queued = queued.saturating_add(1);
                if p2p_trace_messages_enabled() {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "queued orphan parent request peer={} parent={}",
                            preferred_peer.unwrap_or("<any>"),
                            short_hash(&parent_hash)
                        ),
                    );
                }
            }
        }
        if queued > 0 && p2p_trace_messages_enabled() {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "orphan bridge parent requests queued peer={} count={} local_height={}",
                    preferred_peer.unwrap_or("<any>"),
                    queued,
                    node.height()
                ),
            );
        }
        if let Some(peer) = preferred_peer {
            let bridge_capacity = self.bridge_parent_request_capacity_for_peer(peer);
            let max_blocks_in_flight = self
                .downloader
                .total_inflight_len()
                .saturating_add(bridge_capacity);
            let max_requests_per_peer = self
                .downloader
                .peer_inflight_len(peer)
                .saturating_add(bridge_capacity);
            let history_ranges = self.peer_download_history_ranges(node.height().saturating_add(1));
            let block_heights = &self.block_validation_heights;
            if let Some(assignment) = self.downloader.assignment_for_peer_filtered_limited(
                peer,
                max_blocks_in_flight,
                max_requests_per_peer,
                bridge_capacity,
                |candidate, hash| {
                    repair_hashes.contains(hash)
                        && peer_can_serve_download_hash(
                            &history_ranges,
                            block_heights,
                            candidate,
                            hash,
                        )
                },
            ) {
                self.push_download_assignment(assignment, outbound);
                return;
            }
            self.push_block_download_work_for_peer(peer, node, outbound);
        } else {
            self.stage_header_blocks_near_tip(node);
            // No peer socket owns this pass. Ready peers request staged work
            // from their own maintenance loops.
        }
    }

    fn note_pending_header_block(&mut self, peer: &str, height: u64, hash: [u8; 48]) {
        self.mark_block_state(hash, height, BlockValidationState::HeaderSeen);
        self.pending_header_blocks
            .entry(height)
            .or_default()
            .entry(hash)
            .or_default()
            .insert(peer.to_string());
    }

    fn validate_contextual_headers(
        &mut self,
        node: &Node,
        headers: &[BlockHeader],
    ) -> Result<(), NodeSyncError> {
        let mut staged: BTreeMap<[u8; 48], BlockHeader> = BTreeMap::new();
        // Live-network policy only: header relay should not pull work far beyond
        // local wall-clock time. Chainstate replay remains deterministic and does
        // not depend on the current clock.
        let maximum_timestamp = now_unix().saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);

        for header in headers {
            validate_announced_header_shape(header, self.network)?;
            let Some(parent) = staged
                .get(&header.previous_block_hash)
                .or_else(|| self.validated_headers.get(&header.previous_block_hash))
                .cloned()
                .or_else(|| {
                    node.block_by_hash(header.previous_block_hash)
                        .map(|block| block.header)
                })
            else {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "rejecting header with unknown parent height={} hash={} parent={}",
                        header.height,
                        short_hash(&header.block_hash()),
                        short_hash(&header.previous_block_hash)
                    ),
                );
                return Err(NodeSyncError::Protocol(
                    ProtocolError::InvalidHeadersSequence,
                ));
            };
            if header.height != parent.height.saturating_add(1)
                || header.timestamp > maximum_timestamp
            {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "rejecting contextual header shape height={} parent_height={} timestamp={} maximum_timestamp={}",
                        header.height, parent.height, header.timestamp, maximum_timestamp
                    ),
                );
                return Err(NodeSyncError::Protocol(
                    ProtocolError::InvalidHeadersSequence,
                ));
            }

            let history =
                header_validation_history(node, &self.validated_headers, &staged, parent)?;
            if !pow::next_block_timestamp_is_valid(&history, header.timestamp) {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "rejecting header timestamp height={} timestamp={} history_len={}",
                        header.height,
                        header.timestamp,
                        history.len()
                    ),
                );
                return Err(NodeSyncError::Protocol(
                    ProtocolError::InvalidHeadersSequence,
                ));
            }
            let expected_target =
                pow::target_for_next_block_with_timestamp(self.network, &history, header.timestamp);
            if header.difficulty_target_or_bits != expected_target
                || !pow::meets_target(&header.block_hash(), &expected_target)
            {
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "rejecting header proof height={} hash={} history_len={} target_matches={} proof_matches={}",
                        header.height,
                        short_hash(&header.block_hash()),
                        history.len(),
                        header.difficulty_target_or_bits == expected_target,
                        pow::meets_target(&header.block_hash(), &expected_target)
                    ),
                );
                return Err(NodeSyncError::Protocol(
                    ProtocolError::InvalidHeadersSequence,
                ));
            }
            staged.insert(header.block_hash(), header.clone());
        }

        let protected_hashes = staged.keys().copied().collect::<BTreeSet<_>>();
        self.validated_headers.extend(staged);
        self.prune_validated_header_cache(&protected_hashes);
        Ok(())
    }

    fn prune_validated_header_cache(&mut self, protected_hashes: &BTreeSet<[u8; 48]>) {
        let cache_limit = network_params(self.network)
            .limits
            .max_fast_download_ahead
            .saturating_add(network_params(self.network).limits.max_headers_per_message as u64)
            .max(1) as usize;
        let excess = self.validated_headers.len().saturating_sub(cache_limit);
        if excess == 0 {
            return;
        }

        // Select eviction candidates once. Repeatedly scanning the full cache for
        // each of a 2,000-header batch turns pruning into quadratic work and can
        // visibly pause initial sync on otherwise modest chains.
        let mut eviction_candidates = self
            .validated_headers
            .iter()
            .filter(|(hash, _)| !protected_hashes.contains(*hash))
            .map(|(hash, header)| (header.height, *hash))
            .collect::<Vec<_>>();
        eviction_candidates.sort_unstable_by_key(|(height, _)| *height);
        for (_, oldest_hash) in eviction_candidates.into_iter().take(excess) {
            self.validated_headers.remove(&oldest_hash);
        }
    }

    fn remove_pending_header_block(&mut self, height: u64, hash: &[u8; 48]) {
        if let Some(blocks_at_height) = self.pending_header_blocks.get_mut(&height) {
            blocks_at_height.remove(hash);
            if blocks_at_height.is_empty() {
                self.pending_header_blocks.remove(&height);
            }
        }
    }

    fn block_source_peers_for_height(
        &self,
        height: u64,
        mut peers: BTreeSet<String>,
    ) -> BTreeSet<String> {
        for snapshot in self.connections.peer_snapshots() {
            if !snapshot.handshake_ready {
                continue;
            }
            if snapshot
                .best_height
                .is_some_and(|best_height| best_height >= height)
            {
                peers.insert(snapshot.remote_addr);
            }
        }
        peers
    }

    fn stage_header_blocks_near_tip(&mut self, node: &Node) {
        if self.fast_body_download_backpressure_active(node) {
            let limits = network_params(self.network).limits;
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "fast body download paused by backpressure pending_validation={} untrusted_blocks={} untrusted_bytes={} runtime_buffered_bytes={} runtime_budget_bytes={} max_pending={} max_untrusted={} max_untrusted_bytes={}",
                    self.pending_tip_validation_blocks(node),
                    self.side_branches.len(),
                    self.side_branches.total_size_bytes(),
                    self.runtime_buffered_bytes(node),
                    limits.max_runtime_buffer_bytes,
                    limits.max_pending_validation_blocks,
                    limits.max_untrusted_block_cache,
                    limits.max_untrusted_block_cache_bytes,
                ),
            );
            return;
        }
        let max_height = node
            .height()
            .saturating_add(self.active_block_download_stage_lookahead(node));
        let heights = self
            .pending_header_blocks
            .range(..=max_height)
            .map(|(height, _)| *height)
            .collect::<Vec<_>>();
        for height in heights {
            let Some(blocks_at_height) = self.pending_header_blocks.remove(&height) else {
                continue;
            };
            for (hash, peers) in blocks_at_height {
                if self.header_conflicts_with_finalized_checkpoint(node, height, &hash) {
                    self.mark_block_state(hash, height, BlockValidationState::Invalid);
                    for peer in peers {
                        let banned = self.connections.record_misbehavior(peer.clone(), 40);
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "rejecting checkpoint-conflicting header peer={} banned={} height={} hash={} finalized_height={}",
                                peer,
                                banned,
                                height,
                                short_hash(&hash),
                                node.finalized_checkpoint()
                                    .ok()
                                    .flatten()
                                    .map(|checkpoint| checkpoint.height)
                                    .unwrap_or(0)
                            ),
                        );
                    }
                    continue;
                }
                if self
                    .block_validation_states
                    .get(&hash)
                    .is_some_and(|state| *state == BlockValidationState::Invalid)
                {
                    continue;
                }
                if node.is_canonical_block(&hash) {
                    self.mark_block_state(hash, height, BlockValidationState::Connected);
                    self.downloader.note_block_received(hash);
                    continue;
                }
                if self.side_branches.get(&hash).is_some() {
                    self.mark_block_state(hash, height, BlockValidationState::TempStoredUntrusted);
                    self.downloader.note_block_received(hash);
                    continue;
                }
                if let Some(block) = node.block_by_hash(hash) {
                    let source = peers
                        .iter()
                        .next()
                        .map(String::as_str)
                        .unwrap_or("local-archive");
                    self.buffer_peer_block_with_known_ancestors(source, block, node);
                    self.mark_block_state(hash, height, BlockValidationState::TempStoredUntrusted);
                    self.downloader.note_block_received(hash);
                    continue;
                }
                if self.downloader.forget_completed(hash) {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "reopened missing header body height={} hash={} local_height={}",
                            height,
                            short_hash(&hash),
                            node.height()
                        ),
                    );
                }
                let state = if self.checkpoint_anchor_allows_fast_download(node) {
                    BlockValidationState::CheckpointAnchored
                } else {
                    BlockValidationState::HeaderValidated
                };
                self.mark_block_state(hash, height, state);
                for peer in self.block_source_peers_for_height(height, peers) {
                    self.downloader.note_headers(&peer, [hash]);
                }
            }
        }
    }

    fn header_conflicts_with_finalized_checkpoint(
        &self,
        node: &Node,
        height: u64,
        hash: &[u8; 48],
    ) -> bool {
        let Some(finalized_checkpoint) = node.finalized_checkpoint().ok().flatten() else {
            return false;
        };
        if height > finalized_checkpoint.height {
            return false;
        }
        match node.block_record_by_height(height) {
            Some(record) => record.block_hash != *hash,
            None => true,
        }
    }

    fn missing_buffered_parent_hashes(&self, node: &Node) -> Vec<[u8; 48]> {
        let mut missing = BTreeMap::new();
        for entry in self.side_branches.blocks.values() {
            let parent_hash = entry.block.header.previous_block_hash;
            if node.is_canonical_block(&parent_hash)
                || self.side_branches.get(&parent_hash).is_some()
            {
                continue;
            }
            missing
                .entry(entry.block.header.height.saturating_sub(1))
                .or_insert_with(BTreeSet::new)
                .insert(parent_hash);
        }
        missing
            .into_values()
            .flat_map(|hashes| hashes.into_iter())
            .collect()
    }

    fn bridge_parent_repair_hashes(&self, node: &Node) -> Vec<[u8; 48]> {
        let mut repair = BTreeMap::new();
        for parent_hash in self.missing_buffered_parent_hashes(node) {
            let parent_height = self
                .side_branches
                .blocks
                .values()
                .find_map(|entry| {
                    (entry.block.header.previous_block_hash == parent_hash)
                        .then_some(entry.block.header.height.saturating_sub(1))
                })
                .unwrap_or_else(|| node.height().saturating_add(1));
            repair
                .entry(parent_height)
                .or_insert_with(BTreeSet::new)
                .insert(parent_hash);
        }

        let Some(max_missing_height) = repair.keys().next_back().copied() else {
            return Vec::new();
        };
        let start_height = node.height().saturating_add(1);
        if start_height <= max_missing_height {
            for (hash, height) in &self.block_validation_heights {
                if *height < start_height || *height > max_missing_height {
                    continue;
                }
                if self
                    .block_validation_states
                    .get(hash)
                    .is_some_and(|state| *state == BlockValidationState::Invalid)
                {
                    continue;
                }
                if node.is_canonical_block(hash)
                    || self.side_branches.get(hash).is_some()
                    || node.block_by_hash(*hash).is_some()
                {
                    continue;
                }
                repair
                    .entry(*height)
                    .or_insert_with(BTreeSet::new)
                    .insert(*hash);
            }
            for (height, blocks_at_height) in self
                .pending_header_blocks
                .range(start_height..=max_missing_height)
            {
                for hash in blocks_at_height.keys().copied() {
                    if node.is_canonical_block(&hash)
                        || self.side_branches.get(&hash).is_some()
                        || node.block_by_hash(hash).is_some()
                    {
                        continue;
                    }
                    repair
                        .entry(*height)
                        .or_insert_with(BTreeSet::new)
                        .insert(hash);
                }
            }
        } else {
            let request_count = repair.values().map(BTreeSet::len).sum::<usize>();
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "orphan bridge parent repair using backward gap local_height={} max_missing_height={} count={}",
                    node.height(),
                    max_missing_height,
                    request_count
                ),
            );
        }

        repair
            .into_values()
            .flat_map(|hashes| hashes.into_iter())
            .collect()
    }

    fn buffered_shared_branch_from_tip(
        &self,
        node: &Node,
        tip_hash: [u8; 48],
    ) -> Option<Vec<Arc<Block>>> {
        let mut branch_reversed = Vec::new();
        let mut current_hash = tip_hash;
        let mut visited = BTreeSet::new();

        loop {
            if !visited.insert(current_hash) {
                return None;
            }
            let block = self.side_branches.get_shared(&current_hash)?;
            let previous_hash = block.header.previous_block_hash;
            branch_reversed.push(block);
            if node.is_canonical_block(&previous_hash) {
                break;
            }
            if self.side_branches.get(&previous_hash).is_some() {
                current_hash = previous_hash;
                continue;
            }
            return None;
        }

        branch_reversed.reverse();
        Some(branch_reversed)
    }

    fn best_buffered_shared_branch(&self, node: &Node) -> Option<Vec<Arc<Block>>> {
        let mut best: Option<Vec<Arc<Block>>> = None;
        for tip_hash in self.side_branches.leaf_hashes() {
            let Some(candidate) = self.buffered_shared_branch_from_tip(node, tip_hash) else {
                continue;
            };
            if !shared_branch_is_preferred_over_current(node, &candidate) {
                continue;
            }
            match &best {
                None => best = Some(candidate),
                Some(current) if shared_branch_work(&candidate) > shared_branch_work(current) => {
                    best = Some(candidate)
                }
                _ => {}
            }
        }
        best
    }

    #[cfg(test)]
    fn best_buffered_branch(&self, node: &Node) -> Option<Vec<Block>> {
        self.best_buffered_shared_branch(node).map(|branch| {
            branch
                .into_iter()
                .map(|block| block.as_ref().clone())
                .collect()
        })
    }

    fn record_buffered_fork_evidence(&self, node: &mut Node) {
        let now = now_unix();
        for tip_hash in self
            .side_branches
            .leaf_hashes()
            .into_iter()
            .take(atho_storage::settlement::MAX_COMPETING_FORK_EVIDENCE)
        {
            if node
                .settlement_evidence()
                .competing_forks
                .iter()
                .any(|record| record.tip_hash == tip_hash && record.expires_at_unix > now)
            {
                continue;
            }
            let Some(shared_branch) = self.buffered_shared_branch_from_tip(node, tip_hash) else {
                continue;
            };
            let sources = self
                .side_branches
                .source_fingerprints_for_shared_branch(&shared_branch);
            let branch = shared_branch
                .into_iter()
                .map(|block| block.as_ref().clone())
                .collect::<Vec<_>>();
            if let Err(err) =
                node.record_competing_fork(&branch, sources, CompetingForkStatus::BodyReceived)
            {
                let _ = dev::append_log(
                    "p2p",
                    &format!("failed to persist competing-fork evidence: {err}"),
                );
            }
        }
    }

    fn process_buffered_branch_once(
        &mut self,
        preferred_peer: Option<&str>,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
        max_extension_blocks: usize,
    ) -> Result<usize, NodeSyncError> {
        if self.side_branches.is_empty() {
            return Ok(0);
        }

        loop {
            let Some(mut candidate_shared) = self.best_buffered_shared_branch(node) else {
                return Ok(0);
            };
            let is_extension = candidate_shared
                .first()
                .is_some_and(|block| block.header.previous_block_hash == node.tip_hash());
            let extension_cap = if !self.chain_synced(node) {
                max_extension_blocks.min(64)
            } else {
                max_extension_blocks
            };
            if is_extension && candidate_shared.len() > extension_cap {
                let original_len = candidate_shared.len();
                candidate_shared.truncate(extension_cap);
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "buffered extension connect batch capped count={} remaining={}",
                        candidate_shared.len(),
                        original_len.saturating_sub(candidate_shared.len())
                    ),
                );
            }
            if is_extension {
                let mut batch_bytes = 0usize;
                let byte_limited_count = candidate_shared
                    .iter()
                    .take_while(|block| {
                        let next = batch_bytes.saturating_add(block.full_size_bytes());
                        if batch_bytes > 0 && next > MAX_DATABASE_BATCH_BYTES {
                            return false;
                        }
                        batch_bytes = next;
                        true
                    })
                    .count()
                    .max(1);
                candidate_shared.truncate(byte_limited_count);
            }

            let candidate_hashes = candidate_shared
                .iter()
                .map(|candidate| candidate.header.block_hash())
                .collect::<Vec<_>>();
            let candidate_count = candidate_hashes.len();
            let candidate_sources = self
                .side_branches
                .source_fingerprints_for_shared_branch(&candidate_shared);
            let candidate_branch = candidate_shared
                .iter()
                .map(|block| block.as_ref().clone())
                .collect::<Vec<_>>();
            let historical_linear_batch =
                is_extension && candidate_branch.len() > 1 && !self.chain_synced(node);
            let commit_started = Instant::now();
            let selection_result = if historical_linear_batch {
                node.connect_historical_extension_batch(&candidate_branch)
            } else {
                node.consider_branch(&candidate_branch)
            };
            if selection_result.is_ok() {
                self.note_chainstate_commit_latency(commit_started.elapsed());
            }
            match selection_result {
                Ok(selection) if selection.outcome != ChainSelectionOutcome::KeptCurrent => {
                    self.note_local_chain_progress(node);
                    for hash in &candidate_hashes {
                        let hash = *hash;
                        let height = self
                            .block_validation_heights
                            .get(&hash)
                            .copied()
                            .unwrap_or_else(|| {
                                node.block_by_hash(hash)
                                    .map(|block| block.header.height)
                                    .unwrap_or_default()
                            });
                        self.mark_block_state(hash, height, BlockValidationState::FullyValidated);
                        self.mark_block_state(hash, height, BlockValidationState::Connected);
                        self.downloader.note_block_received(hash);
                        self.pending_compact_blocks.remove(&hash);
                        self.side_branches.remove(&hash);
                    }
                    self.mark_finalized_boundary(node);
                    self.side_branches.remove_canonical_blocks(node);
                    if let Some(peer) = preferred_peer {
                        self.push_block_download_work_for_peer(peer, node, outbound);
                    } else {
                        self.stage_header_blocks_near_tip(node);
                        // This path has no owning peer socket. Each ready peer's next
                        // maintenance pass will request its own staged work.
                    }
                    return Ok(candidate_count);
                }
                Ok(_) => return Ok(0),
                Err(NodeError::Validation(ValidationError::FutureBlockTimestamp)) => {
                    let tip = candidate_hashes
                        .last()
                        .copied()
                        .map(|hash| short_hash(&hash))
                        .unwrap_or_else(|| String::from("<empty>"));
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "deferring buffered future-timestamp branch tip={} local_height={}",
                            tip,
                            node.height()
                        ),
                    );
                    return Ok(0);
                }
                Err(NodeError::Storage(StorageError::ForkPointUnavailable)) => {
                    if let Some(tip_hash) = candidate_hashes.last().copied() {
                        self.side_branches.remove(&tip_hash);
                        return Ok(1);
                    }
                }
                Err(err) if is_local_storage_fault(&err) => {
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "local storage fault while selecting buffered branch error={}",
                            err
                        ),
                    );
                    return Ok(0);
                }
                Err(err) if Self::recoverable_branch_error(&err) => {
                    let _ = node.record_competing_fork(
                        &candidate_branch,
                        candidate_sources.clone(),
                        CompetingForkStatus::ContextuallyInvalid,
                    );
                    let tip = candidate_hashes
                        .last()
                        .copied()
                        .map(|hash| short_hash(&hash))
                        .unwrap_or_else(|| String::from("<empty>"));
                    let _ = dev::append_log(
                        "p2p",
                        &format!(
                            "dropping structurally invalid complete side branch tip={} error={}",
                            tip, err
                        ),
                    );
                    return Ok(self.drop_failed_branch_tip(&candidate_hashes));
                }
                Err(err) => {
                    let _ = node.record_competing_fork(
                        &candidate_branch,
                        candidate_sources,
                        CompetingForkStatus::ContextuallyInvalid,
                    );
                    let tip = candidate_hashes
                        .last()
                        .copied()
                        .map(|hash| short_hash(&hash))
                        .unwrap_or_else(|| String::from("<empty>"));
                    let _ = dev::append_log(
                        "p2p",
                        &format!("dropping invalid side branch tip={} error={}", tip, err),
                    );
                    return Ok(self.drop_failed_branch_tip(&candidate_hashes));
                }
            }
        }
    }

    /// Handles a candidate branch whose selection failed.
    ///
    /// The failure is only known to lie somewhere in the branch, so only the
    /// branch tip (and anything built on it) is marked invalid. Its ancestors
    /// stay buffered and are re-evaluated as a shorter candidate; they are only
    /// retried while they remain preferred over the active chain, so the extra
    /// attempts are bounded by real proof of work. Marking every block invalid
    /// let one cheap invalid child blacklist an honest heavier branch (FABLE-002).
    fn drop_failed_branch_tip(&mut self, candidate_hashes: &[[u8; 48]]) -> usize {
        let Some(&tip) = candidate_hashes.last() else {
            return 1;
        };
        let height = self
            .block_validation_heights
            .get(&tip)
            .copied()
            .unwrap_or_default();
        self.mark_invalid_block_family(tip, height).max(1)
    }

    fn process_buffered_branches(
        &mut self,
        preferred_peer: Option<&str>,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        self.record_buffered_fork_evidence(node);
        let mut connected_or_dropped = 0usize;
        let max_connect_blocks = max_buffered_extension_connect_blocks_per_pass();
        loop {
            let remaining = max_connect_blocks.saturating_sub(connected_or_dropped);
            if remaining == 0 {
                return Ok(());
            }
            let progressed =
                self.process_buffered_branch_once(preferred_peer, node, outbound, remaining)?;
            if progressed == 0 {
                return Ok(());
            }
            connected_or_dropped = connected_or_dropped.saturating_add(progressed);
        }
    }

    /// Coalesces the linear IBD path into storage batches while preserving the
    /// immediate single-block path at the live tip. A quiet/idle downloader
    /// always flushes the tail, so a partial batch cannot strand progress.
    fn process_buffered_branches_if_ready(
        &mut self,
        preferred_peer: Option<&str>,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        if self.chain_synced(node) {
            return self.process_buffered_branches(preferred_peer, node, outbound);
        }
        let contiguous = self
            .best_buffered_shared_branch(node)
            .map(|branch| branch.len())
            .unwrap_or(0);
        let body_quiet = self.last_block_body_received_unix != 0
            && now_unix().saturating_sub(self.last_block_body_received_unix) >= 1;
        if contiguous >= HISTORICAL_CONNECT_BATCH_MIN_BLOCKS
            || self.downloader.is_idle()
            || body_quiet
        {
            self.process_buffered_branches(preferred_peer, node, outbound)?;
        }
        Ok(())
    }

    fn recoverable_tip_validation(validation: &ValidationError) -> bool {
        matches!(
            validation,
            ValidationError::InvalidBlockHeight | ValidationError::BlockParentHashMismatch
        )
    }

    fn recoverable_branch_error(error: &NodeError) -> bool {
        match error {
            NodeError::Validation(validation) => Self::recoverable_tip_validation(validation),
            NodeError::Storage(StorageError::InvalidBranchSequence) => true,
            _ => false,
        }
    }

    fn recoverable_relay_transaction_error(error: &NodeError) -> bool {
        matches!(
            error,
            NodeError::Validation(
                ValidationError::MissingUtxo
                    | ValidationError::InsufficientConfirmations
                    | ValidationError::MempoolConflict
                    // FABLE-078: a full pool or a package limit is this
                    // node's own policy. Pools differ between nodes, so the
                    // peer that relayed the transaction did nothing wrong.
                    | ValidationError::MempoolPolicyLimit
            )
        )
    }

    fn handle_compact_block(
        &mut self,
        peer: &str,
        message: CompactBlockMessage,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        self.prune_pending_compact_blocks();
        let block_hash = message.header.block_hash();
        let poor_overlap = self
            .compact_relay_performance
            .get(peer)
            .copied()
            .is_some_and(CompactRelayPerformance::has_poor_overlap);
        validate_announced_header_shape(&message.header, self.network)?;
        if node
            .block_by_hash(message.header.previous_block_hash)
            .is_some()
            || self
                .validated_headers
                .contains_key(&message.header.previous_block_hash)
        {
            self.validate_contextual_headers(node, std::slice::from_ref(&message.header))?;
        }
        let requested = self.downloader.is_inflight(block_hash);
        if self.defer_unsolicited_future_block(
            peer,
            &message.header,
            node,
            outbound,
            "compact",
            requested,
        ) {
            return Ok(());
        }
        if self.pending_compact_blocks.contains_key(&block_hash) {
            return Ok(());
        }
        let performance = self
            .compact_relay_performance
            .entry(peer.to_string())
            .or_default();
        performance.attempts = performance.attempts.saturating_add(1);
        if poor_overlap {
            self.note_compact_full_block_fallback(peer);
            self.request_full_block_from_peer(peer, block_hash, outbound);
            return Ok(());
        }
        let mempool_by_short_id = compact_mempool_lookup(
            &message.header,
            message.short_ids.iter().copied(),
            node.mempool_entries_iter(),
        );
        match reconstruct_compact_block(
            &message,
            |short_id| compact_lookup_result(&mempool_by_short_id, short_id),
            &BTreeMap::new(),
        )? {
            CompactBlockReconstruction::Complete(block) => {
                let block = finalize_compact_block_witness_refs(*block);
                if !inspect_block_body_commitments(&block).is_unambiguously_committed() {
                    self.note_compact_full_block_fallback(peer);
                    self.request_full_block_from_peer(peer, block_hash, outbound);
                    return Ok(());
                }
                let performance = self
                    .compact_relay_performance
                    .entry(peer.to_string())
                    .or_default();
                performance.direct_reconstructions =
                    performance.direct_reconstructions.saturating_add(1);
                self.handle_received_block(peer, block, node, outbound)?;
            }
            CompactBlockReconstruction::Missing { indexes, .. } => {
                self.note_observed_peer_tip(peer, &message.header, node, false);
                self.pending_compact_blocks.insert(
                    block_hash,
                    PendingCompactBlock {
                        peer: peer.to_string(),
                        message,
                        mempool_by_short_id,
                        overrides: BTreeMap::new(),
                        expected_indexes: indexes.clone(),
                        received_at: SystemTime::now(),
                    },
                );
                self.compact_transaction_requests
                    .retain(|(hash, requested_from)| *hash != block_hash || requested_from != peer);
                self.compact_transaction_requests
                    .push_back((block_hash, peer.to_string()));
                while self.compact_transaction_requests.len() > MAX_PENDING_COMPACT_BLOCKS {
                    self.compact_transaction_requests.pop_front();
                }
                self.prune_pending_compact_blocks();
                outbound.push(ConnectionEvent::Send {
                    peer: peer.to_string(),
                    message: NetworkMessage::new(
                        self.network,
                        MessagePayload::GetBlockTxn(GetBlockTxnMessage {
                            block_hash: Hash48::from(block_hash),
                            indexes,
                        }),
                    ),
                });
            }
        }
        Ok(())
    }

    fn serve_getblocktxn(
        &self,
        peer: &str,
        request: GetBlockTxnMessage,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        let block_hash = request.block_hash.into_inner();
        let Some(block) = node.block_by_hash(block_hash) else {
            outbound.push(ConnectionEvent::Send {
                peer: peer.to_string(),
                message: NetworkMessage::new(
                    self.network,
                    MessagePayload::NotFound {
                        inventory: vec![InventoryVector {
                            kind: InventoryKind::Block,
                            hash: Hash48::from(block_hash),
                        }],
                    },
                ),
            });
            return;
        };

        let indexes = request.indexes;
        let Some(transactions) = indexes
            .iter()
            .map(|index| block.transactions.get(*index as usize).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            outbound.push(ConnectionEvent::Send {
                peer: peer.to_string(),
                message: NetworkMessage::new(
                    self.network,
                    MessagePayload::NotFound {
                        inventory: vec![InventoryVector {
                            kind: InventoryKind::Block,
                            hash: Hash48::from(block_hash),
                        }],
                    },
                ),
            });
            return;
        };
        outbound.push(ConnectionEvent::Send {
            peer: peer.to_string(),
            message: NetworkMessage::new(
                self.network,
                MessagePayload::BlockTxn(BlockTxnMessage {
                    block_hash: Hash48::from(block_hash),
                    indexes,
                    transactions,
                }),
            ),
        });
    }

    fn handle_blocktxn(
        &mut self,
        peer: &str,
        response: BlockTxnMessage,
        node: &mut Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) -> Result<(), NodeSyncError> {
        if response.indexes.len() != response.transactions.len() {
            return Err(NodeSyncError::Protocol(ProtocolError::InvalidCompactBlock));
        }
        self.prune_pending_compact_blocks();
        let block_hash = response.block_hash.into_inner();
        // FABLE-081: this node asked the peer for these transactions. If the
        // block arrived another way, or the request timed out or was evicted
        // before the answer came, the answer is late, not hostile. Each
        // request excuses one answer, so unasked-for replies are still an
        // error.
        let answers_own_request = self
            .compact_transaction_requests
            .iter()
            .position(|(hash, requested_from)| *hash == block_hash && requested_from == peer)
            .map(|index| self.compact_transaction_requests.remove(index))
            .is_some();
        let Some((expected_peer, expected_indexes)) = self
            .pending_compact_blocks
            .get(&block_hash)
            .map(|pending| (pending.peer.clone(), pending.expected_indexes.clone()))
        else {
            if answers_own_request {
                return Ok(());
            }
            return Err(NodeSyncError::Protocol(ProtocolError::UnexpectedPayload));
        };
        if peer != expected_peer.as_str() {
            return Err(NodeSyncError::Protocol(ProtocolError::UnexpectedPayload));
        }
        if response.indexes != expected_indexes {
            self.connections.record_misbehavior(
                peer.to_string(),
                MALFORMED_COMPACT_RESPONSE_MISBEHAVIOR_SCORE,
            );
            self.pending_compact_blocks.remove(&block_hash);
            self.note_compact_full_block_fallback(peer);
            self.request_full_block_from_peer(peer, block_hash, outbound);
            return Ok(());
        }
        let reconstruction = {
            let pending = self
                .pending_compact_blocks
                .get_mut(&block_hash)
                .expect("pending compact block checked above");
            for (index, transaction) in response.indexes.into_iter().zip(response.transactions) {
                pending.overrides.insert(index, transaction);
            }
            reconstruct_compact_block(
                &pending.message,
                |short_id| compact_lookup_result(&pending.mempool_by_short_id, short_id),
                &pending.overrides,
            )?
        };
        match reconstruction {
            CompactBlockReconstruction::Complete(block) => {
                self.pending_compact_blocks.remove(&block_hash);
                let block = finalize_compact_block_witness_refs(*block);
                if !inspect_block_body_commitments(&block).is_unambiguously_committed() {
                    self.connections.record_misbehavior(
                        peer.to_string(),
                        MALFORMED_COMPACT_RESPONSE_MISBEHAVIOR_SCORE,
                    );
                    self.note_compact_full_block_fallback(peer);
                    self.request_full_block_from_peer(peer, block_hash, outbound);
                    return Ok(());
                }
                let performance = self
                    .compact_relay_performance
                    .entry(peer.to_string())
                    .or_default();
                performance.recovered_reconstructions =
                    performance.recovered_reconstructions.saturating_add(1);
                self.handle_received_block(peer, block, node, outbound)?;
            }
            CompactBlockReconstruction::Missing { .. } => {
                self.pending_compact_blocks.remove(&block_hash);
                self.note_compact_full_block_fallback(peer);
                self.request_full_block_from_peer(peer, block_hash, outbound);
            }
        }
        Ok(())
    }

    fn request_full_block_from_peer(
        &mut self,
        peer: &str,
        block_hash: [u8; 48],
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        self.pending_compact_blocks.remove(&block_hash);
        outbound.push(ConnectionEvent::Send {
            peer: peer.to_string(),
            message: NetworkMessage::new(
                self.network,
                MessagePayload::GetData {
                    inventory: vec![InventoryVector {
                        kind: InventoryKind::Block,
                        hash: Hash48::from(block_hash),
                    }],
                },
            ),
        });
    }

    fn note_compact_full_block_fallback(&mut self, peer: &str) {
        let performance = self
            .compact_relay_performance
            .entry(peer.to_string())
            .or_default();
        performance.full_block_fallbacks = performance.full_block_fallbacks.saturating_add(1);
    }

    fn prune_pending_compact_blocks(&mut self) {
        let now = SystemTime::now();
        self.pending_compact_blocks.retain(|_, pending| {
            now.duration_since(pending.received_at).unwrap_or_default()
                < PENDING_COMPACT_BLOCK_TIMEOUT
        });
        let compact_byte_budget = network_params(self.network)
            .limits
            .max_runtime_buffer_bytes
            .checked_div(4)
            .unwrap_or(0)
            .max(MAX_BLOCK_RAW_BYTES);
        while self.pending_compact_blocks.len() > MAX_PENDING_COMPACT_BLOCKS
            || self.pending_compact_memory_bytes() > compact_byte_budget
        {
            let Some(oldest) = self
                .pending_compact_blocks
                .iter()
                .min_by_key(|(_, pending)| pending.received_at)
                .map(|(hash, _)| *hash)
            else {
                break;
            };
            self.pending_compact_blocks.remove(&oldest);
        }
    }

    fn missing_inventory_requests(
        &self,
        node: &Node,
        inventory: &[InventoryVector],
        chain_synced: bool,
    ) -> Vec<InventoryVector> {
        inventory
            .iter()
            .filter(|vector| match vector.kind {
                InventoryKind::Block => {
                    chain_synced && !node.is_canonical_block(&vector.hash.into_inner())
                }
                // During initial catch-up, ignore mempool relay entirely so a policy-only
                // transaction error cannot disconnect the sync peer or starve block download.
                InventoryKind::Transaction => {
                    chain_synced && !node.mempool_contains(&vector.hash.into_inner())
                }
            })
            .take(network_params(self.network).limits.max_requests_per_peer)
            .cloned()
            .collect()
    }

    fn chain_synced(&self, node: &Node) -> bool {
        self.sync_state().headers_synced
            && self.sync_peer_tip_verified()
            && !self.has_unresolved_advertised_height(node)
            && self.sync_state().local_tip_satisfies_target(
                node.height(),
                Some(Hash48::from(node.tip_hash())),
                Some(Hash48::from(node.chainwork_bytes())),
            )
    }

    fn sync_peer_tip_verified(&self) -> bool {
        if matches!(self.network, Network::Regnet | Network::Prunetest) {
            return true;
        }

        self.connections
            .peer_snapshots()
            .into_iter()
            .filter(|peer| peer.handshake_ready)
            .any(|peer| {
                let Some(observation) = self.peer_sync_observations.get(&peer.remote_addr) else {
                    return false;
                };
                let Some(served_height) = observation.served_terminal_height else {
                    return false;
                };
                let advertised_height = observation
                    .advertised_best_height
                    .or(peer.best_height)
                    .unwrap_or(served_height);
                served_height >= advertised_height && !observation.has_unserved_advertised_height()
            })
    }

    fn known_header_height(&self, node: &Node, block_hash: &[u8; 48]) -> Option<u64> {
        node.known_block_height(block_hash)
            .or_else(|| self.block_validation_heights.get(block_hash).copied())
    }

    fn mark_block_state(&mut self, hash: [u8; 48], height: u64, state: BlockValidationState) {
        let _state_label = state.as_str();
        if matches!(
            state,
            BlockValidationState::HeaderSeen | BlockValidationState::HeaderValidated
        ) {
            self.block_first_seen_at
                .entry(hash)
                .or_insert_with(SystemTime::now);
        } else if state == BlockValidationState::BodyDownloaded {
            if let Some(first_seen) = self.block_first_seen_at.remove(&hash) {
                let elapsed = SystemTime::now()
                    .duration_since(first_seen)
                    .unwrap_or_default()
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64;
                self.propagation_samples_ms.push_back(elapsed);
                while self.propagation_samples_ms.len() > MAX_PROPAGATION_SAMPLES {
                    self.propagation_samples_ms.pop_front();
                }
            }
        } else if state == BlockValidationState::Invalid {
            self.block_first_seen_at.remove(&hash);
        }
        self.block_validation_heights.insert(hash, height);
        let previous = self.block_validation_states.insert(hash, state);
        if state == BlockValidationState::Invalid && previous != Some(BlockValidationState::Invalid)
        {
            self.invalid_block_order.push_back(hash);
            while self.invalid_block_order.len() > MAX_TRACKED_INVALID_BLOCKS {
                let Some(oldest) = self.invalid_block_order.pop_front() else {
                    break;
                };
                if self.block_validation_states.get(&oldest) == Some(&BlockValidationState::Invalid)
                {
                    self.block_validation_states.remove(&oldest);
                    self.block_validation_heights.remove(&oldest);
                }
            }
        } else if state == BlockValidationState::Connected {
            self.connected_marks_since_prune += 1;
            if self.connected_marks_since_prune >= CONNECTED_STATE_PRUNE_INTERVAL {
                self.connected_marks_since_prune = 0;
                self.prune_deep_connected_states(height);
            }
        }
    }

    fn prune_deep_connected_states(&mut self, connected_height: u64) {
        let Some(floor) = connected_height.checked_sub(RETAINED_CONNECTED_STATE_DEPTH) else {
            return;
        };
        let heights = &self.block_validation_heights;
        let deep = self
            .block_validation_states
            .iter()
            .filter(|(_, state)| {
                matches!(
                    state,
                    BlockValidationState::Connected | BlockValidationState::Finalized
                )
            })
            .filter(|(hash, _)| heights.get(*hash).is_some_and(|height| *height < floor))
            .map(|(hash, _)| *hash)
            .collect::<Vec<_>>();
        for hash in deep {
            self.block_validation_states.remove(&hash);
            self.block_validation_heights.remove(&hash);
        }
    }

    fn mark_invalid_block_family(&mut self, hash: [u8; 48], height: u64) -> usize {
        self.mark_block_state(hash, height, BlockValidationState::Invalid);
        self.downloader.note_block_received(hash);
        self.pending_compact_blocks.remove(&hash);
        self.remove_pending_header_block(height, &hash);

        let mut removed = usize::from(self.side_branches.remove(&hash).is_some());
        for descendant in self.side_branches.remove_descendants_of(&hash) {
            let descendant_hash = descendant.header.block_hash();
            self.mark_block_state(
                descendant_hash,
                descendant.header.height,
                BlockValidationState::Invalid,
            );
            self.downloader.note_block_received(descendant_hash);
            self.pending_compact_blocks.remove(&descendant_hash);
            self.remove_pending_header_block(descendant.header.height, &descendant_hash);
            removed = removed.saturating_add(1);
        }

        if removed > 1 {
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "pruned invalid side branch family root={} descendants={}",
                    short_hash(&hash),
                    removed.saturating_sub(1)
                ),
            );
        }
        removed
    }

    fn mark_finalized_boundary(&mut self, node: &Node) {
        let Some(checkpoint) = node.finalized_checkpoint().ok().flatten() else {
            return;
        };
        self.mark_block_state(
            checkpoint.block_hash,
            checkpoint.height,
            BlockValidationState::Finalized,
        );
    }

    fn pending_tip_validation_blocks(&self, node: &Node) -> usize {
        self.count_pending_tip_validation_blocks(node, true)
    }

    /// Pending work that can actually be validated: unsolicited blocks whose
    /// ancestry does not reach the known chain are left out, so they cannot
    /// pause serving, mining or block download (FABLE-072). Parent repair
    /// still sees them through `pending_tip_validation_blocks`.
    fn pending_attached_validation_blocks(&self, node: &Node) -> usize {
        self.count_pending_tip_validation_blocks(node, false)
    }

    fn count_pending_tip_validation_blocks(&self, node: &Node, count_unattached: bool) -> usize {
        let local_height = node.height();
        let preferred_hashes = self.preferred_buffered_branch_hashes(node);
        let side_branch_blocks = self
            .side_branches
            .blocks
            .iter()
            .filter(|(hash, entry)| {
                (entry.block.header.height > local_height
                    && (count_unattached || !self.unattached_unsolicited_blocks.contains(*hash)))
                    || preferred_hashes.contains(*hash)
            })
            .count();
        side_branch_blocks.max(
            self.block_validation_states
                .iter()
                .filter(|(_, state)| state.is_untrusted_pending_validation())
                .filter(|(hash, _)| {
                    preferred_hashes.contains(*hash)
                        || ((count_unattached
                            || !self.unattached_unsolicited_blocks.contains(*hash))
                            && self
                                .block_validation_heights
                                .get(*hash)
                                .is_some_and(|height| *height > local_height))
                })
                .count(),
        )
    }

    fn preferred_buffered_branch_hashes(&self, node: &Node) -> BTreeSet<[u8; 48]> {
        self.best_buffered_shared_branch(node)
            .unwrap_or_default()
            .into_iter()
            .map(|block| block.header.block_hash())
            .collect()
    }

    fn checkpoint_anchor_allows_fast_download(&self, node: &Node) -> bool {
        if !network_params(self.network)
            .limits
            .enable_checkpoint_anchored_sync
        {
            return false;
        }
        // Genesis is the hard anchor for fresh nodes. Once local finality exists,
        // the finalized checkpoint becomes the stronger anchor.
        node.finalized_checkpoint().ok().flatten().is_some() || node.height() == 0
    }

    fn fast_body_download_backpressure_active(&self, node: &Node) -> bool {
        let limits = network_params(self.network).limits;
        let pending_validation = self.pending_attached_validation_blocks(node);
        pending_validation >= limits.max_pending_validation_blocks
            || self.side_branches.len() >= limits.max_untrusted_block_cache
            || self.side_branches.total_size_bytes() >= limits.max_untrusted_block_cache_bytes
            || self.runtime_buffered_bytes(node) >= limits.max_runtime_buffer_bytes
            || self.side_branches.max_height().is_some_and(|height| {
                height.saturating_sub(node.height()) >= limits.max_fast_download_ahead
            })
    }

    fn block_download_stage_lookahead(&self, node: &Node) -> u64 {
        let limits = network_params(self.network).limits;
        if limits.enable_fast_body_download
            && limits.enable_background_validation
            && self.checkpoint_anchor_allows_fast_download(node)
        {
            limits.max_fast_download_ahead
        } else {
            self.block_download_lookahead()
        }
    }

    fn active_block_download_stage_lookahead(&self, node: &Node) -> u64 {
        if self.buffered_parent_bridge_active(node) {
            self.block_download_lookahead()
                .clamp(1, BRIDGE_PARENT_STAGE_LOOKAHEAD)
        } else {
            self.block_download_stage_lookahead(node)
        }
    }

    fn maybe_request_mempool_snapshots(
        &mut self,
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        if !self.chain_synced(node) {
            self.mempool_snapshot_peers.clear();
            return;
        }

        for snapshot in self
            .connections
            .peer_snapshots()
            .into_iter()
            .filter(|snapshot| snapshot.handshake_ready)
        {
            let peer = snapshot.remote_addr;
            if !self.mempool_snapshot_peers.insert(peer.clone()) {
                continue;
            }
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "requesting mempool snapshot peer={} local_height={} target_height={}",
                    peer,
                    node.height(),
                    self.sync_state().best_height
                ),
            );
            let payload = if snapshot
                .services
                .is_some_and(|services| services & NODE_MEMPOOL_RECONCILIATION != 0)
            {
                let mut salt_bytes = [0u8; 8];
                if getrandom(&mut salt_bytes).is_err() {
                    salt_bytes = now_unix().to_le_bytes();
                }
                let salt = u64::from_le_bytes(salt_bytes);
                let mut short_ids = node
                    .mempool_txids()
                    .into_iter()
                    .take(network_params(self.network).limits.max_inv_per_message)
                    .map(|txid| mempool_short_id(salt, txid))
                    .collect::<Vec<_>>();
                short_ids.sort_unstable();
                short_ids.dedup();
                MessagePayload::MempoolReconcile(MempoolReconcileMessage { salt, short_ids })
            } else {
                MessagePayload::MemPool
            };
            outbound.push(ConnectionEvent::Send {
                peer,
                message: NetworkMessage::new(self.network, payload),
            });
        }
    }

    fn serve_getdata(
        &self,
        peer: &str,
        inventory: &[InventoryVector],
        node: &Node,
        outbound: &mut Vec<ConnectionEvent>,
    ) {
        let mut not_found = Vec::new();
        let chain_synced = self.chain_synced(node);
        let limits = network_params(self.network).limits;
        let mut block_responses = 0usize;
        let mut response_bytes = 0usize;
        for vector in inventory.iter().take(limits.max_requests_per_peer) {
            match vector.kind {
                InventoryKind::Block => {
                    if let Some(block) = node.block_by_hash(vector.hash.into_inner()) {
                        let block_bytes = block.full_size_bytes();
                        if block_responses >= limits.max_block_responses_per_getdata
                            || response_bytes.saturating_add(block_bytes)
                                > limits.max_getdata_response_bytes
                        {
                            break;
                        }
                        block_responses = block_responses.saturating_add(1);
                        response_bytes = response_bytes.saturating_add(block_bytes);
                        if p2p_trace_messages_enabled() {
                            let _ = dev::append_log(
                                "p2p",
                                &format!(
                                    "serving block peer={} height={} hash={}",
                                    peer,
                                    block.header.height,
                                    short_hash(&block.header.block_hash())
                                ),
                            );
                        }
                        outbound.push(ConnectionEvent::Send {
                            peer: peer.to_string(),
                            message: NetworkMessage::new(
                                self.network,
                                MessagePayload::Block(block),
                            ),
                        });
                    } else {
                        not_found.push(vector.clone());
                    }
                }
                InventoryKind::Transaction => {
                    if !chain_synced {
                        not_found.push(vector.clone());
                        continue;
                    }
                    if let Some(transaction) = node.mempool_transaction(&vector.hash.into_inner()) {
                        outbound.push(ConnectionEvent::Send {
                            peer: peer.to_string(),
                            message: NetworkMessage::new(
                                self.network,
                                MessagePayload::Tx(transaction),
                            ),
                        });
                    } else {
                        not_found.push(vector.clone());
                    }
                }
            }
        }
        if !not_found.is_empty() {
            let missing = not_found
                .iter()
                .map(|item| short_hash(&item.hash.into_inner()))
                .collect::<Vec<_>>();
            let _ = dev::append_log(
                "p2p",
                &format!(
                    "getdata notfound peer={} count={} hashes=[{}]",
                    peer,
                    not_found.len(),
                    missing.join(",")
                ),
            );
            outbound.push(ConnectionEvent::Send {
                peer: peer.to_string(),
                message: NetworkMessage::new(
                    self.network,
                    MessagePayload::NotFound {
                        inventory: not_found,
                    },
                ),
            });
        }
    }
}

fn finalize_compact_block_witness_refs(block: Block) -> Block {
    let witness_root = block.header.witness_root;
    let transactions = block
        .transactions
        .iter()
        .map(|tx| finalize_witness_commit_refs(tx, witness_root))
        .collect::<Vec<_>>();
    let witnesses = transactions
        .iter()
        .filter_map(|tx| tx.witness_payload().map(|witness| (tx.txid(), witness)))
        .collect();
    Block {
        transactions,
        witnesses,
        ..block
    }
}

#[derive(Debug, Clone)]
enum CompactMempoolCandidate {
    Unique(std::sync::Arc<atho_core::transaction::Transaction>),
    Collision,
}

fn compact_mempool_lookup<'a>(
    header: &BlockHeader,
    relevant_short_ids: impl IntoIterator<Item = u64>,
    entries: impl IntoIterator<Item = &'a MempoolEntry>,
) -> HashMap<u64, CompactMempoolCandidate> {
    use std::collections::hash_map::Entry;

    let relevant = relevant_short_ids.into_iter().collect::<BTreeSet<_>>();
    let short_id_key = compact_short_id_key(header);
    let mut lookup = HashMap::new();
    for entry in entries {
        let transaction = &entry.transaction;
        let short_id = compact_short_id_with_key(&short_id_key, entry.witness_commitment_hash());
        if !relevant.contains(&short_id) {
            continue;
        }
        match lookup.entry(short_id) {
            Entry::Vacant(entry) => {
                entry.insert(CompactMempoolCandidate::Unique(std::sync::Arc::clone(
                    transaction,
                )));
            }
            Entry::Occupied(mut entry) => {
                entry.insert(CompactMempoolCandidate::Collision);
            }
        }
    }
    lookup
}

fn compact_lookup_result(
    lookup: &HashMap<u64, CompactMempoolCandidate>,
    short_id: u64,
) -> CompactTransactionLookup {
    match lookup.get(&short_id) {
        Some(CompactMempoolCandidate::Unique(transaction)) => {
            CompactTransactionLookup::Unique(std::sync::Arc::clone(transaction))
        }
        Some(CompactMempoolCandidate::Collision) => CompactTransactionLookup::Collision,
        None => CompactTransactionLookup::Missing,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockBodyCommitmentStatus {
    merkle_matches: bool,
    witness_matches: bool,
    merkle_mutated: bool,
    witness_mutated: bool,
    duplicate_txids: bool,
    duplicate_witness_ids: bool,
}

impl BlockBodyCommitmentStatus {
    fn is_ambiguous(self) -> bool {
        self.merkle_mutated
            || self.witness_mutated
            || self.duplicate_txids
            || self.duplicate_witness_ids
    }

    fn is_unambiguously_committed(self) -> bool {
        self.merkle_matches && self.witness_matches && !self.is_ambiguous()
    }
}

fn inspect_block_body_commitments(block: &Block) -> BlockBodyCommitmentStatus {
    let merkle = merkle_root_with_mutation(&block.transactions);
    let witness = witness_root_with_mutation(&block.transactions);
    BlockBodyCommitmentStatus {
        merkle_matches: merkle.root == block.header.merkle_root,
        witness_matches: witness.root == block.header.witness_root,
        merkle_mutated: merkle.mutated,
        witness_mutated: witness.mutated,
        duplicate_txids: merkle.duplicate_leaves,
        duplicate_witness_ids: witness.duplicate_leaves,
    }
}

fn validate_announced_header_shape(
    header: &BlockHeader,
    network: Network,
) -> Result<(), NodeSyncError> {
    if header.network_id != network
        || !rules::is_supported_block_version(header.version, header.height)
        || header.timestamp == 0
        || !header.has_consensus_founders_hashes()
        || !pow::target_within_bounds(&header.difficulty_target_or_bits)
        || !pow::meets_target(&header.block_hash(), &header.difficulty_target_or_bits)
    {
        return Err(NodeSyncError::Protocol(
            ProtocolError::InvalidHeadersSequence,
        ));
    }
    Ok(())
}

fn header_validation_history(
    node: &Node,
    cached: &BTreeMap<[u8; 48], BlockHeader>,
    staged: &BTreeMap<[u8; 48], BlockHeader>,
    mut current: BlockHeader,
) -> Result<Vec<Block>, NodeSyncError> {
    let history_limit = POW_AVERAGING_WINDOW_BLOCKS
        .saturating_add(POW_MEDIAN_WINDOW_BLOCKS)
        .max(2) as usize;
    let mut reverse_history = Vec::with_capacity(history_limit);

    loop {
        let current_height = current.height;
        let previous_hash = current.previous_block_hash;
        reverse_history.push(Block {
            header: current,
            ..Block::default()
        });
        if current_height == 0 || reverse_history.len() >= history_limit {
            break;
        }
        current = staged
            .get(&previous_hash)
            .or_else(|| cached.get(&previous_hash))
            .cloned()
            .or_else(|| node.block_by_hash(previous_hash).map(|block| block.header))
            .ok_or(NodeSyncError::Protocol(
                ProtocolError::InvalidHeadersSequence,
            ))?;
        if current.height.saturating_add(1) != current_height {
            return Err(NodeSyncError::Protocol(
                ProtocolError::InvalidHeadersSequence,
            ));
        }
    }

    reverse_history.reverse();
    Ok(reverse_history)
}

impl Default for NodeSync {
    fn default() -> Self {
        Self::new(Network::Mainnet)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn short_hash(hash: &[u8; 48]) -> String {
    hex::encode(hash)[..12].to_string()
}

fn p2p_trace_messages_enabled() -> bool {
    dev::trace_logs_enabled() || std::env::var_os("ATHO_P2P_TRACE_MESSAGES").is_some()
}

fn should_log_block_progress(height: u64) -> bool {
    p2p_trace_messages_enabled() || height <= 10 || height.is_multiple_of(100)
}

#[cfg(test)]
fn validate_received_block_envelope(
    block: &Block,
    network: Network,
    active_block_limit_vbytes: Option<u64>,
) -> Result<(), ValidationError> {
    validate_received_block_envelope_with_commitments(
        block,
        network,
        active_block_limit_vbytes,
        inspect_block_body_commitments(block),
    )
}

/// Errors that reflect this node's own disk or database rather than the block.
fn is_local_storage_fault(err: &NodeError) -> bool {
    matches!(
        err,
        NodeError::Storage(
            StorageError::Io(_)
                | StorageError::Lmdb(_)
                | StorageError::PathUnavailable
                | StorageError::CorruptData
        )
    )
}

fn validate_received_block_envelope_with_commitments(
    block: &Block,
    network: Network,
    active_block_limit_vbytes: Option<u64>,
    body_commitments: BlockBodyCommitmentStatus,
) -> Result<(), ValidationError> {
    if block.transactions.is_empty() {
        return Err(ValidationError::EmptyBlock);
    }
    if !rules::is_supported_block_version(block.header.version, block.header.height) {
        return Err(ValidationError::InvalidBlockVersion);
    }
    if block.header.network_id != network {
        return Err(ValidationError::BlockNetworkMismatch);
    }
    if block.header.timestamp == 0 {
        return Err(ValidationError::InvalidBlockTimestamp);
    }
    if !block.header.has_consensus_founders_hashes() {
        return Err(ValidationError::InvalidFoundersHash);
    }
    if !pow::target_within_bounds(&block.header.difficulty_target_or_bits) {
        return Err(ValidationError::BlockTargetOutOfBounds);
    }
    if !pow::meets_target(
        &block.header.block_hash(),
        &block.header.difficulty_target_or_bits,
    ) {
        return Err(ValidationError::ProofOfWorkInvalid);
    }
    if !block.transactions[0].is_coinbase() {
        return Err(ValidationError::InvalidCoinbase);
    }
    if block.transactions[1..].iter().any(|tx| tx.is_coinbase()) {
        return Err(ValidationError::MultipleCoinbaseTransactions);
    }
    if !body_commitments.merkle_matches {
        return Err(ValidationError::BlockMerkleRootMismatch);
    }
    if !body_commitments.witness_matches {
        return Err(ValidationError::BlockWitnessRootMismatch);
    }
    if body_commitments.is_ambiguous() {
        return Err(ValidationError::DuplicateTransactionId);
    }
    let size_metrics = block.size_metrics();
    if size_metrics.raw_size_bytes > MAX_BLOCK_RAW_BYTES
        || size_metrics.vsize_bytes > MAX_BLOCK_VBYTES
        || size_metrics.weight_bytes > MAX_BLOCK_WEIGHT
    {
        return Err(ValidationError::BlockTooLarge);
    }
    if active_block_limit_vbytes.is_some_and(|limit| size_metrics.vsize_bytes as u64 > limit) {
        return Err(ValidationError::BlockTooLarge);
    }
    Ok(())
}

fn max_buffered_extension_connect_blocks_per_pass() -> usize {
    if let Ok(value) = std::env::var("ATHO_MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS") {
        if let Ok(parsed) = value.parse::<usize>() {
            return parsed.max(1);
        }
    }
    #[cfg(test)]
    if let Ok(value) = std::env::var("ATHO_TEST_MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS") {
        if let Ok(parsed) = value.parse::<usize>() {
            return parsed.max(1);
        }
    }
    MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mempool_policy_refusal_is_not_a_relay_peer_fault() {
        // FABLE-078
        assert!(NodeSync::recoverable_relay_transaction_error(
            &NodeError::Validation(ValidationError::MempoolPolicyLimit)
        ));
        assert!(!NodeSync::recoverable_relay_transaction_error(
            &NodeError::Validation(ValidationError::FeeBelowMinimum)
        ));
    }
    use crate::config::NodeConfig;
    use crate::mempool::MempoolEntry;
    use crate::miner::Miner;
    use crate::test_support::acquire_global_test_lock;
    use crate::validation::{derive_sig_ref_short, derive_witness_commit_ref};
    use atho_core::address::public_key_digest;
    use atho_core::block::{merkle_root, witness_root, BlockHeader};
    use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::consensus::{pow, subsidy};
    use atho_core::genesis;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use atho_crypto::falcon::{generate_from_seed, sign};
    use atho_p2p::protocol::PeerAddress;
    use atho_storage::db::{ChainstateSnapshot, Database};
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_storage::utxo::UtxoEntry;
    use std::collections::VecDeque;
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Debug)]
    struct SandboxPeer {
        id: String,
        node: Node,
        sync: NodeSync,
    }

    #[derive(Debug)]
    struct QueuedSend {
        from: String,
        to: String,
        message: NetworkMessage,
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
        _lock: crate::test_support::TestLockGuard,
    }

    impl SandboxPeer {
        fn new(id: &str, network: Network) -> Self {
            let node = Node::new(NodeConfig::new(network));
            let mut sync = NodeSync::new(network);
            sync.prime(&node);
            Self {
                id: id.to_string(),
                node,
                sync,
            }
        }

        fn new_persistent(id: &str, network: Network) -> Self {
            let node = Node::load_or_new(NodeConfig::new(network));
            let mut sync = NodeSync::new(network);
            sync.prime(&node);
            Self {
                id: id.to_string(),
                node,
                sync,
            }
        }
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let lock = acquire_global_test_lock();
            let previous = env::var_os(key);
            env::set_var(key, value);
            Self {
                key,
                previous,
                _lock: lock,
            }
        }

        fn set_path(key: &'static str, value: &std::path::Path) -> Self {
            let lock = acquire_global_test_lock();
            let previous = env::var_os(key);
            env::set_var(key, value);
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
                env::set_var(self.key, previous);
            } else {
                env::remove_var(self.key);
            }
        }
    }

    fn temp_data_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "atho-sync-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn witness_bytes_for_tx(tx: &Transaction) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-node-sync-test").expect("falcon keypair");
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Regnet, tx),
        )
        .expect("falcon signature")
        .0;
        let pubkey = keypair.public_key.0;
        let txid = tx.txid();
        let staged = TxWitness {
            signature: signature.clone(),
            pubkey: pubkey.clone(),
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: derive_sig_ref_short(&txid, &signature, index as u32),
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
            signature: signature.clone(),
            pubkey,
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: derive_sig_ref_short(&txid, &signature, index as u32),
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

    fn test_lock() -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-node-sync-test").expect("falcon keypair");
        atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec()
    }

    fn coinbase_block(
        network: Network,
        height: u64,
        previous_block_hash: [u8; 48],
        target: [u8; 48],
        timestamp: u64,
    ) -> Block {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(network, height),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: height as u32,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        Block::new(
            BlockHeader {
                version: 1,
                network_id: network,
                height,
                previous_block_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        )
    }

    fn synthetic_coinbase_block(
        network: Network,
        height: u64,
        previous_block_hash: [u8; 48],
        salt: u8,
    ) -> Block {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(network, height),
                locking_script: atho_core::address::falcon_locking_script(
                    &[salt ^ height as u8; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: height as u32,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        Block::new(
            BlockHeader {
                version: 1,
                network_id: network,
                height,
                previous_block_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1_700_000_000 + u64::from(salt) * 10_000 + height * 75,
                difficulty_target_or_bits: pow::target_for_height(network, height),
                nonce: u64::from(salt) << 32 | height,
            },
            transactions,
        )
    }

    #[test]
    fn disk_backed_reorg_cache_round_trips_and_bounds_blocks() {
        let root = temp_data_dir("reorg-disk-cache");
        let mut cache = SideBranchDiskCache::open(root.clone(), 2 * MAX_BLOCK_RAW_BYTES, 1)
            .expect("open reorg cache");
        let first = synthetic_coinbase_block(Network::Regnet, 1, [1; 48], 1);
        let second = synthetic_coinbase_block(Network::Regnet, 2, first.header.block_hash(), 2);
        let first_hash = first.header.block_hash();
        let second_hash = second.header.block_hash();

        cache.store(&first).expect("store first block");
        assert_eq!(
            cache
                .load(&first_hash)
                .map(|block| block.header.block_hash()),
            Some(first_hash)
        );
        cache.store(&second).expect("store second block");

        assert_eq!(cache.entries.len(), 1);
        assert!(cache.load(&second_hash).is_some());
        assert!(cache.load(&first_hash).is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn runtime_pressure_scales_work_before_reaching_the_hard_budget() {
        let budget = 1_000;
        assert_eq!(runtime_pressure_divisor_for(499, budget), 1);
        assert_eq!(runtime_pressure_divisor_for(500, budget), 2);
        assert_eq!(runtime_pressure_divisor_for(750, budget), 4);
        assert_eq!(runtime_pressure_divisor_for(900, budget), 8);
        assert_eq!(runtime_pressure_divisor_for(1_000, budget), 16);
    }

    #[test]
    fn completed_sync_rate_uses_last_progress_instead_of_idle_time() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        let now = now_unix();
        sync.sync_started_unix = now.saturating_sub(100);
        sync.last_block_progress_unix = now.saturating_sub(50);
        sync.downloaded_blocks_total = 500;

        let diagnostics = sync.fast_download_diagnostics(&node);
        assert_eq!(diagnostics.sync_elapsed_secs, 50);
        assert_eq!(diagnostics.downloaded_blocks_per_second_milli, 10_000);
    }

    fn persist_synthetic_chain(network: Network, height: u64, salt: u8) -> [u8; 48] {
        let genesis = genesis::genesis_state(network).block;
        let mut blocks = vec![genesis];
        let mut previous_hash = blocks[0].header.block_hash();
        for next_height in 1..=height {
            let block = synthetic_coinbase_block(network, next_height, previous_hash, salt);
            previous_hash = block.header.block_hash();
            blocks.push(block);
        }
        let snapshot = ChainstateSnapshot {
            height,
            tip_hash: previous_hash,
            tip_header: blocks.last().map(|block| block.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &blocks,
            ),
        };
        Database::open(network)
            .expect("database")
            .replace_chainstate(&snapshot, &synthetic_chain_utxos(network, &blocks), &blocks)
            .expect("replace synthetic chainstate");
        previous_hash
    }

    fn synthetic_chain_utxos(network: Network, blocks: &[Block]) -> Vec<UtxoEntry> {
        blocks
            .iter()
            .flat_map(|block| {
                block.transactions.iter().flat_map(move |transaction| {
                    let txid = transaction.txid();
                    transaction
                        .outputs
                        .iter()
                        .enumerate()
                        .map(move |(output_index, output)| {
                            UtxoEntry::new(
                                network,
                                txid,
                                output_index as u32,
                                output.value_atoms,
                                output.locking_script.clone(),
                                block.header.height,
                                transaction.is_coinbase(),
                            )
                        })
                })
            })
            .collect()
    }

    fn mine_reference_blocks(network: Network, count: usize) -> Vec<Block> {
        let miner = Miner::new(1);
        let mut node = Node::new(NodeConfig::new(network));
        let mut blocks = Vec::new();
        for height in 1..=count {
            blocks.push(
                node.mine_and_connect_candidate_block(&miner)
                    .unwrap_or_else(|_| panic!("mine reference block {height}")),
            );
        }
        blocks
    }

    fn mine_with_timestamp_offset(node: &mut Node, miner: &Miner, offset: u64) -> Block {
        let mut candidate = node.build_candidate_block().expect("candidate block");
        let minimum = pow::minimum_next_block_timestamp(node.blocks())
            .expect("candidate history has a timestamp floor");
        let maximum = pow::maximum_next_block_timestamp(node.blocks())
            .expect("candidate history has a timestamp ceiling");
        candidate.header.timestamp =
            minimum.saturating_add(offset.min(maximum.saturating_sub(minimum)));
        candidate.header.difficulty_target_or_bits =
            node.difficulty_target_for_next_block_at(candidate.header.timestamp);
        let block = miner.solve_block(candidate);
        node.connect_block(&block).expect("connect mined block");
        block
    }

    fn solved_testnet_header(height: u64, previous_block_hash: [u8; 48]) -> BlockHeader {
        let mut header = BlockHeader {
            version: 1,
            network_id: Network::Testnet,
            height,
            previous_block_hash,
            merkle_root: [1; 48],
            witness_root: [2; 48],
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: genesis::genesis_state(Network::Testnet)
                .block
                .header
                .timestamp
                .saturating_add(height.max(1)),
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Testnet),
            nonce: 0,
        };
        while !pow::meets_target(&header.block_hash(), &header.difficulty_target_or_bits) {
            header.nonce = header.nonce.checked_add(1).expect("header nonce space");
        }
        header
    }

    fn signed_missing_utxo_transaction(previous_txid: [u8; 48]) -> Transaction {
        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        }
    }

    #[test]
    fn compact_lookup_result_preserves_collision_and_missing_states() {
        let transaction = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x55; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let mut lookup = std::collections::HashMap::new();
        lookup.insert(
            7,
            CompactMempoolCandidate::Unique(std::sync::Arc::new(transaction.clone())),
        );
        lookup.insert(8, CompactMempoolCandidate::Collision);

        assert_eq!(
            compact_lookup_result(&lookup, 7),
            CompactTransactionLookup::Unique(std::sync::Arc::new(transaction.clone()))
        );
        assert_eq!(
            compact_lookup_result(&lookup, 8),
            CompactTransactionLookup::Collision
        );
        assert_eq!(
            compact_lookup_result(&lookup, 9),
            CompactTransactionLookup::Missing
        );
    }

    #[test]
    fn compact_relay_switches_to_full_blocks_after_repeated_poor_overlap() {
        let mut performance = CompactRelayPerformance {
            attempts: 4,
            direct_reconstructions: 1,
            recovered_reconstructions: 0,
            full_block_fallbacks: 3,
        };
        assert!(performance.has_poor_overlap());

        performance.recovered_reconstructions = 1;
        assert!(!performance.has_poor_overlap());
    }

    fn block_between_launch_and_active_limit(
        network: Network,
        height: u64,
        previous_block_hash: [u8; 48],
        active_limit_bytes: u64,
    ) -> Block {
        let target_size = usize::try_from(active_limit_bytes).expect("active limit usize");
        let mut low = 0usize;
        let mut high = target_size.saturating_add(32);
        loop {
            let mid = low.saturating_add(high.saturating_sub(low) / 2);
            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms_for_network(network, height),
                    locking_script: vec![0x33; mid],
                }],
                lock_time: height as u32,
                witness: vec![],
            };
            let transactions = vec![coinbase];
            let block = Block::new(
                BlockHeader {
                    version: 1,
                    network_id: network,
                    height,
                    previous_block_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: genesis::genesis_state(network)
                        .block
                        .header
                        .timestamp
                        .saturating_add(height.max(1)),
                    difficulty_target_or_bits: pow::initial_target_for_network(network),
                    nonce: 0,
                },
                transactions,
            );
            match block.full_size_bytes().cmp(&target_size) {
                std::cmp::Ordering::Less => {
                    low = mid.saturating_add(1);
                }
                std::cmp::Ordering::Greater => high = mid,
                std::cmp::Ordering::Equal => {
                    let raw_size = block.size_metrics().raw_size_bytes as u64;
                    assert!(raw_size > MIN_BLOCK_LIMIT_VBYTES as u64);
                    assert!(raw_size <= active_limit_bytes);
                    return Miner::new(1).solve_block(block);
                }
            }
            assert!(
                low < high,
                "could not construct block inside expanded adaptive limit"
            );
        }
    }

    fn sign_transaction(tx: Transaction) -> Transaction {
        Transaction {
            witness: witness_bytes_for_tx(&tx),
            ..tx
        }
    }

    fn collect_events(
        queue: &mut VecDeque<QueuedSend>,
        notices: &mut Vec<SyncNotice>,
        from: &str,
        events: Vec<ConnectionEvent>,
    ) {
        for event in events {
            match event {
                ConnectionEvent::Send { peer, message } => queue.push_back(QueuedSend {
                    from: from.to_string(),
                    to: peer,
                    message,
                }),
                ConnectionEvent::Ready { peer, best_height } => {
                    notices.push(SyncNotice::Ready { peer, best_height });
                }
                ConnectionEvent::Disconnect { peer, reason } => {
                    notices.push(SyncNotice::Disconnected { peer, reason });
                }
                ConnectionEvent::Message { .. } => panic!("unexpected raw message event"),
            }
        }
    }

    fn collect_handshake_events(
        queue: &mut VecDeque<QueuedSend>,
        notices: &mut Vec<SyncNotice>,
        from: &str,
        events: Vec<ConnectionEvent>,
    ) {
        for event in events {
            match event {
                ConnectionEvent::Send { peer, message }
                    if matches!(
                        message.payload,
                        MessagePayload::Version(_) | MessagePayload::Verack
                    ) =>
                {
                    queue.push_back(QueuedSend {
                        from: from.to_string(),
                        to: peer,
                        message,
                    });
                }
                ConnectionEvent::Send { .. } => {}
                ConnectionEvent::Ready { peer, best_height } => {
                    notices.push(SyncNotice::Ready { peer, best_height });
                }
                ConnectionEvent::Disconnect { peer, reason } => {
                    notices.push(SyncNotice::Disconnected { peer, reason });
                }
                ConnectionEvent::Message { .. } => panic!("unexpected raw message event"),
            }
        }
    }

    fn outbound_getdata_hashes(events: &[ConnectionEvent]) -> Vec<[u8; 48]> {
        events
            .iter()
            .flat_map(|event| match event {
                ConnectionEvent::Send {
                    message:
                        NetworkMessage {
                            payload: MessagePayload::GetData { inventory },
                            ..
                        },
                    ..
                } => inventory
                    .iter()
                    .filter(|item| item.kind == InventoryKind::Block)
                    .map(|item| item.hash.into_inner())
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }

    fn outbound_getdata_peers(events: &[ConnectionEvent]) -> Vec<String> {
        events
            .iter()
            .filter_map(|event| match event {
                ConnectionEvent::Send {
                    peer,
                    message:
                        NetworkMessage {
                            payload: MessagePayload::GetData { .. },
                            ..
                        },
                } => Some(peer.clone()),
                _ => None,
            })
            .collect()
    }

    fn synthetic_header_hash(height: u64, salt: u8) -> [u8; 48] {
        let mut hash = [salt; 48];
        hash[..8].copy_from_slice(&height.to_be_bytes());
        hash[47] = salt ^ (height as u8);
        hash
    }

    fn drain(
        left: &mut SandboxPeer,
        right: &mut SandboxPeer,
        queue: &mut VecDeque<QueuedSend>,
    ) -> Vec<SyncNotice> {
        let mut notices = Vec::new();
        while let Some(queued) = queue.pop_front() {
            if queued.to == left.id {
                let (events, mut new_notices) = left
                    .sync
                    .receive(&queued.from, queued.message, &mut left.node)
                    .expect("left receive");
                collect_events(queue, &mut notices, &left.id, events);
                notices.append(&mut new_notices);
            } else if queued.to == right.id {
                let (events, mut new_notices) = right
                    .sync
                    .receive(&queued.from, queued.message, &mut right.node)
                    .expect("right receive");
                collect_events(queue, &mut notices, &right.id, events);
                notices.append(&mut new_notices);
            } else {
                panic!("unknown peer {}", queued.to);
            }
        }
        notices
    }

    fn connect(left: &mut SandboxPeer, right: &mut SandboxPeer) -> Vec<SyncNotice> {
        left.sync.add_manual_peer(right.id.clone());
        right.sync.add_manual_peer(left.id.clone());
        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        collect_events(&mut queue, &mut notices, &left.id, events);
        let mut drained = drain(left, right, &mut queue);
        notices.append(&mut drained);
        notices
    }

    fn connect_handshake_only(left: &mut SandboxPeer, right: &mut SandboxPeer) -> Vec<SyncNotice> {
        left.sync.add_manual_peer(right.id.clone());
        right.sync.add_manual_peer(left.id.clone());
        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        collect_handshake_events(&mut queue, &mut notices, &left.id, events);
        while let Some(queued) = queue.pop_front() {
            if queued.to == left.id {
                let (events, mut new_notices) = left
                    .sync
                    .receive(&queued.from, queued.message, &mut left.node)
                    .expect("left receive");
                collect_handshake_events(&mut queue, &mut notices, &left.id, events);
                notices.append(&mut new_notices);
            } else if queued.to == right.id {
                let (events, mut new_notices) = right
                    .sync
                    .receive(&queued.from, queued.message, &mut right.node)
                    .expect("right receive");
                collect_handshake_events(&mut queue, &mut notices, &right.id, events);
                notices.append(&mut new_notices);
            } else {
                panic!("unknown peer {}", queued.to);
            }
        }
        notices
    }

    #[test]
    fn received_block_envelope_rejects_merkle_root_mismatch() {
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = coinbase_block(
            Network::Regnet,
            1,
            genesis::genesis_hash(Network::Regnet),
            target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        block.header.merkle_root = [0xAA; 48];
        block = Miner::new(1).solve_block(block);

        let err = validate_received_block_envelope(&block, Network::Regnet, None).unwrap_err();
        assert_eq!(err, ValidationError::BlockMerkleRootMismatch);
    }

    #[test]
    fn received_block_envelope_rejects_duplicate_last_commitment_alias() {
        let target = pow::initial_target_for_network(Network::Regnet);
        let coinbase = coinbase_block(
            Network::Regnet,
            1,
            genesis::genesis_hash(Network::Regnet),
            target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        )
        .transactions
        .remove(0);
        let clean_transactions = vec![
            coinbase,
            signed_missing_utxo_transaction([0x51; 48]),
            signed_missing_utxo_transaction([0x52; 48]),
        ];
        let mut header = BlockHeader {
            version: 1,
            network_id: Network::Regnet,
            height: 1,
            previous_block_hash: genesis::genesis_hash(Network::Regnet),
            merkle_root: merkle_root(&clean_transactions),
            witness_root: witness_root(&clean_transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
            difficulty_target_or_bits: target,
            nonce: 0,
        };
        while !pow::meets_target(&header.block_hash(), &target) {
            header.nonce = header.nonce.checked_add(1).expect("nonce");
        }
        let clean = Block::new(header.clone(), clean_transactions.clone());
        let mut aliased_transactions = clean_transactions;
        aliased_transactions.push(aliased_transactions[2].clone());
        let aliased = Block::new(header, aliased_transactions);
        let status = inspect_block_body_commitments(&aliased);

        assert_eq!(clean.header.block_hash(), aliased.header.block_hash());
        assert_eq!(clean.merkle_root(), aliased.merkle_root());
        assert_eq!(clean.compute_witness_root(), aliased.compute_witness_root());
        assert!(status.merkle_matches);
        assert!(status.witness_matches);
        assert!(status.is_ambiguous());
        assert!(!status.is_unambiguously_committed());
        assert_eq!(
            validate_received_block_envelope(&aliased, Network::Regnet, None),
            Err(ValidationError::DuplicateTransactionId)
        );
    }

    #[test]
    fn received_block_envelope_rejects_same_txid_identity_variants() {
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut coinbase_source = coinbase_block(
            Network::Regnet,
            1,
            genesis::genesis_hash(Network::Regnet),
            target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        let coinbase = coinbase_source.transactions.remove(0);
        let base = signed_missing_utxo_transaction([0x53; 48]);
        let variant = Transaction {
            witness: vec![0x7f],
            ..base.clone()
        };
        assert_eq!(base.txid(), variant.txid());
        assert_ne!(base.wtxid(), variant.wtxid());
        assert_ne!(
            base.witness_commitment_hash(),
            variant.witness_commitment_hash()
        );
        let transactions = vec![coinbase, base, variant];
        let mut header = BlockHeader {
            version: 1,
            network_id: Network::Regnet,
            height: 1,
            previous_block_hash: genesis::genesis_hash(Network::Regnet),
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
            difficulty_target_or_bits: target,
            nonce: 0,
        };
        while !pow::meets_target(&header.block_hash(), &target) {
            header.nonce = header.nonce.checked_add(1).expect("nonce");
        }
        let block = Block::new(header, transactions);
        let status = inspect_block_body_commitments(&block);

        assert!(status.merkle_matches);
        assert!(status.witness_matches);
        assert!(status.duplicate_txids);
        assert!(status.is_ambiguous());
        assert_eq!(
            validate_received_block_envelope(&block, Network::Regnet, None),
            Err(ValidationError::DuplicateTransactionId)
        );
    }

    #[test]
    fn malformed_body_cannot_poison_the_committed_header_hash() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut reference = Node::new(NodeConfig::new(Network::Regnet));
        let valid_block = reference
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine valid reference block");
        let block_hash = valid_block.header.block_hash();
        let mut malformed = valid_block.clone();
        malformed.transactions[0].outputs[0]
            .locking_script
            .push(0x42);
        assert!(!inspect_block_body_commitments(&malformed).is_unambiguously_committed());

        let mut outbound = Vec::new();
        local
            .sync
            .handle_received_block(
                "malicious",
                malformed.clone(),
                &mut local.node,
                &mut outbound,
            )
            .expect("reject uncommitted body without poisoning header");

        assert_ne!(
            local.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::Invalid)
        );
        assert!(!local.sync.downloader.is_completed(block_hash));

        local
            .sync
            .handle_received_block("honest", valid_block, &mut local.node, &mut outbound)
            .expect("accept valid body for the same header");
        assert_eq!(local.node.tip_hash(), block_hash);
        assert_eq!(
            local.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::Connected)
        );
        assert!(local.sync.downloader.is_completed(block_hash));

        outbound.clear();
        local
            .sync
            .handle_received_block(
                "malicious-replay",
                malformed,
                &mut local.node,
                &mut outbound,
            )
            .expect("ignore corrupt replay without redownloading a stored block");
        assert!(local.sync.downloader.is_completed(block_hash));
        assert!(outbound.iter().all(|event| !matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetData { inventory },
                    ..
                },
                ..
            } if inventory.iter().any(|item| item.hash == Hash48::from(block_hash))
        )));
    }

    #[test]
    fn duplicate_last_body_retries_another_peer_and_accepts_valid_body() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut reference = Node::new(NodeConfig::new(Network::Regnet));
        let seed_one = [0x61; 48];
        let seed_two = [0x62; 48];
        let seed_value = 25_000;
        let script_one = crate::dev::locking_script_for_seed(Network::Regnet, seed_one);
        let script_two = crate::dev::locking_script_for_seed(Network::Regnet, seed_two);
        let seed_entries = || {
            [
                UtxoEntry::new(
                    Network::Regnet,
                    seed_one,
                    0,
                    seed_value,
                    script_one.clone(),
                    0,
                    false,
                ),
                UtxoEntry::new(
                    Network::Regnet,
                    seed_two,
                    0,
                    seed_value,
                    script_two.clone(),
                    0,
                    false,
                ),
            ]
        };
        reference
            .dev_seed_chainstate(0, reference.tip_hash(), seed_entries())
            .expect("seed reference chainstate");
        local
            .node
            .dev_seed_chainstate(0, local.node.tip_hash(), seed_entries())
            .expect("seed local chainstate");

        for transaction in [
            crate::dev::signed_spend_transaction(Network::Regnet, seed_one, seed_value, script_one)
                .expect("first spend"),
            crate::dev::signed_spend_transaction(Network::Regnet, seed_two, seed_value, script_two)
                .expect("second spend"),
        ] {
            let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
            reference
                .submit_transaction(MempoolEntry::new(transaction, fee_atoms))
                .expect("submit reference transaction");
        }

        let valid_block = reference
            .mine_candidate_block(&Miner::new(1))
            .expect("mine valid three-transaction block");
        assert_eq!(valid_block.transactions.len(), 3);
        let block_hash = valid_block.header.block_hash();
        let mut aliased_body = valid_block.clone();
        aliased_body
            .transactions
            .push(valid_block.transactions[2].clone());
        assert_eq!(aliased_body.header.block_hash(), block_hash);
        assert_eq!(aliased_body.merkle_root(), valid_block.merkle_root());
        assert_eq!(
            aliased_body.compute_witness_root(),
            valid_block.compute_witness_root()
        );
        assert!(inspect_block_body_commitments(&aliased_body).is_ambiguous());

        local.sync.downloader.note_peer_ready("malicious");
        local
            .sync
            .downloader
            .note_headers("malicious", [block_hash]);
        let first = local.sync.downloader.assignments(1, 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].peer, "malicious");
        local.sync.downloader.note_peer_ready("honest");
        local.sync.downloader.note_headers("honest", [block_hash]);

        let mut outbound = Vec::new();
        local
            .sync
            .handle_received_block("malicious", aliased_body, &mut local.node, &mut outbound)
            .expect("reject ambiguous body without poisoning header");

        assert_ne!(
            local.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::Invalid)
        );
        assert!(!local.sync.downloader.is_completed(block_hash));
        assert_eq!(
            local.sync.downloader.inflight_peer(block_hash),
            Some("honest")
        );
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message: NetworkMessage {
                    payload: MessagePayload::GetData { inventory },
                    ..
                }
            } if peer == "honest"
                && inventory.iter().any(|item| item.hash == Hash48::from(block_hash))
        )));

        local
            .sync
            .handle_received_block("honest", valid_block, &mut local.node, &mut Vec::new())
            .expect("accept honest body for the same header");
        assert_eq!(local.node.tip_hash(), block_hash);
        assert_eq!(
            local.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::Connected)
        );
    }

    #[test]
    fn received_block_envelope_rejects_unsupported_block_version() {
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = coinbase_block(
            Network::Regnet,
            1,
            genesis::genesis_hash(Network::Regnet),
            target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        block.header.version = atho_core::consensus::rules::BLOCK_VERSION_V1.saturating_add(1);

        let err = validate_received_block_envelope(&block, Network::Regnet, None).unwrap_err();
        assert_eq!(err, ValidationError::InvalidBlockVersion);
    }

    #[test]
    fn headers_reject_self_consistent_but_contextually_wrong_difficulty() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut wrong_target = node.difficulty_target_for_next_block();
        wrong_target[47] = wrong_target[47].saturating_sub(1);
        assert_ne!(wrong_target, node.difficulty_target_for_next_block());
        let candidate = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            1,
            node.tip_hash(),
            wrong_target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        ));
        assert!(pow::meets_target(
            &candidate.header.block_hash(),
            &candidate.header.difficulty_target_or_bits
        ));

        let mut sync = NodeSync::new(Network::Regnet);
        assert!(matches!(
            sync.validate_contextual_headers(&node, &[candidate.header]),
            Err(NodeSyncError::Protocol(
                ProtocolError::InvalidHeadersSequence
            ))
        ));
    }

    #[test]
    fn reset_testnet_headers_accept_wall_time_gap_from_block_one() {
        let network = Network::Testnet;
        let node = Node::new(NodeConfig::new(network));
        let genesis_timestamp = node
            .blocks()
            .last()
            .expect("testnet genesis")
            .header
            .timestamp;
        // A stalled reset chain resumes at the receiver's wall time. Adding a
        // fixed day to a recently regenerated genesis can instead construct a
        // future-dated header and correctly trip live-network anti-timewarp
        // policy, which does not test stall recovery.
        let resumed_timestamp = now_unix().max(genesis_timestamp.saturating_add(1));
        let exact_target =
            pow::target_for_next_block_with_timestamp(network, node.blocks(), resumed_timestamp);
        let exact = Miner::new(1).solve_block(coinbase_block(
            network,
            1,
            node.tip_hash(),
            exact_target,
            resumed_timestamp,
        ));
        let mut exact_sync = NodeSync::new(network);
        exact_sync
            .validate_contextual_headers(&node, &[exact.header])
            .expect("reset testnet resumes at wall time from block one");
    }

    #[test]
    fn headers_validate_retarget_with_full_mtp_edge_history() {
        let network = Network::Testnet;
        let miner = Miner::new(1);
        let root = temp_data_dir("retarget-mtp-history");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut blocks = vec![genesis::genesis_state(network).block];
        let genesis_timestamp = genesis::genesis_state(network).block.header.timestamp;
        let history_height = POW_AVERAGING_WINDOW_BLOCKS
            .saturating_add(POW_MEDIAN_WINDOW_BLOCKS)
            .saturating_sub(1);

        for height in 1..=history_height {
            let timestamp = if height <= 10 {
                genesis_timestamp.saturating_add(height)
            } else {
                genesis_timestamp
                    .saturating_add(10)
                    .saturating_add(height.saturating_sub(10).saturating_mul(75))
            };
            assert!(pow::next_block_timestamp_is_valid(&blocks, timestamp));
            let target = pow::target_for_next_block_with_timestamp(network, &blocks, timestamp);
            let block = coinbase_block(
                network,
                height,
                blocks.last().expect("previous block").header.block_hash(),
                target,
                timestamp,
            );
            blocks.push(block);
        }
        let tip_hash = blocks.last().expect("tip block").header.block_hash();
        let snapshot = ChainstateSnapshot {
            height: history_height,
            tip_hash,
            tip_header: blocks.last().map(|block| block.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &blocks,
            ),
        };
        Database::open(network)
            .expect("database")
            .replace_chainstate(&snapshot, &synthetic_chain_utxos(network, &blocks), &blocks)
            .expect("replace synthetic retarget chain");

        let node = Node::load_or_new(NodeConfig::new(network));
        assert_eq!(node.height(), history_height);
        assert_eq!(node.tip_hash(), tip_hash);
        assert_eq!(node.blocks(), blocks.as_slice());

        let candidate_timestamp = pow::minimum_next_block_timestamp(&blocks)
            .expect("candidate timestamp")
            .saturating_add(74);
        let expected_target =
            pow::target_for_next_block_with_timestamp(network, &blocks, candidate_timestamp);
        assert_eq!(
            expected_target,
            pow::target_for_next_block_with_timestamp(network, node.blocks(), candidate_timestamp)
        );
        let truncated_start = node
            .blocks()
            .len()
            .saturating_sub(POW_AVERAGING_WINDOW_BLOCKS as usize);
        let truncated_target = pow::target_for_next_block_with_timestamp(
            network,
            &node.blocks()[truncated_start..],
            candidate_timestamp,
        );
        assert_ne!(
            expected_target, truncated_target,
            "test must exercise the MTP context beyond the averaging window"
        );

        let candidate = miner.solve_block(coinbase_block(
            network,
            history_height.saturating_add(1),
            tip_hash,
            expected_target,
            candidate_timestamp,
        ));
        let mut sync = NodeSync::new(network);
        sync.validate_contextual_headers(&node, &[candidate.header])
            .expect("header sync should use enough MTP history for retarget validation");
    }

    #[test]
    fn received_tip_extension_envelope_rejects_block_above_active_limit() {
        let mut peer = SandboxPeer::new("local", Network::Regnet);
        let active_limit = peer.node.active_block_limit_vbytes_for_next_block();
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = coinbase_block(
            Network::Regnet,
            1,
            peer.node.tip_hash(),
            target,
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        block.transactions[0].outputs[0].locking_script = vec![0x33; active_limit as usize];
        block.header.merkle_root = merkle_root(&block.transactions);
        block.header.witness_root = witness_root(&block.transactions);
        block = Miner::new(1).solve_block(block);

        let size_metrics = block.size_metrics();
        assert!(size_metrics.vsize_bytes as u64 > active_limit);
        assert!(size_metrics.raw_size_bytes <= MAX_BLOCK_RAW_BYTES);

        let mut outbound = Vec::new();
        let err = peer
            .sync
            .handle_received_block("remote", block, &mut peer.node, &mut outbound)
            .unwrap_err();

        assert!(matches!(
            err,
            NodeSyncError::Node(NodeError::Validation(ValidationError::BlockTooLarge))
        ));
        assert_eq!(peer.node.height(), 0);
        assert!(peer.sync.side_branches.is_empty());
        assert!(outbound.is_empty());
    }

    #[test]
    fn two_nodes_use_expanded_adaptive_limit_for_tip_extension_envelopes() {
        let expanded_limit =
            MIN_BLOCK_LIMIT_VBYTES as u64 + u64::try_from(EXPAND_STEP_VBYTES).expect("expand step");
        let mut expanded_state = atho_core::consensus::block_size::initial_limit_state();
        expanded_state.current_limit_vbytes = expanded_limit;
        expanded_state.last_adjustment =
            atho_core::consensus::block_size::AdaptiveBlockLimitDirection::Expand;

        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        left.node.dev_set_adaptive_block_limit_state(expanded_state);
        right
            .node
            .dev_set_adaptive_block_limit_state(expanded_state);

        assert_eq!(
            left.node.active_block_limit_vbytes_for_next_block(),
            expanded_limit
        );
        assert_eq!(
            right.node.active_block_limit_vbytes_for_next_block(),
            expanded_limit
        );

        let block = block_between_launch_and_active_limit(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            expanded_limit,
        );
        let size_metrics = block.size_metrics();
        assert!(size_metrics.vsize_bytes as u64 > MIN_BLOCK_LIMIT_VBYTES as u64);
        assert!(size_metrics.vsize_bytes as u64 <= expanded_limit);

        for peer in [&mut left, &mut right] {
            let mut outbound = Vec::new();
            let err = peer
                .sync
                .handle_received_block("remote", block.clone(), &mut peer.node, &mut outbound)
                .unwrap_err();

            assert!(
                matches!(
                    err,
                    NodeSyncError::Node(NodeError::Validation(
                        ValidationError::LegacyLockFormatRejected
                    ))
                ),
                "expanded active limit should pass the size envelope and fail later in validation"
            );
            assert_eq!(peer.node.height(), 0);
            assert!(peer.sync.side_branches.is_empty());
            assert!(outbound.is_empty());
        }
    }

    #[test]
    fn non_tip_blocks_above_local_active_limit_buffer_for_branch_evaluation() {
        let mut peer = SandboxPeer::new("local", Network::Regnet);
        let expanded_limit =
            MIN_BLOCK_LIMIT_VBYTES as u64 + u64::try_from(EXPAND_STEP_VBYTES).expect("expand step");
        let previous_block_hash = [0x77; 48];
        assert_ne!(previous_block_hash, peer.node.tip_hash());

        let block = block_between_launch_and_active_limit(
            Network::Regnet,
            1,
            previous_block_hash,
            expanded_limit,
        );
        let block_hash = block.header.block_hash();
        let size_metrics = block.size_metrics();
        assert!(size_metrics.vsize_bytes as u64 > MIN_BLOCK_LIMIT_VBYTES as u64);
        assert!(size_metrics.vsize_bytes as u64 <= expanded_limit);

        let mut outbound = Vec::new();
        peer.sync
            .handle_received_block("remote", block.clone(), &mut peer.node, &mut outbound)
            .expect("non-tip branch should buffer instead of failing the local active-limit check");

        assert_eq!(peer.node.height(), 0);
        assert_eq!(peer.sync.side_branches.get(&block_hash), Some(&block));
        assert_eq!(
            peer.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::TempStoredUntrusted)
        );
    }

    #[test]
    fn sandbox_nodes_complete_handshake_and_share_addresses() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right.sync.connections.add_manual_peer("8.8.8.8:9200");

        let notices = connect(&mut left, &mut right);

        assert!(notices
            .iter()
            .any(|notice| matches!(notice, SyncNotice::Ready { peer, .. } if peer == "right")));
        assert_eq!(left.sync.connections().peer_count(), 1);
        let addresses = left
            .sync
            .connections()
            .address_manager()
            .advertisable_addresses(8);
        assert!(addresses.iter().any(|address| address.host == "8.8.8.8"));
    }

    #[test]
    fn synced_peer_periodically_relays_known_peer_addresses() {
        let mut leaf = SandboxPeer::new("leaf", Network::Regnet);
        let mut bootstrap = SandboxPeer::new("bootstrap", Network::Regnet);
        let _ = connect(&mut leaf, &mut bootstrap);

        bootstrap
            .sync
            .seed_peer_addresses(&[PeerAddress {
                host: String::from("127.0.0.42"),
                port: 18445,
                services: 0,
                last_seen_unix: 0,
            }])
            .expect("seed relay address");

        let events = bootstrap
            .sync
            .maintain_peer_sync(&leaf.id, &mut bootstrap.node)
            .expect("maintain peer sync");

        assert!(events.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message:
                    NetworkMessage {
                        payload: MessagePayload::Addr { addresses },
                        ..
                    },
            } if peer == "leaf"
                && addresses
                    .iter()
                    .any(|address| address.host == "127.0.0.42" && address.port == 18445)
        )));
    }

    #[test]
    fn ready_peer_requests_headers_before_addr_gossip() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);

        let (events, notices) = sync
            .expand_events(
                vec![ConnectionEvent::Ready {
                    peer: String::from("right"),
                    best_height: 2,
                }],
                &mut node,
            )
            .expect("expand ready");

        assert_eq!(
            notices,
            vec![SyncNotice::Ready {
                peer: String::from("right"),
                best_height: 2
            }]
        );
        let payloads = events
            .into_iter()
            .map(|event| match event {
                ConnectionEvent::Send { message, .. } => message.payload,
                _ => panic!("unexpected event"),
            })
            .collect::<Vec<_>>();
        assert_eq!(payloads.len(), 1);
        assert!(matches!(payloads[0], MessagePayload::GetHeaders(_)));
    }

    #[test]
    fn addr_gossip_waits_until_headers_response() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        let _ = sync
            .expand_events(
                vec![ConnectionEvent::Ready {
                    peer: String::from("right"),
                    best_height: 0,
                }],
                &mut node,
            )
            .expect("expand ready");

        let mut outbound = Vec::new();
        sync.handle_message(
            "right",
            NetworkMessage::new(
                Network::Regnet,
                MessagePayload::Headers {
                    headers: Vec::new(),
                },
            ),
            &mut node,
            &mut outbound,
        )
        .expect("headers response");

        assert!(outbound.into_iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetAddr,
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn public_sync_readiness_waits_for_terminal_headers_response() {
        let mut left = SandboxPeer::new("left", Network::Testnet);
        let mut right = SandboxPeer::new("right", Network::Testnet);
        let notices = connect_handshake_only(&mut left, &mut right);

        assert!(notices
            .iter()
            .any(|notice| matches!(notice, SyncNotice::Ready { peer, .. } if peer == "right")));
        let waiting = left.sync.fast_download_diagnostics(&left.node);
        assert_eq!(
            waiting.chain_validation_status,
            "peer_tip_verification_wait"
        );
        assert!(!waiting.safe_to_serve);
        assert!(!waiting.safe_to_mine);

        let mut outbound = Vec::new();
        left.sync
            .handle_message(
                "right",
                NetworkMessage::new(
                    Network::Testnet,
                    MessagePayload::Headers {
                        headers: Vec::new(),
                    },
                ),
                &mut left.node,
                &mut outbound,
            )
            .expect("terminal headers response");

        let verified = left.sync.fast_download_diagnostics(&left.node);
        assert_eq!(verified.chain_validation_status, "synced");
        assert!(verified.safe_to_serve);
        assert!(verified.safe_to_mine);
    }

    #[test]
    fn headers_batch_must_start_at_the_next_known_height() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        let _ = sync
            .expand_events(
                vec![ConnectionEvent::Ready {
                    peer: String::from("right"),
                    best_height: 10,
                }],
                &mut node,
            )
            .expect("expand ready");

        let target = pow::initial_target_for_network(Network::Regnet);
        let jumped = coinbase_block(Network::Regnet, 5, node.tip_hash(), target, 1_700_000_005);
        let mut outbound = Vec::new();

        let err = sync
            .handle_message(
                "right",
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Headers {
                        headers: vec![jumped.header.clone()],
                    },
                ),
                &mut node,
                &mut outbound,
            )
            .expect_err("jumped headers must be rejected");

        assert!(matches!(
            err,
            NodeSyncError::Protocol(ProtocolError::InvalidHeadersSequence)
        ));
    }

    #[test]
    fn repeated_post_handshake_protocol_errors_ban_peer() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let target = pow::initial_target_for_network(Network::Regnet);
        let jumped = coinbase_block(
            Network::Regnet,
            5,
            left.node.tip_hash(),
            target,
            1_700_000_005,
        )
        .header;

        for _ in 0..2 {
            let err = left
                .sync
                .receive(
                    &right.id,
                    NetworkMessage::new(
                        Network::Regnet,
                        MessagePayload::Headers {
                            headers: vec![jumped.clone()],
                        },
                    ),
                    &mut left.node,
                )
                .expect_err("invalid headers should score peer");
            assert!(matches!(
                err,
                NodeSyncError::Protocol(ProtocolError::InvalidHeadersSequence)
            ));
        }

        let err = left
            .sync
            .receive(
                &right.id,
                NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 1 }),
                &mut left.node,
            )
            .expect_err("repeat offender should be banned");
        assert!(matches!(
            err,
            NodeSyncError::Connection(atho_p2p::connection::ConnectionError::BannedPeer)
        ));
    }

    #[test]
    fn buffered_out_of_order_block_frees_download_slot() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.downloader.note_peer_ready("right");

        let target = pow::initial_target_for_network(Network::Regnet);
        let miner = Miner::new(1);
        let mut previous_hash = node.tip_hash();
        let mut blocks = Vec::new();
        let request_limit = sync.block_request_batch_limit();
        for height in 1..=(request_limit as u64 + 1) {
            let mut block = coinbase_block(
                Network::Regnet,
                height,
                previous_hash,
                target,
                1_700_000_000 + height,
            );
            if height == request_limit as u64 {
                block = miner.solve_block(block);
            }
            previous_hash = block.header.block_hash();
            blocks.push(block);
        }
        sync.downloader.note_headers(
            "right",
            blocks.iter().map(|block| block.header.block_hash()),
        );

        let mut outbound = Vec::new();
        sync.push_scheduled_block_requests("right", &node, &mut outbound);
        let requested_before = outbound
            .iter()
            .map(|event| match event {
                ConnectionEvent::Send {
                    message:
                        NetworkMessage {
                            payload: MessagePayload::GetData { inventory },
                            ..
                        },
                    ..
                } => inventory.len(),
                _ => 0,
            })
            .sum::<usize>();
        assert_eq!(requested_before, request_limit);

        outbound.clear();
        sync.last_block_progress_unix = now_unix().saturating_sub(3);
        sync.handle_received_block(
            "right",
            blocks[request_limit - 1].clone(),
            &mut node,
            &mut outbound,
        )
        .expect("buffer future block");

        assert_eq!(node.height(), 0);
        let requested_after = outbound
            .iter()
            .map(|event| match event {
                ConnectionEvent::Send {
                    message:
                        NetworkMessage {
                            payload: MessagePayload::GetData { inventory },
                            ..
                        },
                    ..
                } => inventory.len(),
                _ => 0,
            })
            .sum::<usize>();
        assert_eq!(
            requested_after, 0,
            "a buffered future block frees its slot, but bridge mode must not refill with unrelated future work while its parent is already in flight"
        );
    }

    #[test]
    fn block_request_batches_fit_the_peer_response_count_and_byte_ceilings() {
        let mut sync = NodeSync::new(Network::Regnet);
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let limits = network_params(Network::Regnet).limits;
        let response_byte_capacity = limits.max_getdata_response_bytes / MAX_BLOCK_RAW_BYTES;
        let expected = limits
            .block_request_batch_limit
            .min(limits.max_block_responses_per_getdata)
            .min(response_byte_capacity)
            .max(1);

        assert_eq!(sync.block_request_batch_limit(), expected);
        assert_eq!(expected, 5);
        assert!(expected <= limits.max_block_responses_per_getdata);
        assert!(expected.saturating_mul(MAX_BLOCK_RAW_BYTES) <= limits.max_getdata_response_bytes);

        sync.chainstate_commit_latency_ewma_ms = 800;
        assert_eq!(sync.effective_block_request_batch_limit(&node), 2);
        sync.chainstate_commit_latency_ewma_ms = 2_500;
        assert_eq!(sync.effective_block_request_batch_limit(&node), 1);
        sync.chainstate_commit_latency_ewma_ms = 5_000;
        assert_eq!(sync.effective_block_request_batch_limit(&node), 1);
    }

    #[test]
    fn block_refill_stays_on_current_peer_socket() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.downloader.note_peer_ready("peer-a");
        sync.downloader.note_peer_ready("peer-b");

        let miner = Miner::new(1);
        let first_block = miner.solve_block(node.build_candidate_block().expect("candidate"));
        let request_limit = network_params(Network::Regnet).limits.max_requests_per_peer;
        let mut hashes = vec![first_block.header.block_hash()];
        for index in 0..=request_limit {
            let mut hash = [0u8; 48];
            hash[0..8].copy_from_slice(&(index as u64 + 100).to_be_bytes());
            hashes.push(hash);
        }
        sync.downloader
            .note_headers("peer-a", hashes.iter().copied());
        sync.downloader
            .note_headers("peer-b", hashes.iter().copied());

        let mut outbound = Vec::new();
        sync.push_block_download_work_for_peer("peer-a", &node, &mut outbound);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![String::from("peer-a")]
        );

        outbound.clear();
        sync.handle_received_block("peer-a", first_block, &mut node, &mut outbound)
            .expect("accepted first block refills peer-a");

        assert_eq!(node.height(), 1);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![String::from("peer-a")],
            "a peer receive path must not assign block requests to another peer thread"
        );
    }

    #[test]
    fn headers_stage_only_near_tip_blocks_in_small_batches() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        let lookahead = sync.block_download_stage_lookahead(&node);
        let batch_limit = sync.block_request_batch_limit();
        let _ = sync
            .expand_events(
                vec![ConnectionEvent::Ready {
                    peer: String::from("right"),
                    best_height: lookahead + 8,
                }],
                &mut node,
            )
            .expect("ready peer");

        let hashes = (1..=lookahead + 8)
            .map(|height| synthetic_header_hash(height, 0x91))
            .collect::<Vec<_>>();
        for (height, hash) in (1..=lookahead + 8).zip(hashes.iter().copied()) {
            sync.note_pending_header_block("right", height, hash);
        }

        let mut outbound = Vec::new();
        sync.push_block_download_work_for_peer("right", &node, &mut outbound);

        let requested = outbound_getdata_hashes(&outbound);
        assert_eq!(requested.len(), batch_limit);
        assert_eq!(
            requested,
            hashes.into_iter().take(batch_limit).collect::<Vec<_>>()
        );
        assert_eq!(
            sync.pending_header_blocks.keys().next().copied(),
            Some(lookahead + 1)
        );
    }

    #[test]
    fn headers_from_one_peer_keep_other_ready_peer_pipeline_full() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut header_peer = SandboxPeer::new("header-peer", Network::Regnet);
        let mut fast_peer = SandboxPeer::new("fast-peer", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        header_peer.node = Node::new(archive_config.clone());
        fast_peer.node = Node::new(archive_config);
        header_peer
            .node
            .dev_seed_chainstate(512, [11; 48], Vec::<UtxoEntry>::new())
            .expect("header peer height");
        fast_peer
            .node
            .dev_seed_chainstate(512, [22; 48], Vec::<UtxoEntry>::new())
            .expect("fast peer height");
        let _ = connect_handshake_only(&mut local, &mut header_peer);
        let _ = connect_handshake_only(&mut local, &mut fast_peer);

        let lookahead = local.sync.block_download_lookahead();
        let batch_limit = local.sync.block_request_batch_limit();
        let staged_count = batch_limit.saturating_mul(2) as u64;
        let hashes = (1..=lookahead.max(staged_count))
            .map(|height| synthetic_header_hash(height, 0xA7))
            .collect::<Vec<_>>();
        for (height, hash) in (1..=lookahead.max(staged_count)).zip(hashes) {
            local
                .sync
                .note_pending_header_block(&header_peer.id, height, hash);
        }

        let mut outbound = Vec::new();
        local
            .sync
            .push_block_download_work_for_peer(&header_peer.id, &local.node, &mut outbound);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![header_peer.id.clone()],
            "the header sender still gets the first pipeline refill on its own socket"
        );

        outbound.clear();
        local
            .sync
            .push_block_download_work_for_peer(&fast_peer.id, &local.node, &mut outbound);
        let requested = outbound_getdata_hashes(&outbound);
        assert_eq!(requested.len(), batch_limit);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![fast_peer.id.clone()],
            "a ready peer that claims the advertised height must be able to keep its own block window full"
        );
    }

    #[test]
    fn low_peer_stale_block_request_retries_without_disconnect() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut only_peer = SandboxPeer::new("only-peer", Network::Regnet);
        only_peer
            .node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("peer height");
        let _ = connect_handshake_only(&mut local, &mut only_peer);

        let wanted_hash = [7; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local
            .sync
            .downloader
            .note_headers(&only_peer.id, [wanted_hash]);
        let mut outbound = Vec::new();
        local
            .sync
            .push_block_download_work_for_peer(&only_peer.id, &local.node, &mut outbound);
        assert_eq!(outbound_getdata_hashes(&outbound), vec![wanted_hash]);

        let retry_timeout = local.sync.block_request_retry_timeout();
        local
            .sync
            .downloader
            .backdate_inflight_for_peer(&only_peer.id, retry_timeout + Duration::from_secs(1));
        let retry = local
            .sync
            .maintain_peer_sync(&only_peer.id, &mut local.node)
            .expect("maintenance retry");

        assert!(
            !retry
                .iter()
                .any(|event| matches!(event, ConnectionEvent::Disconnect { .. })),
            "low-peer mode must not tear down the only useful peer for a stale block response"
        );
        assert_eq!(outbound_getdata_hashes(&retry), vec![wanted_hash]);
        assert!(local.sync.downloader.is_inflight(wanted_hash));
    }

    #[test]
    fn one_ready_peer_has_a_bounded_block_request_window() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut only_peer = SandboxPeer::new("only-peer", Network::Regnet);
        let _ = connect_handshake_only(&mut local, &mut only_peer);

        let limit = local.sync.effective_max_requests_per_peer(&local.node);
        assert_eq!(limit, local.sync.block_request_batch_limit() * 4);
        assert!(limit < network_params(Network::Regnet).limits.max_requests_per_peer);
    }

    #[test]
    fn archive_source_precedes_limited_source_during_catchup() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut archive = SandboxPeer::new("archive", Network::Regnet);
        let mut limited = SandboxPeer::new("limited", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        archive.node = Node::new(archive_config);
        for peer in [&mut archive, &mut limited] {
            peer.node
                .dev_seed_chainstate(1_000, [7; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
        }
        let _ = connect_handshake_only(&mut local, &mut archive);
        let _ = connect_handshake_only(&mut local, &mut limited);

        let ranges = local.sync.peer_download_history_ranges(1_000);
        assert!(ranges["archive"].0 <= 1_000 && 1_000 <= ranges["archive"].1);
        assert_eq!(ranges["limited"], (u64::MAX, 0));
        assert_eq!(local.sync.historical_source_count(1_000), 1);
        assert_eq!(
            local.sync.effective_max_requests_per_peer(&local.node),
            local.sync.block_request_batch_limit() * 4
        );

        // A header announced by the limited peer must be requested only on
        // the archive's own socket. Previously a maintenance pass for the
        // limited peer assigned archive-owned work and the transport silently
        // discarded that cross-peer Send while leaving the hash in flight.
        let wanted_hash = [0x71; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local.sync.downloader.note_headers("limited", [wanted_hash]);
        let mut limited_events = Vec::new();
        local
            .sync
            .push_scheduled_block_requests("limited", &local.node, &mut limited_events);
        assert!(limited_events.is_empty());
        assert!(!local.sync.downloader.is_inflight(wanted_hash));
        let mut archive_events = Vec::new();
        local
            .sync
            .push_scheduled_block_requests("archive", &local.node, &mut archive_events);
        assert_eq!(
            outbound_getdata_peers(&archive_events),
            vec!["archive".to_string()]
        );
        assert_eq!(outbound_getdata_hashes(&archive_events), vec![wanted_hash]);

        local
            .sync
            .disconnect_peer("archive", "test fallback".to_string(), &local.node);
        let fallback = local.sync.peer_download_history_ranges(1_000);
        assert!(fallback["limited"].0 <= 1_000 && 1_000 <= fallback["limited"].1);
    }

    #[test]
    fn productive_archive_keeps_contiguous_history_when_another_joins() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut fast = SandboxPeer::new("fast", Network::Regnet);
        let mut late = SandboxPeer::new("late", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        fast.node = Node::new(archive_config.clone());
        late.node = Node::new(archive_config);
        for peer in [&mut fast, &mut late] {
            peer.node
                .dev_seed_chainstate(1_000, [7; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
        }
        let _ = connect_handshake_only(&mut local, &mut fast);
        for tag in 1..=4 {
            let hash = [tag; 48];
            local.sync.downloader.note_headers("fast", [hash]);
            assert!(local
                .sync
                .downloader
                .assignment_for_peer("fast", 1, 1)
                .is_some());
            local
                .sync
                .downloader
                .note_block_received_with_size(hash, 440);
        }
        local
            .sync
            .peer_request_progress_unix
            .insert("fast".to_string(), now_unix());
        let _ = connect_handshake_only(&mut local, &mut late);

        let ranges = local.sync.peer_download_history_ranges(1);
        assert!(ranges["fast"].0 <= 1 && 1 <= ranges["fast"].1);
        assert_eq!(ranges["late"], (u64::MAX, 0));
        assert_eq!(local.sync.historical_source_count(1), 2);

        local
            .sync
            .historical_body_backoff_until
            .insert("fast".to_string(), now_unix().saturating_add(30));
        let fallback = local.sync.peer_download_history_ranges(1);
        assert_eq!(fallback["fast"], (u64::MAX, 0));
        assert!(fallback["late"].0 <= 1 && 1 <= fallback["late"].1);
    }

    #[test]
    fn archive_with_no_first_body_can_rotate_to_an_alternate() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut slow = SandboxPeer::new("slow", Network::Regnet);
        let mut alternate = SandboxPeer::new("alternate", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        slow.node = Node::new(archive_config.clone());
        alternate.node = Node::new(archive_config);
        for peer in [&mut slow, &mut alternate] {
            peer.node
                .dev_seed_chainstate(1_000, [7; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
            let _ = connect_handshake_only(&mut local, peer);
        }
        let hash = [1; 48];
        local.sync.block_validation_heights.insert(hash, 1);
        local.sync.downloader.note_headers("slow", [hash]);
        assert!(local
            .sync
            .downloader
            .assignment_for_peer("slow", 1, 1)
            .is_some());
        local
            .sync
            .downloader
            .backdate_inflight_for_peer("slow", Duration::from_secs(21));

        let mut outbound = Vec::new();
        assert!(local.sync.maybe_backoff_unresponsive_historical_source(
            "slow",
            &local.node,
            &mut outbound,
        ));
        assert_eq!(local.sync.downloader.peer_inflight_len("slow"), 0);
        assert_eq!(
            local.sync.peer_download_history_ranges(1)["slow"],
            (u64::MAX, 0)
        );
        assert_eq!(local.sync.peer_ban_remaining_secs("slow"), None);
    }

    #[test]
    fn stalled_historical_batch_moves_to_a_proven_alternate_without_ban() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut slow = SandboxPeer::new("slow", Network::Regnet);
        let mut fast = SandboxPeer::new("fast", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        slow.node = Node::new(archive_config.clone());
        fast.node = Node::new(archive_config);
        for peer in [&mut slow, &mut fast] {
            peer.node
                .dev_seed_chainstate(1_000, [7; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
        }
        let _ = connect_handshake_only(&mut local, &mut slow);
        let _ = connect_handshake_only(&mut local, &mut fast);

        for tag in 10..14 {
            let hash = [tag; 48];
            local.sync.downloader.note_headers("fast", [hash]);
            assert!(local
                .sync
                .downloader
                .assignment_for_peer("fast", 1, 1)
                .is_some());
            local
                .sync
                .downloader
                .note_block_received_with_size(hash, 440);
        }
        let slow_hashes = [[1; 48], [2; 48], [3; 48], [4; 48]];
        for hash in slow_hashes {
            local.sync.block_validation_heights.insert(hash, 1);
        }
        local.sync.downloader.note_headers("slow", slow_hashes);
        assert!(local
            .sync
            .downloader
            .assignment_for_peer("slow", 4, 4)
            .is_some());
        local
            .sync
            .downloader
            .backdate_inflight_for_peer("slow", Duration::from_secs(13));
        local
            .sync
            .peer_request_progress_unix
            .insert("slow".to_string(), now_unix().saturating_sub(13));
        local
            .sync
            .peer_request_progress_unix
            .insert("fast".to_string(), now_unix());
        let mut outbound = Vec::new();
        assert!(local.sync.maybe_backoff_unresponsive_historical_source(
            "slow",
            &local.node,
            &mut outbound,
        ));
        assert_eq!(local.sync.historical_source_count(1), 1);
        assert_eq!(local.sync.downloader.peer_inflight_len("slow"), 0);
        assert!(!outbound
            .iter()
            .any(|event| matches!(event, ConnectionEvent::Disconnect { .. })));
    }

    #[test]
    fn stalled_archive_tries_unproven_limited_fallback_before_request_timeout() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut archive = SandboxPeer::new("archive", Network::Regnet);
        let mut limited = SandboxPeer::new("limited", Network::Regnet);
        local
            .node
            .dev_seed_chainstate(900, [9; 48], Vec::<UtxoEntry>::new())
            .expect("local height");
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        archive.node = Node::new(archive_config);
        for peer in [&mut archive, &mut limited] {
            peer.node
                .dev_seed_chainstate(1_000, [7; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
        }
        let _ = connect_handshake_only(&mut local, &mut archive);
        let _ = connect_handshake_only(&mut local, &mut limited);

        let hash = [3; 48];
        local.sync.block_validation_heights.insert(hash, 901);
        local.sync.downloader.note_headers("archive", [hash]);
        assert!(local
            .sync
            .downloader
            .assignment_for_peer("archive", 1, 1)
            .is_some());
        local
            .sync
            .downloader
            .backdate_inflight_for_peer("archive", Duration::from_secs(21));
        local
            .sync
            .peer_request_progress_unix
            .insert("archive".to_string(), now_unix().saturating_sub(21));
        let mut outbound = Vec::new();
        assert!(local.sync.maybe_backoff_unresponsive_historical_source(
            "archive",
            &local.node,
            &mut outbound,
        ));
        let ranges = local.sync.peer_download_history_ranges(901);
        assert_eq!(ranges["archive"], (u64::MAX, 0));
        assert!(ranges["limited"].0 <= 901 && 901 <= ranges["limited"].1);
        assert_eq!(local.sync.downloader.peer_inflight_len("archive"), 0);
        assert!(!outbound
            .iter()
            .any(|event| matches!(event, ConnectionEvent::Disconnect { .. })));
    }

    #[test]
    fn low_peer_without_body_progress_rotates_without_banning() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut only_peer = SandboxPeer::new("only-peer", Network::Regnet);
        only_peer
            .node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("peer height");
        let _ = connect_handshake_only(&mut local, &mut only_peer);

        let wanted_hash = [7; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local
            .sync
            .downloader
            .note_headers(&only_peer.id, [wanted_hash]);
        local
            .sync
            .push_block_download_work_for_peer(&only_peer.id, &local.node, &mut Vec::new());
        let timeout = local.sync.block_request_retry_timeout();
        local
            .sync
            .downloader
            .backdate_inflight_for_peer(&only_peer.id, timeout + Duration::from_secs(1));
        local.sync.last_block_progress_unix =
            now_unix().saturating_sub(timeout.as_secs().saturating_mul(2));
        local.sync.last_block_body_received_unix = 0;
        local.sync.peer_request_progress_unix.insert(
            only_peer.id.clone(),
            now_unix().saturating_sub(timeout.as_secs().saturating_mul(2)),
        );

        let events = local
            .sync
            .maintain_peer_sync(&only_peer.id, &mut local.node)
            .expect("maintenance");
        assert!(events.iter().any(|event| matches!(
            event,
            ConnectionEvent::Disconnect { peer, reason }
                if peer == &only_peer.id && reason.starts_with("sync body stalled for ")
        )));
        assert_eq!(local.sync.peer_ban_remaining_secs(&only_peer.id), None);
    }

    #[test]
    fn stalled_peer_releases_work_even_when_another_peer_is_delivering() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut stalled = SandboxPeer::new("stalled", Network::Regnet);
        let mut useful = SandboxPeer::new("useful", Network::Regnet);
        for peer in [&mut stalled, &mut useful] {
            peer.node
                .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
                .expect("peer height");
            let _ = connect_handshake_only(&mut local, peer);
        }

        let wanted_hash = [7; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local
            .sync
            .downloader
            .note_headers(&stalled.id, [wanted_hash]);
        local
            .sync
            .push_block_download_work_for_peer(&stalled.id, &local.node, &mut Vec::new());
        let timeout = local.sync.block_request_retry_timeout();
        local
            .sync
            .downloader
            .backdate_inflight_for_peer(&stalled.id, timeout + Duration::from_secs(1));
        local.sync.peer_request_progress_unix.insert(
            stalled.id.clone(),
            now_unix().saturating_sub(timeout.as_secs().saturating_mul(2)),
        );
        // Global progress must not conceal this peer's lack of block bodies.
        local.sync.last_block_progress_unix = now_unix();
        local.sync.last_block_body_received_unix = now_unix();

        let _events = local
            .sync
            .maintain_peer_sync(&stalled.id, &mut local.node)
            .expect("maintenance");
        assert!(local
            .sync
            .historical_body_backoff_until
            .get(&stalled.id)
            .is_some_and(|until| *until > now_unix()));
        assert_ne!(
            local.sync.downloader.inflight_peer(wanted_hash),
            Some(stalled.id.as_str())
        );
        assert_eq!(local.sync.peer_ban_remaining_secs(&stalled.id), None);
    }

    #[test]
    fn sync_watchdog_requeues_stale_work_and_rehydrates_headers() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("peer height");
        let _ = connect_handshake_only(&mut local, &mut peer);

        let wanted_hash = [8; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local.sync.downloader.note_headers(&peer.id, [wanted_hash]);
        let mut outbound = Vec::new();
        local
            .sync
            .push_block_download_work_for_peer(&peer.id, &local.node, &mut outbound);
        assert_eq!(outbound_getdata_hashes(&outbound), vec![wanted_hash]);

        let retry_timeout = local.sync.block_request_retry_timeout();
        local.sync.header_requests_started.remove(&peer.id);
        local.sync.last_block_progress_unix =
            now_unix().saturating_sub(retry_timeout.as_secs().saturating_mul(4).saturating_add(1));
        local.sync.last_stale_recovery_unix = 0;
        local
            .sync
            .downloader
            .backdate_inflight_for_peer(&peer.id, retry_timeout + Duration::from_secs(1));

        let recovery = local
            .sync
            .maintain_peer_sync(&peer.id, &mut local.node)
            .expect("watchdog recovery");

        assert_eq!(local.sync.stale_recovery_count, 1);
        assert!(
            !recovery
                .iter()
                .any(|event| matches!(event, ConnectionEvent::Disconnect { .. })),
            "watchdog recovery must refresh work without tearing down a useful low-peer sync"
        );
        assert!(recovery.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
                ..
            }
        )));
        assert_eq!(outbound_getdata_hashes(&recovery), vec![wanted_hash]);
    }

    #[test]
    fn sync_watchdog_does_not_requeue_while_block_bodies_are_arriving() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("peer height");
        let _ = connect_handshake_only(&mut local, &mut peer);

        let wanted_hash = [9; 48];
        local.sync.block_validation_heights.insert(wanted_hash, 1);
        local.sync.downloader.note_headers(&peer.id, [wanted_hash]);
        let mut outbound = Vec::new();
        local
            .sync
            .push_block_download_work_for_peer(&peer.id, &local.node, &mut outbound);
        assert_eq!(outbound_getdata_hashes(&outbound), vec![wanted_hash]);

        let retry_timeout = local.sync.block_request_retry_timeout();
        local.sync.header_requests_started.remove(&peer.id);
        local.sync.last_block_progress_unix =
            now_unix().saturating_sub(retry_timeout.as_secs().saturating_mul(4).saturating_add(1));
        local.sync.last_block_body_received_unix = now_unix();
        local.sync.last_stale_recovery_unix = 0;

        let recovery = local
            .sync
            .maintain_peer_sync(&peer.id, &mut local.node)
            .expect("watchdog maintenance");

        assert_eq!(local.sync.stale_recovery_count, 0);
        assert!(
            outbound_getdata_hashes(&recovery).is_empty(),
            "recent body traffic means the downloader is still alive, even if connection lags"
        );
        assert!(local.sync.downloader.is_inflight(wanted_hash));
    }

    #[test]
    fn future_block_observation_advances_sync_target_and_rehydrates_headers() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let target = pow::initial_target_for_network(Network::Regnet);
        let block_1 = coinbase_block(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            target,
            1_700_000_001,
        );
        let block_2 = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            2,
            block_1.header.block_hash(),
            target,
            1_700_000_002,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, block_2, &mut left.node, &mut outbound)
            .expect("buffer future tip");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.sync_state().best_height, 2);
        assert!(!left.sync.sync_state().headers_synced);
        assert_eq!(
            left.sync.connections().remote_best_height(&right.id),
            Some(2)
        );

        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn future_timestamp_block_is_buffered_without_marking_the_branch_invalid() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let target = pow::initial_target_for_network(Network::Regnet);
        let future_timestamp = now_unix()
            .saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS)
            .saturating_add(24 * 60 * 60);
        let future_block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            target,
            future_timestamp,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(
                &right.id,
                future_block.clone(),
                &mut left.node,
                &mut outbound,
            )
            .expect("buffer future timestamp block");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.side_branches.len(), 1);

        outbound.clear();
        left.sync
            .process_buffered_branches(Some(&right.id), &mut left.node, &mut outbound)
            .expect("keep future timestamp branch buffered");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.side_branches.len(), 1);
        assert_eq!(
            left.sync
                .side_branches
                .get(&future_block.header.block_hash()),
            Some(&future_block)
        );
    }

    #[test]
    fn sandbox_addr_gossip_persists_peer_records_and_seed_graph() {
        let root = temp_data_dir("peer-gossip");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut left = SandboxPeer::new_persistent("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let gossip = PeerAddress {
            host: String::from("9.9.9.9"),
            port: 9200,
            services: 0,
            last_seen_unix: 1_700_000_123,
        };
        let (events, notices) = left
            .sync
            .receive(
                &right.id,
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Addr {
                        addresses: vec![gossip],
                    },
                ),
                &mut left.node,
            )
            .expect("addr gossip");

        assert!(events.is_empty());
        assert!(notices.is_empty());
        let stored = left
            .node
            .load_peer_record("9.9.9.9:9200")
            .expect("load peer record")
            .expect("peer record present");
        assert_eq!(stored.remote_addr, "9.9.9.9:9200");
        assert!(stored.last_seen_unix > 0);
        let addresses = left
            .sync
            .connections()
            .address_manager()
            .advertisable_addresses(8);
        assert!(addresses
            .iter()
            .any(|address| address.host == "9.9.9.9" && address.port == 9200));
    }

    #[test]
    fn addr_messages_are_rate_limited_per_peer() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);
        let limit = network_params(Network::Regnet)
            .limits
            .max_addr_messages_per_window;

        for index in 0..limit {
            let (events, notices) = left
                .sync
                .receive(
                    &right.id,
                    NetworkMessage::new(
                        Network::Regnet,
                        MessagePayload::Addr {
                            addresses: vec![PeerAddress {
                                host: format!("127.0.0.{}", index + 2),
                                port: 18445,
                                services: 0,
                                last_seen_unix: 1_700_000_000 + u64::from(index),
                            }],
                        },
                    ),
                    &mut left.node,
                )
                .expect("addr gossip");
            assert!(events.is_empty());
            assert!(notices.is_empty());
        }

        let (events, notices) = left
            .sync
            .receive(
                &right.id,
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Addr {
                        addresses: vec![PeerAddress {
                            host: String::from("127.0.0.250"),
                            port: 18445,
                            services: 0,
                            last_seen_unix: 1_700_000_999,
                        }],
                    },
                ),
                &mut left.node,
            )
            .expect("rate-limited addr gossip");

        assert!(events.is_empty());
        assert!(notices.is_empty());
        assert!(
            left.sync.connections().ban_score(&right.id) >= ADDR_SPAM_MISBEHAVIOR_SCORE,
            "addr spam should penalize the peer"
        );
    }

    #[test]
    fn addr_message_rate_limit_follows_ip_across_source_ports() {
        let mut peer = SandboxPeer::new("limiter", Network::Regnet);
        let limit = network_params(Network::Regnet)
            .limits
            .max_addr_messages_per_window;

        for port in 10_000..10_000 + limit {
            assert!(peer.sync.allow_addr_message(&format!("192.0.2.10:{port}")));
        }
        peer.sync
            .note_peer_disconnected("192.0.2.10:10000", &peer.node);

        assert!(!peer.sync.allow_addr_message("192.0.2.10:20000"));
        assert_eq!(peer.sync.addr_rate_windows.len(), 1);
        assert!(peer.sync.addr_rate_windows.contains_key("192.0.2.10"));
    }

    #[test]
    fn sandbox_headers_first_sync_downloads_missing_blocks() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let miner = Miner::new(1);
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine first");
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine second");
        right.sync.prime(&right.node);

        let _ = connect(&mut left, &mut right);

        assert_eq!(left.node.height(), right.node.height());
        assert_eq!(left.node.tip_hash(), right.node.tip_hash());
        assert_eq!(left.sync.sync_state().best_height, right.node.height());
    }

    #[test]
    fn sandbox_headers_first_sync_drains_multiple_bounded_getdata_batches() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let miner = Miner::new(1);
        let block_count = network_params(Network::Regnet)
            .limits
            .max_block_responses_per_getdata
            .saturating_add(3);
        for height in 1..=block_count {
            right
                .node
                .mine_and_connect_candidate_block(&miner)
                .unwrap_or_else(|_| panic!("mine remote block {height}"));
        }
        right.sync.prime(&right.node);

        let _ = connect(&mut left, &mut right);

        assert_eq!(left.node.height(), right.node.height());
        assert_eq!(left.node.tip_hash(), right.node.tip_hash());
        assert_eq!(left.sync.sync_state().best_height, right.node.height());
        assert!(left.sync.sync_state().headers_synced);
        assert!(left.sync.downloader.is_idle());
        assert!(!left.sync.peer_has_unserved_advertised_height(&right.id));
        assert_eq!(left.sync.connections().ban_score(&right.id), 0);
    }

    #[test]
    fn disconnecting_last_ready_peer_preserves_observed_target_while_local_is_behind() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let miner = Miner::new(1);
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine first");
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine second");
        right.sync.prime(&right.node);

        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");

        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        collect_events(&mut queue, &mut notices, &left.id, events);

        let left_version = queue.pop_front().expect("left version");
        let (events, mut new_notices) = right
            .sync
            .receive(&left_version.from, left_version.message, &mut right.node)
            .expect("right receives version");
        collect_events(&mut queue, &mut notices, &right.id, events);
        notices.append(&mut new_notices);

        for _ in 0..2 {
            let queued = queue.pop_front().expect("right handshake reply");
            let (events, mut new_notices) = left
                .sync
                .receive(&queued.from, queued.message, &mut left.node)
                .expect("left receives handshake reply");
            collect_events(&mut queue, &mut notices, &left.id, events);
            notices.append(&mut new_notices);
        }

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.sync_state().best_height, right.node.height());
        assert!(!left.sync.sync_state().headers_synced);

        let notice = left
            .sync
            .disconnect_peer(&right.id, String::from("peer dropped"), &left.node)
            .expect("disconnect notice");
        assert!(matches!(
            notice,
            SyncNotice::Disconnected { peer, .. } if peer == right.id
        ));
        assert_eq!(left.sync.sync_state().best_height, right.node.height());
        assert!(!left.sync.sync_state().headers_synced);
    }

    #[test]
    fn stalled_headers_request_retries_without_disconnect() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right
            .node
            .dev_seed_chainstate(2, [2; 48], Vec::<UtxoEntry>::new())
            .expect("seed remote height");
        right.sync.prime(&right.node);

        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");

        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        collect_events(&mut queue, &mut notices, &left.id, events);

        let left_version = queue.pop_front().expect("left version");
        let (events, mut new_notices) = right
            .sync
            .receive(&left_version.from, left_version.message, &mut right.node)
            .expect("right receives version");
        collect_events(&mut queue, &mut notices, &right.id, events);
        notices.append(&mut new_notices);

        for _ in 0..2 {
            let queued = queue.pop_front().expect("right handshake reply");
            let (events, mut new_notices) = left
                .sync
                .receive(&queued.from, queued.message, &mut left.node)
                .expect("left receives handshake reply");
            collect_events(&mut queue, &mut notices, &left.id, events);
            notices.append(&mut new_notices);
        }

        assert!(left.sync.header_requests_started.contains_key(&right.id));
        let headers_timeout = left.sync.headers_request_timeout();
        left.sync.header_requests_started.insert(
            right.id.clone(),
            SystemTime::now() - headers_timeout - Duration::from_secs(1),
        );

        let events = left
            .sync
            .maintain_peer_sync(&right.id, &mut left.node)
            .expect("maintenance");
        assert!(!events
            .iter()
            .any(|event| matches!(event, ConnectionEvent::Disconnect { .. })));
        assert!(events.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
            } if peer == &right.id
        )));
    }

    #[test]
    fn slow_header_request_is_hedged_once_without_duplicate_peer_requests() {
        let mut sync = NodeSync::new(Network::Regnet);
        let mut outbound = Vec::new();

        assert!(sync.queue_getheaders("peer-a", &mut outbound));
        assert!(!sync.queue_getheaders("peer-a", &mut outbound));
        assert!(!sync.queue_getheaders("peer-b", &mut outbound));

        assert_eq!(outbound.len(), 1);
        assert!(sync.header_requests_started.contains_key("peer-a"));
        assert!(!sync.header_requests_started.contains_key("peer-b"));

        sync.header_requests_started.insert(
            "peer-a".to_string(),
            SystemTime::now() - Duration::from_secs(6),
        );
        assert!(sync.queue_getheaders("peer-b", &mut outbound));
        assert_eq!(outbound.len(), 2);
        assert!(!sync.queue_getheaders("peer-c", &mut outbound));
        assert_eq!(outbound.len(), 2);

        sync.header_requests_started.remove("peer-a");
        sync.header_requests_started.remove("peer-b");
        assert!(sync.queue_getheaders("peer-c", &mut outbound));
        assert_eq!(outbound.len(), 3);
    }

    #[test]
    fn limited_peer_never_gets_a_block_outside_its_advertised_history() {
        assert_eq!(
            advertised_download_history_range(Some(7432), Some(23189)),
            (22902, 23189)
        );
        assert_eq!(
            advertised_download_history_range(Some(1), Some(23181)),
            (0, 23181)
        );
        let old_hash = [7; 48];
        let recent_hash = [8; 48];
        let unknown_hash = [9; 48];
        let ranges = BTreeMap::from([
            ("archive".to_string(), (0, u64::MAX)),
            ("limited".to_string(), (713, 1000)),
        ]);
        assert_eq!(count_historical_sources(&ranges, 1), 1);
        assert_eq!(count_historical_sources(&ranges, 900), 2);
        let heights = BTreeMap::from([(old_hash, 1), (recent_hash, 900)]);

        assert!(!peer_can_serve_download_hash(
            &ranges,
            &heights,
            "limited",
            &Hash48::from(old_hash)
        ));
        assert!(peer_can_serve_download_hash(
            &ranges,
            &heights,
            "limited",
            &Hash48::from(recent_hash)
        ));
        assert!(!peer_can_serve_download_hash(
            &ranges,
            &heights,
            "limited",
            &Hash48::from(unknown_hash)
        ));
        assert!(peer_can_serve_download_hash(
            &ranges,
            &heights,
            "archive",
            &Hash48::from(old_hash)
        ));
        let behind_archive = BTreeMap::from([("archive".to_string(), (0, 800))]);
        assert!(!peer_can_serve_download_hash(
            &behind_archive,
            &heights,
            "archive",
            &Hash48::from(recent_hash)
        ));
    }

    #[test]
    fn headers_timeout_waits_while_block_bodies_are_arriving() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right
            .node
            .dev_seed_chainstate(2, [2; 48], Vec::<UtxoEntry>::new())
            .expect("seed remote height");
        let _ = connect_handshake_only(&mut left, &mut right);

        let headers_timeout = left.sync.headers_request_timeout();
        left.sync.header_requests_started.insert(
            right.id.clone(),
            SystemTime::now() - headers_timeout - Duration::from_secs(1),
        );
        left.sync.last_block_body_received_unix = now_unix();

        let events = left
            .sync
            .maintain_peer_sync(&right.id, &mut left.node)
            .expect("maintenance");

        assert!(
            left.sync.header_requests_started.contains_key(&right.id),
            "an active block stream should keep the existing header request alive"
        );
        assert!(!events.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
            } if peer == &right.id
        )));
    }

    #[test]
    fn sandbox_block_inventory_relays_new_blocks() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let miner = Miner::new(1);
        let block = right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine");
        right.sync.prime(&right.node);

        let mut queue = VecDeque::from([QueuedSend {
            from: right.id.clone(),
            to: left.id.clone(),
            message: right.sync.relay_block_message(&block),
        }]);
        let _ = drain(&mut left, &mut right, &mut queue);

        assert_eq!(left.node.height(), right.node.height());
        assert_eq!(left.node.tip_hash(), right.node.tip_hash());
    }

    #[test]
    fn block_inventory_does_not_trigger_body_requests_while_chain_sync_is_incomplete() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let miner = Miner::new(1);
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine first");
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine second");
        right.sync.prime(&right.node);

        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");

        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        collect_events(&mut queue, &mut notices, &left.id, events);

        let left_version = queue.pop_front().expect("left version");
        let (events, mut new_notices) = right
            .sync
            .receive(&left_version.from, left_version.message, &mut right.node)
            .expect("right receives version");
        collect_events(&mut queue, &mut notices, &right.id, events);
        notices.append(&mut new_notices);

        for _ in 0..2 {
            let queued = queue.pop_front().expect("right handshake reply");
            let (events, mut new_notices) = left
                .sync
                .receive(&queued.from, queued.message, &mut left.node)
                .expect("left receives handshake reply");
            collect_events(&mut queue, &mut notices, &left.id, events);
            notices.append(&mut new_notices);
        }

        assert!(!left.sync.sync_state().headers_synced);
        let block = right.node.blocks().last().cloned().expect("tip block");
        let (events, _) = left
            .sync
            .receive(
                &right.id,
                right.sync.relay_block_message(&block),
                &mut left.node,
            )
            .expect("left receives inv");

        assert!(
            !events.iter().any(|event| matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetData { .. },
                        ..
                    },
                    ..
                }
            )),
            "block inventory should not bypass headers-first sync"
        );
    }

    #[test]
    fn synced_nodes_pull_peer_mempool_snapshots_after_handshake() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);

        let seed_txid = [7; 48];
        let seed_value = 2_000u64;
        let seed_script = test_lock();
        for peer in [&mut left, &mut right] {
            peer.node
                .dev_seed_chainstate(
                    6,
                    peer.node.tip_hash(),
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
                .expect("seed utxo");
            peer.sync.prime(&peer.node);
        }

        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let provisional = Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &provisional);
        let signed = Transaction {
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..Transaction {
                witness: vec![],
                ..provisional
            }
        };
        let signed = sign_transaction(signed);
        let txid = right
            .node
            .submit_transaction(MempoolEntry::new(signed, fee_atoms))
            .expect("submit tx");

        let _ = connect(&mut left, &mut right);

        assert!(left.node.mempool_contains(&txid));
    }

    #[test]
    fn relayed_transactions_are_ignored_while_chain_sync_is_incomplete() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let miner = Miner::new(1);
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine first");
        right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine second");
        right.sync.prime(&right.node);

        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");

        let mut queue = VecDeque::new();
        let mut notices = Vec::new();
        let events = left
            .sync
            .open_outbound(right.id.clone(), &left.node)
            .expect("open outbound");
        collect_events(&mut queue, &mut notices, &left.id, events);

        let left_version = queue.pop_front().expect("left version");
        let (events, mut new_notices) = right
            .sync
            .receive(&left_version.from, left_version.message, &mut right.node)
            .expect("right receives version");
        collect_events(&mut queue, &mut notices, &right.id, events);
        notices.append(&mut new_notices);

        for _ in 0..2 {
            let queued = queue.pop_front().expect("right handshake reply");
            let (events, mut new_notices) = left
                .sync
                .receive(&queued.from, queued.message, &mut left.node)
                .expect("left receives handshake reply");
            collect_events(&mut queue, &mut notices, &left.id, events);
            notices.append(&mut new_notices);
        }

        assert!(!left.sync.sync_state().headers_synced);

        let seed_txid = [7; 48];
        let seed_value = 2_000u64;
        let seed_script = test_lock();
        right
            .node
            .dev_seed_chainstate(
                6,
                right.node.tip_hash(),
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
            .expect("seed utxo");

        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let provisional = Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &provisional);
        let signed = Transaction {
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..Transaction {
                witness: vec![],
                ..provisional
            }
        };
        let signed = sign_transaction(signed);
        let txid = signed.txid();

        let (events, new_notices) = left
            .sync
            .receive(
                &right.id,
                NetworkMessage::new(Network::Regnet, MessagePayload::Tx(signed)),
                &mut left.node,
            )
            .expect("ignore relayed tx while behind");

        assert!(events.is_empty());
        assert!(new_notices.is_empty());
        assert!(!left.node.mempool_contains(&txid));
    }

    #[test]
    fn mempool_snapshot_requests_are_ignored_while_chain_sync_is_incomplete() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        left.node
            .dev_seed_chainstate(
                6,
                left.node.tip_hash(),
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
            .expect("seed utxo");
        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        left.node
            .submit_transaction(MempoolEntry::new(transaction, fee_atoms))
            .expect("submit tx");
        left.sync.prime(&left.node);

        let future_header = coinbase_block(
            Network::Regnet,
            left.node.height() + 2,
            left.node.tip_hash(),
            pow::initial_target_for_network(Network::Regnet),
            1_700_001_000,
        )
        .header;
        left.sync
            .note_observed_peer_tip(&right.id, &future_header, &left.node, false);
        assert!(!left.sync.chain_synced(&left.node));
        assert!(left.node.mempool_contains(&txid));

        let (events, notices) = left
            .sync
            .receive(
                &right.id,
                NetworkMessage::new(Network::Regnet, MessagePayload::MemPool),
                &mut left.node,
            )
            .expect("mempool request while behind should be ignored");

        assert!(events.is_empty());
        assert!(notices.is_empty());
    }

    #[test]
    fn getdata_transaction_requests_return_notfound_while_chain_sync_is_incomplete() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);
        peer.node
            .dev_seed_chainstate(
                6,
                peer.node.tip_hash(),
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
            .expect("seed utxo");
        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        peer.node
            .submit_transaction(MempoolEntry::new(transaction, fee_atoms))
            .expect("submit tx");

        let future_header = coinbase_block(
            Network::Regnet,
            peer.node.height() + 2,
            peer.node.tip_hash(),
            pow::initial_target_for_network(Network::Regnet),
            1_700_000_999,
        )
        .header;
        peer.sync
            .note_observed_peer_tip("remote", &future_header, &peer.node, false);
        assert!(!peer.sync.chain_synced(&peer.node));

        let mut outbound = Vec::new();
        peer.sync.serve_getdata(
            "remote",
            &[InventoryVector {
                kind: InventoryKind::Transaction,
                hash: Hash48::from(txid),
            }],
            &peer.node,
            &mut outbound,
        );

        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message:
                    NetworkMessage {
                        payload: MessagePayload::NotFound { inventory },
                        ..
                    },
                ..
            } if inventory == &[InventoryVector {
                kind: InventoryKind::Transaction,
                hash: Hash48::from(txid),
            }]
        )));
        assert!(!outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::Tx(_),
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn getdata_block_responses_are_bounded_by_count_and_actual_bytes() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let limits = network_params(Network::Regnet).limits;
        let miner = Miner::new(1);
        let mut inventory = Vec::new();
        for _ in 0..limits.max_block_responses_per_getdata.saturating_add(2) {
            let block = peer
                .node
                .mine_and_connect_candidate_block(&miner)
                .expect("mine getdata test block");
            inventory.push(InventoryVector {
                kind: InventoryKind::Block,
                hash: Hash48::from(block.header.block_hash()),
            });
        }

        let mut outbound = Vec::new();
        peer.sync
            .serve_getdata("remote", &inventory, &peer.node, &mut outbound);

        let served = outbound
            .iter()
            .filter_map(|event| match event {
                ConnectionEvent::Send {
                    message:
                        NetworkMessage {
                            payload: MessagePayload::Block(block),
                            ..
                        },
                    ..
                } => Some(block.full_size_bytes()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(served.len(), limits.max_block_responses_per_getdata);
        assert!(served.iter().sum::<usize>() <= limits.max_getdata_response_bytes);
    }

    #[test]
    fn sandbox_transaction_inventory_relays_to_mempool() {
        let root = temp_data_dir("transaction-notification");
        fs::create_dir_all(&root).expect("notification root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        crate::notifications::reset_incoming_transaction_rate_limit(Network::Regnet);
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let seed_txid = [7; 48];
        let seed_value = 2_000u64;
        let seed_script = test_lock();
        for peer in [&mut left, &mut right] {
            peer.node
                .dev_seed_chainstate(
                    6,
                    peer.node.tip_hash(),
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
                .expect("seed utxo");
            peer.sync.prime(&peer.node);
        }

        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let provisional = Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &provisional);
        let signed = Transaction {
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..Transaction {
                witness: vec![],
                ..provisional
            }
        };
        let signed = sign_transaction(signed);
        let txid = right
            .node
            .submit_transaction(MempoolEntry::new(signed.clone(), fee_atoms))
            .expect("submit tx");

        let mut queue = VecDeque::from([QueuedSend {
            from: right.id.clone(),
            to: left.id.clone(),
            message: right.sync.relay_transaction_message(txid),
        }]);
        let _ = drain(&mut left, &mut right, &mut queue);

        assert!(left.node.mempool_contains(&txid));
        let events = crate::notifications::recent_operator_events(Network::Regnet, 10)
            .expect("read transaction events");
        let event = events.last().expect("incoming transaction event");
        assert_eq!(
            event.kind,
            crate::notifications::OperatorEventKind::IncomingTransaction
        );
        assert_eq!(
            event.detail_command.as_deref(),
            Some(format!("getrawtransaction {}", hex::encode(txid)).as_str())
        );
    }

    #[test]
    fn future_chain_relay_tx_does_not_disconnect_or_drop_buffered_blocks() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let blocks = mine_reference_blocks(Network::Regnet, 3);

        let mut outbound = Vec::new();
        peer.sync
            .handle_received_block("remote", blocks[2].clone(), &mut peer.node, &mut outbound)
            .expect("buffer future tip");
        assert_eq!(peer.node.height(), 0);
        assert_eq!(Some(peer.sync.side_branches.len()), Some(1));

        let tx = signed_missing_utxo_transaction([8; 48]);
        let txid = tx.txid();
        peer.sync
            .handle_message(
                "remote",
                NetworkMessage::new(Network::Regnet, MessagePayload::Tx(tx)),
                &mut peer.node,
                &mut outbound,
            )
            .expect("future-chain tx is ignored until its inputs exist locally");

        assert!(!peer.node.mempool_contains(&txid));
        assert_eq!(Some(peer.sync.side_branches.len()), Some(1));

        peer.sync
            .handle_received_block("remote", blocks[1].clone(), &mut peer.node, &mut outbound)
            .expect("buffer parent block");
        peer.sync
            .handle_received_block("remote", blocks[0].clone(), &mut peer.node, &mut outbound)
            .expect("rebuild buffered branch");

        assert_eq!(peer.node.height(), 3);
        assert_eq!(peer.node.tip_hash(), blocks[2].header.block_hash());
        assert!(peer.sync.side_branches.is_empty());
    }

    #[test]
    fn invalid_pre_handshake_message_disconnects_peer() {
        let left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right
            .sync
            .accept_inbound(left.id.clone())
            .expect("accept inbound");

        let (events, notices) = right
            .sync
            .receive(
                &left.id,
                NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 7 }),
                &mut right.node,
            )
            .expect("receive");
        assert!(events.is_empty());
        assert!(notices.iter().any(|notice| matches!(
            notice,
            SyncNotice::Disconnected { peer, .. } if peer == "left"
        )));
    }

    #[test]
    fn block_with_altered_witness_commit_ref_is_still_the_honest_block() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);

        let seed_txid = [5; 48];
        let seed_value = 2_000u64;
        let seed_script = test_lock();
        for peer in [&mut left, &mut right] {
            peer.node
                .dev_seed_chainstate(
                    0,
                    peer.node.tip_hash(),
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
                .expect("seed utxo");
        }
        let miner = Miner::new(1);
        for _ in 0..6 {
            let block = right
                .node
                .mine_and_connect_candidate_block(&miner)
                .expect("mine shared history");
            left.node
                .connect_block(&block)
                .expect("connect shared history");
        }
        left.sync.prime(&left.node);
        right.sync.prime(&right.node);
        let _ = connect(&mut left, &mut right);

        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let provisional = Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &provisional);
        let signed = Transaction {
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..Transaction {
                witness: vec![],
                ..provisional
            }
        };
        let signed = sign_transaction(signed);
        right
            .node
            .submit_transaction(MempoolEntry::new(signed.clone(), fee_atoms))
            .expect("submit tx");

        let block = right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine compact block");

        // A relay changes the one field of the body that the header does
        // not commit to. The block hash is unchanged.
        let mut altered = block.clone();
        let spend = altered
            .transactions
            .iter_mut()
            .find(|tx| !tx.is_coinbase())
            .expect("block carries the spend");
        let mut witness = spend.witness_payload().expect("witness");
        witness.for_each_input_ref_mut(|input_ref| input_ref.witness_commit_ref = [0xEE; 16]);
        spend.witness = witness.canonical_bytes();
        assert_ne!(altered, block);
        assert_eq!(altered.header.block_hash(), block.header.block_hash());

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, altered, &mut left.node, &mut outbound)
            .expect("altered copy is handled");

        assert_eq!(left.node.tip_hash(), block.header.block_hash());
        assert_eq!(left.node.height(), right.node.height());
    }

    #[test]
    fn sandbox_compact_block_recovers_missing_transactions() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);

        let seed_txid = [5; 48];
        let seed_value = 2_000u64;
        let seed_script = test_lock();
        for peer in [&mut left, &mut right] {
            peer.node
                .dev_seed_chainstate(
                    0,
                    peer.node.tip_hash(),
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
                .expect("seed utxo");
        }
        let miner = Miner::new(1);
        for _ in 0..6 {
            let block = right
                .node
                .mine_and_connect_candidate_block(&miner)
                .expect("mine shared history");
            left.node
                .connect_block(&block)
                .expect("connect shared history");
        }
        left.sync.prime(&left.node);
        right.sync.prime(&right.node);
        let _ = connect(&mut left, &mut right);

        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let provisional = Transaction {
            witness: witness_bytes_for_tx(&template),
            ..template
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &provisional);
        let signed = Transaction {
            outputs: vec![TxOutput {
                value_atoms: seed_value.saturating_sub(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..Transaction {
                witness: vec![],
                ..provisional
            }
        };
        let signed = sign_transaction(signed);
        right
            .node
            .submit_transaction(MempoolEntry::new(signed.clone(), fee_atoms))
            .expect("submit tx");

        let block = right
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine compact block");
        right.sync.prime(&right.node);

        let mut queue = VecDeque::from([QueuedSend {
            from: right.id.clone(),
            to: left.id.clone(),
            message: right.sync.relay_compact_block_message(&block),
        }]);
        let _ = drain(&mut left, &mut right, &mut queue);

        assert_eq!(left.node.height(), right.node.height());
        assert_eq!(left.node.tip_hash(), right.node.tip_hash());
        assert!(left.node.block_by_hash(block.header.block_hash()).is_some());
    }

    #[test]
    fn late_blocktxn_answer_to_our_own_request_is_not_a_protocol_error() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let target = pow::initial_target_for_network(Network::Regnet);
        let block_1 = coinbase_block(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            target,
            1_700_000_001,
        );
        let mut block_2 = coinbase_block(
            Network::Regnet,
            2,
            block_1.header.block_hash(),
            target,
            1_700_000_002,
        );
        block_2.transactions.push(Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [4; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        });
        block_2.header.merkle_root = merkle_root(&block_2.transactions);
        block_2.header.witness_root = witness_root(&block_2.transactions);
        let block_2 = Miner::new(1).solve_block(block_2);

        let mut outbound = Vec::new();
        left.sync
            .handle_compact_block(
                &right.id,
                compact_block_from_block(&block_2),
                &mut left.node,
                &mut outbound,
            )
            .expect("observe compact future tip");

        // The request is forgotten before the answer arrives: it timed out,
        // was evicted, or the full block came from someone else.
        let block_hash = block_2.header.block_hash();
        left.sync.pending_compact_blocks.remove(&block_hash);
        let answer = || BlockTxnMessage {
            block_hash: Hash48::from(block_hash),
            indexes: vec![1],
            transactions: vec![block_2.transactions[1].clone()],
        };
        let mut outbound = Vec::new();
        assert!(
            left.sync
                .handle_blocktxn(&right.id, answer(), &mut left.node, &mut outbound)
                .is_ok(),
            "a late answer to this node's own request must be dropped quietly"
        );
        // Only one answer per request is excused.
        assert!(left
            .sync
            .handle_blocktxn(&right.id, answer(), &mut left.node, &mut outbound)
            .is_err());
    }

    #[test]
    fn compact_future_header_advances_sync_target_before_body_reconstruction() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let target = pow::initial_target_for_network(Network::Regnet);
        let block_1 = coinbase_block(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            target,
            1_700_000_001,
        );
        let mut block_2 = coinbase_block(
            Network::Regnet,
            2,
            block_1.header.block_hash(),
            target,
            1_700_000_002,
        );
        block_2.transactions.push(Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [4; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        });
        block_2.header.merkle_root = merkle_root(&block_2.transactions);
        block_2.header.witness_root = witness_root(&block_2.transactions);
        let block_2 = Miner::new(1).solve_block(block_2);

        let mut outbound = Vec::new();
        left.sync
            .handle_compact_block(
                &right.id,
                compact_block_from_block(&block_2),
                &mut left.node,
                &mut outbound,
            )
            .expect("observe compact future tip");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.sync_state().best_height, 2);
        assert!(!left.sync.sync_state().headers_synced);
        assert_eq!(
            left.sync.connections().remote_best_height(&right.id),
            Some(2)
        );
        assert!(left
            .sync
            .pending_compact_blocks
            .contains_key(&block_2.header.block_hash()));
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetBlockTxn(_),
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn far_ahead_compact_block_is_header_signal_not_orphan_work() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let far_height = left.sync.block_download_lookahead() + 32;
        let block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            far_height,
            [42; 48],
            pow::target_for_height(Network::Regnet, far_height),
            1_700_000_000 + far_height,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_compact_block(
                &right.id,
                compact_block_from_block(&block),
                &mut left.node,
                &mut outbound,
            )
            .expect("defer far-ahead compact block");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.sync_state().best_height, far_height);
        assert!(!left.sync.sync_state().headers_synced);
        assert!(left.sync.side_branches.is_empty());
        assert!(left.sync.pending_compact_blocks.is_empty());
        assert!(outbound_getdata_hashes(&outbound).is_empty());
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn unsolicited_blocks_with_unknown_ancestry_are_bounded_and_do_not_pause_the_node() {
        // FABLE-072
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let sent = MAX_UNATTACHED_UNSOLICITED_BLOCKS as u64 + 40;
        let mut outbound = Vec::new();
        for index in 0..sent {
            let height = 3 + index % 5;
            let mut unknown_parent = [0x77; 48];
            unknown_parent[..8].copy_from_slice(&index.to_le_bytes());
            let block = Miner::new(1).solve_block(coinbase_block(
                Network::Regnet,
                height,
                unknown_parent,
                pow::target_for_height(Network::Regnet, height),
                1_700_000_000 + index,
            ));
            left.sync
                .handle_received_block(&right.id, block, &mut left.node, &mut outbound)
                .expect("an unsolicited block is not a protocol error");
        }

        // Only the quota is kept, however many are sent.
        assert_eq!(
            left.sync.side_branches.len(),
            MAX_UNATTACHED_UNSOLICITED_BLOCKS
        );
        // None of them counts as work waiting to be validated, so they do
        // not pause mining, transaction submission or block download.
        assert_eq!(left.sync.pending_attached_validation_blocks(&left.node), 0);
        assert_eq!(
            left.sync
                .fast_download_diagnostics(&left.node)
                .pending_validation_blocks,
            0
        );
        assert!(!left.sync.fast_body_download_backpressure_active(&left.node));
    }

    #[test]
    fn far_ahead_unsolicited_block_is_not_buffered_as_orphan() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);

        let far_height = left.sync.block_download_lookahead() + 64;
        let block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            far_height,
            [43; 48],
            pow::target_for_height(Network::Regnet, far_height),
            1_700_000_000 + far_height,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, block, &mut left.node, &mut outbound)
            .expect("defer far-ahead full block");

        assert_eq!(left.node.height(), 0);
        assert_eq!(left.sync.sync_state().best_height, far_height);
        assert!(!left.sync.sync_state().headers_synced);
        assert!(left.sync.side_branches.is_empty());
        assert!(outbound_getdata_hashes(&outbound).is_empty());
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn far_ahead_tip_uses_known_header_locator_not_connected_tip() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect(&mut left, &mut right);
        left.sync.header_requests_started.clear();

        let known_header_hash = [77; 48];
        let known_header_height = left.sync.block_download_lookahead() + 8;
        left.sync.mark_block_state(
            known_header_hash,
            known_header_height,
            BlockValidationState::HeaderSeen,
        );
        left.sync
            .relay
            .reseed_locator_hashes(vec![Hash48::from(known_header_hash)]);
        left.sync.relay.mark_headers_unsynced();

        let far_height = left.sync.block_download_lookahead() + 64;
        let block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            far_height,
            [43; 48],
            pow::target_for_height(Network::Regnet, far_height),
            1_700_000_000 + far_height,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, block, &mut left.node, &mut outbound)
            .expect("defer far-ahead full block");

        let getheaders_locator = outbound.iter().find_map(|event| match event {
            ConnectionEvent::Send {
                message:
                    NetworkMessage {
                        payload: MessagePayload::GetHeaders(request),
                        ..
                    },
                ..
            } => Some(request.locator_hashes.clone()),
            _ => None,
        });

        assert_eq!(
            getheaders_locator
                .and_then(|locator| locator.first().copied())
                .map(Hash48::into_inner),
            Some(known_header_hash),
            "new tip recovery should continue from the best known header locator, not rewind to the connected tip"
        );
    }

    #[test]
    fn maintenance_header_rehydrate_preserves_known_header_locator() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right
            .node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("seed remote height");
        let _ = connect_handshake_only(&mut left, &mut right);
        left.sync.header_requests_started.clear();

        let known_header_hash = [88; 48];
        let known_header_height = left.node.height().saturating_add(32);
        left.sync.mark_block_state(
            known_header_hash,
            known_header_height,
            BlockValidationState::HeaderValidated,
        );
        left.sync
            .relay
            .reseed_locator_hashes(vec![Hash48::from(known_header_hash)]);
        left.sync.relay.mark_headers_unsynced();

        let outbound = left
            .sync
            .maintain_peer_sync(&right.id, &mut left.node)
            .expect("maintenance");
        let getheaders_locator = outbound.iter().find_map(|event| match event {
            ConnectionEvent::Send {
                message:
                    NetworkMessage {
                        payload: MessagePayload::GetHeaders(request),
                        ..
                    },
                ..
            } => Some(request.locator_hashes.clone()),
            _ => None,
        });

        assert_eq!(
            getheaders_locator
                .and_then(|locator| locator.first().copied())
                .map(Hash48::into_inner),
            Some(known_header_hash),
            "maintenance rehydrate must not rewind the header locator to the connected tip"
        );
    }

    #[test]
    fn maintenance_reopens_missing_completed_body_without_header_request_loop() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let mut archive_config = NodeConfig::new(Network::Regnet);
        archive_config.storage.archive_mode = true;
        right.node = Node::new(archive_config);
        right.sync.prime(&right.node);
        let remote_height = left
            .sync
            .block_download_stage_lookahead(&left.node)
            .saturating_add(64);
        right
            .node
            .dev_seed_chainstate(remote_height, [64; 48], Vec::<UtxoEntry>::new())
            .expect("seed remote height");
        let _ = connect_handshake_only(&mut left, &mut right);
        left.sync.header_requests_started.clear();
        left.sync.relay.mark_headers_synced();

        let missing_body = synthetic_header_hash(1, 0x91);
        let deferred_body = synthetic_header_hash(remote_height, 0x92);
        left.sync
            .note_pending_header_block(&right.id, 1, missing_body);
        left.sync
            .note_pending_header_block(&right.id, remote_height, deferred_body);
        left.sync.downloader.note_block_received(missing_body);
        assert!(left.sync.downloader.is_completed(missing_body));

        let outbound = left
            .sync
            .maintain_peer_sync(&right.id, &mut left.node)
            .expect("maintenance");

        assert_eq!(outbound_getdata_hashes(&outbound), vec![missing_body]);
        assert!(left.sync.downloader.is_inflight(missing_body));
        assert!(!left.sync.downloader.is_completed(missing_body));
        assert!(left.sync.pending_header_blocks.contains_key(&remote_height));
        assert!(outbound.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));
    }

    #[test]
    fn completed_header_sync_idle_recovery_uses_connected_chain_locator() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        right
            .node
            .dev_seed_chainstate(64, [64; 48], Vec::<UtxoEntry>::new())
            .expect("seed remote height");
        let _ = connect_handshake_only(&mut left, &mut right);
        left.sync.header_requests_started.clear();

        let ahead_header_hash = [88; 48];
        left.sync
            .mark_block_state(ahead_header_hash, 32, BlockValidationState::HeaderValidated);
        left.sync
            .relay
            .reseed_locator_hashes(vec![Hash48::from(ahead_header_hash)]);
        left.sync.relay.mark_headers_synced();

        let outbound = left
            .sync
            .maintain_peer_sync(&right.id, &mut left.node)
            .expect("maintenance");
        let getheaders_locator = outbound.iter().find_map(|event| match event {
            ConnectionEvent::Send {
                message:
                    NetworkMessage {
                        payload: MessagePayload::GetHeaders(request),
                        ..
                    },
                ..
            } => Some(request.locator_hashes.clone()),
            _ => None,
        });

        assert_eq!(
            getheaders_locator.and_then(|locator| locator.first().copied()),
            left.node
                .block_locator_hashes()
                .first()
                .copied()
                .map(Hash48::from)
        );
    }

    #[test]
    fn reaching_validated_tip_refreshes_stale_header_locator() {
        let mut peer = SandboxPeer::new("local", Network::Regnet);
        let stale_locator = peer.sync.sync_state().locator_hashes.clone();
        let stale_tip = stale_locator.first().copied();

        peer.node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine connected block");
        peer.sync.note_local_chain_progress(&peer.node);

        let connected_tip = Hash48::from(peer.node.tip_hash());
        assert_ne!(Some(connected_tip), stale_tip);
        assert_eq!(
            peer.sync.sync_state().locator_hashes.first().copied(),
            Some(connected_tip)
        );
        assert_eq!(
            peer.sync.sync_state().locator_hashes,
            peer.node
                .block_locator_hashes()
                .into_iter()
                .map(Hash48::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn deferred_unsolicited_future_block_does_not_poison_fast_download_backpressure() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let _ = connect_handshake_only(&mut left, &mut right);

        let far_height = left.sync.block_download_stage_lookahead(&left.node) + 64;
        let block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            far_height,
            [44; 48],
            pow::target_for_height(Network::Regnet, far_height),
            1_700_000_000 + far_height,
        ));

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, block, &mut left.node, &mut outbound)
            .expect("defer far-ahead full block");

        let diagnostics = left.sync.fast_download_diagnostics(&left.node);
        assert_eq!(diagnostics.pending_validation_blocks, 0);
        assert_eq!(diagnostics.untrusted_downloaded_blocks, 0);
        assert_eq!(diagnostics.best_downloaded_body_height, 0);
        assert!(!left.sync.fast_body_download_backpressure_active(&left.node));
    }

    #[test]
    fn stale_same_height_side_branch_does_not_pause_mining_or_relay() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(5, synthetic_header_hash(5, 0x51), Vec::<UtxoEntry>::new())
            .expect("seed local chain");
        peer.sync.prime(&peer.node);

        let stale =
            synthetic_coinbase_block(Network::Regnet, 5, synthetic_header_hash(4, 0x91), 0x92);
        let stale_hash = stale.header.block_hash();
        peer.sync.side_branches.insert("remote", stale.clone());
        peer.sync.mark_block_state(
            stale_hash,
            stale.header.height,
            BlockValidationState::BodyDownloaded,
        );

        let diagnostics = peer.sync.fast_download_diagnostics(&peer.node);
        assert_eq!(diagnostics.pending_validation_blocks, 0);
        assert_eq!(diagnostics.untrusted_downloaded_blocks, 1);
        assert_eq!(diagnostics.chain_validation_status, "synced");
        assert!(diagnostics.safe_to_serve);
        assert!(diagnostics.safe_to_mine);
        assert_eq!(peer.sync.side_branches.len(), 1);
        assert_eq!(peer.sync.pending_tip_validation_blocks(&peer.node), 0);
        assert!(!peer.sync.buffered_parent_bridge_active(&peer.node));
    }

    #[test]
    fn below_tip_parent_needed_by_future_branch_counts_only_future_tip_work() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(5, synthetic_header_hash(5, 0x61), Vec::<UtxoEntry>::new())
            .expect("seed local chain");
        peer.sync.prime(&peer.node);

        let parent =
            synthetic_coinbase_block(Network::Regnet, 5, synthetic_header_hash(4, 0xA1), 0xA2);
        let child = synthetic_coinbase_block(Network::Regnet, 6, parent.header.block_hash(), 0xA3);
        for block in [&parent, &child] {
            let hash = block.header.block_hash();
            peer.sync.side_branches.insert("remote", block.clone());
            peer.sync.mark_block_state(
                hash,
                block.header.height,
                BlockValidationState::BodyDownloaded,
            );
        }

        assert_eq!(peer.sync.side_branches.len(), 2);
        assert_eq!(peer.sync.pending_tip_validation_blocks(&peer.node), 1);
        assert!(!peer.sync.fast_download_diagnostics(&peer.node).safe_to_mine);
    }

    #[test]
    fn buffered_extension_connects_in_bounded_batches() {
        let _guard = EnvVarGuard::set(
            "ATHO_TEST_MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS",
            "1",
        );
        let cap = max_buffered_extension_connect_blocks_per_pass();
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let blocks = mine_reference_blocks(Network::Regnet, cap + 1);
        for block in blocks {
            local.sync.side_branches.insert("remote", block);
        }

        let mut outbound = Vec::new();
        local
            .sync
            .process_buffered_branches(Some("remote"), &mut local.node, &mut outbound)
            .expect("first bounded buffered branch pass");

        assert_eq!(local.node.height(), cap as u64);
        assert_eq!(local.sync.side_branches.len(), 1);

        outbound.clear();
        local
            .sync
            .process_buffered_branches(Some("remote"), &mut local.node, &mut outbound)
            .expect("second bounded buffered branch pass");

        assert_eq!(local.node.height(), (cap + 1) as u64);
        assert!(local.sync.side_branches.is_empty());
    }

    #[test]
    fn maintenance_continues_bounded_buffered_extension_batches() {
        let _guard = EnvVarGuard::set(
            "ATHO_TEST_MAX_BUFFERED_EXTENSION_CONNECT_BLOCKS_PER_PASS",
            "1",
        );
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let blocks = mine_reference_blocks(Network::Regnet, 2);
        for block in blocks {
            local.sync.side_branches.insert("remote", block);
        }

        local
            .sync
            .maintain_peer_sync("remote", &mut local.node)
            .expect("first maintenance pass");
        assert_eq!(local.node.height(), 1);
        assert_eq!(local.sync.side_branches.len(), 1);

        local
            .sync
            .maintain_peer_sync("remote", &mut local.node)
            .expect("second maintenance pass");
        assert_eq!(local.node.height(), 2);
        assert!(local.sync.side_branches.is_empty());
    }

    #[test]
    fn validated_header_cache_preserves_the_active_rehydration_batch() {
        let mut sync = NodeSync::new(Network::Regnet);
        let limits = network_params(Network::Regnet).limits;
        let cache_limit = limits
            .max_fast_download_ahead
            .saturating_add(limits.max_headers_per_message as u64)
            as usize;
        let template = genesis::genesis_state(Network::Regnet).block.header.clone();
        let test_hash = |height: u64, marker: u8| {
            let mut hash = [marker; 48];
            hash[..8].copy_from_slice(&height.to_be_bytes());
            hash
        };

        for height in 10_000..10_000 + cache_limit as u64 {
            let hash = test_hash(height, 0xA1);
            let mut header = template.clone();
            header.height = height;
            sync.validated_headers.insert(hash, header);
        }

        let protected_hashes = (1..=limits.max_headers_per_message as u64)
            .map(|height| {
                let hash = test_hash(height, 0xB2);
                let mut header = template.clone();
                header.height = height;
                sync.validated_headers.insert(hash, header);
                hash
            })
            .collect::<BTreeSet<_>>();

        sync.prune_validated_header_cache(&protected_hashes);

        assert_eq!(sync.validated_headers.len(), cache_limit);
        assert!(protected_hashes
            .iter()
            .all(|hash| sync.validated_headers.contains_key(hash)));
    }

    #[test]
    fn pending_compact_blocks_are_bounded_and_stale_entries_are_pruned() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let target = pow::initial_target_for_network(Network::Regnet);
        let now = SystemTime::now();
        let message = compact_block_from_block(&coinbase_block(
            Network::Regnet,
            1,
            left.node.tip_hash(),
            target,
            1_700_100_001,
        ));

        for index in 0..(MAX_PENDING_COMPACT_BLOCKS + 8) {
            let mut block_hash = [0u8; 48];
            block_hash[..8].copy_from_slice(&(index as u64).to_le_bytes());
            left.sync.pending_compact_blocks.insert(
                block_hash,
                PendingCompactBlock {
                    peer: "remote".to_string(),
                    message: message.clone(),
                    mempool_by_short_id: HashMap::new(),
                    overrides: BTreeMap::new(),
                    expected_indexes: vec![1],
                    received_at: now,
                },
            );
            left.sync.prune_pending_compact_blocks();
        }

        assert!(left.sync.pending_compact_blocks.len() <= MAX_PENDING_COMPACT_BLOCKS);
        for pending in left.sync.pending_compact_blocks.values_mut() {
            pending.received_at = now - PENDING_COMPACT_BLOCK_TIMEOUT - Duration::from_secs(1);
        }
        left.sync.prune_pending_compact_blocks();
        assert!(left.sync.pending_compact_blocks.is_empty());
    }

    #[test]
    fn incomplete_blocktxn_response_falls_back_to_full_block() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let message = compact_block_from_block(&coinbase_block(
            Network::Regnet,
            1,
            local.node.tip_hash(),
            pow::initial_target_for_network(Network::Regnet),
            1_700_100_001,
        ));
        let block_hash = message.header.block_hash();
        local.sync.pending_compact_blocks.insert(
            block_hash,
            PendingCompactBlock {
                peer: "malicious".to_string(),
                message,
                mempool_by_short_id: HashMap::new(),
                overrides: BTreeMap::new(),
                expected_indexes: vec![1],
                received_at: SystemTime::now(),
            },
        );

        let mut outbound = Vec::new();
        local
            .sync
            .handle_blocktxn(
                "malicious",
                BlockTxnMessage {
                    block_hash: Hash48::from(block_hash),
                    indexes: vec![2],
                    transactions: vec![Transaction {
                        version: 1,
                        inputs: vec![],
                        outputs: vec![],
                        lock_time: 0,
                        witness: vec![],
                    }],
                },
                &mut local.node,
                &mut outbound,
            )
            .expect("fall back from incomplete compact response");

        assert!(!local.sync.pending_compact_blocks.contains_key(&block_hash));
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::GetData { inventory },
                    ..
                },
                ..
            } if inventory == &vec![InventoryVector {
                kind: InventoryKind::Block,
                hash: Hash48::from(block_hash),
            }]
        )));
    }

    #[test]
    fn malformed_blocktxn_fallback_rejects_replays_and_accepts_honest_full_block() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut reference = Node::new(NodeConfig::new(Network::Regnet));
        let seed_txid = [0x71; 48];
        let seed_value = 25_000;
        let seed_script = crate::dev::locking_script_for_seed(Network::Regnet, seed_txid);
        let seed_entry = || {
            UtxoEntry::new(
                Network::Regnet,
                seed_txid,
                0,
                seed_value,
                seed_script.clone(),
                0,
                false,
            )
        };
        reference
            .dev_seed_chainstate(0, reference.tip_hash(), [seed_entry()])
            .expect("seed reference chainstate");
        local
            .node
            .dev_seed_chainstate(0, local.node.tip_hash(), [seed_entry()])
            .expect("seed local chainstate");

        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed compact-block transaction");
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        reference
            .submit_transaction(MempoolEntry::new(transaction, fee_atoms))
            .expect("submit compact-block transaction");
        let valid_block = reference
            .mine_candidate_block(&Miner::new(1))
            .expect("mine valid compact-block body");
        assert_eq!(valid_block.transactions.len(), 2);

        let compact = compact_block_from_block(&valid_block);
        let block_hash = compact.header.block_hash();
        let starting_tip = local.node.tip_hash();
        let mut outbound = Vec::new();
        local
            .sync
            .handle_compact_block("malicious", compact, &mut local.node, &mut outbound)
            .expect("request missing compact transaction");
        assert_eq!(
            local
                .sync
                .pending_compact_blocks
                .get(&block_hash)
                .map(|pending| pending.expected_indexes.as_slice()),
            Some([1].as_slice())
        );
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message: NetworkMessage {
                    payload: MessagePayload::GetBlockTxn(request),
                    ..
                },
            } if peer == "malicious"
                && request.block_hash == Hash48::from(block_hash)
                && request.indexes == vec![1]
        )));

        outbound.clear();
        let mut mutated_transaction = valid_block.transactions[1].clone();
        mutated_transaction.outputs[0].value_atoms = mutated_transaction.outputs[0]
            .value_atoms
            .checked_add(1)
            .expect("test output value");
        let malformed_response = BlockTxnMessage {
            block_hash: Hash48::from(block_hash),
            indexes: vec![1],
            transactions: vec![mutated_transaction],
        };
        local
            .sync
            .handle_blocktxn(
                "malicious",
                malformed_response.clone(),
                &mut local.node,
                &mut outbound,
            )
            .expect("fall back after reconstructed commitments mismatch");

        assert!(!local.sync.pending_compact_blocks.contains_key(&block_hash));
        assert_eq!(local.node.tip_hash(), starting_tip);
        assert_ne!(
            local.sync.block_validation_states.get(&block_hash),
            Some(&BlockValidationState::Invalid)
        );
        let fallback_requests = outbound
            .iter()
            .filter(|event| {
                matches!(
                event,
                ConnectionEvent::Send {
                    peer,
                    message: NetworkMessage {
                        payload: MessagePayload::GetData { inventory },
                        ..
                    },
                    } if peer == "malicious"
                        && inventory == &vec![InventoryVector {
                            kind: InventoryKind::Block,
                            hash: Hash48::from(block_hash),
                        }]
                )
            })
            .count();
        assert_eq!(fallback_requests, 1);

        for replay_peer in ["malicious", "racer"] {
            let error = local
                .sync
                .handle_blocktxn(
                    replay_peer,
                    malformed_response.clone(),
                    &mut local.node,
                    &mut outbound,
                )
                .expect_err("reject late compact response after fallback");
            assert!(matches!(
                error,
                NodeSyncError::Protocol(ProtocolError::UnexpectedPayload)
            ));
        }
        assert_eq!(
            outbound
                .iter()
                .filter(|event| matches!(
                    event,
                    ConnectionEvent::Send {
                        message: NetworkMessage {
                            payload: MessagePayload::GetData { inventory },
                            ..
                        },
                        ..
                    } if inventory == &vec![InventoryVector {
                        kind: InventoryKind::Block,
                        hash: Hash48::from(block_hash),
                    }]
                ))
                .count(),
            1
        );

        local
            .sync
            .handle_received_block("honest", valid_block, &mut local.node, &mut outbound)
            .expect("accept honest full block after compact fallback");
        assert_eq!(local.node.height(), 1);
        assert_eq!(local.node.tip_hash(), block_hash);
    }

    #[test]
    fn blocktxn_response_must_come_from_compact_block_peer() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let message = compact_block_from_block(&coinbase_block(
            Network::Regnet,
            1,
            local.node.tip_hash(),
            pow::initial_target_for_network(Network::Regnet),
            1_700_100_001,
        ));
        let block_hash = message.header.block_hash();
        local.sync.pending_compact_blocks.insert(
            block_hash,
            PendingCompactBlock {
                peer: "origin".to_string(),
                message,
                mempool_by_short_id: HashMap::new(),
                overrides: BTreeMap::new(),
                expected_indexes: vec![1],
                received_at: SystemTime::now(),
            },
        );

        let mut outbound = Vec::new();
        let error = local
            .sync
            .handle_blocktxn(
                "racer",
                BlockTxnMessage {
                    block_hash: Hash48::from(block_hash),
                    indexes: vec![1],
                    transactions: vec![Transaction {
                        version: 1,
                        inputs: vec![],
                        outputs: vec![],
                        lock_time: 0,
                        witness: vec![],
                    }],
                },
                &mut local.node,
                &mut outbound,
            )
            .expect_err("reject cross-peer compact response");

        assert!(matches!(
            error,
            NodeSyncError::Protocol(ProtocolError::UnexpectedPayload)
        ));
        assert!(local.sync.pending_compact_blocks.contains_key(&block_hash));
        assert!(outbound.is_empty());

        local.sync.note_peer_disconnected("origin", &local.node);
        assert!(!local.sync.pending_compact_blocks.contains_key(&block_hash));
    }

    #[test]
    fn second_compact_peer_cannot_replace_pending_recovery_owner() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut block = coinbase_block(
            Network::Regnet,
            1,
            local.node.tip_hash(),
            pow::initial_target_for_network(Network::Regnet),
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        block.transactions.push(Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witness: vec![],
        });
        block.header.merkle_root = merkle_root(&block.transactions);
        block.header.witness_root = witness_root(&block.transactions);
        let message = compact_block_from_block(&Miner::new(1).solve_block(block));
        let block_hash = message.header.block_hash();
        local.sync.pending_compact_blocks.insert(
            block_hash,
            PendingCompactBlock {
                peer: "origin".to_string(),
                message: message.clone(),
                mempool_by_short_id: HashMap::new(),
                overrides: BTreeMap::new(),
                expected_indexes: vec![1],
                received_at: SystemTime::now(),
            },
        );

        let mut outbound = Vec::new();
        local
            .sync
            .handle_compact_block("racer", message, &mut local.node, &mut outbound)
            .expect("ignore duplicate compact recovery owner");

        let pending = local
            .sync
            .pending_compact_blocks
            .get(&block_hash)
            .expect("original pending compact block");
        assert_eq!(pending.peer, "origin");
        assert!(outbound.is_empty());
    }

    #[test]
    fn sandbox_longer_branch_reorgs_to_the_preferred_tip() {
        let mut canonical = SandboxPeer::new("canonical", Network::Regnet);
        let mut fork = SandboxPeer::new("fork", Network::Regnet);
        let miner = Miner::new(1);

        mine_with_timestamp_offset(&mut canonical.node, &miner, 75);
        mine_with_timestamp_offset(&mut canonical.node, &miner, 75);
        canonical.sync.prime(&canonical.node);

        mine_with_timestamp_offset(&mut fork.node, &miner, 1);
        mine_with_timestamp_offset(&mut fork.node, &miner, 1);
        mine_with_timestamp_offset(&mut fork.node, &miner, 1);
        fork.sync.prime(&fork.node);

        assert_ne!(canonical.node.tip_hash(), fork.node.tip_hash());
        assert!(atho_core::consensus::pow::branch_is_preferred(
            &fork.node.blocks()[1..],
            &canonical.node.blocks()[1..]
        ));

        let notices = connect(&mut canonical, &mut fork);

        assert!(notices.iter().any(|notice| matches!(
            notice,
            SyncNotice::Ready { peer, .. } if peer == "fork"
        )));
        assert_eq!(canonical.node.height(), fork.node.height());
        assert_eq!(canonical.node.tip_hash(), fork.node.tip_hash());
        assert_eq!(canonical.sync.sync_state().best_height, fork.node.height());
        let event = canonical
            .node
            .last_reorg_event()
            .expect("accepted branch switch records a reorg event");
        assert_eq!(event.depth, 2);
        assert_eq!(event.fork_height, 0);
        assert!(event.settlement_review_required());
        assert!(canonical.node.pending_reorg_guard().is_none());
        let changes = &canonical.node.chain_event_history().events;
        assert!(changes
            .windows(2)
            .all(|window| { window[1].sequence == window[0].sequence.saturating_add(1) }));
        let reorg_changes = &changes[changes.len().saturating_sub(5)..];
        assert_eq!(
            reorg_changes
                .iter()
                .map(|change| change.kind)
                .collect::<Vec<_>>(),
            vec![
                atho_storage::chain_events::ChainEventKind::BlockDisconnected,
                atho_storage::chain_events::ChainEventKind::BlockDisconnected,
                atho_storage::chain_events::ChainEventKind::BlockConnected,
                atho_storage::chain_events::ChainEventKind::BlockConnected,
                atho_storage::chain_events::ChainEventKind::BlockConnected,
            ]
        );
    }

    #[test]
    fn restarted_node_locator_finds_common_ancestor_beyond_recent_reload_window() {
        let left_root = temp_data_dir("deep-fork-left");
        let right_root = temp_data_dir("deep-fork-right");
        fs::create_dir_all(&left_root).expect("left root");
        fs::create_dir_all(&right_root).expect("right root");
        let retained_history = POW_AVERAGING_WINDOW_BLOCKS.saturating_add(POW_MEDIAN_WINDOW_BLOCKS);
        let left_height = retained_history.saturating_add(5);
        let right_height = retained_history.saturating_add(7);

        {
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &left_root);
            persist_synthetic_chain(Network::Regnet, left_height, 11);
        }
        {
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &right_root);
            persist_synthetic_chain(Network::Regnet, right_height, 22);
        }

        let _left_guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &left_root);
        let left = SandboxPeer::new_persistent("left", Network::Regnet);
        assert!(
            left.node.blocks_len() < left.node.height() as usize,
            "reloaded node must only have recent blocks in memory"
        );
        let genesis_hash = genesis::genesis_hash(Network::Regnet);
        assert!(
            !atho_p2p::sync::block_locator(left.node.blocks())
                .iter()
                .any(|hash| (*hash).into_inner() == genesis_hash),
            "old recent-only locator would not contain a common ancestor"
        );
        assert!(
            left.node.block_locator_hashes().contains(&genesis_hash),
            "full persisted locator must include genesis as a fallback ancestor"
        );

        let locator_hashes = left
            .sync
            .sync_state()
            .locator_hashes
            .iter()
            .copied()
            .map(Hash48::into_inner)
            .collect::<Vec<_>>();

        let _right_guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &right_root);
        let right = Node::load_or_new(NodeConfig::new(Network::Regnet));
        let headers = right.headers_after_locator(
            &locator_hashes,
            [0; 48],
            network_params(Network::Regnet)
                .limits
                .max_headers_per_message,
        );

        assert!(
            !headers.is_empty(),
            "a restarted forked node must request from a locator the remote can anchor"
        );
        assert_eq!(headers.first().map(|header| header.height), Some(1));
    }

    #[test]
    fn restarted_sync_selects_branch_from_fork_point_outside_recent_reload_window() {
        let root = temp_data_dir("deep-reorg-after-restart");
        fs::create_dir_all(&root).expect("data root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let retained_history = POW_AVERAGING_WINDOW_BLOCKS.saturating_add(POW_MEDIAN_WINDOW_BLOCKS);
        let local_height = retained_history.saturating_add(5);
        let remote_height = local_height.saturating_add(1);

        persist_synthetic_chain(Network::Regnet, local_height, 1);

        let mut local = SandboxPeer::new_persistent("local", Network::Regnet);
        assert_eq!(local.node.height(), local_height);
        assert!(
            !local
                .node
                .blocks()
                .iter()
                .any(|block| block.header.height == 0),
            "reload keeps only the recent tail, so sync must consult persisted history"
        );

        let mut remote_branch = Vec::new();
        let mut previous_hash = genesis::genesis_hash(Network::Regnet);
        for height in 1..=remote_height {
            let block = synthetic_coinbase_block(Network::Regnet, height, previous_hash, 2);
            previous_hash = block.header.block_hash();
            local.sync.side_branches.insert("remote", block.clone());
            remote_branch.push(block);
        }
        let remote_tip = remote_branch
            .last()
            .expect("remote branch")
            .header
            .block_hash();

        let best = local
            .sync
            .best_buffered_branch(&local.node)
            .expect("preferred remote branch");
        assert_eq!(best.len(), remote_height as usize);
        assert_eq!(
            best.last().map(|block| block.header.block_hash()),
            Some(remote_tip)
        );
        assert!(local.node.branch_is_preferred_over_current(&best));
    }

    #[test]
    fn archived_side_branch_headers_replay_known_blocks_and_finish_reorg() {
        let root = temp_data_dir("archived-side-branch-reorg");
        fs::create_dir_all(&root).expect("data root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let miner = Miner::new(1);

        let mut archived_branch_node = Node::new(NodeConfig::new(Network::Regnet));
        let archived_1 = mine_with_timestamp_offset(&mut archived_branch_node, &miner, 10);
        let archived_2 = mine_with_timestamp_offset(&mut archived_branch_node, &miner, 20);

        let mut local = SandboxPeer::new_persistent("local", Network::Regnet);
        local
            .node
            .connect_block(&archived_1)
            .expect("archive branch 1");
        local
            .node
            .connect_block(&archived_2)
            .expect("archive branch 2");

        let mut local_fork_node = Node::new(NodeConfig::new(Network::Regnet));
        let local_fork = (0..3)
            .map(|index| mine_with_timestamp_offset(&mut local_fork_node, &miner, 1_000 + index))
            .collect::<Vec<_>>();
        local
            .node
            .consider_branch(&local_fork)
            .expect("switch to local fork");
        local.sync.prime(&local.node);
        assert_eq!(local.node.tip_hash(), local_fork[2].header.block_hash());
        assert!(local.node.contains_block(&archived_1.header.block_hash()));
        assert!(!local
            .node
            .is_canonical_block(&archived_1.header.block_hash()));
        assert!(local.node.contains_block(&archived_2.header.block_hash()));
        assert!(!local
            .node
            .is_canonical_block(&archived_2.header.block_hash()));

        let remote_extension = (0..3)
            .map(|index| {
                mine_with_timestamp_offset(&mut archived_branch_node, &miner, 2_000 + index)
            })
            .collect::<Vec<_>>();
        let remote_tip = remote_extension
            .last()
            .expect("remote extension")
            .header
            .block_hash();
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        remote.node = archived_branch_node;
        remote.sync.prime(&remote.node);

        let _ = connect(&mut local, &mut remote);

        assert_eq!(local.node.height(), remote.node.height());
        assert_eq!(local.node.tip_hash(), remote_tip);
        assert_eq!(local.node.tip_hash(), remote.node.tip_hash());
        assert!(local.sync.side_branches.is_empty());
    }

    #[test]
    fn buffered_fork_choice_does_not_read_archived_bodies() {
        let root = temp_data_dir("fork-choice-metadata");
        fs::create_dir_all(&root).expect("data root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let height = POW_AVERAGING_WINDOW_BLOCKS + POW_MEDIAN_WINDOW_BLOCKS + 20;
        persist_synthetic_chain(Network::Regnet, height, 7);
        let mut local = SandboxPeer::new_persistent("local", Network::Regnet);
        let fork_height = 1;
        let mut parent = local.node.block_hash_by_height(fork_height).expect("fork");
        let mut branch = Vec::new();
        for next_height in fork_height + 1..=height + 1 {
            let block = synthetic_coinbase_block(Network::Regnet, next_height, parent, 9);
            parent = block.header.block_hash();
            branch.push(Arc::new(block));
        }
        let canonical = (0..=height)
            .map(|height| local.node.block_by_height(height).expect("canonical body"))
            .collect::<Vec<_>>();
        for fork in [0, fork_height, height / 2, height] {
            assert_eq!(
                local.node.canonical_suffix_work(fork),
                Some(pow::accumulated_chain_work(&canonical[fork as usize + 1..])),
            );
        }
        let expected = pow::accumulated_chain_work(&canonical[fork_height as usize + 1..]);
        assert!(shared_branch_work(&branch) > expected);
        // Keep metadata available but make the raw archive unavailable. Fork
        // comparison and readiness polling must never open historical bodies.
        let archive = root.join("regnet/blocks");
        fs::rename(&archive, root.join("regnet/blocks-held")).expect("hold archive");
        // A missing file can be reconstructed from the transaction index.
        // A directory in its place forces a body read to fail on all platforms.
        fs::create_dir_all(archive.join("blk00000.dat")).expect("make body unreadable");
        assert!(local.node.block_by_height(fork_height + 1).is_none());
        assert!(shared_branch_is_preferred_over_current(
            &local.node,
            &branch
        ));
        assert!(local.node.branch_is_preferred_over_current(
            &branch
                .iter()
                .map(|block| block.as_ref().clone())
                .collect::<Vec<_>>(),
        ));
        for block in &branch {
            local
                .sync
                .side_branches
                .insert("remote", block.as_ref().clone());
        }
        let diagnostics = local.sync.fast_download_diagnostics(&local.node);
        assert_eq!(diagnostics.pending_validation_blocks, branch.len());
        assert!(!diagnostics.safe_to_mine);
        assert!(!diagnostics.safe_to_serve);
        branch.pop();
        assert!(!shared_branch_is_preferred_over_current(
            &local.node,
            &branch
        ));
        branch.pop();
        assert!(!shared_branch_is_preferred_over_current(
            &local.node,
            &branch
        ));
        assert!(local.node.canonical_suffix_work(height + 1).is_none());
        let mut hard = synthetic_coinbase_block(
            Network::Regnet,
            fork_height + 1,
            local.node.block_hash_by_height(fork_height).expect("fork"),
            11,
        );
        hard.header.difficulty_target_or_bits = pow::DIFFICULTY_PROFILE.max_difficulty_target;
        assert!(shared_branch_is_preferred_over_current(
            &local.node,
            &[Arc::new(hard)]
        ));
    }

    #[test]
    fn buffered_fork_comparison_matches_body_reference_under_repeated_polling() {
        let root = temp_data_dir("fork-choice-polling");
        fs::create_dir_all(&root).expect("data root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let height = 512;
        persist_synthetic_chain(Network::Regnet, height, 7);
        let local = SandboxPeer::new_persistent("local", Network::Regnet);
        let fork = 1;
        let candidate = vec![Arc::new(synthetic_coinbase_block(
            Network::Regnet,
            fork + 1,
            local.node.block_hash_by_height(fork).expect("fork"),
            9,
        ))];
        let polls = 64;
        let body_started = Instant::now();
        for _ in 0..polls {
            let mut body_work = num_bigint::BigUint::default();
            for height in fork + 1..=height {
                let block = local.node.block_by_height(height).expect("reference body");
                body_work += pow::block_proof(&block.header.difficulty_target_or_bits);
            }
            assert_eq!(
                local.node.canonical_suffix_work(fork),
                Some(body_work.clone())
            );
            assert!(shared_branch_work(&candidate) < body_work);
        }
        let body_elapsed = body_started.elapsed();
        let metadata_started = Instant::now();
        for _ in 0..polls {
            assert!(!shared_branch_is_preferred_over_current(
                &local.node,
                &candidate
            ));
        }
        eprintln!(
            "fork polling polls={polls} height={height} body_reference_us={} metadata_us={}",
            body_elapsed.as_micros(),
            metadata_started.elapsed().as_micros(),
        );
    }

    #[test]
    fn branch_fork_choice_uses_work_not_raw_height() {
        let genesis = genesis::genesis_state(Network::Regnet).block;
        let genesis_hash = genesis.header.block_hash();
        let easy_target = pow::DIFFICULTY_PROFILE.min_difficulty_target;
        let hard_target = pow::DIFFICULTY_PROFILE.max_difficulty_target;

        let current_1 = coinbase_block(Network::Regnet, 1, genesis_hash, easy_target, 1_000);
        let current_2 = coinbase_block(
            Network::Regnet,
            2,
            current_1.header.block_hash(),
            easy_target,
            1_075,
        );
        let current_chain = vec![genesis, current_1, current_2];
        let candidate_branch = vec![coinbase_block(
            Network::Regnet,
            1,
            current_chain[0].header.block_hash(),
            hard_target,
            1_000,
        )];

        assert!(NodeSync::branch_is_preferred_over_current(
            &candidate_branch,
            &current_chain
        ));
    }

    #[test]
    fn invalid_network_future_block_does_not_advance_target_or_buffer() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let mut block = mine_reference_blocks(Network::Regnet, 1)
            .pop()
            .expect("reference block");
        block.header.network_id = Network::Testnet;

        let mut outbound = Vec::new();
        let err = peer
            .sync
            .handle_received_block("remote", block, &mut peer.node, &mut outbound)
            .expect_err("wrong-network block rejected");

        assert!(err.to_string().contains("block network mismatch"));
        assert_eq!(peer.node.height(), 0);
        assert_eq!(peer.sync.sync_state().best_height, 0);
        assert!(peer.sync.side_branches.is_empty());
        assert!(outbound.is_empty());
    }

    #[test]
    fn fast_download_diagnostics_keep_downloaded_bodies_untrusted() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let blocks = mine_reference_blocks(Network::Regnet, 2);
        peer.sync
            .relay
            .accept_headers(
                &blocks
                    .iter()
                    .map(|block| block.header.clone())
                    .collect::<Vec<_>>(),
            )
            .expect("validated headers");
        let buffered_tip = blocks[1].clone();
        let buffered_hash = buffered_tip.header.block_hash();

        peer.sync.side_branches.insert("remote", buffered_tip);
        peer.sync.mark_block_state(
            buffered_hash,
            blocks[1].header.height,
            BlockValidationState::TempStoredUntrusted,
        );

        let diagnostics = peer.sync.fast_download_diagnostics(&peer.node);

        assert_eq!(diagnostics.best_header_height, 2);
        assert_eq!(diagnostics.best_connected_height, 0);
        assert_eq!(diagnostics.best_downloaded_body_height, 2);
        assert_eq!(diagnostics.pending_validation_blocks, 1);
        assert_eq!(diagnostics.untrusted_downloaded_blocks, 1);
        assert_eq!(diagnostics.validation_lag_blocks, 2);
        assert_eq!(diagnostics.chain_validation_status, "body_download_ahead");
        assert_eq!(diagnostics.sync_mode, "checkpoint_anchored_downloading");
        assert!(!diagnostics.safe_to_mine);
        assert!(!diagnostics.safe_to_serve);
        assert_eq!(
            peer.sync
                .block_validation_states
                .get(&buffered_hash)
                .map(BlockValidationState::as_str),
            Some("TEMP_STORED_UNTRUSTED")
        );
    }

    #[test]
    fn same_height_equal_work_fork_tip_does_not_force_resync() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(1, [0x42; 48], Vec::<UtxoEntry>::new())
            .expect("seed local chainstate");
        peer.sync.prime(&peer.node);
        let local_height = peer.node.height();
        let preferred_remote_tip = Hash48::from([0; 48]);
        assert_ne!(Hash48::from(peer.node.tip_hash()), preferred_remote_tip);

        peer.sync
            .relay
            .observe_tip_at(local_height, Some(preferred_remote_tip), None);

        assert!(peer.sync.chain_synced(&peer.node));
        let diagnostics = peer.sync.fast_download_diagnostics(&peer.node);
        assert_eq!(diagnostics.best_header_height, local_height);
        assert_eq!(diagnostics.chain_validation_status, "synced");
        assert!(diagnostics.safe_to_mine);
        assert!(diagnostics.safe_to_serve);
    }

    #[test]
    fn convergence_window_uses_bounded_propagation_p99() {
        let mut sync = NodeSync::new(Network::Regnet);
        sync.propagation_samples_ms = VecDeque::from([100, 200, 300, 4_000]);

        assert_eq!(sync.propagation_p99_ms(), 4_000);
        assert_eq!(sync.convergence_required_seconds(5, 60), 8);
        assert_eq!(sync.convergence_required_seconds(15, 60), 15);

        sync.propagation_samples_ms = VecDeque::from([60_000]);
        assert_eq!(sync.convergence_required_seconds(5, 60), 60);
    }

    #[test]
    fn same_height_higher_work_fork_tip_still_requires_sync() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        peer.node
            .dev_seed_chainstate(1, [0x42; 48], Vec::<UtxoEntry>::new())
            .expect("seed local chainstate");
        peer.sync.prime(&peer.node);
        let local_height = peer.node.height();
        let preferred_remote_tip = Hash48::from([0; 48]);
        assert_ne!(Hash48::from(peer.node.tip_hash()), preferred_remote_tip);

        peer.sync.relay.observe_tip_at(
            local_height,
            Some(preferred_remote_tip),
            Some(Hash48::from([0xff; 48])),
        );

        assert!(!peer.sync.chain_synced(&peer.node));
        let diagnostics = peer.sync.fast_download_diagnostics(&peer.node);
        assert_eq!(diagnostics.best_header_height, local_height);
        assert_eq!(diagnostics.chain_validation_status, "headers_syncing");
        assert!(!diagnostics.safe_to_mine);
        assert!(!diagnostics.safe_to_serve);
    }

    #[test]
    fn checkpoint_conflicting_header_is_rejected_before_body_download() {
        let _guard = EnvVarGuard::set("ATHO_PRUNETEST_MAX_REORG_DEPTH", "1");
        let mut node = Node::new(NodeConfig::new(Network::Prunetest));
        let miner = Miner::new(1);
        let finalized_block = node
            .mine_and_connect_candidate_block(&miner)
            .expect("mine finalized boundary block");
        node.mine_and_connect_candidate_block(&miner)
            .expect("bury finalized boundary");
        let checkpoint = node
            .finalized_checkpoint()
            .expect("checkpoint lookup")
            .expect("checkpoint present");
        assert_eq!(checkpoint.height, 1);
        assert_eq!(checkpoint.block_hash, finalized_block.header.block_hash());

        let mut sync = NodeSync::new(Network::Prunetest);
        sync.prime(&node);
        sync.downloader.note_peer_ready("conflict");
        let conflicting_hash = [0x42; 48];
        assert_ne!(conflicting_hash, checkpoint.block_hash);
        sync.note_pending_header_block("conflict", checkpoint.height, conflicting_hash);

        sync.stage_header_blocks_near_tip(&node);

        assert_eq!(sync.downloader.stats().pending_blocks, 0);
        assert_eq!(
            sync.block_validation_states.get(&conflicting_hash),
            Some(&BlockValidationState::Invalid)
        );
        assert!(
            sync.connections().ban_score("conflict") >= 40,
            "checkpoint-conflicting peer should be penalized before body download"
        );
    }

    #[test]
    fn higher_valid_network_branch_rebuilds_over_local_fork() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let miner = Miner::new(1);
        mine_with_timestamp_offset(&mut peer.node, &miner, 0);
        mine_with_timestamp_offset(&mut peer.node, &miner, 1);
        peer.sync.prime(&peer.node);

        let mut reference = Node::new(NodeConfig::new(Network::Regnet));
        let remote_blocks = (0..4)
            .map(|index| mine_with_timestamp_offset(&mut reference, &miner, 100 + index))
            .collect::<Vec<_>>();
        assert_ne!(peer.node.tip_hash(), remote_blocks[1].header.block_hash());

        let mut outbound = Vec::new();
        for block in &remote_blocks {
            peer.sync
                .handle_received_block("remote", block.clone(), &mut peer.node, &mut outbound)
                .expect("valid network branch block");
        }

        assert_eq!(peer.node.height(), 4);
        assert_eq!(
            peer.node.tip_hash(),
            remote_blocks
                .last()
                .expect("remote tip")
                .header
                .block_hash()
        );
        assert_eq!(peer.sync.sync_state().best_height, 4);
        assert!(peer.sync.side_branches.is_empty());
    }

    #[test]
    fn recoverable_below_tip_height_mismatch_does_not_request_old_parent() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let arbitrary_tip = [9; 48];
        peer.node
            .dev_seed_chainstate(5, arbitrary_tip, Vec::<UtxoEntry>::new())
            .expect("seed chainstate");

        let block = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            3,
            arbitrary_tip,
            pow::initial_target_for_network(Network::Regnet),
            1_000,
        ));

        let mut outbound = Vec::new();
        peer.sync.downloader.note_peer_ready("peer");
        peer.sync
            .handle_received_block("peer", block, &mut peer.node, &mut outbound)
            .expect("recoverable branch mismatch");

        assert!(outbound_getdata_hashes(&outbound).is_empty());
        assert_eq!(peer.sync.side_branches.len(), 1);
        assert_eq!(peer.sync.pending_tip_validation_blocks(&peer.node), 0);
        assert!(!peer.sync.buffered_parent_bridge_active(&peer.node));
    }

    /// FABLE-031: local storage failures must not be classified like invalid blocks.
    #[test]
    fn local_storage_faults_are_not_treated_as_invalid_blocks() {
        assert!(is_local_storage_fault(&NodeError::Storage(
            StorageError::Io(std::io::Error::other("disk full"))
        )));
        assert!(is_local_storage_fault(&NodeError::Storage(
            StorageError::CorruptData
        )));
        assert!(is_local_storage_fault(&NodeError::Storage(
            StorageError::PathUnavailable
        )));
        assert!(!is_local_storage_fault(&NodeError::Validation(
            ValidationError::ProofOfWorkInvalid
        )));
        assert!(!is_local_storage_fault(&NodeError::Storage(
            StorageError::Validation(ValidationError::ProofOfWorkInvalid)
        )));
        assert!(!is_local_storage_fault(&NodeError::Storage(
            StorageError::MissingUtxo
        )));
    }

    /// FABLE-002: a single invalid block appended to an honest, heavier side
    /// branch must not cause the honest ancestors to be blacklisted.
    #[test]
    fn invalid_tip_does_not_poison_valid_heavier_side_branch() {
        let mut victim = SandboxPeer::new("victim", Network::Regnet);
        let mut honest = SandboxPeer::new("honest", Network::Regnet);
        let miner = Miner::new(1);

        mine_with_timestamp_offset(&mut victim.node, &miner, 75);
        mine_with_timestamp_offset(&mut victim.node, &miner, 75);
        victim.sync.prime(&victim.node);
        victim.sync.downloader.note_peer_ready("attacker");

        mine_with_timestamp_offset(&mut honest.node, &miner, 1);
        mine_with_timestamp_offset(&mut honest.node, &miner, 1);
        mine_with_timestamp_offset(&mut honest.node, &miner, 1);
        let honest_blocks = honest.node.blocks()[1..].to_vec();
        assert!(atho_core::consensus::pow::branch_is_preferred(
            &honest_blocks,
            &victim.node.blocks()[1..]
        ));
        let honest_tip = honest.node.tip_hash();

        // Cheap invalid child: passes the received-block envelope (PoW against
        // its own in-bounds target, commitments, coinbase shape) but fails
        // contextual validation because its timestamp is below median time past.
        let invalid_child = miner.solve_block(coinbase_block(
            Network::Regnet,
            honest.node.height() + 1,
            honest_tip,
            pow::target_for_height(Network::Regnet, honest.node.height() + 1),
            1,
        ));
        let invalid_hash = invalid_child.header.block_hash();

        // Deliver child first, then the honest blocks newest-to-oldest so the
        // branch completes with the invalid block as its tip.
        let mut outbound = Vec::new();
        let _ = victim.sync.handle_received_block(
            "attacker",
            invalid_child,
            &mut victim.node,
            &mut outbound,
        );
        for block in honest_blocks.iter().rev() {
            let _ = victim.sync.handle_received_block(
                "attacker",
                block.clone(),
                &mut victim.node,
                &mut outbound,
            );
        }

        assert_eq!(
            victim.sync.block_validation_states.get(&invalid_hash),
            Some(&BlockValidationState::Invalid),
            "the invalid child itself must be rejected"
        );
        for block in &honest_blocks {
            assert_ne!(
                victim
                    .sync
                    .block_validation_states
                    .get(&block.header.block_hash()),
                Some(&BlockValidationState::Invalid),
                "honest ancestor at height {} was blacklisted",
                block.header.height
            );
        }
        assert_eq!(
            victim.node.tip_hash(),
            honest_tip,
            "victim must follow the heavier valid branch"
        );
    }

    /// CVE-2012-2459 shape: duplicating the last transaction keeps the merkle
    /// root and therefore the block hash. A peer that races the mutated twin
    /// ahead of the real block must not get that hash blacklisted.
    #[test]
    fn mutated_merkle_twin_does_not_blacklist_the_real_block() {
        let mut victim = SandboxPeer::new("victim", Network::Regnet);
        let mut honest = SandboxPeer::new("honest", Network::Regnet);
        let miner = Miner::new(1);
        let lock = test_lock();
        let coins = [[0x51; 48], [0x52; 48]];
        for peer in [&mut victim, &mut honest] {
            let utxos = coins
                .iter()
                .map(|txid| {
                    UtxoEntry::new(Network::Regnet, *txid, 0, 50_000, lock.clone(), 0, false)
                })
                .collect::<Vec<_>>();
            let (height, tip) = (peer.node.height(), peer.node.tip_hash());
            peer.node
                .dev_seed_chainstate(height, tip, utxos)
                .expect("seed coins");
            peer.sync.prime(&peer.node);
        }
        victim.sync.downloader.note_peer_ready("attacker");
        victim.sync.downloader.note_peer_ready("honest");

        for txid in coins {
            let spend = |value: u64| {
                sign_transaction(Transaction {
                    version: 1,
                    inputs: vec![TxInput {
                        previous_txid: txid,
                        output_index: 0,
                        unlocking_script: lock.clone(),
                    }],
                    outputs: vec![TxOutput {
                        value_atoms: value,
                        locking_script: atho_core::address::falcon_locking_script(
                            &[0x53; ADDRESS_DIGEST_BYTES],
                        )
                        .to_vec(),
                    }],
                    lock_time: 0,
                    witness: vec![],
                })
            };
            let fee = minimum_required_fee_atoms(Network::Regnet, &spend(50_000));
            honest
                .node
                .submit_transaction(MempoolEntry::new(spend(50_000 - fee), fee))
                .expect("honest mempool accepts spend");
        }
        let real = mine_with_timestamp_offset(&mut honest.node, &miner, 1);
        assert_eq!(real.transactions.len(), 3, "coinbase plus two spends");
        let mut twin = real.clone();
        twin.transactions.push(real.transactions[2].clone());
        assert_eq!(
            merkle_root(&twin.transactions),
            real.header.merkle_root,
            "duplication aliases the merkle root"
        );
        let hash = real.header.block_hash();
        assert_eq!(twin.header.block_hash(), hash);

        let mut outbound = Vec::new();
        let _ =
            victim
                .sync
                .handle_received_block("attacker", twin, &mut victim.node, &mut outbound);
        assert_ne!(victim.node.tip_hash(), hash, "the twin must not connect");
        let _ = victim
            .sync
            .handle_received_block("honest", real, &mut victim.node, &mut outbound);
        assert_eq!(
            victim.node.tip_hash(),
            hash,
            "the real block was rejected after its mutated twin"
        );
    }

    #[test]
    fn validation_state_maps_stay_bounded_under_invalid_block_spam() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let spam = MAX_TRACKED_INVALID_BLOCKS + 500;
        for index in 0..spam {
            let mut hash = [0xee; 48];
            hash[..8].copy_from_slice(&(index as u64).to_le_bytes());
            peer.sync
                .mark_block_state(hash, 5, BlockValidationState::Invalid);
        }
        let invalid = peer
            .sync
            .block_validation_states
            .values()
            .filter(|state| **state == BlockValidationState::Invalid)
            .count();
        assert_eq!(invalid, MAX_TRACKED_INVALID_BLOCKS);
        assert_eq!(
            peer.sync.invalid_block_order.len(),
            MAX_TRACKED_INVALID_BLOCKS
        );
        // The newest verdicts are the ones kept.
        let mut newest = [0xee; 48];
        newest[..8].copy_from_slice(&((spam - 1) as u64).to_le_bytes());
        assert_eq!(
            peer.sync.block_validation_states.get(&newest),
            Some(&BlockValidationState::Invalid)
        );

        // Connected states far below the newest connected block are dropped.
        let before = peer.sync.block_validation_states.len();
        let total = RETAINED_CONNECTED_STATE_DEPTH as usize + 2 * CONNECTED_STATE_PRUNE_INTERVAL;
        for height in 1..=total as u64 {
            let mut hash = [0xcc; 48];
            hash[..8].copy_from_slice(&height.to_le_bytes());
            peer.sync
                .mark_block_state(hash, height, BlockValidationState::Connected);
        }
        let connected = peer.sync.block_validation_states.len() - before;
        assert!(
            connected <= RETAINED_CONNECTED_STATE_DEPTH as usize + CONNECTED_STATE_PRUNE_INTERVAL,
            "{connected} connected states retained"
        );
        assert_eq!(
            peer.sync.block_validation_heights.len(),
            peer.sync.block_validation_states.len()
        );
    }

    #[test]
    fn complete_invalid_side_branch_is_evicted_without_disconnect() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let miner = Miner::new(1);
        mine_with_timestamp_offset(&mut peer.node, &miner, 0);
        peer.sync.prime(&peer.node);
        peer.sync.downloader.note_peer_ready("remote");

        let invalid_height_block = miner.solve_block(coinbase_block(
            Network::Regnet,
            peer.node.height() + 2,
            peer.node.tip_hash(),
            pow::target_for_height(Network::Regnet, peer.node.height() + 2),
            1_700_000_444,
        ));
        let invalid_hash = invalid_height_block.header.block_hash();

        let mut outbound = Vec::new();
        peer.sync
            .handle_received_block(
                "remote",
                invalid_height_block,
                &mut peer.node,
                &mut outbound,
            )
            .expect("structural branch error should not disconnect the peer");

        assert!(peer.sync.side_branches.is_empty());
        assert_eq!(
            peer.sync.block_validation_states.get(&invalid_hash),
            Some(&BlockValidationState::Invalid)
        );
    }

    #[test]
    fn terminal_headers_below_advertised_height_do_not_ban_or_lower_sync_target() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        remote
            .node
            .dev_seed_chainstate(10, [10; 48], Vec::<UtxoEntry>::new())
            .expect("advertise stale height");
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);
        assert_eq!(
            local.sync.connections().remote_best_height(&remote.id),
            Some(10)
        );

        let headers = mine_reference_blocks(Network::Regnet, 2)
            .into_iter()
            .map(|block| block.header)
            .collect::<Vec<_>>();
        let mut outbound = Vec::new();
        local
            .sync
            .handle_message(
                &remote.id,
                NetworkMessage::new(Network::Regnet, MessagePayload::Headers { headers }),
                &mut local.node,
                &mut outbound,
            )
            .expect("terminal headers response");

        assert_eq!(local.sync.sync_state().best_height, 10);
        assert!(!local.sync.sync_state().headers_synced);
        assert_eq!(
            local.sync.connections().remote_best_height(&remote.id),
            Some(10),
            "a peer that cannot serve its advertised height must not lower the global sync target"
        );
        assert_eq!(
            local.sync.connections().ban_score(&remote.id),
            0,
            "an unavailable advertised height is quarantined as a sync source, not treated as proof of malicious behavior"
        );
        for _ in 0..8 {
            assert!(local
                .sync
                .mark_peer_terminal_below_advertised(&remote.id, 2));
        }
        assert_eq!(local.sync.connections().ban_score(&remote.id), 0);
        let summary = local.sync.peer_sync_inconsistency_summary();
        assert!(summary.unresolved_advertised_height);
        assert_eq!(summary.best_advertised_peer_height, 10);
        assert_eq!(summary.best_serviceable_peer_height, 2);
        assert_eq!(summary.inconsistent_peer_count, 1);
        assert_eq!(
            summary.sync_warning.as_deref(),
            Some("peer_advertised_unserved_height")
        );
        assert!(outbound.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));
        let diagnostics = local.sync.fast_download_diagnostics(&local.node);
        assert_eq!(
            diagnostics.chain_validation_status,
            "peer_advertised_unserved_height"
        );
        assert!(!diagnostics.safe_to_serve);
    }

    #[test]
    fn stale_unreachable_sync_target_decays_to_live_peer_height() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        let miner = Miner::new(1);
        remote
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("remote block 1");
        remote
            .node
            .mine_and_connect_candidate_block(&miner)
            .expect("remote block 2");
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);

        local.sync.relay.reset_sync_target_at(
            local.node.height(),
            Some(Hash48::from(local.node.tip_hash())),
            Some(10),
        );
        local.sync.relay.mark_headers_unsynced();
        local.sync.last_block_progress_unix = now_unix().saturating_sub(3_600);
        local.sync.last_block_body_received_unix = 0;
        local.sync.header_requests_started.clear();

        let events = local
            .sync
            .maintain_peer_sync(&remote.id, &mut local.node)
            .expect("maintenance");

        assert_eq!(local.sync.sync_state().best_height, remote.node.height());
        assert!(!local.sync.sync_state().headers_synced);
        assert!(events.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                peer,
                message: NetworkMessage {
                    payload: MessagePayload::GetHeaders(_),
                    ..
                },
            } if peer == &remote.id
        )));
    }

    #[test]
    fn terminal_headers_lower_stale_target_without_waiting_for_watchdog() {
        let mut local = SandboxPeer::new("local", Network::Testnet);
        let mut remote = SandboxPeer::new("remote", Network::Testnet);
        let remote_header = solved_testnet_header(1, local.node.tip_hash());
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);

        local.sync.relay.reset_sync_target_at(
            local.node.height(),
            Some(Hash48::from(local.node.tip_hash())),
            Some(10),
        );
        local.sync.relay.mark_headers_unsynced();
        let stale_hash = [9; 48];
        local
            .sync
            .note_pending_header_block(&remote.id, 9, stale_hash);
        local.sync.downloader.note_headers(&remote.id, [stale_hash]);
        let stale_assignment = local
            .sync
            .downloader
            .assignment_for_peer(&remote.id, 1, 1)
            .expect("stale assignment");
        assert_eq!(stale_assignment.inventory[0].hash.into_inner(), stale_hash);
        assert!(local.sync.downloader.is_inflight(stale_hash));

        let mut outbound = Vec::new();
        local
            .sync
            .handle_message(
                &remote.id,
                NetworkMessage::new(
                    Network::Testnet,
                    MessagePayload::Headers {
                        headers: vec![remote_header],
                    },
                ),
                &mut local.node,
                &mut outbound,
            )
            .expect("terminal headers response");

        assert_eq!(local.sync.sync_state().best_height, 1);
        assert!(local.sync.sync_state().headers_synced);
        assert_eq!(
            local.sync.connections().remote_best_height(&remote.id),
            Some(1)
        );
        assert!(!local.sync.downloader.is_inflight(stale_hash));
        assert!(!local
            .sync
            .block_validation_heights
            .contains_key(&stale_hash));
        assert!(!local.sync.pending_header_blocks.contains_key(&9));
        assert_eq!(outbound_getdata_hashes(&outbound).len(), 1);
    }

    #[test]
    fn empty_headers_while_idle_lowers_stale_target_instead_of_looping() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        local.sync.prime(&local.node);
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);

        local.sync.relay.reset_sync_target_at(
            local.node.height(),
            Some(Hash48::from(local.node.tip_hash())),
            Some(10),
        );
        local.sync.relay.mark_headers_unsynced();

        let mut outbound = Vec::new();
        local
            .sync
            .handle_message(
                &remote.id,
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Headers {
                        headers: Vec::new(),
                    },
                ),
                &mut local.node,
                &mut outbound,
            )
            .expect("empty headers response");

        assert_eq!(local.sync.sync_state().best_height, local.node.height());
        assert!(local.sync.sync_state().headers_synced);
        assert!(outbound.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));
    }

    #[test]
    fn empty_headers_during_body_sync_do_not_quarantine_a_serving_peer() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        remote
            .node
            .dev_seed_chainstate(10, [10; 48], Vec::<UtxoEntry>::new())
            .expect("advertised remote height");
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);

        let pending_hash = synthetic_header_hash(1, 0x83);
        local
            .sync
            .note_pending_header_block(&remote.id, 1, pending_hash);
        local
            .sync
            .downloader
            .note_headers(&remote.id, [pending_hash]);
        let assignment = local
            .sync
            .downloader
            .assignment_for_peer(&remote.id, 1, 1)
            .expect("pending body assignment");
        assert_eq!(assignment.inventory[0].hash.into_inner(), pending_hash);
        local.sync.relay.mark_headers_synced();

        let mut outbound = Vec::new();
        local
            .sync
            .handle_message(
                &remote.id,
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Headers {
                        headers: Vec::new(),
                    },
                ),
                &mut local.node,
                &mut outbound,
            )
            .expect("empty response at known header tip");

        assert_eq!(local.sync.sync_state().best_height, 10);
        assert!(local.sync.sync_state().headers_synced);
        assert!(local.sync.downloader.is_inflight(pending_hash));
        assert!(!local.sync.peer_has_unserved_advertised_height(&remote.id));
        assert_eq!(local.sync.connections().ban_score(&remote.id), 0);
        assert!(outbound.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));
    }

    #[test]
    fn local_body_progress_preserves_a_completed_header_sync() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        local.sync.prime(&local.node);
        local.sync.relay.reset_sync_target_at(
            local.node.height(),
            Some(Hash48::from(local.node.tip_hash())),
            Some(10),
        );
        local.sync.relay.mark_headers_synced();

        local.sync.refresh_sync_target_from_live_peers(&local.node);

        assert_eq!(local.sync.sync_state().best_height, 10);
        assert!(local.sync.sync_state().headers_synced);
    }

    #[test]
    fn empty_headers_at_target_clear_stale_peer_tip_without_re_requesting() {
        let mut local = SandboxPeer::new("local", Network::Regnet);
        let mut remote = SandboxPeer::new("remote", Network::Regnet);
        local
            .node
            .dev_seed_chainstate(526, [0x52; 48], Vec::<UtxoEntry>::new())
            .expect("seed local synced tip");
        local.sync.prime(&local.node);
        remote.sync.prime(&remote.node);
        let _ = connect_handshake_only(&mut local, &mut remote);

        let stale_peer_tip = Hash48::from([0x24; 48]);
        local
            .sync
            .connections
            .replace_peer_tip(&remote.id, local.node.height(), stale_peer_tip);
        local.sync.relay.reset_sync_target_at(
            local.node.height(),
            Some(Hash48::from(local.node.tip_hash())),
            Some(local.node.height()),
        );
        local.sync.relay.mark_headers_synced();

        let mut outbound = Vec::new();
        local
            .sync
            .handle_message(
                &remote.id,
                NetworkMessage::new(
                    Network::Regnet,
                    MessagePayload::Headers {
                        headers: Vec::new(),
                    },
                ),
                &mut local.node,
                &mut outbound,
            )
            .expect("empty terminal headers");

        assert!(local.sync.sync_state().headers_synced);
        assert_eq!(local.sync.sync_state().best_height, local.node.height());
        assert_eq!(
            local.sync.connections().remote_tip_hash(&remote.id),
            Some(Hash48::from(local.node.tip_hash()))
        );
        assert!(outbound.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));

        let maintenance = local
            .sync
            .maintain_peer_sync(&remote.id, &mut local.node)
            .expect("maintenance after terminal empty headers");
        assert!(maintenance.iter().all(|event| {
            !matches!(
                event,
                ConnectionEvent::Send {
                    message: NetworkMessage {
                        payload: MessagePayload::GetHeaders(_),
                        ..
                    },
                    ..
                }
            )
        }));
    }

    #[test]
    fn side_branch_pool_is_bounded_and_preserves_low_bridge_blocks() {
        let mut sync = NodeSync::new(Network::Regnet);
        for height in 1..=(MAX_SIDE_BRANCH_BLOCKS as u64 + 8) {
            sync.side_branches.insert(
                "peer",
                coinbase_block(
                    Network::Regnet,
                    height,
                    [height as u8; 48],
                    pow::initial_target_for_network(Network::Regnet),
                    1_000 + height,
                ),
            );
        }

        assert_eq!(sync.side_branches.len(), MAX_SIDE_BRANCH_BLOCKS);
        assert!(sync
            .side_branches
            .blocks
            .values()
            .all(|entry| entry.block.header.height <= MAX_SIDE_BRANCH_BLOCKS as u64));
    }

    #[test]
    fn out_of_order_branch_blocks_reconstruct_and_reorg() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let miner = Miner::new(1);
        let mut reference_node = Node::new(NodeConfig::new(Network::Regnet));

        let block_1 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 1"),
        );
        reference_node
            .connect_block(&block_1)
            .expect("connect reference block 1");
        let block_2 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 2"),
        );
        reference_node
            .connect_block(&block_2)
            .expect("connect reference block 2");
        let block_3 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 3"),
        );

        let mut outbound = Vec::new();
        peer.sync.downloader.note_peer_ready("peer");
        // Parent repair is watchdog-delayed. Do not let randomized PoW timing
        // decide whether this test has crossed the repair deadline.
        peer.sync.last_block_progress_unix = now_unix().saturating_sub(
            peer.sync
                .block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        peer.sync
            .handle_received_block("peer", block_3.clone(), &mut peer.node, &mut outbound)
            .expect("buffer tip block");
        assert!(outbound_getdata_hashes(&outbound).contains(&block_2.header.block_hash()));
        outbound.clear();
        peer.sync
            .handle_received_block("peer", block_2.clone(), &mut peer.node, &mut outbound)
            .expect("buffer middle block");
        assert!(outbound_getdata_hashes(&outbound).contains(&block_1.header.block_hash()));
        outbound.clear();
        peer.sync
            .handle_received_block("peer", block_1.clone(), &mut peer.node, &mut outbound)
            .expect("reconstruct buffered branch");

        assert!(outbound.is_empty());
        assert_eq!(peer.node.height(), 3);
        assert_eq!(peer.node.tip_hash(), block_3.header.block_hash());
        assert!(peer.sync.side_branches.is_empty());
    }

    #[test]
    fn orphan_parent_healing_prioritizes_lowest_missing_bridge() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.last_block_progress_unix = now_unix().saturating_sub(
            sync.block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        sync.downloader.note_peer_ready("peer");
        let blocks = mine_reference_blocks(Network::Regnet, 6);

        sync.side_branches.insert("peer", blocks[5].clone());
        sync.side_branches.insert("peer", blocks[3].clone());

        let mut outbound = Vec::new();
        sync.heal_buffered_branch_parents(Some("peer"), &node, &mut outbound);
        let requested = outbound_getdata_hashes(&outbound);

        assert_eq!(requested.len(), 2);
        assert_eq!(requested[0], blocks[2].header.block_hash());
        assert_eq!(requested[1], blocks[4].header.block_hash());
    }

    #[test]
    fn orphan_parent_repair_ignores_stale_backward_gap_without_panicking() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        node.dev_seed_chainstate(3, synthetic_header_hash(3, 0xA3), Vec::<UtxoEntry>::new())
            .expect("seed local height");
        assert_eq!(node.height(), 3);

        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.last_block_progress_unix = now_unix().saturating_sub(
            sync.block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        sync.downloader.note_peer_ready("peer");

        let missing_parent_hash = synthetic_header_hash(1, 0xB9);
        let stale_side_child = coinbase_block(
            Network::Regnet,
            2,
            missing_parent_hash,
            pow::target_for_height(Network::Regnet, 2),
            1_700_000_222,
        );
        sync.side_branches.insert("peer", stale_side_child);

        let mut outbound = Vec::new();
        sync.heal_buffered_branch_parents(Some("peer"), &node, &mut outbound);

        assert!(outbound_getdata_hashes(&outbound).is_empty());
        assert_eq!(sync.pending_tip_validation_blocks(&node), 0);
        assert!(!sync.buffered_parent_bridge_active(&node));
    }

    #[test]
    fn invalid_side_branch_prunes_buffered_descendants() {
        let genesis_hash = genesis::genesis_state(Network::Regnet)
            .block
            .header
            .block_hash();
        let block_1 = synthetic_coinbase_block(Network::Regnet, 1, genesis_hash, 0xD1);
        let block_2 =
            synthetic_coinbase_block(Network::Regnet, 2, block_1.header.block_hash(), 0xD2);
        let block_3 =
            synthetic_coinbase_block(Network::Regnet, 3, block_2.header.block_hash(), 0xD3);
        let blocks = vec![block_1, block_2, block_3];
        let mut sync = NodeSync::new(Network::Regnet);
        let node = Node::new(NodeConfig::new(Network::Regnet));
        sync.prime(&node);

        for block in &blocks {
            sync.side_branches.insert("peer", block.clone());
        }

        let invalid_root = blocks[0].header.block_hash();
        let removed = sync.mark_invalid_block_family(invalid_root, blocks[0].header.height);

        assert_eq!(removed, 3);
        assert!(sync.side_branches.is_empty());
        for block in &blocks {
            assert_eq!(
                sync.block_validation_states.get(&block.header.block_hash()),
                Some(&BlockValidationState::Invalid)
            );
        }
    }

    #[test]
    fn orphan_parent_healing_duplicates_stalled_parent_to_alternate_peer() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.downloader.note_peer_ready("slow");
        sync.downloader.note_peer_ready("fast");
        let blocks = mine_reference_blocks(Network::Regnet, 2);
        let parent_hash = blocks[0].header.block_hash();
        sync.mark_block_state(parent_hash, 1, BlockValidationState::HeaderValidated);

        sync.downloader.note_headers("slow", [parent_hash]);
        let mut outbound = Vec::new();
        sync.push_block_download_work_for_peer("slow", &node, &mut outbound);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![String::from("slow")]
        );
        assert_eq!(outbound_getdata_hashes(&outbound), vec![parent_hash]);
        assert_eq!(sync.downloader.peer_inflight_len("slow"), 1);

        let child_hash = blocks[1].header.block_hash();
        sync.downloader.note_headers("fast", [child_hash]);
        sync.push_block_download_work_for_peer("fast", &node, &mut outbound);
        outbound.clear();
        sync.last_block_progress_unix = now_unix().saturating_sub(3);
        sync.handle_received_block("fast", blocks[1].clone(), &mut node, &mut outbound)
            .expect("buffer child and retry missing parent");

        assert_eq!(node.height(), 0);
        assert_eq!(sync.downloader.peer_inflight_len("slow"), 1);
        assert!(!sync.side_branches.is_empty());
        assert_eq!(
            sync.missing_buffered_parent_hashes(&node),
            vec![parent_hash]
        );
        assert_eq!(sync.download_hash_height(parent_hash), Some(1));
        assert_eq!(sync.downloader.inflight_peer(parent_hash), Some("slow"));
        assert!(sync.buffered_parent_bridge_active(&node));
        assert!(outbound_getdata_hashes(&outbound).is_empty());
        sync.downloader
            .backdate_inflight_for_peer("slow", Duration::from_secs(11));
        sync.push_block_download_work_for_peer("fast", &node, &mut outbound);
        assert_eq!(
            outbound_getdata_peers(&outbound),
            vec![String::from("fast")]
        );
        assert_eq!(outbound_getdata_hashes(&outbound), vec![parent_hash]);
        assert_eq!(sync.downloader.inflight_peer(parent_hash), Some("slow"));
        outbound.clear();
        sync.push_block_download_work_for_peer("fast", &node, &mut outbound);
        sync.push_block_download_work_for_peer("slow", &node, &mut outbound);
        assert!(
            outbound_getdata_hashes(&outbound).is_empty(),
            "a hedge must not repeat or transfer ownership on the next pass"
        );

        sync.last_block_progress_unix = now_unix().saturating_sub(46);
        assert!(!sync.maybe_reconnect_stalled_bridge_peer("fast", &node, &mut outbound));
        sync.downloader
            .backdate_inflight_for_peer("slow", Duration::from_secs(31));
        assert!(sync.maybe_reconnect_stalled_bridge_peer("slow", &node, &mut outbound));
        assert!(outbound.iter().any(|event| matches!(
            event,
            ConnectionEvent::Disconnect { peer, reason }
                if peer == "slow" && reason.contains("without peer ban")
        )));
        assert!(!sync.maybe_reconnect_stalled_bridge_peer("slow", &node, &mut outbound));
        sync.downloader.note_peer_disconnected("fast");
        sync.last_bridge_gap_reconnect_unix = 0;
        assert!(
            !sync.maybe_reconnect_stalled_bridge_peer("slow", &node, &mut outbound),
            "a sole historical source gets a longer response window"
        );
        sync.last_block_progress_unix = now_unix().saturating_sub(61);
        sync.downloader
            .backdate_inflight_for_peer("slow", Duration::from_secs(61));
        assert!(sync.maybe_reconnect_stalled_bridge_peer("slow", &node, &mut outbound));
    }

    #[test]
    fn buffered_parent_gap_throttles_future_download_window() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.last_block_progress_unix = now_unix().saturating_sub(
            sync.block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        sync.downloader.note_peer_ready("peer");
        let blocks = mine_reference_blocks(Network::Regnet, 6);
        sync.side_branches.insert("peer", blocks[5].clone());

        let fast_lookahead = sync.block_download_stage_lookahead(&node);
        assert!(fast_lookahead > BRIDGE_PARENT_STAGE_LOOKAHEAD);
        let bridge_hashes = blocks
            .iter()
            .take(5)
            .map(|block| block.header.block_hash())
            .collect::<Vec<_>>();
        for block in blocks.iter().take(5) {
            sync.note_pending_header_block("peer", block.header.height, block.header.block_hash());
        }
        let future_hashes = (7..=fast_lookahead + 8)
            .map(|height| synthetic_header_hash(height, 0xB7))
            .collect::<Vec<_>>();
        for (height, hash) in (7..=fast_lookahead + 8).zip(future_hashes.iter().copied()) {
            sync.note_pending_header_block("peer", height, hash);
        }

        let mut outbound = Vec::new();
        sync.heal_buffered_branch_parents(Some("peer"), &node, &mut outbound);

        let requested = outbound_getdata_hashes(&outbound);
        assert_eq!(requested, bridge_hashes);
        assert_eq!(
            sync.pending_header_blocks.keys().next().copied(),
            Some(1),
            "bridge repair queues the parent gap directly without staging unrelated future headers"
        );

        outbound.clear();
        sync.push_block_download_work_for_peer("peer", &node, &mut outbound);
        assert!(
            outbound_getdata_hashes(&outbound).is_empty(),
            "an in-flight bridge parent must block future body requests until the gap is healed"
        );
        assert_eq!(sync.pending_header_blocks.keys().next().copied(), Some(1));
    }

    #[test]
    fn buffered_parent_repair_reopens_completed_missing_parent() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.downloader.note_peer_ready("peer");

        let parent_hash = synthetic_header_hash(1, 0xCA);
        let child = Miner::new(1).solve_block(coinbase_block(
            Network::Regnet,
            2,
            parent_hash,
            pow::target_for_height(Network::Regnet, 2),
            1_700_000_150,
        ));
        sync.side_branches.insert("peer", child);
        sync.mark_block_state(parent_hash, 1, BlockValidationState::HeaderValidated);
        sync.downloader.note_block_received(parent_hash);
        sync.last_block_progress_unix = now_unix().saturating_sub(
            sync.block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );

        let mut outbound = Vec::new();
        sync.heal_buffered_branch_parents(Some("peer"), &node, &mut outbound);

        assert_eq!(outbound_getdata_hashes(&outbound), vec![parent_hash]);
        assert!(
            sync.downloader.is_inflight(parent_hash),
            "a missing parent cannot stay suppressed just because an old scheduler entry said it was complete"
        );
    }

    #[test]
    fn buffered_parent_repair_includes_already_staged_gap() {
        let node = Node::new(NodeConfig::new(Network::Regnet));
        let mut sync = NodeSync::new(Network::Regnet);
        sync.prime(&node);
        sync.last_block_progress_unix = now_unix().saturating_sub(
            sync.block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        sync.downloader.note_peer_ready("peer");
        let blocks = mine_reference_blocks(Network::Regnet, 6);

        for block in blocks.iter().take(5) {
            let hash = block.header.block_hash();
            sync.mark_block_state(
                hash,
                block.header.height,
                BlockValidationState::HeaderValidated,
            );
            sync.downloader.note_headers("peer", [hash]);
        }
        sync.side_branches.insert("peer", blocks[5].clone());

        let mut outbound = Vec::new();
        sync.heal_buffered_branch_parents(Some("peer"), &node, &mut outbound);

        let requested = outbound_getdata_hashes(&outbound);
        let expected = blocks
            .iter()
            .take(5)
            .map(|block| block.header.block_hash())
            .collect::<Vec<_>>();
        assert_eq!(requested, expected);
    }

    #[test]
    fn disconnect_preserves_buffered_blocks_for_later_chain_rebuild() {
        let mut left = SandboxPeer::new("left", Network::Regnet);
        let mut right = SandboxPeer::new("right", Network::Regnet);
        let blocks = mine_reference_blocks(Network::Regnet, 3);
        for block in &blocks {
            right
                .node
                .connect_block(block)
                .expect("connect remote reference chain");
        }
        right.sync.prime(&right.node);
        let _ = connect_handshake_only(&mut left, &mut right);

        let mut outbound = Vec::new();
        left.sync
            .handle_received_block(&right.id, blocks[2].clone(), &mut left.node, &mut outbound)
            .expect("buffer future tip");
        assert_eq!(left.sync.side_branches.len(), 1);
        // Parent repair is deliberately watchdog-delayed for an unsolicited
        // future body; this test is about retaining that body across a socket
        // lifecycle, not the maintenance timer that requests its parent.

        let notice = left
            .sync
            .disconnect_peer(&right.id, String::from("network hiccup"), &left.node)
            .expect("disconnect connected peer");
        assert!(matches!(
            notice,
            SyncNotice::Disconnected { peer, .. } if peer == right.id
        ));
        assert_eq!(left.sync.side_branches.len(), 1);

        left.sync
            .handle_received_block(&right.id, blocks[1].clone(), &mut left.node, &mut outbound)
            .expect("buffer parent");
        left.sync
            .handle_received_block(&right.id, blocks[0].clone(), &mut left.node, &mut outbound)
            .expect("connect preserved buffered branch");

        assert_eq!(left.node.height(), 3);
        assert_eq!(left.node.tip_hash(), blocks[2].header.block_hash());
        assert!(left.sync.side_branches.is_empty());
    }

    #[test]
    fn cross_peer_side_branch_blocks_reconstruct_over_local_fork() {
        let mut peer = SandboxPeer::new("peer", Network::Regnet);
        let miner = Miner::new(1);
        mine_with_timestamp_offset(&mut peer.node, &miner, 0);
        mine_with_timestamp_offset(&mut peer.node, &miner, 1);
        peer.sync.prime(&peer.node);

        let mut reference_node = Node::new(NodeConfig::new(Network::Regnet));

        let block_1 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 1"),
        );
        reference_node
            .connect_block(&block_1)
            .expect("connect reference block 1");
        let block_2 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 2"),
        );
        reference_node
            .connect_block(&block_2)
            .expect("connect reference block 2");
        let block_3 = miner.solve_block(
            reference_node
                .build_candidate_block()
                .expect("candidate block 3"),
        );

        let mut outbound = Vec::new();
        peer.sync.downloader.note_peer_ready("peer-a");
        peer.sync.downloader.note_peer_ready("peer-b");
        peer.sync.downloader.note_peer_ready("peer-c");
        peer.sync.last_block_progress_unix = now_unix().saturating_sub(
            peer.sync
                .block_request_retry_timeout()
                .as_secs()
                .saturating_add(1),
        );
        peer.sync
            .handle_received_block("peer-a", block_3.clone(), &mut peer.node, &mut outbound)
            .expect("buffer tip block from peer-a");
        assert!(outbound_getdata_hashes(&outbound).contains(&block_2.header.block_hash()));
        outbound.clear();
        peer.sync
            .handle_received_block("peer-b", block_2.clone(), &mut peer.node, &mut outbound)
            .expect("buffer middle block from peer-b");
        assert!(outbound_getdata_hashes(&outbound).contains(&block_1.header.block_hash()));
        outbound.clear();
        peer.sync
            .handle_received_block("peer-c", block_1.clone(), &mut peer.node, &mut outbound)
            .expect("reconstruct buffered branch across peers");

        assert!(outbound_getdata_hashes(&outbound).is_empty());
        assert_eq!(peer.node.height(), 3);
        assert_eq!(peer.node.tip_hash(), block_3.header.block_hash());
        assert!(peer.sync.side_branches.is_empty());
    }
}

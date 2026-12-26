// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! LMDB-backed Atho storage primitives.
//!
//! This module owns the database environment, named databases, archive records,
//! and the atomic commit paths that keep chainstate and block history aligned.
//!
//! STORAGE: Changes to key names, record serialization, or transaction grouping
//! can invalidate existing databases or create unrecoverable mixed-height state.
use crate::block_files::{BlockFileLocation, BlockFileStore};
use crate::chain_events::{ChainEventHistory, CHAIN_EVENT_HISTORY_FORMAT_VERSION};
use crate::compact_filter::build_basic_filter;
use crate::error::StorageError;
use crate::path;
use crate::reorg::{
    PendingReorgGuard, ReorgHistory, PENDING_REORG_GUARD_FORMAT_VERSION,
    REORG_HISTORY_FORMAT_VERSION,
};
use crate::settlement::{SettlementEvidenceLedger, SETTLEMENT_EVIDENCE_FORMAT_VERSION};
use crate::utxo::{BlockUndo, UtxoEntry};
use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::block_size::AdaptiveBlockLimitState;
use atho_core::consensus::pow;
use atho_core::consensus::rules::{self, STORAGE_SCHEMA_VERSION};
use atho_core::constants::{
    MAX_BLOCK_SERIALIZED_BYTES, POW_AVERAGING_WINDOW_BLOCKS, POW_MEDIAN_WINDOW_BLOCKS,
};
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::Transaction as CoreTransaction;
use lmdb::{
    Cursor, Database as LmdbDatabase, DatabaseFlags, Environment, Error as LmdbError,
    RwTransaction, Transaction as LmdbTransaction, WriteFlags,
};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use std::{fs::File, io::Write, os::unix::fs::PermissionsExt};

type RawEntries = Vec<(Vec<u8>, Vec<u8>)>;

const INITIAL_MAP_SIZE: usize = 1 << 30;
const MAX_MAP_SIZE: usize = 1 << 40;
const MIN_MAP_SIZE: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_READERS: u32 = 128;
const MIN_MAX_READERS: u32 = 16;
const MAX_MAX_READERS: u32 = 4096;
const MAX_DBS: u32 = 13;
pub const ATHO_DB_CACHE_BYTES_ENV: &str = "ATHO_DB_CACHE_BYTES";
pub const ATHO_DB_MAX_READERS_ENV: &str = "ATHO_DB_MAX_READERS";

const META_DB: &str = "meta";
const BLOCKS_DB: &str = "blocks";
const BLOCK_HEIGHTS_DB: &str = "block_heights";
const BLOCK_TRANSACTIONS_DB: &str = "block_transactions";
const BLOCK_UNDOS_DB: &str = "block_undos";
const BLOCK_FILES_DB: &str = "block_files";
const BLOCK_FILE_MEMBERS_DB: &str = "block_file_members";
const TRANSACTIONS_DB: &str = "transactions";
const UTXOS_DB: &str = "utxos";
const PEERS_DB: &str = "peers";
const ADDRESSES_DB: &str = "addresses";
const PEER_HEALTH_DB: &str = "peer_health";
/// Peer-health rows kept on disk. Inbound peers are keyed by ip:port, so
/// without a cap every reconnect from a new source port added a row forever.
const MAX_PEER_HEALTH_RECORDS: usize = 4_096;
/// Pruning removes down to this many rows so it runs rarely.
const PEER_HEALTH_PRUNE_TARGET: usize = 3_584;

const LEGACY_META_DIR: &str = "meta";
const LEGACY_BLOCKS_DIR: &str = "blocks";
const LEGACY_TRANSACTIONS_DIR: &str = "transactions";
const LEGACY_UTXOS_DIR: &str = "utxos";
const LEGACY_PEERS_DIR: &str = "peers";
const LEGACY_ADDRESSES_DIR: &str = "addresses";

const SNAPSHOT_KEY: &[u8; 10] = b"chainstate";
const SCHEMA_VERSION_KEY: &[u8; 14] = b"schema_version";
const STORAGE_METADATA_KEY: &[u8; 16] = b"storage_metadata";
const STORAGE_RUNTIME_STATE_KEY: &[u8; 21] = b"storage_runtime_state";
const REORG_HISTORY_KEY: &[u8; 13] = b"reorg_history";
const PENDING_REORG_GUARD_KEY: &[u8; 19] = b"pending_reorg_guard";
const CHAIN_EVENT_HISTORY_KEY: &[u8; 19] = b"chain_event_history";
const SETTLEMENT_EVIDENCE_KEY: &[u8; 19] = b"settlement_evidence";
const PRUNE_STATE_KEY: &[u8; 11] = b"prune_state";
const PRUNE_INDEX_VERSION_KEY: &[u8; 19] = b"prune_index_version";
const UTXO_INTEGRITY_KEY: &[u8] = b"utxo_integrity_v1";
const UTXO_INTEGRITY_VERSION: u32 = 1;
const UNDO_RECORD_MAGIC: &[u8; 8] = b"ATHOUDO1";
// ASWB chainstate has a required exact work numerator. Never reinterpret ATV1.
const STORAGE_MAGIC: [u8; 4] = *b"ASW1";
const SOFTWARE_STORAGE_VERSION: u32 = 1;
const TRANSACTION_ARCHIVE_KEY_BYTES: usize = 48 + 4;
const PRUNE_INDEX_FORMAT_VERSION: u32 = 1;
pub const PRUNE_STATE_FORMAT_VERSION: u32 = 1;
const MAX_PRUNE_ERROR_BYTES: usize = 512;

#[cfg(test)]
static COMMIT_FAULT: OnceLock<Mutex<Option<CommitFault>>> = OnceLock::new();

/// Canonical persisted chain tip snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainstateSnapshot {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub tip_hash: [u8; 48],
    pub tip_header: Option<BlockHeader>,
    pub adaptive_block_limit: AdaptiveBlockLimitState,
}

/// An atomically maintained fingerprint of the persisted UTXO image. The
/// domain-separated entry hashes can be XORed in and out in constant time per
/// changed output; startup recomputes the fingerprint by streaming the table.
/// This detects local corruption, but is not authentication against an attacker
/// who can rewrite both LMDB data and its integrity record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UtxoIntegrityRecord {
    version: u32,
    network: Network,
    height: Option<u64>,
    #[serde(with = "serde_big_array::BigArray")]
    tip_hash: [u8; 48],
    count: u64,
    #[serde(with = "serde_big_array::BigArray")]
    fingerprint: [u8; 48],
}

impl UtxoIntegrityRecord {
    fn empty(network: Network) -> Self {
        Self {
            version: UTXO_INTEGRITY_VERSION,
            network,
            height: None,
            tip_hash: [0; 48],
            count: 0,
            fingerprint: [0; 48],
        }
    }

    fn bind_tip(&mut self, snapshot: &ChainstateSnapshot) {
        self.height = Some(snapshot.height);
        self.tip_hash = snapshot.tip_hash;
    }

    fn add(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.count = self.count.checked_add(1).ok_or(StorageError::CorruptData)?;
        xor_fingerprint(&mut self.fingerprint, utxo_entry_fingerprint(key, value));
        Ok(())
    }

    fn remove(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.count = self.count.checked_sub(1).ok_or(StorageError::CorruptData)?;
        xor_fingerprint(&mut self.fingerprint, utxo_entry_fingerprint(key, value));
        Ok(())
    }
}

/// Block metadata stored in LMDB while the full raw block bytes live in the
/// flat-file archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockArchiveRecord {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    pub network: Network,
    pub version: u16,
    #[serde(with = "serde_big_array::BigArray")]
    pub merkle_root: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub witness_root: [u8; 48],
    pub timestamp: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub difficulty_target_or_bits: [u8; 48],
    pub nonce: u64,
    pub file_number: u64,
    pub record_offset: u64,
    pub payload_length: u32,
    pub raw_block_size: u32,
    pub weight_bytes: u32,
    pub vsize_bytes: u32,
    pub tx_count: u32,
    pub fees_total_atoms: u64,
    pub fees_miner_atoms: u64,
    /// Version-1 Golomb-coded block filter retained after body pruning.
    pub compact_filter: Vec<u8>,
    #[serde(with = "serde_big_array::BigArray")]
    pub compact_filter_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub compact_filter_header: [u8; 48],
    pub compact_filter_element_count: u64,
    pub chainwork: Vec<u8>,
    pub fully_validated: bool,
    pub main_chain: bool,
    pub pruned: bool,
    pub persisted_unix: u64,
}

impl BlockArchiveRecord {
    /// Reconstructs the canonical block header from metadata only.
    pub fn header(&self) -> BlockHeader {
        BlockHeader {
            version: self.version,
            network_id: self.network,
            height: self.height,
            previous_block_hash: self.previous_block_hash,
            merkle_root: self.merkle_root,
            witness_root: self.witness_root,
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: self.timestamp,
            difficulty_target_or_bits: self.difficulty_target_or_bits,
            nonce: self.nonce,
        }
    }

    /// Returns the flat-file location of the raw archived block payload.
    pub fn file_location(&self) -> BlockFileLocation {
        BlockFileLocation {
            file_number: self.file_number,
            record_offset: self.record_offset,
            payload_length: self.payload_length,
        }
    }
}

/// Transaction archive record stored in the transaction index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionArchiveRecord {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    pub tx_index: u32,
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub transaction: CoreTransaction,
}

/// Ordered transaction membership for one block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockTransactionsRecord {
    pub height: u64,
    /// Per-transaction archive keys for this block.
    ///
    /// Older databases stored bare 48-byte txids here. New records store a
    /// block-hash/tx-index key so raw block recovery cannot be confused by
    /// historical txid reuse.
    pub txids: Vec<Vec<u8>>,
}

/// Minimal rollback state retained for blocks inside the finality horizon.
///
/// This record contains no transaction witnesses. It lets a pruned node undo a
/// recent canonical suffix after restart without retaining historical bodies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockUndoRecord {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    pub previous_tip: Option<BlockHeader>,
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_tip_hash: [u8; 48],
    pub previous_adaptive_block_limit: AdaptiveBlockLimitState,
    pub block_undo: BlockUndo,
}

/// Rebuildable summary for one unpruned flat block file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BlockFileManifest {
    format_version: u32,
    file_number: u64,
    min_height: u64,
    max_height: u64,
    block_count: u64,
    archive_bytes: u64,
}

/// Durable operator-facing pruning health and recovery state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneState {
    pub format_version: u32,
    pub network: Network,
    pub last_attempt_tip_height: Option<u64>,
    pub last_success_tip_height: Option<u64>,
    pub eligible_height: Option<u64>,
    pub highest_pruned_height: Option<u64>,
    pub retained_raw_bytes: u64,
    pub pruned_blocks_total: u64,
    pub reclaimed_bytes_total: u64,
    pub pending_delete_files: Vec<u64>,
    pub last_attempt_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub last_error: Option<String>,
}

impl PruneState {
    pub fn new(network: Network) -> Self {
        Self {
            format_version: PRUNE_STATE_FORMAT_VERSION,
            network,
            last_attempt_tip_height: None,
            last_success_tip_height: None,
            eligible_height: None,
            highest_pruned_height: None,
            retained_raw_bytes: 0,
            pruned_blocks_total: 0,
            reclaimed_bytes_total: 0,
            pending_delete_files: Vec::new(),
            last_attempt_unix: None,
            last_success_unix: None,
            last_error: None,
        }
    }

    pub fn healthy(&self) -> bool {
        self.last_error.is_none() && self.pending_delete_files.is_empty()
    }

    fn is_valid_for(&self, network: Network) -> bool {
        self.format_version == PRUNE_STATE_FORMAT_VERSION
            && self.network == network
            && self
                .pending_delete_files
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && self
                .last_error
                .as_ref()
                .is_none_or(|error| error.len() <= MAX_PRUNE_ERROR_BYTES)
    }
}

/// Summary of one pruning pass over the flat-file archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockPruneReport {
    pub tip_height: u64,
    pub prune_depth: u64,
    pub eligible_height: Option<u64>,
    pub pruned_files: Vec<u64>,
    pub pruned_blocks: usize,
    pub reclaimed_bytes: u64,
    pub retained_raw_bytes: u64,
    pub pending_delete_files: Vec<u64>,
    pub last_error: Option<String>,
}

/// Persisted peer-discovery record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub network: Network,
    pub remote_addr: String,
    pub first_seen_height: u64,
    pub last_seen_height: u64,
    pub last_seen_unix: u64,
}

/// Persisted address-book discovery record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressRecord {
    pub network: Network,
    pub address: String,
    pub label: Option<String>,
    pub first_seen_height: u64,
    pub last_seen_height: u64,
}

/// Persisted peer health and backoff state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHealthRecord {
    pub network: Network,
    pub remote_addr: String,
    pub quality_score: u32,
    pub consecutive_failures: u32,
    pub backoff_until_unix: u64,
    pub last_failure_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub is_anchor: bool,
    pub successful_sessions: u64,
    pub useful_blocks: u64,
    pub useful_headers: u64,
    pub useful_transactions: u64,
    pub last_useful_unix: Option<u64>,
    pub invalid_responses: u64,
    pub stalled_requests: u64,
    pub resource_limit_hits: u64,
    pub dropped_outbound_messages: u64,
    pub validation_latency_ms_total: u64,
    pub validation_samples: u64,
}

impl PeerHealthRecord {
    pub fn new(network: Network, remote_addr: impl Into<String>) -> Self {
        Self {
            network,
            remote_addr: remote_addr.into(),
            quality_score: 100,
            consecutive_failures: 0,
            backoff_until_unix: 0,
            last_failure_unix: None,
            last_success_unix: None,
            is_anchor: false,
            successful_sessions: 0,
            useful_blocks: 0,
            useful_headers: 0,
            useful_transactions: 0,
            last_useful_unix: None,
            invalid_responses: 0,
            stalled_requests: 0,
            resource_limit_hits: 0,
            dropped_outbound_messages: 0,
            validation_latency_ms_total: 0,
            validation_samples: 0,
        }
    }

    pub fn average_validation_latency_ms(&self) -> Option<u64> {
        (self.validation_samples > 0)
            .then(|| self.validation_latency_ms_total / self.validation_samples)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerHealthRecordV1 {
    network: Network,
    remote_addr: String,
    quality_score: u32,
    consecutive_failures: u32,
    backoff_until_unix: u64,
    last_failure_unix: Option<u64>,
    last_success_unix: Option<u64>,
}

impl From<PeerHealthRecordV1> for PeerHealthRecord {
    fn from(record: PeerHealthRecordV1) -> Self {
        Self {
            network: record.network,
            remote_addr: record.remote_addr,
            quality_score: record.quality_score,
            consecutive_failures: record.consecutive_failures,
            backoff_until_unix: record.backoff_until_unix,
            last_failure_unix: record.last_failure_unix,
            last_success_unix: record.last_success_unix,
            ..Self::new(record.network, String::new())
        }
    }
}

/// Persisted storage identity and compatibility record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageMetadata {
    #[serde(with = "serde_big_array::BigArray")]
    pub storage_magic: [u8; 4],
    #[serde(with = "serde_big_array::BigArray")]
    pub network_magic: [u8; 4],
    pub network_name: String,
    #[serde(with = "serde_big_array::BigArray")]
    pub chain_id: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub genesis_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub genesis_block_id: [u8; 48],
    pub database_schema_version: u32,
    pub software_storage_version: u32,
    pub created_at_unix: u64,
    pub last_opened_unix: u64,
}

/// Persisted runtime safety markers used to detect unclean shutdowns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageRuntimeState {
    pub last_clean_shutdown: bool,
    pub last_runtime_started_unix: u64,
    pub last_shutdown_unix: u64,
    pub last_recovery_check_unix: u64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFaultPoint {
    AfterArchiveWrite,
    AfterSnapshotWrite,
    AfterStateWrite,
    BeforeCommit,
    JournalCleanup,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommitFault {
    point: CommitFaultPoint,
    remaining_hits: usize,
}

#[derive(Debug, Clone, Copy)]
enum Dataset {
    Meta,
    Blocks,
    BlockHeights,
    BlockTransactions,
    BlockUndos,
    BlockFiles,
    BlockFileMembers,
    Transactions,
    Utxos,
    Peers,
    Addresses,
    PeerHealth,
}

/// LMDB-backed Atho storage handle.
#[derive(Debug)]
pub struct Database {
    network: Network,
    path: PathBuf,
    block_store: BlockFileStore,
    state: RwLock<DatabaseState>,
    writer: Mutex<()>,
}

#[derive(Debug)]
struct DatabaseState {
    env: Environment,
    map_size: usize,
    max_readers: u32,
    meta: LmdbDatabase,
    blocks: LmdbDatabase,
    block_heights: LmdbDatabase,
    block_transactions: LmdbDatabase,
    block_undos: LmdbDatabase,
    block_files: LmdbDatabase,
    block_file_members: LmdbDatabase,
    transactions: LmdbDatabase,
    utxos: LmdbDatabase,
    peers: LmdbDatabase,
    addresses: LmdbDatabase,
    peer_health: LmdbDatabase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageRuntimeTuning {
    pub map_size_bytes: usize,
    pub max_readers: u32,
}

impl Database {
    /// Opens or initializes the database for the selected network.
    ///
    /// INVARIANT: Database roots and raw block archives are network-specific so
    /// one network never reuses another network's block history or chainstate.
    pub fn open(network: Network) -> Result<Self, StorageError> {
        let root = path::database_dir(network);
        fs::create_dir_all(&root)?;
        if legacy_layout_present(&root) {
            return Err(StorageError::LegacyStorageLayout);
        }
        let block_store = BlockFileStore::open(network)?;
        let configured = configured_storage_runtime_tuning();
        let state = Self::open_state(&root, configured.map_size_bytes, configured.max_readers)?;
        let database = Self {
            network,
            path: root,
            block_store,
            state: RwLock::new(state),
            writer: Mutex::new(()),
        };
        database.ensure_storage_metadata()?;
        database.ensure_schema_version()?;
        database.ensure_runtime_state()?;
        database.ensure_prune_index()?;
        // Best effort: a failure here leaves the archive as the tail repair
        // left it, which the indexed fallback in `load_block` already covers.
        let _ = database.restore_trimmed_block_file_tail();
        database.verify_or_initialize_utxo_integrity()?;
        database.verify_persisted_undo_integrity()?;
        database.retry_pending_prune_deletions()?;
        database.run_startup_consistency_checks()?;
        Ok(database)
    }

    /// Re-appends block records that the flat-file tail repair removed while
    /// the index still points at them (FABLE-065).
    ///
    /// `BlockFileStore::open` trims an incomplete record from the end of the
    /// newest block file. If that record was already committed to the index
    /// (the file lost bytes the database had recorded), the index keeps its
    /// offset. The next block is then appended at that same offset, the
    /// file-member check finds a different block registered there, and the
    /// first connect after the restart fails with `CorruptData`.
    ///
    /// The database holds every transaction of an unpruned block, so the
    /// lost records can be written back. Only a contiguous run starting at
    /// the current end of the file is restored, and only when the rebuilt
    /// record is byte-for-byte the size the index expects, so each record
    /// lands at its indexed offset. Returns the number of records restored.
    fn restore_trimmed_block_file_tail(&self) -> Result<u64, StorageError> {
        let Some(file_number) = self.block_store.highest_file_number()? else {
            return Ok(0);
        };
        let mut file_len = fs::metadata(self.block_store.file_path(file_number))?.len();
        let mut restored = 0u64;
        loop {
            let member_key = block_file_member_key(file_number, file_len);
            let Some(member) = self.get(Dataset::BlockFileMembers, &member_key)? else {
                break;
            };
            let Ok(block_hash) = <[u8; 48]>::try_from(member.as_slice()) else {
                break;
            };
            let Some(record) = self.load_block_record(block_hash)? else {
                break;
            };
            if record.pruned
                || record.file_number != file_number
                || record.record_offset != file_len
            {
                break;
            }
            // The raw read fails past the end of the file, so this rebuilds
            // the block from the indexed transactions.
            let Some(block) = self.load_block(block_hash)? else {
                break;
            };
            if block.header.block_hash() != block_hash
                || block.canonical_bytes().len() as u64 != u64::from(record.payload_length)
            {
                break;
            }
            let location = self
                .block_store
                .append_block_with_minimum_file_number(&block, Some(file_number))?;
            if location != record.file_location() {
                break;
            }
            file_len = location.record_offset + location.record_length();
            restored = restored.saturating_add(1);
        }
        Ok(restored)
    }

    /// Returns the network this database was opened for.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Returns the flat block-file directory used by this database root.
    pub fn block_storage_path(&self) -> &Path {
        self.block_store.root().as_path()
    }

    pub fn runtime_tuning(&self) -> StorageRuntimeTuning {
        let guard = self.state.read().expect("database lock poisoned");
        StorageRuntimeTuning {
            map_size_bytes: guard.map_size,
            max_readers: guard.max_readers,
        }
    }

    /// Returns whether any archived block metadata is marked as pruned.
    pub fn has_pruned_blocks(&self) -> Result<bool, StorageError> {
        Ok(self
            .list_block_records()?
            .into_iter()
            .any(|record| record.pruned))
    }

    /// Loads the current chainstate tip snapshot, if any.
    pub fn load_chainstate_snapshot(&self) -> Result<Option<ChainstateSnapshot>, StorageError> {
        let snapshot_bytes = match self.get(Dataset::Meta, SNAPSHOT_KEY)? {
            Some(bytes) => bytes,
            None => return Ok(None),
        };
        let snapshot: ChainstateSnapshot =
            bincode::deserialize(&snapshot_bytes).map_err(|_| StorageError::CorruptData)?;
        atho_core::consensus::block_size::validate_limit_state(snapshot.adaptive_block_limit)
            .map_err(|_| StorageError::CorruptData)?;
        if snapshot.height.checked_add(1)
            != Some(snapshot.adaptive_block_limit.work_epoch.next_height)
        {
            return Err(StorageError::CorruptData);
        }
        Ok(Some(snapshot))
    }

    pub fn load_storage_metadata(&self) -> Result<Option<StorageMetadata>, StorageError> {
        match self.get(Dataset::Meta, STORAGE_METADATA_KEY)? {
            Some(bytes) => deserialize_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    pub fn load_runtime_state(&self) -> Result<Option<StorageRuntimeState>, StorageError> {
        match self.get(Dataset::Meta, STORAGE_RUNTIME_STATE_KEY)? {
            Some(bytes) => deserialize_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Loads persistent pruning health and crash-recovery state.
    pub fn load_prune_state(&self) -> Result<PruneState, StorageError> {
        let Some(bytes) = self.get(Dataset::Meta, PRUNE_STATE_KEY)? else {
            return Err(StorageError::CorruptData);
        };
        let state: PruneState = deserialize_record(&bytes)?;
        if !state.is_valid_for(self.network) {
            return Err(StorageError::CorruptData);
        }
        Ok(state)
    }

    /// Persists an otherwise returned pruning error so restarts and operator
    /// status calls cannot accidentally hide a failed maintenance pass.
    pub fn record_prune_error(
        &self,
        tip_height: u64,
        prune_depth: u64,
        error: &str,
    ) -> Result<PruneState, StorageError> {
        let mut state = self.load_prune_state()?;
        state.last_attempt_tip_height = Some(tip_height);
        state.eligible_height = tip_height.checked_sub(prune_depth);
        state.last_attempt_unix = Some(current_unix_seconds());
        state.last_error = Some(bounded_prune_error(error.to_string()));
        self.save_prune_state(&state)?;
        Ok(state)
    }

    /// Loads the bounded operator-facing reorg journal.
    pub fn load_reorg_history(&self) -> Result<ReorgHistory, StorageError> {
        let Some(bytes) = self.get(Dataset::Meta, REORG_HISTORY_KEY)? else {
            return Ok(ReorgHistory::default());
        };
        let history: ReorgHistory = deserialize_record(&bytes)?;
        if history.format_version != REORG_HISTORY_FORMAT_VERSION
            || !history.is_bounded()
            || history
                .events
                .iter()
                .any(|event| event.network != self.network)
        {
            return Err(StorageError::CorruptData);
        }
        Ok(history)
    }

    /// Replaces the reorg journal in one LMDB transaction.
    pub fn save_reorg_history(&self, history: &ReorgHistory) -> Result<(), StorageError> {
        if history.format_version != REORG_HISTORY_FORMAT_VERSION
            || !history.is_bounded()
            || history
                .events
                .iter()
                .any(|event| event.network != self.network)
        {
            return Err(StorageError::CrossNetworkReplay);
        }
        let value = bincode::serialize(history).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, REORG_HISTORY_KEY, &value)
    }

    pub fn load_pending_reorg_guard(&self) -> Result<Option<PendingReorgGuard>, StorageError> {
        let Some(bytes) = self.get(Dataset::Meta, PENDING_REORG_GUARD_KEY)? else {
            return Ok(None);
        };
        let guard: PendingReorgGuard = deserialize_record(&bytes)?;
        if guard.format_version != PENDING_REORG_GUARD_FORMAT_VERSION
            || guard.network != self.network
            || !guard.is_valid()
        {
            return Err(StorageError::CorruptData);
        }
        Ok(Some(guard))
    }

    pub fn save_pending_reorg_guard(&self, guard: &PendingReorgGuard) -> Result<(), StorageError> {
        if guard.network != self.network || !guard.is_valid() {
            return Err(StorageError::CrossNetworkReplay);
        }
        let value = bincode::serialize(guard).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, PENDING_REORG_GUARD_KEY, &value)
    }

    pub fn clear_pending_reorg_guard(&self) -> Result<(), StorageError> {
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            match txn.del(state.meta, &PENDING_REORG_GUARD_KEY, None) {
                Ok(()) | Err(LmdbError::NotFound) => {}
                Err(err) => return Err(StorageError::Lmdb(err)),
            }
            txn.commit()?;
            Ok(())
        })
    }

    /// Commits detailed reorg history and clears the fail-closed intent marker
    /// in one LMDB transaction.
    pub fn complete_reorg_history(&self, history: &ReorgHistory) -> Result<(), StorageError> {
        self.complete_reorg_records(history, None)
    }

    /// Commits detailed reorg history, its sequenced change-feed batch, and
    /// deletion of the fail-closed marker as one durable state transition.
    pub fn complete_reorg_history_with_chain_events(
        &self,
        history: &ReorgHistory,
        chain_events: &ChainEventHistory,
    ) -> Result<(), StorageError> {
        self.complete_reorg_records(history, Some(chain_events))
    }

    fn complete_reorg_records(
        &self,
        history: &ReorgHistory,
        chain_events: Option<&ChainEventHistory>,
    ) -> Result<(), StorageError> {
        if history.format_version != REORG_HISTORY_FORMAT_VERSION
            || !history.is_bounded()
            || history
                .events
                .iter()
                .any(|event| event.network != self.network)
        {
            return Err(StorageError::CrossNetworkReplay);
        }
        if chain_events.is_some_and(|events| {
            events.format_version != CHAIN_EVENT_HISTORY_FORMAT_VERSION
                || !events.is_bounded()
                || events
                    .events
                    .iter()
                    .any(|event| event.network != self.network)
        }) {
            return Err(StorageError::CrossNetworkReplay);
        }
        let reorg_value = bincode::serialize(history).map_err(|_| StorageError::CorruptData)?;
        let chain_event_value = chain_events
            .map(|events| bincode::serialize(events).map_err(|_| StorageError::CorruptData))
            .transpose()?;
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            txn.put(
                state.meta,
                &REORG_HISTORY_KEY,
                &reorg_value,
                WriteFlags::empty(),
            )?;
            if let Some(value) = chain_event_value.as_ref() {
                txn.put(
                    state.meta,
                    &CHAIN_EVENT_HISTORY_KEY,
                    value,
                    WriteFlags::empty(),
                )?;
            }
            match txn.del(state.meta, &PENDING_REORG_GUARD_KEY, None) {
                Ok(()) | Err(LmdbError::NotFound) => {}
                Err(err) => return Err(StorageError::Lmdb(err)),
            }
            txn.commit()?;
            Ok(())
        })
    }

    pub fn load_chain_event_history(&self) -> Result<ChainEventHistory, StorageError> {
        let Some(bytes) = self.get(Dataset::Meta, CHAIN_EVENT_HISTORY_KEY)? else {
            return Ok(ChainEventHistory::default());
        };
        let history: ChainEventHistory = deserialize_record(&bytes)?;
        if history.format_version != CHAIN_EVENT_HISTORY_FORMAT_VERSION
            || !history.is_bounded()
            || history
                .events
                .iter()
                .any(|event| event.network != self.network)
        {
            return Err(StorageError::CorruptData);
        }
        Ok(history)
    }

    pub fn save_chain_event_history(
        &self,
        history: &ChainEventHistory,
    ) -> Result<(), StorageError> {
        if history.format_version != CHAIN_EVENT_HISTORY_FORMAT_VERSION
            || !history.is_bounded()
            || history
                .events
                .iter()
                .any(|event| event.network != self.network)
        {
            return Err(StorageError::CrossNetworkReplay);
        }
        let value = bincode::serialize(history).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, CHAIN_EVENT_HISTORY_KEY, &value)
    }

    /// Loads the bounded advisory evidence ledger. The key is additive and an
    /// older database without it starts with an empty ledger.
    pub fn load_settlement_evidence(&self) -> Result<SettlementEvidenceLedger, StorageError> {
        let Some(bytes) = self.get(Dataset::Meta, SETTLEMENT_EVIDENCE_KEY)? else {
            return Ok(SettlementEvidenceLedger::default());
        };
        let ledger: SettlementEvidenceLedger = deserialize_record(&bytes)?;
        if ledger.format_version != SETTLEMENT_EVIDENCE_FORMAT_VERSION
            || !ledger.is_bounded()
            || ledger
                .competing_forks
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .rejected_conflicts
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .observer_reports
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .partial_work_receipts
                .iter()
                .any(|record| record.network != self.network)
        {
            return Err(StorageError::CorruptData);
        }
        Ok(ledger)
    }

    /// Replaces the advisory evidence ledger in one LMDB transaction.
    pub fn save_settlement_evidence(
        &self,
        ledger: &SettlementEvidenceLedger,
    ) -> Result<(), StorageError> {
        if ledger.format_version != SETTLEMENT_EVIDENCE_FORMAT_VERSION
            || !ledger.is_bounded()
            || ledger
                .competing_forks
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .rejected_conflicts
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .observer_reports
                .iter()
                .any(|record| record.network != self.network)
            || ledger
                .partial_work_receipts
                .iter()
                .any(|record| record.network != self.network)
        {
            return Err(StorageError::CrossNetworkReplay);
        }
        let value = bincode::serialize(ledger).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, SETTLEMENT_EVIDENCE_KEY, &value)
    }

    pub fn inspect_storage_metadata(
        network: Network,
    ) -> Result<Option<StorageMetadata>, StorageError> {
        let root = path::database_dir(network);
        if !root.exists() {
            return Ok(None);
        }
        let configured = configured_storage_runtime_tuning();
        let mut builder = Environment::new();
        builder
            .set_max_readers(configured.max_readers)
            .set_max_dbs(MAX_DBS)
            .set_map_size(configured.map_size_bytes);
        let env = builder.open(&root)?;
        let meta = env.create_db(Some(META_DB), DatabaseFlags::empty())?;
        let txn = env.begin_ro_txn()?;
        match txn.get(meta, &STORAGE_METADATA_KEY) {
            Ok(bytes) => deserialize_record(bytes).map(Some),
            Err(LmdbError::NotFound) => Ok(None),
            Err(err) => Err(StorageError::Lmdb(err)),
        }
    }

    /// Loads one archived block metadata record by block hash.
    pub fn load_block_record(
        &self,
        block_hash: [u8; 48],
    ) -> Result<Option<BlockArchiveRecord>, StorageError> {
        match self.get(Dataset::Blocks, &block_hash)? {
            Some(bytes) => deserialize_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Loads the canonical best-chain block hash for one height.
    pub fn load_block_hash_by_height(&self, height: u64) -> Result<Option<[u8; 48]>, StorageError> {
        match self.get(Dataset::BlockHeights, &height_key(height))? {
            Some(bytes) => bytes
                .as_slice()
                .try_into()
                .map(Some)
                .map_err(|_| StorageError::CorruptData),
            None => Ok(None),
        }
    }

    /// Loads one archived block metadata record using the best-chain height map.
    pub fn load_block_record_by_height(
        &self,
        height: u64,
    ) -> Result<Option<BlockArchiveRecord>, StorageError> {
        let Some(block_hash) = self.load_block_hash_by_height(height)? else {
            return Ok(None);
        };
        self.load_block_record(block_hash)
    }

    /// Returns the exact canonical serialized block bytes represented by the
    /// height index. Rebuildable caches, LMDB allocation slack, side branches,
    /// and explorer snapshots are deliberately excluded.
    pub fn canonical_chain_size_bytes(&self) -> Result<u64, StorageError> {
        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(state.block_heights)?;
        let mut expected_height = 0u64;
        let mut total = 0u64;
        for (height_bytes, hash_bytes) in cursor.iter() {
            let height = u64::from_be_bytes(
                height_bytes
                    .try_into()
                    .map_err(|_| StorageError::CorruptData)?,
            );
            if height != expected_height {
                return Err(StorageError::IncompleteBlockHistory);
            }
            let block_hash: [u8; 48] = hash_bytes
                .try_into()
                .map_err(|_| StorageError::CorruptData)?;
            let record_bytes = txn
                .get(state.blocks, &block_hash)
                .map_err(|error| match error {
                    LmdbError::NotFound => StorageError::IncompleteBlockHistory,
                    other => StorageError::Lmdb(other),
                })?;
            let record: BlockArchiveRecord = deserialize_record(record_bytes)?;
            if record.height != height || record.block_hash != block_hash || !record.main_chain {
                return Err(StorageError::CorruptData);
            }
            total = total.saturating_add(u64::from(record.raw_block_size));
            expected_height = expected_height.saturating_add(1);
        }
        Ok(total)
    }

    /// Loads one archived block by block hash.
    ///
    /// The raw canonical bytes come from the flat-file archive when present.
    /// Missing or damaged unpruned raw records can be rebuilt from the ordered
    /// transaction index. Deliberately pruned blocks return `None` because their
    /// witness-bearing transaction index is removed with the raw body.
    pub fn load_block(&self, block_hash: [u8; 48]) -> Result<Option<Block>, StorageError> {
        let Some(record) = self.load_block_record(block_hash)? else {
            return Ok(None);
        };
        if record.pruned {
            return Ok(None);
        }
        match self.block_store.read_block(record.file_location()) {
            Ok(mut block) => {
                if block.header.block_hash() != record.block_hash
                    || block.header.height != record.height
                {
                    // Fall through to the indexed archive below. LMDB metadata
                    // remains authoritative when a raw flat-file record is stale
                    // or damaged.
                } else {
                    block.fees_total_atoms = record.fees_total_atoms;
                    block.fees_miner_atoms = record.fees_miner_atoms;
                    return Ok(Some(block));
                }
            }
            Err(StorageError::Io(err))
                if Self::can_rebuild_from_index_after_raw_read_error(&err) => {}
            Err(StorageError::CorruptData | StorageError::CrossNetworkReplay) => {}
            Err(err) => return Err(err),
        }

        let transactions = self.load_block_transactions(record.block_hash)?;
        if transactions.len() != record.tx_count as usize {
            return Err(StorageError::IncompleteBlockHistory);
        }
        let mut block = Block::new(
            record.header(),
            transactions
                .into_iter()
                .map(|record| record.transaction)
                .collect(),
        );
        block.fees_total_atoms = record.fees_total_atoms;
        block.fees_miner_atoms = record.fees_miner_atoms;
        Ok(Some(block))
    }

    pub fn load_block_raw_chunk(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<Option<(usize, Vec<u8>)>, StorageError> {
        let Some(record) = self.load_block_record(block_hash)? else {
            return Ok(None);
        };
        if record.pruned {
            return Ok(None);
        }
        let total = record.payload_length as usize;
        if offset > total {
            return Ok(Some((total, Vec::new())));
        }
        let chunk = self
            .block_store
            .read_block_chunk(record.file_location(), offset, limit)?;
        Ok(Some((total, chunk)))
    }

    /// Loads rollback state for one retained canonical block.
    pub fn load_block_undo(
        &self,
        block_hash: [u8; 48],
    ) -> Result<Option<BlockUndoRecord>, StorageError> {
        match self.get(Dataset::BlockUndos, &block_hash)? {
            Some(bytes) => {
                let record = decode_block_undo(self.network, &bytes)?;
                if record.block_hash != block_hash {
                    return Err(StorageError::CorruptData);
                }
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    /// Loads one indexed transaction archive record by txid.
    pub fn load_transaction(
        &self,
        txid: [u8; 48],
    ) -> Result<Option<TransactionArchiveRecord>, StorageError> {
        match self.get(Dataset::Transactions, &txid)? {
            Some(bytes) => {
                let record: TransactionArchiveRecord = deserialize_record(&bytes)?;
                if record.txid != txid {
                    return Err(StorageError::CorruptData);
                }
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    fn load_transaction_archive_record(
        &self,
        key: &[u8],
    ) -> Result<Option<TransactionArchiveRecord>, StorageError> {
        match self.get(Dataset::Transactions, key)? {
            Some(bytes) => deserialize_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Loads the ordered transaction archive records for one block.
    pub fn load_block_transactions(
        &self,
        block_hash: [u8; 48],
    ) -> Result<Vec<TransactionArchiveRecord>, StorageError> {
        let Some(order_bytes) = self.get(Dataset::BlockTransactions, &block_hash)? else {
            return Ok(Vec::new());
        };
        let order: BlockTransactionsRecord = deserialize_record(&order_bytes)?;
        let mut records = Vec::with_capacity(order.txids.len());
        for (tx_index, tx_key) in order.txids.into_iter().enumerate() {
            let tx = match tx_key.len() {
                48 => {
                    let txid: [u8; 48] = tx_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::CorruptData)?;
                    self.load_transaction(txid)?
                }
                TRANSACTION_ARCHIVE_KEY_BYTES => self.load_transaction_archive_record(&tx_key)?,
                _ => return Err(StorageError::CorruptData),
            }
            .ok_or(StorageError::IncompleteBlockHistory)?;
            if tx.tx_index != tx_index as u32
                || tx.block_hash != block_hash
                || tx.height != order.height
                || tx.txid != tx.transaction.txid()
            {
                return Err(StorageError::CorruptData);
            }
            records.push(tx);
        }
        Ok(records)
    }

    pub fn load_block_transaction_page(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<Option<(usize, Vec<TransactionArchiveRecord>)>, StorageError> {
        let Some(record) = self.load_block_record(block_hash)? else {
            return Ok(None);
        };
        if record.pruned {
            return Ok(None);
        }
        let order_bytes = self
            .get(Dataset::BlockTransactions, &block_hash)?
            .ok_or(StorageError::IncompleteBlockHistory)?;
        let order: BlockTransactionsRecord = deserialize_record(&order_bytes)?;
        if order.height != record.height || order.txids.len() != record.tx_count as usize {
            return Err(StorageError::CorruptData);
        }
        let total = order.txids.len();
        let mut records = Vec::with_capacity(limit.min(total.saturating_sub(offset)));
        for (tx_index, tx_key) in order.txids.iter().enumerate().skip(offset).take(limit) {
            let tx = match tx_key.len() {
                48 => {
                    let txid: [u8; 48] = tx_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::CorruptData)?;
                    self.load_transaction(txid)?
                }
                TRANSACTION_ARCHIVE_KEY_BYTES => self.load_transaction_archive_record(tx_key)?,
                _ => return Err(StorageError::CorruptData),
            }
            .ok_or(StorageError::IncompleteBlockHistory)?;
            if tx.tx_index != tx_index as u32
                || tx.block_hash != block_hash
                || tx.height != order.height
                || tx.txid != tx.transaction.txid()
            {
                return Err(StorageError::CorruptData);
            }
            records.push(tx);
        }
        Ok(Some((total, records)))
    }

    fn can_rebuild_from_index_after_raw_read_error(error: &std::io::Error) -> bool {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof
        )
    }

    /// Returns every archived block metadata record.
    pub fn list_block_records(&self) -> Result<Vec<BlockArchiveRecord>, StorageError> {
        let mut records: Vec<BlockArchiveRecord> = Vec::new();
        for (_, value) in self.entries(Dataset::Blocks)? {
            records.push(deserialize_record(&value)?);
        }
        records.sort_by(|left, right| {
            left.height
                .cmp(&right.height)
                .then(left.block_hash.cmp(&right.block_hash))
        });
        Ok(records)
    }

    /// Loads the entire UTXO set snapshot from storage.
    pub fn load_utxos(&self) -> Result<Vec<UtxoEntry>, StorageError> {
        let guard = self.state.read().expect("database lock poisoned");
        let txn = guard.env.begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(guard.utxos)?;
        let mut utxos = Vec::new();
        for (_, value) in cursor.iter() {
            utxos.push(deserialize_record(value)?);
        }
        Ok(utxos)
    }

    /// Commits a new tip snapshot and complete UTXO image atomically.
    pub fn save_chainstate_snapshot(
        &self,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
    ) -> Result<(), StorageError> {
        self.commit_chainstate(snapshot, utxos, None)
    }

    /// Appends a block archive record without rewriting the UTXO set.
    pub fn append_block(&self, height: u64, block: &Block) -> Result<(), StorageError> {
        if block.header.network_id != self.network {
            return Err(StorageError::CrossNetworkReplay);
        }
        if self.load_block_record(block.header.block_hash())?.is_some() {
            return Ok(());
        }
        let archive_hint = self.archive_append_file_hint()?;
        let location = self
            .block_store
            .append_block_with_minimum_file_number(block, archive_hint)?;
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            write_block_archive(&mut txn, state, self.network, height, block, location)?;
            txn.commit()?;
            Ok(())
        })
    }

    /// Prunes body data safely outside the retained rollback window.
    ///
    /// Compact block metadata remains available for header sync and chainwork
    /// checks. Raw files, witness-bearing transaction records, block membership,
    /// and rollback records are removed together.
    pub(crate) fn prune_archived_blocks(
        &self,
        tip_height: u64,
        prune_depth: u64,
    ) -> Result<BlockPruneReport, StorageError> {
        // A zero-depth request would make the live tip eligible for deletion.
        // Production callers derive this value from a non-zero consensus
        // constant, but keep the storage boundary fail-closed so a future
        // caller or test-only override cannot turn a configuration mistake
        // into irreversible loss of the current block body.
        if prune_depth == 0 {
            return Err(StorageError::CorruptData);
        }
        let eligible_height = tip_height.checked_sub(prune_depth);
        let mut report = BlockPruneReport {
            tip_height,
            prune_depth,
            eligible_height,
            ..BlockPruneReport::default()
        };

        let now = current_unix_seconds();
        let mut prune_state = self.load_prune_state()?;
        prune_state.last_attempt_tip_height = Some(tip_height);
        prune_state.last_attempt_unix = Some(now);
        prune_state.eligible_height = eligible_height;

        // Metadata is committed before flat files are removed. Retrying this
        // journal first makes every crash point and every transient filesystem
        // error idempotent.
        self.validate_pending_prune_deletions(&prune_state)?;
        let recovered_files = self.delete_pending_prune_files(&mut prune_state);
        report.pruned_files.extend(recovered_files);
        if !prune_state.pending_delete_files.is_empty() {
            self.save_prune_state(&prune_state)?;
            report.retained_raw_bytes = prune_state.retained_raw_bytes;
            report.pending_delete_files = prune_state.pending_delete_files.clone();
            report.last_error = prune_state.last_error.clone();
            return Ok(report);
        }

        if configured_archive_mode() {
            report.eligible_height = None;
            prune_state.eligible_height = None;
            prune_state.last_success_tip_height = Some(tip_height);
            prune_state.last_success_unix = Some(now);
            self.save_prune_state(&prune_state)?;
            report.retained_raw_bytes = prune_state.retained_raw_bytes;
            return Ok(report);
        }
        let Some(cutoff_height) = eligible_height else {
            prune_state.last_success_tip_height = Some(tip_height);
            prune_state.last_success_unix = Some(now);
            self.save_prune_state(&prune_state)?;
            report.retained_raw_bytes = prune_state.retained_raw_bytes;
            return Ok(report);
        };

        let target_bytes = configured_prune_target_bytes();
        let mut retained_after = prune_state.retained_raw_bytes;
        let mut prune_files = Vec::new();
        for manifest in self.list_block_file_manifests()? {
            if manifest.max_height > cutoff_height
                || target_bytes.is_some_and(|target| retained_after <= target)
            {
                continue;
            }
            let records = self.load_manifest_records(&manifest)?;
            retained_after = retained_after.saturating_sub(manifest.archive_bytes);
            report.pruned_blocks = report.pruned_blocks.saturating_add(records.len());
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .saturating_add(manifest.archive_bytes);
            prune_files.push((manifest, records));
        }

        if prune_files.is_empty() {
            prune_state.last_success_tip_height = Some(tip_height);
            prune_state.last_success_unix = Some(now);
            self.save_prune_state(&prune_state)?;
            report.retained_raw_bytes = prune_state.retained_raw_bytes;
            return Ok(report);
        }

        for (manifest, _) in &prune_files {
            prune_state.pending_delete_files.push(manifest.file_number);
            prune_state.highest_pruned_height = Some(
                prune_state
                    .highest_pruned_height
                    .map_or(manifest.max_height, |height| {
                        height.max(manifest.max_height)
                    }),
            );
        }
        prune_state.pending_delete_files.sort_unstable();
        prune_state.pending_delete_files.dedup();
        prune_state.retained_raw_bytes = retained_after;
        prune_state.pruned_blocks_total = prune_state
            .pruned_blocks_total
            .saturating_add(report.pruned_blocks as u64);
        prune_state.reclaimed_bytes_total = prune_state
            .reclaimed_bytes_total
            .saturating_add(report.reclaimed_bytes);
        prune_state.last_error = None;
        let pending_state_value =
            bincode::serialize(&prune_state).map_err(|_| StorageError::CorruptData)?;

        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            for (manifest, file_records) in &prune_files {
                for record in file_records {
                    let mut updated = record.clone();
                    updated.pruned = true;
                    let bytes =
                        bincode::serialize(&updated).map_err(|_| StorageError::CorruptData)?;
                    txn.put(
                        state.blocks,
                        &updated.block_hash,
                        &bytes,
                        WriteFlags::empty(),
                    )?;
                    delete_block_body_indexes(&mut txn, state, record)?;
                    delete_key_if_present(
                        &mut txn,
                        state.block_file_members,
                        &block_file_member_key(record.file_number, record.record_offset),
                    )?;
                }
                delete_key_if_present(
                    &mut txn,
                    state.block_files,
                    &block_file_key(manifest.file_number),
                )?;
            }
            txn.put(
                state.meta,
                &PRUNE_STATE_KEY,
                &pending_state_value,
                WriteFlags::empty(),
            )?;
            txn.commit()?;
            Ok(())
        })?;

        report
            .pruned_files
            .extend(self.delete_pending_prune_files(&mut prune_state));
        if prune_state.pending_delete_files.is_empty() {
            prune_state.last_success_tip_height = Some(tip_height);
            prune_state.last_success_unix = Some(now);
        }
        self.save_prune_state(&prune_state)?;
        report.retained_raw_bytes = prune_state.retained_raw_bytes;
        report.pending_delete_files = prune_state.pending_delete_files.clone();
        report.last_error = prune_state.last_error.clone();
        Ok(report)
    }

    /// Commits the tip snapshot, UTXO state, and optional appended block together.
    ///
    /// STORAGE: This transaction must remain atomic. Writing the tip without the
    /// matching UTXO image would let the node restart into a corrupt state.
    ///
    /// PERFORMANCE: normal block connection applies only the block's UTXO delta.
    /// Rewriting the whole UTXO table on every block makes historical sync
    /// quadratic as the chain grows.
    pub fn commit_chainstate(
        &self,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
        appended_block: Option<(u64, &Block)>,
    ) -> Result<(), StorageError> {
        self.commit_chainstate_with_undo(snapshot, utxos, appended_block, None)
    }

    /// Atomically disconnects the persisted tip block by applying its undo record.
    ///
    /// PERFORMANCE (FABLE-004): the generic snapshot path rewrites the whole
    /// UTXO table and walks the height index back to genesis, so each block
    /// disconnected during a reorg cost O(UTXO set + chain height). This path
    /// touches only the block's own outputs and restored inputs, drops one
    /// height-index entry and clears one main-chain flag, all in one LMDB
    /// transaction with the same integrity accounting as block connection.
    pub fn commit_chainstate_disconnect(
        &self,
        snapshot: &ChainstateSnapshot,
        removed_block: &Block,
        block_undo: &BlockUndo,
    ) -> Result<(), StorageError> {
        let removed_hash = removed_block.header.block_hash();
        if removed_block.header.network_id != self.network {
            return Err(StorageError::CrossNetworkReplay);
        }
        if removed_block.header.height == 0
            || snapshot.height.checked_add(1) != Some(removed_block.header.height)
            || snapshot.tip_hash != removed_block.header.previous_block_hash
        {
            return Err(StorageError::CorruptData);
        }
        let commit_journal = CommitJournalGuard::begin(
            self.network,
            "disconnect",
            snapshot.height,
            Some(snapshot.tip_hash),
        )?;
        let snapshot_value = bincode::serialize(snapshot).map_err(|_| StorageError::CorruptData)?;
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            revert_utxo_delta(
                &mut txn,
                state,
                self.network,
                removed_block,
                block_undo,
                snapshot,
            )?;
            let height_key = height_key(removed_block.header.height);
            match txn.get(state.block_heights, &height_key) {
                Ok(indexed) if indexed == removed_hash.as_slice() => {}
                Ok(_) | Err(LmdbError::NotFound) => return Err(StorageError::PersistedTipMismatch),
                Err(err) => return Err(StorageError::Lmdb(err)),
            }
            txn.del(state.block_heights, &height_key, None)?;
            update_main_chain_flag(&mut txn, state, removed_hash, false)?;
            txn.put(
                state.meta,
                &SNAPSHOT_KEY,
                &snapshot_value,
                WriteFlags::empty(),
            )?;
            txn.commit()?;
            Ok(())
        })?;
        commit_journal.finish();
        Ok(())
    }

    /// Atomically commits chainstate and the rollback record for an appended block.
    pub fn commit_chainstate_with_undo(
        &self,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
        appended_block: Option<(u64, &Block)>,
        appended_undo: Option<&BlockUndoRecord>,
    ) -> Result<(), StorageError> {
        if appended_undo.is_some_and(|undo| {
            appended_block.is_none_or(|(height, block)| {
                undo.height != height || undo.block_hash != block.header.block_hash()
            })
        }) {
            return Err(StorageError::CorruptData);
        }
        let commit_journal = CommitJournalGuard::begin(
            self.network,
            "commit",
            snapshot.height,
            appended_block.map(|(_, block)| block.header.block_hash()),
        )?;
        let snapshot_value = bincode::serialize(snapshot).map_err(|_| StorageError::CorruptData)?;
        let serialized_utxos = if appended_block.is_none() {
            Some(serialize_utxos_for_snapshot(utxos)?)
        } else {
            None
        };

        let archive_append = if let Some((height, block)) = appended_block {
            if block.header.network_id != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            if self.load_block_record(block.header.block_hash())?.is_some() {
                None
            } else {
                let archive_hint = self.archive_append_file_hint()?;
                Some((
                    height,
                    block,
                    self.block_store
                        .append_block_with_minimum_file_number(block, archive_hint)?,
                ))
            }
        } else {
            None
        };

        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            if let Some((height, block, location)) = archive_append {
                write_block_archive(&mut txn, state, self.network, height, block, location)?;
                #[cfg(test)]
                maybe_inject_commit_fault(CommitFaultPoint::AfterArchiveWrite)?;
            }
            if let Some(undo) = appended_undo {
                let undo_value = encode_block_undo(self.network, undo)?;
                txn.put(
                    state.block_undos,
                    &undo.block_hash,
                    &undo_value,
                    WriteFlags::empty(),
                )?;
            }
            if let Some((height, block)) = appended_block {
                txn.put(
                    state.block_heights,
                    &height_key(height),
                    &block.header.block_hash(),
                    WriteFlags::empty(),
                )?;
                // A block can already be archived after a prior reorg. Its
                // height index becomes canonical again on reconnect, so the
                // archive flag must change in the same transaction.
                update_main_chain_flag(&mut txn, state, block.header.block_hash(), true)?;
                // So must the txid index: while this block was off the
                // chain, a competing block holding the same transaction may
                // have taken the txid entry.
                write_txid_index_for_block(&mut txn, height, state, block)?;
            }
            txn.put(
                state.meta,
                &SNAPSHOT_KEY,
                &snapshot_value,
                WriteFlags::empty(),
            )?;
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::AfterSnapshotWrite)?;
            if let Some((_, block)) = appended_block {
                apply_utxo_delta(&mut txn, state, self.network, block, appended_undo)?;
            } else if let Some(serialized_utxos) = &serialized_utxos {
                clear_db(&mut txn, state.utxos)?;
                for (key, value) in serialized_utxos {
                    txn.put(
                        state.utxos,
                        &key.as_slice(),
                        &value.as_slice(),
                        WriteFlags::empty(),
                    )?;
                }
                let integrity =
                    integrity_for_serialized_utxos(self.network, snapshot, serialized_utxos)?;
                store_utxo_integrity_in_txn(&mut txn, state, &integrity)?;
                rebuild_height_index(&mut txn, state, snapshot.tip_hash)?;
            }
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::AfterStateWrite)?;
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::BeforeCommit)?;
            txn.commit()?;
            Ok(())
        })?;
        commit_journal.finish();
        Ok(())
    }

    /// Atomically persists a contiguous, fully validated historical block batch.
    ///
    /// Live-tip operation continues to use `commit_chainstate_with_undo`; this
    /// method only reduces LMDB transaction overhead during linear initial sync.
    pub fn commit_chainstate_batch_with_undos(
        &self,
        snapshot: &ChainstateSnapshot,
        appended_blocks: &[(u64, &Block)],
        appended_undos: &[BlockUndoRecord],
    ) -> Result<(), StorageError> {
        if appended_blocks.is_empty()
            || appended_blocks.len() != appended_undos.len()
            || appended_blocks.last().map(|(height, _)| *height) != Some(snapshot.height)
        {
            return Err(StorageError::CorruptData);
        }
        for (index, ((height, block), undo)) in
            appended_blocks.iter().zip(appended_undos).enumerate()
        {
            if block.header.network_id != self.network
                || block.header.height != *height
                || undo.height != *height
                || undo.block_hash != block.header.block_hash()
                || (index > 0
                    && appended_blocks[index - 1].1.header.block_hash()
                        != block.header.previous_block_hash)
            {
                return Err(StorageError::CorruptData);
            }
        }

        let final_hash = appended_blocks
            .last()
            .map(|(_, block)| block.header.block_hash());
        let commit_journal = CommitJournalGuard::begin(
            self.network,
            "initial-sync-batch",
            snapshot.height,
            final_hash,
        )?;
        let snapshot_value = bincode::serialize(snapshot).map_err(|_| StorageError::CorruptData)?;
        let mut archive_appends = Vec::with_capacity(appended_blocks.len());
        let mut archive_hint = self.archive_append_file_hint()?;
        for (height, block) in appended_blocks {
            if self.load_block_record(block.header.block_hash())?.is_none() {
                let location = self
                    .block_store
                    .append_block_with_minimum_file_number(block, archive_hint)?;
                archive_hint = Some(location.file_number);
                archive_appends.push((*height, *block, location));
            }
        }

        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            for (height, block, location) in &archive_appends {
                write_block_archive(&mut txn, state, self.network, *height, block, *location)?;
            }
            for undo in appended_undos {
                let value = encode_block_undo(self.network, undo)?;
                txn.put(
                    state.block_undos,
                    &undo.block_hash,
                    &value,
                    WriteFlags::empty(),
                )?;
            }
            for ((height, block), undo) in appended_blocks.iter().zip(appended_undos) {
                txn.put(
                    state.block_heights,
                    &height_key(*height),
                    &block.header.block_hash(),
                    WriteFlags::empty(),
                )?;
                update_main_chain_flag(&mut txn, state, block.header.block_hash(), true)?;
                write_txid_index_for_block(&mut txn, *height, state, block)?;
                apply_utxo_delta(&mut txn, state, self.network, block, Some(undo))?;
            }
            txn.put(
                state.meta,
                &SNAPSHOT_KEY,
                &snapshot_value,
                WriteFlags::empty(),
            )?;
            txn.commit()?;
            Ok(())
        })?;
        commit_journal.finish();
        Ok(())
    }

    /// Replaces the canonical chainstate image and rebuilds the raw archive from
    /// the supplied canonical block list.
    pub fn replace_chainstate(
        &self,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
        blocks: &[Block],
    ) -> Result<(), StorageError> {
        self.replace_chainstate_with_undos(snapshot, utxos, blocks, &[])
    }

    /// Replaces canonical state and persists the bounded rollback window.
    pub fn replace_chainstate_with_undos(
        &self,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
        blocks: &[Block],
        block_undos: &[BlockUndoRecord],
    ) -> Result<(), StorageError> {
        let blocks_by_hash = blocks
            .iter()
            .map(|block| (block.header.block_hash(), block.header.height))
            .collect::<BTreeMap<_, _>>();
        for undo in block_undos {
            if undo.height == 0
                || blocks_by_hash.get(&undo.block_hash) != Some(&undo.height)
                || blocks_by_hash
                    .get(&undo.previous_tip_hash)
                    .copied()
                    .is_none_or(|height| height.saturating_add(1) != undo.height)
                || undo
                    .previous_tip
                    .as_ref()
                    .is_none_or(|header| header.block_hash() != undo.previous_tip_hash)
            {
                return Err(StorageError::CorruptData);
            }
        }
        let commit_journal = CommitJournalGuard::begin(
            self.network,
            "replace",
            snapshot.height,
            Some(snapshot.tip_hash),
        )?;
        let snapshot_value = bincode::serialize(snapshot).map_err(|_| StorageError::CorruptData)?;
        let serialized_utxos = serialize_utxos_for_snapshot(utxos)?;
        let reset_prune_state = bincode::serialize(&PruneState::new(self.network))
            .map_err(|_| StorageError::CorruptData)?;
        let old_file_numbers = self.block_store.existing_file_numbers()?;

        // Never delete the archive that the current LMDB snapshot references
        // before the replacement transaction commits. Stage in a disjoint file
        // range; a failed write or crash leaves the old index and files intact.
        let first_staged_file = self
            .block_store
            .highest_file_number()?
            .map(|number| number.checked_add(1).ok_or(StorageError::CorruptData))
            .transpose()?
            .unwrap_or(0);
        let mut file_hint = Some(first_staged_file);
        let mut staged_file_numbers = BTreeSet::new();
        let mut archived = Vec::with_capacity(blocks.len());
        for block in blocks {
            if block.header.network_id != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            let location = self
                .block_store
                .append_block_with_minimum_file_number(block, file_hint)?;
            file_hint = Some(location.file_number);
            staged_file_numbers.insert(location.file_number);
            archived.push((block.header.height, location));
        }
        self.block_store.sync_files(&staged_file_numbers)?;

        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            clear_db(&mut txn, state.blocks)?;
            clear_db(&mut txn, state.block_heights)?;
            clear_db(&mut txn, state.block_transactions)?;
            clear_db(&mut txn, state.block_undos)?;
            clear_db(&mut txn, state.block_files)?;
            clear_db(&mut txn, state.block_file_members)?;
            clear_db(&mut txn, state.transactions)?;
            clear_db(&mut txn, state.utxos)?;
            txn.put(
                state.meta,
                &PRUNE_STATE_KEY,
                &reset_prune_state,
                WriteFlags::empty(),
            )?;
            for ((height, location), block) in archived.iter().zip(blocks.iter()) {
                write_block_archive(&mut txn, state, self.network, *height, block, *location)?;
            }
            for undo in block_undos {
                let value = encode_block_undo(self.network, undo)?;
                txn.put(
                    state.block_undos,
                    &undo.block_hash,
                    &value,
                    WriteFlags::empty(),
                )?;
            }
            txn.put(
                state.meta,
                &SNAPSHOT_KEY,
                &snapshot_value,
                WriteFlags::empty(),
            )?;
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::AfterSnapshotWrite)?;
            for (key, value) in &serialized_utxos {
                txn.put(
                    state.utxos,
                    &key.as_slice(),
                    &value.as_slice(),
                    WriteFlags::empty(),
                )?;
            }
            let integrity =
                integrity_for_serialized_utxos(self.network, snapshot, &serialized_utxos)?;
            store_utxo_integrity_in_txn(&mut txn, state, &integrity)?;
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::AfterStateWrite)?;
            #[cfg(test)]
            maybe_inject_commit_fault(CommitFaultPoint::BeforeCommit)?;
            txn.commit()?;
            Ok(())
        })?;
        commit_journal.finish();
        // Only remove the archive files that existed before this replacement.
        // Unindexed files from failed writes or operator recovery are not
        // silently deleted on startup; retaining extra bytes is safer.
        if let Err(err) = self.cleanup_unreferenced_block_files(&old_file_numbers) {
            eprintln!("deferred old block-file cleanup: {err}");
        }
        Ok(())
    }

    fn cleanup_unreferenced_block_files(&self, candidates: &[u64]) -> Result<(), StorageError> {
        let referenced = {
            let state = self.state.read().expect("database lock poisoned");
            let txn = state.env.begin_ro_txn()?;
            let mut cursor = txn.open_ro_cursor(state.blocks)?;
            let mut referenced = BTreeSet::new();
            for (_, value) in cursor.iter() {
                let record: BlockArchiveRecord = deserialize_record(value)?;
                referenced.insert(record.file_number);
            }
            referenced
        };
        for &file_number in candidates {
            if !referenced.contains(&file_number) {
                self.block_store.delete_file(file_number)?;
            }
        }
        Ok(())
    }

    pub fn upsert_peer(&self, record: &PeerRecord) -> Result<(), StorageError> {
        let key = record.remote_addr.as_bytes().to_vec();
        let value = bincode::serialize(record).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Peers, &key, &value)
    }

    pub fn load_peer(&self, remote_addr: &str) -> Result<Option<PeerRecord>, StorageError> {
        match self.get(Dataset::Peers, remote_addr.as_bytes())? {
            Some(bytes) => deserialize_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    pub fn list_peers(&self) -> Result<Vec<PeerRecord>, StorageError> {
        let mut peers = Vec::new();
        for (_, value) in self.entries(Dataset::Peers)? {
            peers.push(deserialize_record(&value)?);
        }
        Ok(peers)
    }

    pub fn upsert_address(&self, record: &AddressRecord) -> Result<(), StorageError> {
        let key = record.address.as_bytes().to_vec();
        let value = bincode::serialize(record).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Addresses, &key, &value)
    }

    pub fn list_addresses(&self) -> Result<Vec<AddressRecord>, StorageError> {
        let mut addresses = Vec::new();
        for (_, value) in self.entries(Dataset::Addresses)? {
            addresses.push(deserialize_record(&value)?);
        }
        Ok(addresses)
    }

    pub fn upsert_peer_health(&self, record: &PeerHealthRecord) -> Result<(), StorageError> {
        self.upsert_peer_health_capped(record, MAX_PEER_HEALTH_RECORDS, PEER_HEALTH_PRUNE_TARGET)
    }

    /// Inserts or updates one peer-health row. When a new key would exceed
    /// `max_records`, the least recently active non-anchor rows are removed
    /// first, down to `prune_target`, in the same write transaction.
    fn upsert_peer_health_capped(
        &self,
        record: &PeerHealthRecord,
        max_records: usize,
        prune_target: usize,
    ) -> Result<(), StorageError> {
        let key = record.remote_addr.as_bytes().to_vec();
        let value = bincode::serialize(record).map_err(|_| StorageError::CorruptData)?;
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            let db = state.peer_health;
            let is_new = match txn.get(db, &key) {
                Ok(_) => false,
                Err(LmdbError::NotFound) => true,
                Err(err) => return Err(err.into()),
            };
            if is_new {
                let mut rows = Vec::new();
                {
                    let mut cursor = txn.open_ro_cursor(db)?;
                    for (row_key, row_value) in cursor.iter() {
                        let (activity, anchor) = deserialize_peer_health_record(row_value)
                            .map(|row| (peer_health_last_activity(&row), row.is_anchor))
                            .unwrap_or((0, false));
                        rows.push((activity, anchor, row_key.to_vec()));
                    }
                }
                if rows.len() >= max_records {
                    // Rows to drop so the table holds `keep` rows after this
                    // insert; anchors are never dropped, so it may hold more.
                    let keep = prune_target.min(max_records.saturating_sub(1)).max(1);
                    let excess = (rows.len() + 1).saturating_sub(keep);
                    rows.retain(|(_, anchor, _)| !anchor);
                    rows.sort_unstable();
                    for (_, _, row_key) in rows.into_iter().take(excess) {
                        txn.del(db, &row_key, None)?;
                    }
                }
            }
            txn.put(db, &key, &value, WriteFlags::empty())?;
            txn.commit()?;
            Ok(())
        })
    }

    pub fn load_peer_health(
        &self,
        remote_addr: &str,
    ) -> Result<Option<PeerHealthRecord>, StorageError> {
        match self.get(Dataset::PeerHealth, remote_addr.as_bytes())? {
            Some(bytes) => deserialize_peer_health_record(&bytes).map(Some),
            None => Ok(None),
        }
    }

    pub fn list_peer_health(&self) -> Result<Vec<PeerHealthRecord>, StorageError> {
        let mut records = Vec::new();
        for (_, value) in self.entries(Dataset::PeerHealth)? {
            records.push(deserialize_peer_health_record(&value)?);
        }
        Ok(records)
    }

    pub fn mark_runtime_started(&self) -> Result<(), StorageError> {
        let now = current_unix_seconds();
        self.update_runtime_state(|state| {
            state.last_clean_shutdown = false;
            state.last_runtime_started_unix = now;
        })
        .map(|_| ())
    }

    pub fn mark_clean_shutdown(&self) -> Result<(), StorageError> {
        let now = current_unix_seconds();
        self.update_runtime_state(|state| {
            state.last_clean_shutdown = true;
            state.last_shutdown_unix = now;
        })
        .map(|_| ())
    }

    fn ensure_schema_version(&self) -> Result<(), StorageError> {
        match self.get(Dataset::Meta, SCHEMA_VERSION_KEY)? {
            Some(bytes) => {
                let bytes: [u8; 4] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| StorageError::CorruptData)?;
                let found = u32::from_le_bytes(bytes);
                if found != STORAGE_SCHEMA_VERSION {
                    return Err(StorageError::SchemaVersionMismatch {
                        expected: STORAGE_SCHEMA_VERSION,
                        found,
                    });
                }
            }
            None => {
                self.put(
                    Dataset::Meta,
                    SCHEMA_VERSION_KEY,
                    &STORAGE_SCHEMA_VERSION.to_le_bytes(),
                )?;
            }
        }
        Ok(())
    }

    fn ensure_runtime_state(&self) -> Result<(), StorageError> {
        if self.load_runtime_state()?.is_some() {
            return Ok(());
        }
        let value = bincode::serialize(&StorageRuntimeState {
            last_clean_shutdown: true,
            last_runtime_started_unix: 0,
            last_shutdown_unix: 0,
            last_recovery_check_unix: 0,
        })
        .map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, STORAGE_RUNTIME_STATE_KEY, &value)?;
        Ok(())
    }

    /// Builds the prune file index once for older databases. The index is fully
    /// derivable from block archive metadata, so adding it does not invalidate an
    /// otherwise compatible chainstate database.
    fn ensure_prune_index(&self) -> Result<(), StorageError> {
        if let Some(bytes) = self.get(Dataset::Meta, PRUNE_INDEX_VERSION_KEY)? {
            let bytes: [u8; 4] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| StorageError::CorruptData)?;
            if u32::from_le_bytes(bytes) != PRUNE_INDEX_FORMAT_VERSION {
                return Err(StorageError::CorruptData);
            }
            let _ = self.load_prune_state()?;
            return Ok(());
        }

        let records = self.list_block_records()?;
        let mut manifests = BTreeMap::<u64, BlockFileManifest>::new();
        let mut members = Vec::<([u8; 16], [u8; 48])>::new();
        let mut file_prune_mix = BTreeMap::<u64, (bool, bool)>::new();
        let mut prune_state = PruneState::new(self.network);

        for record in &records {
            let mix = file_prune_mix.entry(record.file_number).or_default();
            if record.pruned {
                mix.0 = true;
                prune_state.pruned_blocks_total = prune_state.pruned_blocks_total.saturating_add(1);
                prune_state.reclaimed_bytes_total = prune_state
                    .reclaimed_bytes_total
                    .saturating_add(record.file_location().record_length());
                prune_state.highest_pruned_height = Some(
                    prune_state
                        .highest_pruned_height
                        .map_or(record.height, |height| height.max(record.height)),
                );
                continue;
            }
            mix.1 = true;
            let bytes = record.file_location().record_length();
            prune_state.retained_raw_bytes = prune_state.retained_raw_bytes.saturating_add(bytes);
            let manifest = manifests
                .entry(record.file_number)
                .or_insert(BlockFileManifest {
                    format_version: PRUNE_INDEX_FORMAT_VERSION,
                    file_number: record.file_number,
                    min_height: record.height,
                    max_height: record.height,
                    block_count: 0,
                    archive_bytes: 0,
                });
            manifest.min_height = manifest.min_height.min(record.height);
            manifest.max_height = manifest.max_height.max(record.height);
            manifest.block_count = manifest.block_count.saturating_add(1);
            manifest.archive_bytes = manifest.archive_bytes.saturating_add(bytes);
            members.push((
                block_file_member_key(record.file_number, record.record_offset),
                record.block_hash,
            ));
        }

        // Previous versions could commit `pruned = true` and then crash before
        // unlinking the file. Every all-pruned file is safe to retry; NotFound is
        // intentionally treated as success.
        prune_state.pending_delete_files = file_prune_mix
            .into_iter()
            .filter_map(|(file_number, (has_pruned, has_unpruned))| {
                (has_pruned && !has_unpruned).then_some(file_number)
            })
            .collect();
        members.sort_unstable_by_key(|(key, _)| *key);
        if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(StorageError::CorruptData);
        }

        let prune_state_value =
            bincode::serialize(&prune_state).map_err(|_| StorageError::CorruptData)?;
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            clear_db(&mut txn, state.block_files)?;
            clear_db(&mut txn, state.block_file_members)?;
            for manifest in manifests.values() {
                let value = bincode::serialize(manifest).map_err(|_| StorageError::CorruptData)?;
                txn.put(
                    state.block_files,
                    &block_file_key(manifest.file_number),
                    &value,
                    WriteFlags::empty(),
                )?;
            }
            for (key, block_hash) in &members {
                txn.put(
                    state.block_file_members,
                    key,
                    block_hash,
                    WriteFlags::empty(),
                )?;
            }
            txn.put(
                state.meta,
                &PRUNE_STATE_KEY,
                &prune_state_value,
                WriteFlags::empty(),
            )?;
            txn.put(
                state.meta,
                &PRUNE_INDEX_VERSION_KEY,
                &PRUNE_INDEX_FORMAT_VERSION.to_le_bytes(),
                WriteFlags::empty(),
            )?;
            txn.commit()?;
            Ok(())
        })
    }

    fn save_prune_state(&self, prune_state: &PruneState) -> Result<(), StorageError> {
        if !prune_state.is_valid_for(self.network) {
            return Err(StorageError::CorruptData);
        }
        let value = bincode::serialize(prune_state).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, PRUNE_STATE_KEY, &value)
    }

    fn retry_pending_prune_deletions(&self) -> Result<(), StorageError> {
        let mut prune_state = self.load_prune_state()?;
        if prune_state.pending_delete_files.is_empty() {
            return Ok(());
        }
        self.validate_pending_prune_deletions(&prune_state)?;
        self.delete_pending_prune_files(&mut prune_state);
        self.save_prune_state(&prune_state)
    }

    fn validate_pending_prune_deletions(
        &self,
        prune_state: &PruneState,
    ) -> Result<(), StorageError> {
        if prune_state.pending_delete_files.is_empty() {
            return Ok(());
        }

        let pending = prune_state
            .pending_delete_files
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        for record in self.list_block_records()? {
            if pending.contains(&record.file_number) {
                if record.network != self.network || !record.pruned {
                    return Err(StorageError::CorruptData);
                }
                seen.insert(record.file_number);
            }
        }
        if seen != pending {
            return Err(StorageError::CorruptData);
        }

        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        for file_number in pending {
            let file_key = block_file_key(file_number);
            match txn.get(state.block_files, &file_key) {
                Err(LmdbError::NotFound) => {}
                Ok(_) => return Err(StorageError::CorruptData),
                Err(err) => return Err(StorageError::Lmdb(err)),
            }
            let mut cursor = txn.open_ro_cursor(state.block_file_members)?;
            if !cursor_prefix_entries(&mut cursor, &file_key)?.is_empty() {
                return Err(StorageError::CorruptData);
            }
        }
        Ok(())
    }

    fn delete_pending_prune_files(&self, prune_state: &mut PruneState) -> Vec<u64> {
        let mut deleted = Vec::new();
        let mut pending = Vec::new();
        let mut errors = Vec::new();
        for file_number in prune_state.pending_delete_files.iter().copied() {
            match self.block_store.delete_file(file_number) {
                Ok(()) => deleted.push(file_number),
                Err(err) => {
                    pending.push(file_number);
                    errors.push(format!("blk{file_number:05}.dat: {err}"));
                }
            }
        }
        prune_state.pending_delete_files = pending;
        prune_state.last_error = if errors.is_empty() {
            None
        } else {
            Some(bounded_prune_error(errors.join("; ")))
        };
        deleted
    }

    fn list_block_file_manifests(&self) -> Result<Vec<BlockFileManifest>, StorageError> {
        let mut manifests = Vec::new();
        for (key, value) in self.entries(Dataset::BlockFiles)? {
            let manifest: BlockFileManifest = deserialize_record(&value)?;
            if manifest.format_version != PRUNE_INDEX_FORMAT_VERSION
                || key != block_file_key(manifest.file_number)
                || manifest.block_count == 0
                || manifest.archive_bytes == 0
                || manifest.min_height > manifest.max_height
            {
                return Err(StorageError::CorruptData);
            }
            manifests.push(manifest);
        }
        manifests.sort_unstable_by_key(|manifest| manifest.file_number);
        Ok(manifests)
    }

    fn load_manifest_records(
        &self,
        manifest: &BlockFileManifest,
    ) -> Result<Vec<BlockArchiveRecord>, StorageError> {
        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(state.block_file_members)?;
        let prefix = block_file_key(manifest.file_number);
        let mut records = Vec::new();
        for (key, value) in cursor_prefix_entries(&mut cursor, &prefix)? {
            if key.len() != 16 || value.len() != 48 {
                return Err(StorageError::CorruptData);
            }
            let block_hash: [u8; 48] = value.try_into().map_err(|_| StorageError::CorruptData)?;
            let raw = txn
                .get(state.blocks, &block_hash)
                .map_err(|err| match err {
                    LmdbError::NotFound => StorageError::IncompleteBlockHistory,
                    other => StorageError::Lmdb(other),
                })?;
            let record: BlockArchiveRecord = deserialize_record(raw)?;
            if record.network != self.network
                || record.block_hash != block_hash
                || record.file_number != manifest.file_number
                || record.pruned
                || block_file_member_key(record.file_number, record.record_offset) != key
            {
                return Err(StorageError::CorruptData);
            }
            records.push(record);
        }
        records.sort_unstable_by_key(|record| record.record_offset);
        let block_count = u64::try_from(records.len()).map_err(|_| StorageError::CorruptData)?;
        let archive_bytes = records.iter().fold(0u64, |total, record| {
            total.saturating_add(record.file_location().record_length())
        });
        let min_height = records.iter().map(|record| record.height).min();
        let max_height = records.iter().map(|record| record.height).max();
        if block_count != manifest.block_count
            || archive_bytes != manifest.archive_bytes
            || min_height != Some(manifest.min_height)
            || max_height != Some(manifest.max_height)
        {
            return Err(StorageError::CorruptData);
        }
        Ok(records)
    }

    fn ensure_storage_metadata(&self) -> Result<(), StorageError> {
        let now = current_unix_seconds();
        let expected = expected_storage_metadata(self.network, now);
        match self.load_storage_metadata()? {
            Some(mut existing) => {
                if existing.storage_magic != expected.storage_magic {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "storage_magic",
                    });
                }
                if existing.network_magic != expected.network_magic {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "network_magic",
                    });
                }
                if existing.network_name != expected.network_name {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "network_name",
                    });
                }
                if existing.chain_id != expected.chain_id {
                    return Err(StorageError::StorageMetadataMismatch { field: "chain_id" });
                }
                if existing.genesis_hash != expected.genesis_hash {
                    return Err(StorageError::PersistedGenesisMismatch);
                }
                if existing.genesis_block_id != expected.genesis_block_id {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "genesis_block_id",
                    });
                }
                if existing.database_schema_version != expected.database_schema_version {
                    return Err(StorageError::SchemaVersionMismatch {
                        expected: expected.database_schema_version,
                        found: existing.database_schema_version,
                    });
                }
                if existing.software_storage_version != expected.software_storage_version {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "software_storage_version",
                    });
                }
                existing.last_opened_unix = now;
                let value = bincode::serialize(&existing).map_err(|_| StorageError::CorruptData)?;
                self.put(Dataset::Meta, STORAGE_METADATA_KEY, &value)?;
            }
            None => {
                if self.has_prelaunch_state_without_metadata()? {
                    return Err(StorageError::StorageMetadataMismatch {
                        field: "prelaunch_storage_layout",
                    });
                }
                let value = bincode::serialize(&expected).map_err(|_| StorageError::CorruptData)?;
                self.put(Dataset::Meta, STORAGE_METADATA_KEY, &value)?;
            }
        }
        Ok(())
    }

    fn has_prelaunch_state_without_metadata(&self) -> Result<bool, StorageError> {
        for dataset in [
            Dataset::Meta,
            Dataset::Blocks,
            Dataset::BlockHeights,
            Dataset::BlockTransactions,
            Dataset::BlockUndos,
            Dataset::BlockFiles,
            Dataset::BlockFileMembers,
            Dataset::Transactions,
            Dataset::Utxos,
            Dataset::Peers,
            Dataset::Addresses,
            Dataset::PeerHealth,
        ] {
            if !self.entries(dataset)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(self.block_store.highest_file_number()?.is_some())
    }

    fn run_startup_consistency_checks(&self) -> Result<(), StorageError> {
        let journal_path = path::storage_commit_journal_path(self.network);
        let journal_present = journal_path.exists();
        let runtime_state = self.load_runtime_state()?.unwrap_or(StorageRuntimeState {
            last_clean_shutdown: true,
            last_runtime_started_unix: 0,
            last_shutdown_unix: 0,
            last_recovery_check_unix: 0,
        });
        if runtime_state.last_clean_shutdown && !journal_present {
            return Ok(());
        }

        self.verify_persisted_chainstate_consistency()?;
        if journal_present {
            let _ = fs::remove_file(&journal_path);
        }
        let now = current_unix_seconds();
        self.update_runtime_state(|state| {
            state.last_clean_shutdown = true;
            state.last_recovery_check_unix = now;
        })?;
        Ok(())
    }

    fn verify_or_initialize_utxo_integrity(&self) -> Result<(), StorageError> {
        let snapshot = self.load_chainstate_snapshot()?;
        let stored = self
            .get(Dataset::Meta, UTXO_INTEGRITY_KEY)?
            .map(|bytes| deserialize_record::<UtxoIntegrityRecord>(&bytes))
            .transpose()?;
        let actual = {
            let state = self.state.read().expect("database lock poisoned");
            let txn = state.env.begin_ro_txn()?;
            let mut actual = UtxoIntegrityRecord::empty(self.network);
            if let Some(snapshot) = &snapshot {
                actual.bind_tip(snapshot);
            }
            let mut cursor = txn.open_ro_cursor(state.utxos)?;
            for (key, value) in cursor.iter() {
                validate_serialized_utxo(self.network, key, value)?;
                actual.add(key, value)?;
            }
            actual
        };
        if stored.is_none() && snapshot.is_some() {
            // A pre-integrity archival database may be migrated only after a
            // complete canonical replay. Pruned history cannot establish the
            // provenance of old unspent outputs, so it must resync instead.
            if self
                .list_block_records()?
                .iter()
                .any(|record| record.main_chain && record.pruned)
            {
                return Err(StorageError::LegacyPrunedStateRequiresResync);
            }
            self.verify_persisted_chainstate_consistency()?;
        }
        match stored {
            Some(expected) if expected == actual => Ok(()),
            Some(_) => Err(StorageError::CorruptData),
            None if snapshot.is_none() && actual.count != 0 => Err(StorageError::CorruptData),
            None => {
                let bytes = bincode::serialize(&actual).map_err(|_| StorageError::CorruptData)?;
                self.put(Dataset::Meta, UTXO_INTEGRITY_KEY, &bytes)
            }
        }
    }

    fn verify_persisted_undo_integrity(&self) -> Result<(), StorageError> {
        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(state.block_undos)?;
        for (key, value) in cursor.iter() {
            if key.len() != 48 {
                return Err(StorageError::CorruptData);
            }
            if !value.starts_with(UNDO_RECORD_MAGIC) {
                return Err(StorageError::LegacyUndoRequiresResync);
            }
            let undo = decode_block_undo(self.network, value)?;
            let block_bytes = txn.get(state.blocks, &key).map_err(|error| match error {
                LmdbError::NotFound => StorageError::CorruptData,
                other => StorageError::Lmdb(other),
            })?;
            let block: BlockArchiveRecord = deserialize_record(block_bytes)?;
            if undo.block_hash != key
                || undo.height == 0
                || undo.height != block.height
                || block.network != self.network
                || undo.previous_tip_hash != block.previous_block_hash
                || undo.previous_tip.as_ref().is_none_or(|header| {
                    header.block_hash() != undo.previous_tip_hash
                        || header.height.checked_add(1) != Some(undo.height)
                        || header.network_id != self.network
                })
                || undo
                    .block_undo
                    .spent
                    .iter()
                    .chain(&undo.block_undo.created)
                    .any(|entry| entry.network != self.network)
            {
                return Err(StorageError::CorruptData);
            }
        }
        Ok(())
    }

    fn verify_persisted_chainstate_consistency(&self) -> Result<(), StorageError> {
        let snapshot = self.load_chainstate_snapshot()?;
        let mut main_chain_records = self
            .list_block_records()?
            .into_iter()
            .filter(|record| record.main_chain)
            .collect::<Vec<_>>();
        main_chain_records.sort_by_key(|record| record.height);
        let tip_record = main_chain_records.last().cloned();
        match (snapshot, tip_record) {
            (None, None) => Ok(()),
            (Some(snapshot), Some(record)) => {
                if snapshot.height != record.height || snapshot.tip_hash != record.block_hash {
                    return Err(StorageError::PersistedTipMismatch);
                }
                if main_chain_records.len() != snapshot.height as usize + 1 {
                    return Err(StorageError::IncompleteBlockHistory);
                }
                if snapshot.tip_header.as_ref().is_some_and(|header| {
                    header.block_hash() != snapshot.tip_hash || header.height != snapshot.height
                }) {
                    return Err(StorageError::PersistedTipMismatch);
                }

                if main_chain_records.iter().any(|record| record.pruned) {
                    self.verify_pruned_chain_metadata(&main_chain_records)?;
                    if self
                        .load_utxos()?
                        .iter()
                        .any(|entry| entry.network != self.network)
                    {
                        return Err(StorageError::CrossNetworkReplay);
                    }
                    return Ok(());
                }

                // An archival dirty-start recovery replays canonical history from
                // genesis so we verify the persisted UTXO table against the
                // blocks themselves instead of trusting the snapshot alone.
                let mut replay = crate::chainstate::Chainstate::fresh(self.network);
                let hardcoded_genesis = genesis::genesis_state(self.network).block;
                for (expected_height, record) in main_chain_records.iter().enumerate() {
                    let expected_height = expected_height as u64;
                    if record.height != expected_height {
                        return Err(StorageError::IncompleteBlockHistory);
                    }
                    let indexed_hash = self
                        .load_block_hash_by_height(expected_height)?
                        .ok_or(StorageError::IncompleteBlockHistory)?;
                    if indexed_hash != record.block_hash {
                        return Err(StorageError::PersistedTipMismatch);
                    }
                    let block = self
                        .load_block(record.block_hash)?
                        .ok_or(StorageError::IncompleteBlockHistory)?;
                    if block.header.block_hash() != record.block_hash
                        || block.header.height != expected_height
                    {
                        return Err(StorageError::CorruptData);
                    }
                    if expected_height == 0 {
                        if block.header != hardcoded_genesis.header
                            || block.transactions != hardcoded_genesis.transactions
                        {
                            return Err(StorageError::PersistedGenesisMismatch);
                        }
                        continue;
                    }
                    replay
                        .connect_block(&block)
                        .map_err(|_| StorageError::CorruptData)?;
                }

                if replay.height != snapshot.height || replay.tip_hash != snapshot.tip_hash {
                    return Err(StorageError::PersistedTipMismatch);
                }
                if snapshot
                    .tip_header
                    .as_ref()
                    .is_some_and(|header| replay.tip.as_ref() != Some(header))
                {
                    return Err(StorageError::PersistedTipMismatch);
                }
                if replay.adaptive_block_limit_state() != snapshot.adaptive_block_limit {
                    return Err(StorageError::CorruptData);
                }

                let mut persisted_utxos = self.load_utxos()?;
                if persisted_utxos
                    .iter()
                    .any(|entry| entry.network != self.network)
                {
                    return Err(StorageError::CrossNetworkReplay);
                }
                let mut rebuilt_utxos = replay.utxo_entries().cloned().collect::<Vec<_>>();
                sort_utxos_for_consistency_check(&mut persisted_utxos);
                sort_utxos_for_consistency_check(&mut rebuilt_utxos);
                if persisted_utxos != rebuilt_utxos {
                    return Err(StorageError::CorruptData);
                }
                Ok(())
            }
            _ => Err(StorageError::IncompleteBlockHistory),
        }
    }

    fn verify_pruned_chain_metadata(
        &self,
        records: &[BlockArchiveRecord],
    ) -> Result<(), StorageError> {
        let hardcoded_genesis = genesis::genesis_state(self.network).block;
        let mut previous_hash = [0u8; 48];
        let mut expected_chainwork = BigUint::from(0u8);
        let context_len = (POW_AVERAGING_WINDOW_BLOCKS + POW_MEDIAN_WINDOW_BLOCKS) as usize;
        let mut previous_headers = Vec::<Block>::with_capacity(context_len);

        for (expected_height, record) in records.iter().enumerate() {
            let expected_height = expected_height as u64;
            if record.height != expected_height || record.network != self.network {
                return Err(StorageError::IncompleteBlockHistory);
            }
            let header = record.header();
            if !record.fully_validated
                || !rules::is_supported_block_version(header.version, expected_height)
                || !pow::target_within_bounds(&header.difficulty_target_or_bits)
                || !pow::meets_target(&record.block_hash, &header.difficulty_target_or_bits)
                || header.block_hash() != record.block_hash
            {
                return Err(StorageError::CorruptData);
            }
            if expected_height == 0 {
                if header != hardcoded_genesis.header {
                    return Err(StorageError::PersistedGenesisMismatch);
                }
            } else {
                if record.previous_block_hash != previous_hash {
                    return Err(StorageError::IncompleteBlockHistory);
                }
                if !pow::next_block_timestamp_is_valid(&previous_headers, header.timestamp)
                    || header.difficulty_target_or_bits
                        != pow::target_for_next_block_with_timestamp(
                            self.network,
                            &previous_headers,
                            header.timestamp,
                        )
                {
                    return Err(StorageError::CorruptData);
                }
            }
            let indexed_hash = self
                .load_block_hash_by_height(expected_height)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            if indexed_hash != record.block_hash {
                return Err(StorageError::PersistedTipMismatch);
            }

            expected_chainwork += pow::block_proof_work(&record.difficulty_target_or_bits);
            if BigUint::from_bytes_be(&record.chainwork) != expected_chainwork {
                return Err(StorageError::CorruptData);
            }

            if record.pruned {
                if self.load_block(record.block_hash)?.is_some()
                    || !self.load_block_transactions(record.block_hash)?.is_empty()
                    || self.load_block_undo(record.block_hash)?.is_some()
                {
                    return Err(StorageError::CorruptData);
                }
            } else {
                let block = self
                    .load_block(record.block_hash)?
                    .ok_or(StorageError::IncompleteBlockHistory)?;
                if block.header != header || block.transactions.len() != record.tx_count as usize {
                    return Err(StorageError::CorruptData);
                }
            }
            previous_hash = record.block_hash;
            previous_headers.push(Block {
                header,
                ..Block::default()
            });
            if previous_headers.len() > context_len {
                previous_headers.remove(0);
            }
        }
        Ok(())
    }

    fn update_runtime_state<F>(&self, update: F) -> Result<StorageRuntimeState, StorageError>
    where
        F: FnOnce(&mut StorageRuntimeState),
    {
        let mut state = self.load_runtime_state()?.unwrap_or(StorageRuntimeState {
            last_clean_shutdown: true,
            last_runtime_started_unix: 0,
            last_shutdown_unix: 0,
            last_recovery_check_unix: 0,
        });
        update(&mut state);
        let value = bincode::serialize(&state).map_err(|_| StorageError::CorruptData)?;
        self.put(Dataset::Meta, STORAGE_RUNTIME_STATE_KEY, &value)?;
        Ok(state)
    }

    fn get(&self, dataset: Dataset, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        match txn.get(dataset.db(&state), &key) {
            Ok(bytes) => Ok(Some(bytes.to_vec())),
            Err(LmdbError::NotFound) => Ok(None),
            Err(err) => Err(StorageError::Lmdb(err)),
        }
    }

    fn entries(&self, dataset: Dataset) -> Result<RawEntries, StorageError> {
        let state = self.state.read().expect("database lock poisoned");
        let txn = state.env.begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(dataset.db(&state))?;
        let mut entries = Vec::new();
        for (key, value) in cursor.iter() {
            entries.push((key.to_vec(), value.to_vec()));
        }
        Ok(entries)
    }

    fn put(&self, dataset: Dataset, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.write_with_retry(|state| {
            let mut txn = state.env.begin_rw_txn()?;
            txn.put(dataset.db(state), &key, &value, WriteFlags::empty())?;
            txn.commit()?;
            Ok(())
        })
    }

    fn write_with_retry<T, F>(&self, mut op: F) -> Result<T, StorageError>
    where
        F: FnMut(&DatabaseState) -> Result<T, StorageError>,
    {
        let _writer = self.writer.lock().expect("database writer lock poisoned");
        loop {
            let guard = self.state.read().expect("database lock poisoned");
            match op(&guard) {
                Ok(value) => return Ok(value),
                Err(StorageError::Lmdb(LmdbError::MapFull)) => {
                    let next = guard.map_size.saturating_mul(2).min(MAX_MAP_SIZE);
                    if next == guard.map_size {
                        return Err(StorageError::Lmdb(LmdbError::MapFull));
                    }
                    drop(guard);
                    self.reopen(next)?;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn reopen(&self, map_size: usize) -> Result<(), StorageError> {
        let mut guard = self.state.write().expect("database lock poisoned");
        if map_size <= guard.map_size {
            return Ok(());
        }
        let state = Self::open_state(&self.path, map_size, guard.max_readers)?;
        *guard = state;
        Ok(())
    }

    fn open_state(
        path: &Path,
        map_size: usize,
        max_readers: u32,
    ) -> Result<DatabaseState, StorageError> {
        let mut builder = Environment::new();
        builder
            .set_max_readers(max_readers)
            .set_max_dbs(MAX_DBS)
            .set_map_size(map_size);
        let env = builder.open(path)?;
        let meta = env.create_db(Some(META_DB), DatabaseFlags::empty())?;
        let blocks = env.create_db(Some(BLOCKS_DB), DatabaseFlags::empty())?;
        let block_heights = env.create_db(Some(BLOCK_HEIGHTS_DB), DatabaseFlags::empty())?;
        let block_transactions =
            env.create_db(Some(BLOCK_TRANSACTIONS_DB), DatabaseFlags::empty())?;
        let block_undos = env.create_db(Some(BLOCK_UNDOS_DB), DatabaseFlags::empty())?;
        let block_files = env.create_db(Some(BLOCK_FILES_DB), DatabaseFlags::empty())?;
        let block_file_members =
            env.create_db(Some(BLOCK_FILE_MEMBERS_DB), DatabaseFlags::empty())?;
        let transactions = env.create_db(Some(TRANSACTIONS_DB), DatabaseFlags::empty())?;
        let utxos = env.create_db(Some(UTXOS_DB), DatabaseFlags::empty())?;
        let peers = env.create_db(Some(PEERS_DB), DatabaseFlags::empty())?;
        let addresses = env.create_db(Some(ADDRESSES_DB), DatabaseFlags::empty())?;
        let peer_health = env.create_db(Some(PEER_HEALTH_DB), DatabaseFlags::empty())?;
        Ok(DatabaseState {
            env,
            map_size,
            max_readers,
            meta,
            blocks,
            block_heights,
            block_transactions,
            block_undos,
            block_files,
            block_file_members,
            transactions,
            utxos,
            peers,
            addresses,
            peer_health,
        })
    }

    #[cfg(test)]
    pub fn inject_commit_fault_for_test(point: CommitFaultPoint, remaining_hits: usize) {
        let fault = COMMIT_FAULT.get_or_init(|| Mutex::new(None));
        *fault.lock().expect("commit fault mutex poisoned") = Some(CommitFault {
            point,
            remaining_hits,
        });
    }

    #[cfg(test)]
    pub fn clear_commit_fault_for_test() {
        if let Some(fault) = COMMIT_FAULT.get() {
            *fault.lock().expect("commit fault mutex poisoned") = None;
        }
    }

    fn archive_append_file_hint(&self) -> Result<Option<u64>, StorageError> {
        if self.block_store.highest_file_number()?.is_some() {
            return Ok(None);
        }

        Ok(self
            .list_block_file_manifests()?
            .into_iter()
            .map(|manifest| manifest.file_number)
            .max()
            .map(|file_number| file_number.saturating_add(1)))
    }
}

fn expected_storage_metadata(network: Network, now: u64) -> StorageMetadata {
    let genesis_hash = genesis::genesis_hash(network);
    StorageMetadata {
        storage_magic: STORAGE_MAGIC,
        network_magic: network.p2p_magic(),
        network_name: network.id().to_string(),
        chain_id: genesis_hash,
        genesis_hash,
        genesis_block_id: genesis_hash,
        database_schema_version: STORAGE_SCHEMA_VERSION,
        software_storage_version: SOFTWARE_STORAGE_VERSION,
        created_at_unix: now,
        last_opened_unix: now,
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn atomic_write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("storage.tmp");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp"));
    #[cfg(unix)]
    {
        let mut file = File::create(&tmp_path)?;
        fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, bytes)?;
    }
    fs::rename(&tmp_path, path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

impl Dataset {
    fn db(self, state: &DatabaseState) -> LmdbDatabase {
        match self {
            Dataset::Meta => state.meta,
            Dataset::Blocks => state.blocks,
            Dataset::BlockHeights => state.block_heights,
            Dataset::BlockTransactions => state.block_transactions,
            Dataset::BlockUndos => state.block_undos,
            Dataset::BlockFiles => state.block_files,
            Dataset::BlockFileMembers => state.block_file_members,
            Dataset::Transactions => state.transactions,
            Dataset::Utxos => state.utxos,
            Dataset::Peers => state.peers,
            Dataset::Addresses => state.addresses,
            Dataset::PeerHealth => state.peer_health,
        }
    }
}

#[derive(Debug)]
struct CommitJournalGuard {
    path: PathBuf,
}

impl CommitJournalGuard {
    fn begin(
        network: Network,
        operation: &str,
        height: u64,
        tip_hash: Option<[u8; 48]>,
    ) -> Result<Self, StorageError> {
        let path = path::storage_commit_journal_path(network);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = format!(
            "network={}\noperation={}\nheight={}\ntip_hash={}\nstarted_at_unix={}\n",
            network.id(),
            operation,
            height,
            tip_hash
                .map(hex::encode)
                .unwrap_or_else(|| String::from("none")),
            current_unix_seconds()
        );
        atomic_write_owner_only(&path, body.as_bytes())?;
        Ok(Self { path })
    }

    fn finish(self) {
        // The LMDB transaction has already committed. Failing this operation
        // now would make callers roll back only their in-memory state while
        // the database retains the committed block. Leave the journal in
        // place so the next startup runs a consistency check.
        #[cfg(test)]
        if let Err(err) = maybe_inject_commit_fault(CommitFaultPoint::JournalCleanup) {
            eprintln!("storage commit journal cleanup deferred: {err}");
            return;
        }
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => eprintln!(
                "storage commit journal cleanup deferred for {}: {err}",
                self.path.display()
            ),
        }
    }
}

fn write_block_archive(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    network: Network,
    height: u64,
    block: &Block,
    location: BlockFileLocation,
) -> Result<(), StorageError> {
    let block_hash = block.header.block_hash();
    if let Ok(existing) = txn.get(state.blocks, &block_hash) {
        let existing: BlockArchiveRecord = deserialize_record(existing)?;
        if existing.height == height && existing.block_hash == block_hash {
            return Ok(());
        }
        return Err(StorageError::CorruptData);
    }

    let work = pow::block_proof_work(&block.header.difficulty_target_or_bits);
    let chainwork = if height == 0 {
        work
    } else {
        let previous = load_block_record_from_txn(txn, state, block.header.previous_block_hash)?
            .ok_or(StorageError::IncompleteBlockHistory)?;
        BigUint::from_bytes_be(&previous.chainwork) + work
    };
    let persisted_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let previous_filter_header = if height == 0 {
        [0; 48]
    } else {
        load_block_record_from_txn(txn, state, block.header.previous_block_hash)?
            .ok_or(StorageError::IncompleteBlockHistory)?
            .compact_filter_header
    };
    let compact_filter = build_basic_filter(block, previous_filter_header);
    let block_record = BlockArchiveRecord {
        height,
        block_hash,
        previous_block_hash: block.header.previous_block_hash,
        network,
        version: block.header.version,
        merkle_root: block.header.merkle_root,
        witness_root: block.header.witness_root,
        timestamp: block.header.timestamp,
        difficulty_target_or_bits: block.header.difficulty_target_or_bits,
        nonce: block.header.nonce,
        file_number: location.file_number,
        record_offset: location.record_offset,
        payload_length: location.payload_length,
        raw_block_size: block.full_size_bytes() as u32,
        weight_bytes: block.weight_bytes() as u32,
        vsize_bytes: block.vsize_bytes() as u32,
        tx_count: block.transactions.len() as u32,
        fees_total_atoms: block.fees_total_atoms,
        fees_miner_atoms: block.fees_miner_atoms,
        compact_filter: compact_filter.bytes,
        compact_filter_hash: compact_filter.hash,
        compact_filter_header: compact_filter.header,
        compact_filter_element_count: compact_filter.element_count,
        chainwork: chainwork.to_bytes_be(),
        fully_validated: true,
        main_chain: true,
        pruned: false,
        persisted_unix,
    };
    let block_value = bincode::serialize(&block_record).map_err(|_| StorageError::CorruptData)?;
    txn.put(state.blocks, &block_hash, &block_value, WriteFlags::empty())?;
    txn.put(
        state.block_heights,
        &height_key(height),
        &block_hash,
        WriteFlags::empty(),
    )?;

    let mut txids = Vec::with_capacity(block.transactions.len());
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let tx_record = TransactionArchiveRecord {
            height,
            block_hash,
            tx_index: tx_index as u32,
            txid: tx.txid(),
            transaction: tx.clone(),
        };
        let archive_key = transaction_archive_key(block_hash, tx_record.tx_index);
        txids.push(archive_key.clone());
        let tx_value = bincode::serialize(&tx_record).map_err(|_| StorageError::CorruptData)?;
        txn.put(
            state.transactions,
            &archive_key,
            &tx_value,
            WriteFlags::empty(),
        )?;
        txn.put(
            state.transactions,
            &tx_record.txid,
            &tx_value,
            WriteFlags::empty(),
        )?;
    }
    let order_value = bincode::serialize(&BlockTransactionsRecord { height, txids })
        .map_err(|_| StorageError::CorruptData)?;
    txn.put(
        state.block_transactions,
        &block_hash,
        &order_value,
        WriteFlags::empty(),
    )?;
    index_unpruned_block_file(txn, state, &block_record)?;
    Ok(())
}

fn index_unpruned_block_file(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    record: &BlockArchiveRecord,
) -> Result<(), StorageError> {
    if record.pruned {
        return Err(StorageError::CorruptData);
    }
    let manifest_key = block_file_key(record.file_number);
    let mut manifest = match txn.get(state.block_files, &manifest_key) {
        Ok(bytes) => {
            let manifest: BlockFileManifest = deserialize_record(bytes)?;
            if manifest.format_version != PRUNE_INDEX_FORMAT_VERSION
                || manifest.file_number != record.file_number
            {
                return Err(StorageError::CorruptData);
            }
            manifest
        }
        Err(LmdbError::NotFound) => BlockFileManifest {
            format_version: PRUNE_INDEX_FORMAT_VERSION,
            file_number: record.file_number,
            min_height: record.height,
            max_height: record.height,
            block_count: 0,
            archive_bytes: 0,
        },
        Err(err) => return Err(StorageError::Lmdb(err)),
    };
    let member_key = block_file_member_key(record.file_number, record.record_offset);
    match txn.get(state.block_file_members, &member_key) {
        Ok(existing) if existing == record.block_hash => return Ok(()),
        Ok(_) => return Err(StorageError::CorruptData),
        Err(LmdbError::NotFound) => {}
        Err(err) => return Err(StorageError::Lmdb(err)),
    }

    let record_bytes = record.file_location().record_length();
    manifest.min_height = manifest.min_height.min(record.height);
    manifest.max_height = manifest.max_height.max(record.height);
    manifest.block_count = manifest.block_count.saturating_add(1);
    manifest.archive_bytes = manifest.archive_bytes.saturating_add(record_bytes);
    let manifest_value = bincode::serialize(&manifest).map_err(|_| StorageError::CorruptData)?;
    txn.put(
        state.block_files,
        &manifest_key,
        &manifest_value,
        WriteFlags::empty(),
    )?;
    txn.put(
        state.block_file_members,
        &member_key,
        &record.block_hash,
        WriteFlags::empty(),
    )?;

    let prune_state_bytes = txn
        .get(state.meta, &PRUNE_STATE_KEY)
        .map_err(|err| match err {
            LmdbError::NotFound => StorageError::CorruptData,
            other => StorageError::Lmdb(other),
        })?;
    let mut prune_state: PruneState = deserialize_record(prune_state_bytes)?;
    if !prune_state.is_valid_for(record.network) {
        return Err(StorageError::CorruptData);
    }
    prune_state.retained_raw_bytes = prune_state.retained_raw_bytes.saturating_add(record_bytes);
    let prune_state_value =
        bincode::serialize(&prune_state).map_err(|_| StorageError::CorruptData)?;
    txn.put(
        state.meta,
        &PRUNE_STATE_KEY,
        &prune_state_value,
        WriteFlags::empty(),
    )?;
    Ok(())
}

fn delete_block_body_indexes(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    block: &BlockArchiveRecord,
) -> Result<(), StorageError> {
    let order = match txn.get(state.block_transactions, &block.block_hash) {
        Ok(bytes) => Some(deserialize_record::<BlockTransactionsRecord>(bytes)?),
        Err(LmdbError::NotFound) => None,
        Err(err) => return Err(StorageError::Lmdb(err)),
    };

    if let Some(order) = order {
        for tx_key in order.txids {
            let indexed = match txn.get(state.transactions, &tx_key) {
                Ok(bytes) => Some(deserialize_record::<TransactionArchiveRecord>(bytes)?),
                Err(LmdbError::NotFound) => None,
                Err(err) => return Err(StorageError::Lmdb(err)),
            };
            if tx_key.len() == TRANSACTION_ARCHIVE_KEY_BYTES {
                delete_key_if_present(txn, state.transactions, &tx_key)?;
            }

            if let Some(indexed) = indexed {
                let alias = match txn.get(state.transactions, &indexed.txid) {
                    Ok(bytes) => Some(deserialize_record::<TransactionArchiveRecord>(bytes)?),
                    Err(LmdbError::NotFound) => None,
                    Err(err) => return Err(StorageError::Lmdb(err)),
                };
                if alias.is_some_and(|alias| {
                    alias.block_hash == block.block_hash && alias.tx_index == indexed.tx_index
                }) {
                    delete_key_if_present(txn, state.transactions, &indexed.txid)?;
                }
            }
        }
        delete_key_if_present(txn, state.block_transactions, &block.block_hash)?;
    }
    delete_key_if_present(txn, state.block_undos, &block.block_hash)?;
    Ok(())
}

fn delete_key_if_present(
    txn: &mut RwTransaction<'_>,
    database: LmdbDatabase,
    key: &[u8],
) -> Result<(), StorageError> {
    match txn.del(database, &key, None) {
        Ok(()) | Err(LmdbError::NotFound) => Ok(()),
        Err(err) => Err(StorageError::Lmdb(err)),
    }
}

fn utxo_entry_fingerprint(key: &[u8], value: &[u8]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(b"ATHO_PERSISTED_UTXO_ENTRY_V1");
    hasher.update((key.len() as u64).to_le_bytes());
    hasher.update(key);
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
    hasher.finalize().into()
}

fn undo_checksum(network: Network, encoded: &[u8]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(b"ATHO_PERSISTED_BLOCK_UNDO_V1");
    hasher.update(network.consensus_id().to_le_bytes());
    hasher.update((encoded.len() as u64).to_le_bytes());
    hasher.update(encoded);
    hasher.finalize().into()
}

fn encode_block_undo(network: Network, undo: &BlockUndoRecord) -> Result<Vec<u8>, StorageError> {
    let encoded = bincode::serialize(undo).map_err(|_| StorageError::CorruptData)?;
    let checksum = undo_checksum(network, &encoded);
    let mut bytes = Vec::with_capacity(UNDO_RECORD_MAGIC.len() + checksum.len() + encoded.len());
    bytes.extend_from_slice(UNDO_RECORD_MAGIC);
    bytes.extend_from_slice(&checksum);
    bytes.extend_from_slice(&encoded);
    Ok(bytes)
}

fn decode_block_undo(network: Network, bytes: &[u8]) -> Result<BlockUndoRecord, StorageError> {
    let prefix_len = UNDO_RECORD_MAGIC.len() + 48;
    if bytes.len() < prefix_len || !bytes.starts_with(UNDO_RECORD_MAGIC) {
        // Old unchecked undo records cannot safely be used in a local reorg.
        // The caller's existing recovery path preserves the old DB before a
        // full resync. Do not silently grandfather potentially damaged undo.
        return Err(StorageError::CorruptData);
    }
    let encoded = &bytes[prefix_len..];
    if bytes[UNDO_RECORD_MAGIC.len()..prefix_len] != undo_checksum(network, encoded) {
        return Err(StorageError::CorruptData);
    }
    deserialize_record(encoded)
}

fn xor_fingerprint(total: &mut [u8; 48], entry: [u8; 48]) {
    for (total_byte, entry_byte) in total.iter_mut().zip(entry) {
        *total_byte ^= entry_byte;
    }
}

fn validate_serialized_utxo(
    network: Network,
    key: &[u8],
    value: &[u8],
) -> Result<(), StorageError> {
    if key.len() != 52 || value.len() > MAX_BLOCK_SERIALIZED_BYTES.saturating_add(1024) {
        return Err(StorageError::CorruptData);
    }
    let entry: UtxoEntry = deserialize_record(value)?;
    if entry.network != network {
        return Err(StorageError::CrossNetworkReplay);
    }
    if utxo_key(entry.txid, entry.output_index) != key {
        return Err(StorageError::CorruptData);
    }
    Ok(())
}

fn load_utxo_integrity_from_txn(
    txn: &RwTransaction<'_>,
    state: &DatabaseState,
    network: Network,
) -> Result<UtxoIntegrityRecord, StorageError> {
    let value = txn
        .get(state.meta, &UTXO_INTEGRITY_KEY)
        .map_err(|error| match error {
            LmdbError::NotFound => StorageError::CorruptData,
            other => StorageError::Lmdb(other),
        })?;
    let integrity: UtxoIntegrityRecord = deserialize_record(value)?;
    if integrity.version != UTXO_INTEGRITY_VERSION || integrity.network != network {
        return Err(StorageError::CorruptData);
    }
    Ok(integrity)
}

fn store_utxo_integrity_in_txn(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    integrity: &UtxoIntegrityRecord,
) -> Result<(), StorageError> {
    let value = bincode::serialize(integrity).map_err(|_| StorageError::CorruptData)?;
    txn.put(state.meta, &UTXO_INTEGRITY_KEY, &value, WriteFlags::empty())?;
    Ok(())
}

fn integrity_for_serialized_utxos(
    network: Network,
    snapshot: &ChainstateSnapshot,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Result<UtxoIntegrityRecord, StorageError> {
    let mut integrity = UtxoIntegrityRecord::empty(network);
    integrity.bind_tip(snapshot);
    for (key, value) in entries {
        validate_serialized_utxo(network, key, value)?;
        integrity.add(key, value)?;
    }
    Ok(integrity)
}

fn apply_utxo_delta(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    network: Network,
    block: &Block,
    undo: Option<&BlockUndoRecord>,
) -> Result<(), StorageError> {
    let mut integrity = load_utxo_integrity_from_txn(txn, state, network)?;
    if (block.header.height == 0 && (integrity.height.is_some() || integrity.count != 0))
        || (block.header.height > 0
            && (integrity.height != Some(block.header.height - 1)
                || integrity.tip_hash != block.header.previous_block_hash))
    {
        return Err(StorageError::PersistedTipMismatch);
    }
    let mut expected_spent = undo.map(|undo| {
        undo.block_undo
            .spent
            .iter()
            .map(|entry| (utxo_key(entry.txid, entry.output_index), entry))
            .collect::<BTreeMap<_, _>>()
    });
    if undo.is_some_and(|undo| {
        expected_spent
            .as_ref()
            .is_some_and(|spent| spent.len() != undo.block_undo.spent.len())
    }) {
        return Err(StorageError::CorruptData);
    }
    let mut created_this_block = BTreeSet::new();
    for tx in &block.transactions {
        for input in &tx.inputs {
            let key = utxo_key(input.previous_txid, input.output_index);
            let old = txn
                .get(state.utxos, &key.as_slice())
                .map_err(|error| match error {
                    LmdbError::NotFound => StorageError::CorruptData,
                    other => StorageError::Lmdb(other),
                })?
                .to_vec();
            validate_serialized_utxo(network, &key, &old)?;
            if let Some(expected_spent) = expected_spent.as_mut() {
                if let Some(expected) = expected_spent.remove(&key) {
                    let actual: UtxoEntry = deserialize_record(&old)?;
                    if &actual != expected {
                        return Err(StorageError::CorruptData);
                    }
                } else if !created_this_block.remove(&key) {
                    return Err(StorageError::CorruptData);
                }
            }
            integrity.remove(&key, &old)?;
            txn.del(state.utxos, &key.as_slice(), None)?;
        }

        let txid = tx.txid();
        for (output_index, output) in tx.outputs.iter().enumerate() {
            if atho_core::genesis::is_mainnet_genesis_message_output(
                network,
                block.header.height,
                tx,
                output_index,
            ) {
                continue;
            }
            let entry = UtxoEntry::new(
                network,
                txid,
                output_index as u32,
                output.value_atoms,
                output.locking_script.clone(),
                block.header.height,
                tx.is_coinbase(),
            );
            let key = utxo_key(entry.txid, entry.output_index);
            match txn.get(state.utxos, &key.as_slice()) {
                Ok(_) => return Err(StorageError::DuplicateUtxo),
                Err(LmdbError::NotFound) => {}
                Err(err) => return Err(StorageError::Lmdb(err)),
            }
            let value = bincode::serialize(&entry).map_err(|_| StorageError::CorruptData)?;
            integrity.add(&key, &value)?;
            txn.put(
                state.utxos,
                &key.as_slice(),
                &value.as_slice(),
                WriteFlags::empty(),
            )?;
            created_this_block.insert(key);
        }
    }
    if expected_spent
        .as_ref()
        .is_some_and(|spent| !spent.is_empty())
    {
        return Err(StorageError::CorruptData);
    }
    if let Some(undo) = undo {
        if undo.block_undo.created.len() != created_this_block.len() {
            return Err(StorageError::CorruptData);
        }
        for expected in &undo.block_undo.created {
            let key = utxo_key(expected.txid, expected.output_index);
            if !created_this_block.remove(&key) {
                return Err(StorageError::CorruptData);
            }
            let value = txn.get(state.utxos, &key.as_slice())?;
            let actual: UtxoEntry = deserialize_record(value)?;
            if &actual != expected {
                return Err(StorageError::CorruptData);
            }
        }
    }
    integrity.height = Some(block.header.height);
    integrity.tip_hash = block.header.block_hash();
    store_utxo_integrity_in_txn(txn, state, &integrity)?;
    Ok(())
}

/// Inverse of [`apply_utxo_delta`]: removes the outputs the block left in the
/// UTXO set and restores the entries it spent, checking every record against
/// the block and its undo data before touching the table.
fn revert_utxo_delta(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    network: Network,
    block: &Block,
    undo: &BlockUndo,
    previous: &ChainstateSnapshot,
) -> Result<(), StorageError> {
    let mut integrity = load_utxo_integrity_from_txn(txn, state, network)?;
    if integrity.height != Some(block.header.height)
        || integrity.tip_hash != block.header.block_hash()
    {
        return Err(StorageError::PersistedTipMismatch);
    }
    let mut block_outputs = BTreeSet::new();
    let mut block_inputs = BTreeSet::new();
    for tx in &block.transactions {
        let txid = tx.txid();
        for output_index in 0..tx.outputs.len() {
            if atho_core::genesis::is_mainnet_genesis_message_output(
                network,
                block.header.height,
                tx,
                output_index,
            ) {
                continue;
            }
            block_outputs.insert(utxo_key(txid, output_index as u32));
        }
        for input in &tx.inputs {
            block_inputs.insert(utxo_key(input.previous_txid, input.output_index));
        }
    }
    for expected in &undo.created {
        let key = utxo_key(expected.txid, expected.output_index);
        if !block_outputs.contains(&key) || expected.network != network {
            return Err(StorageError::CorruptData);
        }
        let value = txn
            .get(state.utxos, &key.as_slice())
            .map_err(|error| match error {
                LmdbError::NotFound => StorageError::CorruptData,
                other => StorageError::Lmdb(other),
            })?
            .to_vec();
        validate_serialized_utxo(network, &key, &value)?;
        let actual: UtxoEntry = deserialize_record(&value)?;
        if &actual != expected {
            return Err(StorageError::CorruptData);
        }
        integrity.remove(&key, &value)?;
        txn.del(state.utxos, &key.as_slice(), None)?;
    }
    for entry in &undo.spent {
        let key = utxo_key(entry.txid, entry.output_index);
        if !block_inputs.contains(&key) || block_outputs.contains(&key) || entry.network != network
        {
            return Err(StorageError::CorruptData);
        }
        match txn.get(state.utxos, &key.as_slice()) {
            Ok(_) => return Err(StorageError::DuplicateUtxo),
            Err(LmdbError::NotFound) => {}
            Err(err) => return Err(StorageError::Lmdb(err)),
        }
        let value = bincode::serialize(entry).map_err(|_| StorageError::CorruptData)?;
        integrity.add(&key, &value)?;
        txn.put(
            state.utxos,
            &key.as_slice(),
            &value.as_slice(),
            WriteFlags::empty(),
        )?;
    }
    integrity.height = Some(previous.height);
    integrity.tip_hash = previous.tip_hash;
    store_utxo_integrity_in_txn(txn, state, &integrity)?;
    Ok(())
}

fn rebuild_height_index(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    tip_hash: [u8; 48],
) -> Result<(), StorageError> {
    let old_main_chain = current_main_chain_hashes(txn, state)?;
    clear_db(txn, state.block_heights)?;
    if tip_hash == [0; 48] {
        for hash in old_main_chain {
            update_main_chain_flag(txn, state, hash, false)?;
        }
        return Ok(());
    }

    let mut new_main_chain = BTreeSet::new();
    let mut next_hash = tip_hash;
    loop {
        let Some(record) = load_block_record_from_txn(txn, state, next_hash)? else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        txn.put(
            state.block_heights,
            &height_key(record.height),
            &record.block_hash,
            WriteFlags::empty(),
        )?;
        new_main_chain.insert(record.block_hash);
        if !record.main_chain {
            update_main_chain_flag(txn, state, record.block_hash, true)?;
            restore_txid_index_from_archive(txn, state, record.block_hash)?;
        }
        if record.height == 0 {
            break;
        }
        next_hash = record.previous_block_hash;
    }

    for hash in old_main_chain {
        if !new_main_chain.contains(&hash) {
            update_main_chain_flag(txn, state, hash, false)?;
        }
    }
    Ok(())
}

fn current_main_chain_hashes(
    txn: &RwTransaction<'_>,
    state: &DatabaseState,
) -> Result<BTreeSet<[u8; 48]>, StorageError> {
    let mut cursor = txn.open_ro_cursor(state.block_heights)?;
    let mut hashes = BTreeSet::new();
    for (_, value) in cursor.iter() {
        let hash: [u8; 48] = value.try_into().map_err(|_| StorageError::CorruptData)?;
        hashes.insert(hash);
    }
    Ok(hashes)
}

/// Points the txid index at `block` for every transaction it holds.
///
/// The index has one entry per txid, last writer wins. A transaction can sit
/// in two competing blocks (the same spend mined on both sides of a fork).
/// Whenever a block becomes part of the active chain, its transactions must
/// own their txid entries again, or lookups by txid answer with the block
/// that lost (FABLE-068).
fn write_txid_index_for_block(
    txn: &mut RwTransaction<'_>,
    height: u64,
    state: &DatabaseState,
    block: &Block,
) -> Result<(), StorageError> {
    let block_hash = block.header.block_hash();
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let record = TransactionArchiveRecord {
            height,
            block_hash,
            tx_index: tx_index as u32,
            txid: tx.txid(),
            transaction: tx.clone(),
        };
        let value = bincode::serialize(&record).map_err(|_| StorageError::CorruptData)?;
        txn.put(
            state.transactions,
            &record.txid,
            &value,
            WriteFlags::empty(),
        )?;
    }
    Ok(())
}

/// Same as [`write_txid_index_for_block`] when only the archived copy of the
/// block is at hand. A pruned block has no per-transaction records left and
/// is skipped.
fn restore_txid_index_from_archive(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    block_hash: [u8; 48],
) -> Result<(), StorageError> {
    let order: BlockTransactionsRecord = match txn.get(state.block_transactions, &block_hash) {
        Ok(bytes) => deserialize_record(bytes)?,
        Err(LmdbError::NotFound) => return Ok(()),
        Err(err) => return Err(StorageError::Lmdb(err)),
    };
    for archive_key in order.txids {
        if archive_key.len() != TRANSACTION_ARCHIVE_KEY_BYTES {
            continue; // legacy bare-txid entry: already the index key
        }
        let value = match txn.get(state.transactions, &archive_key) {
            Ok(bytes) => bytes.to_vec(),
            Err(LmdbError::NotFound) => continue,
            Err(err) => return Err(StorageError::Lmdb(err)),
        };
        let record: TransactionArchiveRecord = deserialize_record(&value)?;
        txn.put(
            state.transactions,
            &record.txid,
            &value,
            WriteFlags::empty(),
        )?;
    }
    Ok(())
}

fn update_main_chain_flag(
    txn: &mut RwTransaction<'_>,
    state: &DatabaseState,
    block_hash: [u8; 48],
    main_chain: bool,
) -> Result<(), StorageError> {
    let Some(mut record) = load_block_record_from_txn(txn, state, block_hash)? else {
        return Err(StorageError::IncompleteBlockHistory);
    };
    if record.main_chain == main_chain {
        return Ok(());
    }
    record.main_chain = main_chain;
    let bytes = bincode::serialize(&record).map_err(|_| StorageError::CorruptData)?;
    txn.put(state.blocks, &block_hash, &bytes, WriteFlags::empty())?;
    Ok(())
}

fn load_block_record_from_txn(
    txn: &RwTransaction<'_>,
    state: &DatabaseState,
    block_hash: [u8; 48],
) -> Result<Option<BlockArchiveRecord>, StorageError> {
    match txn.get(state.blocks, &block_hash) {
        Ok(bytes) => deserialize_record(bytes).map(Some),
        Err(LmdbError::NotFound) => Ok(None),
        Err(err) => Err(StorageError::Lmdb(err)),
    }
}

fn deserialize_record<T>(bytes: &[u8]) -> Result<T, StorageError>
where
    T: for<'de> Deserialize<'de>,
{
    bincode::deserialize(bytes).map_err(|_| StorageError::CorruptData)
}

fn peer_health_last_activity(record: &PeerHealthRecord) -> u64 {
    [
        record.last_success_unix,
        record.last_failure_unix,
        record.last_useful_unix,
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(0)
}

fn deserialize_peer_health_record(bytes: &[u8]) -> Result<PeerHealthRecord, StorageError> {
    if let Ok(record) = bincode::deserialize::<PeerHealthRecord>(bytes) {
        return Ok(record);
    }
    bincode::deserialize::<PeerHealthRecordV1>(bytes)
        .map(PeerHealthRecord::from)
        .map_err(|_| StorageError::CorruptData)
}

fn configured_prune_target_bytes() -> Option<u64> {
    std::env::var("ATHO_PRUNE_TARGET_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
}

fn configured_archive_mode() -> bool {
    std::env::var("ATHO_ARCHIVE_MODE")
        .ok()
        .is_some_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

fn configured_storage_runtime_tuning() -> StorageRuntimeTuning {
    StorageRuntimeTuning {
        map_size_bytes: configured_db_cache_bytes(),
        max_readers: configured_db_max_readers(),
    }
}

fn configured_db_cache_bytes() -> usize {
    std::env::var(ATHO_DB_CACHE_BYTES_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .map(|value| value.clamp(MIN_MAP_SIZE, MAX_MAP_SIZE))
        .unwrap_or(INITIAL_MAP_SIZE)
}

fn configured_db_max_readers() -> u32 {
    std::env::var(ATHO_DB_MAX_READERS_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .map(|value| value.clamp(MIN_MAX_READERS, MAX_MAX_READERS))
        .unwrap_or(DEFAULT_MAX_READERS)
}

fn serialize_utxos_for_snapshot(utxos: &[UtxoEntry]) -> Result<RawEntries, StorageError> {
    let mut serialized = Vec::with_capacity(utxos.len());
    for utxo in utxos {
        let key = utxo_key(utxo.txid, utxo.output_index);
        let value = bincode::serialize(utxo).map_err(|_| StorageError::CorruptData)?;
        serialized.push((key, value));
    }
    serialized.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    if serialized.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(StorageError::DuplicateUtxo);
    }
    Ok(serialized)
}

fn clear_db(txn: &mut RwTransaction<'_>, db: LmdbDatabase) -> Result<(), StorageError> {
    let keys: Vec<Vec<u8>> = {
        let mut cursor = txn.open_rw_cursor(db)?;
        cursor.iter().map(|(key, _)| key.to_vec()).collect()
    };
    for key in keys {
        let _ = txn.del(db, &key, None);
    }
    Ok(())
}

fn legacy_layout_present(root: &Path) -> bool {
    root.join(LEGACY_META_DIR).exists()
        || root.join(LEGACY_TRANSACTIONS_DIR).exists()
        || root.join(LEGACY_UTXOS_DIR).exists()
        || root.join(LEGACY_PEERS_DIR).exists()
        || root.join(LEGACY_ADDRESSES_DIR).exists()
        || root.join(LEGACY_BLOCKS_DIR).join("data.mdb").exists()
        || root.join(LEGACY_BLOCKS_DIR).join("lock.mdb").exists()
}

fn height_key(height: u64) -> [u8; 8] {
    height.to_be_bytes()
}

fn block_file_key(file_number: u64) -> [u8; 8] {
    file_number.to_be_bytes()
}

type BorrowedCursorEntry<'txn> = (&'txn [u8], &'txn [u8]);

/// Returns the entries whose key starts with `prefix`, in key order.
///
/// `lmdb` 0.8 implements `Cursor::iter_from` with an `unwrap()` on the seek,
/// so it panics when no key exists at or after the start key. This seeks
/// explicitly and treats that case as an empty result (FABLE-066).
fn cursor_prefix_entries<'txn, C: Cursor<'txn>>(
    cursor: &mut C,
    prefix: &[u8],
) -> Result<Vec<BorrowedCursorEntry<'txn>>, StorageError> {
    let first = match cursor.get(Some(prefix), None, lmdb_sys::MDB_SET_RANGE) {
        Ok((Some(key), value)) => (key, value),
        Ok((None, _)) => return Err(StorageError::CorruptData),
        Err(LmdbError::NotFound) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Lmdb(err)),
    };
    let mut entries = Vec::new();
    if !first.0.starts_with(prefix) {
        return Ok(entries);
    }
    entries.push(first);
    // The cursor sits on `first`; `iter` continues with the next entry.
    for (key, value) in cursor.iter() {
        if !key.starts_with(prefix) {
            break;
        }
        entries.push((key, value));
    }
    Ok(entries)
}

fn block_file_member_key(file_number: u64, record_offset: u64) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&file_number.to_be_bytes());
    key[8..].copy_from_slice(&record_offset.to_be_bytes());
    key
}

fn bounded_prune_error(mut error: String) -> String {
    if error.len() <= MAX_PRUNE_ERROR_BYTES {
        return error;
    }
    let mut end = MAX_PRUNE_ERROR_BYTES;
    while !error.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    error.truncate(end);
    error
}

fn utxo_key(txid: [u8; 48], output_index: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(52);
    key.extend_from_slice(&txid);
    key.extend_from_slice(&output_index.to_be_bytes());
    key
}

fn transaction_archive_key(block_hash: [u8; 48], tx_index: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(TRANSACTION_ARCHIVE_KEY_BYTES);
    key.extend_from_slice(&block_hash);
    key.extend_from_slice(&tx_index.to_be_bytes());
    key
}

fn sort_utxos_for_consistency_check(utxos: &mut [UtxoEntry]) {
    utxos.sort_by(|left, right| {
        left.txid
            .cmp(&right.txid)
            .then(left.output_index.cmp(&right.output_index))
            .then(left.value_atoms.cmp(&right.value_atoms))
            .then(left.created_height.cmp(&right.created_height))
            .then(left.is_coinbase.cmp(&right.is_coinbase))
            .then(left.locking_script.cmp(&right.locking_script))
            .then(left.network.id().cmp(right.network.id()))
    });
}

#[cfg(test)]
fn maybe_inject_commit_fault(point: CommitFaultPoint) -> Result<(), StorageError> {
    let Some(fault) = COMMIT_FAULT.get() else {
        return Ok(());
    };
    let mut guard = fault.lock().expect("commit fault mutex poisoned");
    let Some(active) = guard.as_mut() else {
        return Ok(());
    };
    if active.point != point || active.remaining_hits == 0 {
        return Ok(());
    }
    active.remaining_hits = active.remaining_hits.saturating_sub(1);
    if active.remaining_hits == 0 {
        *guard = None;
    }
    Err(StorageError::Io(std::io::Error::other(format!(
        "fault injected at storage commit point {point:?}"
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_files::BlockFileStore;
    use crate::chain_events::{ChainEvent, ChainEventKind};
    use crate::path::ATHO_DATA_DIR_ENV;
    use crate::reorg::{
        PendingReorgGuard, ReorgBlockRef, ReorgEvent, ReorgHistory, ReorgTip,
        PENDING_REORG_GUARD_FORMAT_VERSION,
    };
    use crate::test_support::acquire_global_test_lock;
    use atho_core::block::{merkle_root, witness_root};
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessSignerGroup};
    use std::ffi::OsString;
    use std::fs;
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::{mpsc, Arc, MutexGuard};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
        _lock: MutexGuard<'static, ()>,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &Path) -> Self {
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

    struct BlockFileTestGuard;

    impl BlockFileTestGuard {
        fn rotate_every_record() -> Self {
            BlockFileStore::set_rotation_override_for_test(Some(1));
            BlockFileStore::set_delete_failures_for_test(0);
            Self
        }

        fn rotate_after_bytes(bytes: u64) -> Self {
            BlockFileStore::set_rotation_override_for_test(Some(bytes));
            BlockFileStore::set_delete_failures_for_test(0);
            Self
        }
    }

    impl Drop for BlockFileTestGuard {
        fn drop(&mut self) {
            BlockFileStore::set_rotation_override_for_test(None);
            BlockFileStore::set_delete_failures_for_test(0);
        }
    }

    fn temp_data_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "atho-db-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn sample_block(network: Network, height: u64, previous_block_hash: [u8; 48]) -> Block {
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: atho_core::consensus::subsidy::block_subsidy_atoms_for_network(
                    network, height,
                ),
                locking_script: vec![3, 4, height as u8],
            }],
            lock_time: height as u32,
            witness: vec![],
        };
        let header = BlockHeader {
            version: 1,
            network_id: network,
            height,
            previous_block_hash,
            merkle_root: merkle_root(std::slice::from_ref(&tx)),
            witness_root: witness_root(std::slice::from_ref(&tx)),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 1_700_000_000 + height,
            difficulty_target_or_bits: [7; 48],
            nonce: 42 + height,
        };
        Block::new(header, vec![tx])
    }

    #[test]
    fn pruned_metadata_recovery_requires_validated_pow_headers() {
        let root = temp_data_dir("pruned-header-check");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let genesis = genesis::genesis_state(Network::Regnet).block;
        database.append_block(0, &genesis).expect("archive genesis");
        let record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis metadata")
            .expect("genesis metadata exists");
        database
            .verify_pruned_chain_metadata(std::slice::from_ref(&record))
            .expect("valid genesis header");

        let mut unchecked = record.clone();
        unchecked.fully_validated = false;
        assert!(matches!(
            database.verify_pruned_chain_metadata(&[unchecked]),
            Err(StorageError::CorruptData)
        ));

        let mut bad_work = record;
        bad_work.difficulty_target_or_bits = [0xff; 48];
        assert!(matches!(
            database.verify_pruned_chain_metadata(&[bad_work]),
            Err(StorageError::CorruptData)
        ));
    }

    #[test]
    fn near_maximum_archive_supports_transaction_pages_and_exact_raw_chunks() {
        let root = temp_data_dir("large-block-pages");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        database.append_block(0, &genesis).expect("append genesis");

        let signer = WitnessSignerGroup {
            signature: vec![0; atho_core::constants::FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![0; atho_core::constants::FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![],
        };
        let witness = TxWitness {
            signature: signer.signature.clone(),
            pubkey: signer.pubkey.clone(),
            input_refs: vec![],
            additional_signers: vec![signer; 140],
        }
        .canonical_bytes();
        let transactions = (0..36u32)
            .map(|index| Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: index as u64 + 1,
                    locking_script: vec![index as u8; 32],
                }],
                lock_time: index,
                witness: witness.clone(),
            })
            .collect::<Vec<_>>();
        let block = block_with_transactions(
            Network::Regnet,
            1,
            genesis.header.block_hash(),
            transactions,
        );
        let expected = block.canonical_bytes();
        assert!(expected.len() > 7_900_000);
        assert!(expected.len() <= atho_core::constants::MAX_BLOCK_RAW_BYTES);
        database
            .append_block(1, &block)
            .expect("append large block");
        let hash = block.header.block_hash();

        let (total, page) = database
            .load_block_transaction_page(hash, 34, 2)
            .expect("read indexed page")
            .expect("block present");
        assert_eq!(total, 36);
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].tx_index, 34);
        assert_eq!(page[1].transaction, block.transactions[35]);

        let mut assembled = Vec::with_capacity(expected.len());
        while assembled.len() < expected.len() {
            let (total, chunk) = database
                .load_block_raw_chunk(hash, assembled.len(), 64 * 1024)
                .expect("read raw chunk")
                .expect("raw body present");
            assert_eq!(total, expected.len());
            assert!(!chunk.is_empty());
            assert!(chunk.len() <= 64 * 1024);
            assembled.extend_from_slice(&chunk);
        }
        assert_eq!(assembled, expected);
        assert!(Block::from_canonical_bytes(&assembled).is_some());

        let record = database
            .load_block_record(hash)
            .expect("read archive metadata")
            .expect("archive metadata present");
        let path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", record.file_number));
        fs::remove_file(path).expect("remove raw file");
        let (total, indexed_page) = database
            .load_block_transaction_page(hash, 10, 1)
            .expect("read indexed page without raw file")
            .expect("indexed body present");
        assert_eq!(total, 36);
        assert_eq!(indexed_page[0].transaction, block.transactions[10]);
    }

    fn block_with_transactions(
        network: Network,
        height: u64,
        previous_block_hash: [u8; 48],
        transactions: Vec<Transaction>,
    ) -> Block {
        let header = BlockHeader {
            version: 1,
            network_id: network,
            height,
            previous_block_hash,
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 1_700_000_000 + height,
            difficulty_target_or_bits: [7; 48],
            nonce: 42 + height,
        };
        Block::new(header, transactions)
    }

    fn output_entry(
        network: Network,
        tx: &Transaction,
        output_index: u32,
        created_height: u64,
    ) -> UtxoEntry {
        let output = &tx.outputs[output_index as usize];
        UtxoEntry::new(
            network,
            tx.txid(),
            output_index,
            output.value_atoms,
            output.locking_script.clone(),
            created_height,
            tx.is_coinbase(),
        )
    }

    #[test]
    fn current_schema_version_initializes_cleanly() {
        let root = temp_data_dir("schema-current");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open current db");
        let version = database
            .get(Dataset::Meta, SCHEMA_VERSION_KEY)
            .expect("schema bytes")
            .expect("schema present");
        assert_eq!(
            u32::from_le_bytes(version.try_into().expect("u32 bytes")),
            STORAGE_SCHEMA_VERSION
        );
        let metadata = database
            .load_storage_metadata()
            .expect("load storage metadata")
            .expect("storage metadata present");
        assert_eq!(metadata.storage_magic, *b"ASW1");
        assert_eq!(metadata.database_schema_version, STORAGE_SCHEMA_VERSION);
        assert_eq!(metadata.software_storage_version, SOFTWARE_STORAGE_VERSION);
    }

    #[test]
    fn mainnet_previous_genesis_metadata_is_rejected_without_erasing_the_database() {
        let previous: [u8; 48] = hex::decode("0000521e2e2ad85055492d2cbcd33b61b76fcc9ac63eacdd4f638fd8878e1c7081925b50dacfc7e951cfa8bbf1ae1002")
            .unwrap().try_into().unwrap();
        for field in 0..3 {
            let root = temp_data_dir("mainnet-previous-anchor");
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
            let database = Database::open(Network::Mainnet).unwrap();
            let mut metadata = database.load_storage_metadata().unwrap().unwrap();
            match field {
                0 => metadata.chain_id = previous,
                1 => metadata.genesis_hash = previous,
                _ => metadata.genesis_block_id = previous,
            }
            let saved = bincode::serialize(&metadata).unwrap();
            database
                .put(Dataset::Meta, STORAGE_METADATA_KEY, &saved)
                .unwrap();
            let path = database.path.clone();
            drop(database);
            let error = match Database::open(Network::Mainnet) {
                Ok(_) => panic!("old anchor must fail closed"),
                Err(error) => error,
            };
            match field {
                0 => assert!(matches!(
                    error,
                    StorageError::StorageMetadataMismatch { field: "chain_id" }
                )),
                1 => assert!(matches!(error, StorageError::PersistedGenesisMismatch)),
                _ => assert!(matches!(
                    error,
                    StorageError::StorageMetadataMismatch {
                        field: "genesis_block_id"
                    }
                )),
            }
            assert!(path.is_dir(), "rejection must not delete old chain data");
            let mut builder = Environment::new();
            builder
                .set_max_dbs(MAX_DBS)
                .set_flags(lmdb::EnvironmentFlags::READ_ONLY);
            let env = builder.open(&path).unwrap();
            let meta = env.open_db(Some(META_DB)).unwrap();
            let txn = env.begin_ro_txn().unwrap();
            assert_eq!(
                txn.get(meta, &STORAGE_METADATA_KEY).unwrap(),
                saved.as_slice(),
                "failed identity checks must not rewrite the stored anchor"
            );
        }
    }

    #[test]
    fn mainnet_inscription_archive_and_persisted_utxos_round_trip_exactly() {
        let root = temp_data_dir("mainnet-inscription-archive");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let state = crate::chainstate::Chainstate::fresh(Network::Mainnet);
        let bundle = state.export_snapshot_bundle().unwrap();
        let block = bundle.blocks[0].clone();
        let database = Database::open(Network::Mainnet).unwrap();
        database
            .replace_chainstate(&bundle.snapshot, &bundle.utxos, &bundle.blocks)
            .unwrap();
        assert_eq!(
            database.load_block(block.header.block_hash()).unwrap(),
            Some(block.clone())
        );
        let tx = database
            .load_transaction(block.transactions[0].txid())
            .unwrap()
            .unwrap();
        assert_eq!(
            tx.transaction.outputs[1].locking_script[4..],
            *genesis::MAINNET_GENESIS_MESSAGE.as_bytes()
        );
        assert_eq!(database.load_utxos().unwrap().len(), 1);
        drop(database);
        let reopened = Database::open(Network::Mainnet).unwrap();
        assert_eq!(
            reopened.load_block(block.header.block_hash()).unwrap(),
            Some(block)
        );
        let entries = reopened.load_utxos().unwrap();
        assert_eq!(entries, bundle.utxos);
        assert!(entries.iter().all(|entry| entry.output_index == 0));
    }

    #[test]
    fn prelaunch_storage_magic_fails_closed() {
        let root = temp_data_dir("prelaunch-storage-magic");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open current db");
        let mut metadata = database
            .load_storage_metadata()
            .expect("load storage metadata")
            .expect("storage metadata present");
        metadata.storage_magic = *b"ATV1";
        database
            .put(
                Dataset::Meta,
                STORAGE_METADATA_KEY,
                &bincode::serialize(&metadata).expect("serialize prelaunch metadata"),
            )
            .expect("write prelaunch metadata");
        drop(database);

        assert!(matches!(
            Database::open(Network::Regnet),
            Err(StorageError::StorageMetadataMismatch {
                field: "storage_magic"
            })
        ));
    }

    #[test]
    fn aswb_snapshot_rejects_corrupt_or_truncated_epoch_state() {
        let root = temp_data_dir("aswb-corrupt-epoch");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).unwrap();
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let mut snapshot = ChainstateSnapshot {
            height: 0,
            tip_hash: genesis.header.block_hash(),
            tip_header: Some(genesis.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &[genesis],
            ),
        };
        let valid = bincode::serialize(&snapshot).unwrap();
        database.put(Dataset::Meta, SNAPSHOT_KEY, &valid).unwrap();
        assert!(database.load_chainstate_snapshot().unwrap().is_some());
        snapshot.adaptive_block_limit.work_epoch.numerator = u128::MAX;
        database
            .put(
                Dataset::Meta,
                SNAPSHOT_KEY,
                &bincode::serialize(&snapshot).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            database.load_chainstate_snapshot(),
            Err(StorageError::CorruptData)
        ));
        database
            .put(Dataset::Meta, SNAPSHOT_KEY, &valid[..valid.len() - 16])
            .unwrap();
        assert!(matches!(
            database.load_chainstate_snapshot(),
            Err(StorageError::CorruptData)
        ));
    }

    #[test]
    fn metadata_less_nonempty_database_fails_closed() {
        let root = temp_data_dir("metadata-less-nonempty");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open current db");
        {
            let state = database.state.read().expect("database state");
            let mut transaction = state.env.begin_rw_txn().expect("begin metadata removal");
            transaction
                .del(state.meta, &STORAGE_METADATA_KEY, None)
                .expect("remove storage metadata");
            transaction.commit().expect("commit metadata removal");
        }
        drop(database);

        assert!(matches!(
            Database::open(Network::Regnet),
            Err(StorageError::StorageMetadataMismatch {
                field: "prelaunch_storage_layout"
            })
        ));
    }

    #[test]
    fn reorg_history_survives_database_restart() {
        let root = temp_data_dir("reorg-history-restart");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            depth: 2,
            fork_height: 8,
            old_tip: ReorgTip {
                height: 10,
                block_hash: [1; 48],
                chainwork: vec![1, 2],
            },
            new_tip: ReorgTip {
                height: 11,
                block_hash: [2; 48],
                chainwork: vec![1, 3],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 3,
            transactions: Vec::new(),
            transaction_records_truncated: false,
            settlement_pause_until_height: Some(31),
            settlement_reviewed_at_unix: None,
        };
        let history = ReorgHistory {
            format_version: REORG_HISTORY_FORMAT_VERSION,
            events: vec![event.clone()],
        };

        let database = Database::open(Network::Regnet).expect("open database");
        database
            .save_reorg_history(&history)
            .expect("save reorg history");
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen database");
        assert_eq!(reopened.load_reorg_history().unwrap().events, vec![event]);
    }

    #[test]
    fn settlement_evidence_survives_database_restart() {
        let root = temp_data_dir("settlement-evidence-restart");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut ledger = SettlementEvidenceLedger::default();
        ledger.push_rejected_conflict(crate::settlement::RejectedConflictEvidence {
            sequence: 0,
            observed_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_600,
            network: Network::Regnet,
            candidate_txid: [1; 48],
            accepted_txid: [2; 48],
            shared_inputs: vec![crate::settlement::EvidenceOutpoint {
                txid: [3; 48],
                output_index: 4,
            }],
            inputs_truncated: false,
            source: String::from("relay"),
        });

        let database = Database::open(Network::Regnet).expect("open database");
        database
            .save_settlement_evidence(&ledger)
            .expect("save evidence");
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen database");
        assert_eq!(reopened.load_settlement_evidence().unwrap(), ledger);
    }

    #[test]
    fn pending_reorg_guard_survives_restart_and_clears_atomically_with_history() {
        let root = temp_data_dir("pending-reorg-guard-restart");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let old_tip = ReorgTip {
            height: 10,
            block_hash: [1; 48],
            chainwork: vec![1, 2],
        };
        let guard = PendingReorgGuard {
            format_version: PENDING_REORG_GUARD_FORMAT_VERSION,
            sequence: 1,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            depth: 2,
            fork_height: 8,
            old_tip: old_tip.clone(),
            candidate_tip: ReorgBlockRef {
                height: 11,
                block_hash: [2; 48],
            },
            pause_until_height: 31,
            reviewed_at_unix: None,
        };
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: guard.observed_at_unix,
            network: Network::Regnet,
            depth: guard.depth,
            fork_height: guard.fork_height,
            old_tip,
            new_tip: ReorgTip {
                height: 11,
                block_hash: [2; 48],
                chainwork: vec![1, 3],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 0,
            transactions: Vec::new(),
            transaction_records_truncated: false,
            settlement_pause_until_height: Some(31),
            settlement_reviewed_at_unix: None,
        };
        let mut chain_events = ChainEventHistory::default();
        chain_events.push(ChainEvent {
            sequence: 0,
            observed_at_unix: guard.observed_at_unix,
            network: Network::Regnet,
            kind: ChainEventKind::BlockDisconnected,
            block_height: Some(10),
            block_hash: [1; 48],
            previous_block_hash: [5; 48],
            txid: [0; 48],
            reason: None,
            related_txid: [0; 48],
        });

        let database = Database::open(Network::Regnet).expect("open database");
        database
            .save_pending_reorg_guard(&guard)
            .expect("persist guard before branch mutation");
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen after simulated crash");
        assert_eq!(reopened.load_pending_reorg_guard().unwrap(), Some(guard));
        assert!(reopened.load_reorg_history().unwrap().events.is_empty());
        reopened
            .complete_reorg_history_with_chain_events(
                &ReorgHistory {
                    format_version: REORG_HISTORY_FORMAT_VERSION,
                    events: vec![event.clone()],
                },
                &chain_events,
            )
            .expect("atomically finish reorg journal");
        drop(reopened);

        let completed = Database::open(Network::Regnet).expect("reopen completed database");
        assert_eq!(completed.load_pending_reorg_guard().unwrap(), None);
        assert_eq!(completed.load_reorg_history().unwrap().events, vec![event]);
        assert_eq!(completed.load_chain_event_history().unwrap(), chain_events);
    }

    #[test]
    fn chain_change_cursor_survives_database_restart() {
        let root = temp_data_dir("chain-change-restart");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut history = ChainEventHistory::default();
        history.push(ChainEvent {
            sequence: 0,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            kind: ChainEventKind::MempoolTransactionRemoved,
            block_height: None,
            block_hash: [0; 48],
            previous_block_hash: [0; 48],
            txid: [3; 48],
            reason: Some(String::from("conflicted by winning branch")),
            related_txid: [4; 48],
        });

        let database = Database::open(Network::Regnet).expect("open database");
        database
            .save_chain_event_history(&history)
            .expect("save chain change history");
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen database");
        assert_eq!(reopened.load_chain_event_history().unwrap(), history);
    }

    #[test]
    fn incompatible_schema_version_fails_closed() {
        let root = temp_data_dir("schema-reject");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open current db");
        database
            .put(Dataset::Meta, SCHEMA_VERSION_KEY, &3u32.to_le_bytes())
            .expect("force old schema");
        drop(database);

        let err = Database::open(Network::Regnet).unwrap_err();
        assert!(matches!(
            err,
            StorageError::SchemaVersionMismatch {
                expected: STORAGE_SCHEMA_VERSION,
                found: 3
            }
        ));
    }

    #[test]
    fn configured_storage_tuning_clamps_operator_values() {
        {
            let _guard = EnvVarGuard::set_value(ATHO_DB_CACHE_BYTES_ENV, "1");
            assert_eq!(configured_db_cache_bytes(), MIN_MAP_SIZE);
        }
        {
            let _guard = EnvVarGuard::set_value(ATHO_DB_MAX_READERS_ENV, "4");
            assert_eq!(configured_db_max_readers(), MIN_MAX_READERS);
        }
        {
            let _guard = EnvVarGuard::set_value(ATHO_DB_MAX_READERS_ENV, "999999");
            assert_eq!(configured_db_max_readers(), MAX_MAX_READERS);
        }
    }

    #[test]
    fn opened_database_reports_active_storage_tuning() {
        let root = temp_data_dir("storage-tuning");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let expected = configured_storage_runtime_tuning();
        let database = Database::open(Network::Regnet).expect("open db");
        assert_eq!(database.runtime_tuning(), expected);
    }

    #[test]
    fn peer_health_table_is_capped_and_keeps_anchors_and_recent_peers() {
        let root = temp_data_dir("peer-health-cap");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let row = |port: u16, seen: u64, anchor: bool| {
            let mut record = PeerHealthRecord::new(Network::Regnet, format!("10.0.0.1:{port}"));
            record.last_success_unix = Some(seen);
            record.is_anchor = anchor;
            record
        };
        for record in [
            row(1, 10, false),
            row(2, 20, false),
            row(3, 5, true),
            row(4, 40, false),
        ] {
            database.upsert_peer_health_capped(&record, 4, 2).unwrap();
        }
        assert_eq!(database.list_peer_health().unwrap().len(), 4);

        // Updating an existing row never prunes.
        database
            .upsert_peer_health_capped(&row(1, 50, false), 4, 2)
            .unwrap();
        assert_eq!(database.list_peer_health().unwrap().len(), 4);

        // A new key at the cap drops the stalest non-anchor rows, down to
        // the prune target, and keeps the anchor and the newcomer.
        database
            .upsert_peer_health_capped(&row(5, 60, false), 4, 2)
            .unwrap();
        let mut kept = database
            .list_peer_health()
            .unwrap()
            .into_iter()
            .map(|record| record.remote_addr)
            .collect::<Vec<_>>();
        kept.sort();
        assert_eq!(kept, vec!["10.0.0.1:3", "10.0.0.1:5"]);
    }

    #[test]
    fn peer_health_round_trips_through_storage() {
        let root = temp_data_dir("peer-health");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let record = PeerHealthRecord {
            network: Network::Regnet,
            remote_addr: String::from("127.0.0.1:18445"),
            quality_score: 72,
            consecutive_failures: 3,
            backoff_until_unix: 1_700_000_123,
            last_failure_unix: Some(1_700_000_120),
            last_success_unix: Some(1_700_000_000),
            is_anchor: true,
            successful_sessions: 4,
            useful_blocks: 11,
            useful_headers: 22,
            useful_transactions: 33,
            last_useful_unix: Some(1_700_000_110),
            invalid_responses: 1,
            stalled_requests: 2,
            resource_limit_hits: 3,
            dropped_outbound_messages: 4,
            validation_latency_ms_total: 500,
            validation_samples: 5,
        };
        database
            .upsert_peer_health(&record)
            .expect("persist peer health");

        let loaded = database
            .load_peer_health(&record.remote_addr)
            .expect("load peer health")
            .expect("peer health present");
        assert_eq!(loaded.remote_addr, record.remote_addr);
        assert_eq!(loaded.quality_score, 72);
        assert_eq!(loaded.consecutive_failures, 3);
        assert_eq!(loaded.backoff_until_unix, 1_700_000_123);
        assert!(loaded.is_anchor);
        assert_eq!(loaded.useful_blocks, 11);
        assert_eq!(loaded.average_validation_latency_ms(), Some(100));
    }

    #[test]
    fn legacy_peer_health_records_upgrade_without_losing_backoff_state() {
        let legacy = PeerHealthRecordV1 {
            network: Network::Testnet,
            remote_addr: String::from("203.0.113.7:9100"),
            quality_score: 61,
            consecutive_failures: 2,
            backoff_until_unix: 1_700_000_200,
            last_failure_unix: Some(1_700_000_100),
            last_success_unix: Some(1_699_999_000),
        };
        let bytes = bincode::serialize(&legacy).expect("serialize legacy peer health");
        let upgraded = deserialize_peer_health_record(&bytes).expect("upgrade legacy peer health");

        assert_eq!(upgraded.network, legacy.network);
        assert_eq!(upgraded.remote_addr, legacy.remote_addr);
        assert_eq!(upgraded.quality_score, 61);
        assert_eq!(upgraded.consecutive_failures, 2);
        assert_eq!(upgraded.backoff_until_unix, 1_700_000_200);
        assert!(!upgraded.is_anchor);
        assert_eq!(upgraded.successful_sessions, 0);
    }

    #[test]
    fn append_block_uses_next_file_number_after_archive_dir_is_deleted() {
        let root = temp_data_dir("append-after-archive-loss");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let first = sample_block(Network::Regnet, 0, [0; 48]);
        database.append_block(0, &first).expect("append first");
        let first_record = database
            .load_block_record(first.header.block_hash())
            .expect("load first record")
            .expect("first record present");
        assert_eq!(first_record.file_number, 0);

        fs::remove_dir_all(database.block_storage_path()).expect("remove archive dir");
        assert!(!database.block_storage_path().exists());

        let second = sample_block(Network::Regnet, 1, first.header.block_hash());
        database.append_block(1, &second).expect("append second");
        let second_record = database
            .load_block_record(second.header.block_hash())
            .expect("load second record")
            .expect("second record present");
        assert_eq!(second_record.file_number, 1);
        assert!(database.block_storage_path().exists());
        assert!(database
            .block_storage_path()
            .join(format!("blk{:05}.dat", second_record.file_number))
            .exists());
    }

    #[test]
    fn interrupted_prune_file_deletion_is_persisted_and_retried_on_restart() {
        let root = temp_data_dir("prune-delete-recovery");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _block_file_guard = BlockFileTestGuard::rotate_every_record();
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let second = sample_block(Network::Regnet, 2, first.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        database.append_block(2, &second).expect("append second");

        let genesis_record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis record")
            .expect("genesis record");
        let genesis_path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", genesis_record.file_number));
        assert!(genesis_path.exists());

        BlockFileStore::set_delete_failures_for_test(1);
        let report = database
            .prune_archived_blocks(2, 2)
            .expect("metadata prune remains non-fatal");
        assert_eq!(report.pruned_blocks, 1);
        assert_eq!(
            report.pending_delete_files,
            vec![genesis_record.file_number]
        );
        assert!(report.last_error.is_some());
        assert!(genesis_path.exists());
        assert!(database
            .load_block_record(genesis.header.block_hash())
            .expect("load pruned record")
            .is_some_and(|record| record.pruned));
        drop(database);

        BlockFileStore::set_delete_failures_for_test(0);
        let reopened = Database::open(Network::Regnet).expect("reopen and recover prune");
        let state = reopened.load_prune_state().expect("prune state");
        assert!(state.healthy());
        assert!(state.pending_delete_files.is_empty());
        assert!(state.last_error.is_none());
        assert!(!genesis_path.exists());
        assert!(reopened
            .load_block(genesis.header.block_hash())
            .expect("load pruned block")
            .is_none());
        assert!(reopened
            .load_block(first.header.block_hash())
            .expect("load retained block")
            .is_some());
    }

    #[test]
    fn zero_depth_prune_request_fails_closed_without_mutating_archive() {
        let root = temp_data_dir("prune-zero-depth");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        database.append_block(0, &genesis).expect("append genesis");
        let record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis record")
            .expect("genesis record");
        let path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", record.file_number));

        assert!(matches!(
            database.prune_archived_blocks(0, 0),
            Err(StorageError::CorruptData)
        ));
        assert!(path.exists());
        assert!(database
            .load_block_record(genesis.header.block_hash())
            .expect("load unchanged record")
            .is_some_and(|stored| !stored.pruned));
        assert!(database
            .load_block(genesis.header.block_hash())
            .expect("load unchanged body")
            .is_some());
    }

    #[test]
    fn prune_waits_until_every_block_in_a_flat_file_crosses_the_cutoff() {
        let root = temp_data_dir("prune-straddled-file");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let sample_record_bytes = sample_block(Network::Regnet, 0, [0; 48])
            .canonical_bytes()
            .len() as u64
            + atho_core::constants::BLOCK_FILE_RECORD_OVERHEAD_BYTES;
        let _block_file_guard =
            BlockFileTestGuard::rotate_after_bytes(sample_record_bytes.saturating_mul(2));
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let second = sample_block(Network::Regnet, 2, first.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        database.append_block(2, &second).expect("append second");

        let genesis_record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis record")
            .expect("genesis record");
        let first_record = database
            .load_block_record(first.header.block_hash())
            .expect("load first record")
            .expect("first record");
        assert_eq!(genesis_record.file_number, first_record.file_number);

        // Height zero is eligible, but its file also contains height one.
        // File-granular deletion must retain both bodies rather than crossing
        // the rollback cutoff or partially punching a flat file.
        let report = database
            .prune_archived_blocks(2, 2)
            .expect("safe straddled-file prune");
        assert_eq!(report.eligible_height, Some(0));
        assert_eq!(report.pruned_blocks, 0);
        assert!(database
            .load_block(genesis.header.block_hash())
            .expect("load retained genesis")
            .is_some());
        assert!(database
            .load_block(first.header.block_hash())
            .expect("load retained first block")
            .is_some());

        // Once the cutoff reaches the maximum height in the file, the whole
        // file becomes eligible and both records are pruned atomically.
        let report = database
            .prune_archived_blocks(3, 2)
            .expect("prune fully eligible file");
        assert_eq!(report.eligible_height, Some(1));
        assert_eq!(report.pruned_blocks, 2);
        assert!(database
            .load_block(genesis.header.block_hash())
            .expect("load pruned genesis")
            .is_none());
        assert!(database
            .load_block(first.header.block_hash())
            .expect("load pruned first block")
            .is_none());
        assert!(database
            .load_block(second.header.block_hash())
            .expect("load retained second block")
            .is_some());
    }

    /// FABLE-066: a prefix beyond every key must give an empty result, not
    /// the panic `iter_from` produces, and an existing prefix must give
    /// exactly that file's members.
    #[test]
    fn cursor_prefix_entries_handles_missing_and_present_prefixes() {
        let root = temp_data_dir("cursor-prefix-entries");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _block_file_guard = BlockFileTestGuard::rotate_every_record();
        let database = Database::open(Network::Regnet).expect("open db");
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        let records = database.list_block_records().expect("block records");
        let highest_file = records
            .iter()
            .map(|record| record.file_number)
            .max()
            .expect("at least one file");

        let state = database.state.read().expect("database lock");
        let txn = state.env.begin_ro_txn().expect("ro txn");
        for record in &records {
            let mut cursor = txn
                .open_ro_cursor(state.block_file_members)
                .expect("cursor");
            let entries = cursor_prefix_entries(&mut cursor, &block_file_key(record.file_number))
                .expect("existing prefix");
            assert_eq!(entries.len(), 1, "one record per file in this fixture");
            assert_eq!(entries[0].1, record.block_hash.as_slice());
        }
        let mut cursor = txn
            .open_ro_cursor(state.block_file_members)
            .expect("cursor");
        let past_the_end = block_file_key(highest_file + 1);
        assert!(cursor_prefix_entries(&mut cursor, &past_the_end)
            .expect("a prefix past the last key is not an error")
            .is_empty());
    }

    #[test]
    fn missing_prune_index_is_rebuilt_from_archive_metadata() {
        let root = temp_data_dir("prune-index-backfill");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _block_file_guard = BlockFileTestGuard::rotate_every_record();
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        let expected_bytes: u64 = database
            .list_block_records()
            .expect("block records")
            .iter()
            .map(|record| record.file_location().record_length())
            .sum();

        {
            let state = database.state.read().expect("database lock");
            let mut txn = state.env.begin_rw_txn().expect("rw txn");
            clear_db(&mut txn, state.block_files).expect("clear file index");
            clear_db(&mut txn, state.block_file_members).expect("clear membership index");
            delete_key_if_present(&mut txn, state.meta, PRUNE_INDEX_VERSION_KEY)
                .expect("delete index version");
            delete_key_if_present(&mut txn, state.meta, PRUNE_STATE_KEY)
                .expect("delete prune state");
            txn.commit().expect("commit legacy fixture");
        }
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen and backfill index");
        assert_eq!(
            reopened
                .load_prune_state()
                .expect("backfilled prune state")
                .retained_raw_bytes,
            expected_bytes
        );
        assert_eq!(
            reopened
                .list_block_file_manifests()
                .expect("backfilled manifests")
                .len(),
            2
        );
        assert!(reopened
            .load_block(first.header.block_hash())
            .expect("load retained block")
            .is_some());
    }

    #[test]
    fn inconsistent_prune_manifest_fails_closed_before_deletion() {
        let root = temp_data_dir("prune-manifest-fail-closed");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let _block_file_guard = BlockFileTestGuard::rotate_every_record();
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let second = sample_block(Network::Regnet, 2, first.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        database.append_block(2, &second).expect("append second");
        let genesis_record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis record")
            .expect("genesis record");
        let genesis_path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", genesis_record.file_number));

        {
            let state = database.state.read().expect("database lock");
            let mut txn = state.env.begin_rw_txn().expect("rw txn");
            let key = block_file_key(genesis_record.file_number);
            let bytes = txn.get(state.block_files, &key).expect("manifest").to_vec();
            let mut manifest: BlockFileManifest =
                bincode::deserialize(&bytes).expect("decode manifest");
            manifest.archive_bytes = manifest.archive_bytes.saturating_add(1);
            let value = bincode::serialize(&manifest).expect("encode manifest");
            txn.put(state.block_files, &key, &value, WriteFlags::empty())
                .expect("write corrupt manifest");
            txn.commit().expect("commit corrupt fixture");
        }

        assert!(matches!(
            database.prune_archived_blocks(2, 2),
            Err(StorageError::CorruptData)
        ));
        assert!(genesis_path.exists());
        assert!(database
            .load_block_record(genesis.header.block_hash())
            .expect("load untouched record")
            .is_some_and(|record| !record.pruned));
        assert!(database
            .load_block(genesis.header.block_hash())
            .expect("load untouched block")
            .is_some());
    }

    #[test]
    fn forged_pending_prune_journal_fails_closed_before_startup_deletion() {
        let root = temp_data_dir("forged-prune-journal");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        database.append_block(0, &genesis).expect("append genesis");
        let record = database
            .load_block_record(genesis.header.block_hash())
            .expect("load genesis record")
            .expect("genesis record");
        let path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", record.file_number));
        let mut prune_state = database.load_prune_state().expect("prune state");
        prune_state.pending_delete_files = vec![record.file_number];
        database
            .save_prune_state(&prune_state)
            .expect("write forged journal fixture");
        drop(database);

        assert!(matches!(
            Database::open(Network::Regnet),
            Err(StorageError::CorruptData)
        ));
        assert!(path.exists());
    }

    /// Release-mode cost of one block disconnect over a large UTXO set:
    /// cargo test --release -p atho-storage --lib disconnect_cost -- --ignored --nocapture
    /// Set ATHO_BENCH_UTXOS to change the set size (default 200,000).
    #[test]
    #[ignore]
    fn disconnect_cost_full_rewrite_vs_undo_delta() {
        let utxo_count: usize = std::env::var("ATHO_BENCH_UTXOS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(200_000);
        let root = temp_data_dir("disconnect-cost");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let snapshot_for = |blocks: &[Block]| {
            let tip = blocks.last().expect("tip");
            ChainstateSnapshot {
                height: tip.header.height,
                tip_hash: tip.header.block_hash(),
                tip_header: Some(tip.header.clone()),
                // The wide fixture block exceeds ASWB; storage does not check it.
                adaptive_block_limit:
                    atho_core::consensus::block_size::derive_limit_state_from_blocks(&blocks[..1]),
            }
        };
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        database
            .commit_chainstate(
                &snapshot_for(std::slice::from_ref(&genesis)),
                &[],
                Some((0, &genesis)),
            )
            .expect("genesis");
        // Storage-level fixture: one wide transaction populates the UTXO set.
        let wide = Transaction {
            version: 1,
            inputs: vec![],
            outputs: (0..utxo_count)
                .map(|i| TxOutput {
                    value_atoms: 1_000 + i as u64,
                    locking_script: vec![3; 34],
                })
                .collect(),
            lock_time: 1,
            witness: vec![],
        };
        let first =
            block_with_transactions(Network::Regnet, 1, genesis.header.block_hash(), vec![wide]);
        let after_first = snapshot_for(&[genesis.clone(), first.clone()]);
        database
            .commit_chainstate(&after_first, &[], Some((1, &first)))
            .expect("populate");
        let second = sample_block(Network::Regnet, 2, first.header.block_hash());
        let after_second = snapshot_for(&[genesis.clone(), first.clone(), second.clone()]);
        let undo = BlockUndo {
            spent: vec![],
            created: (0..second.transactions[0].outputs.len() as u32)
                .map(|i| output_entry(Network::Regnet, &second.transactions[0], i, 2))
                .collect(),
        };
        let utxos_after_first = database.load_utxos().expect("utxos");

        for round in 0..3 {
            database
                .commit_chainstate(&after_second, &[], Some((2, &second)))
                .expect("connect");
            let start = std::time::Instant::now();
            database
                .commit_chainstate(&after_first, &utxos_after_first, None)
                .expect("full rewrite disconnect");
            let full = start.elapsed();
            database
                .commit_chainstate(&after_second, &[], Some((2, &second)))
                .expect("reconnect");
            let start = std::time::Instant::now();
            database
                .commit_chainstate_disconnect(&after_first, &second, &undo)
                .expect("delta disconnect");
            let delta = start.elapsed();
            println!(
                "round {round}: utxos={utxo_count} full_rewrite={full:?} undo_delta={delta:?}"
            );
        }
    }

    #[test]
    fn disconnect_applies_undo_delta_and_matches_a_full_rescan() {
        let root = temp_data_dir("disconnect-undo-delta");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let snapshot_for = |blocks: &[Block]| {
            let tip = blocks.last().expect("tip");
            ChainstateSnapshot {
                height: tip.header.height,
                tip_hash: tip.header.block_hash(),
                tip_header: Some(tip.header.clone()),
                adaptive_block_limit:
                    atho_core::consensus::block_size::derive_limit_state_from_blocks(blocks),
            }
        };
        let witness = || {
            TxWitness {
                signature: vec![0; atho_core::constants::FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![0; atho_core::constants::FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![atho_core::transaction::WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0; 2],
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes()
        };

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        database
            .commit_chainstate(
                &snapshot_for(std::slice::from_ref(&genesis)),
                &[],
                Some((0, &genesis)),
            )
            .expect("genesis");
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let after_first = snapshot_for(&[genesis.clone(), first.clone()]);
        database
            .commit_chainstate(&after_first, &[], Some((1, &first)))
            .expect("first");
        let mut utxos_after_first = database.load_utxos().expect("utxos");
        utxos_after_first.sort_by_key(|entry| (entry.txid, entry.output_index));

        // Block 2 spends block 1's coinbase, then spends that spend's output
        // inside the same block (created-and-spent must not be restored).
        let first_coinbase = output_entry(Network::Regnet, &first.transactions[0], 0, 1);
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: atho_core::consensus::subsidy::block_subsidy_atoms_for_network(
                    Network::Regnet,
                    2,
                ),
                locking_script: vec![9, 9, 2],
            }],
            lock_time: 2,
            witness: vec![],
        };
        let spend = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: first_coinbase.txid,
                output_index: first_coinbase.output_index,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: first_coinbase.value_atoms.saturating_sub(1),
                locking_script: vec![4, 5, 6],
            }],
            lock_time: 2,
            witness: witness(),
        };
        let chained = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: spend.txid(),
                output_index: 0,
                unlocking_script: vec![4, 5, 6],
            }],
            outputs: vec![TxOutput {
                value_atoms: first_coinbase.value_atoms.saturating_sub(2),
                locking_script: vec![7, 7, 7],
            }],
            lock_time: 2,
            witness: witness(),
        };
        let second = block_with_transactions(
            Network::Regnet,
            2,
            first.header.block_hash(),
            vec![coinbase.clone(), spend.clone(), chained.clone()],
        );
        let undo = BlockUndo {
            spent: vec![first_coinbase.clone()],
            created: vec![
                output_entry(Network::Regnet, &coinbase, 0, 2),
                output_entry(Network::Regnet, &chained, 0, 2),
            ],
        };
        let after_second = snapshot_for(&[genesis.clone(), first.clone(), second.clone()]);
        database
            .commit_chainstate(&after_second, &[], Some((2, &second)))
            .expect("second");

        // A tampered undo record is refused atomically: nothing changes.
        let mut bad_undo = undo.clone();
        bad_undo.spent[0].value_atoms += 1;
        bad_undo.created.clear();
        bad_undo
            .created
            .push(output_entry(Network::Regnet, &coinbase, 0, 2));
        bad_undo
            .created
            .push(output_entry(Network::Regnet, &spend, 0, 2));
        assert!(database
            .commit_chainstate_disconnect(&after_first, &second, &bad_undo)
            .is_err());
        assert_eq!(
            database.load_block_hash_by_height(2).expect("height index"),
            Some(second.header.block_hash())
        );
        database
            .verify_or_initialize_utxo_integrity()
            .expect("integrity intact after refused disconnect");

        database
            .commit_chainstate_disconnect(&after_first, &second, &undo)
            .expect("delta disconnect");
        let mut utxos = database.load_utxos().expect("utxos after disconnect");
        utxos.sort_by_key(|entry| (entry.txid, entry.output_index));
        assert_eq!(utxos, utxos_after_first);
        // The stored integrity record equals a from-scratch rescan.
        database
            .verify_or_initialize_utxo_integrity()
            .expect("integrity matches rescan");
        assert_eq!(database.load_block_hash_by_height(2).expect("index"), None);
        assert_eq!(
            database.load_block_hash_by_height(1).expect("index"),
            Some(first.header.block_hash())
        );
        let record = database
            .load_block_record(second.header.block_hash())
            .expect("record")
            .expect("archived block kept");
        assert!(!record.main_chain);
        let persisted = database
            .load_chainstate_snapshot()
            .expect("snapshot")
            .expect("present");
        assert_eq!(persisted.height, 1);
        assert_eq!(persisted.tip_hash, first.header.block_hash());

        // Disconnecting again from the wrong tip is refused.
        assert!(database
            .commit_chainstate_disconnect(&after_first, &second, &undo)
            .is_err());
        // The same block reconnects cleanly on top of the reverted state.
        database
            .commit_chainstate(&after_second, &[], Some((2, &second)))
            .expect("reconnect after disconnect");
        database
            .verify_or_initialize_utxo_integrity()
            .expect("integrity after reconnect");
        assert_eq!(
            database.load_block_hash_by_height(2).expect("index"),
            Some(second.header.block_hash())
        );
    }

    #[test]
    fn commit_chainstate_appended_block_applies_utxo_delta() {
        let root = temp_data_dir("incremental-utxo-delta");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let snapshot = ChainstateSnapshot {
            height: 0,
            tip_hash: genesis.header.block_hash(),
            tip_header: Some(genesis.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                std::slice::from_ref(&genesis),
            ),
        };
        database
            .commit_chainstate(&snapshot, &[], Some((0, &genesis)))
            .expect("commit genesis delta");
        assert_eq!(
            database
                .canonical_chain_size_bytes()
                .expect("canonical genesis size"),
            genesis.full_size_bytes() as u64
        );

        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let snapshot = ChainstateSnapshot {
            height: 1,
            tip_hash: first.header.block_hash(),
            tip_header: Some(first.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &[genesis.clone(), first.clone()],
            ),
        };
        database
            .commit_chainstate(&snapshot, &[], Some((1, &first)))
            .expect("commit first delta without full utxo image");
        assert_eq!(
            database
                .canonical_chain_size_bytes()
                .expect("canonical extension size"),
            genesis
                .full_size_bytes()
                .saturating_add(first.full_size_bytes()) as u64
        );

        let first_coinbase = output_entry(Network::Regnet, &first.transactions[0], 0, 1);
        let mut utxos = database.load_utxos().expect("load utxos");
        utxos.sort_by_key(|entry| entry.txid);
        assert!(utxos.iter().any(|entry| entry.txid == first_coinbase.txid
            && entry.output_index == first_coinbase.output_index));

        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: atho_core::consensus::subsidy::block_subsidy_atoms_for_network(
                    Network::Regnet,
                    2,
                ),
                locking_script: vec![9, 9, 2],
            }],
            lock_time: 2,
            witness: vec![],
        };
        let spend = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: first_coinbase.txid,
                output_index: first_coinbase.output_index,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: first_coinbase.value_atoms.saturating_sub(1),
                locking_script: vec![4, 5, 6],
            }],
            lock_time: 2,
            // Storage-delta fixture: canonical witness shape for ASWB
            // accounting, not a cryptographically valid spend fixture.
            witness: TxWitness {
                signature: vec![0; atho_core::constants::FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![0; atho_core::constants::FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![atho_core::transaction::WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0; 2],
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        };
        let second = block_with_transactions(
            Network::Regnet,
            2,
            first.header.block_hash(),
            vec![coinbase.clone(), spend.clone()],
        );
        let snapshot = ChainstateSnapshot {
            height: 2,
            tip_hash: second.header.block_hash(),
            tip_header: Some(second.header.clone()),
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &[genesis.clone(), first.clone(), second.clone()],
            ),
        };
        database
            .commit_chainstate(&snapshot, &[], Some((2, &second)))
            .expect("commit spend delta without full utxo image");

        let utxos = database.load_utxos().expect("load updated utxos");
        assert!(!utxos.iter().any(|entry| entry.txid == first_coinbase.txid
            && entry.output_index == first_coinbase.output_index));
        let spend_output = output_entry(Network::Regnet, &spend, 0, 2);
        assert!(utxos.iter().any(|entry| entry.txid == spend_output.txid
            && entry.output_index == spend_output.output_index));
        let coinbase_output = output_entry(Network::Regnet, &coinbase, 0, 2);
        assert!(utxos.iter().any(|entry| entry.txid == coinbase_output.txid
            && entry.output_index == coinbase_output.output_index));
    }

    #[test]
    fn persisted_undo_checksum_rejects_damaged_or_legacy_records() {
        let root = temp_data_dir("undo-integrity");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let block_hash = [7; 48];
        let undo = BlockUndoRecord {
            height: 1,
            block_hash,
            previous_tip: None,
            previous_tip_hash: [3; 48],
            previous_adaptive_block_limit: atho_core::consensus::block_size::initial_limit_state(),
            block_undo: BlockUndo::empty(),
        };
        let encoded = encode_block_undo(Network::Regnet, &undo).expect("encode undo");
        database
            .put(Dataset::BlockUndos, &block_hash, &encoded)
            .expect("persist undo");
        assert!(database
            .load_block_undo(block_hash)
            .expect("valid undo")
            .is_some());

        let mut damaged = encoded;
        *damaged.last_mut().expect("nonempty undo") ^= 1;
        database
            .put(Dataset::BlockUndos, &block_hash, &damaged)
            .expect("persist damaged undo");
        assert!(matches!(
            database.load_block_undo(block_hash),
            Err(StorageError::CorruptData)
        ));

        let legacy = bincode::serialize(&undo).expect("legacy serialization");
        database
            .put(Dataset::BlockUndos, &block_hash, &legacy)
            .expect("persist legacy undo");
        assert!(matches!(
            database.load_block_undo(block_hash),
            Err(StorageError::CorruptData)
        ));
    }

    #[test]
    fn startup_rejects_damaged_retained_undo() {
        let root = temp_data_dir("startup-undo-integrity");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        database.append_block(0, &genesis).expect("archive genesis");
        database.append_block(1, &first).expect("archive first");
        let block_hash = first.header.block_hash();
        let undo = BlockUndoRecord {
            height: 1,
            block_hash,
            previous_tip: Some(genesis.header.clone()),
            previous_tip_hash: genesis.header.block_hash(),
            previous_adaptive_block_limit: atho_core::consensus::block_size::initial_limit_state(),
            block_undo: BlockUndo::empty(),
        };
        let mut bytes = encode_block_undo(Network::Regnet, &undo).expect("encode undo");
        database
            .put(Dataset::BlockUndos, &block_hash, &bytes)
            .expect("persist undo");
        drop(database);
        let reopened = Database::open(Network::Regnet).expect("valid undo restart");
        *bytes.last_mut().expect("nonempty undo") ^= 1;
        reopened
            .put(Dataset::BlockUndos, &block_hash, &bytes)
            .expect("corrupt undo");
        drop(reopened);
        assert!(matches!(
            Database::open(Network::Regnet),
            Err(StorageError::CorruptData)
        ));
    }

    #[test]
    fn startup_classifies_legacy_unchecked_undo_separately_from_corruption() {
        let root = temp_data_dir("startup-legacy-undo");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        database.append_block(0, &genesis).expect("archive genesis");
        database.append_block(1, &first).expect("archive first");
        let undo = BlockUndoRecord {
            height: 1,
            block_hash: first.header.block_hash(),
            previous_tip: Some(genesis.header.clone()),
            previous_tip_hash: genesis.header.block_hash(),
            previous_adaptive_block_limit: atho_core::consensus::block_size::initial_limit_state(),
            block_undo: BlockUndo::empty(),
        };
        let legacy = bincode::serialize(&undo).expect("legacy serialization");
        database
            .put(Dataset::BlockUndos, &undo.block_hash, &legacy)
            .expect("persist legacy undo");
        drop(database);
        assert!(matches!(
            Database::open(Network::Regnet),
            Err(StorageError::LegacyUndoRequiresResync)
        ));
    }

    #[test]
    fn full_snapshot_commit_faults_leave_prior_snapshot_intact() {
        let root = temp_data_dir("snapshot-faults");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let first = sample_block(Network::Regnet, 1, genesis.header.block_hash());
        let second = sample_block(Network::Regnet, 2, first.header.block_hash());
        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        database.append_block(2, &second).expect("append second");

        let initial_snapshot = ChainstateSnapshot {
            height: 1,
            tip_hash: first.header.block_hash(),
            tip_header: None,
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &[genesis.clone(), first.clone()],
            ),
        };
        let initial_utxos = vec![output_entry(Network::Regnet, &first.transactions[0], 0, 1)];
        database
            .save_chainstate_snapshot(&initial_snapshot, &initial_utxos)
            .expect("persist initial snapshot");

        let replacement_snapshot = ChainstateSnapshot {
            height: 2,
            tip_hash: second.header.block_hash(),
            tip_header: None,
            adaptive_block_limit: atho_core::consensus::block_size::derive_limit_state_from_blocks(
                &[genesis.clone(), first.clone(), second.clone()],
            ),
        };
        let replacement_utxos = vec![
            output_entry(Network::Regnet, &first.transactions[0], 0, 1),
            output_entry(Network::Regnet, &second.transactions[0], 0, 2),
        ];

        for point in [
            CommitFaultPoint::AfterSnapshotWrite,
            CommitFaultPoint::AfterStateWrite,
            CommitFaultPoint::BeforeCommit,
        ] {
            Database::inject_commit_fault_for_test(point, 1);
            let result =
                database.save_chainstate_snapshot(&replacement_snapshot, &replacement_utxos);
            Database::clear_commit_fault_for_test();

            assert!(
                matches!(result, Err(StorageError::Io(_))),
                "fault point {point:?}"
            );
            let persisted_snapshot = database
                .load_chainstate_snapshot()
                .expect("load snapshot")
                .expect("snapshot present");
            assert_eq!(
                persisted_snapshot.height, initial_snapshot.height,
                "fault point {point:?}"
            );
            assert_eq!(
                persisted_snapshot.tip_hash, initial_snapshot.tip_hash,
                "fault point {point:?}"
            );

            let mut persisted_utxos = database.load_utxos().expect("load utxos");
            let mut expected_utxos = initial_utxos.clone();
            sort_utxos_for_consistency_check(&mut persisted_utxos);
            sort_utxos_for_consistency_check(&mut expected_utxos);
            assert_eq!(persisted_utxos, expected_utxos, "fault point {point:?}");
        }
    }

    #[test]
    fn load_block_rebuilds_when_raw_archive_has_wrong_network_magic() {
        let root = temp_data_dir("raw-cross-network");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        let block = sample_block(Network::Regnet, 0, [0; 48]);
        let block_hash = block.header.block_hash();
        database.append_block(0, &block).expect("append block");
        let record = database
            .load_block_record(block_hash)
            .expect("load record")
            .expect("record");
        let location = record.file_location();
        let raw_path = database
            .block_storage_path()
            .join(format!("blk{:05}.dat", location.file_number));
        let mut raw_file = fs::OpenOptions::new()
            .write(true)
            .open(raw_path)
            .expect("open raw block file");
        raw_file
            .seek(SeekFrom::Start(location.record_offset))
            .expect("seek raw wrapper");
        raw_file
            .write_all(&Network::Mainnet.p2p_magic())
            .expect("write wrong magic");
        raw_file.flush().expect("flush raw corruption");

        let recovered = database
            .load_block(block_hash)
            .expect("load block from indexed metadata")
            .expect("block");

        assert_eq!(recovered.header.block_hash(), block_hash);
        assert_eq!(recovered.header.network_id, Network::Regnet);
        assert_eq!(recovered.transactions, block.transactions);
    }

    #[test]
    fn indexed_block_recovery_is_not_confused_by_duplicate_txid_aliases() {
        let root = temp_data_dir("duplicate-txid-index-recovery");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        let duplicate_tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 123,
                locking_script: vec![9, 9, 9],
            }],
            lock_time: 77,
            witness: vec![],
        };
        let genesis = sample_block(Network::Regnet, 0, [0; 48]);
        let genesis_hash = genesis.header.block_hash();
        let first =
            block_with_transactions(Network::Regnet, 1, genesis_hash, vec![duplicate_tx.clone()]);
        let first_hash = first.header.block_hash();
        let second =
            block_with_transactions(Network::Regnet, 2, first_hash, vec![duplicate_tx.clone()]);
        let second_hash = second.header.block_hash();

        assert_eq!(first.transactions[0].txid(), second.transactions[0].txid());
        assert_ne!(first_hash, second_hash);

        database.append_block(0, &genesis).expect("append genesis");
        database.append_block(1, &first).expect("append first");
        database.append_block(2, &second).expect("append second");

        let txid_alias = database
            .load_transaction(duplicate_tx.txid())
            .expect("load txid alias")
            .expect("txid alias present");
        assert_eq!(txid_alias.block_hash, second_hash);

        fs::remove_dir_all(database.block_storage_path()).expect("remove raw archive");

        let recovered_first = database
            .load_block(first_hash)
            .expect("recover first from tx index")
            .expect("first block present");
        let recovered_second = database
            .load_block(second_hash)
            .expect("recover second from tx index")
            .expect("second block present");

        assert_eq!(recovered_first.header.block_hash(), first_hash);
        assert_eq!(recovered_first.transactions, first.transactions);
        assert_eq!(recovered_second.header.block_hash(), second_hash);
        assert_eq!(recovered_second.transactions, second.transactions);
    }

    #[test]
    fn runtime_state_tracks_started_and_clean_shutdown_markers() {
        let root = temp_data_dir("runtime-state");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");

        database.mark_runtime_started().expect("mark started");
        let started = database
            .load_runtime_state()
            .expect("runtime state")
            .expect("present runtime state");
        assert!(!started.last_clean_shutdown);
        assert!(started.last_runtime_started_unix > 0);

        database.mark_clean_shutdown().expect("mark clean");
        let stopped = database
            .load_runtime_state()
            .expect("runtime state after stop")
            .expect("present runtime state after stop");
        assert!(stopped.last_clean_shutdown);
        assert!(stopped.last_shutdown_unix > 0);
    }

    #[test]
    fn independent_database_readers_do_not_serialize_on_the_state_lock() {
        let root = temp_data_dir("concurrent-readers");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Arc::new(Database::open(Network::Regnet).expect("open db"));
        let held_reader = database.state.read().expect("first reader");
        let (sender, receiver) = mpsc::channel();
        let concurrent_database = Arc::clone(&database);

        let reader = std::thread::spawn(move || {
            let result = concurrent_database.load_storage_metadata();
            sender.send(result).expect("send concurrent read result");
        });

        let metadata = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("second reader must not wait for the first")
            .expect("read storage metadata")
            .expect("storage metadata present");
        assert_eq!(metadata.network_name, Network::Regnet.id());
        drop(held_reader);
        reader.join().expect("join concurrent reader");
    }

    #[test]
    fn unclean_runtime_state_runs_startup_self_check_and_clears_commit_journal() {
        let root = temp_data_dir("startup-self-check");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let database = Database::open(Network::Regnet).expect("open db");
        database.mark_runtime_started().expect("mark started");
        CommitJournalGuard::begin(Network::Regnet, "commit", 0, None)
            .expect("write journal")
            .finish();
        fs::write(
            path::storage_commit_journal_path(Network::Regnet),
            b"stale-journal",
        )
        .expect("rewrite stale journal");
        drop(database);

        let reopened = Database::open(Network::Regnet).expect("reopen db");
        let runtime_state = reopened
            .load_runtime_state()
            .expect("runtime state after reopen")
            .expect("present runtime state after reopen");
        assert!(runtime_state.last_clean_shutdown);
        assert!(runtime_state.last_recovery_check_unix > 0);
        assert!(!path::storage_commit_journal_path(Network::Regnet).exists());
    }
}

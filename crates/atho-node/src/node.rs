// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Core in-process full-node state machine.
use crate::config::NodeConfig;
use crate::dev;
use crate::error::NodeError;
use crate::mempool::{Mempool, MempoolEntry, MempoolLimits, MempoolRelaySnapshot};
use crate::miner::Miner;
use crate::mining::CandidateTemplateSelectionCache;
#[cfg(test)]
use crate::test_support::acquire_global_test_lock;
use crate::validation::ValidationError;
use atho_core::block::Block;
use atho_core::block::BlockHeader;
use atho_core::consensus::pow;
#[cfg(test)]
use atho_core::constants::ADDRESS_DIGEST_BYTES;
use atho_core::constants::{HIGH_VALUE_CONFIRMATIONS, MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS};
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_p2p::address_manager::{format_remote_addr, parse_remote_addr};
use atho_p2p::protocol::PeerAddress;
use atho_storage::chain_events::{ChainEvent, ChainEventHistory, ChainEventKind};
use atho_storage::chainstate::{
    ChainSelectionOutcome, ChainSelectionResult, ChainSnapshotBundle,
    Chainstate as StorageChainstate, FinalizedCheckpoint,
};
use atho_storage::db::{
    BlockArchiveRecord, BlockPruneReport, PeerHealthRecord, PeerRecord, PruneState,
    TransactionArchiveRecord,
};
use atho_storage::error::StorageError;
use atho_storage::reorg::{
    PendingReorgGuard, ReorgBlockRef, ReorgEvent, ReorgInputRecord, ReorgOutputRecord, ReorgTip,
    ReorgTransactionOutcome, ReorgTransactionRecord, ReorgTxRef, MAX_REORG_BLOCK_RECORDS,
    MAX_REORG_TRANSACTION_DETAILS, MAX_REORG_TRANSACTION_RECORDS,
    PENDING_REORG_GUARD_FORMAT_VERSION,
};
use atho_storage::settlement::{
    CompetingForkEvidence, CompetingForkStatus, EvidenceOutpoint, ObserverReport,
    PartialWorkReceipt, RejectedConflictEvidence, SettlementEvidenceLedger, MAX_CONFLICT_OUTPOINTS,
};
use bincode::Options;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

fn chain_trace_enabled() -> bool {
    dev::trace_logs_enabled()
        || matches!(
            std::env::var("ATHO_DEV_CHAIN_TRACE").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
        )
}

fn should_log_chain_progress(height: u64) -> bool {
    chain_trace_enabled() || height <= 10 || height.is_multiple_of(100)
}

fn current_unix_timestamp_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// Production policy decision: wall-clock future drift is live-node admission
// policy, not deterministic chainstate consensus. Nodes reject or buffer
// too-far-future blocks at ingress, while historical replay stays reproducible.
fn validate_block_local_timestamp_policy(
    block: &Block,
    maximum_timestamp: u64,
) -> Result<(), NodeError> {
    if block.header.timestamp > maximum_timestamp {
        return Err(NodeError::Validation(ValidationError::FutureBlockTimestamp));
    }
    Ok(())
}

fn validate_branch_local_timestamp_policy(
    branch: &[Block],
    maximum_timestamp: u64,
) -> Result<(), NodeError> {
    if branch
        .iter()
        .any(|block| block.header.timestamp > maximum_timestamp)
    {
        return Err(NodeError::Validation(ValidationError::FutureBlockTimestamp));
    }
    Ok(())
}

#[derive(Debug)]
pub struct Node {
    pub config: NodeConfig,
    chainstate: StorageChainstate,
    pub mempool: Mempool,
    pub(crate) candidate_template_selection_cache: RwLock<Option<CandidateTemplateSelectionCache>>,
    runtime_change_feed_started: bool,
    #[cfg(test)]
    _test_lock: crate::test_support::TestLockGuard,
}

impl Node {
    fn mempool_for_config(config: &NodeConfig) -> Mempool {
        Mempool::with_limits(MempoolLimits {
            max_transactions: config.mempool.max_transactions,
            max_vbytes: config.mempool.max_vbytes,
            ..MempoolLimits::default()
        })
    }

    pub fn new(config: NodeConfig) -> Self {
        #[cfg(test)]
        let test_lock = acquire_global_test_lock();
        let network = config.network;
        #[cfg(not(test))]
        config.apply_process_overrides();
        let mempool = Self::mempool_for_config(&config);
        Self {
            config,
            chainstate: StorageChainstate::new(network),
            mempool,
            candidate_template_selection_cache: RwLock::new(None),
            runtime_change_feed_started: false,
            #[cfg(test)]
            _test_lock: test_lock,
        }
    }

    pub fn network(&self) -> atho_core::network::Network {
        self.config.network
    }

    pub fn mark_runtime_started(&mut self) -> Result<(), NodeError> {
        let change_feed_result = if !self.runtime_change_feed_started
            && self.chainstate.chain_event_history().next_sequence > 1
        {
            self.chainstate
                .record_chain_events([mempool_reset_chain_event(self.network())])
        } else {
            Ok(())
        };
        self.runtime_change_feed_started = true;
        change_feed_result?;
        self.chainstate.mark_runtime_started()?;
        Ok(())
    }

    pub fn mark_clean_shutdown(&self) -> Result<(), NodeError> {
        self.chainstate.mark_clean_shutdown()?;
        Ok(())
    }

    pub fn height(&self) -> u64 {
        self.chainstate.height
    }

    pub fn tip_hash(&self) -> [u8; 48] {
        self.chainstate.tip_hash
    }

    pub fn checked_has_pruned_history(&self) -> Result<bool, NodeError> {
        self.chainstate
            .has_pruned_history()
            .map_err(NodeError::from)
    }

    pub fn utxo_snapshot(&self) -> atho_storage::utxo::UtxoSet {
        self.chainstate.utxo_snapshot()
    }

    pub fn utxo_entries(&self) -> impl Iterator<Item = &atho_storage::utxo::UtxoEntry> + '_ {
        self.chainstate.utxo_entries()
    }

    pub fn utxo_count(&self) -> usize {
        self.chainstate.utxo_count()
    }

    pub fn utxo_entry(
        &self,
        txid: [u8; 48],
        output_index: u32,
    ) -> Option<atho_storage::utxo::UtxoEntry> {
        self.chainstate.utxo_entry(txid, output_index)
    }

    pub fn blocks_len(&self) -> usize {
        self.chainstate.blocks().len()
    }

    pub fn blocks(&self) -> &[Block] {
        self.chainstate.blocks()
    }

    pub fn active_block_limit_vbytes_for_next_block(&self) -> u64 {
        self.chainstate.active_block_limit_vbytes_for_next_block()
    }

    pub fn adaptive_block_limit_state(
        &self,
    ) -> atho_core::consensus::block_size::AdaptiveBlockLimitState {
        self.chainstate.adaptive_block_limit_state()
    }

    pub fn mempool_verification_work(&self) -> usize {
        self.mempool.total_verification_work()
    }

    pub fn previous_epoch_block_usage_bps(&self) -> u64 {
        self.chainstate.previous_epoch_usage_bps()
    }

    pub fn current_epoch_block_usage_bps(&self) -> u64 {
        self.chainstate.current_epoch_usage_bps()
    }

    pub fn next_epoch_direction_if_closed_now(
        &self,
    ) -> atho_core::consensus::block_size::AdaptiveBlockLimitDirection {
        self.chainstate.current_epoch_direction_if_closed_now()
    }

    pub fn block_locator_hashes(&self) -> Vec<[u8; 48]> {
        const MAX_LOCATOR_HASHES: usize = 32;
        const LINEAR_RECENT_HASHES: usize = 10;

        let mut locator = Vec::new();
        let mut height = self.height();
        let mut step = 1u64;

        loop {
            if let Some(record) = self.block_record_by_height(height) {
                if locator.last().copied() != Some(record.block_hash) {
                    locator.push(record.block_hash);
                }
            } else if height == self.height() {
                let tip_hash = self.tip_hash();
                if locator.last().copied() != Some(tip_hash) {
                    locator.push(tip_hash);
                }
            }

            if height == 0 {
                break;
            }
            if locator.len().saturating_add(1) >= MAX_LOCATOR_HASHES {
                break;
            }
            if locator.len() >= LINEAR_RECENT_HASHES {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }

        let genesis_hash = genesis::genesis_hash(self.network());
        if locator.last().copied() != Some(genesis_hash) {
            if locator.len() >= MAX_LOCATOR_HASHES {
                let _ = locator.pop();
            }
            locator.push(genesis_hash);
        }
        locator
    }

    pub fn chainwork_bytes(&self) -> [u8; 48] {
        let chainwork = self.chainstate.chainwork_bytes();
        fixed_hash48_from_be_bytes(&chainwork)
    }

    pub fn canonical_blocks(&self) -> Result<Vec<Block>, NodeError> {
        self.chainstate.canonical_blocks().map_err(NodeError::from)
    }

    pub fn export_snapshot_bundle(&self) -> Result<ChainSnapshotBundle, NodeError> {
        self.chainstate
            .export_snapshot_bundle()
            .map_err(NodeError::from)
    }

    pub fn import_snapshot_bundle(&mut self, bundle: ChainSnapshotBundle) -> Result<(), NodeError> {
        self.chainstate
            .import_snapshot_bundle(bundle)
            .map_err(NodeError::from)?;
        self.revalidate_mempool_if_needed();
        Ok(())
    }

    pub fn contains_block(&self, block_hash: &[u8; 48]) -> bool {
        self.chainstate.contains_block(*block_hash).unwrap_or(false)
    }

    pub fn is_canonical_block(&self, block_hash: &[u8; 48]) -> bool {
        self.chainstate
            .is_canonical_block(*block_hash)
            .unwrap_or(false)
    }

    pub fn known_block_height(&self, block_hash: &[u8; 48]) -> Option<u64> {
        self.chainstate.known_block_height(*block_hash)
    }

    pub fn block_by_hash(&self, block_hash: [u8; 48]) -> Option<Block> {
        self.chainstate.block_by_hash(block_hash).ok().flatten()
    }

    pub fn block_transaction_page(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<
        Option<(usize, Vec<atho_core::transaction::Transaction>)>,
        atho_storage::error::StorageError,
    > {
        self.chainstate
            .block_transaction_page(block_hash, offset, limit)
    }

    pub fn block_raw_chunk(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<Option<(usize, Vec<u8>)>, atho_storage::error::StorageError> {
        self.chainstate.block_raw_chunk(block_hash, offset, limit)
    }

    pub fn block_by_height(&self, height: u64) -> Option<Block> {
        self.chainstate.block_by_height(height).ok().flatten()
    }

    /// Preserves storage errors for verification commands instead of treating
    /// corruption as a merely absent or pruned body.
    pub fn checked_block_by_height(&self, height: u64) -> Result<Option<Block>, NodeError> {
        self.chainstate
            .block_by_height(height)
            .map_err(NodeError::from)
    }

    pub(crate) fn block_hash_by_height(&self, height: u64) -> Option<[u8; 48]> {
        self.chainstate.block_hash_by_height(height).ok().flatten()
    }

    pub fn canonical_chain_size_bytes(&self) -> Result<u64, NodeError> {
        self.chainstate
            .canonical_chain_size_bytes()
            .map_err(NodeError::from)
    }

    pub fn branch_is_preferred_over_current(&self, branch: &[Block]) -> bool {
        let Some(first) = branch.first() else {
            return false;
        };
        let Some(fork_height) = self.known_block_height(&first.header.previous_block_hash) else {
            return false;
        };
        let Some(fork_block) = self.block_by_height(fork_height) else {
            return false;
        };
        if fork_block.header.block_hash() != first.header.previous_block_hash {
            return false;
        }

        let mut current_branch =
            Vec::with_capacity(self.height().saturating_sub(fork_height) as usize);
        for height in fork_height.saturating_add(1)..=self.height() {
            let Some(block) = self.block_by_height(height) else {
                return false;
            };
            current_branch.push(block);
        }
        pow::branch_is_preferred(branch, &current_branch)
    }

    pub fn block_record_by_hash(&self, block_hash: [u8; 48]) -> Option<BlockArchiveRecord> {
        self.chainstate
            .block_record_by_hash(block_hash)
            .ok()
            .flatten()
    }

    pub fn block_record_by_height(&self, height: u64) -> Option<BlockArchiveRecord> {
        self.chainstate
            .block_record_by_height(height)
            .ok()
            .flatten()
    }

    pub fn checked_block_record_by_height(
        &self,
        height: u64,
    ) -> Result<Option<BlockArchiveRecord>, NodeError> {
        self.chainstate
            .block_record_by_height(height)
            .map_err(NodeError::from)
    }

    pub fn transaction_record_by_txid(&self, txid: [u8; 48]) -> Option<TransactionArchiveRecord> {
        self.chainstate
            .transaction_record_by_txid(txid)
            .ok()
            .flatten()
    }

    /// Like [`Self::transaction_record_by_txid`], but only when the record's
    /// block is on the active chain.
    ///
    /// Storage keeps the transaction records of blocks that a reorg
    /// disconnected. Anything that tells a user a transaction is confirmed
    /// must use this lookup, or a double-spend that lost a reorg is reported
    /// as confirmed (FABLE-064).
    pub fn canonical_transaction_record_by_txid(
        &self,
        txid: [u8; 48],
    ) -> Option<TransactionArchiveRecord> {
        self.transaction_record_by_txid(txid)
            .filter(|record| self.is_canonical_block(&record.block_hash))
    }

    pub fn prune_depth(&self) -> u64 {
        self.chainstate.prune_depth()
    }

    pub fn archive_mode(&self) -> bool {
        self.config.storage.archive_mode
    }

    pub fn max_reorg_depth(&self) -> u64 {
        self.chainstate.max_reorg_depth()
    }

    pub fn reorg_events(&self) -> &[ReorgEvent] {
        self.chainstate.reorg_events()
    }

    pub fn last_reorg_event(&self) -> Option<&ReorgEvent> {
        self.chainstate.last_reorg_event()
    }

    pub fn active_settlement_pause(&self) -> Option<&ReorgEvent> {
        self.chainstate.active_settlement_pause()
    }

    pub fn pending_reorg_guard(&self) -> Option<&PendingReorgGuard> {
        self.chainstate.pending_reorg_guard()
    }

    pub fn chain_event_history(&self) -> &ChainEventHistory {
        self.chainstate.chain_event_history()
    }

    pub fn settlement_evidence(&self) -> &SettlementEvidenceLedger {
        self.chainstate.settlement_evidence()
    }

    pub fn record_competing_fork(
        &mut self,
        branch: &[Block],
        source_fingerprints: Vec<String>,
        status: CompetingForkStatus,
    ) -> Result<(), NodeError> {
        let Some(first) = branch.first() else {
            return Ok(());
        };
        let Some(last) = branch.last() else {
            return Ok(());
        };
        let Some(fork_height) = self.known_block_height(&first.header.previous_block_hash) else {
            return Ok(());
        };
        if fork_height >= self.height() {
            return Ok(());
        }
        let mut active_suffix = Vec::new();
        for height in fork_height.saturating_add(1)..=self.height() {
            let Some(block) = self.block_by_height(height) else {
                return Ok(());
            };
            active_suffix.push(block);
        }
        let observed_at_unix = current_unix_timestamp_seconds();
        self.chainstate
            .record_competing_fork_evidence(CompetingForkEvidence {
                sequence: 0,
                first_seen_unix: observed_at_unix,
                last_seen_unix: observed_at_unix,
                expires_at_unix: observed_at_unix
                    .saturating_add(crate::settlement::COMPETING_FORK_EVIDENCE_TTL_SECS),
                network: self.network(),
                fork_height,
                tip_height: last.header.height,
                tip_hash: last.header.block_hash(),
                previous_block_hash: last.header.previous_block_hash,
                branch_chainwork: pow::accumulated_chain_work(branch).to_bytes_be(),
                active_suffix_chainwork: pow::accumulated_chain_work(&active_suffix).to_bytes_be(),
                block_count: u32::try_from(branch.len()).unwrap_or(u32::MAX),
                source_fingerprints,
                status,
            })?;
        Ok(())
    }

    pub fn record_observer_report(&mut self, report: ObserverReport) -> Result<(), NodeError> {
        self.chainstate.record_observer_report(report)?;
        Ok(())
    }

    pub fn record_partial_work_receipt(
        &mut self,
        receipt: PartialWorkReceipt,
    ) -> Result<(), NodeError> {
        self.chainstate.record_partial_work_receipt(receipt)?;
        Ok(())
    }

    pub fn acknowledge_reorg_event(
        &mut self,
        sequence: u64,
    ) -> Result<Option<ReorgEvent>, NodeError> {
        Ok(self
            .chainstate
            .acknowledge_reorg_event(sequence, current_unix_timestamp_seconds())?)
    }

    pub fn acknowledge_pending_reorg_guard(
        &mut self,
        sequence: u64,
    ) -> Result<Option<PendingReorgGuard>, NodeError> {
        Ok(self
            .chainstate
            .acknowledge_pending_reorg_guard(sequence, current_unix_timestamp_seconds())?)
    }

    pub fn finalized_checkpoint(&self) -> Result<Option<FinalizedCheckpoint>, NodeError> {
        self.chainstate
            .finalized_checkpoint()
            .map_err(NodeError::from)
    }

    pub fn last_prune_report(&self) -> Option<&BlockPruneReport> {
        self.chainstate.last_prune_report()
    }

    pub fn last_prune_error(&self) -> Option<&str> {
        self.chainstate.last_prune_error()
    }

    pub fn prune_state(&self) -> &PruneState {
        self.chainstate.prune_state()
    }

    pub fn has_pruned_history(&self) -> bool {
        self.chainstate.has_pruned_history().unwrap_or(false)
    }

    pub fn load_peer_health(
        &self,
        remote_addr: &str,
    ) -> Result<Option<PeerHealthRecord>, NodeError> {
        self.chainstate
            .load_peer_health(remote_addr)
            .map_err(NodeError::from)
    }

    pub fn load_peer_record(&self, remote_addr: &str) -> Result<Option<PeerRecord>, NodeError> {
        self.chainstate
            .load_peer(remote_addr)
            .map_err(NodeError::from)
    }

    pub fn list_peer_records(&self) -> Result<Vec<PeerRecord>, NodeError> {
        self.chainstate.list_peers().map_err(NodeError::from)
    }

    pub fn save_peer_health(&self, record: &PeerHealthRecord) -> Result<(), NodeError> {
        self.chainstate
            .save_peer_health(record)
            .map_err(NodeError::from)
    }

    pub fn save_peer_record(&self, record: &PeerRecord) -> Result<(), NodeError> {
        self.chainstate.save_peer(record).map_err(NodeError::from)
    }

    pub fn observe_peer(
        &self,
        remote_addr: impl Into<String>,
        observed_height: u64,
        observed_unix: u64,
    ) -> Result<(), NodeError> {
        let remote_addr = remote_addr.into();
        let record = PeerRecord {
            network: self.network(),
            remote_addr: remote_addr.clone(),
            first_seen_height: observed_height,
            last_seen_height: observed_height,
            last_seen_unix: observed_unix,
        };
        let merged = match self.load_peer_record(&remote_addr)? {
            Some(existing) => PeerRecord {
                network: self.network(),
                remote_addr,
                first_seen_height: existing.first_seen_height,
                last_seen_height: record.last_seen_height,
                last_seen_unix: existing.last_seen_unix.max(record.last_seen_unix),
            },
            None => record,
        };
        self.save_peer_record(&merged)
    }

    pub fn observe_peer_address(
        &self,
        address: &PeerAddress,
        observed_height: u64,
        observed_unix: u64,
    ) -> Result<(), NodeError> {
        let mut record = PeerRecord {
            network: self.network(),
            remote_addr: format_remote_addr(address),
            first_seen_height: observed_height,
            last_seen_height: observed_height,
            last_seen_unix: observed_unix.max(address.last_seen_unix),
        };
        if let Some(existing) = self.load_peer_record(&record.remote_addr)? {
            record.first_seen_height = existing.first_seen_height;
            record.last_seen_unix = existing.last_seen_unix.max(record.last_seen_unix);
        }
        self.save_peer_record(&record)
    }

    pub fn peer_addresses(&self) -> Result<Vec<PeerAddress>, NodeError> {
        let mut records = self.list_peer_records()?;
        records.sort_by(|left, right| {
            right
                .last_seen_unix
                .cmp(&left.last_seen_unix)
                .then(right.last_seen_height.cmp(&left.last_seen_height))
                .then(left.remote_addr.cmp(&right.remote_addr))
        });
        Ok(records
            .into_iter()
            .filter(|record| record.network == self.network())
            .filter_map(|record| {
                let mut address =
                    parse_remote_addr(&record.remote_addr, self.network().p2p_port())?;
                if address.port == 0 {
                    return None;
                }
                address.last_seen_unix = record.last_seen_unix;
                Some(address)
            })
            .collect())
    }

    pub fn difficulty_target_for_next_block(&self) -> [u8; 48] {
        pow::target_for_next_block(self.network(), self.chainstate.blocks())
    }

    pub fn difficulty_target_for_next_block_at(&self, timestamp: u64) -> [u8; 48] {
        pow::target_for_next_block_with_timestamp(
            self.network(),
            self.chainstate.blocks(),
            timestamp,
        )
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    pub fn mempool_total_fee_atoms(&self) -> u64 {
        self.mempool.total_fee_atoms()
    }

    pub fn mempool_fingerprint(&self) -> [u8; 32] {
        self.mempool.fingerprint(self.network())
    }

    pub fn mempool_contains(&self, txid: &[u8; 48]) -> bool {
        self.mempool.contains(txid)
    }

    pub fn mempool_transaction(&self, txid: &[u8; 48]) -> Option<Transaction> {
        self.mempool.transaction(txid)
    }

    pub fn mempool_entry(&self, txid: &[u8; 48]) -> Option<MempoolEntry> {
        self.mempool.entry(txid)
    }

    pub fn mempool_entry_ref(&self, txid: &[u8; 48]) -> Option<&MempoolEntry> {
        self.mempool.entry_ref(txid)
    }

    pub fn mempool_entries(&self) -> Vec<MempoolEntry> {
        self.mempool.entries()
    }

    pub fn mempool_entries_iter(&self) -> impl Iterator<Item = &MempoolEntry> + '_ {
        self.mempool.entries_iter()
    }

    pub fn mempool_entries_by_fee_rate_iter(&self) -> impl Iterator<Item = &MempoolEntry> + '_ {
        self.mempool.ordered_entries_iter()
    }

    pub fn mempool_dependency_txids(&self, txid: &[u8; 48]) -> Option<Vec<[u8; 48]>> {
        self.mempool.dependency_txids(txid)
    }

    pub fn mempool_descendant_txids(&self, txid: &[u8; 48]) -> Option<Vec<[u8; 48]>> {
        self.mempool.descendant_txids(txid)
    }

    pub fn mempool_transactions(&self) -> Vec<Transaction> {
        self.mempool.transactions()
    }

    pub fn mempool_txids(&self) -> Vec<[u8; 48]> {
        self.mempool.txids()
    }

    pub(crate) fn mempool_relay_snapshot_since(&self, cursor: Option<u64>) -> MempoolRelaySnapshot {
        self.mempool.relay_snapshot_since(cursor)
    }

    pub fn mempool_total_raw_bytes(&self) -> usize {
        self.mempool.total_raw_bytes()
    }

    pub fn mempool_total_vbytes(&self) -> usize {
        self.mempool.total_vbytes()
    }

    #[cfg(any(test, feature = "devtools"))]
    #[doc(hidden)]
    pub fn dev_seed_chainstate(
        &mut self,
        height: u64,
        tip_hash: [u8; 48],
        utxos: impl IntoIterator<Item = atho_storage::utxo::UtxoEntry>,
    ) -> Result<(), NodeError> {
        self.chainstate.height = height;
        self.chainstate.tip_hash = tip_hash;
        for utxo in utxos {
            self.chainstate.insert_utxo(utxo)?;
        }
        Ok(())
    }

    /// Commits a chainstate image installed by `dev_seed_chainstate`.
    ///
    /// This is deliberately separate because many synthetic sync fixtures use
    /// invented tips that cannot be represented by the persisted block index.
    #[cfg(any(test, feature = "devtools"))]
    #[doc(hidden)]
    pub fn dev_persist_seeded_chainstate(&self) -> Result<(), NodeError> {
        self.chainstate.dev_persist_seeded_snapshot()?;
        Ok(())
    }

    /// Keep synthetic test-only UTXOs and heights away from persisted storage.
    #[cfg(test)]
    pub(crate) fn dev_use_in_memory_chainstate(&mut self) {
        self.chainstate = StorageChainstate::fresh(self.config.network);
    }

    #[cfg(any(test, feature = "devtools"))]
    #[doc(hidden)]
    pub fn dev_set_adaptive_block_limit_state(
        &mut self,
        state: atho_core::consensus::block_size::AdaptiveBlockLimitState,
    ) {
        self.chainstate.dev_set_adaptive_block_limit_state(state);
    }

    pub fn load_or_new(config: NodeConfig) -> Self {
        #[cfg(test)]
        let test_lock = acquire_global_test_lock();
        let network = config.network;
        #[cfg(not(test))]
        config.apply_process_overrides();
        let mempool = Self::mempool_for_config(&config);
        let mut node = Self {
            config,
            chainstate: StorageChainstate::load_or_new(network),
            mempool,
            candidate_template_selection_cache: RwLock::new(None),
            runtime_change_feed_started: false,
            #[cfg(test)]
            _test_lock: test_lock,
        };
        node.maybe_bootstrap_from_snapshot()
            .unwrap_or_else(|err| panic!("failed to load node snapshot bootstrap: {err}"));
        node
    }

    pub fn try_load_or_new(config: NodeConfig) -> Result<Self, NodeError> {
        #[cfg(test)]
        let test_lock = acquire_global_test_lock();
        let network = config.network;
        #[cfg(not(test))]
        config.apply_process_overrides();
        let mempool = Self::mempool_for_config(&config);
        let mut node = Self {
            config,
            chainstate: StorageChainstate::try_load_or_new(network)?,
            mempool,
            candidate_template_selection_cache: RwLock::new(None),
            runtime_change_feed_started: false,
            #[cfg(test)]
            _test_lock: test_lock,
        };
        node.maybe_bootstrap_from_snapshot()?;
        Ok(node)
    }

    pub fn try_load_or_recover(config: NodeConfig) -> Result<Self, NodeError> {
        #[cfg(test)]
        let test_lock = acquire_global_test_lock();
        let network = config.network;
        #[cfg(not(test))]
        config.apply_process_overrides();
        let mempool = Self::mempool_for_config(&config);
        let mut node = Self {
            config,
            chainstate: StorageChainstate::try_load_or_recover(network)?,
            mempool,
            candidate_template_selection_cache: RwLock::new(None),
            runtime_change_feed_started: false,
            #[cfg(test)]
            _test_lock: test_lock,
        };
        node.maybe_bootstrap_from_snapshot()?;
        Ok(node)
    }

    fn maybe_bootstrap_from_snapshot(&mut self) -> Result<(), NodeError> {
        let snapshot_path = self.config.sync.bootstrap_snapshot_path.trim();
        if snapshot_path.is_empty() || self.height() > 0 || self.blocks_len() > 1 {
            return Ok(());
        }

        let bundle_bytes = fs::read(snapshot_path).map_err(StorageError::Io)?;
        let expected_hash = self.config.sync.bootstrap_snapshot_hash.trim();
        if self.network() != Network::Regnet && expected_hash.is_empty() {
            return Err(NodeError::Storage(StorageError::CorruptData));
        }
        if !expected_hash.is_empty() {
            let actual_hash = hex::encode(sha3_384(&bundle_bytes));
            if actual_hash != expected_hash.to_ascii_lowercase() {
                return Err(NodeError::Storage(StorageError::CorruptData));
            }
        }
        let bundle: ChainSnapshotBundle = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(&bundle_bytes)
            .map_err(|_| StorageError::CorruptData)?;
        if self.network() == Network::Regnet {
            self.import_snapshot_bundle(bundle)?;
        } else {
            if !atho_storage::chainstate::snapshot_matches_audited_commitment(
                self.network(),
                &bundle,
            ) {
                return Err(NodeError::Storage(StorageError::CorruptData));
            }
            self.chainstate
                .import_audited_snapshot_bundle_fast(&bundle)?;
            if self.config.sync.background_validation {
                let network = self.network();
                std::thread::Builder::new()
                    .name("atho-snapshot-history-validation".to_string())
                    .spawn(move || {
                        let mut verifier = StorageChainstate::new(network);
                        match verifier.import_snapshot_bundle(bundle) {
                            Ok(()) => {
                                let _ = dev::append_log(
                                    "snapshot",
                                    "background historical snapshot validation completed",
                                );
                            }
                            Err(err) => {
                                let _ = dev::append_log(
                                    "snapshot",
                                    &format!(
                                        "CRITICAL background historical snapshot validation failed error={err}"
                                    ),
                                );
                            }
                        }
                    })
                    .map_err(|_| NodeError::Storage(StorageError::CorruptData))?;
            }
        }
        Ok(())
    }

    pub fn connect_block(&mut self, block: &Block) -> Result<(), NodeError> {
        self.connect_block_owned(block.clone())
    }

    /// Validates and connects an owned block without copying Falcon witnesses.
    pub fn connect_block_owned(&mut self, block: Block) -> Result<(), NodeError> {
        let block_height = block.header.height;
        let block_hash = block.header.block_hash();
        let previous_block_hash = block.header.previous_block_hash;
        let transaction_count = block.transactions.len();
        let confirmed_txids = block
            .transactions
            .iter()
            .map(Transaction::txid)
            .collect::<Vec<_>>();
        let block_summary = dev::summarize_block(&block);
        let maximum_timestamp =
            current_unix_timestamp_seconds().saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);
        validate_block_local_timestamp_policy(&block, maximum_timestamp)?;
        if let Err(err) = self.chainstate.connect_block_owned(block) {
            let _ = dev::append_log(
                "athod",
                &format!(
                    "block connect failed height={} error={} {}",
                    block_height, err, block_summary
                ),
            );
            return Err(match err {
                StorageError::Validation(validation) => NodeError::Validation(validation),
                other => NodeError::Storage(other),
            });
        }
        let confirmed_removals = self
            .mempool
            .remove_confirmed_transactions(&confirmed_txids, block_hash);
        let stale_removals = self.revalidate_mempool_if_needed();
        let mut chain_events = vec![block_chain_event(
            self.network(),
            ChainEventKind::BlockConnected,
            block_height,
            block_hash,
            previous_block_hash,
        )];
        chain_events.extend(confirmed_removals.into_iter().map(|removal| {
            transaction_chain_event(
                self.network(),
                ChainEventKind::MempoolTransactionRemoved,
                removal.entry.txid(),
                Some(removal.reason),
                None,
            )
        }));
        chain_events.extend(stale_removals.into_iter().map(|removal| {
            transaction_chain_event(
                self.network(),
                ChainEventKind::MempoolTransactionRemoved,
                removal.entry.txid(),
                Some(removal.reason),
                removal.related_txid,
            )
        }));
        self.record_chain_events_best_effort(chain_events);
        let mempool_count = self.mempool.len();
        if should_log_chain_progress(self.chainstate.height) {
            let _ = dev::append_log(
                "chain",
                &format!(
                    "connected height={} hash={} txs={} mempool={mempool_count}",
                    self.chainstate.height,
                    hex::encode(block_hash),
                    transaction_count
                ),
            );
        }
        Ok(())
    }

    pub fn admit_transaction(&mut self, entry: MempoolEntry) -> Result<[u8; 48], NodeError> {
        let candidate_txid = entry.txid();
        // A mempool transaction is being evaluated for the next candidate
        // block. Coinbase maturity includes that block in its confirmation
        // count, so validating at the current tip delays valid spends by one.
        let spend_height = self.chainstate.height.saturating_add(1);
        let conflicting_txid = {
            let chainstate = &self.chainstate;
            self.mempool
                .validated_conflict(
                    &entry,
                    self.network(),
                    spend_height,
                    |txid, output_index| chainstate.utxo_entry(*txid, output_index),
                )
                .ok()
                .flatten()
        };
        let shared_inputs = conflicting_txid.map(|accepted_txid| {
            let mut inputs = entry
                .transaction
                .inputs
                .iter()
                .filter(|input| {
                    self.mempool
                        .spending_txid(&input.previous_txid, input.output_index)
                        == Some(accepted_txid)
                })
                .map(|input| EvidenceOutpoint {
                    txid: input.previous_txid,
                    output_index: input.output_index,
                })
                .collect::<Vec<_>>();
            let truncated = inputs.len() > MAX_CONFLICT_OUTPOINTS;
            inputs.truncate(MAX_CONFLICT_OUTPOINTS);
            (accepted_txid, inputs, truncated)
        });
        let admission = {
            let chainstate = &self.chainstate;
            self.mempool.admit_with_evictions(
                entry,
                self.network(),
                spend_height,
                |txid, output_index| chainstate.utxo_entry(*txid, output_index),
            )
        };
        let (txid, evicted) = match admission {
            Ok(admitted) => admitted,
            Err(err) => {
                if err == ValidationError::MempoolConflict {
                    if let Some((accepted_txid, shared_inputs, inputs_truncated)) = shared_inputs {
                        if !shared_inputs.is_empty() {
                            let observed_at_unix = current_unix_timestamp_seconds();
                            let evidence = RejectedConflictEvidence {
                                sequence: 0,
                                observed_at_unix,
                                expires_at_unix: observed_at_unix.saturating_add(
                                    crate::settlement::REJECTED_CONFLICT_EVIDENCE_TTL_SECS,
                                ),
                                network: self.network(),
                                candidate_txid,
                                accepted_txid,
                                shared_inputs,
                                inputs_truncated,
                                source: String::from("mempool"),
                            };
                            if let Err(storage_err) =
                                self.chainstate.record_rejected_conflict_evidence(evidence)
                            {
                                let _ = dev::append_log(
                                    "mempool",
                                    &format!("failed to persist rejected conflict: {storage_err}"),
                                );
                            }
                        }
                    }
                }
                return Err(err.into());
            }
        };
        let mut chain_events = Vec::with_capacity(evicted.len() + 1);
        chain_events.extend(evicted.into_iter().map(|removal| {
            transaction_chain_event(
                self.network(),
                ChainEventKind::MempoolTransactionRemoved,
                removal.entry.txid(),
                Some(removal.reason),
                removal.related_txid,
            )
        }));
        chain_events.push(transaction_chain_event(
            self.network(),
            ChainEventKind::MempoolTransactionAdded,
            txid,
            Some(String::from(
                "accepted by local no-replacement mempool policy",
            )),
            None,
        ));
        self.record_chain_events_best_effort(chain_events);
        Ok(txid)
    }

    /// Runs the complete read-only phase of next-block mempool admission. This
    /// verifies consensus rules, Falcon witnesses, fee policy,
    /// package limits, and input conflicts without changing the live mempool or
    /// producing conflict evidence.
    pub fn test_transaction_acceptance(&self, transaction: &Transaction) -> Result<u64, NodeError> {
        if transaction.is_coinbase() {
            return Err(NodeError::Validation(ValidationError::InvalidCoinbase));
        }
        let spend_height = self.chainstate.height.saturating_add(1);
        let fee_atoms = self
            .mempool
            .transaction_fee_from_view(
                transaction,
                self.network(),
                spend_height,
                |txid, output_index| self.chainstate.utxo_entry(*txid, output_index),
            )
            .ok_or(NodeError::Validation(ValidationError::MissingUtxo))?;
        self.mempool.test_admit(
            &MempoolEntry::new(transaction.clone(), fee_atoms),
            self.network(),
            spend_height,
            |txid, output_index| self.chainstate.utxo_entry(*txid, output_index),
        )?;
        Ok(fee_atoms)
    }

    pub fn accept_relayed_transaction(
        &mut self,
        transaction: Transaction,
    ) -> Result<[u8; 48], NodeError> {
        if transaction.is_coinbase() {
            return Err(NodeError::Validation(ValidationError::InvalidCoinbase));
        }
        let chainstate = &self.chainstate;
        let fee_atoms = self
            .mempool
            .transaction_fee_from_view(
                &transaction,
                self.network(),
                self.chainstate.height,
                |txid, output_index| chainstate.utxo_entry(*txid, output_index),
            )
            .ok_or(NodeError::Validation(ValidationError::MissingUtxo))?;
        self.submit_transaction(MempoolEntry::new(transaction, fee_atoms))
    }

    pub fn mine_candidate_block(&self, miner: &Miner) -> Result<Block, NodeError> {
        Ok(miner.solve_block(self.build_candidate_block()?))
    }

    pub fn build_candidate_block(&self) -> Result<Block, NodeError> {
        crate::mining::build_candidate_block(self)
    }

    pub fn mine_and_connect_candidate_block(&mut self, miner: &Miner) -> Result<Block, NodeError> {
        let block = self.mine_candidate_block(miner)?;
        self.connect_block(&block)?;
        Ok(block)
    }

    pub fn submit_block(&mut self, block: &Block) -> Result<(), NodeError> {
        self.connect_block(block)
    }

    pub fn submit_block_owned(&mut self, block: Block) -> Result<(), NodeError> {
        self.connect_block_owned(block)
    }

    pub fn consider_branch(&mut self, branch: &[Block]) -> Result<ChainSelectionResult, NodeError> {
        let maximum_timestamp =
            current_unix_timestamp_seconds().saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);
        validate_branch_local_timestamp_policy(branch, maximum_timestamp)?;
        let old_tip = ReorgTip {
            height: self.chainstate.height,
            block_hash: self.chainstate.tip_hash,
            chainwork: self.chainstate.chainwork_bytes(),
        };
        let anticipated_disconnected = branch
            .first()
            .and_then(|first| {
                self.known_block_height(&first.header.previous_block_hash)
                    .filter(|fork_height| *fork_height < self.height())
            })
            .map(|fork_height| {
                let mut blocks = Vec::new();
                let mut transaction_count = 0usize;
                for height in fork_height.saturating_add(1)..=self.height() {
                    let Some(block) = self.block_by_height(height) else {
                        break;
                    };
                    transaction_count = transaction_count.saturating_add(block.transactions.len());
                    blocks.push(block);
                    if transaction_count >= MAX_REORG_TRANSACTION_RECORDS {
                        break;
                    }
                }
                blocks
            })
            .unwrap_or_default();
        let captured_details = self.capture_reorg_transaction_details(&anticipated_disconnected);
        let captured_mempool_details = self.capture_reorg_mempool_transaction_details();
        let started_guard_sequence = if anticipated_disconnected.is_empty()
            || self.chainstate.pending_reorg_guard().is_some()
        {
            None
        } else {
            let fork_height = anticipated_disconnected
                .first()
                .map(|block| block.header.height.saturating_sub(1))
                .unwrap_or(old_tip.height);
            let depth = old_tip.height.saturating_sub(fork_height);
            let candidate_tip = branch.last().ok_or(StorageError::EmptyBranch)?;
            let sequence = self.chainstate.next_reorg_sequence();
            self.chainstate.begin_reorg_guard(PendingReorgGuard {
                format_version: PENDING_REORG_GUARD_FORMAT_VERSION,
                sequence,
                observed_at_unix: current_unix_timestamp_seconds(),
                network: self.network(),
                depth,
                fork_height,
                old_tip: old_tip.clone(),
                candidate_tip: ReorgBlockRef {
                    height: candidate_tip.header.height,
                    block_hash: candidate_tip.header.block_hash(),
                },
                pause_until_height: candidate_tip
                    .header
                    .height
                    .saturating_add(HIGH_VALUE_CONFIRMATIONS),
                reviewed_at_unix: None,
            })?;
            Some(sequence)
        };
        let selection = match self.chainstate.select_branch(branch) {
            Ok(selection) => selection,
            Err(StorageError::ReorgTooDeep {
                depth,
                max_depth,
                fork_height,
                current_height,
            }) => {
                if let Some(sequence) = started_guard_sequence {
                    let _ = self.chainstate.cancel_reorg_guard(sequence);
                }
                let _ = dev::append_log(
                    "p2p",
                    &format!(
                        "deep reorg rejected depth={} max_depth={} fork_height={} current_height={}",
                        depth, max_depth, fork_height, current_height
                    ),
                );
                return Err(StorageError::ReorgTooDeep {
                    depth,
                    max_depth,
                    fork_height,
                    current_height,
                }
                .into());
            }
            Err(err) => {
                if let Some(sequence) = started_guard_sequence {
                    let _ = self.chainstate.cancel_reorg_guard(sequence);
                }
                return Err(err.into());
            }
        };
        match selection.outcome {
            ChainSelectionOutcome::KeptCurrent => {
                if let Some(sequence) = started_guard_sequence {
                    self.chainstate.cancel_reorg_guard(sequence)?;
                }
                return Ok(selection);
            }
            ChainSelectionOutcome::Extended | ChainSelectionOutcome::Reorged => {}
        }

        let mut confirmed_removals = Vec::new();
        for block in branch {
            confirmed_removals.extend(self.mempool.remove_block_transactions(block));
        }

        // Existing transactions must first be reconciled with the winning
        // branch so a disconnected transaction gets an accurate conflict
        // result when it is considered for readmission.
        let revalidated_removals = self.revalidate_mempool_if_needed();

        if selection.outcome == ChainSelectionOutcome::Reorged {
            let revalidated_removal_txids = revalidated_removals
                .iter()
                .map(|removal| removal.entry.txid())
                .collect::<BTreeSet<_>>();
            let event = self.reconcile_accepted_reorg(
                branch,
                &selection.disconnected,
                old_tip,
                captured_details,
                captured_mempool_details,
                revalidated_removals.clone(),
            );
            let mut chain_events = selection
                .disconnected
                .iter()
                .rev()
                .map(|block| {
                    block_chain_event(
                        self.network(),
                        ChainEventKind::BlockDisconnected,
                        block.header.height,
                        block.header.block_hash(),
                        block.header.previous_block_hash,
                    )
                })
                .collect::<Vec<_>>();
            chain_events.extend(branch.iter().map(|block| {
                block_chain_event(
                    self.network(),
                    ChainEventKind::BlockConnected,
                    block.header.height,
                    block.header.block_hash(),
                    block.header.previous_block_hash,
                )
            }));
            chain_events.extend(confirmed_removals.iter().map(|removal| {
                transaction_chain_event(
                    self.network(),
                    ChainEventKind::MempoolTransactionRemoved,
                    removal.entry.txid(),
                    Some(removal.reason.clone()),
                    None,
                )
            }));
            chain_events.extend(revalidated_removals.iter().map(|removal| {
                transaction_chain_event(
                    self.network(),
                    ChainEventKind::MempoolTransactionRemoved,
                    removal.entry.txid(),
                    Some(removal.reason.clone()),
                    removal.related_txid,
                )
            }));
            chain_events.extend(
                event
                    .transactions
                    .iter()
                    .filter(|record| {
                        record.original_height == 0
                            && !revalidated_removal_txids.contains(&record.txid)
                            && record
                                .reason
                                .as_deref()
                                .is_some_and(|reason| reason.starts_with("evicted after reorg"))
                    })
                    .map(|record| {
                        transaction_chain_event(
                            self.network(),
                            ChainEventKind::MempoolTransactionRemoved,
                            record.txid,
                            record.reason.clone(),
                            None,
                        )
                    }),
            );
            chain_events.extend(
                event
                    .transactions
                    .iter()
                    .filter(|record| record.outcome == ReorgTransactionOutcome::RestoredToMempool)
                    .map(|record| {
                        transaction_chain_event(
                            self.network(),
                            ChainEventKind::MempoolTransactionAdded,
                            record.txid,
                            Some(String::from(
                                "restored after canonical-chain reorganization",
                            )),
                            None,
                        )
                    }),
            );
            let persistence_error = self
                .chainstate
                .complete_reorg_event_with_chain_events(event.clone(), chain_events)
                .err();
            let paused = event.settlement_paused_at(self.height());
            let _ = dev::append_log(
                "reorg",
                &format!(
                    "accepted sequence={} depth={} fork_height={} old_tip={} new_tip={} settlement_paused={}{}",
                    event.sequence,
                    event.depth,
                    event.fork_height,
                    hex::encode(event.old_tip.block_hash),
                    hex::encode(event.new_tip.block_hash),
                    paused,
                    persistence_error
                        .as_ref()
                        .map(|err| format!(" persistence_error={err}"))
                        .unwrap_or_default(),
                ),
            );
            let settlement = event
                .settlement_pause_until_height
                .map(|height| {
                    format!(
                        "; automated settlement paused pending operator review and until at least height {height}"
                    )
                })
                .unwrap_or_default();
            let _ = crate::notifications::publish_operator_event(
                self.network(),
                crate::notifications::OperatorEventKind::ChainReorg,
                format!("Atho chain reorganization (depth {})", event.depth),
                format!(
                    "Fork at height {}; new tip {}{}",
                    event.fork_height,
                    hex::encode(event.new_tip.block_hash),
                    settlement,
                ),
                Some(String::from("getreorginfo")),
            );
        } else {
            let mut chain_events = branch
                .iter()
                .map(|block| {
                    block_chain_event(
                        self.network(),
                        ChainEventKind::BlockConnected,
                        block.header.height,
                        block.header.block_hash(),
                        block.header.previous_block_hash,
                    )
                })
                .collect::<Vec<_>>();
            chain_events.extend(confirmed_removals.into_iter().map(|removal| {
                transaction_chain_event(
                    self.network(),
                    ChainEventKind::MempoolTransactionRemoved,
                    removal.entry.txid(),
                    Some(removal.reason),
                    None,
                )
            }));
            chain_events.extend(revalidated_removals.into_iter().map(|removal| {
                transaction_chain_event(
                    self.network(),
                    ChainEventKind::MempoolTransactionRemoved,
                    removal.entry.txid(),
                    Some(removal.reason),
                    removal.related_txid,
                )
            }));
            self.record_chain_events_best_effort(chain_events);
        }
        Ok(selection)
    }

    fn capture_reorg_transaction_details(
        &self,
        blocks: &[Block],
    ) -> BTreeMap<[u8; 48], CapturedReorgTransactionDetails> {
        let mut captured = BTreeMap::new();
        let mut details_remaining = MAX_REORG_TRANSACTION_DETAILS;

        for tx in blocks
            .iter()
            .flat_map(|block| block.transactions.iter())
            .take(MAX_REORG_TRANSACTION_RECORDS)
        {
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            let mut details_truncated = false;

            for input in &tx.inputs {
                if details_remaining == 0 {
                    details_truncated = true;
                    break;
                }
                let source = self
                    .transaction_record_by_txid(input.previous_txid)
                    .and_then(|record| {
                        record
                            .transaction
                            .outputs
                            .get(input.output_index as usize)
                            .cloned()
                    });
                if source.is_none() {
                    details_truncated = true;
                }
                inputs.push(ReorgInputRecord {
                    previous_txid: input.previous_txid,
                    output_index: input.output_index,
                    value_atoms: source.as_ref().map(|output| output.value_atoms),
                    locking_script: source
                        .map(|output| output.locking_script)
                        .unwrap_or_default(),
                });
                details_remaining = details_remaining.saturating_sub(1);
            }
            for output in &tx.outputs {
                if details_remaining == 0 {
                    details_truncated = true;
                    break;
                }
                outputs.push(ReorgOutputRecord {
                    value_atoms: output.value_atoms,
                    locking_script: output.locking_script.clone(),
                });
                details_remaining = details_remaining.saturating_sub(1);
            }
            if inputs.len() != tx.inputs.len() || outputs.len() != tx.outputs.len() {
                details_truncated = true;
            }
            captured.insert(
                tx.txid(),
                CapturedReorgTransactionDetails {
                    inputs,
                    outputs,
                    details_truncated,
                },
            );
        }
        captured
    }

    fn capture_reorg_mempool_transaction_details(
        &self,
    ) -> BTreeMap<[u8; 48], CapturedReorgTransactionDetails> {
        let mut captured = BTreeMap::new();
        let mut details_remaining = MAX_REORG_TRANSACTION_DETAILS;
        for entry in self
            .mempool
            .entries_iter()
            .take(MAX_REORG_TRANSACTION_RECORDS)
        {
            let tx = &entry.transaction;
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            let mut details_truncated = false;
            for input in &tx.inputs {
                if details_remaining == 0 {
                    details_truncated = true;
                    break;
                }
                let utxo = self
                    .mempool
                    .output_entry(
                        &input.previous_txid,
                        input.output_index,
                        self.network(),
                        self.height(),
                    )
                    .or_else(|| {
                        self.chainstate
                            .utxo_entry(input.previous_txid, input.output_index)
                    });
                inputs.push(ReorgInputRecord {
                    previous_txid: input.previous_txid,
                    output_index: input.output_index,
                    value_atoms: utxo.as_ref().map(|entry| entry.value_atoms),
                    locking_script: utxo
                        .map(|entry| entry.locking_script)
                        .unwrap_or_else(|| input.unlocking_script.clone()),
                });
                details_remaining = details_remaining.saturating_sub(1);
            }
            for output in &tx.outputs {
                if details_remaining == 0 {
                    details_truncated = true;
                    break;
                }
                outputs.push(ReorgOutputRecord {
                    value_atoms: output.value_atoms,
                    locking_script: output.locking_script.clone(),
                });
                details_remaining = details_remaining.saturating_sub(1);
            }
            if inputs.len() != tx.inputs.len() || outputs.len() != tx.outputs.len() {
                details_truncated = true;
            }
            captured.insert(
                entry.txid(),
                CapturedReorgTransactionDetails {
                    inputs,
                    outputs,
                    details_truncated,
                },
            );
        }
        captured
    }

    fn reconcile_accepted_reorg(
        &mut self,
        branch: &[Block],
        disconnected: &[Block],
        old_tip: ReorgTip,
        mut captured_details: BTreeMap<[u8; 48], CapturedReorgTransactionDetails>,
        captured_mempool_details: BTreeMap<[u8; 48], CapturedReorgTransactionDetails>,
        revalidated_removals: Vec<crate::mempool::MempoolRemoval>,
    ) -> ReorgEvent {
        for (txid, details) in captured_mempool_details {
            captured_details.entry(txid).or_insert(details);
        }
        let winning_txids = branch
            .iter()
            .flat_map(|block| block.transactions.iter().map(Transaction::txid))
            .collect::<BTreeSet<_>>();
        let winning_spends = branch
            .iter()
            .flat_map(|block| block.transactions.iter())
            .flat_map(|tx| {
                let txid = tx.txid();
                tx.inputs
                    .iter()
                    .map(move |input| ((input.previous_txid, input.output_index), txid))
            })
            .collect::<BTreeMap<_, _>>();
        let total_disconnected_transactions = disconnected
            .iter()
            .map(|block| block.transactions.len() as u64)
            .sum();
        let mut transactions = Vec::new();
        let mut transaction_records_truncated =
            total_disconnected_transactions > MAX_REORG_TRANSACTION_RECORDS as u64;
        let mut conflict_replacements = BTreeMap::<[u8; 48], Option<ReorgTxRef>>::new();

        for (height, tx) in disconnected
            .iter()
            .flat_map(|block| {
                block
                    .transactions
                    .iter()
                    .map(move |tx| (block.header.height, tx))
            })
            .take(MAX_REORG_TRANSACTION_RECORDS)
        {
            let txid = tx.txid();
            let direct_replacement = tx.inputs.iter().find_map(|input| {
                winning_spends
                    .get(&(input.previous_txid, input.output_index))
                    .copied()
            });
            let mempool_replacement = self.mempool.conflicting_txid(tx);
            let (outcome, replacement, reason) = if winning_txids.contains(&txid) {
                (
                    ReorgTransactionOutcome::ConfirmedOnWinningBranch,
                    None,
                    Some(String::from(
                        "transaction also appears on the winning branch",
                    )),
                )
            } else if tx.is_coinbase() {
                (
                    ReorgTransactionOutcome::RemovedCoinbase,
                    None,
                    Some(String::from(
                        "coinbase belongs only to the disconnected block",
                    )),
                )
            } else if let Some(replacement_txid) = direct_replacement.or(mempool_replacement) {
                (
                    ReorgTransactionOutcome::Conflicted,
                    Some(ReorgTxRef {
                        txid: replacement_txid,
                    }),
                    Some(String::from(
                        "an input is spent by the winning chain or mempool",
                    )),
                )
            } else {
                let chainstate = &self.chainstate;
                match self.mempool.transaction_fee_from_view(
                    tx,
                    self.network(),
                    self.chainstate.height,
                    |source_txid, output_index| chainstate.utxo_entry(*source_txid, output_index),
                ) {
                    Some(fee_atoms) => match self.mempool.admit_reorg(
                        MempoolEntry::new(tx.clone(), fee_atoms),
                        self.network(),
                        self.chainstate.height.saturating_add(1),
                        |source_txid, output_index| {
                            chainstate.utxo_entry(*source_txid, output_index)
                        },
                    ) {
                        Ok(_) => (
                            ReorgTransactionOutcome::RestoredToMempool,
                            None,
                            Some(String::from("revalidated against the winning chain")),
                        ),
                        Err(err) => {
                            let conflict = self
                                .mempool
                                .conflicting_txid(tx)
                                .map(|txid| ReorgTxRef { txid });
                            let outcome = if conflict.is_some() {
                                ReorgTransactionOutcome::Conflicted
                            } else {
                                ReorgTransactionOutcome::Inactive
                            };
                            (outcome, conflict, Some(err.to_string()))
                        }
                    },
                    None => (
                        ReorgTransactionOutcome::Inactive,
                        None,
                        Some(String::from(
                            "one or more inputs are absent from the winning UTXO set",
                        )),
                    ),
                }
            };

            if transactions.len() < MAX_REORG_TRANSACTION_RECORDS {
                if outcome == ReorgTransactionOutcome::Conflicted {
                    conflict_replacements.insert(txid, replacement.clone());
                }
                let details = captured_details.remove(&txid).unwrap_or_default();
                transactions.push(ReorgTransactionRecord {
                    txid,
                    original_height: height,
                    outcome,
                    replacement,
                    reason,
                    inputs: details.inputs,
                    outputs: details.outputs,
                    details_truncated: details.details_truncated,
                });
            }
        }

        for removal in revalidated_removals {
            let txid = removal.entry.txid();
            if transactions.iter().any(|record| record.txid == txid) {
                continue;
            }
            let direct_replacement = removal.entry.transaction.inputs.iter().find_map(|input| {
                winning_spends
                    .get(&(input.previous_txid, input.output_index))
                    .copied()
                    .map(|txid| ReorgTxRef { txid })
            });
            let ancestor_conflict = removal.related_txid.and_then(|parent| {
                conflict_replacements
                    .get(&parent)
                    .cloned()
                    .flatten()
                    .map(|replacement| (parent, replacement))
            });
            let mempool_replacement = self
                .mempool
                .conflicting_txid(&removal.entry.transaction)
                .map(|txid| ReorgTxRef { txid });
            let conflict_replacement = direct_replacement.or(mempool_replacement).or_else(|| {
                ancestor_conflict
                    .as_ref()
                    .map(|(_, replacement)| replacement.clone())
            });
            let (outcome, replacement, reason) = if let Some(replacement) = conflict_replacement {
                let reason = ancestor_conflict.map_or_else(
                    || String::from("an input is spent by the winning chain or mempool"),
                    |(parent, _)| {
                        format!(
                            "ancestor {} conflicted with the winning chain",
                            hex::encode(parent)
                        )
                    },
                );
                (
                    ReorgTransactionOutcome::Conflicted,
                    Some(replacement),
                    reason,
                )
            } else if self.mempool.contains(&txid) {
                (
                    ReorgTransactionOutcome::RestoredToMempool,
                    None,
                    String::from("transaction is already present after package restoration"),
                )
            } else {
                let chainstate = &self.chainstate;
                match self.mempool.admit_reorg(
                    removal.entry.clone(),
                    self.network(),
                    self.chainstate.height.saturating_add(1),
                    |source_txid, output_index| chainstate.utxo_entry(*source_txid, output_index),
                ) {
                    Ok(_) => (
                        ReorgTransactionOutcome::RestoredToMempool,
                        None,
                        String::from("revalidated after disconnected ancestors were restored"),
                    ),
                    Err(err) => (
                        ReorgTransactionOutcome::Inactive,
                        None,
                        format!("{}; retry failed: {err}", removal.reason),
                    ),
                }
            };
            if outcome == ReorgTransactionOutcome::Conflicted {
                conflict_replacements.insert(txid, replacement.clone());
            }
            if transactions.len() >= MAX_REORG_TRANSACTION_RECORDS {
                transaction_records_truncated = true;
                continue;
            }
            let details = captured_details.remove(&txid).unwrap_or_default();
            transactions.push(ReorgTransactionRecord {
                txid,
                original_height: 0,
                outcome,
                replacement,
                reason: Some(reason),
                inputs: details.inputs,
                outputs: details.outputs,
                details_truncated: details.details_truncated,
            });
        }

        for removal in self.mempool.trim_to_limits() {
            let txid = removal.entry.txid();
            if let Some(record) = transactions.iter_mut().find(|record| record.txid == txid) {
                record.outcome = ReorgTransactionOutcome::Inactive;
                record.replacement = None;
                record.reason = Some(removal.reason);
            } else if transactions.len() < MAX_REORG_TRANSACTION_RECORDS {
                let details = captured_details.remove(&txid).unwrap_or_default();
                transactions.push(ReorgTransactionRecord {
                    txid,
                    original_height: 0,
                    outcome: ReorgTransactionOutcome::Inactive,
                    replacement: None,
                    reason: Some(removal.reason),
                    inputs: details.inputs,
                    outputs: details.outputs,
                    details_truncated: details.details_truncated,
                });
            } else {
                transaction_records_truncated = true;
            }
        }

        loop {
            let conflicted = transactions
                .iter()
                .filter(|record| record.outcome == ReorgTransactionOutcome::Conflicted)
                .map(|record| (record.txid, record.replacement.clone()))
                .collect::<BTreeMap<_, _>>();
            let mut changed = false;
            for record in &mut transactions {
                if record.outcome == ReorgTransactionOutcome::Conflicted {
                    continue;
                }
                let Some((parent, replacement)) = record.inputs.iter().find_map(|input| {
                    conflicted
                        .get(&input.previous_txid)
                        .map(|replacement| (input.previous_txid, replacement.clone()))
                }) else {
                    continue;
                };
                record.outcome = ReorgTransactionOutcome::Conflicted;
                record.replacement = replacement;
                record.reason = Some(format!(
                    "ancestor {} conflicted with the winning chain",
                    hex::encode(parent)
                ));
                changed = true;
            }
            if !changed {
                break;
            }
        }

        let fork_height = branch
            .first()
            .map(|block| block.header.height.saturating_sub(1))
            .unwrap_or(old_tip.height);
        let new_tip = ReorgTip {
            height: self.chainstate.height,
            block_hash: self.chainstate.tip_hash,
            chainwork: self.chainstate.chainwork_bytes(),
        };
        let depth = old_tip.height.saturating_sub(fork_height);
        let settlement_pause_until_height = settlement_pause_height(depth, new_tip.height);

        ReorgEvent {
            sequence: self
                .chainstate
                .last_reorg_event()
                .map(|event| event.sequence.saturating_add(1))
                .unwrap_or(1),
            observed_at_unix: current_unix_timestamp_seconds(),
            network: self.network(),
            depth,
            fork_height,
            old_tip,
            new_tip,
            disconnected_blocks: disconnected
                .iter()
                .take(MAX_REORG_BLOCK_RECORDS)
                .map(|block| ReorgBlockRef {
                    height: block.header.height,
                    block_hash: block.header.block_hash(),
                })
                .collect(),
            connected_blocks: branch
                .iter()
                .take(MAX_REORG_BLOCK_RECORDS)
                .map(|block| ReorgBlockRef {
                    height: block.header.height,
                    block_hash: block.header.block_hash(),
                })
                .collect(),
            block_records_truncated: disconnected.len() > MAX_REORG_BLOCK_RECORDS
                || branch.len() > MAX_REORG_BLOCK_RECORDS,
            total_disconnected_transactions,
            transaction_records_truncated,
            transactions,
            settlement_pause_until_height,
            settlement_reviewed_at_unix: None,
        }
    }

    pub fn connect_historical_extension_batch(
        &mut self,
        branch: &[Block],
    ) -> Result<ChainSelectionResult, NodeError> {
        let maximum_timestamp =
            current_unix_timestamp_seconds().saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS);
        validate_branch_local_timestamp_policy(branch, maximum_timestamp)?;
        self.chainstate.connect_historical_extension_batch(branch)?;
        let mut chain_events = Vec::new();
        for block in branch {
            chain_events.push(block_chain_event(
                self.network(),
                ChainEventKind::BlockConnected,
                block.header.height,
                block.header.block_hash(),
                block.header.previous_block_hash,
            ));
            chain_events.extend(
                self.mempool
                    .remove_block_transactions(block)
                    .into_iter()
                    .map(|removal| {
                        transaction_chain_event(
                            self.network(),
                            ChainEventKind::MempoolTransactionRemoved,
                            removal.entry.txid(),
                            Some(removal.reason),
                            None,
                        )
                    }),
            );
        }
        chain_events.extend(
            self.revalidate_mempool_if_needed()
                .into_iter()
                .map(|removal| {
                    transaction_chain_event(
                        self.network(),
                        ChainEventKind::MempoolTransactionRemoved,
                        removal.entry.txid(),
                        Some(removal.reason),
                        removal.related_txid,
                    )
                }),
        );
        self.record_chain_events_best_effort(chain_events);
        Ok(ChainSelectionResult {
            outcome: ChainSelectionOutcome::Extended,
            disconnected: Vec::new(),
        })
    }

    pub fn submit_transaction(&mut self, entry: MempoolEntry) -> Result<[u8; 48], NodeError> {
        let txid = self.admit_transaction(entry)?;
        if dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "chain",
                &format!(
                    "accepted transaction txid={} mempool={}",
                    hex::encode(txid),
                    self.mempool.len()
                ),
            );
        }
        Ok(txid)
    }

    pub fn mempool_spent_inputs(&self) -> Vec<([u8; 48], u32)> {
        self.mempool.spent_inputs_snapshot()
    }

    pub fn mempool_spending_txid(
        &self,
        previous_txid: &[u8; 48],
        output_index: u32,
    ) -> Option<[u8; 48]> {
        self.mempool.spending_txid(previous_txid, output_index)
    }

    pub fn confirmed_spending_txid(
        &self,
        previous_txid: &[u8; 48],
        output_index: u32,
    ) -> (Option<[u8; 48]>, bool) {
        let (blocks, complete) = match self.canonical_blocks() {
            Ok(blocks) => (blocks, true),
            Err(_) => (self.blocks().to_vec(), false),
        };
        let spender = blocks.iter().find_map(|block| {
            block.transactions.iter().find_map(|tx| {
                tx.inputs
                    .iter()
                    .any(|input| {
                        input.previous_txid == *previous_txid && input.output_index == output_index
                    })
                    .then(|| tx.txid())
            })
        });
        (spender, complete)
    }

    pub fn headers_after_locator(
        &self,
        locator_hashes: &[[u8; 48]],
        stop_hash: [u8; 48],
        max_headers: usize,
    ) -> Vec<BlockHeader> {
        self.chainstate
            .headers_after_locator(locator_hashes, stop_hash, max_headers)
            .unwrap_or_default()
    }

    fn revalidate_mempool_if_needed(&mut self) -> Vec<crate::mempool::MempoolRemoval> {
        if self.mempool.is_empty() {
            return Vec::new();
        }
        let chainstate = &self.chainstate;
        self.mempool.revalidate(
            self.network(),
            self.chainstate.height.saturating_add(1),
            |txid, output_index| chainstate.utxo_entry(*txid, output_index),
        )
    }

    fn record_chain_events_best_effort(&mut self, events: impl IntoIterator<Item = ChainEvent>) {
        if let Err(err) = self.chainstate.record_chain_events(events) {
            let _ = dev::append_log(
                "reorg",
                &format!("chain event history persistence failed error={err}"),
            );
        }
    }
}

#[derive(Debug, Default)]
struct CapturedReorgTransactionDetails {
    inputs: Vec<ReorgInputRecord>,
    outputs: Vec<ReorgOutputRecord>,
    details_truncated: bool,
}

fn settlement_pause_height(reorg_depth: u64, new_tip_height: u64) -> Option<u64> {
    (reorg_depth >= 2).then_some(new_tip_height.saturating_add(HIGH_VALUE_CONFIRMATIONS))
}

fn block_chain_event(
    network: Network,
    kind: ChainEventKind,
    block_height: u64,
    block_hash: [u8; 48],
    previous_block_hash: [u8; 48],
) -> ChainEvent {
    ChainEvent {
        sequence: 0,
        observed_at_unix: current_unix_timestamp_seconds(),
        network,
        kind,
        block_height: Some(block_height),
        block_hash,
        previous_block_hash,
        txid: [0; 48],
        reason: None,
        related_txid: [0; 48],
    }
}

fn transaction_chain_event(
    network: Network,
    kind: ChainEventKind,
    txid: [u8; 48],
    reason: Option<String>,
    related_txid: Option<[u8; 48]>,
) -> ChainEvent {
    ChainEvent {
        sequence: 0,
        observed_at_unix: current_unix_timestamp_seconds(),
        network,
        kind,
        block_height: None,
        block_hash: [0; 48],
        previous_block_hash: [0; 48],
        txid,
        reason,
        related_txid: related_txid.unwrap_or([0; 48]),
    }
}

fn mempool_reset_chain_event(network: Network) -> ChainEvent {
    ChainEvent {
        sequence: 0,
        observed_at_unix: current_unix_timestamp_seconds(),
        network,
        kind: ChainEventKind::MempoolReset,
        block_height: None,
        block_hash: [0; 48],
        previous_block_hash: [0; 48],
        txid: [0; 48],
        reason: Some(String::from(
            "node startup cleared the non-persistent mempool",
        )),
        related_txid: [0; 48],
    }
}

#[cfg(test)]
fn transaction_fee_from_lookup<F>(
    tx: &atho_core::transaction::Transaction,
    mut lookup: F,
) -> Option<u64>
where
    F: FnMut(&[u8; 48], u32) -> Option<atho_storage::utxo::UtxoEntry>,
{
    if tx.is_coinbase() {
        return None;
    }
    let mut input_total = 0u64;
    for input in &tx.inputs {
        let utxo = lookup(&input.previous_txid, input.output_index)?;
        input_total = input_total.checked_add(utxo.value_atoms)?;
    }
    input_total.checked_sub(tx.checked_output_value_atoms()?)
}

fn fixed_hash48_from_be_bytes(bytes: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let copy_len = bytes.len().min(out.len());
    let out_start = out.len() - copy_len;
    let bytes_start = bytes.len() - copy_len;
    out[out_start..].copy_from_slice(&bytes[bytes_start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::MempoolEntry;
    use crate::miner::Miner;
    use crate::test_support::acquire_global_test_lock;
    use crate::validation::{derive_sig_ref_short, derive_witness_commit_ref};
    use atho_core::address::{encode_base56_address, public_key_digest};
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::consensus::{pow, subsidy};
    use atho_core::constants::DUST_RELAY_VALUE_ATOMS;
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use atho_crypto::falcon::{generate_from_seed, sign};
    use atho_storage::db::{ChainstateSnapshot, Database};
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_storage::utxo::UtxoEntry;
    use std::ffi::OsString;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_lock(network: Network) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-node-test").expect("falcon keypair");
        atho_core::address::falcon_locking_script(&public_key_digest(
            network,
            &keypair.public_key.0,
        ))
        .to_vec()
    }

    fn alternate_lock(network: Network) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-node-output").expect("falcon keypair");
        atho_core::address::falcon_locking_script(&public_key_digest(
            network,
            &keypair.public_key.0,
        ))
        .to_vec()
    }

    fn witness_bytes_for_tx(network: Network, tx: &Transaction) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-node-test").expect("falcon keypair");
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(network, tx),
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
        let sig_bytes = signature.clone();
        TxWitness {
            signature: sig_bytes.clone(),
            pubkey: pubkey.clone(),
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

    fn configured_node_config(network: Network) -> NodeConfig {
        let mut config = NodeConfig::new(network);
        let keypair = generate_from_seed(b"atho-node-mining-reward").expect("reward keypair");
        let digest = public_key_digest(network, &keypair.public_key.0);
        config.mining_reward_address = encode_base56_address(network, &digest);
        config
    }

    fn signed_spend_for_utxo(
        network: Network,
        utxo: &UtxoEntry,
        output_lock: Vec<u8>,
    ) -> (Transaction, u64) {
        let output_lock = if let Ok(digest) = <[u8; 32]>::try_from(output_lock.as_slice()) {
            atho_core::address::falcon_locking_script(&digest).to_vec()
        } else {
            output_lock
        };
        let spend_lock = test_lock(network);
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(network, &tx),
            ..tx
        };
        let fee_atoms = minimum_required_fee_atoms(network, &tx);
        let tx = Transaction {
            outputs: vec![TxOutput {
                value_atoms: utxo.value_atoms.saturating_sub(fee_atoms),
                locking_script: output_lock,
            }],
            ..Transaction {
                witness: vec![],
                ..tx
            }
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(network, &tx),
            ..tx
        };
        (tx, fee_atoms)
    }

    fn temp_data_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "atho-node-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn synthetic_coinbase_block(
        network: Network,
        height: u64,
        previous_block_hash: [u8; 48],
        salt: u8,
    ) -> Block {
        let tx = Transaction {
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
        Block::new(
            BlockHeader {
                version: 1,
                network_id: network,
                height,
                previous_block_hash,
                merkle_root: merkle_root(std::slice::from_ref(&tx)),
                witness_root: witness_root(std::slice::from_ref(&tx)),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1_700_000_000 + u64::from(salt) * 10_000 + height * 75,
                difficulty_target_or_bits: pow::target_for_height(network, height),
                nonce: u64::from(salt) << 32 | height,
            },
            vec![tx],
        )
    }

    fn persist_synthetic_chain(network: Network, height: u64, salt: u8) -> [u8; 48] {
        let genesis = atho_core::genesis::genesis_state(network).block;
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

    #[test]
    fn reorg_event_marks_winning_branch_double_spend_as_conflicted() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let funding_txid = [0x31; 48];
        let disconnected_spend = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: funding_txid,
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x11; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x22; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let winning_spend = Transaction {
            outputs: vec![TxOutput {
                value_atoms: 900,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x33; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..disconnected_spend.clone()
        };
        let child = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: disconnected_spend.txid(),
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x22; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 800,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x66; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let grandchild = Transaction {
            inputs: vec![TxInput {
                previous_txid: child.txid(),
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x66; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 700,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x77; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            ..child.clone()
        };
        let coinbase = |tag: u8| Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[tag; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: Vec::new(),
        };
        let block = |transactions: Vec<Transaction>, salt: u64| {
            Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Regnet,
                    height: 1,
                    previous_block_hash: atho_core::genesis::genesis_hash(Network::Regnet),
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_700_000_000,
                    difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                    nonce: salt,
                },
                transactions,
            )
        };
        let disconnected = block(vec![coinbase(0x44), disconnected_spend.clone()], 1);
        let winning = block(vec![coinbase(0x55), winning_spend.clone()], 2);
        let old_tip = ReorgTip {
            height: 1,
            block_hash: disconnected.header.block_hash(),
            chainwork: vec![1],
        };

        let details = |transaction: &Transaction| CapturedReorgTransactionDetails {
            inputs: transaction
                .inputs
                .iter()
                .map(|input| ReorgInputRecord {
                    previous_txid: input.previous_txid,
                    output_index: input.output_index,
                    value_atoms: None,
                    locking_script: input.unlocking_script.clone(),
                })
                .collect(),
            outputs: transaction
                .outputs
                .iter()
                .map(|output| ReorgOutputRecord {
                    value_atoms: output.value_atoms,
                    locking_script: output.locking_script.clone(),
                })
                .collect(),
            details_truncated: false,
        };
        let captured_mempool_details = BTreeMap::from([
            (child.txid(), details(&child)),
            (grandchild.txid(), details(&grandchild)),
        ]);
        let revalidated_removals = vec![
            crate::mempool::MempoolRemoval {
                entry: MempoolEntry::new(child.clone(), 600),
                reason: String::from("ancestor removed while revalidating the mempool"),
                related_txid: Some(disconnected_spend.txid()),
            },
            crate::mempool::MempoolRemoval {
                entry: MempoolEntry::new(grandchild.clone(), 600),
                reason: String::from("ancestor removed while revalidating the mempool"),
                related_txid: Some(child.txid()),
            },
        ];
        let event = node.reconcile_accepted_reorg(
            &[winning],
            &[disconnected],
            old_tip,
            BTreeMap::new(),
            captured_mempool_details,
            revalidated_removals,
        );
        let record = event
            .transactions
            .iter()
            .find(|record| record.txid == disconnected_spend.txid())
            .expect("disconnected spend record");

        assert_eq!(record.outcome, ReorgTransactionOutcome::Conflicted);
        assert_eq!(
            record
                .replacement
                .as_ref()
                .map(|replacement| replacement.txid),
            Some(winning_spend.txid())
        );
        for (txid, ancestor) in [
            (child.txid(), disconnected_spend.txid()),
            (grandchild.txid(), child.txid()),
        ] {
            let descendant = event
                .transactions
                .iter()
                .find(|record| record.txid == txid)
                .expect("descendant conflict record");
            assert_eq!(descendant.outcome, ReorgTransactionOutcome::Conflicted);
            assert_eq!(
                descendant
                    .replacement
                    .as_ref()
                    .map(|replacement| replacement.txid),
                Some(winning_spend.txid())
            );
            assert!(descendant
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains(&hex::encode(ancestor))));
        }
    }

    #[test]
    fn reorg_retries_child_after_disconnected_parent_is_restored() {
        let network = Network::Regnet;
        let mut node = Node::new(NodeConfig::new(network));
        let funding = UtxoEntry::new(network, [0x81; 48], 0, 25_000, test_lock(network), 0, false);
        node.chainstate.insert_utxo(funding.clone()).unwrap();

        let (parent, parent_fee) = signed_spend_for_utxo(network, &funding, test_lock(network));
        let parent_output = UtxoEntry::new(
            network,
            parent.txid(),
            0,
            parent.outputs[0].value_atoms,
            parent.outputs[0].locking_script.clone(),
            1,
            false,
        );
        let (child, child_fee) =
            signed_spend_for_utxo(network, &parent_output, alternate_lock(network));

        let coinbase = |tag: u8| Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(network, 1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[tag; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: Vec::new(),
        };
        let block = |transactions: Vec<Transaction>, nonce: u64| {
            Block::new(
                BlockHeader {
                    version: 1,
                    network_id: network,
                    height: 1,
                    previous_block_hash: atho_core::genesis::genesis_hash(network),
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_700_000_000,
                    difficulty_target_or_bits: pow::initial_target_for_network(network),
                    nonce,
                },
                transactions,
            )
        };
        let disconnected = block(vec![coinbase(0x82), parent.clone()], 1);
        let winning = block(vec![coinbase(0x83)], 2);
        let child_details = CapturedReorgTransactionDetails {
            inputs: child
                .inputs
                .iter()
                .map(|input| ReorgInputRecord {
                    previous_txid: input.previous_txid,
                    output_index: input.output_index,
                    value_atoms: Some(parent.outputs[0].value_atoms),
                    locking_script: input.unlocking_script.clone(),
                })
                .collect(),
            outputs: child
                .outputs
                .iter()
                .map(|output| ReorgOutputRecord {
                    value_atoms: output.value_atoms,
                    locking_script: output.locking_script.clone(),
                })
                .collect(),
            details_truncated: false,
        };
        let old_tip = ReorgTip {
            height: 1,
            block_hash: disconnected.header.block_hash(),
            chainwork: vec![1],
        };
        let event = node.reconcile_accepted_reorg(
            &[winning],
            &[disconnected],
            old_tip,
            BTreeMap::new(),
            BTreeMap::from([(child.txid(), child_details)]),
            vec![crate::mempool::MempoolRemoval {
                entry: MempoolEntry::new(child.clone(), child_fee),
                reason: String::from("ancestor removed while revalidating the mempool"),
                related_txid: Some(parent.txid()),
            }],
        );

        assert!(node.mempool.contains(&parent.txid()));
        assert!(node.mempool.contains(&child.txid()));
        for txid in [parent.txid(), child.txid()] {
            let record = event
                .transactions
                .iter()
                .find(|record| record.txid == txid)
                .expect("restored package transaction record");
            assert_eq!(record.outcome, ReorgTransactionOutcome::RestoredToMempool);
        }
        assert_eq!(
            node.mempool
                .entry_ref(&parent.txid())
                .map(|entry| entry.fee_atoms),
            Some(parent_fee)
        );
    }

    #[test]
    fn settlement_policy_pauses_depths_two_six_and_twenty() {
        assert_eq!(settlement_pause_height(1, 100), None);
        for depth in [2, 6, 20] {
            assert_eq!(
                settlement_pause_height(depth, 100),
                Some(100 + HIGH_VALUE_CONFIRMATIONS)
            );
        }
    }

    #[test]
    fn runtime_start_emits_one_mempool_reset_after_existing_changes() {
        let mut node = Node::new(configured_node_config(Network::Regnet));
        node.mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine block before simulated restart");
        assert_eq!(node.chain_event_history().events.len(), 1);

        node.mark_runtime_started().expect("mark runtime started");
        assert_eq!(node.chain_event_history().events.len(), 2);
        assert_eq!(
            node.chain_event_history().events[1].kind,
            ChainEventKind::MempoolReset
        );

        node.mark_runtime_started().expect("repeat start marker");
        assert_eq!(node.chain_event_history().events.len(), 2);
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

    #[test]
    fn node_connect_block_surfaces_storage_errors() {
        let mut node = Node::new(NodeConfig::new(Network::Mainnet));
        let genesis_timestamp = atho_core::genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_500,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };
        let transactions = vec![coinbase, tx];
        let header = BlockHeader {
            version: 1,
            network_id: Network::Mainnet,
            height: 1,
            previous_block_hash: node.chainstate.tip_hash,
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: genesis_timestamp.saturating_add(1),
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
            nonce: 0,
        };
        let block = Miner::new(1).solve_block(Block::new(header, transactions));

        let err = node.connect_block(&block).unwrap_err();
        assert!(matches!(
            err,
            NodeError::Validation(crate::validation::ValidationError::MissingUtxo)
        ));
    }

    #[test]
    fn node_rejects_wrong_parent_hash() {
        let mut node = Node::new(NodeConfig::new(Network::Mainnet));
        let genesis_timestamp = atho_core::genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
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
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };
        let transactions = vec![coinbase, tx];
        let header = BlockHeader {
            version: 1,
            network_id: Network::Mainnet,
            height: 1,
            previous_block_hash: [1; 48],
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: genesis_timestamp.saturating_add(1),
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
            nonce: 0,
        };
        let block = Miner::new(1).solve_block(Block::new(header, transactions));

        let err = node.connect_block(&block).unwrap_err();
        assert!(matches!(
            err,
            NodeError::Validation(crate::validation::ValidationError::BlockParentHashMismatch)
        ));
    }

    #[test]
    fn node_rejects_future_timestamp_by_local_policy() {
        let mut node = Node::new(NodeConfig::new(Network::Mainnet));
        let future_timestamp = current_unix_timestamp_seconds()
            .saturating_add(MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS)
            .saturating_add(24 * 60 * 60);
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let header = BlockHeader {
            version: 1,
            network_id: Network::Mainnet,
            height: 1,
            previous_block_hash: node.chainstate.tip_hash,
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: future_timestamp,
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
            nonce: 0,
        };
        let block = Miner::new(1).solve_block(Block::new(header, transactions));

        let err = node.submit_block(&block).unwrap_err();
        assert!(matches!(
            err,
            NodeError::Validation(crate::validation::ValidationError::FutureBlockTimestamp)
        ));
    }

    #[test]
    fn local_timestamp_policy_accepts_exact_boundary_and_rejects_next_second() {
        let mut block = Block::default();
        block.header.timestamp = 10_000;
        assert!(validate_block_local_timestamp_policy(&block, 10_000).is_ok());

        block.header.timestamp = 10_001;
        assert!(matches!(
            validate_block_local_timestamp_policy(&block, 10_000),
            Err(NodeError::Validation(
                crate::validation::ValidationError::FutureBlockTimestamp
            ))
        ));
    }

    #[test]
    fn branch_timestamp_policy_checks_every_block() {
        let mut first = Block::default();
        first.header.timestamp = 10_000;
        let mut second = Block::default();
        second.header.timestamp = 10_001;

        assert!(validate_branch_local_timestamp_policy(&[first.clone()], 10_000).is_ok());
        assert!(matches!(
            validate_branch_local_timestamp_policy(&[first, second], 10_000),
            Err(NodeError::Validation(
                crate::validation::ValidationError::FutureBlockTimestamp
            ))
        ));
    }

    #[test]
    fn node_mines_and_connects_candidate_block() {
        let mut node = Node::new(configured_node_config(Network::Mainnet));
        node.chainstate.height = 6;
        // This fixture invents six funding heights rather than connecting them.
        // Its ASWB position must agree with the synthetic next block height.
        let mut adaptive = node.adaptive_block_limit_state();
        adaptive.work_epoch.next_height = 7;
        adaptive.work_epoch.blocks_in_epoch = 7;
        node.dev_set_adaptive_block_limit_state(adaptive);
        let spend_lock = test_lock(Network::Mainnet);
        let output_lock = alternate_lock(Network::Mainnet);
        node.chainstate
            .insert_utxo(UtxoEntry::new(
                Network::Mainnet,
                [9; 48],
                0,
                2_000,
                spend_lock.clone(),
                0,
                false,
            ))
            .unwrap();
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [9; 48],
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Mainnet, &tx);
        let tx = Transaction {
            outputs: vec![TxOutput {
                value_atoms: 2_000 - fee_atoms,
                locking_script: output_lock,
            }],
            ..Transaction {
                witness: vec![],
                ..tx
            }
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };
        node.admit_transaction(MempoolEntry::new(tx.clone(), fee_atoms))
            .unwrap();

        let miner = Miner::new(4);
        let block = node.mine_and_connect_candidate_block(&miner).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(node.chainstate.height, 7);
        assert_eq!(node.mempool.len(), 0);
    }

    #[test]
    fn candidate_block_selection_cache_refreshes_on_mempool_fingerprint_change() {
        let mut node = Node::new(configured_node_config(Network::Regnet));
        node.chainstate.height = 6;
        let spend_lock = test_lock(Network::Regnet);
        let output_lock = alternate_lock(Network::Regnet);
        let utxo_a = UtxoEntry::new(
            Network::Regnet,
            [0x71; 48],
            0,
            10_000,
            spend_lock.clone(),
            0,
            false,
        );
        let utxo_b = UtxoEntry::new(Network::Regnet, [0x72; 48], 0, 10_000, spend_lock, 0, false);
        node.chainstate.insert_utxo(utxo_a.clone()).unwrap();
        node.chainstate.insert_utxo(utxo_b.clone()).unwrap();

        let (tx_a, fee_a) = signed_spend_for_utxo(Network::Regnet, &utxo_a, output_lock.clone());
        node.admit_transaction(MempoolEntry::new(tx_a, fee_a))
            .unwrap();
        let first = node.build_candidate_block().expect("first template");
        let second = node.build_candidate_block().expect("cached template");
        assert_eq!(first.transactions.len(), 2);
        assert_eq!(second.transactions.len(), 2);
        assert_eq!(first.transactions[1].txid(), second.transactions[1].txid());
        assert_eq!(
            node.candidate_template_selection_cache
                .read()
                .expect("template cache")
                .as_ref()
                .expect("cached selection")
                .selected_transactions
                .len(),
            1
        );

        let (tx_b, fee_b) = signed_spend_for_utxo(Network::Regnet, &utxo_b, output_lock);
        node.admit_transaction(MempoolEntry::new(tx_b, fee_b))
            .unwrap();
        let refreshed = node.build_candidate_block().expect("refreshed template");
        assert_eq!(refreshed.transactions.len(), 3);
        assert_eq!(
            node.candidate_template_selection_cache
                .read()
                .expect("template cache")
                .as_ref()
                .expect("cached selection")
                .selected_transactions
                .len(),
            2
        );
    }

    #[test]
    fn node_persists_only_fully_validated_rejected_conflicts() {
        let mut node = Node::new(configured_node_config(Network::Regnet));
        node.chainstate.height = 6;
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x73; 48],
            0,
            100_000,
            test_lock(Network::Regnet),
            0,
            false,
        );
        node.chainstate.insert_utxo(utxo.clone()).unwrap();
        let (first, first_fee) =
            signed_spend_for_utxo(Network::Regnet, &utxo, alternate_lock(Network::Regnet));
        let first_txid = node
            .admit_transaction(MempoolEntry::new(first, first_fee))
            .expect("first spend");
        let (conflict, conflict_fee) =
            signed_spend_for_utxo(Network::Regnet, &utxo, vec![0x44; ADDRESS_DIGEST_BYTES]);
        let conflict_txid = conflict.txid();
        let mut malformed = conflict.clone();
        malformed.outputs[0].locking_script = vec![0x45; ADDRESS_DIGEST_BYTES];
        malformed.witness[0] ^= 0x80;

        assert!(node
            .admit_transaction(MempoolEntry::new(conflict, conflict_fee))
            .is_err());
        assert_eq!(node.settlement_evidence().rejected_conflicts.len(), 1);
        let evidence = &node.settlement_evidence().rejected_conflicts[0];
        assert_eq!(evidence.candidate_txid, conflict_txid);
        assert_eq!(evidence.accepted_txid, first_txid);
        assert_eq!(evidence.shared_inputs.len(), 1);

        assert!(node
            .admit_transaction(MempoolEntry::new(malformed, conflict_fee))
            .is_err());
        assert_eq!(node.settlement_evidence().rejected_conflicts.len(), 1);
    }

    #[test]
    fn mempool_coinbase_maturity_matches_next_candidate_block() {
        let network = Network::Regnet;
        let mut node = Node::new(configured_node_config(network));
        let created_height = 100u64;
        let coinbase = UtxoEntry::coinbase(
            network,
            [0x74; 48],
            0,
            100_000,
            test_lock(network),
            created_height,
        );
        node.chainstate.insert_utxo(coinbase.clone()).unwrap();
        let (transaction, fee_atoms) =
            signed_spend_for_utxo(network, &coinbase, alternate_lock(network));

        node.chainstate.height = created_height + 197;
        assert!(matches!(
            node.admit_transaction(MempoolEntry::new(transaction.clone(), fee_atoms)),
            Err(NodeError::Validation(
                ValidationError::InsufficientConfirmations
            ))
        ));
        assert!(!node.mempool_contains(&transaction.txid()));

        node.chainstate.height = created_height + 198;
        assert_eq!(
            node.admit_transaction(MempoolEntry::new(transaction.clone(), fee_atoms))
                .expect("candidate block at H+199 has 200 inclusive confirmations"),
            transaction.txid()
        );
    }

    #[test]
    fn node_rejects_sub_dust_transaction_submission() {
        let mut node = Node::new(NodeConfig::new(Network::Regnet));
        let spend_lock = test_lock(Network::Regnet);
        node.chainstate
            .insert_utxo(UtxoEntry::new(
                Network::Regnet,
                [0x19; 48],
                0,
                2_000,
                spend_lock.clone(),
                0,
                false,
            ))
            .unwrap();
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x19; 48],
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS - 1,
                locking_script: alternate_lock(Network::Regnet),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Regnet, &tx),
            ..tx
        };
        let fee_atoms = 2_000 - (DUST_RELAY_VALUE_ATOMS - 1);

        let err = node
            .submit_transaction(MempoolEntry::new(tx, fee_atoms))
            .unwrap_err();
        assert!(matches!(
            err,
            NodeError::Validation(crate::validation::ValidationError::DustOutput)
        ));
    }

    #[test]
    fn node_mines_two_blocks_in_sequence() {
        let mut node = Node::new(configured_node_config(Network::Mainnet));
        node.chainstate
            .insert_utxo(UtxoEntry::new(
                Network::Mainnet,
                [9; 48],
                0,
                2_000,
                vec![1],
                0,
                false,
            ))
            .unwrap();
        let miner = Miner::new(2);
        let first = node.mine_and_connect_candidate_block(&miner).unwrap();
        let second = node.mine_and_connect_candidate_block(&miner).unwrap();
        assert_eq!(first.header.height, 1);
        assert_eq!(second.header.height, 2);
        assert_eq!(node.chainstate.height, 2);
    }

    #[test]
    fn mainnet_candidate_block_requires_explicit_reward_address() {
        let node = Node::new(NodeConfig::new(Network::Mainnet));
        let err = node.build_candidate_block().unwrap_err();
        assert!(matches!(err, NodeError::MiningRewardAddressRequired(_)));
    }

    #[test]
    fn candidate_block_rejects_wrong_network_reward_address() {
        let mut config = NodeConfig::new(Network::Mainnet);
        config.mining_reward_address = encode_base56_address(Network::Testnet, &[9; 32]);
        let node = Node::new(config);
        let err = node.build_candidate_block().unwrap_err();
        assert!(matches!(err, NodeError::MiningRewardAddressRequired(_)));
    }

    #[test]
    fn candidate_block_rejects_fee_total_overflow() {
        let mut node = Node::new(configured_node_config(Network::Mainnet));
        node.chainstate.height = 6;
        let locking_script = test_lock(Network::Mainnet);
        let output_lock = alternate_lock(Network::Mainnet);
        for txid in [[0x31; 48], [0x32; 48]] {
            let utxo = UtxoEntry::new(
                Network::Mainnet,
                txid,
                0,
                u64::MAX,
                locking_script.clone(),
                0,
                false,
            );
            node.chainstate.insert_utxo(utxo.clone()).unwrap();
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: utxo.txid,
                    output_index: utxo.output_index,
                    unlocking_script: locking_script.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: DUST_RELAY_VALUE_ATOMS,
                    locking_script: output_lock.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            tx.witness = witness_bytes_for_tx(Network::Mainnet, &tx);
            let fee_atoms = transaction_fee_from_lookup(&tx, |txid, output_index| {
                node.chainstate.utxo_entry(*txid, output_index)
            })
            .expect("fee atoms");
            node.admit_transaction(MempoolEntry::new(tx, fee_atoms))
                .unwrap();
        }

        let err = node.build_candidate_block().unwrap_err();
        assert!(matches!(
            err,
            NodeError::Validation(crate::validation::ValidationError::FeeMismatch)
        ));
    }

    #[test]
    fn node_merges_peer_observations_without_losing_first_seen_height() {
        let root = temp_data_dir("peer-observation");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let node = Node::load_or_new(NodeConfig::new(Network::Mainnet));
        node.observe_peer("127.0.0.1:56000", 12, 1_700_000_100)
            .expect("first peer observation");
        node.observe_peer("127.0.0.1:56000", 34, 1_700_000_200)
            .expect("second peer observation");

        let record = node
            .load_peer_record("127.0.0.1:56000")
            .expect("load peer record")
            .expect("peer record present");
        assert_eq!(record.first_seen_height, 12);
        assert_eq!(record.last_seen_height, 34);
        assert_eq!(record.remote_addr, "127.0.0.1:56000");
    }

    #[test]
    fn node_peer_addresses_filter_wrong_network_records() {
        let root = temp_data_dir("peer-network-filter");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let node = Node::load_or_new(NodeConfig::new(Network::Mainnet));
        node.save_peer_record(&PeerRecord {
            network: Network::Mainnet,
            remote_addr: String::from("8.8.8.8:56000"),
            first_seen_height: 1,
            last_seen_height: 1,
            last_seen_unix: 1_700_000_100,
        })
        .expect("save mainnet peer");
        node.save_peer_record(&PeerRecord {
            network: Network::Testnet,
            remote_addr: String::from("8.8.4.4:9100"),
            first_seen_height: 1,
            last_seen_height: 1,
            last_seen_unix: 1_700_000_200,
        })
        .expect("save wrong-network peer");

        let peers = node.peer_addresses().expect("peer addresses");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].host, "8.8.8.8");
        assert_eq!(peers[0].port, 56000);
    }

    #[test]
    fn node_restart_reloads_persisted_chainstate() {
        let root = temp_data_dir("restart");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut node = Node::load_or_new(configured_node_config(Network::Mainnet));
        let block = node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine");
        let tip_hash = block.header.block_hash();
        let next_target = node.difficulty_target_for_next_block();
        let database = Database::open(Network::Mainnet).expect("database");
        let snapshot = database
            .load_chainstate_snapshot()
            .expect("snapshot")
            .expect("present snapshot");
        assert_eq!(snapshot.height, 1);
        assert_eq!(snapshot.tip_hash, tip_hash);
        let tip_header = snapshot.tip_header.expect("tip header");
        assert_eq!(tip_header.height, 1);
        assert_eq!(tip_header.block_hash(), tip_hash);
        let stored_tip = database
            .load_block(tip_hash)
            .expect("tip block")
            .expect("stored tip");
        let genesis_hash = atho_core::genesis::genesis_hash(Network::Mainnet);
        assert_eq!(stored_tip.header.height, 1);
        assert_eq!(stored_tip.header.previous_block_hash, genesis_hash);
        let stored_genesis = database
            .load_block(genesis_hash)
            .expect("genesis block")
            .expect("stored genesis");
        assert_eq!(stored_genesis.header.height, 0);
        assert_eq!(stored_genesis.header.block_hash(), genesis_hash);
        drop(node);

        let reopened_database = Database::open(Network::Mainnet).expect("reopened database");
        let reopened_snapshot = reopened_database
            .load_chainstate_snapshot()
            .expect("reopened snapshot")
            .expect("reopened snapshot present");
        assert_eq!(reopened_snapshot.height, 1);
        assert_eq!(reopened_snapshot.tip_hash, tip_hash);
        assert!(reopened_database
            .load_block(tip_hash)
            .expect("reopened tip")
            .is_some());
        assert!(reopened_database
            .load_block(genesis_hash)
            .expect("reopened genesis")
            .is_some());

        let reloaded = Node::load_or_new(NodeConfig::new(Network::Mainnet));
        assert_eq!(reloaded.height(), 1);
        assert_eq!(reloaded.tip_hash(), tip_hash);
        assert_eq!(reloaded.difficulty_target_for_next_block(), next_target);
        assert_eq!(reloaded.utxo_count(), 2);
    }

    #[test]
    fn reloaded_node_locator_uses_persisted_history_beyond_recent_window() {
        let root = temp_data_dir("persisted-locator");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let retained_history = atho_core::constants::POW_AVERAGING_WINDOW_BLOCKS
            .saturating_add(atho_core::constants::POW_MEDIAN_WINDOW_BLOCKS);
        let chain_height = retained_history.saturating_add(5);
        let tip_hash = persist_synthetic_chain(Network::Regnet, chain_height, 11);

        let reloaded = Node::load_or_new(NodeConfig::new(Network::Regnet));
        assert_eq!(reloaded.height(), chain_height);
        assert_eq!(reloaded.tip_hash(), tip_hash);
        assert!(
            reloaded.blocks_len() < reloaded.height() as usize,
            "test must cover a chain reloaded with only recent blocks in memory"
        );

        let genesis_hash = atho_core::genesis::genesis_hash(Network::Regnet);
        let recent_only_locator = atho_p2p::sync::block_locator(reloaded.blocks());
        assert!(
            !recent_only_locator
                .iter()
                .any(|hash| (*hash).into_inner() == genesis_hash),
            "the old recent-only locator would not find a fork older than the reload window"
        );

        let locator = reloaded.block_locator_hashes();
        assert_eq!(locator.first().copied(), Some(tip_hash));
        assert!(
            locator.contains(&genesis_hash),
            "persistent locators must retain a guaranteed common ancestor"
        );
    }

    #[test]
    fn prunetest_node_mines_and_restarts_in_an_isolated_database_root() {
        let root = temp_data_dir("prunetest-restart");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut node = Node::load_or_new(NodeConfig::new(Network::Prunetest));
        let first = node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine first prune block");
        let second = node
            .mine_and_connect_candidate_block(&Miner::new(1))
            .expect("mine second prune block");
        let tip_hash = second.header.block_hash();
        assert_eq!(first.header.network_id, Network::Prunetest);
        assert_eq!(second.header.network_id, Network::Prunetest);
        assert_eq!(node.height(), 2);
        assert_eq!(
            atho_storage::path::database_dir(Network::Prunetest),
            root.join("prunetest")
        );
        drop(node);

        let reloaded = Node::load_or_new(NodeConfig::new(Network::Prunetest));
        assert_eq!(reloaded.height(), 2);
        assert_eq!(reloaded.tip_hash(), tip_hash);
        assert_eq!(reloaded.canonical_blocks().expect("canonical").len(), 3);
    }

    #[test]
    fn node_imports_snapshot_bundle_and_keeps_mining_after_restart() {
        let donor_root = temp_data_dir("snapshot-donor");
        fs::create_dir_all(&donor_root).expect("donor root");
        let donor_bundle = {
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &donor_root);
            let mut donor = Node::load_or_new(NodeConfig::new(Network::Regnet));
            donor
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine donor 1");
            donor
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine donor 2");
            donor
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine donor 3");
            donor
                .export_snapshot_bundle()
                .expect("export snapshot bundle")
        };

        let receiver_root = temp_data_dir("snapshot-receiver");
        fs::create_dir_all(&receiver_root).expect("receiver root");
        let imported_tip = donor_bundle.snapshot.tip_hash;
        {
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &receiver_root);
            let mut receiver = Node::load_or_new(NodeConfig::new(Network::Regnet));
            receiver
                .import_snapshot_bundle(donor_bundle.clone())
                .expect("import snapshot bundle");
            assert_eq!(receiver.height(), 3);
            assert_eq!(receiver.tip_hash(), imported_tip);
            receiver
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine after import");
            assert_eq!(receiver.height(), 4);
        }

        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &receiver_root);
        let reloaded = Node::load_or_new(NodeConfig::new(Network::Regnet));
        assert_eq!(reloaded.height(), 4);
        assert_eq!(reloaded.canonical_blocks().expect("canonical").len(), 5);
    }

    #[test]
    fn node_bootstraps_from_trusted_snapshot_bundle_when_configured() {
        let donor_root = temp_data_dir("trusted-snapshot-donor");
        fs::create_dir_all(&donor_root).expect("donor root");
        let donor_bundle = {
            let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &donor_root);
            let mut donor = Node::load_or_new(NodeConfig::new(Network::Regnet));
            donor
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine donor 1");
            donor
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine donor 2");
            donor
                .export_snapshot_bundle()
                .expect("export trusted snapshot bundle")
        };

        let receiver_root = temp_data_dir("trusted-snapshot-receiver");
        fs::create_dir_all(&receiver_root).expect("receiver root");
        let snapshot_path = receiver_root.join("trusted-snapshot.bin");
        let snapshot_bytes = bincode::serialize(&donor_bundle).expect("serialize snapshot");
        fs::write(&snapshot_path, &snapshot_bytes).expect("write snapshot bundle");

        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &receiver_root);
        let mut config = NodeConfig::new(Network::Regnet);
        config.sync.bootstrap_snapshot_path = snapshot_path.to_string_lossy().into_owned();
        config.sync.bootstrap_snapshot_hash = hex::encode(sha3_384(&snapshot_bytes));

        let bootstrapped = Node::load_or_new(config);
        assert_eq!(bootstrapped.height(), donor_bundle.snapshot.height);
        assert_eq!(bootstrapped.tip_hash(), donor_bundle.snapshot.tip_hash);
    }

    #[test]
    fn public_snapshot_rejects_hash_only_without_audited_checkpoint() {
        let root = temp_data_dir("public-snapshot-must-be-audited");
        fs::create_dir_all(&root).expect("root");
        let bundle = StorageChainstate::new(Network::Testnet)
            .export_snapshot_bundle()
            .expect("snapshot");
        let bytes = bincode::serialize(&bundle).expect("serialize");
        let snapshot_path = root.join("hash-only.snapshot");
        fs::write(&snapshot_path, &bytes).expect("write snapshot");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut config = NodeConfig::new(Network::Testnet);
        config.sync.bootstrap_snapshot_path = snapshot_path.to_string_lossy().into_owned();
        config.sync.bootstrap_snapshot_hash = hex::encode(sha3_384(&bytes));
        assert!(matches!(
            Node::try_load_or_new(config),
            Err(NodeError::Storage(StorageError::CorruptData))
        ));
    }
}

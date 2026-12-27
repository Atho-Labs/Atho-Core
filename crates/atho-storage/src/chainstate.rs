// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! In-memory chainstate helpers layered on top of persisted storage.
use crate::chain_events::{ChainEvent, ChainEventHistory};
use crate::db::{
    BlockArchiveRecord, BlockPruneReport, BlockUndoRecord, ChainstateSnapshot, Database,
    PeerHealthRecord, PeerRecord, PruneState, TransactionArchiveRecord,
};
use crate::error::StorageError;
use crate::reorg::{PendingReorgGuard, ReorgEvent, ReorgHistory, MAX_REORG_HISTORY_EVENTS};
use crate::settlement::{
    CompetingForkEvidence, ObserverReport, PartialWorkReceipt, RejectedConflictEvidence,
    SettlementEvidenceLedger,
};
use crate::utxo::{BlockUndo, UtxoEntry, UtxoSet};
use crate::validation::{self, ValidationError};
use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::block_size::{
    current_epoch_direction_if_closed_now, current_epoch_usage_bps, derive_limit_state_from_blocks,
    previous_epoch_usage_bps, AdaptiveBlockLimitDirection, AdaptiveBlockLimitState,
};
use atho_core::consensus::{pow, rules};
use atho_core::constants::{
    MAX_REORG_DEPTH_BLOCKS, POW_AVERAGING_WINDOW_BLOCKS, POW_MEDIAN_WINDOW_BLOCKS,
    PRUNE_DEPTH_BLOCKS,
};
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const RECENT_BLOCK_RELOAD_LIMIT: usize =
    (POW_AVERAGING_WINDOW_BLOCKS + POW_MEDIAN_WINDOW_BLOCKS) as usize;

#[derive(Debug, Clone)]
struct ChainUndo {
    previous_tip: Option<BlockHeader>,
    previous_tip_hash: [u8; 48],
    previous_adaptive_block_limit: AdaptiveBlockLimitState,
    block_undo: BlockUndo,
}

#[derive(Debug)]
struct ValidatedReplacement {
    chainstate: Chainstate,
    persisted_undos: Vec<BlockUndoRecord>,
}

/// Tracks exactly how far an incremental branch switch progressed.
///
/// The old implementation protected reorg rollback by cloning the full block
/// list, full UTXO set, and undo stack before switching branches. That was
/// correct, but it scaled poorly because the failure path copied the whole
/// chainstate image even when we only needed to undo a small suffix.
///
/// This journal records only the canonical blocks we successfully disconnected
/// and the candidate blocks we successfully connected. On failure we can walk
/// those counts backward and restore the original chain without cloning the
/// entire in-memory state.
#[derive(Debug, Clone, Copy)]
struct IncrementalBranchSwitchJournal<'a> {
    fork_height: u64,
    canonical_suffix: &'a [Block],
    disconnected_count: usize,
    connected_count: usize,
}

impl<'a> IncrementalBranchSwitchJournal<'a> {
    fn new(fork_height: u64, canonical_suffix: &'a [Block]) -> Self {
        Self {
            fork_height,
            canonical_suffix,
            disconnected_count: 0,
            connected_count: 0,
        }
    }

    fn note_disconnect(&mut self) {
        self.disconnected_count = self.disconnected_count.saturating_add(1);
    }

    fn note_connect(&mut self) {
        self.connected_count = self.connected_count.saturating_add(1);
    }

    fn disconnected_suffix_to_restore(self) -> &'a [Block] {
        let start = self
            .canonical_suffix
            .len()
            .saturating_sub(self.disconnected_count);
        &self.canonical_suffix[start..]
    }
}

#[derive(Debug, Clone)]
struct PersistedChainstate {
    height: u64,
    tip_hash: [u8; 48],
    tip_header: Option<BlockHeader>,
    adaptive_block_limit: AdaptiveBlockLimitState,
    utxos: Vec<UtxoEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSnapshotBundle {
    pub snapshot: ChainstateSnapshot,
    pub utxos: Vec<UtxoEntry>,
    pub blocks: Vec<Block>,
    #[serde(with = "serde_big_array::BigArray")]
    pub utxo_commitment: [u8; 48],
}

pub const SNAPSHOT_COMMITMENT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditedSnapshotCommitment {
    pub height: u64,
    pub tip_hash: [u8; 48],
    pub utxo_commitment: [u8; 48],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSelectionOutcome {
    Extended,
    Reorged,
    KeptCurrent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSelectionResult {
    pub outcome: ChainSelectionOutcome,
    pub disconnected: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedCheckpoint {
    pub height: u64,
    pub block_hash: [u8; 48],
    pub chainwork: Vec<u8>,
    pub network: Network,
    pub ruleset_version: u32,
    pub timestamp: u64,
}

#[derive(Debug)]
pub struct Chainstate {
    pub network: Network,
    pub tip: Option<BlockHeader>,
    pub tip_hash: [u8; 48],
    pub height: u64,
    adaptive_block_limit: AdaptiveBlockLimitState,
    blocks: Vec<Block>,
    block_index_by_hash: BTreeMap<[u8; 48], usize>,
    chainwork: BigUint,
    utxos: UtxoSet,
    undo_stack: Vec<ChainUndo>,
    storage: Option<Database>,
    reorg_events: Vec<ReorgEvent>,
    pending_reorg_guard: Option<PendingReorgGuard>,
    chain_event_history: ChainEventHistory,
    settlement_evidence: SettlementEvidenceLedger,
    prune_state: PruneState,
    last_prune_report: Option<BlockPruneReport>,
    last_prune_error: Option<String>,
}

impl Chainstate {
    pub fn new(network: Network) -> Self {
        Self::fresh(network)
    }

    pub fn fresh(network: Network) -> Self {
        Self::fresh_with_storage(network, None)
    }

    fn fresh_with_storage(network: Network, storage: Option<Database>) -> Self {
        let reorg_events = storage
            .as_ref()
            .and_then(|database| database.load_reorg_history().ok())
            .map(|history| history.events)
            .unwrap_or_default();
        let pending_reorg_guard = storage
            .as_ref()
            .and_then(|database| database.load_pending_reorg_guard().ok().flatten());
        let chain_event_history = storage
            .as_ref()
            .and_then(|database| database.load_chain_event_history().ok())
            .unwrap_or_default();
        let settlement_evidence = storage
            .as_ref()
            .and_then(|database| database.load_settlement_evidence().ok())
            .unwrap_or_default();
        let prune_state = storage
            .as_ref()
            .and_then(|database| database.load_prune_state().ok())
            .unwrap_or_else(|| PruneState::new(network));
        let last_prune_error = prune_state.last_error.clone();
        let genesis = genesis::genesis_state(network);
        let genesis_block = genesis.block;
        let genesis_header = genesis_block.header.clone();
        let locking_script = genesis_block
            .transactions
            .first()
            .and_then(|tx| tx.outputs.first())
            .map(|output| output.locking_script.clone())
            .expect("genesis block includes one coinbase output");
        let mut utxos = UtxoSet::new(network);
        utxos
            .insert(UtxoEntry::coinbase(
                network,
                genesis.coinbase_txid,
                0,
                genesis::genesis_utxo_value(network),
                locking_script,
                0,
            ))
            .expect("genesis utxo is network-local and unique");
        let blocks = vec![genesis_block];
        let block_index_by_hash = build_block_index_by_hash(&blocks);
        let adaptive_block_limit = derive_limit_state_from_blocks(&blocks);
        let chainwork = pow::accumulated_chain_work(&blocks);
        Self {
            network,
            tip: Some(genesis_header),
            tip_hash: genesis.block_hash,
            height: 0,
            adaptive_block_limit,
            blocks,
            block_index_by_hash,
            chainwork,
            utxos,
            undo_stack: Vec::new(),
            storage,
            reorg_events,
            pending_reorg_guard,
            chain_event_history,
            settlement_evidence,
            prune_state,
            last_prune_report: None,
            last_prune_error,
        }
    }

    pub fn load_or_new(network: Network) -> Self {
        Self::try_load_or_recover(network)
            .unwrap_or_else(|err| panic!("failed to load chainstate for {}: {}", network.id(), err))
    }

    pub fn mark_runtime_started(&self) -> Result<(), StorageError> {
        if let Some(storage) = self.storage.as_ref() {
            storage.mark_runtime_started()?;
        }
        Ok(())
    }

    pub fn mark_clean_shutdown(&self) -> Result<(), StorageError> {
        if let Some(storage) = self.storage.as_ref() {
            storage.mark_clean_shutdown()?;
        }
        Ok(())
    }

    pub fn reorg_events(&self) -> &[ReorgEvent] {
        &self.reorg_events
    }

    pub fn last_reorg_event(&self) -> Option<&ReorgEvent> {
        self.reorg_events.last()
    }

    pub fn pending_reorg_guard(&self) -> Option<&PendingReorgGuard> {
        self.pending_reorg_guard.as_ref()
    }

    pub fn chain_event_history(&self) -> &ChainEventHistory {
        &self.chain_event_history
    }

    pub fn settlement_evidence(&self) -> &SettlementEvidenceLedger {
        &self.settlement_evidence
    }

    pub fn record_competing_fork_evidence(
        &mut self,
        record: CompetingForkEvidence,
    ) -> Result<(), StorageError> {
        self.update_settlement_evidence(|ledger| ledger.push_competing_fork(record))
    }

    pub fn record_rejected_conflict_evidence(
        &mut self,
        record: RejectedConflictEvidence,
    ) -> Result<(), StorageError> {
        self.update_settlement_evidence(|ledger| ledger.push_rejected_conflict(record))
    }

    pub fn record_observer_report(&mut self, report: ObserverReport) -> Result<(), StorageError> {
        self.update_settlement_evidence(|ledger| ledger.push_observer_report(report))
    }

    pub fn record_partial_work_receipt(
        &mut self,
        receipt: PartialWorkReceipt,
    ) -> Result<(), StorageError> {
        self.update_settlement_evidence(|ledger| ledger.push_partial_work_receipt(receipt))
    }

    fn update_settlement_evidence(
        &mut self,
        update: impl FnOnce(&mut SettlementEvidenceLedger),
    ) -> Result<(), StorageError> {
        let mut ledger = self.settlement_evidence.clone();
        update(&mut ledger);
        if !ledger.is_bounded() {
            return Err(StorageError::CorruptData);
        }
        let persist_result = if let Some(storage) = self.storage.as_ref() {
            storage.save_settlement_evidence(&ledger)
        } else {
            Ok(())
        };
        self.settlement_evidence = ledger;
        persist_result
    }

    pub fn record_chain_events(
        &mut self,
        events: impl IntoIterator<Item = ChainEvent>,
    ) -> Result<(), StorageError> {
        let mut history = self.chain_event_history.clone();
        for event in events {
            if event.network != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            history.push(event);
        }
        if !history.is_bounded() {
            return Err(StorageError::CorruptData);
        }
        let persist_result = if let Some(storage) = self.storage.as_ref() {
            storage.save_chain_event_history(&history)
        } else {
            Ok(())
        };
        self.chain_event_history = history;
        persist_result
    }

    pub fn next_reorg_sequence(&self) -> u64 {
        self.last_reorg_event()
            .map(|event| event.sequence)
            .into_iter()
            .chain(
                self.pending_reorg_guard
                    .as_ref()
                    .map(|guard| guard.sequence),
            )
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    pub fn begin_reorg_guard(&mut self, guard: PendingReorgGuard) -> Result<(), StorageError> {
        if guard.network != self.network
            || !guard.is_valid()
            || self.pending_reorg_guard.is_some()
            || guard.sequence != self.next_reorg_sequence()
        {
            return Err(StorageError::CorruptData);
        }
        if let Some(storage) = self.storage.as_ref() {
            storage.save_pending_reorg_guard(&guard)?;
        }
        self.pending_reorg_guard = Some(guard);
        Ok(())
    }

    pub fn cancel_reorg_guard(&mut self, sequence: u64) -> Result<(), StorageError> {
        if self
            .pending_reorg_guard
            .as_ref()
            .is_none_or(|guard| guard.sequence != sequence)
        {
            return Ok(());
        }
        if let Some(storage) = self.storage.as_ref() {
            storage.clear_pending_reorg_guard()?;
        }
        self.pending_reorg_guard = None;
        Ok(())
    }

    pub fn active_settlement_pause(&self) -> Option<&ReorgEvent> {
        self.reorg_events
            .iter()
            .rev()
            .find(|event| {
                event.settlement_paused_at(self.height) && event.settlement_review_required()
            })
            .or_else(|| {
                self.reorg_events
                    .iter()
                    .rev()
                    .find(|event| event.settlement_paused_at(self.height))
            })
    }

    pub fn record_reorg_event(&mut self, event: ReorgEvent) -> Result<(), StorageError> {
        if event.network != self.network {
            return Err(StorageError::CrossNetworkReplay);
        }
        if !(ReorgHistory {
            format_version: crate::reorg::REORG_HISTORY_FORMAT_VERSION,
            events: vec![event.clone()],
        })
        .is_bounded()
        {
            return Err(StorageError::CorruptData);
        }
        if self
            .reorg_events
            .last()
            .is_some_and(|previous| event.sequence <= previous.sequence)
        {
            return Err(StorageError::CorruptData);
        }

        let mut events = self.reorg_events.clone();
        events.push(event);
        while events.len() > MAX_REORG_HISTORY_EVENTS {
            let previous_events = events.len().saturating_sub(1);
            let remove_index = events[..previous_events]
                .iter()
                .position(|event| !event.settlement_paused_at(self.height))
                .unwrap_or(0);
            events.remove(remove_index);
        }
        let persist_result = if let Some(storage) = self.storage.as_ref() {
            storage.save_reorg_history(&ReorgHistory {
                format_version: crate::reorg::REORG_HISTORY_FORMAT_VERSION,
                events: events.clone(),
            })
        } else {
            Ok(())
        };
        self.reorg_events = events;
        persist_result
    }

    pub fn complete_reorg_event(&mut self, event: ReorgEvent) -> Result<(), StorageError> {
        self.complete_reorg_event_with_chain_events(event, std::iter::empty())
    }

    pub fn complete_reorg_event_with_chain_events(
        &mut self,
        event: ReorgEvent,
        chain_events: impl IntoIterator<Item = ChainEvent>,
    ) -> Result<(), StorageError> {
        if event.network != self.network
            || self
                .pending_reorg_guard
                .as_ref()
                .is_some_and(|guard| !guard.matches_event(&event))
            || !(ReorgHistory {
                format_version: crate::reorg::REORG_HISTORY_FORMAT_VERSION,
                events: vec![event.clone()],
            })
            .is_bounded()
        {
            return Err(StorageError::CorruptData);
        }
        if self
            .reorg_events
            .last()
            .is_some_and(|previous| event.sequence <= previous.sequence)
        {
            return Err(StorageError::CorruptData);
        }

        let mut events = self.reorg_events.clone();
        events.push(event);
        while events.len() > MAX_REORG_HISTORY_EVENTS {
            let previous_events = events.len().saturating_sub(1);
            let remove_index = events[..previous_events]
                .iter()
                .position(|event| !event.settlement_paused_at(self.height))
                .unwrap_or(0);
            events.remove(remove_index);
        }
        let mut chain_event_history = self.chain_event_history.clone();
        for chain_event in chain_events {
            if chain_event.network != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            chain_event_history.push(chain_event);
        }
        if !chain_event_history.is_bounded() {
            return Err(StorageError::CorruptData);
        }
        if let Some(storage) = self.storage.as_ref() {
            storage.complete_reorg_history_with_chain_events(
                &ReorgHistory {
                    format_version: crate::reorg::REORG_HISTORY_FORMAT_VERSION,
                    events: events.clone(),
                },
                &chain_event_history,
            )?;
        }
        self.reorg_events = events;
        self.chain_event_history = chain_event_history;
        self.pending_reorg_guard = None;
        Ok(())
    }

    pub fn acknowledge_pending_reorg_guard(
        &mut self,
        sequence: u64,
        reviewed_at_unix: u64,
    ) -> Result<Option<PendingReorgGuard>, StorageError> {
        let Some(mut guard) = self.pending_reorg_guard.clone() else {
            return Ok(None);
        };
        if guard.sequence != sequence {
            return Ok(None);
        }
        if guard.reviewed_at_unix.is_none() {
            guard.reviewed_at_unix = Some(reviewed_at_unix);
            if let Some(storage) = self.storage.as_ref() {
                storage.save_pending_reorg_guard(&guard)?;
            }
            self.pending_reorg_guard = Some(guard.clone());
        }
        Ok(Some(guard))
    }

    pub fn acknowledge_reorg_event(
        &mut self,
        sequence: u64,
        reviewed_at_unix: u64,
    ) -> Result<Option<ReorgEvent>, StorageError> {
        let mut events = self.reorg_events.clone();
        let Some(event) = events.iter_mut().find(|event| event.sequence == sequence) else {
            return Ok(None);
        };
        if event.settlement_pause_until_height.is_none() {
            return Ok(None);
        }
        if event.settlement_reviewed_at_unix.is_none() {
            event.settlement_reviewed_at_unix = Some(reviewed_at_unix);
            if let Some(storage) = self.storage.as_ref() {
                storage.save_reorg_history(&ReorgHistory {
                    format_version: crate::reorg::REORG_HISTORY_FORMAT_VERSION,
                    events: events.clone(),
                })?;
            }
            self.reorg_events = events;
        }
        Ok(self
            .reorg_events
            .iter()
            .find(|event| event.sequence == sequence)
            .cloned())
    }

    pub fn try_load_or_recover(network: Network) -> Result<Self, StorageError> {
        match Self::try_load_or_new(network) {
            Ok(chainstate) => Ok(chainstate),
            Err(err) if err.is_recoverable_local_state() => {
                quarantine_persisted_state(network, &err)?;
                Self::try_load_or_new(network)
            }
            Err(err) => Err(err),
        }
    }

    pub fn try_load_or_new(network: Network) -> Result<Self, StorageError> {
        let storage = Database::open(network)?;
        if let Some(persisted) = load_persisted_chainstate(network, &storage)? {
            let chainstate = persisted.try_into_chainstate(network, Some(storage))?;
            chainstate.save_persisted_chainstate()?;
            return Ok(chainstate);
        }

        let chainstate = Self::fresh_with_storage(network, Some(storage));
        if let Some(genesis_block) = chainstate.blocks.first().cloned() {
            if let Some(storage) = chainstate.storage.as_ref() {
                let snapshot = ChainstateSnapshot {
                    height: 0,
                    tip_hash: chainstate.tip_hash,
                    tip_header: chainstate.tip.clone(),
                    adaptive_block_limit: chainstate.adaptive_block_limit,
                };
                let utxos: Vec<_> = chainstate.utxos.entries().cloned().collect();
                storage.commit_chainstate(&snapshot, &utxos, Some((0, &genesis_block)))?;
            }
        }
        Ok(chainstate)
    }

    pub fn next_difficulty_target(&self) -> [u8; 48] {
        let next_timestamp = pow::minimum_next_block_timestamp(&self.blocks)
            .unwrap_or_else(|| genesis::genesis_state(self.network).block.header.timestamp);
        self.next_difficulty_target_for_timestamp(next_timestamp)
    }

    pub fn next_difficulty_target_for_timestamp(&self, next_timestamp: u64) -> [u8; 48] {
        pow::target_for_next_block_with_timestamp(self.network, &self.blocks, next_timestamp)
    }

    pub fn active_block_limit_vbytes_for_next_block(&self) -> u64 {
        self.adaptive_block_limit.current_limit_vbytes
    }

    #[doc(hidden)]
    pub fn dev_set_adaptive_block_limit_state(&mut self, state: AdaptiveBlockLimitState) {
        self.adaptive_block_limit = state;
    }

    pub fn adaptive_block_limit_state(&self) -> AdaptiveBlockLimitState {
        self.adaptive_block_limit
    }

    pub fn current_epoch_usage_bps(&self) -> u64 {
        current_epoch_usage_bps(self.adaptive_block_limit)
    }

    pub fn previous_epoch_usage_bps(&self) -> u64 {
        previous_epoch_usage_bps(self.adaptive_block_limit)
    }

    pub fn current_epoch_direction_if_closed_now(&self) -> AdaptiveBlockLimitDirection {
        current_epoch_direction_if_closed_now(self.adaptive_block_limit)
    }

    pub fn connect_block(&mut self, block: &Block) -> Result<(), StorageError> {
        self.connect_block_owned(block.clone())
    }

    /// Connects an already-owned block without cloning its transaction witnesses.
    ///
    /// Network and sync callers should prefer this path. The borrowed wrapper is
    /// retained for API compatibility and tests that need to keep their fixture.
    pub fn connect_block_owned(&mut self, block: Block) -> Result<(), StorageError> {
        self.connect_block_owned_inner(block, true, true)
    }

    fn connect_block_owned_inner(
        &mut self,
        mut block: Block,
        persist: bool,
        prune: bool,
    ) -> Result<(), StorageError> {
        // Validation always runs against the live tip and live UTXO image.
        // That keeps the persisted database as a consequence of a successful
        // state transition, never the source of truth for whether the block is
        // acceptable. Wall-clock future-drift checks are intentionally enforced
        // by live node/P2P admission before this point; chainstate replay must be
        // deterministic for historical blocks and snapshots.
        validation::validate_block_with_context_and_active_limit(
            &block,
            self.height.saturating_add(1),
            self.network,
            self.tip_hash,
            self.next_difficulty_target_for_timestamp(block.header.timestamp),
            &self.blocks,
            self.active_block_limit_vbytes_for_next_block(),
            &self.utxos,
        )?;

        // Fee summaries are relay/API metadata, not header commitments. Derive
        // them from the validated coinbase so a peer cannot persist arbitrary
        // explorer statistics for an otherwise valid block.
        let coinbase_total = block.transactions[0]
            .checked_output_value_atoms()
            .ok_or(ValidationError::CoinbaseRewardMismatch)?;
        let subsidy = atho_core::consensus::subsidy::block_subsidy_atoms_for_network(
            self.network,
            block.header.height,
        );
        let fee_atoms = coinbase_total
            .checked_sub(subsidy)
            .ok_or(ValidationError::CoinbaseRewardMismatch)?;
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;

        // Compute checked resource/epoch successor before mutating UTXOs.
        let next_adaptive = adaptive_limit_after_block(self.adaptive_block_limit, &block)?;
        let undo = self.utxos.apply_validated_block(&block)?;
        let previous_tip = self.tip.clone();
        let previous_tip_hash = self.tip_hash;
        let previous_adaptive_block_limit = self.adaptive_block_limit;
        let next_tip_hash = block.header.block_hash();
        if persist {
            if let Some(storage) = &self.storage {
                let snapshot = ChainstateSnapshot {
                    height: block.header.height,
                    tip_hash: next_tip_hash,
                    tip_header: Some(block.header.clone()),
                    adaptive_block_limit: next_adaptive,
                };
                // Normal block extension only persists the block delta. Full UTXO
                // rewrites are reserved for explicit snapshot commits and heavier
                // chain replacement paths.
                let persisted_undo = BlockUndoRecord {
                    height: block.header.height,
                    block_hash: next_tip_hash,
                    previous_tip: previous_tip.clone(),
                    previous_tip_hash,
                    previous_adaptive_block_limit,
                    block_undo: undo.clone(),
                };
                if let Err(err) = storage.commit_chainstate_with_undo(
                    &snapshot,
                    &[],
                    Some((block.header.height, &block)),
                    Some(&persisted_undo),
                ) {
                    self.utxos
                        .disconnect_block(undo)
                        .map_err(|_| StorageError::RollbackFailure)?;
                    return Err(err);
                }
            }
        }

        self.tip = Some(block.header.clone());
        self.tip_hash = next_tip_hash;
        self.height = block.header.height;
        self.adaptive_block_limit = next_adaptive;
        self.block_index_by_hash
            .insert(next_tip_hash, self.blocks.len());
        self.chainwork += pow::block_proof(&block.header.difficulty_target_or_bits);
        self.blocks.push(block);
        self.undo_stack.push(ChainUndo {
            previous_tip,
            previous_tip_hash,
            previous_adaptive_block_limit,
            block_undo: undo,
        });
        if prune {
            self.prune_history();
        }
        Ok(())
    }

    pub fn select_branch(
        &mut self,
        branch: &[Block],
    ) -> Result<ChainSelectionResult, StorageError> {
        self.select_branch_with_max_reorg_depth(branch, self.max_reorg_depth())
    }

    fn select_branch_with_max_reorg_depth(
        &mut self,
        branch: &[Block],
        max_reorg_depth: u64,
    ) -> Result<ChainSelectionResult, StorageError> {
        if branch.is_empty() {
            return Err(StorageError::EmptyBranch);
        }
        validate_branch_sequence(branch)?;
        let fork_hash = branch[0].header.previous_block_hash;
        let fork_height = self.canonical_fork_height(fork_hash)?;
        if branch[0].header.height != fork_height.saturating_add(1) {
            return Err(StorageError::InvalidBranchSequence);
        }

        if fork_height < self.height {
            if let Some(err) = reorg_depth_error(self.height, fork_height, max_reorg_depth) {
                return Err(err);
            }
        }
        let disconnected = self.canonical_branch_after(fork_height)?;
        if !disconnected.is_empty() && !pow::branch_is_preferred(branch, &disconnected) {
            return Ok(ChainSelectionResult {
                outcome: ChainSelectionOutcome::KeptCurrent,
                disconnected: Vec::new(),
            });
        }

        let mut fork_index = self
            .blocks
            .iter()
            .position(|block| block.header.block_hash() == fork_hash);
        let mut can_switch_incrementally = fork_index
            .map(|index| {
                self.blocks[index + 1..].len() == disconnected.len()
                    && self.undo_stack.len() >= disconnected.len()
            })
            .unwrap_or(false);
        if disconnected.is_empty() {
            self.extend_with_validated_branch(branch)?;
            return Ok(ChainSelectionResult {
                outcome: ChainSelectionOutcome::Extended,
                disconnected,
            });
        }
        if !disconnected.is_empty() && self.storage.is_some() {
            // A persisted node retains exactly the history required for the next
            // target and median-time calculation. Disconnecting even one block
            // would make that context incomplete, so reload through the fork
            // point before validating replacement blocks.
            self.prepare_incremental_reorg_window(fork_height, &disconnected)?;
            fork_index = self
                .blocks
                .iter()
                .position(|block| block.header.block_hash() == fork_hash);
            can_switch_incrementally = fork_index
                .map(|index| {
                    self.blocks[index + 1..].len() == disconnected.len()
                        && self.undo_stack.len() >= disconnected.len()
                })
                .unwrap_or(false);
        }
        if !can_switch_incrementally {
            // If the competing branch reaches back past the in-memory suffix we
            // still have, we stop pretending an incremental reorg is cheap and
            // rebuild the exact canonical chain image from validated blocks.
            self.replace_with_validated_branch(fork_height, branch)?;
            return Ok(ChainSelectionResult {
                outcome: if disconnected.is_empty() {
                    ChainSelectionOutcome::Extended
                } else {
                    ChainSelectionOutcome::Reorged
                },
                disconnected,
            });
        }

        self.switch_branch_incrementally(fork_height, &disconnected, branch)?;

        Ok(ChainSelectionResult {
            outcome: if disconnected.is_empty() {
                ChainSelectionOutcome::Extended
            } else {
                ChainSelectionOutcome::Reorged
            },
            disconnected,
        })
    }

    /// Switches to a preferred branch by mutating only the affected suffix and
    /// recording a tiny rollback journal.
    ///
    /// The journal lets us restore the original branch without whole-state
    /// clones if a disconnect or candidate connect fails halfway through. If
    /// even the journaled rollback path hits an unexpected storage failure, we
    /// fall back to a full validated rewrite of the original canonical branch.
    fn switch_branch_incrementally(
        &mut self,
        fork_height: u64,
        disconnected: &[Block],
        branch: &[Block],
    ) -> Result<(), StorageError> {
        let mut journal = IncrementalBranchSwitchJournal::new(fork_height, disconnected);

        for _ in 0..disconnected.len() {
            if let Err(err) = self.disconnect_last_block() {
                self.restore_original_branch_from_journal(journal)?;
                return Err(err);
            }
            journal.note_disconnect();
        }

        for block in branch {
            if let Err(err) = self.connect_block(block) {
                self.restore_original_branch_from_journal(journal)?;
                return Err(err);
            }
            journal.note_connect();
        }

        Ok(())
    }

    fn extend_with_validated_branch(&mut self, branch: &[Block]) -> Result<(), StorageError> {
        let mut connected = 0usize;
        for block in branch {
            if let Err(err) = self.connect_block(block) {
                for _ in 0..connected {
                    self.disconnect_last_block()?;
                }
                return Err(err);
            }
            connected = connected.saturating_add(1);
        }
        Ok(())
    }

    pub fn connect_historical_extension_batch(
        &mut self,
        branch: &[Block],
    ) -> Result<(), StorageError> {
        const MAX_BATCH_BLOCKS: usize = 64;
        if branch.is_empty() || branch.len() > MAX_BATCH_BLOCKS {
            return Err(StorageError::InvalidBranchSequence);
        }
        validate_branch_sequence(branch)?;
        if branch[0].header.previous_block_hash != self.tip_hash
            || branch[0].header.height != self.height.saturating_add(1)
        {
            return Err(StorageError::InvalidBranchSequence);
        }
        if self.storage.is_none() {
            let mut connected = 0usize;
            for block in branch {
                if let Err(err) = self.connect_block(block) {
                    for _ in 0..connected {
                        self.disconnect_last_block()?;
                    }
                    return Err(err);
                }
                connected = connected.saturating_add(1);
            }
            return Ok(());
        }
        let storage = self.storage.take().ok_or(StorageError::CorruptData)?;
        let mut connected = 0usize;
        for block in branch {
            if let Err(err) = self.connect_block_owned_inner(block.clone(), false, false) {
                let rollback = (0..connected).try_for_each(|_| self.disconnect_last_block());
                self.storage = Some(storage);
                rollback?;
                return Err(err);
            }
            connected = connected.saturating_add(1);
        }

        let start = self.blocks.len().saturating_sub(connected);
        let undo_start = self.undo_stack.len().saturating_sub(connected);
        let appended_blocks = self.blocks[start..]
            .iter()
            .map(|block| (block.header.height, block))
            .collect::<Vec<_>>();
        let appended_undos = self.blocks[start..]
            .iter()
            .zip(&self.undo_stack[undo_start..])
            .map(|(block, undo)| block_undo_record(block, undo))
            .collect::<Vec<_>>();
        let snapshot = ChainstateSnapshot {
            height: self.height,
            tip_hash: self.tip_hash,
            tip_header: self.tip.clone(),
            adaptive_block_limit: self.adaptive_block_limit,
        };
        if let Err(err) =
            storage.commit_chainstate_batch_with_undos(&snapshot, &appended_blocks, &appended_undos)
        {
            drop(appended_blocks);
            let rollback = (0..connected).try_for_each(|_| self.disconnect_last_block());
            self.storage = Some(storage);
            rollback?;
            return Err(err);
        }
        self.storage = Some(storage);
        self.prune_history();
        Ok(())
    }

    pub fn utxo_snapshot(&self) -> UtxoSet {
        self.utxos.clone()
    }

    pub fn utxo_entries(&self) -> impl Iterator<Item = &UtxoEntry> + '_ {
        self.utxos.entries()
    }

    pub fn utxo_entry(&self, txid: [u8; 48], output_index: u32) -> Option<UtxoEntry> {
        self.utxos.get(txid, output_index).cloned()
    }

    pub fn block_by_hash(&self, block_hash: [u8; 48]) -> Result<Option<Block>, StorageError> {
        if let Some(index) = self.block_index_by_hash.get(&block_hash).copied() {
            if let Some(block) = self
                .blocks
                .get(index)
                .filter(|block| !block.transactions.is_empty())
                .cloned()
            {
                return Ok(Some(block));
            }
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_block(block_hash)
    }

    pub fn block_transaction_page(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<Option<(usize, Vec<Transaction>)>, StorageError> {
        if let Some(storage) = &self.storage {
            match storage.load_block_transaction_page(block_hash, offset, limit) {
                Ok(Some((total, records))) => {
                    return Ok(Some((
                        total,
                        records
                            .into_iter()
                            .map(|record| record.transaction)
                            .collect(),
                    )));
                }
                Err(StorageError::IncompleteBlockHistory | StorageError::CorruptData) => {
                    if let Some(block) = storage.load_block(block_hash)? {
                        let total = block.transactions.len();
                        let page = block
                            .transactions
                            .into_iter()
                            .skip(offset)
                            .take(limit)
                            .collect();
                        return Ok(Some((total, page)));
                    }
                }
                Err(error) => return Err(error),
                Ok(None) => {}
            }
        }
        Ok(self
            .block_index_by_hash
            .get(&block_hash)
            .and_then(|index| self.blocks.get(*index))
            .filter(|block| !block.transactions.is_empty())
            .map(|block| {
                (
                    block.transactions.len(),
                    block
                        .transactions
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .cloned()
                        .collect(),
                )
            }))
    }

    pub fn block_raw_chunk(
        &self,
        block_hash: [u8; 48],
        offset: usize,
        limit: usize,
    ) -> Result<Option<(usize, Vec<u8>)>, StorageError> {
        if let Some(storage) = &self.storage {
            if let Some(chunk) = storage.load_block_raw_chunk(block_hash, offset, limit)? {
                return Ok(Some(chunk));
            }
        }
        Ok(self
            .block_index_by_hash
            .get(&block_hash)
            .and_then(|index| self.blocks.get(*index))
            .filter(|block| !block.transactions.is_empty())
            .map(|block| {
                let bytes = block.canonical_bytes();
                let start = offset.min(bytes.len());
                let end = start.saturating_add(limit).min(bytes.len());
                (bytes.len(), bytes[start..end].to_vec())
            }))
    }

    pub fn contains_block(&self, block_hash: [u8; 48]) -> Result<bool, StorageError> {
        Ok(self.block_by_hash(block_hash)?.is_some())
    }

    pub fn is_canonical_block(&self, block_hash: [u8; 48]) -> Result<bool, StorageError> {
        if self.block_index_by_hash.contains_key(&block_hash) {
            return Ok(true);
        }
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let Some(record) = storage.load_block_record(block_hash)? else {
            return Ok(false);
        };
        if !record.main_chain {
            return Ok(false);
        }
        Ok(storage
            .load_block_hash_by_height(record.height)?
            .is_some_and(|canonical_hash| canonical_hash == block_hash))
    }

    pub fn block_record_by_hash(
        &self,
        block_hash: [u8; 48],
    ) -> Result<Option<BlockArchiveRecord>, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(self
                .blocks
                .iter()
                .position(|block| block.header.block_hash() == block_hash)
                .map(|index| {
                    let block = &self.blocks[index];
                    let mut previous_filter_header = [0; 48];
                    let mut selected_filter = None;
                    for candidate in &self.blocks[..=index] {
                        let filter = crate::compact_filter::build_basic_filter(
                            candidate,
                            previous_filter_header,
                        );
                        previous_filter_header = filter.header;
                        selected_filter = Some(filter);
                    }
                    let compact_filter = selected_filter.expect("selected block filter");
                    BlockArchiveRecord {
                        height: block.header.height,
                        block_hash,
                        previous_block_hash: block.header.previous_block_hash,
                        network: block.header.network_id,
                        version: block.header.version,
                        merkle_root: block.header.merkle_root,
                        witness_root: block.header.witness_root,
                        timestamp: block.header.timestamp,
                        difficulty_target_or_bits: block.header.difficulty_target_or_bits,
                        nonce: block.header.nonce,
                        file_number: 0,
                        record_offset: 0,
                        payload_length: 0,
                        raw_block_size: block.canonical_bytes().len() as u32,
                        weight_bytes: block.weight_bytes() as u32,
                        vsize_bytes: block.vsize_bytes() as u32,
                        tx_count: block.transactions.len() as u32,
                        fees_total_atoms: block.fees_total_atoms,
                        fees_miner_atoms: block.fees_miner_atoms,
                        compact_filter: compact_filter.bytes,
                        compact_filter_hash: compact_filter.hash,
                        compact_filter_header: compact_filter.header,
                        compact_filter_element_count: compact_filter.element_count,
                        chainwork: pow::accumulated_chain_work(&self.blocks[..=index])
                            .to_bytes_be(),
                        fully_validated: true,
                        main_chain: true,
                        pruned: false,
                        persisted_unix: 0,
                    }
                }));
        };
        storage.load_block_record(block_hash)
    }

    pub fn block_record_by_height(
        &self,
        height: u64,
    ) -> Result<Option<BlockArchiveRecord>, StorageError> {
        if let Some(index) = self.memory_block_index_for_height(height) {
            let block = &self.blocks[index];
            return self.block_record_by_hash(block.header.block_hash());
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_block_record_by_height(height)
    }

    pub fn transaction_record_by_txid(
        &self,
        txid: [u8; 48],
    ) -> Result<Option<TransactionArchiveRecord>, StorageError> {
        if let Some((height, block_hash, tx_index, transaction)) =
            self.blocks.iter().find_map(|block| {
                block
                    .transactions
                    .iter()
                    .enumerate()
                    .find_map(|(tx_index, transaction)| {
                        (transaction.txid() == txid).then_some((
                            block.header.height,
                            block.header.block_hash(),
                            tx_index as u32,
                            transaction.clone(),
                        ))
                    })
            })
        {
            return Ok(Some(TransactionArchiveRecord {
                height,
                block_hash,
                tx_index,
                txid,
                transaction,
            }));
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_transaction(txid)
    }

    pub fn export_snapshot_bundle(&self) -> Result<ChainSnapshotBundle, StorageError> {
        let snapshot = ChainstateSnapshot {
            height: self.height,
            tip_hash: self.tip_hash,
            tip_header: self.tip.clone(),
            adaptive_block_limit: self.adaptive_block_limit,
        };
        let utxos = self.utxos.entries().cloned().collect::<Vec<_>>();
        Ok(ChainSnapshotBundle {
            utxo_commitment: snapshot_utxo_commitment(self.network, &snapshot, &utxos)?,
            snapshot,
            utxos,
            blocks: self.canonical_blocks()?,
        })
    }

    pub fn import_snapshot_bundle(
        &mut self,
        bundle: ChainSnapshotBundle,
    ) -> Result<(), StorageError> {
        let validated = validate_snapshot_bundle(self.network, &bundle)?;
        let Some(last) = bundle.blocks.last() else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        if last.header.height != bundle.snapshot.height
            || last.header.block_hash() != bundle.snapshot.tip_hash
        {
            return Err(StorageError::PersistedTipMismatch);
        }
        let Some(first) = bundle.blocks.first() else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        if first.header.height != 0
            || first.header.block_hash() != genesis::genesis_hash(self.network)
        {
            return Err(StorageError::PersistedGenesisMismatch);
        }

        if let Some(storage) = &self.storage {
            storage.replace_chainstate_with_undos(
                &bundle.snapshot,
                &bundle.utxos,
                &bundle.blocks,
                &validated.persisted_undos,
            )?;
        }

        self.tip = validated.chainstate.tip;
        self.tip_hash = validated.chainstate.tip_hash;
        self.height = validated.chainstate.height;
        self.adaptive_block_limit = validated.chainstate.adaptive_block_limit;
        self.chainwork = validated.chainstate.chainwork;
        self.blocks = validated.chainstate.blocks;
        self.block_index_by_hash = build_block_index_by_hash(&self.blocks);
        self.utxos = validated.chainstate.utxos;
        self.undo_stack = validated.chainstate.undo_stack;
        self.prune_history();
        Ok(())
    }

    /// Activates a release-audited UTXO snapshot without blocking startup on
    /// historical transaction-signature replay.
    ///
    /// The caller must separately pin the exact release artifact hash. This
    /// method still verifies the compiled checkpoint, complete header chain,
    /// proof of work, target transitions, adaptive state, and UTXO commitment.
    pub fn import_audited_snapshot_bundle_fast(
        &mut self,
        bundle: &ChainSnapshotBundle,
    ) -> Result<(), StorageError> {
        if !snapshot_matches_audited_commitment(self.network, bundle)
            || snapshot_utxo_commitment(self.network, &bundle.snapshot, &bundle.utxos)?
                != bundle.utxo_commitment
        {
            return Err(StorageError::CorruptData);
        }
        let Some(first) = bundle.blocks.first() else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        let Some(last) = bundle.blocks.last() else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        let genesis = genesis::genesis_state(self.network).block;
        if first.header != genesis.header
            || first.transactions != genesis.transactions
            || last.header.height != bundle.snapshot.height
            || last.header.block_hash() != bundle.snapshot.tip_hash
            || bundle.blocks.len() as u64 != bundle.snapshot.height.saturating_add(1)
        {
            return Err(StorageError::PersistedTipMismatch);
        }
        for (index, block) in bundle.blocks.iter().enumerate() {
            if block.header.network_id != self.network || block.header.height != index as u64 {
                return Err(StorageError::CrossNetworkReplay);
            }
            if index > 0 {
                let previous = &bundle.blocks[index - 1];
                if block.header.previous_block_hash != previous.header.block_hash()
                    || !pow::next_block_timestamp_is_valid(
                        &bundle.blocks[..index],
                        block.header.timestamp,
                    )
                    || block.header.difficulty_target_or_bits
                        != pow::target_for_next_block_with_timestamp(
                            self.network,
                            &bundle.blocks[..index],
                            block.header.timestamp,
                        )
                    || !pow::meets_target(
                        &block.header.block_hash(),
                        &block.header.difficulty_target_or_bits,
                    )
                {
                    return Err(StorageError::InvalidBranchSequence);
                }
            }
        }
        let derived_adaptive =
            atho_core::consensus::block_size::try_derive_limit_state_from_blocks(&bundle.blocks)
                .map_err(|_| StorageError::CorruptData)?;
        if derived_adaptive != bundle.snapshot.adaptive_block_limit {
            return Err(StorageError::CorruptData);
        }
        let mut utxos = UtxoSet::new(self.network);
        for entry in &bundle.utxos {
            utxos.insert(entry.clone())?;
        }
        if let Some(storage) = &self.storage {
            storage.replace_chainstate_with_undos(
                &bundle.snapshot,
                &bundle.utxos,
                &bundle.blocks,
                &[],
            )?;
        }
        self.tip = bundle
            .snapshot
            .tip_header
            .clone()
            .or_else(|| Some(last.header.clone()));
        self.tip_hash = bundle.snapshot.tip_hash;
        self.height = bundle.snapshot.height;
        self.adaptive_block_limit = derived_adaptive;
        self.chainwork = pow::accumulated_chain_work(&bundle.blocks);
        self.blocks = bundle.blocks.clone();
        self.block_index_by_hash = build_block_index_by_hash(&self.blocks);
        self.utxos = utxos;
        self.undo_stack.clear();
        self.prune_history();
        Ok(())
    }

    pub fn load_peer_health(
        &self,
        remote_addr: &str,
    ) -> Result<Option<PeerHealthRecord>, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_peer_health(remote_addr)
    }

    pub fn load_peer(&self, remote_addr: &str) -> Result<Option<PeerRecord>, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_peer(remote_addr)
    }

    pub fn list_peers(&self) -> Result<Vec<PeerRecord>, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(Vec::new());
        };
        storage.list_peers()
    }

    pub fn save_peer_health(&self, record: &PeerHealthRecord) -> Result<(), StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        storage.upsert_peer_health(record)
    }

    pub fn save_peer(&self, record: &PeerRecord) -> Result<(), StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        storage.upsert_peer(record)
    }

    pub fn canonical_blocks(&self) -> Result<Vec<Block>, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(self.blocks.clone());
        };

        let mut remaining_height = self.height;
        let mut next_hash = self.tip_hash;
        let mut reversed = Vec::with_capacity(self.height.saturating_add(1) as usize);

        loop {
            let block = storage
                .load_block(next_hash)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            if block.header.block_hash() != next_hash || block.header.height != remaining_height {
                return Err(StorageError::IncompleteBlockHistory);
            }
            let is_genesis = block.header.height == 0;
            next_hash = block.header.previous_block_hash;
            reversed.push(block);
            if is_genesis {
                break;
            }
            remaining_height = remaining_height.saturating_sub(1);
        }

        reversed.reverse();
        Ok(reversed)
    }

    pub fn block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        if let Some(index) = self.memory_block_index_for_height(height) {
            if let Some(block) = self
                .blocks
                .get(index)
                .filter(|block| !block.transactions.is_empty())
                .cloned()
            {
                return Ok(Some(block));
            }
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let Some(block_hash) = storage.load_block_hash_by_height(height)? else {
            return Ok(None);
        };
        storage.load_block(block_hash)
    }

    /// Returns the canonical block hash at `height` without loading the block body.
    pub fn block_hash_by_height(&self, height: u64) -> Result<Option<[u8; 48]>, StorageError> {
        if let Some(index) = self.memory_block_index_for_height(height) {
            return Ok(self
                .blocks
                .get(index)
                .map(|block| block.header.block_hash()));
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        storage.load_block_hash_by_height(height)
    }

    /// Exact logical size of canonical serialized blocks, independent of
    /// database allocation and rebuildable cache files.
    pub fn canonical_chain_size_bytes(&self) -> Result<u64, StorageError> {
        if let Some(storage) = &self.storage {
            return storage.canonical_chain_size_bytes();
        }
        Ok(self.blocks.iter().fold(0u64, |total, block| {
            total.saturating_add(u64::try_from(block.full_size_bytes()).unwrap_or(u64::MAX))
        }))
    }

    fn memory_block_index_for_height(&self, height: u64) -> Option<usize> {
        let first_height = self.blocks.first()?.header.height;
        let offset = height.checked_sub(first_height)?;
        let index = usize::try_from(offset).ok()?;
        self.blocks
            .get(index)
            .is_some_and(|block| block.header.height == height)
            .then_some(index)
    }

    pub fn headers_after_locator(
        &self,
        locator_hashes: &[[u8; 48]],
        stop_hash: [u8; 48],
        max_headers: usize,
    ) -> Result<Vec<BlockHeader>, StorageError> {
        if max_headers == 0 {
            return Ok(Vec::new());
        }

        let Some(storage) = &self.storage else {
            let blocks = &self.blocks;
            if blocks.is_empty() {
                return Ok(Vec::new());
            }
            let start_index = match locator_hashes.iter().find_map(|hash| {
                blocks
                    .iter()
                    .position(|block| block.header.block_hash() == *hash)
                    .map(|index| index.saturating_add(1))
            }) {
                Some(index) => index,
                None if locator_hashes.is_empty() => 0,
                None => return Ok(Vec::new()),
            };

            let mut headers = Vec::new();
            for block in blocks.iter().skip(start_index) {
                if headers.len() >= max_headers {
                    break;
                }
                headers.push(block.header.clone());
                if stop_hash != [0; 48] && block.header.block_hash() == stop_hash {
                    break;
                }
            }
            return Ok(headers);
        };

        let start_height = match locator_hashes.iter().find_map(|hash| {
            self.canonical_locator_height(*hash)
                .ok()
                .flatten()
                .map(|height| height.saturating_add(1))
        }) {
            Some(height) => height,
            None if locator_hashes.is_empty() => 0,
            None => return Ok(Vec::new()),
        };

        let mut headers = Vec::new();
        let mut next_height = start_height;
        while headers.len() < max_headers && next_height <= self.height {
            let Some(record) = storage.load_block_record_by_height(next_height)? else {
                break;
            };
            headers.push(record.header());
            if stop_hash != [0; 48] && record.block_hash == stop_hash {
                break;
            }
            next_height = next_height.saturating_add(1);
        }
        Ok(headers)
    }

    fn canonical_locator_height(&self, block_hash: [u8; 48]) -> Result<Option<u64>, StorageError> {
        if let Some(block) = self
            .blocks
            .iter()
            .find(|block| block.header.block_hash() == block_hash)
        {
            return Ok(Some(block.header.height));
        }
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let Some(record) = storage.load_block_record(block_hash)? else {
            return Ok(None);
        };
        let Some(canonical_hash) = storage.load_block_hash_by_height(record.height)? else {
            return Ok(None);
        };
        Ok((canonical_hash == block_hash).then_some(record.height))
    }

    pub fn prune_depth(&self) -> u64 {
        effective_prune_depth(self.network)
    }

    pub fn max_reorg_depth(&self) -> u64 {
        effective_max_reorg_depth(self.network)
    }

    pub fn finalized_height(&self) -> Option<u64> {
        self.height.checked_sub(self.max_reorg_depth())
    }

    pub fn finalized_checkpoint(&self) -> Result<Option<FinalizedCheckpoint>, StorageError> {
        self.finalized_checkpoint_for_depth(self.max_reorg_depth())
    }

    fn finalized_checkpoint_for_depth(
        &self,
        depth: u64,
    ) -> Result<Option<FinalizedCheckpoint>, StorageError> {
        let Some(height) = self.height.checked_sub(depth) else {
            return Ok(None);
        };
        let Some(record) = self.block_record_by_height(height)? else {
            return Err(StorageError::IncompleteBlockHistory);
        };
        Ok(Some(FinalizedCheckpoint {
            height,
            block_hash: record.block_hash,
            chainwork: record.chainwork,
            network: record.network,
            ruleset_version: rules::ruleset_version_at_height(height),
            timestamp: record.timestamp,
        }))
    }

    pub fn last_prune_report(&self) -> Option<&BlockPruneReport> {
        self.last_prune_report.as_ref()
    }

    pub fn last_prune_error(&self) -> Option<&str> {
        self.last_prune_error.as_deref()
    }

    pub fn prune_state(&self) -> &PruneState {
        &self.prune_state
    }

    pub fn has_pruned_history(&self) -> Result<bool, StorageError> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        storage.has_pruned_blocks()
    }

    pub fn disconnect_last_block(&mut self) -> Result<(), StorageError> {
        let undo = self
            .undo_stack
            .last()
            .cloned()
            .ok_or(StorageError::NoBlockToDisconnect)?;
        let removed_block = self
            .blocks
            .last()
            .cloned()
            .ok_or(StorageError::NoBlockToDisconnect)?;

        atho_core::consensus::block_size::validate_limit_state(undo.previous_adaptive_block_limit)
            .map_err(|_| StorageError::CorruptData)?;
        if undo.previous_adaptive_block_limit.work_epoch.next_height != removed_block.header.height
        {
            return Err(StorageError::CorruptData);
        }

        // Apply the inverse UTXO delta first so the persisted snapshot we write
        // below matches the post-disconnect in-memory view. If persistence
        // fails, we immediately replay the removed block and leave the caller
        // with the exact pre-disconnect state still intact.
        self.utxos.disconnect_block(undo.block_undo.clone())?;
        let previous_adaptive_block_limit = self.adaptive_block_limit;
        self.adaptive_block_limit = undo.previous_adaptive_block_limit;
        let previous_height = undo
            .previous_tip
            .as_ref()
            .map(|header| header.height)
            .unwrap_or(0);
        if let Err(err) = self.persist_disconnect(
            previous_height,
            undo.previous_tip_hash,
            undo.previous_tip.clone(),
            &removed_block,
            &undo.block_undo,
        ) {
            let reconnect = self.utxos.apply_validated_block(&removed_block);
            self.adaptive_block_limit = previous_adaptive_block_limit;
            debug_assert!(
                reconnect.is_ok(),
                "failed to restore block after snapshot failure"
            );
            return Err(err);
        }

        let _ = self.undo_stack.pop();
        let _ = self.blocks.pop();
        self.block_index_by_hash
            .remove(&removed_block.header.block_hash());
        self.tip = undo.previous_tip;
        self.tip_hash = undo.previous_tip_hash;
        self.height = previous_height;
        self.chainwork -= pow::block_proof(&removed_block.header.difficulty_target_or_bits);
        Ok(())
    }

    pub fn utxo_count(&self) -> usize {
        self.utxos.len()
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// Returns cached cumulative work for the current validated tip.
    pub fn chainwork_bytes(&self) -> Vec<u8> {
        self.chainwork.to_bytes_be()
    }

    /// Exact canonical work strictly after `fork_height`, without reading bodies.
    /// Persistent nodes retain cumulative work even when historical bodies are
    /// pruned. Use that index instead of reloading the entire competing suffix
    /// every time sync readiness or a buffered fork is inspected.
    pub fn canonical_suffix_work(&self, fork_height: u64) -> Result<Option<BigUint>, StorageError> {
        if fork_height > self.height {
            return Ok(None);
        }
        if fork_height == self.height {
            return Ok(Some(BigUint::default()));
        }
        if let Some(storage) = &self.storage {
            let record = storage
                .load_block_record_by_height(fork_height)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            if record.height != fork_height
                || record.network != self.network
                || !record.main_chain
                || !record.fully_validated
            {
                return Err(StorageError::CorruptData);
            }
            let fork_work = BigUint::from_bytes_be(&record.chainwork);
            if fork_work > self.chainwork {
                return Err(StorageError::CorruptData);
            }
            return Ok(Some(&self.chainwork - fork_work));
        }
        let Some(index) = self.memory_block_index_for_height(fork_height) else {
            return Ok(None);
        };
        if self.blocks.last().map(|block| block.header.height) != Some(self.height) {
            return Ok(None);
        }
        Ok(Some(pow::accumulated_chain_work(&self.blocks[index + 1..])))
    }

    pub fn insert_utxo(&mut self, entry: UtxoEntry) -> Result<(), StorageError> {
        self.utxos.insert(entry)
    }

    /// Persists a synthetic development/test snapshot after callers seed UTXOs.
    ///
    /// Production code must only reach storage through validated block or
    /// snapshot transitions.  Devtools occasionally install a synthetic UTXO
    /// at an otherwise real tip; persisting that image keeps the following
    /// validated block's delta consistent with LMDB.
    #[doc(hidden)]
    pub fn dev_persist_seeded_snapshot(&self) -> Result<(), StorageError> {
        self.save_persisted_chainstate()
    }

    fn prune_history(&mut self) {
        let prune_depth = effective_prune_depth(self.network);
        if self.storage.is_none() {
            return;
        }
        self.prune_history_to_retain(RECENT_BLOCK_RELOAD_LIMIT);
        let retained_undos = usize::try_from(prune_depth)
            .unwrap_or(usize::MAX)
            .min(RECENT_BLOCK_RELOAD_LIMIT.saturating_sub(1));
        self.prune_undo_history_to_retain(retained_undos);
        if self.height < prune_depth {
            return;
        }
        let storage = self.storage.as_ref().expect("storage checked above");
        match storage.prune_archived_blocks(self.height, prune_depth) {
            Ok(report) => {
                let stripped = if report.pruned_blocks == 0 {
                    Ok(Vec::new())
                } else {
                    self.blocks.iter().enumerate().try_fold(
                        Vec::new(),
                        |mut indexes, (index, block)| {
                            if storage
                                .load_block_record(block.header.block_hash())?
                                .is_some_and(|record| record.pruned)
                            {
                                indexes.push(index);
                            }
                            Ok::<_, StorageError>(indexes)
                        },
                    )
                };
                match stripped {
                    Ok(indexes) => {
                        for index in indexes {
                            let header = self.blocks[index].header.clone();
                            self.blocks[index] = Block::new(header, Vec::new());
                        }
                        self.last_prune_error = report.last_error.clone();
                    }
                    Err(err) => {
                        self.last_prune_error = Some(err.to_string());
                    }
                }
                if let Ok(prune_state) = storage.load_prune_state() {
                    self.prune_state = prune_state;
                }
                self.last_prune_report = Some(report);
            }
            Err(err) => {
                self.last_prune_error = Some(err.to_string());
                if let Ok(prune_state) =
                    storage.record_prune_error(self.height, prune_depth, &err.to_string())
                {
                    self.prune_state = prune_state;
                }
            }
        }
    }

    fn prune_history_to_retain(&mut self, retain: usize) {
        if self.blocks.len() <= retain || retain == 0 {
            return;
        }
        let prune_count = self.blocks.len().saturating_sub(retain);
        if prune_count == 0 {
            return;
        }
        self.blocks.drain(0..prune_count);
        // Undo records belong to the newest blocks, so only the ones whose
        // block was just dropped may go. FABLE-073: during a reorg the stack
        // holds undo data for the new branch only, and draining from the
        // front by block count threw away the record of the block that had
        // just been connected, so a failed switch could not be rolled back.
        let undo_prune_count = self
            .undo_stack
            .len()
            .saturating_sub(retain.saturating_sub(1));
        self.undo_stack.drain(0..undo_prune_count);
        self.block_index_by_hash = build_block_index_by_hash(&self.blocks);
    }

    fn prune_undo_history_to_retain(&mut self, retain: usize) {
        let prune_count = self.undo_stack.len().saturating_sub(retain);
        if prune_count > 0 {
            self.undo_stack.drain(0..prune_count);
        }
    }

    fn save_persisted_chainstate(&self) -> Result<(), StorageError> {
        self.persist_snapshot_for(self.height, self.tip_hash, self.tip.clone())
    }

    /// Persists a one-block disconnect as an undo delta (FABLE-004).
    fn persist_disconnect(
        &self,
        height: u64,
        tip_hash: [u8; 48],
        tip_header: Option<BlockHeader>,
        removed_block: &Block,
        block_undo: &BlockUndo,
    ) -> Result<(), StorageError> {
        if let Some(storage) = &self.storage {
            let snapshot = ChainstateSnapshot {
                height,
                tip_hash,
                tip_header,
                adaptive_block_limit: self.adaptive_block_limit,
            };
            match storage.commit_chainstate_disconnect(&snapshot, removed_block, block_undo) {
                Ok(()) => {}
                // The delta aborts atomically if persisted state disagrees with
                // the in-memory undo data; fall back to the full rewrite of the
                // already-updated in-memory UTXO view, as before FABLE-004.
                Err(
                    StorageError::CorruptData
                    | StorageError::PersistedTipMismatch
                    | StorageError::DuplicateUtxo
                    | StorageError::IncompleteBlockHistory,
                ) => {
                    self.persist_snapshot_for(height, tip_hash, snapshot.tip_header)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn persist_snapshot_for(
        &self,
        height: u64,
        tip_hash: [u8; 48],
        tip_header: Option<BlockHeader>,
    ) -> Result<(), StorageError> {
        if let Some(storage) = &self.storage {
            let snapshot = ChainstateSnapshot {
                height,
                tip_hash,
                tip_header,
                adaptive_block_limit: self.adaptive_block_limit,
            };
            let utxos: Vec<_> = self.utxos.entries().cloned().collect();
            storage.commit_chainstate(&snapshot, &utxos, None)?;
        }
        Ok(())
    }

    /// Attempts the cheap rollback path first, then escalates to a full chain
    /// rewrite only if the journaled recovery itself fails.
    fn restore_original_branch_from_journal(
        &mut self,
        journal: IncrementalBranchSwitchJournal<'_>,
    ) -> Result<(), StorageError> {
        match self.rollback_incremental_branch_switch(journal) {
            Ok(()) => Ok(()),
            Err(_) => self.replace_with_validated_branch(
                journal.fork_height,
                journal.disconnected_suffix_to_restore(),
            ),
        }
    }

    /// Undoes the candidate suffix and reconnects the canonical suffix that we
    /// previously removed from the active chain.
    ///
    /// This keeps the normal connect/disconnect validation and persistence
    /// rules in one place. The rollback work stays proportional to the number
    /// of blocks touched by the reorg attempt instead of the total chain size.
    fn rollback_incremental_branch_switch(
        &mut self,
        journal: IncrementalBranchSwitchJournal<'_>,
    ) -> Result<(), StorageError> {
        for _ in 0..journal.connected_count {
            self.disconnect_last_block()?;
        }
        for block in journal.disconnected_suffix_to_restore() {
            self.connect_block(block)?;
        }
        Ok(())
    }

    pub fn known_block_height(&self, block_hash: [u8; 48]) -> Option<u64> {
        if let Some(index) = self.block_index_by_hash.get(&block_hash).copied() {
            return self.blocks.get(index).map(|block| block.header.height);
        }
        self.storage
            .as_ref()
            .and_then(|storage| storage.load_block_record(block_hash).ok().flatten())
            .map(|record| record.height)
    }

    fn canonical_fork_height(&self, fork_hash: [u8; 48]) -> Result<u64, StorageError> {
        let Some(height) = self.known_block_height(fork_hash) else {
            return Err(StorageError::ForkPointUnavailable);
        };
        if let Some(storage) = &self.storage {
            let Some(canonical_hash) = storage.load_block_hash_by_height(height)? else {
                return Err(StorageError::IncompleteBlockHistory);
            };
            if canonical_hash != fork_hash {
                return Err(StorageError::ForkPointUnavailable);
            }
        } else if self
            .block_by_height(height)?
            .is_none_or(|block| block.header.block_hash() != fork_hash)
        {
            return Err(StorageError::ForkPointUnavailable);
        }
        Ok(height)
    }

    fn prepare_incremental_reorg_window(
        &mut self,
        fork_height: u64,
        disconnected: &[Block],
    ) -> Result<(), StorageError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or(StorageError::IncompleteBlockHistory)?;
        let context_before_fork = (RECENT_BLOCK_RELOAD_LIMIT as u64).saturating_sub(1);
        let context_start = fork_height.saturating_sub(context_before_fork);
        let mut blocks = Vec::with_capacity(
            fork_height
                .saturating_sub(context_start)
                .saturating_add(1)
                .saturating_add(disconnected.len() as u64) as usize,
        );
        for height in context_start..=fork_height {
            let record = storage
                .load_block_record_by_height(height)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            blocks.push(Block::new(record.header(), Vec::new()));
        }
        blocks.extend_from_slice(disconnected);

        let mut undo_stack = Vec::with_capacity(disconnected.len());
        for block in disconnected {
            let record = storage
                .load_block_undo(block.header.block_hash())?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            if record.height != block.header.height
                || record.previous_tip_hash != block.header.previous_block_hash
            {
                return Err(StorageError::CorruptData);
            }
            undo_stack.push(chain_undo_from_record(record, block));
        }

        self.blocks = blocks;
        self.block_index_by_hash = build_block_index_by_hash(&self.blocks);
        self.undo_stack = undo_stack;
        Ok(())
    }

    fn canonical_branch_after(&self, fork_height: u64) -> Result<Vec<Block>, StorageError> {
        if fork_height >= self.height {
            return Ok(Vec::new());
        }
        let mut branch = Vec::with_capacity(
            self.height
                .saturating_sub(fork_height)
                .try_into()
                .unwrap_or(usize::MAX),
        );
        for height in fork_height.saturating_add(1)..=self.height {
            let block = self
                .block_by_height(height)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            branch.push(block);
        }
        Ok(branch)
    }

    fn canonical_prefix_through(&self, height: u64) -> Result<Vec<Block>, StorageError> {
        let mut blocks = Vec::with_capacity(height.saturating_add(1) as usize);
        for block_height in 0..=height {
            let block = self
                .block_by_height(block_height)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            blocks.push(block);
        }
        Ok(blocks)
    }

    fn replace_with_validated_branch(
        &mut self,
        fork_height: u64,
        branch: &[Block],
    ) -> Result<(), StorageError> {
        // This path is intentionally heavier than the incremental switch. It is
        // our escape hatch when the live in-memory suffix is incomplete or when
        // a journaled rollback could not finish cleanly. We rebuild the exact
        // canonical block list, fully validate it, and then atomically replace
        // the persisted chainstate image.
        let mut replacement_blocks = self.canonical_prefix_through(fork_height)?;
        replacement_blocks.extend_from_slice(branch);
        let validated = validate_replacement_chain(self.network, &replacement_blocks)?;
        let validated_state = &validated.chainstate;
        let snapshot = ChainstateSnapshot {
            height: validated_state.height,
            tip_hash: validated_state.tip_hash,
            tip_header: validated_state.tip.clone(),
            adaptive_block_limit: validated_state.adaptive_block_limit,
        };
        let utxos: Vec<_> = validated_state.utxos.entries().cloned().collect();

        if let Some(storage) = &self.storage {
            storage.replace_chainstate_with_undos(
                &snapshot,
                &utxos,
                &replacement_blocks,
                &validated.persisted_undos,
            )?;
        }

        self.tip = validated.chainstate.tip;
        self.tip_hash = validated.chainstate.tip_hash;
        self.height = validated.chainstate.height;
        self.adaptive_block_limit = validated.chainstate.adaptive_block_limit;
        self.chainwork = validated.chainstate.chainwork;
        self.blocks = validated.chainstate.blocks;
        self.block_index_by_hash = validated.chainstate.block_index_by_hash;
        self.utxos = validated.chainstate.utxos;
        self.undo_stack = validated.chainstate.undo_stack;
        self.prune_history();
        Ok(())
    }
}

impl PersistedChainstate {
    fn try_into_chainstate(
        self,
        network: Network,
        storage: Option<Database>,
    ) -> Result<Chainstate, StorageError> {
        let reorg_events = match storage.as_ref() {
            Some(database) => database.load_reorg_history()?.events,
            None => Vec::new(),
        };
        let pending_reorg_guard = match storage.as_ref() {
            Some(database) => database.load_pending_reorg_guard()?,
            None => None,
        };
        let chain_event_history = match storage.as_ref() {
            Some(database) => database.load_chain_event_history()?,
            None => ChainEventHistory::default(),
        };
        let settlement_evidence = match storage.as_ref() {
            Some(database) => database.load_settlement_evidence()?,
            None => SettlementEvidenceLedger::default(),
        };
        let prune_state = match storage.as_ref() {
            Some(database) => database.load_prune_state()?,
            None => PruneState::new(network),
        };
        let last_prune_error = prune_state.last_error.clone();
        let genesis = genesis::genesis_state(network);
        let genesis_block = genesis.block;
        let mut utxos = UtxoSet::new(network);
        for entry in self.utxos {
            utxos.insert(entry)?;
        }

        if self.height == 0 {
            if self.tip_hash != genesis_block.header.block_hash() {
                return Err(StorageError::PersistedGenesisMismatch);
            }
            if utxos.get(genesis.coinbase_txid, 0).is_none() {
                return Err(StorageError::PersistedGenesisMismatch);
            }
        }

        let tip = match self.tip_header {
            Some(header) => {
                if header.height != self.height || header.block_hash() != self.tip_hash {
                    return Err(StorageError::PersistedTipMismatch);
                }
                Some(header)
            }
            None => storage
                .as_ref()
                .and_then(|db| db.load_block(self.tip_hash).ok().flatten())
                .map(|block| block.header),
        };

        let blocks = if self.height == 0 {
            vec![genesis_block]
        } else {
            let db = storage
                .as_ref()
                .ok_or(StorageError::IncompleteBlockHistory)?;
            let blocks =
                load_recent_blocks_from_storage(db, self.tip_hash, RECENT_BLOCK_RELOAD_LIMIT)?;
            let Some(last) = blocks.last() else {
                return Err(StorageError::IncompleteBlockHistory);
            };
            if last.header.height != self.height || last.header.block_hash() != self.tip_hash {
                return Err(StorageError::PersistedTipMismatch);
            }
            blocks
        };
        let undo_stack = match storage.as_ref() {
            Some(db) => rehydrate_undo_stack_from_storage(network, db, &blocks, &utxos)?,
            None => Vec::new(),
        };
        let block_index_by_hash = build_block_index_by_hash(&blocks);
        let chainwork = match storage.as_ref() {
            Some(db) => {
                let record = db
                    .load_block_record(self.tip_hash)?
                    .ok_or(StorageError::IncompleteBlockHistory)?;
                BigUint::from_bytes_be(&record.chainwork)
            }
            None => pow::accumulated_chain_work(&blocks),
        };

        Ok(Chainstate {
            network,
            tip,
            tip_hash: self.tip_hash,
            height: self.height,
            adaptive_block_limit: self.adaptive_block_limit,
            blocks,
            block_index_by_hash,
            chainwork,
            utxos,
            undo_stack,
            storage,
            reorg_events,
            pending_reorg_guard,
            chain_event_history,
            settlement_evidence,
            prune_state,
            last_prune_report: None,
            last_prune_error,
        })
    }
}

fn adaptive_limit_after_block(
    state: AdaptiveBlockLimitState,
    block: &Block,
) -> Result<AdaptiveBlockLimitState, StorageError> {
    atho_core::consensus::block_size::update_limit_state_for_block(state, block)
        .map_err(|_| StorageError::CorruptData)
}

fn build_block_index_by_hash(blocks: &[Block]) -> BTreeMap<[u8; 48], usize> {
    blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.header.block_hash(), index))
        .collect()
}

fn chain_undo_from_record(record: BlockUndoRecord, block: &Block) -> ChainUndo {
    ChainUndo {
        previous_tip: record.previous_tip,
        previous_tip_hash: record.previous_tip_hash,
        previous_adaptive_block_limit: record.previous_adaptive_block_limit,
        block_undo: normalize_block_undo(block, record.block_undo),
    }
}

fn normalize_block_undo(block: &Block, mut undo: BlockUndo) -> BlockUndo {
    let created_txids = block
        .transactions
        .iter()
        .map(|transaction| transaction.txid())
        .collect::<BTreeSet<_>>();
    let spent_in_block = block
        .transactions
        .iter()
        .flat_map(|transaction| transaction.inputs.iter())
        .filter(|input| created_txids.contains(&input.previous_txid))
        .map(|input| (input.previous_txid, input.output_index))
        .collect::<BTreeSet<_>>();

    // Older persisted journals recorded same-block outputs in both lists.
    // Such outputs never existed in the pre-block UTXO image, so neither the
    // spend nor a spent creation belongs in the effective rollback delta.
    undo.spent
        .retain(|entry| !created_txids.contains(&entry.txid));
    undo.created
        .retain(|entry| !spent_in_block.contains(&(entry.txid, entry.output_index)));
    undo
}

fn validate_snapshot_bundle(
    network: Network,
    bundle: &ChainSnapshotBundle,
) -> Result<ValidatedReplacement, StorageError> {
    if snapshot_utxo_commitment(network, &bundle.snapshot, &bundle.utxos)? != bundle.utxo_commitment
    {
        return Err(StorageError::CorruptData);
    }
    let Some(first) = bundle.blocks.first() else {
        return Err(StorageError::IncompleteBlockHistory);
    };
    let Some(last) = bundle.blocks.last() else {
        return Err(StorageError::IncompleteBlockHistory);
    };

    let genesis = genesis::genesis_state(network).block;
    if first.header.height != 0
        || first.header != genesis.header
        || first.transactions != genesis.transactions
    {
        return Err(StorageError::PersistedGenesisMismatch);
    }
    if last.header.height != bundle.snapshot.height
        || last.header.block_hash() != bundle.snapshot.tip_hash
    {
        return Err(StorageError::PersistedTipMismatch);
    }

    let mut replay = Chainstate::fresh(network);
    let mut persisted_undos = Vec::with_capacity(
        bundle
            .blocks
            .len()
            .saturating_sub(1)
            .min(effective_max_reorg_depth(network) as usize),
    );
    let first_retained_undo_height = bundle
        .snapshot
        .height
        .saturating_sub(effective_max_reorg_depth(network))
        .saturating_add(1);
    for (expected_height, block) in bundle.blocks.iter().enumerate().skip(1) {
        if block.header.height != expected_height as u64 {
            return Err(StorageError::IncompleteBlockHistory);
        }
        replay.connect_block(block)?;
        if block.header.height >= first_retained_undo_height {
            let undo = replay
                .undo_stack
                .last()
                .ok_or(StorageError::IncompleteBlockHistory)?;
            persisted_undos.push(block_undo_record(block, undo));
        }
    }

    if replay.height != bundle.snapshot.height || replay.tip_hash != bundle.snapshot.tip_hash {
        return Err(StorageError::PersistedTipMismatch);
    }
    if bundle
        .snapshot
        .tip_header
        .as_ref()
        .is_some_and(|header| replay.tip.as_ref() != Some(header))
    {
        return Err(StorageError::PersistedTipMismatch);
    }
    if replay.adaptive_block_limit != bundle.snapshot.adaptive_block_limit {
        return Err(StorageError::CorruptData);
    }

    let mut replayed_utxos = replay.utxo_entries().cloned().collect::<Vec<_>>();
    let mut bundled_utxos = bundle.utxos.clone();
    replayed_utxos.sort_by(snapshot_utxo_cmp);
    bundled_utxos.sort_by(snapshot_utxo_cmp);
    if replayed_utxos != bundled_utxos {
        return Err(StorageError::CorruptData);
    }

    Ok(ValidatedReplacement {
        chainstate: replay,
        persisted_undos,
    })
}

pub fn snapshot_utxo_commitment(
    network: Network,
    snapshot: &ChainstateSnapshot,
    utxos: &[UtxoEntry],
) -> Result<[u8; 48], StorageError> {
    let mut sorted = utxos.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| snapshot_utxo_cmp(left, right));
    let adaptive = bincode::serialize(&snapshot.adaptive_block_limit)
        .map_err(|_| StorageError::CorruptData)?;
    let mut hasher = Sha3_384::new();
    hasher.update(b"ATHO_UTXO_SNAPSHOT");
    hasher.update(SNAPSHOT_COMMITMENT_VERSION.to_le_bytes());
    hasher.update(network.consensus_id().to_le_bytes());
    hasher.update(rules::ruleset_version_at_height(snapshot.height).to_le_bytes());
    hasher.update(snapshot.height.to_le_bytes());
    hasher.update(snapshot.tip_hash);
    hasher.update((adaptive.len() as u64).to_le_bytes());
    hasher.update(&adaptive);
    hasher.update((sorted.len() as u64).to_le_bytes());
    for utxo in sorted {
        hasher.update(utxo.network.consensus_id().to_le_bytes());
        hasher.update(utxo.txid);
        hasher.update(utxo.output_index.to_le_bytes());
        hasher.update(utxo.value_atoms.to_le_bytes());
        hasher.update(utxo.created_height.to_le_bytes());
        hasher.update([u8::from(utxo.is_coinbase)]);
        hasher.update((utxo.locking_script.len() as u64).to_le_bytes());
        hasher.update(&utxo.locking_script);
    }
    Ok(hasher.finalize().into())
}

pub fn snapshot_matches_audited_commitment(network: Network, bundle: &ChainSnapshotBundle) -> bool {
    audited_snapshot_commitments(network).iter().any(|audited| {
        audited.height == bundle.snapshot.height
            && audited.tip_hash == bundle.snapshot.tip_hash
            && audited.utxo_commitment == bundle.utxo_commitment
    })
}

pub const fn audited_snapshot_commitments(
    _network: Network,
) -> &'static [AuditedSnapshotCommitment] {
    // Non-zero entries are added only after independent nodes reproduce the
    // exact height, tip hash, and UTXO commitment for a release checkpoint.
    &[]
}

fn snapshot_utxo_cmp(left: &UtxoEntry, right: &UtxoEntry) -> std::cmp::Ordering {
    left.network
        .consensus_id()
        .cmp(&right.network.consensus_id())
        .then(left.txid.cmp(&right.txid))
        .then(left.output_index.cmp(&right.output_index))
        .then(left.value_atoms.cmp(&right.value_atoms))
        .then(left.created_height.cmp(&right.created_height))
        .then(left.is_coinbase.cmp(&right.is_coinbase))
        .then(left.locking_script.cmp(&right.locking_script))
}

fn validate_replacement_chain(
    network: Network,
    blocks: &[Block],
) -> Result<ValidatedReplacement, StorageError> {
    let Some(genesis_block) = blocks.first() else {
        return Err(StorageError::IncompleteBlockHistory);
    };
    if genesis_block.header.height != 0
        || genesis_block.header.block_hash() != genesis::genesis_hash(network)
    {
        return Err(StorageError::PersistedGenesisMismatch);
    }

    let mut validated = Chainstate::fresh(network);
    if validated.blocks[0] != *genesis_block {
        return Err(StorageError::PersistedGenesisMismatch);
    }
    let mut persisted_undos = Vec::with_capacity(
        blocks
            .len()
            .saturating_sub(1)
            .min(effective_max_reorg_depth(network) as usize),
    );
    let tip_height = blocks.last().map_or(0, |block| block.header.height);
    let first_retained_undo_height = tip_height
        .saturating_sub(effective_max_reorg_depth(network))
        .saturating_add(1);
    for block in blocks.iter().skip(1) {
        validated.connect_block(block)?;
        if block.header.height >= first_retained_undo_height {
            let undo = validated
                .undo_stack
                .last()
                .ok_or(StorageError::IncompleteBlockHistory)?;
            persisted_undos.push(block_undo_record(block, undo));
        }
    }
    Ok(ValidatedReplacement {
        chainstate: validated,
        persisted_undos,
    })
}

fn block_undo_record(block: &Block, undo: &ChainUndo) -> BlockUndoRecord {
    BlockUndoRecord {
        height: block.header.height,
        block_hash: block.header.block_hash(),
        previous_tip: undo.previous_tip.clone(),
        previous_tip_hash: undo.previous_tip_hash,
        previous_adaptive_block_limit: undo.previous_adaptive_block_limit,
        block_undo: undo.block_undo.clone(),
    }
}

fn rehydrate_undo_stack_from_storage(
    network: Network,
    storage: &Database,
    blocks: &[Block],
    tip_utxos: &UtxoSet,
) -> Result<Vec<ChainUndo>, StorageError> {
    if blocks.len() <= 1 {
        return Ok(Vec::new());
    }
    validate_branch_sequence(blocks)?;

    let mut rollback_utxos = tip_utxos.clone();
    let mut reversed = Vec::with_capacity(blocks.len().saturating_sub(1));
    let mut archived_limits = None;
    for index in (1..blocks.len()).rev() {
        let block = &blocks[index];
        let chain_undo = match storage.load_block_undo(block.header.block_hash())? {
            Some(record) => {
                if record.height != block.header.height
                    || record.previous_tip_hash != blocks[index - 1].header.block_hash()
                {
                    return Err(StorageError::CorruptData);
                }
                chain_undo_from_record(record, block)
            }
            None => {
                // A recent in-memory tail is not a complete epoch history.
                // Reconstruct exact state only from the complete canonical
                // archive; if pruning removed it, fail closed, never guess N=0.
                if archived_limits.is_none() {
                    let mut limits = BTreeMap::new();
                    let mut adaptive = atho_core::consensus::block_size::initial_limit_state();
                    let mut parent = [0; 48];
                    for height in 0..blocks.last().unwrap().header.height {
                        let hash = storage
                            .load_block_hash_by_height(height)?
                            .ok_or(StorageError::IncompleteBlockHistory)?;
                        let archived = storage
                            .load_block(hash)?
                            .ok_or(StorageError::IncompleteBlockHistory)?;
                        if archived.header.height != height
                            || archived.header.network_id != network
                            || archived.header.block_hash() != hash
                            || archived.header.previous_block_hash != parent
                            || (height == 0 && archived != genesis::genesis_state(network).block)
                        {
                            return Err(StorageError::CorruptData);
                        }
                        adaptive = atho_core::consensus::block_size::update_limit_state_for_block(
                            adaptive, &archived,
                        )
                        .map_err(|_| StorageError::CorruptData)?;
                        if height >= blocks[0].header.height {
                            limits.insert(height, adaptive);
                        }
                        parent = hash;
                    }
                    archived_limits = Some(limits);
                }
                let undo = reconstruct_block_undo_from_storage(network, storage, block)?;
                ChainUndo {
                    previous_tip: Some(blocks[index - 1].header.clone()),
                    previous_tip_hash: blocks[index - 1].header.block_hash(),
                    previous_adaptive_block_limit: *archived_limits
                        .as_ref()
                        .unwrap()
                        .get(&blocks[index - 1].header.height)
                        .ok_or(StorageError::IncompleteBlockHistory)?,
                    block_undo: undo,
                }
            }
        };
        rollback_utxos.disconnect_block(chain_undo.block_undo.clone())?;
        reversed.push(chain_undo);
    }
    reversed.reverse();
    Ok(reversed)
}

fn reconstruct_block_undo_from_storage(
    network: Network,
    storage: &Database,
    block: &Block,
) -> Result<BlockUndo, StorageError> {
    let created_txids = block
        .transactions
        .iter()
        .map(|transaction| transaction.txid())
        .collect::<BTreeSet<_>>();
    let spent_in_block = block
        .transactions
        .iter()
        .flat_map(|transaction| transaction.inputs.iter())
        .filter(|input| created_txids.contains(&input.previous_txid))
        .map(|input| (input.previous_txid, input.output_index))
        .collect::<BTreeSet<_>>();
    let mut undo = BlockUndo {
        spent: Vec::new(),
        created: Vec::new(),
    };
    for transaction in &block.transactions {
        for input in &transaction.inputs {
            if created_txids.contains(&input.previous_txid) {
                continue;
            }
            let previous = storage
                .load_transaction(input.previous_txid)?
                .ok_or(StorageError::IncompleteBlockHistory)?;
            let output = previous
                .transaction
                .outputs
                .get(input.output_index as usize)
                .ok_or(StorageError::CorruptData)?;
            undo.spent.push(UtxoEntry::new(
                network,
                input.previous_txid,
                input.output_index,
                output.value_atoms,
                output.locking_script.clone(),
                previous.height,
                previous.transaction.is_coinbase(),
            ));
        }

        let txid = transaction.txid();
        for (output_index, output) in transaction.outputs.iter().enumerate() {
            if genesis::is_mainnet_genesis_message_output(
                network,
                block.header.height,
                transaction,
                output_index,
            ) {
                continue;
            }
            if spent_in_block.contains(&(txid, output_index as u32)) {
                continue;
            }
            undo.created.push(UtxoEntry::new(
                network,
                txid,
                output_index as u32,
                output.value_atoms,
                output.locking_script.clone(),
                block.header.height,
                transaction.is_coinbase(),
            ));
        }
    }
    Ok(normalize_block_undo(block, undo))
}

fn validate_branch_sequence(branch: &[Block]) -> Result<(), StorageError> {
    for window in branch.windows(2) {
        let [left, right] = window else {
            continue;
        };
        if right.header.previous_block_hash != left.header.block_hash()
            || right.header.height != left.header.height.saturating_add(1)
        {
            return Err(StorageError::InvalidBranchSequence);
        }
    }
    Ok(())
}

fn chain_dir() -> PathBuf {
    crate::path::chain_dir()
}

fn quarantine_persisted_state(
    network: Network,
    source_error: &StorageError,
) -> Result<(), StorageError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let prior_metadata = Database::inspect_storage_metadata(network).ok().flatten();
    let genesis_suffix = prior_metadata
        .as_ref()
        .map(|metadata| hex::encode(metadata.genesis_hash))
        .unwrap_or_else(|| String::from("unknown"));
    let label = match source_error {
        StorageError::CorruptData => "corrupt-data",
        StorageError::LegacyPrunedStateRequiresResync => "legacy-pruned-resync",
        StorageError::LegacyUndoRequiresResync => "legacy-undo-resync",
        StorageError::PersistedGenesisMismatch => "genesis-mismatch",
        StorageError::PersistedTipMismatch => "tip-mismatch",
        StorageError::IncompleteBlockHistory => "incomplete-history",
        StorageError::LegacyStorageLayout => "legacy-layout",
        StorageError::SchemaVersionMismatch { .. } => "schema-mismatch",
        StorageError::StorageMetadataMismatch { .. } => "metadata-mismatch",
        _ => "recovery",
    };
    let quarantine_root = crate::path::storage_recovery_root(network)
        .join(format!("old_storage_{timestamp}_{genesis_suffix}_{label}"));
    fs::create_dir_all(&quarantine_root)?;

    move_if_exists(
        crate::path::database_dir(network),
        quarantine_root.join("db").join(network.id()),
    )?;
    move_if_exists(
        chainstate_snapshot_path(network),
        quarantine_root
            .join("chain")
            .join(format!("chainstate-{}.tsv", network.id())),
    )?;
    move_if_exists(
        utxo_snapshot_path(network),
        quarantine_root
            .join("chain")
            .join(format!("utxos-{}.tsv", network.id())),
    )?;
    move_if_exists(
        blocks_ledger_path(),
        quarantine_root.join("chain").join("blocks.tsv"),
    )?;
    move_if_exists(
        transactions_ledger_path(),
        quarantine_root.join("chain").join("transactions.tsv"),
    )?;
    move_if_exists(
        transaction_inputs_ledger_path(),
        quarantine_root.join("chain").join("transaction_inputs.tsv"),
    )?;
    move_if_exists(
        transaction_outputs_ledger_path(),
        quarantine_root
            .join("chain")
            .join("transaction_outputs.tsv"),
    )?;

    let mut report = File::create(quarantine_root.join("RECOVERY.txt"))?;
    writeln!(report, "network={}", network.id())?;
    writeln!(report, "error={source_error}")?;
    writeln!(report, "timestamp={timestamp}")?;
    let recovery_action = match source_error {
        StorageError::LegacyPrunedStateRequiresResync
        | StorageError::LegacyUndoRequiresResync => {
            "Historical state cannot be authenticated from retained data. The node started a fresh chainstate and must synchronize from genesis or an independently audited snapshot. Wallet files were not moved. Do not restore the old UTXO table or undo records into the new database."
        }
        _ => "Review the preserved database and synchronize the rebuilt chainstate before relying on wallet balances.",
    };
    writeln!(report, "action={recovery_action}")?;
    if let Some(metadata) = prior_metadata {
        writeln!(report, "prior_network_name={}", metadata.network_name)?;
        writeln!(
            report,
            "prior_network_magic={}",
            hex::encode(metadata.network_magic)
        )?;
        writeln!(
            report,
            "prior_genesis_hash={}",
            hex::encode(metadata.genesis_hash)
        )?;
    }
    fs::write(
        crate::path::storage_recovery_notice_path(network),
        format!(
            "{} storage was quarantined and rebuilt because local chain data needed recovery: {source_error}. Original files are preserved under {}. {recovery_action}\n",
            network.id(),
            quarantine_root.display()
        ),
    )?;
    Ok(())
}

fn move_if_exists(source: PathBuf, destination: PathBuf) -> Result<(), StorageError> {
    if !source.exists() {
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(source, destination)?;
    Ok(())
}

fn chainstate_snapshot_path(network: Network) -> PathBuf {
    chain_dir().join(format!("chainstate-{}.tsv", network.id()))
}

fn utxo_snapshot_path(network: Network) -> PathBuf {
    chain_dir().join(format!("utxos-{}.tsv", network.id()))
}

fn blocks_ledger_path() -> PathBuf {
    chain_dir().join("blocks.tsv")
}

fn transactions_ledger_path() -> PathBuf {
    chain_dir().join("transactions.tsv")
}

fn transaction_inputs_ledger_path() -> PathBuf {
    chain_dir().join("transaction_inputs.tsv")
}

fn transaction_outputs_ledger_path() -> PathBuf {
    chain_dir().join("transaction_outputs.tsv")
}

fn load_persisted_chainstate(
    network: Network,
    storage: &Database,
) -> Result<Option<PersistedChainstate>, StorageError> {
    if let Some(snapshot) = storage.load_chainstate_snapshot()? {
        let utxos = storage.load_utxos()?;
        return Ok(Some(PersistedChainstate {
            height: snapshot.height,
            tip_hash: snapshot.tip_hash,
            tip_header: snapshot.tip_header,
            adaptive_block_limit: snapshot.adaptive_block_limit,
            utxos,
        }));
    }

    // MIGRATION: legacy TSV snapshots and TSV chain exports are quarantine-only
    // recovery inputs now. The production runtime only boots from the LMDB
    // chainstate snapshot plus the flat raw-block archive.
    if legacy_persisted_state_present(network) {
        return Err(StorageError::LegacyStorageLayout);
    }
    Ok(None)
}

fn load_recent_blocks_from_storage(
    storage: &Database,
    tip_hash: [u8; 48],
    limit: usize,
) -> Result<Vec<Block>, StorageError> {
    let mut blocks = Vec::new();
    let mut next_hash = tip_hash;
    while blocks.len() < limit {
        let Some(block) = storage.load_block(next_hash)? else {
            if blocks.is_empty() {
                return Ok(Vec::new());
            }
            if storage
                .load_block_record(next_hash)?
                .is_some_and(|record| record.pruned)
            {
                break;
            }
            return Err(StorageError::IncompleteBlockHistory);
        };
        next_hash = block.header.previous_block_hash;
        blocks.push(block);
        if blocks
            .last()
            .map(|block| block.header.height)
            .unwrap_or_default()
            == 0
        {
            break;
        }
    }
    blocks.reverse();
    Ok(blocks)
}

fn effective_prune_depth(network: Network) -> u64 {
    if network == Network::Prunetest {
        if let Ok(raw) = std::env::var("ATHO_PRUNETEST_PRUNE_DEPTH") {
            if let Ok(value) = raw.parse::<u64>() {
                return value.max(1);
            }
        }
    }
    PRUNE_DEPTH_BLOCKS
}

fn effective_max_reorg_depth(network: Network) -> u64 {
    if network == Network::Prunetest {
        let prune_depth = effective_prune_depth(network);
        if let Ok(raw) = std::env::var("ATHO_PRUNETEST_MAX_REORG_DEPTH") {
            if let Ok(value) = raw.parse::<u64>() {
                return value.min(prune_depth);
            }
        }
        return prune_depth;
    }
    MAX_REORG_DEPTH_BLOCKS
}

fn reorg_depth_error(
    current_height: u64,
    fork_height: u64,
    max_reorg_depth: u64,
) -> Option<StorageError> {
    let depth = current_height.saturating_sub(fork_height);
    (depth > max_reorg_depth).then_some(StorageError::ReorgTooDeep {
        depth,
        max_depth: max_reorg_depth,
        fork_height,
        current_height,
    })
}

fn legacy_persisted_state_present(network: Network) -> bool {
    let snapshot_present =
        chainstate_snapshot_path(network).exists() || utxo_snapshot_path(network).exists();
    let audit_chain_present = blocks_ledger_path().exists()
        || transactions_ledger_path().exists()
        || transaction_inputs_ledger_path().exists()
        || transaction_outputs_ledger_path().exists();
    snapshot_present || audit_chain_present
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_genesis_inscription_snapshot_and_replacement_are_pinned() {
        let state = Chainstate::fresh(Network::Mainnet);
        let bundle = state.export_snapshot_bundle().expect("export");
        assert_eq!(bundle.utxos.len(), 1);
        assert_eq!(bundle.blocks[0].transactions[0].outputs.len(), 2);
        validate_replacement_chain(Network::Mainnet, &bundle.blocks).expect("frozen replacement");
        let mut restored = Chainstate::fresh(Network::Mainnet);
        restored
            .import_snapshot_bundle(bundle.clone())
            .expect("round trip");
        assert_eq!(restored.tip_hash, state.tip_hash);
        let mut changed = bundle;
        changed.blocks[0].transactions[0].outputs[1].locking_script[4] ^= 1;
        assert!(matches!(
            validate_replacement_chain(Network::Mainnet, &changed.blocks),
            Err(StorageError::PersistedGenesisMismatch)
        ));
        assert!(restored.import_snapshot_bundle(changed).is_err());
    }
    use crate::block_files::BlockFileStore;
    use crate::db::{ChainstateSnapshot, CommitFaultPoint, Database};
    use crate::error::StorageError;
    use crate::test_support::acquire_global_test_lock;
    use crate::utxo::UtxoEntry;
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::consensus::subsidy;
    use atho_core::constants::ADDRESS_DIGEST_BYTES;
    use atho_core::crypto::hash::sha3_384;
    use atho_core::genesis;
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput};
    use lmdb::{Cursor, Environment, Transaction as LmdbTransaction, WriteFlags};
    use proptest::prelude::*;
    use std::ffi::OsString;
    use std::fs;
    use std::sync::MutexGuard;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "atho-chainstate-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    struct CurrentDirGuard {
        previous: std::path::PathBuf,
        _lock: MutexGuard<'static, ()>,
    }

    impl CurrentDirGuard {
        fn switch_to(path: &std::path::Path) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::current_dir().expect("cwd");
            std::env::set_current_dir(path).expect("set cwd");
            Self {
                previous,
                _lock: lock,
            }
        }
    }

    impl Drop for CurrentDirGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.previous);
        }
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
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

    struct RotationOverrideGuard;

    impl RotationOverrideGuard {
        fn set(bytes: u64) -> Self {
            BlockFileStore::set_rotation_override_for_test(Some(bytes));
            Self
        }
    }

    impl Drop for RotationOverrideGuard {
        fn drop(&mut self) {
            BlockFileStore::set_rotation_override_for_test(None);
        }
    }

    fn solve_block(mut block: Block) -> Block {
        let prefix = block.header.canonical_bytes_without_nonce();
        let target = block.header.difficulty_target_or_bits;
        let mut bytes = Vec::with_capacity(prefix.len() + 8);
        bytes.extend_from_slice(&prefix);
        bytes.resize(prefix.len() + 8, 0);
        for nonce in 0u64.. {
            bytes[prefix.len()..].copy_from_slice(&nonce.to_le_bytes());
            if atho_core::consensus::pow::meets_target(&sha3_384(&bytes), &target) {
                block.header.nonce = nonce;
                return block;
            }
        }
        unreachable!("u64 nonce space exhausted");
    }

    fn build_coinbase_successor(state: &Chainstate) -> Block {
        let previous_timestamp = state
            .tip
            .as_ref()
            .map(|header| header.timestamp)
            .unwrap_or_else(|| genesis::genesis_state(state.network).block.header.timestamp);
        build_coinbase_successor_with_script(
            state,
            canonical_test_lock(state.height.saturating_add(1) as u8),
            previous_timestamp.saturating_add(1),
        )
    }

    fn canonical_test_lock(tag: u8) -> Vec<u8> {
        atho_core::address::falcon_locking_script(&[tag; ADDRESS_DIGEST_BYTES]).to_vec()
    }

    fn build_coinbase_successor_with_script(
        state: &Chainstate,
        locking_script: Vec<u8>,
        timestamp: u64,
    ) -> Block {
        let height = state.height.saturating_add(1);
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(state.network, height),
                locking_script,
            }],
            lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
            witness: vec![],
        };
        let transactions = vec![coinbase];
        solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: state.network,
                height,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp,
                difficulty_target_or_bits: state.next_difficulty_target_for_timestamp(timestamp),
                nonce: 0,
            },
            transactions,
        ))
    }

    #[test]
    fn legacy_undo_normalization_removes_same_block_round_trip_outputs() {
        let funding = UtxoEntry::new(
            Network::Regnet,
            [0x11; 48],
            0,
            500,
            canonical_test_lock(0x11),
            0,
            false,
        );
        let parent = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: funding.txid,
                output_index: funding.output_index,
                unlocking_script: funding.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 450,
                locking_script: canonical_test_lock(0x22),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let parent_output = UtxoEntry::new(
            Network::Regnet,
            parent.txid(),
            0,
            450,
            canonical_test_lock(0x22),
            1,
            false,
        );
        let child = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: parent_output.txid,
                output_index: parent_output.output_index,
                unlocking_script: parent_output.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 400,
                locking_script: canonical_test_lock(0x33),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let child_output = UtxoEntry::new(
            Network::Regnet,
            child.txid(),
            0,
            400,
            canonical_test_lock(0x33),
            1,
            false,
        );
        let transactions = vec![parent, child];
        let block = Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Regnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                nonce: 0,
            },
            transactions,
        );
        let legacy = BlockUndo {
            spent: vec![funding.clone(), parent_output.clone()],
            created: vec![parent_output, child_output.clone()],
        };

        let normalized = normalize_block_undo(&block, legacy);

        assert_eq!(normalized.spent, vec![funding]);
        assert_eq!(normalized.created, vec![child_output]);
    }

    #[test]
    fn reorg_review_acknowledgement_survives_chainstate_restart() {
        let root = temp_workspace("reorg-review-restart");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut state = Chainstate::load_or_new(Network::Mainnet);
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: 10,
            network: Network::Mainnet,
            depth: 2,
            fork_height: 0,
            old_tip: crate::reorg::ReorgTip {
                height: 2,
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            new_tip: crate::reorg::ReorgTip {
                height: 3,
                block_hash: [2; 48],
                chainwork: vec![2],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 0,
            transactions: Vec::new(),
            transaction_records_truncated: false,
            settlement_pause_until_height: Some(20),
            settlement_reviewed_at_unix: None,
        };
        state.record_reorg_event(event).expect("record reorg");

        let acknowledged = state
            .acknowledge_reorg_event(1, 15)
            .expect("persist acknowledgement")
            .expect("retained event");
        assert_eq!(acknowledged.settlement_reviewed_at_unix, Some(15));
        drop(state);

        let reloaded = Chainstate::load_or_new(Network::Mainnet);
        assert_eq!(
            reloaded
                .last_reorg_event()
                .and_then(|event| event.settlement_reviewed_at_unix),
            Some(15)
        );
    }

    #[test]
    fn reorg_history_eviction_preserves_an_unresolved_guard_and_the_newest_event() {
        let mut state = Chainstate::new(Network::Regnet);
        let event = |sequence: u64, settlement_pause_until_height: Option<u64>| ReorgEvent {
            sequence,
            observed_at_unix: sequence,
            network: Network::Regnet,
            depth: if settlement_pause_until_height.is_some() {
                2
            } else {
                1
            },
            fork_height: 0,
            old_tip: crate::reorg::ReorgTip {
                height: if settlement_pause_until_height.is_some() {
                    2
                } else {
                    1
                },
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            new_tip: crate::reorg::ReorgTip {
                height: 2,
                block_hash: [2; 48],
                chainwork: vec![2],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 0,
            transactions: Vec::new(),
            transaction_records_truncated: false,
            settlement_pause_until_height,
            settlement_reviewed_at_unix: None,
        };

        state
            .record_reorg_event(event(1, Some(20)))
            .expect("record guarded event");
        for sequence in 2..=MAX_REORG_HISTORY_EVENTS as u64 + 1 {
            state
                .record_reorg_event(event(sequence, None))
                .expect("record shallow event");
        }

        assert_eq!(state.reorg_events().len(), MAX_REORG_HISTORY_EVENTS);
        assert!(state.reorg_events().iter().any(|event| event.sequence == 1));
        assert!(!state.reorg_events().iter().any(|event| event.sequence == 2));
        assert_eq!(
            state.last_reorg_event().map(|event| event.sequence),
            Some(MAX_REORG_HISTORY_EVENTS as u64 + 1)
        );
        assert_eq!(
            state.active_settlement_pause().map(|event| event.sequence),
            Some(1)
        );
    }

    fn synthetic_coinbase_successor_with_script(
        state: &mut Chainstate,
        locking_script: Vec<u8>,
    ) -> Block {
        let previous_timestamp = state
            .tip
            .as_ref()
            .map(|header| header.timestamp)
            .unwrap_or_else(|| genesis::genesis_state(state.network).block.header.timestamp);
        let height = state.height.saturating_add(1);
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(state.network, height),
                locking_script,
            }],
            lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
            witness: vec![],
        };
        let transactions = vec![coinbase];
        Block::new(
            BlockHeader {
                version: 1,
                network_id: state.network,
                height,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: previous_timestamp.saturating_add(1),
                difficulty_target_or_bits: [0xff; 48],
                nonce: height,
            },
            transactions,
        )
    }

    fn push_synthetic_coinbase_successor_with_script(
        state: &mut Chainstate,
        locking_script: Vec<u8>,
    ) -> Block {
        let block = synthetic_coinbase_successor_with_script(state, locking_script);
        state.tip = Some(block.header.clone());
        state.tip_hash = block.header.block_hash();
        state.height = block.header.height;
        state
            .block_index_by_hash
            .insert(state.tip_hash, state.blocks.len());
        state.blocks.push(block.clone());
        block
    }

    fn fixture_utxo_key(txid: [u8; 48], output_index: u32) -> Vec<u8> {
        let mut key = Vec::with_capacity(52);
        key.extend_from_slice(&txid);
        key.extend_from_slice(&output_index.to_be_bytes());
        key
    }

    fn inject_snapshot_fixture(
        network: Network,
        snapshot: &ChainstateSnapshot,
        utxos: &[UtxoEntry],
    ) {
        let database = Database::open(network).expect("database");
        let db_path = crate::path::database_dir(network);
        drop(database);

        let mut builder = Environment::new();
        builder
            .set_max_readers(128)
            .set_max_dbs(13)
            .set_map_size(1 << 30);
        let env = builder.open(&db_path).expect("open env");
        let meta = env.open_db(Some("meta")).expect("meta db");
        let utxo_db = env.open_db(Some("utxos")).expect("utxos db");
        let mut txn = env.begin_rw_txn().expect("rw txn");
        let snapshot_bytes = bincode::serialize(snapshot).expect("serialize snapshot");
        txn.put(meta, b"chainstate", &snapshot_bytes, WriteFlags::empty())
            .expect("put snapshot");
        txn.del(meta, b"utxo_integrity_v1", None)
            .expect("simulate pre-integrity fixture");
        for utxo in utxos {
            let key = fixture_utxo_key(utxo.txid, utxo.output_index);
            let value = bincode::serialize(utxo).expect("serialize utxo");
            txn.put(utxo_db, &key.as_slice(), &value, WriteFlags::empty())
                .expect("put utxo");
        }
        txn.commit().expect("commit fixture");
    }

    fn mutate_storage_metadata(
        network: Network,
        mutate: impl FnOnce(&mut crate::db::StorageMetadata),
    ) {
        let database = Database::open(network).expect("database");
        let db_path = crate::path::database_dir(network);
        let mut metadata = database
            .load_storage_metadata()
            .expect("load metadata")
            .expect("metadata present");
        drop(database);

        mutate(&mut metadata);

        let mut builder = Environment::new();
        builder
            .set_max_readers(128)
            .set_max_dbs(13)
            .set_map_size(1 << 30);
        let env = builder.open(&db_path).expect("open env");
        let meta = env.open_db(Some("meta")).expect("meta db");
        let mut txn = env.begin_rw_txn().expect("rw txn");
        let value = bincode::serialize(&metadata).expect("serialize metadata");
        txn.put(meta, b"storage_metadata", &value, WriteFlags::empty())
            .expect("put metadata");
        txn.commit().expect("commit metadata");
    }

    fn mutate_first_persisted_utxo(network: Network, mutate: impl FnOnce(&mut UtxoEntry)) {
        let db_path = crate::path::database_dir(network);
        let mut builder = Environment::new();
        builder
            .set_max_readers(128)
            .set_max_dbs(13)
            .set_map_size(1 << 30);
        let env = builder.open(&db_path).expect("open env");
        let utxo_db = env.open_db(Some("utxos")).expect("utxos db");
        let read_txn = env.begin_ro_txn().expect("ro txn");
        let mut cursor = read_txn.open_ro_cursor(utxo_db).expect("utxo cursor");
        let (_, raw_value) = cursor.iter().next().expect("persisted utxo");
        let mut target: UtxoEntry = bincode::deserialize(raw_value).expect("deserialize utxo");
        drop(cursor);
        drop(read_txn);

        mutate(&mut target);

        let mut txn = env.begin_rw_txn().expect("rw txn");
        let key = fixture_utxo_key(target.txid, target.output_index);
        let value = bincode::serialize(&target).expect("serialize utxo");
        txn.put(utxo_db, &key.as_slice(), &value, WriteFlags::empty())
            .expect("put utxo");
        txn.commit().expect("commit utxo mutation");
    }

    fn remove_persisted_utxo_integrity(network: Network) {
        let db_path = crate::path::database_dir(network);
        let mut builder = Environment::new();
        builder
            .set_max_readers(128)
            .set_max_dbs(13)
            .set_map_size(1 << 30);
        let env = builder.open(&db_path).expect("open env");
        let meta = env.open_db(Some("meta")).expect("meta db");
        let mut txn = env.begin_rw_txn().expect("rw txn");
        txn.del(meta, b"utxo_integrity_v1", None)
            .expect("remove integrity record");
        txn.commit().expect("commit old-format fixture");
    }

    #[test]
    fn fresh_chainstate_tracks_genesis_tip_and_height() {
        let state = Chainstate::new(Network::Mainnet);
        assert_eq!(state.height, 0);
        assert!(state.tip.is_some());
        assert_ne!(state.tip_hash, [0; 48]);
        assert_eq!(state.blocks().len(), 1);
    }

    #[test]
    fn canonical_suffix_work_matches_body_sum_across_tip_changes() {
        fn check(state: &Chainstate) {
            for height in 0..=state.height {
                let expected = pow::accumulated_chain_work(&state.blocks()[height as usize + 1..]);
                assert_eq!(state.canonical_suffix_work(height).unwrap(), Some(expected));
            }
            assert!(state
                .canonical_suffix_work(state.height + 1)
                .unwrap()
                .is_none());
        }
        let mut state = Chainstate::new(Network::Regnet);
        check(&state);
        for _ in 0..6 {
            let block = build_coinbase_successor(&state);
            state.connect_block(&block).expect("connect");
            check(&state);
        }
        state.disconnect_last_block().expect("disconnect");
        check(&state);
        let timestamp = state.tip.as_ref().expect("tip").timestamp + 1;
        let replacement =
            build_coinbase_successor_with_script(&state, canonical_test_lock(17), timestamp);
        state.connect_block(&replacement).expect("replace tip");
        check(&state);
    }

    #[test]
    fn chainstate_connects_and_disconnects_blocks() {
        let mut state = Chainstate::new(Network::Mainnet);
        assert_eq!(
            BigUint::from_bytes_be(&state.chainwork_bytes()),
            pow::accumulated_chain_work(state.blocks())
        );
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: canonical_test_lock(9),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let block = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis::genesis_state(Network::Mainnet)
                    .block
                    .header
                    .timestamp
                    .saturating_add(1),
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            transactions,
        ));

        state.connect_block(&block).unwrap();
        assert_eq!(state.height, 1);
        assert_eq!(state.utxo_count(), 2);
        assert_eq!(state.blocks().len(), 2);
        assert_eq!(
            BigUint::from_bytes_be(&state.chainwork_bytes()),
            pow::accumulated_chain_work(state.blocks())
        );

        state.disconnect_last_block().unwrap();
        assert_eq!(state.height, 0);
        assert_eq!(state.utxo_count(), 1);
        assert_eq!(state.blocks().len(), 1);
        assert_eq!(
            BigUint::from_bytes_be(&state.chainwork_bytes()),
            pow::accumulated_chain_work(state.blocks())
        );
    }

    #[test]
    fn connected_block_fee_metadata_is_derived_from_validated_accounting() {
        let mut state = Chainstate::new(Network::Regnet);
        let mut block = build_coinbase_successor(&state);
        block.fees_total_atoms = u64::MAX;
        block.fees_miner_atoms = u64::MAX;

        state.connect_block(&block).expect("connect valid block");

        let connected = state.blocks().last().expect("connected block");
        assert_eq!(connected.header.block_hash(), block.header.block_hash());
        assert_eq!(connected.fees_total_atoms, 0);
        assert_eq!(connected.fees_miner_atoms, 0);
    }

    #[test]
    fn reset_testnet_chainstate_accepts_wall_time_gap_from_block_one() {
        let mut state = Chainstate::new(Network::Testnet);
        let resumed_timestamp = state
            .blocks()
            .last()
            .expect("testnet genesis")
            .header
            .timestamp
            .saturating_add(86_400);
        let block = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(0x70),
            resumed_timestamp,
        );

        state
            .connect_block(&block)
            .expect("reset testnet resumes at wall time from block one");
        assert_eq!(state.height, 1);
    }

    #[test]
    fn invalid_block_is_rejected_without_mutating_chainstate() {
        let mut state = Chainstate::new(Network::Mainnet);
        let before_height = state.height;
        let before_tip_hash = state.tip_hash;
        let before_utxo_count = state.utxo_count();

        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: canonical_test_lock(9),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let block = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [1; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis::genesis_state(Network::Mainnet)
                    .block
                    .header
                    .timestamp
                    .saturating_add(1),
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            transactions,
        ));

        let err = state.connect_block(&block).unwrap_err();
        assert!(matches!(
            err,
            StorageError::Validation(validation::ValidationError::BlockParentHashMismatch)
        ));
        assert_eq!(state.height, before_height);
        assert_eq!(state.tip_hash, before_tip_hash);
        assert_eq!(state.utxo_count(), before_utxo_count);
        assert_eq!(state.blocks().len(), 1);
    }

    #[test]
    fn replayed_coinbase_txid_is_rejected_without_mutating_chainstate() {
        let mut state = Chainstate::new(Network::Regnet);
        let first = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(0x44),
            genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp
                .saturating_add(1),
        );
        state.connect_block(&first).expect("connect first block");

        let before_height = state.height;
        let before_tip_hash = state.tip_hash;
        let before_utxos = state.utxo_entries().cloned().collect::<Vec<_>>();
        let replayed_txid = first.transactions[0].txid();
        let mut replay = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(0x44),
            first.header.timestamp.saturating_add(1),
        );
        replay.transactions[0] = first.transactions[0].clone();
        assert_eq!(replay.transactions[0].txid(), replayed_txid);
        replay.header.merkle_root = merkle_root(&replay.transactions);
        replay.header.witness_root = witness_root(&replay.transactions);
        replay = solve_block(replay);

        assert!(matches!(
            state.connect_block(&replay),
            Err(StorageError::Validation(
                validation::ValidationError::InvalidCoinbase
            ))
        ));
        assert_eq!(state.height, before_height);
        assert_eq!(state.tip_hash, before_tip_hash);
        assert_eq!(
            state.utxo_entries().cloned().collect::<Vec<_>>(),
            before_utxos
        );
    }

    #[test]
    fn commit_fault_injection_rolls_back_chainstate_mutation() {
        let root = temp_workspace("fault-injection");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        for point in [
            CommitFaultPoint::AfterArchiveWrite,
            CommitFaultPoint::AfterSnapshotWrite,
            CommitFaultPoint::AfterStateWrite,
            CommitFaultPoint::BeforeCommit,
        ] {
            let mut state = Chainstate::try_load_or_new(Network::Mainnet).expect("state");
            let before_height = state.height;
            let before_tip_hash = state.tip_hash;
            let before_utxo_count = state.utxo_count();

            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(1),
                    locking_script: canonical_test_lock(9),
                }],
                lock_time: 1,
                witness: vec![],
            };
            let transactions = vec![coinbase];
            let block = solve_block(Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height: 1,
                    previous_block_hash: state.tip_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: genesis::genesis_state(Network::Mainnet)
                        .block
                        .header
                        .timestamp
                        .saturating_add(1),
                    difficulty_target_or_bits:
                        atho_core::consensus::pow::initial_target_for_network(Network::Mainnet),
                    nonce: 0,
                },
                transactions,
            ));

            Database::inject_commit_fault_for_test(point, 1);
            let result = state.connect_block(&block);
            Database::clear_commit_fault_for_test();

            assert!(
                matches!(result, Err(StorageError::Io(_))),
                "fault point {point:?}"
            );
            assert_eq!(state.height, before_height, "fault point {point:?}");
            assert_eq!(state.tip_hash, before_tip_hash, "fault point {point:?}");
            assert_eq!(
                state.utxo_count(),
                before_utxo_count,
                "fault point {point:?}"
            );
            assert_eq!(state.blocks().len(), 1, "fault point {point:?}");
        }
    }

    #[test]
    fn reconnecting_archived_block_restores_canonical_record_flag() {
        let root = temp_workspace("reconnect-canonical-record");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
        let block = build_coinbase_successor(&state);
        let block_hash = block.header.block_hash();
        state.connect_block(&block).expect("initial connection");
        state
            .disconnect_last_block()
            .expect("disconnect archived block");
        let storage = state.storage.as_ref().expect("persisted storage");
        assert!(
            !storage
                .load_block_record(block_hash)
                .expect("record lookup")
                .expect("archived block")
                .main_chain
        );

        state
            .connect_block(&block)
            .expect("reconnect archived block");
        assert!(
            state
                .storage
                .as_ref()
                .expect("persisted storage")
                .load_block_record(block_hash)
                .expect("record lookup")
                .expect("archived block")
                .main_chain
        );
        state.mark_runtime_started().expect("mark dirty restart");
        drop(state);

        let reopened = Chainstate::try_load_or_new(Network::Testnet).expect("dirty restart");
        assert_eq!(reopened.height, 1);
        assert_eq!(reopened.tip_hash, block_hash);
    }

    #[test]
    fn historical_batch_reconnect_restores_canonical_record_flag() {
        let root = temp_workspace("batch-reconnect-canonical-record");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
        let block = build_coinbase_successor(&state);
        let block_hash = block.header.block_hash();
        state.connect_block(&block).expect("initial connection");
        state
            .disconnect_last_block()
            .expect("disconnect archived block");

        state
            .connect_historical_extension_batch(std::slice::from_ref(&block))
            .expect("batch reconnect archived block");
        assert!(
            state
                .storage
                .as_ref()
                .expect("persisted storage")
                .load_block_record(block_hash)
                .expect("record lookup")
                .expect("archived block")
                .main_chain
        );
        state.mark_runtime_started().expect("mark dirty restart");
        drop(state);

        let reopened = Chainstate::try_load_or_new(Network::Testnet).expect("dirty restart");
        assert_eq!(reopened.height, 1);
        assert_eq!(reopened.tip_hash, block_hash);
    }

    #[test]
    fn committed_block_remains_live_when_journal_cleanup_fails() {
        let root = temp_workspace("journal-cleanup-failure");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
        let block = build_coinbase_successor(&state);
        let block_hash = block.header.block_hash();
        Database::inject_commit_fault_for_test(CommitFaultPoint::JournalCleanup, 1);
        let result = state.connect_block(&block);
        Database::clear_commit_fault_for_test();
        result.expect("LMDB commit must remain successful");

        assert_eq!(state.height, 1);
        assert_eq!(state.tip_hash, block_hash);
        assert!(crate::path::storage_commit_journal_path(Network::Testnet).exists());
        state.mark_runtime_started().expect("mark dirty restart");
        drop(state);

        let reopened = Chainstate::try_load_or_new(Network::Testnet).expect("dirty restart");
        assert_eq!(reopened.height, 1);
        assert_eq!(reopened.tip_hash, block_hash);
        assert!(!crate::path::storage_commit_journal_path(Network::Testnet).exists());
    }

    #[test]
    fn failed_chain_replacement_preserves_old_archive_across_restart() {
        let root = temp_workspace("replacement-crash-window");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let network = Network::Regnet;

        let mut state = Chainstate::try_load_or_new(network).expect("state");
        let old_block = build_coinbase_successor(&state);
        state
            .connect_block(&old_block)
            .expect("old canonical block");
        let old_hash = old_block.header.block_hash();
        let old_record = state
            .storage
            .as_ref()
            .expect("storage")
            .load_block_record(old_hash)
            .expect("old record lookup")
            .expect("old record");
        let old_path = state
            .storage
            .as_ref()
            .expect("storage")
            .block_storage_path()
            .join(format!("blk{:05}.dat", old_record.file_number));

        let mut donor = Chainstate::new(network);
        for tag in [0x51, 0x52] {
            let block = build_coinbase_successor_with_script(
                &donor,
                canonical_test_lock(tag),
                donor.tip.as_ref().expect("donor tip").timestamp + 1,
            );
            donor.connect_block(&block).expect("donor block");
        }
        let bundle = donor.export_snapshot_bundle().expect("donor bundle");

        Database::inject_commit_fault_for_test(CommitFaultPoint::BeforeCommit, 1);
        let result = state.import_snapshot_bundle(bundle.clone());
        Database::clear_commit_fault_for_test();
        assert!(matches!(result, Err(StorageError::Io(_))));
        assert_eq!(state.tip_hash, old_hash);
        assert!(old_path.exists(), "old archive must survive failed cutover");
        assert!(state
            .storage
            .as_ref()
            .expect("storage")
            .load_block(old_hash)
            .expect("load old block")
            .is_some());
        drop(state);

        let mut reopened = Chainstate::try_load_or_new(network).expect("reopen old state");
        assert_eq!(reopened.tip_hash, old_hash);
        assert!(old_path.exists());
        reopened
            .import_snapshot_bundle(bundle.clone())
            .expect("commit replacement");
        assert_eq!(reopened.tip_hash, bundle.snapshot.tip_hash);
        assert!(
            !old_path.exists(),
            "old archive is removed only after cutover"
        );
        drop(reopened);

        let restarted = Chainstate::try_load_or_new(network).expect("reopen replacement");
        assert_eq!(restarted.tip_hash, bundle.snapshot.tip_hash);
    }

    #[test]
    fn chainstate_prunes_old_history_after_retention_window() {
        let mut state = Chainstate::new(Network::Mainnet);
        state.blocks = vec![
            state.blocks[0].clone(),
            state.blocks[0].clone(),
            state.blocks[0].clone(),
        ];
        state.undo_stack = vec![
            ChainUndo {
                previous_tip: None,
                previous_tip_hash: [0; 48],
                previous_adaptive_block_limit: AdaptiveBlockLimitState::default(),
                block_undo: BlockUndo::empty(),
            },
            ChainUndo {
                previous_tip: None,
                previous_tip_hash: [0; 48],
                previous_adaptive_block_limit: AdaptiveBlockLimitState::default(),
                block_undo: BlockUndo::empty(),
            },
        ];
        state.prune_history_to_retain(2);
        assert_eq!(state.blocks.len(), 2);
        assert_eq!(state.undo_stack.len(), 1);
    }

    #[test]
    fn pruning_history_keeps_the_undo_record_of_a_block_connected_during_a_reorg() {
        // FABLE-073: a reorg window holds 35 context blocks with no undo
        // records, then one undo record per newly connected branch block.
        let mut state = Chainstate::new(Network::Regnet);
        let template = state.blocks[0].clone();
        state.blocks = (0..RECENT_BLOCK_RELOAD_LIMIT + 1)
            .map(|height| {
                let mut block = template.clone();
                block.header.height = height as u64;
                block
            })
            .collect();
        state.undo_stack = vec![ChainUndo {
            previous_tip: None,
            previous_tip_hash: [7; 48],
            previous_adaptive_block_limit: AdaptiveBlockLimitState::default(),
            block_undo: BlockUndo::empty(),
        }];

        state.prune_history_to_retain(RECENT_BLOCK_RELOAD_LIMIT);

        assert_eq!(state.blocks.len(), RECENT_BLOCK_RELOAD_LIMIT);
        assert_eq!(
            state.undo_stack.len(),
            1,
            "the block that was just connected must still be undoable"
        );
        assert_eq!(state.undo_stack[0].previous_tip_hash, [7; 48]);
    }

    #[test]
    fn failed_persisted_reorg_after_history_pruning_rolls_back_without_replay() {
        let root = temp_workspace("deep-context-reorg-rollback");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let network = Network::Regnet;
        let mut state = Chainstate::try_load_or_new(network).expect("persisted state");
        let mut fork = Chainstate::new(network);
        let start = state.tip.as_ref().unwrap().timestamp;
        let fork_height = RECENT_BLOCK_RELOAD_LIMIT as u64 + 5;
        for height in 1..=fork_height {
            let block = build_coinbase_successor_with_script(
                &state,
                canonical_test_lock(height as u8),
                start + height * 35,
            );
            state.connect_block(&block).expect("canonical prefix");
            fork.connect_block(&block).expect("fork prefix");
        }
        for tag in [0xe0, 0xe1] {
            let block = build_coinbase_successor_with_script(
                &state,
                canonical_test_lock(tag),
                start + (state.height + 1) * 35,
            );
            state.connect_block(&block).expect("canonical suffix");
        }
        let before_tip = state.tip_hash;
        let before_height = state.height;
        let before_utxos: Vec<_> = state.utxo_entries().cloned().collect();
        let before_limit = state.adaptive_block_limit_state();
        let before_hashes: Vec<_> = (0..=state.height)
            .map(|height| {
                state
                    .block_by_height(height)
                    .unwrap()
                    .unwrap()
                    .header
                    .block_hash()
            })
            .collect();
        let suffix = state
            .canonical_branch_after(fork_height)
            .expect("old suffix");
        state
            .prepare_incremental_reorg_window(fork_height, &suffix)
            .expect("reorg context");
        assert!(state.blocks.len() > RECENT_BLOCK_RELOAD_LIMIT);
        let mut journal = IncrementalBranchSwitchJournal::new(fork_height, &suffix);
        for _ in &suffix {
            state.disconnect_last_block().expect("disconnect original");
            journal.note_disconnect();
        }
        for tag in [0xf0, 0xf1] {
            let block = build_coinbase_successor_with_script(
                &fork,
                canonical_test_lock(tag),
                start + (fork.height + 1) * 35,
            );
            fork.connect_block(&block).expect("fork suffix");
            state.connect_block(&block).expect("replacement suffix");
            journal.note_connect();
        }
        assert_eq!(
            state.undo_stack.len(),
            2,
            "new branch undo must survive pruning"
        );
        let mut invalid = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(0xf2),
            start + (state.height + 1) * 35,
        );
        invalid.transactions[0].outputs[0].value_atoms += 1;
        invalid.header.merkle_root = merkle_root(&invalid.transactions);
        invalid.header.witness_root = witness_root(&invalid.transactions);
        let invalid = solve_block(invalid);
        assert!(matches!(
            state.connect_block(&invalid),
            Err(StorageError::Validation(
                ValidationError::CoinbaseRewardMismatch
            ))
        ));
        // Exercise the journaled rollback itself: a full-replay fallback cannot
        // hide a missing replacement-branch undo record in this regression.
        state
            .rollback_incremental_branch_switch(journal)
            .expect("rollback without replay");
        assert_eq!(state.height, before_height);
        assert_eq!(state.tip_hash, before_tip);
        assert_eq!(
            state.utxo_entries().cloned().collect::<Vec<_>>(),
            before_utxos
        );
        assert_eq!(state.adaptive_block_limit_state(), before_limit);
        for (height, expected) in before_hashes.iter().enumerate() {
            assert_eq!(
                state
                    .block_by_height(height as u64)
                    .unwrap()
                    .unwrap()
                    .header
                    .block_hash(),
                *expected
            );
        }
        drop(state);
        let reopened = Chainstate::try_load_or_new(network).expect("restart after rollback");
        assert_eq!(reopened.height, before_height);
        assert_eq!(reopened.tip_hash, before_tip);
        assert_eq!(
            reopened.utxo_entries().cloned().collect::<Vec<_>>(),
            before_utxos
        );
        assert_eq!(reopened.adaptive_block_limit_state(), before_limit);
    }

    #[test]
    fn in_memory_chainstate_keeps_complete_body_history_without_an_archive() {
        let mut state = Chainstate::new(Network::Regnet);
        let template = state.blocks[0].clone();
        state.blocks = (0..RECENT_BLOCK_RELOAD_LIMIT + 5)
            .map(|height| {
                let mut block = template.clone();
                block.header.height = height as u64;
                block
            })
            .collect();
        state.height = state.blocks.len().saturating_sub(1) as u64;

        state.prune_history();

        assert_eq!(state.blocks.len(), RECENT_BLOCK_RELOAD_LIMIT + 5);
        assert_eq!(
            state
                .export_snapshot_bundle()
                .expect("snapshot")
                .blocks
                .len(),
            RECENT_BLOCK_RELOAD_LIMIT + 5
        );
    }

    #[test]
    fn snapshot_bundle_uses_canonical_storage_after_pruning_memory_tail() {
        let root = temp_workspace("snapshot-export");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut state = Chainstate::try_load_or_new(Network::Regnet).expect("state");

        for height in 1..=4u64 {
            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, height),
                    locking_script: canonical_test_lock(height as u8),
                }],
                lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
                witness: vec![],
            };
            let transactions = vec![coinbase];
            let block = solve_block(Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Regnet,
                    height,
                    previous_block_hash: state.tip_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: genesis::genesis_state(Network::Regnet)
                        .block
                        .header
                        .timestamp
                        .saturating_add(height),
                    difficulty_target_or_bits: state.next_difficulty_target(),
                    nonce: 0,
                },
                transactions,
            ));
            state.connect_block(&block).expect("connect block");
        }

        state.prune_history_to_retain(2);
        assert_eq!(state.blocks().len(), 2);

        let bundle = state.export_snapshot_bundle().expect("export bundle");
        assert_eq!(bundle.snapshot.height, 4);
        assert_eq!(bundle.blocks.len(), 5);
        assert_eq!(bundle.blocks.first().expect("genesis").header.height, 0);
        assert_eq!(bundle.blocks.last().expect("tip").header.height, 4);
    }

    #[test]
    fn snapshot_bundle_import_rejects_utxo_mismatch() {
        let donor_root = temp_workspace("snapshot-import-utxo-mismatch-donor");
        fs::create_dir_all(&donor_root).expect("donor root");
        let donor_bundle = {
            let _guard = CurrentDirGuard::switch_to(&donor_root);
            let mut donor = Chainstate::try_load_or_new(Network::Regnet).expect("donor");
            for height in 1..=2u64 {
                let coinbase = Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms_for_network(
                            Network::Regnet,
                            height,
                        ),
                        locking_script: canonical_test_lock(height as u8),
                    }],
                    lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
                    witness: vec![],
                };
                let transactions = vec![coinbase];
                let block = solve_block(Block::new(
                    BlockHeader {
                        version: 1,
                        network_id: Network::Regnet,
                        height,
                        previous_block_hash: donor.tip_hash,
                        merkle_root: merkle_root(&transactions),
                        witness_root: witness_root(&transactions),
                        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                        timestamp: genesis::genesis_state(Network::Regnet)
                            .block
                            .header
                            .timestamp
                            .saturating_add(height),
                        difficulty_target_or_bits: donor.next_difficulty_target(),
                        nonce: 0,
                    },
                    transactions,
                ));
                donor.connect_block(&block).expect("connect donor block");
            }
            donor.export_snapshot_bundle().expect("export donor bundle")
        };

        let receiver_root = temp_workspace("snapshot-import-utxo-mismatch-receiver");
        fs::create_dir_all(&receiver_root).expect("receiver root");
        let _guard = CurrentDirGuard::switch_to(&receiver_root);
        let mut receiver = Chainstate::try_load_or_new(Network::Regnet).expect("receiver");
        let mut corrupted = donor_bundle.clone();
        corrupted.utxos[0].value_atoms = corrupted.utxos[0].value_atoms.saturating_add(1);

        let err = receiver.import_snapshot_bundle(corrupted).unwrap_err();
        assert!(matches!(err, StorageError::CorruptData));
    }

    #[test]
    fn snapshot_commitment_is_order_independent_and_binds_values() {
        let state = Chainstate::new(Network::Regnet);
        let bundle = state.export_snapshot_bundle().expect("snapshot bundle");
        let mut reversed = bundle.utxos.clone();
        reversed.reverse();
        assert_eq!(
            snapshot_utxo_commitment(Network::Regnet, &bundle.snapshot, &reversed)
                .expect("reordered commitment"),
            bundle.utxo_commitment
        );

        if let Some(first) = reversed.first_mut() {
            first.value_atoms = first.value_atoms.saturating_add(1);
            assert_ne!(
                snapshot_utxo_commitment(Network::Regnet, &bundle.snapshot, &reversed)
                    .expect("changed commitment"),
                bundle.utxo_commitment
            );
        }
        assert!(!snapshot_matches_audited_commitment(
            Network::Regnet,
            &bundle
        ));
    }

    #[test]
    fn historical_extension_batch_persists_every_block_and_undo_atomically() {
        let donor = &mut Chainstate::new(Network::Regnet);
        let mut branch = Vec::new();
        for _ in 0..3 {
            let block = build_coinbase_successor(donor);
            donor.connect_block(&block).expect("connect donor block");
            branch.push(block);
        }

        let root = temp_workspace("historical-extension-batch");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut receiver = Chainstate::try_load_or_new(Network::Regnet).expect("receiver");
        receiver
            .connect_historical_extension_batch(&branch)
            .expect("batch extension");
        assert_eq!(receiver.height, 3);

        let database = receiver.storage.as_ref().expect("persistent storage");
        for block in &branch {
            let hash = block.header.block_hash();
            assert!(database.load_block(hash).expect("load block").is_some());
            assert!(database.load_block_undo(hash).expect("load undo").is_some());
        }
        drop(receiver);
        let reopened = Chainstate::try_load_or_new(Network::Regnet).expect("reopen");
        assert_eq!(reopened.height, 3);
        assert_eq!(
            reopened.tip_hash,
            branch.last().unwrap().header.block_hash()
        );
    }

    #[test]
    fn snapshot_import_persists_prunable_exact_boundary_reorg_state() {
        let mut donor = Chainstate::new(Network::Prunetest);
        let mut canonical = Vec::new();
        for tag in [0x31, 0x32, 0x33] {
            let block = build_coinbase_successor_with_script(
                &donor,
                canonical_test_lock(tag),
                donor.tip.as_ref().expect("donor tip").timestamp + 1,
            );
            donor.connect_block(&block).expect("connect donor block");
            canonical.push(block);
        }
        let bundle = donor.export_snapshot_bundle().expect("snapshot bundle");

        let root = temp_workspace("snapshot-import-pruned-reorg");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let _rotation_guard = RotationOverrideGuard::set(1);

        let mut receiver = Chainstate::try_load_or_new(Network::Prunetest).expect("receiver");
        receiver
            .import_snapshot_bundle(bundle)
            .expect("import snapshot");
        let storage = receiver.storage.as_ref().expect("receiver storage");
        assert!(storage
            .load_block(canonical[0].header.block_hash())
            .expect("pruned storage body lookup")
            .is_none());
        for block in &canonical[1..] {
            assert!(storage
                .load_block_undo(block.header.block_hash())
                .expect("undo lookup")
                .is_some());
        }
        drop(receiver);

        let mut reloaded = Chainstate::try_load_or_new(Network::Prunetest).expect("reload");
        assert!(reloaded
            .block_by_height(1)
            .expect("pruned body after restart")
            .is_none());
        let mut fork_state = Chainstate::new(Network::Prunetest);
        fork_state
            .connect_block(&canonical[0])
            .expect("canonical fork point");
        let mut fork = Vec::new();
        for tag in [0x42, 0x43, 0x44] {
            let block = build_coinbase_successor_with_script(
                &fork_state,
                canonical_test_lock(tag),
                fork_state.tip.as_ref().expect("fork tip").timestamp + 10,
            );
            fork_state.connect_block(&block).expect("connect fork");
            fork.push(block);
        }

        let selected = reloaded
            .select_branch(&fork)
            .expect("exact-boundary reorg after snapshot restart");
        assert_eq!(selected.outcome, ChainSelectionOutcome::Reorged);
        assert_eq!(reloaded.height, 4);
        assert_eq!(reloaded.tip_hash, fork[2].header.block_hash());
    }

    #[test]
    fn legacy_snapshot_files_are_rejected_as_legacy_layout() {
        let root = temp_workspace("files");
        fs::create_dir_all(root.join("dev/chain")).expect("chain dir");
        let _guard = CurrentDirGuard::switch_to(&root);

        fs::write(
            root.join("dev/chain/chainstate-atho-mainnet.tsv"),
            "height\ttip_hash\n42\tnot-hex\n",
        )
        .expect("state");
        fs::write(
            root.join("dev/chain/utxos-atho-mainnet.tsv"),
            "txid\toutput_index\tvalue_atoms\tlocking_script_hex\tcreated_height\tis_coinbase\n0101\t0\t100\t01\t1\t0\n",
        )
        .expect("utxos");

        let err = Chainstate::try_load_or_new(Network::Mainnet).unwrap_err();
        assert!(matches!(err, StorageError::LegacyStorageLayout));
    }

    #[test]
    fn incomplete_history_is_quarantined_and_rebuilt_for_testnet() {
        let root = temp_workspace("recover");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut adaptive = atho_core::consensus::block_size::initial_limit_state();
        adaptive.work_epoch.next_height = 2;
        adaptive.work_epoch.blocks_in_epoch = 2;
        inject_snapshot_fixture(
            Network::Testnet,
            &ChainstateSnapshot {
                height: 1,
                tip_hash: [9; 48],
                tip_header: None,
                adaptive_block_limit: adaptive,
            },
            &[],
        );

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.blocks().len(), 1);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Testnet));

        let mut entries = fs::read_dir(crate::path::storage_recovery_root(Network::Testnet))
            .expect("backup dir")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        let report = entries
            .pop()
            .expect("backup entry")
            .path()
            .join("RECOVERY.txt");
        let report_text = fs::read_to_string(report).expect("report");
        assert!(report_text.contains("error=persisted block history is incomplete"));

        let reloaded = Database::open(Network::Testnet).expect("database reloaded");
        let snapshot = reloaded
            .load_chainstate_snapshot()
            .expect("load snapshot")
            .expect("snapshot present");
        assert_eq!(snapshot.height, 0);
        assert_eq!(snapshot.tip_hash, genesis::genesis_hash(Network::Testnet));
        let notice =
            fs::read_to_string(crate::path::storage_recovery_notice_path(Network::Testnet))
                .expect("refresh notice");
        assert!(notice.contains("atho-testnet storage was quarantined and rebuilt"));
    }

    #[test]
    fn truncated_raw_block_archive_rebuilds_from_index_on_testnet_startup() {
        let root = temp_workspace("truncated-raw-archive");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
        let block = build_coinbase_successor(&state);
        let tip_hash = block.header.block_hash();
        state.connect_block(&block).expect("connect block");
        drop(state);

        let store = BlockFileStore::open(Network::Testnet).expect("store");
        let raw_file = store.file_path(0);
        let original_len = fs::metadata(&raw_file).expect("raw metadata").len();
        fs::OpenOptions::new()
            .write(true)
            .open(&raw_file)
            .expect("open raw file")
            .set_len(original_len.saturating_sub(1))
            .expect("truncate raw file");

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 1);
        assert_eq!(recovered.tip_hash, tip_hash);
        assert_eq!(recovered.blocks().len(), 2);
        assert!(!crate::path::storage_recovery_root(Network::Testnet).exists());
    }

    /// FABLE-065: when the block file loses records the index already points
    /// at, startup writes them back, so the next block connects first time
    /// and the file is byte-identical to the undamaged one.
    #[test]
    fn truncated_block_file_tail_is_restored_and_next_block_connects_first_time() {
        for lost_bytes in [1u64, 30, 500] {
            let root = temp_workspace(&format!("restore-truncated-tail-{lost_bytes}"));
            fs::create_dir_all(&root).expect("root");
            let _guard = CurrentDirGuard::switch_to(&root);
            let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
            for _ in 0..3 {
                let block = build_coinbase_successor(&state);
                state.connect_block(&block).expect("connect block");
            }
            let tip_hash = state.tip_hash;
            drop(state);

            let store = BlockFileStore::open(Network::Testnet).expect("store");
            let raw_file = store.file_path(0);
            drop(store);
            let original = fs::read(&raw_file).expect("read raw file");
            // 1 and 30 bytes cut into the last record; 500 also removes the
            // one before it.
            fs::OpenOptions::new()
                .write(true)
                .open(&raw_file)
                .expect("open raw file")
                .set_len(original.len() as u64 - lost_bytes)
                .expect("truncate raw file");

            let mut recovered =
                Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
            assert_eq!(recovered.height, 3);
            assert_eq!(recovered.tip_hash, tip_hash);
            assert_eq!(
                fs::read(&raw_file).expect("read restored file"),
                original,
                "lost {lost_bytes} bytes: the archive must be restored byte for byte"
            );

            let next = build_coinbase_successor(&recovered);
            recovered
                .connect_block(&next)
                .expect("the first connect after the restart must succeed");
            assert_eq!(recovered.height, 4);
        }
    }

    #[test]
    fn dirty_restart_detects_persisted_utxo_corruption_and_quarantines_state() {
        let root = temp_workspace("dirty-utxo-corruption");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Testnet).expect("state");
        let block = build_coinbase_successor(&state);
        state.connect_block(&block).expect("connect block");
        state.mark_runtime_started().expect("mark runtime started");
        drop(state);

        mutate_first_persisted_utxo(Network::Testnet, |entry| {
            entry.value_atoms = entry.value_atoms.saturating_add(1);
        });

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Testnet));

        let mut backups = fs::read_dir(crate::path::storage_recovery_root(Network::Testnet))
            .expect("backup root")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 1);
        let report = backups.pop().expect("backup").path().join("RECOVERY.txt");
        let report_text = fs::read_to_string(report).expect("report");
        assert!(report_text.contains("error=corrupt storage data"));
    }

    #[test]
    fn clean_pruned_restart_rejects_altered_utxo_values() {
        let root = temp_workspace("clean-pruned-utxo-corruption");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let _rotation_guard = RotationOverrideGuard::set(1);
        let network = Network::Prunetest;

        let mut state = Chainstate::try_load_or_new(network).expect("state");
        for _ in 0..4 {
            let block = build_coinbase_successor(&state);
            state.connect_block(&block).expect("connect block");
        }
        assert!(state.has_pruned_history().expect("pruned history"));
        state.mark_clean_shutdown().expect("clean shutdown");
        drop(state);

        mutate_first_persisted_utxo(network, |entry| {
            entry.value_atoms = entry.value_atoms.saturating_add(1);
        });
        assert!(matches!(
            Database::open(network),
            Err(StorageError::CorruptData)
        ));

        let recovered = Chainstate::try_load_or_recover(network).expect("quarantine and resync");
        assert_eq!(recovered.height, 0);
        assert!(crate::path::storage_recovery_root(network).exists());
    }

    #[test]
    fn old_archival_database_replays_before_integrity_migration() {
        let root = temp_workspace("archival-integrity-migration");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let network = Network::Regnet;
        let state = Chainstate::try_load_or_new(network).expect("create archival database");
        let tip_hash = state.tip_hash;
        drop(state);

        remove_persisted_utxo_integrity(network);
        let migrated = Chainstate::try_load_or_new(network).expect("replay and migrate");
        assert_eq!(migrated.tip_hash, tip_hash);
        drop(migrated);
        Database::open(network).expect("committed integrity record survives restart");
    }

    #[test]
    fn old_pruned_database_is_classified_and_resynced_without_moving_wallets() {
        let root = temp_workspace("legacy-pruned-integrity-migration");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let _rotation_guard = RotationOverrideGuard::set(1);
        let network = Network::Prunetest;

        let wallet_file = crate::path::wallet_root().join("keep-me.wallet");
        fs::create_dir_all(wallet_file.parent().expect("wallet parent")).expect("wallet dir");
        fs::write(&wallet_file, b"wallet marker").expect("wallet marker");

        let mut state = Chainstate::try_load_or_new(network).expect("state");
        for _ in 0..4 {
            let block = build_coinbase_successor(&state);
            state.connect_block(&block).expect("connect block");
        }
        assert!(state.has_pruned_history().expect("pruned history"));
        drop(state);
        remove_persisted_utxo_integrity(network);

        assert!(matches!(
            Database::open(network),
            Err(StorageError::LegacyPrunedStateRequiresResync)
        ));
        let recovered = Chainstate::try_load_or_recover(network).expect("safe resync");
        assert_eq!(recovered.height, 0);
        assert_eq!(
            fs::read(&wallet_file).expect("wallet preserved"),
            b"wallet marker"
        );
        let notice = fs::read_to_string(crate::path::storage_recovery_notice_path(network))
            .expect("recovery notice");
        assert!(notice.contains("archival resync is required"));
        assert!(notice.contains("Wallet files were not moved"));
        let saved = fs::read_dir(crate::path::storage_recovery_root(network))
            .expect("quarantine root")
            .flatten()
            .next()
            .expect("quarantined state")
            .path();
        assert!(saved.join("db").join(network.id()).exists());
    }

    #[test]
    fn legacy_chain_logs_are_quarantined_during_testnet_recovery() {
        let root = temp_workspace("legacy-recover");
        fs::create_dir_all(root.join("dev/chain")).expect("chain dir");
        let _guard = CurrentDirGuard::switch_to(&root);

        fs::write(
            root.join("dev/chain/blocks.tsv"),
            "height\tblock_hash\n1\t090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909\n",
        )
        .expect("blocks");

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.blocks().len(), 1);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Testnet));
        assert!(!root.join("dev/chain/blocks.tsv").exists());

        let mut entries = fs::read_dir(crate::path::storage_recovery_root(Network::Testnet))
            .expect("backup dir")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        let quarantined = entries.pop().expect("entry").path();
        assert!(quarantined.join("chain/blocks.tsv").exists());
    }

    #[test]
    fn legacy_multi_environment_storage_is_quarantined_during_testnet_recovery() {
        let root = temp_workspace("legacy-db-recover");
        fs::create_dir_all(root.join("dev/db/testnet/meta")).expect("legacy meta dir");
        fs::create_dir_all(root.join("dev/db/testnet/blocks")).expect("legacy blocks dir");
        let _guard = CurrentDirGuard::switch_to(&root);

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.blocks().len(), 1);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Testnet));
        assert!(root.join("dev/db/testnet/data.mdb").exists());

        let mut entries = fs::read_dir(crate::path::storage_recovery_root(Network::Testnet))
            .expect("backup dir")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        let quarantined = entries.pop().expect("entry").path();
        assert!(quarantined.join("db/atho-testnet/meta").exists());
        let report_text =
            fs::read_to_string(quarantined.join("RECOVERY.txt")).expect("recovery report");
        assert!(report_text.contains("legacy multi-environment storage layout detected"));
    }

    #[test]
    fn testnet_storage_metadata_mismatch_self_heals_and_rebuilds() {
        let root = temp_workspace("testnet-metadata-heal");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let _ = Chainstate::try_load_or_new(Network::Testnet).expect("initial state");
        mutate_storage_metadata(Network::Testnet, |metadata| {
            metadata.genesis_block_id = [0x42; 48];
        });

        let recovered = Chainstate::try_load_or_recover(Network::Testnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Testnet));

        let mut backups = fs::read_dir(crate::path::storage_recovery_root(Network::Testnet))
            .expect("backup root")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 1);
        let report = backups.pop().expect("backup").path().join("RECOVERY.txt");
        let report_text = fs::read_to_string(report).expect("report");
        assert!(report_text.contains("error="));
        assert!(report_text.contains("prior_genesis_hash="));
    }

    #[test]
    fn mainnet_storage_metadata_mismatch_is_quarantined_and_rebuilt() {
        let root = temp_workspace("mainnet-metadata-heal");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let _ = Chainstate::try_load_or_new(Network::Mainnet).expect("initial state");
        mutate_storage_metadata(Network::Mainnet, |metadata| {
            metadata.genesis_block_id = [0x24; 48];
        });

        let recovered = Chainstate::try_load_or_recover(Network::Mainnet).expect("recovered");
        assert_eq!(recovered.height, 0);
        assert_eq!(recovered.tip_hash, genesis::genesis_hash(Network::Mainnet));

        let backups = fs::read_dir(crate::path::storage_recovery_root(Network::Mainnet))
            .expect("mainnet recovery root")
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 1);
        assert!(crate::path::storage_recovery_notice_path(Network::Mainnet).exists());
        assert!(crate::path::database_dir(Network::Mainnet).exists());
    }

    #[test]
    fn persisted_cross_network_utxos_fail_closed() {
        let root = temp_workspace("db");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        {
            let mut adaptive = atho_core::consensus::block_size::initial_limit_state();
            adaptive.work_epoch.next_height = 8;
            adaptive.work_epoch.blocks_in_epoch = 8;
            let snapshot = ChainstateSnapshot {
                height: 7,
                tip_hash: [3; 48],
                tip_header: None,
                adaptive_block_limit: adaptive,
            };
            let utxos = vec![
                UtxoEntry::new(Network::Mainnet, [11; 48], 0, 100, vec![1], 1, false),
                UtxoEntry::new(Network::Testnet, [12; 48], 1, 200, vec![2], 2, false),
            ];
            inject_snapshot_fixture(Network::Mainnet, &snapshot, &utxos);
        }

        let err = Chainstate::try_load_or_new(Network::Mainnet).unwrap_err();
        assert!(matches!(err, StorageError::CrossNetworkReplay));
    }

    #[test]
    fn reload_preserves_next_difficulty_target_from_recent_history() {
        let root = temp_workspace("pow");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::load_or_new(Network::Mainnet);
        let mut last_target = state.next_difficulty_target();
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        for height in 1u64..=4 {
            let previous_block_hash = state.tip_hash;
            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Mainnet, height),
                    locking_script: canonical_test_lock(height as u8),
                }],
                lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
                witness: vec![],
            };
            let transactions = vec![coinbase];
            let block = solve_block(Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: genesis_timestamp.saturating_add(height),
                    difficulty_target_or_bits: state.next_difficulty_target(),
                    nonce: 0,
                },
                transactions,
            ));
            state.connect_block(&block).expect("connect block");
            last_target = state.next_difficulty_target();
        }

        drop(state);
        let reloaded = Chainstate::load_or_new(Network::Mainnet);
        assert_eq!(reloaded.next_difficulty_target(), last_target);
        assert_eq!(reloaded.blocks().len(), 5);
    }

    #[test]
    fn fast_bootstrap_chain_retargets_before_full_window() {
        let mut state = Chainstate::new(Network::Mainnet);
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let initial_target =
            atho_core::consensus::pow::initial_target_for_network(Network::Mainnet);
        let mut next_target = initial_target;

        for height in 1u64..=3 {
            let previous_block_hash = state.tip_hash;
            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(height),
                    locking_script: canonical_test_lock(height as u8),
                }],
                lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
                witness: vec![],
            };
            let transactions = vec![coinbase];
            let block = solve_block(Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: genesis_timestamp.saturating_add(height),
                    difficulty_target_or_bits: next_target,
                    nonce: 0,
                },
                transactions,
            ));
            state.connect_block(&block).expect("connect block");
            next_target = state.next_difficulty_target();
        }

        assert!(next_target < initial_target);
    }

    #[test]
    fn single_block_reload_rehydrates_from_persisted_history() {
        let root = temp_workspace("single-reload");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::load_or_new(Network::Mainnet);
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let transactions = vec![Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: canonical_test_lock(1),
            }],
            lock_time: 1,
            witness: vec![],
        }];
        let block = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(1),
                difficulty_target_or_bits: state.next_difficulty_target(),
                nonce: 0,
            },
            transactions,
        ));
        let tip_hash = block.header.block_hash();
        state.connect_block(&block).expect("connect");
        drop(state);

        let db = Database::open(Network::Mainnet).expect("database");
        let persisted = load_persisted_chainstate(Network::Mainnet, &db)
            .expect("persisted")
            .expect("snapshot");
        assert_eq!(persisted.height, 1);
        assert_eq!(persisted.tip_hash, tip_hash);
        assert_eq!(
            load_recent_blocks_from_storage(&db, tip_hash, RECENT_BLOCK_RELOAD_LIMIT)
                .unwrap()
                .len(),
            2
        );

        let reloaded = Chainstate::try_load_or_new(Network::Mainnet).expect("reload");
        assert_eq!(reloaded.height, 1);
        assert_eq!(reloaded.tip_hash, tip_hash);
        assert_eq!(
            BigUint::from_bytes_be(&reloaded.chainwork_bytes()),
            pow::accumulated_chain_work(reloaded.blocks())
        );
    }

    #[test]
    fn reloaded_chainstate_rolls_back_recent_tip_without_database_wipe() {
        let root = temp_workspace("reload-undo");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Mainnet).expect("state");
        let main_1 = build_coinbase_successor(&state);
        state.connect_block(&main_1).expect("connect main one");
        let main_2 = build_coinbase_successor(&state);
        state.connect_block(&main_2).expect("connect main two");
        drop(state);

        let mut reloaded = Chainstate::try_load_or_new(Network::Mainnet).expect("reload");
        assert_eq!(reloaded.height, 2);
        assert_eq!(
            reloaded.undo_stack.len(),
            reloaded.blocks().len().saturating_sub(1)
        );

        reloaded.disconnect_last_block().expect("disconnect tip");
        assert_eq!(reloaded.height, 1);
        assert_eq!(reloaded.tip_hash, main_1.header.block_hash());
    }

    #[test]
    fn reloaded_chainstate_reorgs_without_wiping_database() {
        let root = temp_workspace("reload-reorg");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Mainnet).expect("state");
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let main_1 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(1),
            genesis_timestamp.saturating_add(1),
        );
        state.connect_block(&main_1).expect("connect main one");
        let main_2 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(2),
            genesis_timestamp.saturating_add(2),
        );
        state.connect_block(&main_2).expect("connect main two");
        let old_tip = state.tip_hash;
        drop(state);

        let mut fork_state = Chainstate::new(Network::Mainnet);
        fork_state
            .connect_block(&main_1)
            .expect("connect fork anchor");
        let fork_2 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(22),
            genesis_timestamp.saturating_add(10),
        );
        fork_state.connect_block(&fork_2).expect("connect fork two");
        let fork_3 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(33),
            genesis_timestamp.saturating_add(11),
        );

        assert!(atho_core::consensus::pow::branch_is_preferred(
            &[fork_2.clone(), fork_3.clone()],
            std::slice::from_ref(&main_2)
        ));

        let mut reloaded = Chainstate::try_load_or_new(Network::Mainnet).expect("reload");
        let result = reloaded
            .select_branch(&[fork_2.clone(), fork_3.clone()])
            .expect("select fork after reload");

        assert_eq!(result.outcome, ChainSelectionOutcome::Reorged);
        assert_eq!(result.disconnected.len(), 1);
        assert_eq!(result.disconnected[0].header.block_hash(), old_tip);
        assert_eq!(reloaded.height, 3);
        assert_eq!(reloaded.tip_hash, fork_3.header.block_hash());
        drop(reloaded);

        let reopened = Chainstate::try_load_or_new(Network::Mainnet).expect("reopen");
        assert_eq!(reopened.height, 3);
        assert_eq!(reopened.tip_hash, fork_3.header.block_hash());
    }

    #[test]
    fn shallow_reorg_disconnect_would_change_target_without_extra_context() {
        let mut blocks = Vec::with_capacity(RECENT_BLOCK_RELOAD_LIMIT);
        let mut timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        for height in 1..=RECENT_BLOCK_RELOAD_LIMIT as u64 {
            let spacing = match height {
                7 => 100,
                20 => 10,
                _ => 20,
            };
            timestamp = timestamp.saturating_add(spacing);
            let mut block = genesis::genesis_state(Network::Mainnet).block;
            block.header.height = height;
            block.header.timestamp = timestamp;
            block.header.difficulty_target_or_bits = pow::DIFFICULTY_PROFILE.min_difficulty_target;
            blocks.push(block);
        }

        let next_timestamp =
            timestamp.saturating_add(atho_core::constants::TARGET_BLOCK_TIME_SECONDS);
        let complete =
            pow::target_for_next_block_with_timestamp(Network::Mainnet, &blocks, next_timestamp);
        let after_unprepared_disconnect = pow::target_for_next_block_with_timestamp(
            Network::Mainnet,
            &blocks[1..],
            next_timestamp,
        );

        assert_ne!(complete, pow::DIFFICULTY_PROFILE.min_difficulty_target);
        assert_ne!(after_unprepared_disconnect, complete);
    }

    #[test]
    fn max_reorg_depth_allows_exact_boundary() {
        assert!(reorg_depth_error(4, 2, 2).is_none());
    }

    #[test]
    fn max_reorg_depth_rejects_one_over_boundary() {
        assert!(matches!(
            reorg_depth_error(4, 1, 2),
            Some(StorageError::ReorgTooDeep {
                depth: 3,
                max_depth: 2,
                fork_height: 1,
                current_height: 4,
            })
        ));
    }

    #[test]
    fn select_branch_rejects_reorg_deeper_than_max_depth() {
        let mut state = Chainstate::new(Network::Regnet);
        let main_1 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(1));
        let _main_2 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(2));
        let _main_3 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(3));
        let _main_4 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(4));
        let before = (state.height, state.tip_hash, state.utxo_count());

        let mut fork_state = Chainstate::new(Network::Regnet);
        fork_state.blocks.push(main_1.clone());
        fork_state.tip = Some(main_1.header.clone());
        fork_state.tip_hash = main_1.header.block_hash();
        fork_state.height = main_1.header.height;
        let fork_2 =
            push_synthetic_coinbase_successor_with_script(&mut fork_state, canonical_test_lock(22));
        let fork_3 =
            push_synthetic_coinbase_successor_with_script(&mut fork_state, canonical_test_lock(33));
        let fork_4 =
            push_synthetic_coinbase_successor_with_script(&mut fork_state, canonical_test_lock(44));
        let fork_5 =
            push_synthetic_coinbase_successor_with_script(&mut fork_state, canonical_test_lock(55));

        let result = state.select_branch_with_max_reorg_depth(&[fork_2, fork_3, fork_4, fork_5], 2);
        assert!(matches!(
            result,
            Err(StorageError::ReorgTooDeep {
                depth: 3,
                max_depth: 2,
                fork_height: 1,
                current_height: 4,
            })
        ));
        assert_eq!(state.height, before.0);
        assert_eq!(state.tip_hash, before.1);
        assert_eq!(state.utxo_count(), before.2);
    }

    #[test]
    fn finalized_checkpoint_tracks_boundary_record() {
        let mut state = Chainstate::new(Network::Regnet);
        let main_1 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(1));
        let _main_2 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(2));
        let _main_3 =
            push_synthetic_coinbase_successor_with_script(&mut state, canonical_test_lock(3));

        let checkpoint = state
            .finalized_checkpoint_for_depth(2)
            .expect("checkpoint lookup")
            .expect("checkpoint present");
        assert_eq!(checkpoint.height, 1);
        assert_eq!(checkpoint.block_hash, main_1.header.block_hash());
        assert_eq!(checkpoint.network, Network::Regnet);
        assert_eq!(
            checkpoint.ruleset_version,
            rules::ruleset_version_at_height(1)
        );
        assert!(!checkpoint.chainwork.is_empty());
    }

    #[test]
    fn reloaded_chainstate_serves_headers_from_persisted_canonical_history() {
        let root = temp_workspace("headers-reload");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let genesis_hash = genesis::genesis_hash(Network::Prunetest);
        let genesis = genesis::genesis_state(Network::Prunetest).block;
        let mut blocks = vec![genesis.clone()];
        let mut previous_hash = genesis.header.block_hash();
        let mut previous_timestamp = genesis.header.timestamp;
        for height in 1..=40u64 {
            let transactions = vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(height),
                    locking_script: canonical_test_lock(height as u8),
                }],
                lock_time: u32::try_from(height).expect("test height fits coinbase commitment"),
                witness: vec![],
            }];
            let block = Block::new(
                BlockHeader {
                    version: 1,
                    network_id: Network::Prunetest,
                    height,
                    previous_block_hash: previous_hash,
                    merkle_root: merkle_root(&transactions),
                    witness_root: witness_root(&transactions),
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: previous_timestamp.saturating_add(1),
                    difficulty_target_or_bits:
                        atho_core::consensus::pow::initial_target_for_network(Network::Prunetest),
                    nonce: height,
                },
                transactions,
            );
            previous_hash = block.header.block_hash();
            previous_timestamp = block.header.timestamp;
            blocks.push(block);
        }

        let db = Database::open(Network::Prunetest).expect("database");
        let snapshot = ChainstateSnapshot {
            height: 40,
            tip_hash: previous_hash,
            tip_header: blocks.last().map(|block| block.header.clone()),
            adaptive_block_limit: derive_limit_state_from_blocks(&blocks),
        };
        // This fixture writes the persisted state directly, so it must persist
        // the same UTXO image the block history creates. An empty UTXO snapshot
        // is intentionally rejected during undo-stack rehydration as corrupt.
        let utxos = blocks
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
                                Network::Prunetest,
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
            .collect::<Vec<_>>();
        db.replace_chainstate(&snapshot, &utxos, &blocks)
            .expect("replace chainstate");

        let reloaded = Chainstate::try_load_or_new(Network::Prunetest).expect("reload");
        assert_eq!(reloaded.height, 40);
        assert!(reloaded.blocks().len() < 41);

        let headers = reloaded
            .headers_after_locator(&[genesis_hash], [0; 48], 64)
            .expect("headers");
        assert!(!headers.is_empty());
        assert_eq!(headers.first().map(|header| header.height), Some(1));
        assert_eq!(headers.last().map(|header| header.height), Some(40));

        let unknown_locator_headers = reloaded
            .headers_after_locator(&[[9; 48]], [0; 48], 64)
            .expect("unknown locator headers");
        assert!(unknown_locator_headers.is_empty());
    }

    #[test]
    fn headers_after_locator_ignores_archived_noncanonical_blocks() {
        let root = temp_workspace("headers-noncanonical-locator");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let genesis_hash = genesis::genesis_hash(Network::Prunetest);
        let genesis_timestamp = genesis::genesis_state(Network::Prunetest)
            .block
            .header
            .timestamp;

        let mut state = Chainstate::try_load_or_new(Network::Prunetest).expect("state");
        let old_1 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(11),
            genesis_timestamp.saturating_add(1),
        );
        state.connect_block(&old_1).expect("connect old one");
        let old_2 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(12),
            genesis_timestamp.saturating_add(2),
        );
        let old_2_hash = old_2.header.block_hash();
        state.connect_block(&old_2).expect("connect old two");

        let mut fork_state = Chainstate::new(Network::Prunetest);
        let new_1 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(21),
            genesis_timestamp.saturating_add(3),
        );
        fork_state.connect_block(&new_1).expect("connect new one");
        let new_2 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(22),
            genesis_timestamp.saturating_add(4),
        );
        fork_state.connect_block(&new_2).expect("connect new two");
        let new_3 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(23),
            genesis_timestamp.saturating_add(5),
        );
        state
            .select_branch(&[new_1.clone(), new_2.clone(), new_3.clone()])
            .expect("select new branch");
        drop(state);

        let reloaded = Chainstate::try_load_or_new(Network::Prunetest).expect("reload");
        let side_only_headers = reloaded
            .headers_after_locator(&[old_2_hash], [0; 48], 64)
            .expect("side-only locator headers");
        assert!(side_only_headers.is_empty());

        let headers = reloaded
            .headers_after_locator(&[old_2_hash, genesis_hash], [0; 48], 64)
            .expect("headers");
        assert_eq!(headers.first().map(|header| header.height), Some(1));
        assert_eq!(
            headers.first().map(|header| header.block_hash()),
            Some(new_1.header.block_hash())
        );
    }

    #[test]
    fn in_memory_chainstate_does_not_serve_genesis_for_unknown_nonempty_locator() {
        let chainstate = Chainstate::new(Network::Regnet);
        let unknown_locator_headers = chainstate
            .headers_after_locator(&[[9; 48]], [0; 48], 64)
            .expect("unknown locator headers");
        assert!(unknown_locator_headers.is_empty());

        let empty_locator_headers = chainstate
            .headers_after_locator(&[], [0; 48], 64)
            .expect("empty locator headers");
        assert_eq!(
            empty_locator_headers.first().map(|header| header.height),
            Some(0)
        );
    }

    #[test]
    fn prunetest_prunes_bodies_but_keeps_headers_and_restart_state() {
        let root = temp_workspace("prunetest-prune-archive");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let rotation_bytes = build_coinbase_successor(&Chainstate::new(Network::Prunetest))
            .canonical_bytes()
            .len() as u64
            + atho_core::constants::BLOCK_FILE_RECORD_OVERHEAD_BYTES;
        let _rotation_guard = RotationOverrideGuard::set(rotation_bytes);

        let mut state = Chainstate::try_load_or_new(Network::Prunetest).expect("state");
        let mut canonical = Vec::new();
        for _ in 0..4 {
            let block = build_coinbase_successor(&state);
            state.connect_block(&block).expect("connect block");
            canonical.push(block);
        }

        assert_eq!(state.height, 4);
        assert_eq!(state.prune_depth(), 2);
        assert!(state.last_prune_error().is_none());
        assert!(state.has_pruned_history().expect("has pruned history"));

        let prune_report = state
            .last_prune_report()
            .cloned()
            .expect("last prune report");
        assert_eq!(prune_report.tip_height, 4);
        assert_eq!(prune_report.prune_depth, 2);
        assert_eq!(prune_report.eligible_height, Some(2));
        assert_eq!(prune_report.pruned_blocks, 1);

        let genesis_record = state
            .block_record_by_height(0)
            .expect("genesis record")
            .expect("genesis present");
        let height_one_record = state
            .block_record_by_height(1)
            .expect("height one record")
            .expect("height one present");
        let height_two_record = state
            .block_record_by_height(2)
            .expect("height two record")
            .expect("height two present");
        let tip_record = state
            .block_record_by_height(4)
            .expect("tip record")
            .expect("tip present");
        assert!(genesis_record.pruned);
        assert!(height_one_record.pruned);
        assert!(height_two_record.pruned);
        assert!(!tip_record.pruned);

        let block_root = crate::path::block_storage_dir(Network::Prunetest);
        assert!(!block_root
            .join(format!("blk{:05}.dat", genesis_record.file_number))
            .exists());
        assert!(!block_root
            .join(format!("blk{:05}.dat", height_one_record.file_number))
            .exists());
        assert!(!block_root
            .join(format!("blk{:05}.dat", height_two_record.file_number))
            .exists());
        assert!(block_root
            .join(format!("blk{:05}.dat", tip_record.file_number))
            .exists());

        assert!(state
            .block_by_height(1)
            .expect("load pruned block")
            .is_none());
        assert!(state
            .transaction_record_by_txid(canonical[0].transactions[0].txid())
            .expect("load pruned transaction")
            .is_none());
        assert_eq!(height_one_record.header().height, 1);

        drop(state);
        let mut reloaded = Chainstate::try_load_or_new(Network::Prunetest).expect("reload");
        assert_eq!(reloaded.height, 4);
        assert!(reloaded
            .has_pruned_history()
            .expect("reloaded prune marker"));
        assert!(reloaded
            .block_by_height(1)
            .expect("reload pruned block")
            .is_none());
        let headers = reloaded
            .headers_after_locator(&[genesis_record.block_hash], [0; 48], 8)
            .expect("headers after pruned genesis");
        assert_eq!(headers.first().map(|header| header.height), Some(1));

        let mut fork_state = Chainstate::new(Network::Prunetest);
        fork_state
            .connect_block(&canonical[0])
            .expect("fork canonical height one");
        fork_state
            .connect_block(&canonical[1])
            .expect("fork canonical height two");
        let mut fork = Vec::new();
        for tag in [0xA3, 0xA4, 0xA5] {
            let timestamp = fork_state
                .tip
                .as_ref()
                .expect("fork tip")
                .timestamp
                .saturating_add(10);
            let block = build_coinbase_successor_with_script(
                &fork_state,
                canonical_test_lock(tag),
                timestamp,
            );
            fork_state
                .connect_block(&block)
                .expect("connect fork block");
            fork.push(block);
        }
        let selection = reloaded
            .select_branch(&fork)
            .expect("exact-boundary reorg after pruning and restart");
        assert_eq!(selection.outcome, ChainSelectionOutcome::Reorged);
        assert_eq!(reloaded.height, 5);
        assert_eq!(reloaded.tip_hash, fork[2].header.block_hash());
    }

    #[test]
    fn archive_mode_never_prunes_eligible_bodies() {
        let root = temp_workspace("prunetest-archive-mode");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _archive_guard = EnvVarGuard::set("ATHO_ARCHIVE_MODE", "1");
        let state = Chainstate::try_load_or_new(Network::Prunetest).expect("state");
        let storage = state.storage.as_ref().expect("storage");

        let report = storage
            .prune_archived_blocks(100, 2)
            .expect("archive pruning pass");
        assert_eq!(report.eligible_height, None);
        assert_eq!(report.pruned_blocks, 0);
        assert!(state
            .block_by_height(0)
            .expect("load archival genesis")
            .is_some());
        assert!(!state.has_pruned_history().expect("archive prune marker"));
    }

    #[test]
    fn prunetest_pruning_threshold_is_exactly_inclusive() {
        let root = temp_workspace("prunetest-prune-threshold");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let rotation_bytes = build_coinbase_successor(&Chainstate::new(Network::Prunetest))
            .canonical_bytes()
            .len() as u64
            + atho_core::constants::BLOCK_FILE_RECORD_OVERHEAD_BYTES;
        let _rotation_guard = RotationOverrideGuard::set(rotation_bytes);

        let mut state = Chainstate::try_load_or_new(Network::Prunetest).expect("state");
        let block_one = build_coinbase_successor(&state);
        state.connect_block(&block_one).expect("connect height one");
        let genesis_after_one = state
            .block_record_by_height(0)
            .expect("genesis after one")
            .expect("genesis present");
        assert!(!genesis_after_one.pruned);
        assert_eq!(
            state
                .last_prune_report()
                .and_then(|report| report.eligible_height),
            None
        );

        let block_two = build_coinbase_successor(&state);
        state.connect_block(&block_two).expect("connect height two");
        let prune_report = state
            .last_prune_report()
            .cloned()
            .expect("prune report at threshold");
        assert_eq!(prune_report.tip_height, 2);
        assert_eq!(prune_report.eligible_height, Some(0));
        assert_eq!(prune_report.pruned_blocks, 1);

        let genesis_after_two = state
            .block_record_by_height(0)
            .expect("genesis after two")
            .expect("genesis present");
        let height_one_after_two = state
            .block_record_by_height(1)
            .expect("height one after two")
            .expect("height one present");
        assert!(genesis_after_two.pruned);
        assert!(!height_one_after_two.pruned);
    }

    #[test]
    fn prune_byte_target_never_crosses_the_reorg_safety_depth() {
        let root = temp_workspace("prunetest-prune-byte-target-depth");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);
        let _prune_guard = EnvVarGuard::set("ATHO_PRUNETEST_PRUNE_DEPTH", "2");
        let _target_guard = EnvVarGuard::set("ATHO_PRUNE_TARGET_BYTES", "1");
        let rotation_bytes = build_coinbase_successor(&Chainstate::new(Network::Prunetest))
            .canonical_bytes()
            .len() as u64
            + atho_core::constants::BLOCK_FILE_RECORD_OVERHEAD_BYTES;
        let _rotation_guard = RotationOverrideGuard::set(rotation_bytes);

        let mut state = Chainstate::try_load_or_new(Network::Prunetest).expect("state");
        for _ in 0..4 {
            let block = build_coinbase_successor(&state);
            state.connect_block(&block).expect("connect block");
        }

        assert_eq!(state.height, 4);
        for height in 3..=4 {
            let record = state
                .block_record_by_height(height)
                .expect("load retained block record")
                .expect("retained block record");
            assert!(
                !record.pruned,
                "height {height} is inside the two-block reorg safety horizon"
            );
        }
    }

    #[test]
    fn forced_reorgs_converge_at_depths_one_two_six_and_twenty() {
        for depth in [1u64, 2, 6, 20] {
            let mut canonical = Chainstate::new(Network::Regnet);
            let mut candidate = Chainstate::new(Network::Regnet);

            for shared_height in 1..=2u64 {
                let timestamp = canonical
                    .tip
                    .as_ref()
                    .expect("canonical tip")
                    .timestamp
                    .saturating_add(75);
                let block = build_coinbase_successor_with_script(
                    &canonical,
                    canonical_test_lock(shared_height as u8),
                    timestamp,
                );
                canonical
                    .connect_block(&block)
                    .expect("connect shared block");
                candidate
                    .connect_block(&block)
                    .expect("connect shared block");
            }
            let fork_height = canonical.height;

            for index in 0..depth {
                let timestamp = canonical
                    .tip
                    .as_ref()
                    .expect("canonical tip")
                    .timestamp
                    .saturating_add(75);
                let block = build_coinbase_successor_with_script(
                    &canonical,
                    canonical_test_lock(0x40u8.wrapping_add(index as u8)),
                    timestamp,
                );
                canonical
                    .connect_block(&block)
                    .expect("connect canonical suffix");
            }
            let old_tip = canonical.tip_hash;

            for index in 0..=depth {
                let timestamp = candidate
                    .tip
                    .as_ref()
                    .expect("candidate tip")
                    .timestamp
                    .saturating_add(75);
                let block = build_coinbase_successor_with_script(
                    &candidate,
                    canonical_test_lock(0x90u8.wrapping_add(index as u8)),
                    timestamp,
                );
                candidate
                    .connect_block(&block)
                    .expect("connect candidate suffix");
            }
            let branch = candidate
                .blocks()
                .iter()
                .filter(|block| block.header.height > fork_height)
                .cloned()
                .collect::<Vec<_>>();
            let expected_tip = candidate.tip_hash;
            let expected_chainwork = candidate.chainwork_bytes();
            let mut expected_utxos = candidate.utxo_entries().cloned().collect::<Vec<_>>();
            expected_utxos.sort_by(snapshot_utxo_cmp);

            let result = canonical.select_branch(&branch).expect("select branch");
            assert_eq!(result.outcome, ChainSelectionOutcome::Reorged);
            assert_eq!(result.disconnected.len(), depth as usize);
            assert_eq!(canonical.tip_hash, expected_tip);
            assert_eq!(canonical.chainwork_bytes(), expected_chainwork);
            assert_ne!(canonical.tip_hash, old_tip);
            assert_eq!(canonical.height, fork_height + depth + 1);
            let mut actual_utxos = canonical.utxo_entries().cloned().collect::<Vec<_>>();
            actual_utxos.sort_by(snapshot_utxo_cmp);
            assert_eq!(actual_utxos, expected_utxos);
        }
    }

    #[test]
    fn chainstate_reorgs_to_longer_branch_and_rolls_back_current_tip() {
        let mut state = Chainstate::new(Network::Mainnet);
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;

        let main_1 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(1),
                        locking_script: canonical_test_lock(1),
                    }],
                    lock_time: 1,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(1),
                        locking_script: canonical_test_lock(1),
                    }],
                    lock_time: 1,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(1),
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(1),
                    locking_script: canonical_test_lock(1),
                }],
                lock_time: 1,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_1).unwrap();

        let main_2 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 2,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(2),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(2),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(2),
                difficulty_target_or_bits: state.next_difficulty_target(),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(2),
                    locking_script: canonical_test_lock(2),
                }],
                lock_time: 2,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_2).unwrap();
        let old_tip = state.tip_hash;

        let fork_2 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 2,
                previous_block_hash: main_1.header.block_hash(),
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(22),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(22),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(10),
                difficulty_target_or_bits: main_2.header.difficulty_target_or_bits,
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(2),
                    locking_script: canonical_test_lock(22),
                }],
                lock_time: 2,
                witness: vec![],
            }],
        ));
        let fork_history = vec![
            genesis::genesis_state(Network::Mainnet).block,
            main_1.clone(),
            fork_2.clone(),
        ];
        let fork_3 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 3,
                previous_block_hash: fork_2.header.block_hash(),
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(33),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(33),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(11),
                difficulty_target_or_bits: atho_core::consensus::pow::target_for_next_block(
                    Network::Mainnet,
                    &fork_history,
                ),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(3),
                    locking_script: canonical_test_lock(33),
                }],
                lock_time: 3,
                witness: vec![],
            }],
        ));

        let result = state
            .select_branch(&[fork_2.clone(), fork_3.clone()])
            .unwrap();
        assert_eq!(result.outcome, ChainSelectionOutcome::Reorged);
        assert_eq!(result.disconnected.len(), 1);
        assert_eq!(result.disconnected[0].header.block_hash(), old_tip);
        assert_eq!(state.height, 3);
        assert_eq!(state.tip_hash, fork_3.header.block_hash());
    }

    #[test]
    fn select_branch_restores_exact_state_after_candidate_commit_failure() {
        let root = temp_workspace("select-branch-rollback");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Mainnet).expect("state");
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;

        let main_1 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(1),
                        locking_script: canonical_test_lock(1),
                    }],
                    lock_time: 1,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(1),
                        locking_script: canonical_test_lock(1),
                    }],
                    lock_time: 1,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(1),
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(1),
                    locking_script: canonical_test_lock(1),
                }],
                lock_time: 1,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_1).unwrap();

        let main_2 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 2,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(2),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(2),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(2),
                difficulty_target_or_bits: state.next_difficulty_target(),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(2),
                    locking_script: canonical_test_lock(2),
                }],
                lock_time: 2,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_2).unwrap();
        let main_3 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 3,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(3),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(3),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(151),
                difficulty_target_or_bits: state.next_difficulty_target(),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(3),
                    locking_script: canonical_test_lock(3),
                }],
                lock_time: 3,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_3).unwrap();
        let main_4 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 4,
                previous_block_hash: state.tip_hash,
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(4),
                        locking_script: canonical_test_lock(4),
                    }],
                    lock_time: 4,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(4),
                        locking_script: canonical_test_lock(4),
                    }],
                    lock_time: 4,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(226),
                difficulty_target_or_bits: state.next_difficulty_target(),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(4),
                    locking_script: canonical_test_lock(4),
                }],
                lock_time: 4,
                witness: vec![],
            }],
        ));
        state.connect_block(&main_4).unwrap();
        let before = (
            state.height,
            state.tip_hash,
            state.blocks().len(),
            state.utxo_count(),
        );

        let fork_2 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 2,
                previous_block_hash: main_1.header.block_hash(),
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(22),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(2),
                        locking_script: canonical_test_lock(22),
                    }],
                    lock_time: 2,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(2),
                difficulty_target_or_bits: main_2.header.difficulty_target_or_bits,
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(2),
                    locking_script: canonical_test_lock(22),
                }],
                lock_time: 2,
                witness: vec![],
            }],
        ));
        let fork_history = vec![
            genesis::genesis_state(Network::Mainnet).block,
            main_1.clone(),
            fork_2.clone(),
        ];
        let fork_3 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 3,
                previous_block_hash: fork_2.header.block_hash(),
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(33),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(3),
                        locking_script: canonical_test_lock(33),
                    }],
                    lock_time: 3,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(3),
                difficulty_target_or_bits: atho_core::consensus::pow::target_for_next_block(
                    Network::Mainnet,
                    &fork_history,
                ),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(3),
                    locking_script: canonical_test_lock(33),
                }],
                lock_time: 3,
                witness: vec![],
            }],
        ));
        let fork_history = vec![
            genesis::genesis_state(Network::Mainnet).block,
            main_1.clone(),
            fork_2.clone(),
            fork_3.clone(),
        ];
        let fork_4 = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 4,
                previous_block_hash: fork_3.header.block_hash(),
                merkle_root: merkle_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(4),
                        locking_script: canonical_test_lock(44),
                    }],
                    lock_time: 4,
                    witness: vec![],
                }]),
                witness_root: witness_root(&[Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: subsidy::block_subsidy_atoms(4),
                        locking_script: canonical_test_lock(44),
                    }],
                    lock_time: 4,
                    witness: vec![],
                }]),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: genesis_timestamp.saturating_add(4),
                difficulty_target_or_bits: atho_core::consensus::pow::target_for_next_block(
                    Network::Mainnet,
                    &fork_history,
                ),
                nonce: 0,
            },
            vec![Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: subsidy::block_subsidy_atoms(4),
                    locking_script: canonical_test_lock(44),
                }],
                lock_time: 4,
                witness: vec![],
            }],
        ));

        Database::inject_commit_fault_for_test(CommitFaultPoint::BeforeCommit, 1);
        assert!(atho_core::consensus::pow::branch_is_preferred(
            &[fork_2.clone(), fork_3.clone(), fork_4.clone()],
            &[main_2.clone(), main_3.clone(), main_4.clone()]
        ));
        let result = state.select_branch(&[fork_2, fork_3, fork_4]);
        Database::clear_commit_fault_for_test();

        assert!(
            matches!(result, Err(StorageError::Io(_))),
            "unexpected result: {result:?}"
        );
        assert_eq!(state.height, before.0);
        assert_eq!(state.tip_hash, before.1);
        assert_eq!(state.blocks().len(), before.2);
        assert_eq!(state.utxo_count(), before.3);

        let db = Database::open(Network::Mainnet).expect("database");
        let snapshot = db
            .load_chainstate_snapshot()
            .expect("snapshot")
            .expect("present snapshot");
        assert_eq!(snapshot.height, before.0);
        assert_eq!(snapshot.tip_hash, before.1);
    }

    #[test]
    fn select_branch_restores_exact_state_after_candidate_validation_failure() {
        let root = temp_workspace("select-branch-validate-rollback");
        fs::create_dir_all(&root).expect("root");
        let _guard = CurrentDirGuard::switch_to(&root);

        let mut state = Chainstate::try_load_or_new(Network::Mainnet).expect("state");
        let genesis_timestamp = genesis::genesis_state(Network::Mainnet)
            .block
            .header
            .timestamp;
        let main_1 = build_coinbase_successor(&state);
        state.connect_block(&main_1).expect("connect main one");
        let main_2 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(2),
            genesis_timestamp.saturating_add(76),
        );
        state.connect_block(&main_2).expect("connect main two");
        let main_3 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(3),
            genesis_timestamp.saturating_add(151),
        );
        state.connect_block(&main_3).expect("connect main three");
        let main_4 = build_coinbase_successor_with_script(
            &state,
            canonical_test_lock(4),
            genesis_timestamp.saturating_add(226),
        );
        state.connect_block(&main_4).expect("connect main four");

        let before_height = state.height;
        let before_tip_hash = state.tip_hash;
        let before_blocks: Vec<_> = state
            .blocks()
            .iter()
            .map(|block| block.header.block_hash())
            .collect();
        let before_utxos: Vec<_> = state.utxo_entries().cloned().collect();

        let mut fork_state = Chainstate::new(Network::Mainnet);
        fork_state
            .connect_block(&main_1)
            .expect("connect fork anchor");
        let fork_2 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(22),
            genesis_timestamp.saturating_add(2),
        );
        fork_state.connect_block(&fork_2).expect("connect fork two");
        let fork_3 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(33),
            genesis_timestamp.saturating_add(3),
        );
        fork_state
            .connect_block(&fork_3)
            .expect("connect fork three");
        let mut fork_4 = build_coinbase_successor_with_script(
            &fork_state,
            canonical_test_lock(44),
            genesis_timestamp.saturating_add(4),
        );
        // Break only the final candidate block after the competing branch is
        // otherwise well-formed. That forces the branch switch to disconnect
        // the old tip, connect part of the candidate, and then exercise the
        // journaled rollback path when the invalid tip is encountered.
        fork_4.header.nonce = fork_4.header.nonce.saturating_add(1);

        assert!(atho_core::consensus::pow::branch_is_preferred(
            &[fork_2.clone(), fork_3.clone(), fork_4.clone()],
            &[main_2.clone(), main_3.clone(), main_4.clone()]
        ));

        let result = state.select_branch(&[fork_2, fork_3, fork_4]);
        assert!(result.is_err(), "unexpected result: {result:?}");

        assert_eq!(state.height, before_height);
        assert_eq!(state.tip_hash, before_tip_hash);
        assert_eq!(
            state
                .blocks()
                .iter()
                .map(|block| block.header.block_hash())
                .collect::<Vec<_>>(),
            before_blocks
        );
        assert_eq!(
            state.utxo_entries().cloned().collect::<Vec<_>>(),
            before_utxos
        );

        let db = Database::open(Network::Mainnet).expect("database");
        let snapshot = db
            .load_chainstate_snapshot()
            .expect("snapshot")
            .expect("present snapshot");
        assert_eq!(snapshot.height, before_height);
        assert_eq!(snapshot.tip_hash, before_tip_hash);
        for (height, expected_hash) in before_blocks.iter().enumerate() {
            assert_eq!(
                db.load_block_hash_by_height(height as u64)
                    .expect("canonical height lookup"),
                Some(*expected_hash)
            );
        }
        drop(db);
        drop(state);

        let reloaded = Chainstate::try_load_or_new(Network::Mainnet).expect("reloaded state");
        assert_eq!(reloaded.height, before_height);
        assert_eq!(reloaded.tip_hash, before_tip_hash);
        assert_eq!(
            reloaded
                .blocks()
                .iter()
                .map(|block| block.header.block_hash())
                .collect::<Vec<_>>(),
            before_blocks
        );
    }

    #[test]
    fn fresh_chainstate_seeds_adaptive_limit_from_genesis_block() {
        let chainstate = Chainstate::fresh(Network::Regnet);
        let genesis_block = genesis::genesis_state(Network::Regnet).block;
        let adaptive = chainstate.adaptive_block_limit_state();

        assert_eq!(chainstate.height, 0);
        assert_eq!(adaptive.current_limit_vbytes, 1_000_000);
        assert_eq!(
            adaptive.current_epoch_used_vbytes,
            genesis_block.vsize_bytes() as u64
        );
        assert_eq!(
            chainstate.active_block_limit_vbytes_for_next_block(),
            1_000_000
        );
    }

    #[test]
    fn aswb_epoch_boundary_restart_disconnect_and_replay_match() {
        let root = temp_workspace("aswb-epoch-restart");
        fs::create_dir_all(&root).unwrap();
        let _guard = CurrentDirGuard::switch_to(&root);
        let mut state = Chainstate::try_load_or_new(Network::Regnet).unwrap();
        let start = state.tip.as_ref().unwrap().timestamp;
        let mut history = vec![genesis::genesis_state(Network::Regnet).block];
        for height in 1..=864u64 {
            let block = build_coinbase_successor_with_script(
                &state,
                canonical_test_lock((height % 250) as u8),
                start + height * 35,
            );
            state.connect_block(&block).unwrap();
            history.push(block);
        }
        let expected = state.adaptive_block_limit_state();
        assert_eq!(expected.work_epoch.blocks_in_epoch, 1);
        assert!(expected.previous_epoch_work_numerator > 0);
        assert_eq!(expected, derive_limit_state_from_blocks(&history));
        drop(state);
        let mut state = Chainstate::try_load_or_new(Network::Regnet).unwrap();
        assert_eq!(state.adaptive_block_limit_state(), expected);
        state.disconnect_last_block().unwrap();
        state.disconnect_last_block().unwrap();
        assert_eq!(
            state
                .adaptive_block_limit_state()
                .work_epoch
                .blocks_in_epoch,
            863
        );
        assert_eq!(
            state.adaptive_block_limit_state(),
            derive_limit_state_from_blocks(&history[..863])
        );
        for block in &history[863..] {
            state.connect_block(block).unwrap();
        }
        assert_eq!(state.adaptive_block_limit_state(), expected);
        let before_utxos = state.utxo_count();
        let next =
            build_coinbase_successor_with_script(&state, canonical_test_lock(77), start + 865 * 35);
        state.adaptive_block_limit.work_epoch.numerator = u128::MAX;
        assert!(state.connect_block(&next).is_err());
        assert_eq!(state.utxo_count(), before_utxos);
        assert_eq!(state.height, 864);
    }

    #[test]
    fn live_adaptive_accounting_uses_discounted_consensus_vbytes() {
        let mut block = Block::default();
        block.header.height = 0;
        block.transactions = vec![Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms: 1,
                locking_script: canonical_test_lock(0x44),
            }],
            lock_time: 1,
            witness: vec![0xA5; 16_384],
        }];
        assert!(block.full_size_bytes() > block.vsize_bytes());

        let initial = atho_core::consensus::block_size::initial_limit_state();
        let live = adaptive_limit_after_block(initial, &block).expect("resource state");
        assert_eq!(
            live.current_epoch_used_vbytes,
            initial
                .current_epoch_used_vbytes
                .saturating_add(block.vsize_bytes() as u64)
        );
        assert_ne!(
            live.current_epoch_used_vbytes,
            initial
                .current_epoch_used_vbytes
                .saturating_add(block.full_size_bytes() as u64)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(8))]

        #[test]
        fn replay_from_genesis_matches_live_chainstate(
            timestamp_steps in prop::collection::vec(1u64..300u64, 0..4),
        ) {
            let mut live = Chainstate::new(Network::Regnet);
            let mut next_timestamp = genesis::genesis_state(Network::Regnet)
                .block
                .header
                .timestamp;

            for (index, step) in timestamp_steps.iter().enumerate() {
                next_timestamp = next_timestamp.saturating_add(*step);
                let block = build_coinbase_successor_with_script(
                    &live,
                    canonical_test_lock((index as u8).wrapping_add(1)),
                    next_timestamp,
                );
                live.connect_block(&block).expect("connect generated block");
            }

            let mut replayed = Chainstate::new(Network::Regnet);
            for block in &live.blocks()[1..] {
                replayed.connect_block(block).expect("replay generated block");
            }

            prop_assert_eq!(replayed.height, live.height);
            prop_assert_eq!(replayed.tip_hash, live.tip_hash);
            prop_assert_eq!(
                replayed.utxo_entries().cloned().collect::<Vec<_>>(),
                live.utxo_entries().cloned().collect::<Vec<_>>()
            );
        }

        #[test]
        fn reward_schedule_stays_additive_and_monotonic(height in any::<u64>()) {
            for network in [
                Network::Mainnet,
                Network::Testnet,
                Network::Regnet,
                Network::Prunetest,
            ] {
                let before = subsidy::cumulative_issued_before_height_for_network(network, height);
                let through = subsidy::cumulative_issued_through_height_for_network(network, height);
                let reward = subsidy::block_subsidy_atoms_for_network(network, height) as u128;

                prop_assert_eq!(through, before.saturating_add(reward));
                prop_assert_eq!(
                    subsidy::cumulative_issued_before_height_for_network(network, height.saturating_add(1)),
                    through
                );
                prop_assert!(
                    subsidy::cumulative_issued_before_height_for_network(network, height.saturating_add(1)) >= before
                );
            }
        }
    }
}

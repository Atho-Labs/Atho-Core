// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! In-memory mempool admission and conflict tracking.
//!
//! The mempool keeps policy-accepted transactions that are not yet mined and
//! tracks spent inputs so unconfirmed double spends are rejected locally.
//!
//! POLICY: Relay policy is intentionally stricter than bare consensus. Dust and
//! fee-floor checks happen here before transactions are mined into templates.
use crate::config::{DEFAULT_MAX_MEMPOOL_TRANSACTIONS, DEFAULT_MAX_MEMPOOL_VBYTES};
use crate::dev;
use crate::validation::{
    revalidate_transaction_context_for_mempool, validate_transaction_with_context_for_mempool,
    ValidationError,
};
#[cfg(test)]
use atho_core::constants::ADDRESS_DIGEST_BYTES;
use atho_core::constants::MAX_TRANSACTION_VBYTES;
use atho_core::crypto::hash::sha3_256;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_storage::utxo::UtxoEntry;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_MEMPOOL_ANCESTORS: usize = 25;
pub const DEFAULT_MAX_MEMPOOL_DESCENDANTS: usize = 25;
pub const DEFAULT_MAX_MEMPOOL_PACKAGE_VBYTES: usize = MAX_TRANSACTION_VBYTES;
/// Upper bound on low-feerate packages removed when a full pool looks for
/// room, so one admission cannot empty the pool.
const MAX_EVICTION_CANDIDATES: usize = 1_000;
/// Upper bound on entries looked at, including the ones passed over because
/// they are protected or their package pays more than the newcomer. Entries
/// passed over used to count against `MAX_EVICTION_CANDIDATES`, so 1,000
/// floor-feerate parents with high-fee children hid the rest of the pool and
/// every newcomer was refused (FABLE-074).
const MAX_EVICTION_SCAN: usize = 10_000;

/// Cached mempool entry with precomputed sizes and identifiers.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub transaction: Arc<Transaction>,
    pub fee_atoms: u64,
    received_at_unix: u64,
    txid: [u8; 48],
    wtxid: [u8; 48],
    witness_commitment: [u8; 48],
    base_size_bytes: usize,
    raw_size_bytes: usize,
    vsize_bytes: usize,
    verification_work: usize,
    /// Set only after this exact entry passed full admission validation,
    /// including signatures. Signature validity does not depend on chainstate,
    /// so tip-change revalidation and template building may skip re-verifying.
    signatures_verified: bool,
}

#[derive(Debug, Clone)]
pub struct MempoolRemoval {
    pub entry: MempoolEntry,
    pub reason: String,
    pub related_txid: Option<[u8; 48]>,
}

impl MempoolEntry {
    /// Builds a mempool entry and caches the transaction identifiers and sizes.
    pub fn new(transaction: Transaction, fee_atoms: u64) -> Self {
        let txid = transaction.txid();
        let wtxid = transaction.wtxid();
        let witness_commitment = transaction.witness_commitment_hash();
        let base_size_bytes = transaction.base_size_bytes();
        let raw_size_bytes = transaction.full_size_bytes();
        let vsize_bytes = transaction.vsize_bytes().max(1);
        let verification_work = transaction
            .witness_payload()
            .map(|w| w.verification_units())
            .unwrap_or(if transaction.is_coinbase() {
                0
            } else {
                usize::MAX
            });
        Self {
            transaction: Arc::new(transaction),
            fee_atoms,
            received_at_unix: unix_timestamp(),
            txid,
            wtxid,
            witness_commitment,
            base_size_bytes,
            raw_size_bytes,
            vsize_bytes,
            verification_work,
            signatures_verified: false,
        }
    }

    /// Returns the canonical txid.
    pub fn txid(&self) -> [u8; 48] {
        self.txid
    }

    /// Returns the witness transaction identifier.
    pub fn wtxid(&self) -> [u8; 48] {
        self.wtxid
    }

    /// Returns the cached witness commitment identity used for compact-block
    /// short ids, so block relay does not rehash every mempool transaction.
    pub fn witness_commitment_hash(&self) -> [u8; 48] {
        self.witness_commitment
    }

    /// Returns the raw serialized transaction size.
    pub fn raw_size_bytes(&self) -> usize {
        self.raw_size_bytes
    }

    pub fn base_size_bytes(&self) -> usize {
        self.base_size_bytes
    }

    pub fn full_size_bytes(&self) -> usize {
        self.raw_size_bytes
    }

    pub fn vsize_bytes(&self) -> usize {
        self.vsize_bytes
    }

    pub fn verification_work(&self) -> usize {
        self.verification_work
    }

    pub fn received_at_unix(&self) -> u64 {
        self.received_at_unix
    }

    /// Returns the feerate in atoms per vbyte.
    pub fn feerate_atoms_per_vbyte(&self) -> u64 {
        self.fee_atoms / self.vsize_bytes as u64
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// In-memory transaction pool for standard-policy transactions.
#[derive(Debug, Clone)]
struct MempoolFingerprintCache {
    network: Network,
    fingerprint: [u8; 32],
}

/// A bounded view of transaction identifiers admitted after a peer's relay
/// cursor. Falling behind the journal safely falls back to a full snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MempoolRelaySnapshot {
    pub(crate) generation: u64,
    pub(crate) txids: Vec<[u8; 48]>,
    pub(crate) full: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MiningOrderKey {
    feerate_atoms_per_vbyte: Reverse<u64>,
    fee_atoms: Reverse<u64>,
    txid: [u8; 48],
}

impl From<&MempoolEntry> for MiningOrderKey {
    fn from(entry: &MempoolEntry) -> Self {
        Self {
            feerate_atoms_per_vbyte: Reverse(entry.feerate_atoms_per_vbyte()),
            fee_atoms: Reverse(entry.fee_atoms),
            txid: entry.txid(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Mempool {
    entries: BTreeMap<[u8; 48], MempoolEntry>,
    mining_order: BTreeSet<MiningOrderKey>,
    parents_by_txid: BTreeMap<[u8; 48], BTreeSet<[u8; 48]>>,
    children_by_txid: BTreeMap<[u8; 48], BTreeSet<[u8; 48]>>,
    /// First-seen ownership for every outpoint spent by the mempool. Keeping
    /// the spender alongside the outpoint turns conflict and explorer lookups
    /// into O(log n) index reads instead of rescanning every transaction.
    spent_inputs: BTreeMap<([u8; 48], u32), [u8; 48]>,
    total_fee_atoms: u64,
    total_raw_bytes: usize,
    total_vbytes: usize,
    total_verification_work: usize,
    limits: MempoolLimits,
    fingerprint_cache: RwLock<Option<MempoolFingerprintCache>>,
    relay_generation: u64,
    relay_journal: VecDeque<(u64, [u8; 48])>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolLimits {
    pub max_transactions: usize,
    pub max_vbytes: usize,
    pub max_ancestor_count: usize,
    pub max_descendant_count: usize,
    pub max_package_vbytes: usize,
}

impl Default for MempoolLimits {
    fn default() -> Self {
        Self {
            max_transactions: DEFAULT_MAX_MEMPOOL_TRANSACTIONS,
            max_vbytes: DEFAULT_MAX_MEMPOOL_VBYTES,
            max_ancestor_count: DEFAULT_MAX_MEMPOOL_ANCESTORS,
            max_descendant_count: DEFAULT_MAX_MEMPOOL_DESCENDANTS,
            max_package_vbytes: DEFAULT_MAX_MEMPOOL_PACKAGE_VBYTES,
        }
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(limits: MempoolLimits) -> Self {
        Self {
            limits: limits.normalized(),
            ..Self::default()
        }
    }

    pub fn limits(&self) -> MempoolLimits {
        self.limits
    }

    pub fn total_vbytes(&self) -> usize {
        self.total_vbytes
    }

    pub fn total_verification_work(&self) -> usize {
        self.total_verification_work
    }

    fn work_limit(&self) -> usize {
        // Widen before multiplying, including on 32-bit hosts. Saturating the
        // product in usize would accidentally collapse a normal pool's limit.
        let numerator = (self.limits.max_vbytes as u128)
            * u128::from(atho_core::consensus::signature_work::WORK_PER_MILLION_VBYTES);
        usize::try_from(numerator.div_ceil(1_000_000)).unwrap_or(usize::MAX)
    }

    fn would_exceed_limits(&self, entry: &MempoolEntry) -> bool {
        self.entries.len() >= self.limits.max_transactions
            || self.total_vbytes.saturating_add(entry.vsize_bytes()) > self.limits.max_vbytes
            || self
                .total_raw_bytes
                .checked_add(entry.raw_size_bytes())
                .is_none_or(|n| n > self.limits.max_vbytes.saturating_mul(4))
            || self
                .total_verification_work
                .checked_add(entry.verification_work())
                .is_none_or(|n| n > self.work_limit())
    }

    fn exceeds_limits(&self) -> bool {
        self.entries.len() > self.limits.max_transactions
            || self.total_vbytes > self.limits.max_vbytes
            || self.total_raw_bytes > self.limits.max_vbytes.saturating_mul(4)
            || self.total_verification_work > self.work_limit()
    }

    fn input_keys(tx: &Transaction) -> impl Iterator<Item = ([u8; 48], u32)> + '_ {
        tx.inputs
            .iter()
            .map(|input| (input.previous_txid, input.output_index))
    }

    /// Reserves all inputs for a transaction, rejecting mempool double spends.
    fn reserve_inputs(
        &mut self,
        spending_txid: [u8; 48],
        tx: &Transaction,
    ) -> Result<(), ValidationError> {
        let mut inserted = Vec::new();
        for key in Self::input_keys(tx) {
            match self.spent_inputs.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(spending_txid);
                }
                std::collections::btree_map::Entry::Occupied(_) => {
                    for key in inserted.into_iter().rev() {
                        let _ = self.spent_inputs.remove(&key);
                    }
                    return Err(ValidationError::MempoolConflict);
                }
            }
            inserted.push(key);
        }
        Ok(())
    }

    fn release_inputs(&mut self, spending_txid: [u8; 48], tx: &Transaction) {
        for key in Self::input_keys(tx) {
            if self.spent_inputs.get(&key) == Some(&spending_txid) {
                let _ = self.spent_inputs.remove(&key);
            }
        }
    }

    fn invalidate_fingerprint(&self) {
        *self
            .fingerprint_cache
            .write()
            .expect("mempool fingerprint cache poisoned") = None;
    }

    fn reset_derived_state(&mut self) {
        self.mining_order.clear();
        self.parents_by_txid.clear();
        self.children_by_txid.clear();
        self.spent_inputs.clear();
        self.total_fee_atoms = 0;
        self.total_raw_bytes = 0;
        self.total_vbytes = 0;
        self.total_verification_work = 0;
    }

    #[cfg(test)]
    fn rebuild_derived_state_from_entries(&mut self) {
        self.reset_derived_state();
        let txids = self.entries.keys().copied().collect::<Vec<_>>();
        for txid in txids {
            let Some(entry) = self.entries.get(&txid) else {
                continue;
            };
            self.total_fee_atoms = self.total_fee_atoms.saturating_add(entry.fee_atoms);
            self.total_raw_bytes = self.total_raw_bytes.saturating_add(entry.raw_size_bytes());
            self.total_vbytes = self.total_vbytes.saturating_add(entry.vsize_bytes());
            self.total_verification_work = self
                .total_verification_work
                .saturating_add(entry.verification_work());
            self.mining_order.insert(MiningOrderKey::from(entry));
            for key in Self::input_keys(&entry.transaction) {
                self.spent_inputs.insert(key, txid);
            }
        }

        for txid in self.entries.keys().copied().collect::<Vec<_>>() {
            let Some(entry) = self.entries.get(&txid) else {
                continue;
            };
            let mut parents = BTreeSet::new();
            for input in &entry.transaction.inputs {
                if self.entries.contains_key(&input.previous_txid) {
                    parents.insert(input.previous_txid);
                    self.children_by_txid
                        .entry(input.previous_txid)
                        .or_default()
                        .insert(txid);
                }
            }
            if !parents.is_empty() {
                self.parents_by_txid.insert(txid, parents);
            }
        }
    }

    fn link_relations(&mut self, txid: [u8; 48], tx: &Transaction) {
        let mut parents = BTreeSet::new();
        for input in &tx.inputs {
            if self.entries.contains_key(&input.previous_txid) {
                parents.insert(input.previous_txid);
                self.children_by_txid
                    .entry(input.previous_txid)
                    .or_default()
                    .insert(txid);
            }
        }
        if !parents.is_empty() {
            self.parents_by_txid.insert(txid, parents);
        }
    }

    fn unlink_relations(&mut self, txid: [u8; 48]) {
        if let Some(parents) = self.parents_by_txid.remove(&txid) {
            let parent_ids = parents.into_iter().collect::<Vec<_>>();
            for parent in parent_ids {
                let should_remove = if let Some(children) = self.children_by_txid.get_mut(&parent) {
                    children.remove(&txid);
                    children.is_empty()
                } else {
                    false
                };
                if should_remove {
                    self.children_by_txid.remove(&parent);
                }
            }
        }

        if let Some(children) = self.children_by_txid.remove(&txid) {
            for child in children {
                let should_remove = if let Some(parents) = self.parents_by_txid.get_mut(&child) {
                    parents.remove(&txid);
                    parents.is_empty()
                } else {
                    false
                };
                if should_remove {
                    self.parents_by_txid.remove(&child);
                }
            }
        }
    }

    fn insert_entry(&mut self, txid: [u8; 48], entry: MempoolEntry) {
        self.total_fee_atoms = self.total_fee_atoms.saturating_add(entry.fee_atoms);
        self.total_raw_bytes = self.total_raw_bytes.saturating_add(entry.raw_size_bytes());
        self.total_vbytes = self.total_vbytes.saturating_add(entry.vsize_bytes());
        self.total_verification_work = self
            .total_verification_work
            .saturating_add(entry.verification_work());
        self.mining_order.insert(MiningOrderKey::from(&entry));
        self.link_relations(txid, &entry.transaction);
        self.entries.insert(txid, entry);
    }

    fn note_relay_candidate(&mut self, txid: [u8; 48]) {
        self.relay_generation = self.relay_generation.wrapping_add(1);
        if self.relay_generation == 0 {
            // Wrapped cursors cannot be ordered against an earlier session.
            // Clearing forces those peers through one full snapshot.
            self.relay_journal.clear();
            self.relay_generation = 1;
        }
        self.relay_journal.push_back((self.relay_generation, txid));
        let journal_limit = self.limits.max_transactions.max(1);
        while self.relay_journal.len() > journal_limit {
            self.relay_journal.pop_front();
        }
    }

    fn remove_entry(&mut self, txid: &[u8; 48]) -> Option<MempoolEntry> {
        let entry = self.entries.remove(txid)?;
        self.unlink_relations(entry.txid());
        self.mining_order.remove(&MiningOrderKey::from(&entry));
        self.total_fee_atoms = self.total_fee_atoms.saturating_sub(entry.fee_atoms);
        self.total_raw_bytes = self.total_raw_bytes.saturating_sub(entry.raw_size_bytes());
        self.total_vbytes = self.total_vbytes.saturating_sub(entry.vsize_bytes());
        self.total_verification_work = self
            .total_verification_work
            .saturating_sub(entry.verification_work());
        Some(entry)
    }

    pub fn ordered_entries_iter(&self) -> impl Iterator<Item = &MempoolEntry> + '_ {
        self.mining_order
            .iter()
            .filter_map(|key| self.entries.get(&key.txid))
    }

    fn validate_entry<F>(
        &self,
        entry: &MempoolEntry,
        network: Network,
        spend_height: u64,
        trust_verified_signatures: bool,
        mut lookup: F,
    ) -> Result<u64, ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let fee = Self::validate_entry_context(
            entry,
            trust_verified_signatures,
            network,
            spend_height,
            |txid, output_index| {
                self.output_entry(txid, output_index, network, spend_height)
                    .or_else(|| lookup(txid, output_index))
            },
        )?;
        if Self::input_keys(&entry.transaction).any(|key| self.spent_inputs.contains_key(&key)) {
            return Err(ValidationError::MempoolConflict);
        }
        Ok(fee)
    }

    /// Full validation for unverified entries; for entries that already passed
    /// admission, everything except the (chainstate-independent) signatures.
    fn validate_entry_context<F>(
        entry: &MempoolEntry,
        trust_verified_signatures: bool,
        network: Network,
        spend_height: u64,
        lookup: F,
    ) -> Result<u64, ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        if trust_verified_signatures && entry.signatures_verified {
            revalidate_transaction_context_for_mempool(
                &entry.transaction,
                entry.fee_atoms,
                network,
                spend_height,
                lookup,
            )
        } else {
            validate_transaction_with_context_for_mempool(
                &entry.transaction,
                entry.fee_atoms,
                network,
                spend_height,
                lookup,
            )
        }
    }

    fn validate_package_limits(&self, entry: &MempoolEntry) -> Result<(), ValidationError> {
        let direct_parents = entry
            .transaction
            .inputs
            .iter()
            .map(|input| input.previous_txid)
            .filter(|parent| self.entries.contains_key(parent))
            .collect::<BTreeSet<_>>();
        let mut ancestors = BTreeSet::new();
        let mut stack = direct_parents.into_iter().collect::<Vec<_>>();
        while let Some(txid) = stack.pop() {
            if !ancestors.insert(txid) {
                continue;
            }
            if let Some(parents) = self.parents_by_txid.get(&txid) {
                stack.extend(parents.iter().copied());
            }
        }

        if ancestors.len().saturating_add(1) > self.limits.max_ancestor_count {
            return Err(ValidationError::MempoolPolicyLimit);
        }
        let ancestor_vbytes = ancestors.iter().fold(entry.vsize_bytes(), |total, txid| {
            total.saturating_add(
                self.entries
                    .get(txid)
                    .map(MempoolEntry::vsize_bytes)
                    .unwrap_or_default(),
            )
        });
        if ancestor_vbytes > self.limits.max_package_vbytes {
            return Err(ValidationError::MempoolPolicyLimit);
        }

        for ancestor in ancestors {
            let descendants = self.descendant_txids(&ancestor).unwrap_or_default();
            if descendants.len().saturating_add(2) > self.limits.max_descendant_count {
                return Err(ValidationError::MempoolPolicyLimit);
            }
            let descendant_vbytes = descendants.iter().fold(
                entry.vsize_bytes().saturating_add(
                    self.entries
                        .get(&ancestor)
                        .map(MempoolEntry::vsize_bytes)
                        .unwrap_or_default(),
                ),
                |total, txid| {
                    total.saturating_add(
                        self.entries
                            .get(txid)
                            .map(MempoolEntry::vsize_bytes)
                            .unwrap_or_default(),
                    )
                },
            );
            if descendant_vbytes > self.limits.max_package_vbytes {
                return Err(ValidationError::MempoolPolicyLimit);
            }
        }
        Ok(())
    }

    /// Admits one transaction after policy and chainstate validation.
    pub fn admit<F>(
        &mut self,
        entry: MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
    ) -> Result<[u8; 48], ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        self.admit_inner(entry, network, spend_height, lookup, false)
            .map(|(txid, _)| txid)
    }

    /// Admits one transaction like [`Self::admit`] and also returns any
    /// lower-feerate packages evicted to make room when the pool is full.
    pub fn admit_with_evictions<F>(
        &mut self,
        entry: MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
    ) -> Result<([u8; 48], Vec<MempoolRemoval>), ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        self.admit_inner(entry, network, spend_height, lookup, false)
    }

    /// Runs the exact validation phase used by normal admission but does not
    /// reserve inputs, insert the transaction, or update relay state.
    pub fn test_admit<F>(
        &self,
        entry: &MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
    ) -> Result<[u8; 48], ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        self.validate_admission(entry, network, spend_height, lookup, false)
            .map(|(txid, _)| txid)
    }

    /// Re-admits a disconnected transaction before normal mempool limits are
    /// enforced. The caller must invoke [`Self::trim_to_limits`] after the
    /// bounded reorg batch has been processed.
    pub fn admit_reorg<F>(
        &mut self,
        entry: MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
    ) -> Result<[u8; 48], ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        self.admit_inner(entry, network, spend_height, lookup, true)
            .map(|(txid, _)| txid)
    }

    fn admit_inner<F>(
        &mut self,
        mut entry: MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
        bypass_limits: bool,
    ) -> Result<([u8; 48], Vec<MempoolRemoval>), ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let (txid, victims) =
            self.validate_admission(&entry, network, spend_height, lookup, bypass_limits)?;
        entry.signatures_verified = true;
        let evicted = self.remove_transactions_with_reason(
            &victims,
            format!(
                "evicted by higher-feerate transaction {} (mempool full)",
                hex::encode(txid)
            ),
            Some(txid),
        );
        self.reserve_inputs(txid, &entry.transaction)?;
        self.insert_entry(txid, entry);
        self.note_relay_candidate(txid);
        self.invalidate_fingerprint();
        if dev::trace_logs_enabled() {
            let entry = self
                .entries
                .get(&txid)
                .expect("mempool entry just inserted");
            let summary = dev::summarize_transaction(&entry.transaction, Some(entry.fee_atoms));
            let _ = dev::append_log("mempool", &format!("admitted {summary}"));
        }
        Ok((txid, evicted))
    }

    /// Chooses the lowest-feerate packages to evict so `entry` fits.
    ///
    /// Returns an empty plan when the entry already fits. Otherwise each
    /// victim package (a transaction plus its mempool descendants) must have
    /// a strictly lower package feerate than `entry`, and no victim may be an
    /// ancestor of `entry`. If no such set frees enough room, admission is
    /// refused with [`ValidationError::MempoolPolicyLimit`], so a full pool
    /// only ever trades up and the floor rises with each eviction.
    fn eviction_plan(&self, entry: &MempoolEntry) -> Result<Vec<[u8; 48]>, ValidationError> {
        if !self.would_exceed_limits(entry) {
            return Ok(Vec::new());
        }
        let new_feerate = entry.feerate_atoms_per_vbyte();
        let mut protected = BTreeSet::new();
        for (parent, _) in Self::input_keys(&entry.transaction) {
            if self.entries.contains_key(&parent) && protected.insert(parent) {
                protected.extend(self.dependency_txids(&parent).unwrap_or_default());
            }
        }

        let mut victims = Vec::new();
        let mut victim_set = BTreeSet::new();
        let mut count = self.entries.len();
        let mut vbytes = self.total_vbytes;
        let mut raw_bytes = self.total_raw_bytes;
        let mut work = self.total_verification_work;
        let fits = |count: usize, vbytes: usize, raw_bytes: usize, work: usize| {
            count < self.limits.max_transactions
                && vbytes.saturating_add(entry.vsize_bytes()) <= self.limits.max_vbytes
                && raw_bytes
                    .checked_add(entry.raw_size_bytes())
                    .is_some_and(|n| n <= self.limits.max_vbytes.saturating_mul(4))
                && work
                    .checked_add(entry.verification_work())
                    .is_some_and(|n| n <= self.work_limit())
        };

        let mut packages_taken = 0usize;
        for key in self.mining_order.iter().rev().take(MAX_EVICTION_SCAN) {
            if packages_taken >= MAX_EVICTION_CANDIDATES
                || key.feerate_atoms_per_vbyte.0 >= new_feerate
            {
                break;
            }
            if victim_set.contains(&key.txid) || protected.contains(&key.txid) {
                continue;
            }
            let mut package = self.descendant_txids(&key.txid).unwrap_or_default();
            package.retain(|txid| !victim_set.contains(txid));
            package.push(key.txid);
            if package.iter().any(|txid| protected.contains(txid)) {
                continue;
            }
            let (mut fee, mut size) = (0u128, 0u128);
            for txid in &package {
                if let Some(member) = self.entries.get(txid) {
                    fee += u128::from(member.fee_atoms);
                    size += member.vsize_bytes() as u128;
                }
            }
            // Package feerate must be strictly below the newcomer's, compared
            // without division: fee / size < new_feerate.
            if fee >= u128::from(new_feerate).saturating_mul(size.max(1)) {
                continue;
            }
            // Descendants are listed before the transaction they spend; the
            // whole package is removed in one call either way.
            packages_taken += 1;
            for txid in package {
                if let Some(member) = self.entries.get(&txid) {
                    count -= 1;
                    vbytes = vbytes.saturating_sub(member.vsize_bytes());
                    raw_bytes = raw_bytes.saturating_sub(member.raw_size_bytes());
                    work = work.saturating_sub(member.verification_work());
                    victim_set.insert(txid);
                    victims.push(txid);
                }
            }
            if fits(count, vbytes, raw_bytes, work) {
                return Ok(victims);
            }
        }
        Err(ValidationError::MempoolPolicyLimit)
    }

    fn validate_admission<F>(
        &self,
        entry: &MempoolEntry,
        network: Network,
        spend_height: u64,
        lookup: F,
        bypass_limits: bool,
    ) -> Result<([u8; 48], Vec<[u8; 48]>), ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let txid = entry.txid();
        if self.entries.contains_key(&txid) {
            return Err(ValidationError::MempoolConflict);
        }
        if entry.verification_work() == usize::MAX {
            return Err(ValidationError::InvalidWitness);
        }
        // Capacity is decided before signature and chainstate validation so a
        // full pool rejects cheap-to-send spam without verifying it. The plan
        // relies on the claimed fee, which validate_entry confirms below.
        let victims = if bypass_limits {
            Vec::new()
        } else {
            self.eviction_plan(entry)?
        };
        self.validate_package_limits(entry)?;
        // Admission never trusts a caller-supplied entry's verification flag.
        self.validate_entry(entry, network, spend_height, false, lookup)?;
        let mut unique_inputs = BTreeSet::new();
        if Self::input_keys(&entry.transaction).any(|key| !unique_inputs.insert(key)) {
            return Err(ValidationError::MempoolConflict);
        }
        Ok((txid, victims))
    }

    pub fn admit_many<F>(
        &mut self,
        entries: Vec<MempoolEntry>,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<Vec<[u8; 48]>, ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let mut txids = Vec::with_capacity(entries.len());
        for entry in entries {
            let txid = self.admit(entry, network, spend_height, &mut lookup)?;
            txids.push(txid);
        }
        Ok(txids)
    }

    /// Inserts an entry that a devtools harness has already validated.
    ///
    /// This retains duplicate, capacity, input-conflict, ordering, accounting,
    /// and fingerprint behavior while deliberately skipping cryptographic and
    /// chainstate validation. Production admission must use [`Self::admit`].
    #[cfg(any(test, feature = "devtools"))]
    #[doc(hidden)]
    pub fn dev_insert_prevalidated(
        &mut self,
        entry: MempoolEntry,
    ) -> Result<[u8; 48], ValidationError> {
        let txid = entry.txid();
        if self.entries.contains_key(&txid) || self.would_exceed_limits(&entry) {
            return Err(if self.entries.contains_key(&txid) {
                ValidationError::MempoolConflict
            } else {
                ValidationError::MempoolPolicyLimit
            });
        }
        self.validate_package_limits(&entry)?;
        self.reserve_inputs(txid, &entry.transaction)?;
        self.insert_entry(txid, entry);
        self.note_relay_candidate(txid);
        self.invalidate_fingerprint();
        Ok(txid)
    }

    /// Revalidates the mempool after the chain tip changes.
    ///
    /// PERFORMANCE: Revalidation is bulk work triggered on tip changes, so it
    /// avoids repeated logging and reuses the caller's UTXO lookup closure.
    pub fn revalidate<F>(
        &mut self,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Vec<MempoolRemoval>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let mut current = std::mem::take(&mut self.entries);
        let original_txids = current.keys().copied().collect::<BTreeSet<_>>();
        let ordered_txids = Self::topological_txids(&current);
        self.reset_derived_state();
        let before = current.len();
        let mut removals = Vec::new();
        for txid in ordered_txids {
            let Some(entry) = current.remove(&txid) else {
                continue;
            };
            match self
                .validate_entry(&entry, network, spend_height, true, &mut lookup)
                .and_then(|_| self.validate_package_limits(&entry))
            {
                Ok(_) => match self.reserve_inputs(txid, &entry.transaction) {
                    Ok(()) => self.insert_entry(txid, entry),
                    Err(err) => removals.push(MempoolRemoval {
                        entry,
                        reason: err.to_string(),
                        related_txid: None,
                    }),
                },
                Err(err) => {
                    let removed_parent = entry
                        .transaction
                        .inputs
                        .iter()
                        .map(|input| input.previous_txid)
                        .find(|parent| {
                            original_txids.contains(parent) && !self.entries.contains_key(parent)
                        });
                    removals.push(MempoolRemoval {
                        entry,
                        reason: removed_parent.map_or_else(
                            || err.to_string(),
                            |parent| {
                                format!(
                                    "ancestor {} was removed while revalidating the mempool",
                                    hex::encode(parent)
                                )
                            },
                        ),
                        related_txid: removed_parent,
                    });
                }
            }
        }
        self.invalidate_fingerprint();
        let kept = self.entries.len();
        let dropped = before.saturating_sub(kept);
        if dropped > 0 || dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "mempool",
                &format!("revalidated kept={kept} dropped={dropped}"),
            );
        }
        removals
    }

    fn topological_txids(entries: &BTreeMap<[u8; 48], MempoolEntry>) -> Vec<[u8; 48]> {
        let mut indegree = entries
            .keys()
            .map(|txid| (*txid, 0usize))
            .collect::<BTreeMap<_, _>>();
        let mut children = BTreeMap::<[u8; 48], BTreeSet<[u8; 48]>>::new();
        for (txid, entry) in entries {
            let parents = entry
                .transaction
                .inputs
                .iter()
                .map(|input| input.previous_txid)
                .filter(|parent| entries.contains_key(parent))
                .collect::<BTreeSet<_>>();
            indegree.insert(*txid, parents.len());
            for parent in parents {
                children.entry(parent).or_default().insert(*txid);
            }
        }

        let mut ready = indegree
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(txid, _)| MiningOrderKey::from(entries.get(txid).expect("ready entry exists")))
            .collect::<BTreeSet<_>>();
        let mut ordered = Vec::with_capacity(entries.len());
        while let Some(key) = ready.iter().next().copied() {
            ready.remove(&key);
            let txid = key.txid;
            ordered.push(txid);
            if let Some(tx_children) = children.get(&txid) {
                for child in tx_children {
                    let Some(degree) = indegree.get_mut(child) else {
                        continue;
                    };
                    *degree = degree.saturating_sub(1);
                    if *degree == 0 {
                        ready.insert(MiningOrderKey::from(
                            entries.get(child).expect("child entry exists"),
                        ));
                    }
                }
            }
        }

        if ordered.len() != entries.len() {
            let emitted = ordered.iter().copied().collect::<BTreeSet<_>>();
            ordered.extend(
                entries
                    .keys()
                    .filter(|txid| !emitted.contains(*txid))
                    .copied(),
            );
        }
        ordered
    }

    pub fn output_entry(
        &self,
        txid: &[u8; 48],
        output_index: u32,
        network: Network,
        spend_height: u64,
    ) -> Option<UtxoEntry> {
        let entry = self.entries.get(txid)?;
        let output = entry.transaction.outputs.get(output_index as usize)?;
        Some(UtxoEntry::new(
            network,
            *txid,
            output_index,
            output.value_atoms,
            output.locking_script.clone(),
            spend_height,
            false,
        ))
    }

    pub fn transaction_fee_from_view<F>(
        &self,
        tx: &Transaction,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Option<u64>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        if tx.is_coinbase() {
            return None;
        }
        let input_total = tx.inputs.iter().try_fold(0u64, |total, input| {
            let utxo = self
                .output_entry(
                    &input.previous_txid,
                    input.output_index,
                    network,
                    spend_height,
                )
                .or_else(|| lookup(&input.previous_txid, input.output_index))?;
            total.checked_add(utxo.value_atoms)
        })?;
        input_total.checked_sub(tx.checked_output_value_atoms()?)
    }

    pub fn contains(&self, txid: &[u8; 48]) -> bool {
        self.entries.contains_key(txid)
    }

    /// Returns the existing mempool transaction that spends any of the same
    /// inputs. This is used to explain reorg readmission failures to operators
    /// and wallets; normal admission still relies on the indexed input set.
    pub fn conflicting_txid(&self, transaction: &Transaction) -> Option<[u8; 48]> {
        let input_keys = Self::input_keys(transaction).collect::<BTreeSet<_>>();
        if input_keys
            .iter()
            .all(|key| !self.spent_inputs.contains_key(key))
        {
            return None;
        }
        input_keys
            .iter()
            .find_map(|key| self.spent_inputs.get(key).copied())
    }

    /// Returns a conflicting first-seen transaction only after the rejected
    /// candidate independently passes the normal transaction and chain-view
    /// checks. This prevents malformed relay traffic from becoming durable
    /// double-spend evidence.
    pub fn validated_conflict<F>(
        &self,
        entry: &MempoolEntry,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<Option<[u8; 48]>, ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let Some(conflicting_txid) = self.conflicting_txid(&entry.transaction) else {
            return Ok(None);
        };
        if conflicting_txid == entry.txid() {
            return Ok(None);
        }
        validate_transaction_with_context_for_mempool(
            &entry.transaction,
            entry.fee_atoms,
            network,
            spend_height,
            |txid, output_index| {
                self.output_entry(txid, output_index, network, spend_height)
                    .or_else(|| lookup(txid, output_index))
            },
        )?;
        Ok(Some(conflicting_txid))
    }

    pub fn transaction(&self, txid: &[u8; 48]) -> Option<Transaction> {
        self.entries
            .get(txid)
            .map(|entry| entry.transaction.as_ref().clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn transactions(&self) -> Vec<Transaction> {
        self.entries
            .values()
            .map(|entry| entry.transaction.as_ref().clone())
            .collect()
    }

    pub fn entry(&self, txid: &[u8; 48]) -> Option<MempoolEntry> {
        self.entries.get(txid).cloned()
    }

    pub fn entries(&self) -> Vec<MempoolEntry> {
        self.entries.values().cloned().collect()
    }

    pub fn txids(&self) -> Vec<[u8; 48]> {
        self.entries.keys().copied().collect()
    }

    pub(crate) fn relay_snapshot_since(&self, cursor: Option<u64>) -> MempoolRelaySnapshot {
        let current_generation = self.relay_generation;
        let oldest_retained_generation = self
            .relay_journal
            .front()
            .map(|(generation, _)| *generation)
            .unwrap_or_else(|| current_generation.saturating_add(1));
        let can_serve_delta = cursor.is_some_and(|cursor| {
            cursor <= current_generation && cursor.saturating_add(1) >= oldest_retained_generation
        });

        if !can_serve_delta {
            return MempoolRelaySnapshot {
                generation: current_generation,
                txids: self.txids(),
                full: true,
            };
        }

        let cursor = cursor.expect("delta relay snapshot requires a cursor");
        let mut seen = BTreeSet::new();
        let txids = self
            .relay_journal
            .iter()
            .filter_map(|(generation, txid)| {
                (*generation > cursor && self.entries.contains_key(txid) && seen.insert(*txid))
                    .then_some(*txid)
            })
            .collect();
        MempoolRelaySnapshot {
            generation: current_generation,
            txids,
            full: false,
        }
    }

    pub fn valid_transactions<F>(
        &self,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<(Vec<Transaction>, u64), ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let (entries, fees) =
            self.validated_entries(network, spend_height, |txid, output_index| {
                lookup(txid, output_index)
            })?;
        Ok((
            entries
                .into_iter()
                .map(|entry| Arc::unwrap_or_clone(entry.transaction))
                .collect(),
            fees,
        ))
    }

    pub fn validated_entries<F>(
        &self,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<(Vec<MempoolEntry>, u64), ValidationError>
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let mut entries = Vec::with_capacity(self.mining_order.len());
        let mut fees = 0u64;
        for txid in Self::topological_txids(&self.entries) {
            let entry = self.entries.get(&txid).expect("mempool entry exists");
            let fee = Self::validate_entry_context(
                entry,
                true,
                network,
                spend_height,
                |txid, output_index| {
                    self.output_entry(txid, output_index, network, spend_height)
                        .or_else(|| lookup(txid, output_index))
                },
            )?;
            fees = fees.saturating_add(fee);
            entries.push(entry.clone());
        }
        Ok((entries, fees))
    }

    pub fn validated_entries_for_mining<F>(
        &self,
        network: Network,
        spend_height: u64,
        mut lookup: F,
    ) -> (Vec<MempoolEntry>, u64, usize)
    where
        F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
    {
        let mut entries = Vec::with_capacity(self.mining_order.len());
        let mut fees = 0u64;
        let mut skipped = 0usize;
        for txid in Self::topological_txids(&self.entries) {
            let entry = self.entries.get(&txid).expect("mempool entry exists");
            match Self::validate_entry_context(
                entry,
                true,
                network,
                spend_height,
                |txid, output_index| {
                    self.output_entry(txid, output_index, network, spend_height)
                        .or_else(|| lookup(txid, output_index))
                },
            ) {
                Ok(fee) => {
                    fees = fees.saturating_add(fee);
                    entries.push(entry.clone());
                }
                Err(_) => {
                    skipped = skipped.saturating_add(1);
                }
            }
        }
        (entries, fees, skipped)
    }

    pub fn total_fee_atoms(&self) -> u64 {
        self.total_fee_atoms
    }

    pub fn total_raw_bytes(&self) -> usize {
        self.total_raw_bytes
    }

    pub fn entries_iter(&self) -> impl Iterator<Item = &MempoolEntry> + '_ {
        self.entries.values()
    }

    pub fn entry_ref(&self, txid: &[u8; 48]) -> Option<&MempoolEntry> {
        self.entries.get(txid)
    }

    pub fn dependency_txids(&self, target: &[u8; 48]) -> Option<Vec<[u8; 48]>> {
        if !self.entries.contains_key(target) {
            return None;
        }
        let mut visited = BTreeSet::new();
        let mut stack = self
            .parents_by_txid
            .get(target)
            .map(|parents| parents.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        while let Some(txid) = stack.pop() {
            if !visited.insert(txid) {
                continue;
            }
            if let Some(parents) = self.parents_by_txid.get(&txid) {
                stack.extend(parents.iter().copied());
            }
        }
        Some(visited.into_iter().collect())
    }

    pub fn descendant_txids(&self, target: &[u8; 48]) -> Option<Vec<[u8; 48]>> {
        if !self.entries.contains_key(target) {
            return None;
        }
        let mut visited = BTreeSet::new();
        let mut stack = self
            .children_by_txid
            .get(target)
            .map(|children| children.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        while let Some(txid) = stack.pop() {
            if !visited.insert(txid) {
                continue;
            }
            if let Some(children) = self.children_by_txid.get(&txid) {
                stack.extend(children.iter().copied());
            }
        }
        Some(visited.into_iter().collect())
    }

    pub fn spent_inputs_snapshot(&self) -> Vec<([u8; 48], u32)> {
        self.spent_inputs.keys().copied().collect()
    }

    pub fn spending_txid(&self, previous_txid: &[u8; 48], output_index: u32) -> Option<[u8; 48]> {
        self.spent_inputs
            .get(&(*previous_txid, output_index))
            .copied()
    }

    pub fn fingerprint(&self, network: Network) -> [u8; 32] {
        if let Some(cache) = self
            .fingerprint_cache
            .read()
            .expect("mempool fingerprint cache poisoned")
            .as_ref()
        {
            if cache.network == network {
                return cache.fingerprint;
            }
        }

        let mut preimage = Vec::with_capacity(
            network.id().len()
                + 16
                + self.entries.len().saturating_mul(48)
                + self.spent_inputs.len().saturating_mul(52),
        );
        preimage.extend_from_slice(network.id().as_bytes());
        preimage.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        preimage.extend_from_slice(&self.total_fee_atoms.to_be_bytes());
        for txid in self.entries.keys() {
            preimage.extend_from_slice(txid);
        }
        for (txid, output_index) in self.spent_inputs.keys() {
            preimage.extend_from_slice(txid);
            preimage.extend_from_slice(&output_index.to_be_bytes());
        }
        let fingerprint = sha3_256(&preimage);
        *self
            .fingerprint_cache
            .write()
            .expect("mempool fingerprint cache poisoned") = Some(MempoolFingerprintCache {
            network,
            fingerprint,
        });
        fingerprint
    }

    pub fn remove_block_transactions(
        &mut self,
        block: &atho_core::block::Block,
    ) -> Vec<MempoolRemoval> {
        let txids = block
            .transactions
            .iter()
            .map(Transaction::txid)
            .collect::<Vec<_>>();
        self.remove_transactions_with_reason(
            &txids,
            format!(
                "confirmed in block {}",
                hex::encode(block.header.block_hash())
            ),
            Some(block.header.block_hash()),
        )
    }

    pub fn remove_transactions(&mut self, txids: &[[u8; 48]]) -> Vec<MempoolRemoval> {
        self.remove_transactions_with_reason(txids, String::from("removed"), None)
    }

    pub fn remove_confirmed_transactions(
        &mut self,
        txids: &[[u8; 48]],
        block_hash: [u8; 48],
    ) -> Vec<MempoolRemoval> {
        self.remove_transactions_with_reason(
            txids,
            format!("confirmed in block {}", hex::encode(block_hash)),
            Some(block_hash),
        )
    }

    fn remove_transactions_with_reason(
        &mut self,
        txids: &[[u8; 48]],
        reason: String,
        related_txid: Option<[u8; 48]>,
    ) -> Vec<MempoolRemoval> {
        let mut removed_any = false;
        let mut removals = Vec::new();
        for txid in txids {
            if let Some(entry) = self.remove_entry(txid) {
                self.release_inputs(*txid, &entry.transaction);
                removed_any = true;
                removals.push(MempoolRemoval {
                    entry,
                    reason: reason.clone(),
                    related_txid,
                });
            }
        }
        if removed_any {
            self.invalidate_fingerprint();
        }
        removals
    }

    pub fn trim_to_limits(&mut self) -> Vec<MempoolRemoval> {
        let mut removals = Vec::new();
        while self.exceeds_limits() {
            let Some(txid) = self.mining_order.iter().next_back().map(|key| key.txid) else {
                break;
            };
            let mut package = self.descendant_txids(&txid).unwrap_or_default();
            package.push(txid);
            package.reverse();
            removals.extend(self.remove_transactions_with_reason(
                &package,
                String::from("evicted after reorg to enforce mempool limits"),
                Some(txid),
            ));
        }
        removals
    }

    #[cfg(test)]
    pub(crate) fn insert_unchecked(&mut self, entry: MempoolEntry) {
        let txid = entry.txid();
        if let Some(previous) = self.entries.insert(txid, entry) {
            self.release_inputs(txid, &previous.transaction);
        }
        self.rebuild_derived_state_from_entries();
        self.invalidate_fingerprint();
    }
}

impl MempoolLimits {
    fn normalized(self) -> Self {
        Self {
            max_transactions: self.max_transactions.max(1),
            max_vbytes: self.max_vbytes.max(1),
            max_ancestor_count: self.max_ancestor_count.max(1),
            max_descendant_count: self.max_descendant_count.max(1),
            max_package_vbytes: self.max_package_vbytes.max(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::address::public_key_digest;
    use atho_core::consensus::rules::TRANSACTION_VERSION_V1;
    use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::constants::DUST_RELAY_VALUE_ATOMS;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use atho_crypto::falcon::{generate_from_seed, sign};

    fn test_lock(network: Network) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-mempool-test").expect("falcon keypair");
        atho_core::address::falcon_locking_script(&public_key_digest(
            network,
            &keypair.public_key.0,
        ))
        .to_vec()
    }

    fn alternate_lock(network: Network) -> Vec<u8> {
        let keypair = generate_from_seed(b"atho-mempool-output").expect("falcon keypair");
        atho_core::address::falcon_locking_script(&public_key_digest(
            network,
            &keypair.public_key.0,
        ))
        .to_vec()
    }

    fn graph_transaction(
        previous_txid: [u8; 48],
        output_index: u32,
        output_count: usize,
    ) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                output_index,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x41; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: (0..output_count)
                .map(|_| TxOutput {
                    value_atoms: DUST_RELAY_VALUE_ATOMS,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[0x42; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                })
                .collect(),
            lock_time: 0,
            witness: TxWitness {
                signature: vec![0; atho_core::constants::FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![0; atho_core::constants::FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0; 2],
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        }
    }

    #[test]
    fn aswb_work_counters_follow_insert_remove_rebuild_and_reject_overflow() {
        let mut pool = Mempool::new();
        assert_eq!(
            pool.work_limit() as u128,
            ((pool.limits.max_vbytes as u128) * 31_000).div_ceil(1_000_000)
        );
        let lattice = MempoolEntry::new(graph_transaction([0x51; 48], 0, 1), 5_000);
        let mut tx = graph_transaction([0x52; 48], 0, 1);
        tx.witness = TxWitness {
            signature: vec![0; atho_core::constants::SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
            pubkey: vec![0; atho_core::constants::SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [0; 2],
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let hash = MempoolEntry::new(tx, 5_000);
        let hash_id = hash.txid();
        assert_eq!(lattice.verification_work(), 1);
        assert_eq!(hash.verification_work(), 64);
        pool.insert_unchecked(lattice.clone());
        pool.insert_unchecked(hash);
        assert_eq!(pool.total_verification_work(), 65);
        pool.rebuild_derived_state_from_entries();
        assert_eq!(pool.total_verification_work(), 65);
        pool.remove_entry(&hash_id).unwrap();
        assert_eq!(pool.total_verification_work(), 1);
        pool.total_verification_work = usize::MAX;
        assert!(pool.would_exceed_limits(&lattice));
    }

    #[test]
    fn relay_journal_returns_deltas_and_falls_back_after_cursor_expires() {
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 2,
            ..MempoolLimits::default()
        });
        let mut txids = Vec::new();
        for marker in 1..=3u8 {
            let entry = MempoolEntry::new(graph_transaction([marker; 48], 0, 1), marker as u64);
            let txid = entry.txid();
            mempool.insert_unchecked(entry);
            mempool.note_relay_candidate(txid);
            txids.push(txid);
        }

        let delta = mempool.relay_snapshot_since(Some(1));
        assert!(!delta.full);
        assert_eq!(delta.generation, 3);
        assert_eq!(delta.txids, txids[1..]);

        let expired = mempool.relay_snapshot_since(Some(0));
        assert!(expired.full);
        assert_eq!(expired.generation, 3);
        assert_eq!(expired.txids.len(), 3);
    }

    fn witness_bytes_for_tx(network: Network, tx: &Transaction) -> Vec<u8> {
        witness_bytes_for_seed(network, tx, b"atho-mempool-test")
    }

    fn witness_bytes_for_seed(network: Network, tx: &Transaction, seed: &[u8]) -> Vec<u8> {
        witness_bytes_signing_digest_of(network, network, tx, seed)
    }

    /// Builds a well-formed witness whose signature covers `digest_network`'s
    /// signing digest; a mismatch yields a structurally valid bad signature.
    fn witness_bytes_signing_digest_of(
        _network: Network,
        digest_network: Network,
        tx: &Transaction,
        seed: &[u8],
    ) -> Vec<u8> {
        // Key generation dominates signing; reuse the common test key.
        static DEFAULT_KEY: std::sync::OnceLock<atho_crypto::falcon::FalconKeypair> =
            std::sync::OnceLock::new();
        let generated;
        let keypair = if seed == b"atho-mempool-test" {
            DEFAULT_KEY.get_or_init(|| generate_from_seed(seed).expect("falcon keypair"))
        } else {
            generated = generate_from_seed(seed).expect("falcon keypair");
            &generated
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(digest_network, tx),
        )
        .expect("falcon signature")
        .0;
        let pubkey = keypair.public_key.0.clone();
        let txid = tx.txid();
        let staged = TxWitness {
            signature: signature.clone(),
            pubkey: pubkey.clone(),
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: crate::validation::derive_sig_ref_short(
                        &txid,
                        &signature,
                        index as u32,
                    ),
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
            pubkey: pubkey.clone(),
            input_refs: (0..tx.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: crate::validation::derive_sig_ref_short(
                        &txid,
                        &signature,
                        index as u32,
                    ),
                    witness_commit_ref: crate::validation::derive_witness_commit_ref(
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

    #[test]
    fn mempool_admits_valid_transactions() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [2; 48],
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: alternate_lock(Network::Mainnet),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };

        let txid = mempool
            .admit(
                MempoolEntry::new(tx, 10_000),
                Network::Mainnet,
                0,
                |_, _| None,
            )
            .expect_err("missing utxo should fail");

        assert_eq!(txid, ValidationError::MissingUtxo);
    }

    #[test]
    fn failed_admission_never_reserves_inputs_or_changes_relay_accounting() {
        let network = Network::Regnet;
        let lock = test_lock(network);
        let utxo = UtxoEntry::new(network, [0xc1; 48], 0, 100_000, lock.clone(), 1, false);
        let build = |amount| {
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: utxo.txid,
                    output_index: 0,
                    unlocking_script: lock.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: amount,
                    locking_script: lock.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            tx.witness = witness_bytes_for_tx(network, &tx);
            tx
        };
        let tx = build(90_000);
        let mut pool = Mempool::new();
        let before = pool.fingerprint(network);
        let generation = pool.relay_generation;
        for (claimed_fee, missing) in [(9_999, false), (10_001, false), (10_000, true)] {
            assert!(pool
                .admit(
                    MempoolEntry::new(tx.clone(), claimed_fee),
                    network,
                    10,
                    |_, _| (!missing).then_some(utxo.clone())
                )
                .is_err());
            assert!(pool.is_empty());
            assert!(pool.spent_inputs_snapshot().is_empty());
            assert_eq!(pool.total_fee_atoms(), 0);
            assert_eq!(pool.total_raw_bytes(), 0);
            assert_eq!(pool.relay_generation, generation);
            assert_eq!(pool.fingerprint(network), before);
        }
        let accepted = pool
            .admit(
                MempoolEntry::new(tx.clone(), 10_000),
                network,
                10,
                |_, _| Some(utxo.clone()),
            )
            .unwrap();
        let before_conflict = pool.fingerprint(network);
        let generation = pool.relay_generation;
        assert_eq!(
            pool.admit(
                MempoolEntry::new(build(80_000), 20_000),
                network,
                10,
                |_, _| Some(utxo.clone())
            ),
            Err(ValidationError::MempoolConflict)
        );
        assert_eq!(pool.transaction(&accepted), Some(tx));
        assert_eq!(pool.fingerprint(network), before_conflict);
        assert_eq!(pool.relay_generation, generation);
        assert_eq!(pool.spending_txid(&utxo.txid, 0), Some(accepted));
    }

    #[test]
    fn mempool_rejects_transactions_below_consensus_fee_floor() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let utxo = UtxoEntry::new(
            Network::Mainnet,
            [3; 48],
            0,
            10_000,
            spend_lock.clone(),
            1,
            false,
        );
        let template = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: alternate_lock(Network::Mainnet),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let template = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &template),
            ..template
        };
        let minimum_fee_atoms = minimum_required_fee_atoms(Network::Mainnet, &template);
        let (tx, fee_atoms) = (1..=128u64)
            .find_map(|delta| {
                let candidate_fee_atoms = minimum_fee_atoms.saturating_sub(delta);
                let tx = Transaction {
                    outputs: vec![TxOutput {
                        value_atoms: utxo.value_atoms.saturating_sub(candidate_fee_atoms),
                        locking_script: alternate_lock(Network::Mainnet),
                    }],
                    ..Transaction {
                        witness: vec![],
                        ..template.clone()
                    }
                };
                let tx = Transaction {
                    witness: witness_bytes_for_tx(Network::Mainnet, &tx),
                    ..tx
                };
                (candidate_fee_atoms < minimum_required_fee_atoms(Network::Mainnet, &tx))
                    .then_some((tx, candidate_fee_atoms))
            })
            .expect("construct below-floor transaction");

        let err = mempool
            .admit(
                MempoolEntry::new(tx, fee_atoms),
                Network::Mainnet,
                10,
                |txid, output_index| {
                    ((*txid == utxo.txid) && (output_index == utxo.output_index))
                        .then_some(utxo.clone())
                },
            )
            .expect_err("below-floor fee should be rejected");
        assert_eq!(err, ValidationError::FeeBelowMinimum);
    }

    #[test]
    fn mempool_rejects_conflicts() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [2; 48],
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: alternate_lock(Network::Mainnet),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };

        let _ = mempool.spent_inputs.insert(([2; 48], 0), [9; 48]);
        assert_eq!(
            mempool
                .reserve_inputs(tx.txid(), &tx)
                .expect_err("conflict should fail"),
            ValidationError::MempoolConflict
        );
        assert_eq!(mempool.spending_txid(&[2; 48], 0), Some([9; 48]));
    }

    #[test]
    fn admission_enforces_first_seen_without_replacement() {
        let network = Network::Regnet;
        let spend_lock = test_lock(network);
        let utxo = UtxoEntry::new(
            network,
            [0x2a; 48],
            0,
            100_000,
            spend_lock.clone(),
            1,
            false,
        );
        let build_spend = |value_atoms, lock_time| {
            let unsigned = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: utxo.txid,
                    output_index: utxo.output_index,
                    unlocking_script: spend_lock.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms,
                    locking_script: alternate_lock(network),
                }],
                lock_time,
                witness: vec![],
            };
            let signed = Transaction {
                witness: witness_bytes_for_tx(network, &unsigned),
                ..unsigned
            };
            let fee = utxo.value_atoms.saturating_sub(value_atoms);
            (signed, fee)
        };
        let (first, first_fee) = build_spend(90_000, 0);
        let (replacement, replacement_fee) = build_spend(80_000, 1);
        let mut mempool = Mempool::new();
        let lookup = |txid: &[u8; 48], output_index| {
            ((*txid == utxo.txid) && output_index == utxo.output_index).then_some(utxo.clone())
        };

        let first_txid = mempool
            .admit(MempoolEntry::new(first, first_fee), network, 10, lookup)
            .expect("first transaction should be admitted");
        assert_eq!(
            mempool
                .validated_conflict(
                    &MempoolEntry::new(replacement.clone(), replacement_fee),
                    network,
                    10,
                    lookup,
                )
                .expect("valid conflicting transaction should be classified"),
            Some(first_txid)
        );
        let mut malformed_replacement = replacement.clone();
        malformed_replacement.witness[0] ^= 0x80;
        assert!(mempool
            .validated_conflict(
                &MempoolEntry::new(malformed_replacement, replacement_fee),
                network,
                10,
                lookup,
            )
            .is_err());
        let error = mempool
            .admit(
                MempoolEntry::new(replacement, replacement_fee),
                network,
                10,
                lookup,
            )
            .expect_err("a later double spend must not replace the first transaction");

        assert_eq!(error, ValidationError::MempoolConflict);
        assert_eq!(mempool.txids(), vec![first_txid]);
        assert_eq!(mempool.spending_txid(&utxo.txid, 0), Some(first_txid));
    }

    #[test]
    fn package_admission_and_revalidation_keep_parent_before_child() {
        let network = Network::Regnet;
        let parent_lock = test_lock(network);
        let child_lock = alternate_lock(network);
        let chain_utxo = UtxoEntry::new(
            network,
            [0x71; 48],
            0,
            100_000,
            parent_lock.clone(),
            1,
            false,
        );
        let unsigned_parent = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: chain_utxo.txid,
                output_index: 0,
                unlocking_script: parent_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 90_000,
                locking_script: child_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let parent = Transaction {
            witness: witness_bytes_for_tx(network, &unsigned_parent),
            ..unsigned_parent
        };

        let unsigned_child = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: parent.txid(),
                output_index: 0,
                unlocking_script: child_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 80_000,
                locking_script: test_lock(network),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let child = Transaction {
            witness: witness_bytes_for_seed(network, &unsigned_child, b"atho-mempool-output"),
            ..unsigned_child
        };
        let parent_txid = parent.txid();
        let child_txid = child.txid();
        let mut mempool = Mempool::new();
        let lookup = |txid: &[u8; 48], output_index| {
            ((*txid == chain_utxo.txid) && output_index == 0).then_some(chain_utxo.clone())
        };

        mempool
            .admit_reorg(MempoolEntry::new(parent, 10_000), network, 200, lookup)
            .expect("reorg parent should be restored");
        mempool
            .admit_reorg(MempoolEntry::new(child, 10_000), network, 200, lookup)
            .expect("reorg child should resolve its unconfirmed parent output");

        assert_eq!(
            mempool.dependency_txids(&child_txid),
            Some(vec![parent_txid])
        );
        assert!(mempool.revalidate(network, 201, lookup).is_empty());
        let (entries, fees) = mempool
            .validated_entries(network, 201, lookup)
            .expect("restored package should remain valid");
        assert_eq!(
            entries.iter().map(MempoolEntry::txid).collect::<Vec<_>>(),
            vec![parent_txid, child_txid]
        );
        assert_eq!(fees, 20_000);

        let removals = mempool.revalidate(network, 202, |_, _| None);
        assert!(mempool.is_empty());
        assert_eq!(removals.len(), 2);
        let child_removal = removals
            .iter()
            .find(|removal| removal.entry.txid() == child_txid)
            .expect("child removal");
        assert_eq!(child_removal.related_txid, Some(parent_txid));
        assert!(child_removal.reason.contains("ancestor"));
    }

    #[test]
    fn revalidation_removes_spend_that_becomes_coinbase_immature() {
        let network = Network::Regnet;
        let spend_lock = test_lock(network);
        let coinbase =
            UtxoEntry::coinbase(network, [0x91; 48], 0, 100_000, spend_lock.clone(), 100);
        let unsigned = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: coinbase.txid,
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 90_000,
                locking_script: alternate_lock(network),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let transaction = Transaction {
            witness: witness_bytes_for_tx(network, &unsigned),
            ..unsigned
        };
        let txid = transaction.txid();
        let lookup = |previous_txid: &[u8; 48], output_index| {
            ((*previous_txid == coinbase.txid) && output_index == 0).then_some(coinbase.clone())
        };
        let mut mempool = Mempool::new();
        mempool
            .admit(MempoolEntry::new(transaction, 10_000), network, 299, lookup)
            .expect("200-confirmation coinbase spend should be admitted");

        let removals = mempool.revalidate(network, 298, lookup);
        assert!(!mempool.contains(&txid));
        assert_eq!(removals.len(), 1);
        assert!(removals[0].reason.contains("insufficient confirmations"));
    }

    #[test]
    fn mempool_rejects_same_txid_witness_variants_without_replacement() {
        let mut mempool = Mempool::new();
        let base = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x31; 48],
                output_index: 0,
                unlocking_script: test_lock(Network::Regnet),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: alternate_lock(Network::Regnet),
            }],
            lock_time: 0,
            witness: vec![0x41],
        };
        let variant = Transaction {
            witness: vec![0x42],
            ..base.clone()
        };
        let txid = base.txid();
        let original_wtxid = base.wtxid();
        assert_eq!(txid, variant.txid());
        assert_ne!(original_wtxid, variant.wtxid());
        mempool.insert_unchecked(MempoolEntry::new(base, 600));

        assert_eq!(
            mempool
                .admit(
                    MempoolEntry::new(variant, 600),
                    Network::Regnet,
                    1,
                    |_, _| None,
                )
                .expect_err("same base transaction must not replace its witness variant"),
            ValidationError::MempoolConflict
        );
        assert_eq!(mempool.len(), 1);
        assert_eq!(
            mempool.entry(&txid).expect("original entry").wtxid(),
            original_wtxid
        );
    }

    #[test]
    fn mempool_rejects_new_entries_when_transaction_cap_is_reached() {
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 1,
            max_vbytes: usize::MAX,
            ..MempoolLimits::default()
        });
        let tx = graph_transaction([2; 48], 0, 1);
        mempool.insert_unchecked(MempoolEntry::new(tx.clone(), 1_000));

        let second_tx = Transaction { lock_time: 1, ..tx };

        let err = mempool
            .admit(
                MempoolEntry::new(second_tx, 1_000),
                Network::Mainnet,
                0,
                |_, _| None,
            )
            .expect_err("full mempool should reject before expensive validation");
        assert_eq!(err, ValidationError::MempoolPolicyLimit);
    }

    /// Signed one-in/one-out spend of `[marker; 48]:0` paying the policy
    /// minimum plus `extra_per_vbyte`, with the matching funding UTXO.
    fn signed_spend(marker: u8, extra_per_vbyte: u64) -> (MempoolEntry, UtxoEntry) {
        let network = Network::Mainnet;
        let unsigned = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [marker; 48],
                output_index: 0,
                unlocking_script: test_lock(network),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_000,
                locking_script: alternate_lock(network),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(network, &unsigned),
            ..unsigned
        };
        let fee = minimum_required_fee_atoms(network, &tx)
            .saturating_add(tx.vsize_bytes() as u64 * extra_per_vbyte);
        let utxo = UtxoEntry::new(
            network,
            [marker; 48],
            0,
            7_000u64.saturating_add(fee),
            test_lock(network),
            0,
            false,
        );
        (MempoolEntry::new(tx, fee), utxo)
    }

    /// Release-mode timing probe for per-block mempool work. Run with:
    /// cargo test --release -p atho-node --lib mempool_revalidation_cost -- --ignored --nocapture
    /// Set ATHO_SIGNATURE_CACHE_ENTRIES=1024 to reproduce a thrashing cache.
    #[test]
    #[ignore]
    fn mempool_revalidation_cost() {
        let network = Network::Mainnet;
        let count: usize = std::env::var("ATHO_BENCH_MEMPOOL_TXS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(4_000);
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: count * 2,
            max_vbytes: usize::MAX / 8,
            ..MempoolLimits::default()
        });
        let (spend_lock, pay_lock) = (test_lock(network), alternate_lock(network));
        let mut utxos = std::collections::BTreeMap::new();
        let started = std::time::Instant::now();
        let mut sign_time = std::time::Duration::ZERO;
        let mut admit_time = std::time::Duration::ZERO;
        let mut admit_samples = Vec::new();
        for index in 0..count {
            let sign_started = std::time::Instant::now();
            let mut prev = [0x99; 48];
            prev[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let unsigned = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: prev,
                    output_index: 0,
                    unlocking_script: spend_lock.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: 7_000,
                    locking_script: pay_lock.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            let tx = Transaction {
                witness: witness_bytes_for_tx(network, &unsigned),
                ..unsigned
            };
            sign_time += sign_started.elapsed();
            let fee = minimum_required_fee_atoms(network, &tx);
            utxos.insert(
                (prev, 0u32),
                UtxoEntry::new(network, prev, 0, 7_000 + fee, spend_lock.clone(), 0, false),
            );
            let admit_started = std::time::Instant::now();
            mempool
                .admit(MempoolEntry::new(tx, fee), network, 10, |txid, index| {
                    utxos.get(&(*txid, index)).cloned()
                })
                .expect("admit");
            let took = admit_started.elapsed();
            admit_time += took;
            if index % (count / 4).max(1) == 0 {
                admit_samples.push((index, took));
            }
        }
        eprintln!(
            "built and admitted {count} txs in {:?} (signing {sign_time:?}, admission {admit_time:?}; per-admit samples {admit_samples:?})",
            started.elapsed()
        );
        let lookup = |txid: &[u8; 48], index: u32| utxos.get(&(*txid, index)).cloned();
        let rounds: usize = std::env::var("ATHO_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(3);
        for round in 0..rounds {
            let started = std::time::Instant::now();
            let removed = mempool.revalidate(network, 11, lookup);
            assert!(removed.is_empty());
            eprintln!("revalidate round {round}: {:?}", started.elapsed());
        }
        for round in 0..2 {
            let started = std::time::Instant::now();
            let (entries, _, skipped) = mempool.validated_entries_for_mining(network, 11, lookup);
            assert_eq!((entries.len(), skipped), (count, 0));
            eprintln!(
                "mining template validation round {round}: {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn revalidation_skips_signatures_only_for_entries_verified_at_admission() {
        let network = Network::Mainnet;
        let (entry, utxo) = signed_spend(0x71, 0);
        let lookup_utxo = utxo.clone();
        let lookup = move |txid: &[u8; 48], index: u32| {
            (*txid == [0x71; 48] && index == 0).then(|| lookup_utxo.clone())
        };

        // Same transaction, well-formed witness, but the signature covers the
        // wrong digest: only cryptographic verification can reject it.
        let mut unsigned = entry.transaction.as_ref().clone();
        unsigned.witness.clear();
        let tampered = Transaction {
            witness: witness_bytes_signing_digest_of(
                network,
                Network::Testnet,
                &unsigned,
                b"atho-mempool-test",
            ),
            ..unsigned
        };
        assert!(revalidate_transaction_context_for_mempool(
            &tampered,
            entry.fee_atoms,
            network,
            10,
            &lookup
        )
        .is_ok());
        assert!(validate_transaction_with_context_for_mempool(
            &tampered,
            entry.fee_atoms,
            network,
            10,
            &lookup
        )
        .is_err());

        // An entry that never passed admission is fully re-verified.
        let mut unverified_pool = Mempool::new();
        unverified_pool.insert_unchecked(MempoolEntry::new(tampered.clone(), entry.fee_atoms));
        let removals = unverified_pool.revalidate(network, 10, &lookup);
        assert_eq!(removals.len(), 1, "bad signature must be caught");
        assert!(unverified_pool.is_empty());

        // Admission always verifies, even if a caller hands in a flagged entry.
        let mut forged = MempoolEntry::new(tampered, entry.fee_atoms);
        forged.signatures_verified = true;
        let mut pool = Mempool::new();
        assert!(pool.admit(forged, network, 10, &lookup).is_err());

        // A properly admitted entry is flagged and survives revalidation, but
        // context checks (here: the UTXO disappearing) still apply.
        let txid = pool
            .admit(entry, network, 10, &lookup)
            .expect("valid spend admits");
        assert!(
            pool.entries
                .get(&txid)
                .expect("admitted")
                .signatures_verified
        );
        assert!(pool.revalidate(network, 10, &lookup).is_empty());
        assert_eq!(
            pool.validated_entries(network, 10, &lookup)
                .expect("valid")
                .0
                .len(),
            1
        );
        let removals = pool.revalidate(network, 10, |_, _| None);
        assert_eq!(removals.len(), 1);
        assert!(pool.is_empty());
    }

    #[test]
    fn full_mempool_evicts_lowest_feerate_for_higher_feerate_transaction() {
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 2,
            max_vbytes: usize::MAX,
            ..MempoolLimits::default()
        });
        let (low, _) = signed_spend(0x61, 0);
        let (mid, _) = signed_spend(0x62, 2);
        let low_txid = low.txid();
        let mid_txid = mid.txid();
        mempool.insert_unchecked(low);
        mempool.insert_unchecked(mid);

        // Equal to the lowest feerate: still refused, the pool only trades up.
        let (same, same_utxo) = signed_spend(0x63, 0);
        assert_eq!(
            mempool
                .admit_with_evictions(same, Network::Mainnet, 10, |_, _| Some(same_utxo.clone()))
                .expect_err("equal feerate must not evict"),
            ValidationError::MempoolPolicyLimit
        );

        let (high, high_utxo) = signed_spend(0x64, 5);
        let high_txid = high.txid();
        let (txid, evicted) = mempool
            .admit_with_evictions(high, Network::Mainnet, 10, |txid, index| {
                (*txid == [0x64; 48] && index == 0).then(|| high_utxo.clone())
            })
            .expect("higher feerate transaction should displace the lowest");
        assert_eq!(txid, high_txid);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].entry.txid(), low_txid);
        assert_eq!(evicted[0].related_txid, Some(high_txid));
        assert!(!mempool.contains(&low_txid));
        assert!(mempool.contains(&mid_txid) && mempool.contains(&high_txid));
        assert_eq!(mempool.len(), 2);
        assert_eq!(mempool.spending_txid(&[0x61; 48], 0), None);
    }

    #[test]
    fn eviction_plan_protects_ancestors_and_uses_package_feerate() {
        let limits = MempoolLimits {
            max_transactions: 2,
            max_vbytes: usize::MAX,
            ..MempoolLimits::default()
        };
        let parent = graph_transaction([0x71; 48], 0, 2);
        let parent_txid = parent.txid();
        let vsize = parent.vsize_bytes() as u64;

        // The cheapest entry is the newcomer's own parent: it must survive,
        // and the other entry pays more, so there is no room.
        let mut mempool = Mempool::with_limits(limits);
        mempool.insert_unchecked(MempoolEntry::new(parent.clone(), vsize));
        let other = graph_transaction([0x72; 48], 0, 1);
        mempool.insert_unchecked(MempoolEntry::new(
            other.clone(),
            other.vsize_bytes() as u64 * 50,
        ));
        let child = graph_transaction(parent_txid, 0, 1);
        let child_entry = MempoolEntry::new(child.clone(), child.vsize_bytes() as u64 * 10);
        assert_eq!(
            mempool.eviction_plan(&child_entry),
            Err(ValidationError::MempoolPolicyLimit)
        );

        // A cheap parent carried by a high-fee child is judged as a package:
        // its package feerate beats the newcomer, so nothing is evicted.
        let mut mempool = Mempool::with_limits(limits);
        mempool.insert_unchecked(MempoolEntry::new(parent.clone(), vsize));
        let cpfp = graph_transaction(parent_txid, 1, 1);
        mempool.insert_unchecked(MempoolEntry::new(
            cpfp.clone(),
            cpfp.vsize_bytes() as u64 * 100,
        ));
        let newcomer = graph_transaction([0x73; 48], 0, 1);
        let newcomer_entry =
            MempoolEntry::new(newcomer.clone(), newcomer.vsize_bytes() as u64 * 10);
        assert_eq!(
            mempool.eviction_plan(&newcomer_entry),
            Err(ValidationError::MempoolPolicyLimit)
        );

        // Once the newcomer outbids the package, parent and child leave
        // together, child first.
        let rich = MempoolEntry::new(newcomer, newcomer_entry.vsize_bytes() as u64 * 200);
        assert_eq!(
            mempool.eviction_plan(&rich),
            Ok(vec![cpfp.txid(), parent_txid])
        );
    }

    #[test]
    fn pinned_floor_parents_do_not_hide_the_rest_of_a_full_pool() {
        // FABLE-074: 1,000 floor-feerate parents, each carried by a high-fee
        // child, sit first in the eviction scan and are all passed over.
        let pinned = MAX_EVICTION_CANDIDATES;
        let mut entries = BTreeMap::new();
        let previous = |index: usize, marker: u8| {
            let mut txid = [marker; 48];
            txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
            txid
        };
        for index in 0..pinned {
            let parent = graph_transaction(previous(index, 0xA1), 0, 1);
            let child = graph_transaction(parent.txid(), 0, 1);
            let parent_fee = parent.vsize_bytes() as u64;
            let child_fee = child.vsize_bytes() as u64 * 1_000;
            entries.insert(parent.txid(), MempoolEntry::new(parent, parent_fee));
            entries.insert(child.txid(), MempoolEntry::new(child, child_fee));
        }
        let mut cheap_txids = BTreeSet::new();
        for index in 0..100 {
            let cheap = graph_transaction(previous(index, 0xB2), 0, 1);
            let fee = cheap.vsize_bytes() as u64 * 2;
            cheap_txids.insert(cheap.txid());
            entries.insert(cheap.txid(), MempoolEntry::new(cheap, fee));
        }
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: entries.len(),
            max_vbytes: usize::MAX,
            ..MempoolLimits::default()
        });
        mempool.entries = entries;
        mempool.rebuild_derived_state_from_entries();

        let newcomer = graph_transaction([0xC3; 48], 0, 1);
        let fee = newcomer.vsize_bytes() as u64 * 50;
        let plan = mempool
            .eviction_plan(&MempoolEntry::new(newcomer, fee))
            .expect("a feerate-2 entry can make room for a feerate-50 newcomer");
        assert_eq!(plan.len(), 1);
        assert!(cheap_txids.contains(&plan[0]));
    }

    #[test]
    fn dev_prevalidated_insert_keeps_capacity_and_conflict_guards() {
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 2,
            max_vbytes: usize::MAX,
            ..MempoolLimits::default()
        });
        let transaction = |previous_txid| graph_transaction(previous_txid, 0, 1);

        mempool
            .dev_insert_prevalidated(MempoolEntry::new(transaction([1; 48]), 10))
            .expect("first prevalidated entry");
        let conflicting = Transaction {
            lock_time: 1,
            ..transaction([1; 48])
        };
        assert_eq!(
            mempool
                .dev_insert_prevalidated(MempoolEntry::new(conflicting, 11))
                .expect_err("input conflict must remain enforced"),
            ValidationError::MempoolConflict
        );
        mempool
            .dev_insert_prevalidated(MempoolEntry::new(transaction([2; 48]), 12))
            .expect("second prevalidated entry");
        assert_eq!(mempool.len(), 2);
        assert_eq!(
            mempool
                .dev_insert_prevalidated(MempoolEntry::new(transaction([3; 48]), 13))
                .expect_err("transaction cap must remain enforced"),
            ValidationError::MempoolPolicyLimit
        );
    }

    #[test]
    fn default_package_budget_accepts_a_large_standalone_transaction() {
        let mut mempool = Mempool::new();
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x75; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x75; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: vec![0x76; 125_000],
            }],
            lock_time: 0,
            witness: graph_transaction([0x75; 48], 0, 1).witness,
        };
        assert!(transaction.vsize_bytes() > 101_000);
        assert!(transaction.vsize_bytes() <= MAX_TRANSACTION_VBYTES);
        mempool
            .dev_insert_prevalidated(MempoolEntry::new(transaction, 1_000))
            .expect("a standalone transaction within the standard size limit must fit");
    }

    #[test]
    fn package_policy_bounds_ancestor_depth() {
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 100,
            max_vbytes: usize::MAX,
            max_ancestor_count: 3,
            max_descendant_count: 10,
            max_package_vbytes: usize::MAX,
        });
        let mut previous = [91; 48];
        for _ in 0..3 {
            let transaction = graph_transaction(previous, 0, 1);
            previous = mempool
                .dev_insert_prevalidated(MempoolEntry::new(transaction, 1_000))
                .expect("allowed ancestor");
        }
        assert_eq!(
            mempool
                .dev_insert_prevalidated(MempoolEntry::new(
                    graph_transaction(previous, 0, 1),
                    1_000,
                ))
                .expect_err("ancestor limit"),
            ValidationError::MempoolPolicyLimit
        );
        assert_eq!(mempool.len(), 3);
    }

    #[test]
    fn package_policy_bounds_descendant_fanout_and_vbytes() {
        let root = graph_transaction([92; 48], 0, 4);
        let root_vbytes = root.vsize_bytes();
        let root_id = root.txid();
        let sample_child = graph_transaction(root_id, 0, 1);
        let mut mempool = Mempool::with_limits(MempoolLimits {
            max_transactions: 100,
            max_vbytes: usize::MAX,
            max_ancestor_count: 10,
            max_descendant_count: 3,
            max_package_vbytes: root_vbytes
                .saturating_add(sample_child.vsize_bytes())
                .saturating_mul(3),
        });
        mempool
            .dev_insert_prevalidated(MempoolEntry::new(root, 1_000))
            .expect("root");
        for output_index in 0..2 {
            mempool
                .dev_insert_prevalidated(MempoolEntry::new(
                    graph_transaction(root_id, output_index, 1),
                    1_000,
                ))
                .expect("allowed descendant");
        }
        assert_eq!(
            mempool
                .dev_insert_prevalidated(
                    MempoolEntry::new(graph_transaction(root_id, 2, 1), 1_000,)
                )
                .expect_err("descendant limit"),
            ValidationError::MempoolPolicyLimit
        );

        let child = graph_transaction(root_id, 3, 1);
        let mut byte_limited = Mempool::with_limits(MempoolLimits {
            max_transactions: 100,
            max_vbytes: usize::MAX,
            max_ancestor_count: 10,
            max_descendant_count: 10,
            max_package_vbytes: root_vbytes
                .saturating_add(child.vsize_bytes())
                .saturating_sub(1),
        });
        byte_limited
            .dev_insert_prevalidated(MempoolEntry::new(graph_transaction([92; 48], 0, 4), 1_000))
            .expect("byte root");
        assert_eq!(
            byte_limited
                .dev_insert_prevalidated(MempoolEntry::new(child, 1_000))
                .expect_err("package byte limit"),
            ValidationError::MempoolPolicyLimit
        );
    }

    #[test]
    fn mempool_total_fee_and_fingerprint_update_from_cached_state() {
        let mut mempool = Mempool::new();
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x55; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x55; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x56; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let empty = mempool.fingerprint(Network::Regnet);
        let entry = MempoolEntry::new(tx.clone(), 17);
        let txid = entry.txid();

        mempool.insert_unchecked(entry);
        assert_eq!(mempool.total_fee_atoms(), 17);
        let populated = mempool.fingerprint(Network::Regnet);
        assert_ne!(empty, populated);
        assert_eq!(mempool.fingerprint(Network::Regnet), populated);

        let block = atho_core::block::Block {
            header: atho_core::block::BlockHeader {
                version: 1,
                network_id: Network::Regnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384:
                    atho_core::block::BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512:
                    atho_core::block::BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 0,
                difficulty_target_or_bits: [0xff; 48],
                nonce: 0,
            },
            transactions: vec![tx],
            witnesses: Default::default(),
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
        };
        assert!(mempool.contains(&txid));
        mempool.remove_block_transactions(&block);
        assert_eq!(mempool.total_fee_atoms(), 0);
        assert_eq!(mempool.fingerprint(Network::Regnet), empty);
    }

    #[test]
    fn entry_size_cache_matches_canonical_transaction_accounting() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x61; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x62; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x63; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![0x64; 1_601],
        };
        let entry = MempoolEntry::new(tx.clone(), 10_000);

        assert_eq!(entry.base_size_bytes(), tx.base_bytes().len());
        assert_eq!(entry.raw_size_bytes(), tx.full_bytes().len());
        assert_eq!(entry.vsize_bytes(), tx.vsize_bytes());
    }

    #[test]
    fn mempool_rejects_sub_dust_outputs() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Regnet);
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [6; 48],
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
        let err = mempool
            .admit(
                MempoolEntry::new(tx, 10_000),
                Network::Regnet,
                10,
                |_, _| None,
            )
            .unwrap_err();
        assert_eq!(err, ValidationError::DustOutput);
    }

    #[test]
    fn mining_view_skips_unchecked_dust_entries() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Regnet);
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [16; 48],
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
        let txid = tx.txid();
        mempool.insert_unchecked(MempoolEntry::new(tx, 10_000));

        let (entries, fees, skipped) =
            mempool.validated_entries_for_mining(Network::Regnet, 10, |_, _| None);
        assert!(entries.is_empty());
        assert_eq!(fees, 0);
        assert_eq!(skipped, 1);
        assert!(!entries.iter().any(|entry| entry.txid() == txid));
    }

    #[test]
    fn valid_transactions_are_sorted_by_feerate() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let output_lock = alternate_lock(Network::Mainnet);
        let low = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [4; 48],
                output_index: 0,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_500,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let low = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &low),
            ..low
        };
        let high = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [5; 48],
                output_index: 0,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_000,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let high = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &high),
            ..high
        };
        let low_fee = minimum_required_fee_atoms(Network::Mainnet, &low);
        let high_fee = minimum_required_fee_atoms(Network::Mainnet, &high)
            .saturating_add(high.vsize_bytes() as u64 * 5);

        let low_txid = low.txid();
        let high_txid = high.txid();
        mempool.insert_unchecked(MempoolEntry::new(low.clone(), low_fee));
        mempool.insert_unchecked(MempoolEntry::new(high.clone(), high_fee));

        let mut utxos = std::collections::BTreeMap::new();
        utxos.insert(
            ([4; 48], 0),
            UtxoEntry::new(
                atho_core::network::Network::Mainnet,
                [4; 48],
                0,
                7_500u64.saturating_add(low_fee),
                spend_lock.clone(),
                0,
                false,
            ),
        );
        utxos.insert(
            ([5; 48], 0),
            UtxoEntry::new(
                atho_core::network::Network::Mainnet,
                [5; 48],
                0,
                7_000u64.saturating_add(high_fee),
                spend_lock.clone(),
                0,
                false,
            ),
        );

        let (txs, fees) = mempool
            .valid_transactions(Network::Mainnet, 7, |txid, output_index| {
                utxos.get(&(*txid, output_index)).cloned()
            })
            .expect("both transactions should validate");

        assert_eq!(fees, low_fee.saturating_add(high_fee));
        assert_eq!(txs[0].txid(), high_txid);
        assert_eq!(txs[1].txid(), low_txid);
    }

    #[test]
    fn mempool_rejects_future_transaction_version_before_activation() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1.saturating_add(1),
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_500,
                locking_script: alternate_lock(Network::Mainnet),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &tx),
            ..tx
        };
        let err = mempool
            .admit(
                MempoolEntry::new(tx, 2_500),
                Network::Mainnet,
                10,
                |_, _| None,
            )
            .unwrap_err();
        assert_eq!(err, ValidationError::InvalidTransactionVersion);
    }

    #[test]
    fn mining_view_skips_invalid_entries_instead_of_failing_whole_selection() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let output_lock = alternate_lock(Network::Mainnet);
        let valid = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [11; 48],
                output_index: 0,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_000,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let valid = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &valid),
            ..valid
        };
        let invalid = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [12; 48],
                output_index: 0,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_000,
                locking_script: output_lock,
            }],
            lock_time: 0,
            witness: vec![],
        };
        let invalid = Transaction {
            witness: witness_bytes_for_tx(Network::Mainnet, &invalid),
            ..invalid
        };

        let valid_entry = MempoolEntry::new(valid.clone(), 3_000);
        let invalid_entry = MempoolEntry::new(invalid.clone(), 3_000);
        mempool.insert_unchecked(valid_entry);
        mempool.insert_unchecked(invalid_entry);

        let mut utxos = std::collections::BTreeMap::new();
        utxos.insert(
            ([11; 48], 0),
            UtxoEntry::new(
                atho_core::network::Network::Mainnet,
                [11; 48],
                0,
                10_000,
                spend_lock,
                0,
                false,
            ),
        );

        let (entries, fees, skipped) =
            mempool.validated_entries_for_mining(Network::Mainnet, 7, |txid, output_index| {
                utxos.get(&(*txid, output_index)).cloned()
            });

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].txid(), valid.txid());
        assert_eq!(fees, 3_000);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn unchecked_rebuild_tracks_dependency_and_descendant_indexes() {
        let mut mempool = Mempool::new();
        let spend_lock = test_lock(Network::Mainnet);
        let output_lock = alternate_lock(Network::Mainnet);

        let parent = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x11; 48],
                output_index: 0,
                unlocking_script: spend_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 8_000,
                locking_script: output_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let child = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: parent.txid(),
                output_index: 0,
                unlocking_script: output_lock.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 7_000,
                locking_script: spend_lock.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let grandchild = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: child.txid(),
                output_index: 0,
                unlocking_script: spend_lock,
            }],
            outputs: vec![TxOutput {
                value_atoms: 6_000,
                locking_script: output_lock,
            }],
            lock_time: 0,
            witness: vec![],
        };

        // Insert in reverse topological order to ensure the unchecked rebuild
        // path reconstructs the relation indexes from the full entry set.
        mempool.insert_unchecked(MempoolEntry::new(grandchild.clone(), 1_000));
        mempool.insert_unchecked(MempoolEntry::new(child.clone(), 1_000));
        mempool.insert_unchecked(MempoolEntry::new(parent.clone(), 1_000));

        assert_eq!(
            mempool.dependency_txids(&parent.txid()),
            Some(Vec::new()),
            "parent has no in-mempool ancestors"
        );
        let dependencies = mempool
            .dependency_txids(&grandchild.txid())
            .expect("grandchild should be indexed");
        assert_eq!(dependencies.len(), 2);
        assert!(dependencies.contains(&parent.txid()));
        assert!(dependencies.contains(&child.txid()));

        let descendants = mempool
            .descendant_txids(&parent.txid())
            .expect("parent should be indexed");
        assert_eq!(descendants.len(), 2);
        assert!(descendants.contains(&child.txid()));
        assert!(descendants.contains(&grandchild.txid()));
    }
}

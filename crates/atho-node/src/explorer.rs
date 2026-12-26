// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Read-only explorer index derived from canonical chainstate data.
//!
//! The explorer index avoids full-chain scans on every address lookup by
//! caching canonical address history and current UTXO ownership in memory. The
//! node remains the source of truth; the index is rebuilt whenever the
//! canonical chain tip changes. Volatile mempool state is tracked separately so
//! address lookups do not force a full chain rebuild when only the mempool
//! changes.
use crate::error::NodeError;
use crate::node::Node;
use atho_core::address::{
    address_typo_check, decode_payment_address_auto, encode_base56_address, encode_slh_address,
    slh_commitment_from_locking_script,
};
use atho_core::block::Block;
use atho_core::constants::{
    ATOMS_PER_ATHO, COINBASE_MATURITY_BLOCKS, DECIMALS, DEFAULT_WALLET_MIN_CONFIRMATIONS,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_rpc::request::WalletHistoryAddress;
use atho_rpc::response::{
    WalletActivityEntry, WalletActivityKind, WalletActivityOutput, WalletActivityStatus,
};
use atho_storage::error::StorageError;
use atho_storage::utxo::UtxoEntry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorerIndex {
    network: Option<Network>,
    tip_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    tip_hash: [u8; 48],
    canonical_hashes: Vec<CanonicalHash>,
    known_outputs: BTreeMap<OutputRef, KnownOutput>,
    addresses: BTreeMap<String, IndexedAddressRecord>,
}

impl Default for ExplorerIndex {
    fn default() -> Self {
        Self {
            network: None,
            tip_height: 0,
            tip_hash: [0; 48],
            canonical_hashes: Vec::new(),
            known_outputs: BTreeMap::new(),
            addresses: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct IndexedAddressRecord {
    #[serde(with = "serde_big_array::BigArray")]
    payment_digest: [u8; 32],
    transactions: Vec<AddressTransactionEntry>,
    utxos: Vec<UtxoEntry>,
    balance_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AddressTransactionEntry {
    txid: String,
    source: String,
    block_hash: Option<String>,
    height: Option<u64>,
    timestamp: Option<u64>,
    kind: String,
    received_atoms: u64,
    sent_atoms: u64,
    net_atoms: String,
    received_atho: String,
    sent_atho: String,
    net_atho: String,
    fee_atoms: Option<u64>,
    confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CanonicalHash {
    #[serde(with = "serde_big_array::BigArray")]
    hash: [u8; 48],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct OutputRef {
    #[serde(with = "serde_big_array::BigArray")]
    txid: [u8; 48],
    output_index: u32,
}

impl OutputRef {
    fn new(txid: [u8; 48], output_index: u32) -> Self {
        Self { txid, output_index }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct KnownOutput {
    address: Option<String>,
    value_atoms: u64,
    locking_script: Vec<u8>,
    created_height: u64,
    is_coinbase: bool,
}

#[derive(Debug, Clone, Default)]
struct AddressTxAccumulator {
    sent_atoms: u64,
    received_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexedWalletChainView {
    pub(crate) owned_chain_outputs: Vec<UtxoEntry>,
    pub(crate) activity: Vec<WalletActivityEntry>,
    pub(crate) used_payment_digests: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, Default)]
struct WalletTxAccumulator {
    height: u64,
    timestamp_unix: Option<u64>,
    fee_atoms: Option<u64>,
    mined: bool,
    sent_atoms: u64,
    received_atoms: u64,
}

impl ExplorerIndex {
    pub fn default_for_network(network: Network) -> Self {
        Self {
            network: Some(network),
            ..Self::default()
        }
    }

    pub fn needs_refresh(&self, network: Network, tip_height: u64, tip_hash: [u8; 48]) -> bool {
        self.network != Some(network) || self.tip_height != tip_height || self.tip_hash != tip_hash
    }

    pub fn rebuild(node: &Node) -> Result<Self, NodeError> {
        let network = node.network();
        let tip_height = node.height();
        let tip_hash = node.tip_hash();
        let mut addresses = BTreeMap::<String, IndexedAddressRecord>::new();
        let mut known_outputs = BTreeMap::<OutputRef, KnownOutput>::new();
        let initial_capacity = usize::try_from(tip_height.saturating_add(1))
            .unwrap_or(0)
            .min(1_000_000);
        let mut canonical_hashes = Vec::with_capacity(initial_capacity);

        for height in 0..=tip_height {
            let block = node
                .block_by_height(height)
                .ok_or(StorageError::IncompleteBlockHistory)?;
            canonical_hashes.push(CanonicalHash {
                hash: block.header.block_hash(),
            });
            for tx in &block.transactions {
                index_transaction(
                    &mut addresses,
                    &mut known_outputs,
                    network,
                    tx,
                    TransactionIndexContext {
                        height: Some(block.header.height),
                        block_hash: Some(block.header.block_hash()),
                        timestamp: Some(block.header.timestamp),
                        fee_atoms: if tx.is_coinbase() { Some(0) } else { None },
                        source: "chain",
                    },
                );
            }
        }

        for utxo in node.utxo_entries() {
            let Some(address) = script_address_hint(network, &utxo.locking_script) else {
                continue;
            };
            let record = addresses
                .entry(address)
                .or_insert_with(|| indexed_address_record_from_script(&utxo.locking_script));
            record.utxos.push(utxo.clone());
            record.balance_atoms = record.balance_atoms.saturating_add(utxo.value_atoms);
        }

        for record in addresses.values_mut() {
            sort_address_record(record);
        }

        Ok(Self {
            network: Some(network),
            tip_height,
            tip_hash,
            canonical_hashes,
            known_outputs,
            addresses,
        })
    }

    pub fn try_refresh_incremental(&mut self, node: &Node) -> Result<bool, NodeError> {
        let network = node.network();
        let tip_height = node.height();
        let tip_hash = node.tip_hash();
        if !self.needs_refresh(network, tip_height, tip_hash) {
            return Ok(true);
        }
        if self.network != Some(network)
            || self.canonical_hashes.is_empty()
            || self.canonical_hashes.len() != self.tip_height.saturating_add(1) as usize
        {
            return Ok(false);
        }

        let Some(common_ancestor_height) = self.common_ancestor_height(node) else {
            return Ok(false);
        };
        let mut disconnected_hashes = Vec::new();
        for height in common_ancestor_height.saturating_add(1)..=self.tip_height {
            let Some(hash) = self
                .canonical_hashes
                .get(height as usize)
                .map(|entry| entry.hash)
            else {
                return Ok(false);
            };
            if !node.contains_block(&hash) {
                return Ok(false);
            }
            disconnected_hashes.push(hash);
        }

        let mut connected_hashes = Vec::new();
        for height in common_ancestor_height.saturating_add(1)..=tip_height {
            let Some(hash) = node.block_hash_by_height(height) else {
                return Ok(false);
            };
            connected_hashes.push(hash);
        }

        for hash in disconnected_hashes.into_iter().rev() {
            let Some(block) = node.block_by_hash(hash) else {
                return Ok(false);
            };
            self.disconnect_block(network, &block);
        }
        self.canonical_hashes
            .truncate(common_ancestor_height.saturating_add(1) as usize);

        for hash in connected_hashes {
            let Some(block) = node.block_by_hash(hash) else {
                return Ok(false);
            };
            self.connect_block(network, &block);
            self.canonical_hashes.push(CanonicalHash {
                hash: block.header.block_hash(),
            });
        }

        self.tip_height = tip_height;
        self.tip_hash = tip_hash;
        Ok(true)
    }

    pub fn network(&self) -> Option<Network> {
        self.network
    }

    pub fn tip_height(&self) -> u64 {
        self.tip_height
    }

    pub fn tip_hash(&self) -> [u8; 48] {
        self.tip_hash
    }

    pub(crate) fn wallet_chain_view(
        &self,
        addresses: &[WalletHistoryAddress],
    ) -> Option<IndexedWalletChainView> {
        self.network?;
        if addresses.is_empty() {
            return Some(IndexedWalletChainView {
                owned_chain_outputs: Vec::new(),
                activity: Vec::new(),
                used_payment_digests: Vec::new(),
            });
        }

        let tracked_addresses = addresses
            .iter()
            .map(|address| (address.address.clone(), address.address.clone()))
            .collect::<BTreeMap<_, _>>();
        let tracked_payment_digests = addresses
            .iter()
            .map(|address| (address.address.clone(), address.payment_digest))
            .collect::<BTreeMap<_, _>>();
        let mut owned_chain_outputs = Vec::new();
        let mut transactions = BTreeMap::<[u8; 48], WalletTxAccumulator>::new();
        let mut used_payment_digests = Vec::new();

        for indexed_address in tracked_addresses.keys() {
            let Some(record) = self.addresses.get(indexed_address) else {
                continue;
            };
            if record
                .transactions
                .iter()
                .any(|entry| entry.source == "chain" && entry.confirmed && entry.received_atoms > 0)
            {
                if let Some(digest) = tracked_payment_digests.get(indexed_address) {
                    used_payment_digests.push(*digest);
                }
            }
            owned_chain_outputs.extend(record.utxos.iter().cloned());
            for entry in record
                .transactions
                .iter()
                .filter(|entry| entry.source == "chain" && entry.confirmed)
            {
                let txid = decode_txid(&entry.txid)?;
                let height = entry.height?;
                let accumulator = transactions.entry(txid).or_default();
                accumulator.height = accumulator.height.max(height);
                accumulator.timestamp_unix = accumulator.timestamp_unix.max(entry.timestamp);
                accumulator.fee_atoms = accumulator.fee_atoms.or(entry.fee_atoms);
                accumulator.mined |= entry.kind == "mined";
                accumulator.sent_atoms = accumulator.sent_atoms.saturating_add(entry.sent_atoms);
                accumulator.received_atoms = accumulator
                    .received_atoms
                    .saturating_add(entry.received_atoms);
            }
        }

        owned_chain_outputs.sort_by(|left, right| {
            left.txid
                .cmp(&right.txid)
                .then(left.output_index.cmp(&right.output_index))
        });
        owned_chain_outputs.dedup_by(|left, right| {
            left.txid == right.txid && left.output_index == right.output_index
        });

        let mut activity = Vec::with_capacity(transactions.len());
        for (txid, transaction) in transactions {
            let confirmations = wallet_confirmation_count(transaction.height, self.tip_height);
            let outputs = self
                .known_outputs
                .range(OutputRef::new(txid, 0)..=OutputRef::new(txid, u32::MAX));
            let mut output_count = 0usize;
            let mut wallet_output_labels = Vec::new();
            let mut external_output_addresses = Vec::new();
            let mut output_details = Vec::new();
            for (_, output) in outputs {
                output_count = output_count.saturating_add(1);
                if let Some(address) = output.address.as_ref() {
                    output_details.push(WalletActivityOutput {
                        address: address.clone(),
                        amount_atoms: output.value_atoms,
                        wallet_owned: tracked_addresses.contains_key(address),
                    });
                }
                if let Some(label) = output
                    .address
                    .as_ref()
                    .and_then(|address| tracked_addresses.get(address))
                {
                    wallet_output_labels.push(label.clone());
                } else if let Some(address) = output.address.as_ref() {
                    external_output_addresses.push(address.clone());
                }
            }

            if transaction.mined && transaction.received_atoms > 0 {
                activity.push(WalletActivityEntry {
                    height: transaction.height,
                    timestamp_unix: transaction.timestamp_unix,
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses: Vec::new(),
                    outputs: output_details.clone(),
                    fee_atoms: None,
                    reorg_details: None,
                    pending: false,
                    status: WalletActivityStatus::Confirmed,
                    confirmations,
                    settlement_confirmations_required: COINBASE_MATURITY_BLOCKS,
                    settlement_eligible: confirmations >= COINBASE_MATURITY_BLOCKS,
                    settlement_quarantined: confirmations < COINBASE_MATURITY_BLOCKS,
                    settlement_quarantine_reason: (confirmations < COINBASE_MATURITY_BLOCKS)
                        .then(|| String::from("immature_coinbase")),
                    fast_settlement_eligible: false,
                    fast_settlement_status: None,
                    kind: WalletActivityKind::Mined,
                    label: indexed_wallet_label("coinbase reward", &wallet_output_labels),
                    amount_atoms: transaction.received_atoms as i128,
                    txid,
                });
                continue;
            }

            if transaction.sent_atoms > 0 {
                let debit = transaction
                    .sent_atoms
                    .saturating_sub(transaction.received_atoms);
                if debit == 0 {
                    continue;
                }
                let external_output_count = output_count.saturating_sub(wallet_output_labels.len());
                activity.push(confirmed_wallet_activity(ConfirmedWalletActivity {
                    height: transaction.height,
                    timestamp_unix: transaction.timestamp_unix,
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses,
                    outputs: output_details.clone(),
                    fee_atoms: transaction.fee_atoms,
                    confirmations,
                    kind: WalletActivityKind::Sent,
                    label: if external_output_count == 0 {
                        String::from("self transfer")
                    } else {
                        format!("{external_output_count} external output(s)")
                    },
                    amount_atoms: -(debit as i128),
                    txid,
                }));
                continue;
            }

            if transaction.received_atoms > 0 {
                activity.push(confirmed_wallet_activity(ConfirmedWalletActivity {
                    height: transaction.height,
                    timestamp_unix: transaction.timestamp_unix,
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses: Vec::new(),
                    outputs: output_details,
                    fee_atoms: transaction.fee_atoms,
                    confirmations,
                    kind: WalletActivityKind::Received,
                    label: indexed_wallet_label("incoming transfer", &wallet_output_labels),
                    amount_atoms: transaction.received_atoms as i128,
                    txid,
                }));
            }
        }

        Some(IndexedWalletChainView {
            owned_chain_outputs,
            activity,
            used_payment_digests,
        })
    }

    pub fn address_summary_value(
        &self,
        network: Network,
        address: &str,
        min_confirmations: u64,
        limit: usize,
        offset: usize,
    ) -> Option<Value> {
        let record = self.addresses.get(address)?;
        let slice = paginate(&record.transactions, limit, offset);
        let (spendable_atoms, immature_atoms, policy_balance_atoms, policy_spendable_atoms) =
            record.utxos.iter().fold(
                (0u64, 0u64, 0u64, 0u64),
                |(spendable, immature, policy_balance, policy_spendable), utxo| {
                    let confirmations = utxo.confirmation_count(self.tip_height);
                    let meets_policy = confirmations >= min_confirmations;
                    let spendable_now = utxo.is_spendable_at(self.tip_height);
                    let policy_balance = if meets_policy {
                        policy_balance.saturating_add(utxo.value_atoms)
                    } else {
                        policy_balance
                    };
                    let policy_spendable = if meets_policy && spendable_now {
                        policy_spendable.saturating_add(utxo.value_atoms)
                    } else {
                        policy_spendable
                    };
                    if spendable_now {
                        (
                            spendable.saturating_add(utxo.value_atoms),
                            immature,
                            policy_balance,
                            policy_spendable,
                        )
                    } else {
                        (
                            spendable,
                            immature.saturating_add(utxo.value_atoms),
                            policy_balance,
                            policy_spendable,
                        )
                    }
                },
            );
        Some(json!({
            "address": address,
            "typo_check": address_typo_check(address).ok(),
            "network": network.domain_tag(),
            "payment_digest_hex": hex::encode(record.payment_digest),
            "min_confirmations": min_confirmations,
            "tx_count": record.transactions.len(),
            "utxo_count": record.utxos.len(),
            "balance_atoms": record.balance_atoms,
            "balance_atho": format_atoms_decimal(record.balance_atoms),
            "spendable_atoms": spendable_atoms,
            "spendable_atho": format_atoms_decimal(spendable_atoms),
            "immature_atoms": immature_atoms,
            "immature_atho": format_atoms_decimal(immature_atoms),
            "policy_balance_atoms": policy_balance_atoms,
            "policy_balance_atho": format_atoms_decimal(policy_balance_atoms),
            "policy_spendable_atoms": policy_spendable_atoms,
            "policy_spendable_atho": format_atoms_decimal(policy_spendable_atoms),
            "pending_delta_atoms": "0",
            "pending_delta_atho": format_atoms_decimal(0),
            "transactions": slice,
            "page": {
                "limit": limit,
                "offset": offset,
                "returned": slice.len(),
                "total": record.transactions.len(),
            }
        }))
    }

    pub fn address_utxos_value(
        &self,
        network: Network,
        current_height: u64,
        address: &str,
        min_confirmations: u64,
        limit: usize,
        offset: usize,
    ) -> Option<Value> {
        let record = self.addresses.get(address)?;
        let filtered = record
            .utxos
            .iter()
            .filter(|entry| entry.confirmation_count(current_height) >= min_confirmations)
            .cloned()
            .collect::<Vec<_>>();
        let utxos = paginate(&filtered, limit, offset)
            .iter()
            .map(|entry| render_utxo_value(current_height, network, entry, min_confirmations))
            .collect::<Vec<_>>();
        Some(json!({
            "address": address,
            "typo_check": address_typo_check(address).ok(),
            "network": network.domain_tag(),
            "min_confirmations": min_confirmations,
            "utxo_count": record.utxos.len(),
            "filtered_utxo_count": filtered.len(),
            "utxos": utxos,
            "page": {
                "limit": limit,
                "offset": offset,
                "returned": utxos.len(),
                "total": filtered.len(),
            }
        }))
    }

    fn common_ancestor_height(&self, node: &Node) -> Option<u64> {
        let mut height = self.tip_height.min(node.height());
        loop {
            let indexed_hash = self.canonical_hashes.get(height as usize)?.hash;
            let chain_hash = node.block_by_height(height)?.header.block_hash();
            if indexed_hash == chain_hash {
                return Some(height);
            }
            if height == 0 {
                return None;
            }
            height = height.saturating_sub(1);
        }
    }

    fn connect_block(&mut self, network: Network, block: &Block) {
        let mut touched = BTreeSet::new();
        for tx in &block.transactions {
            connect_transaction(
                &mut self.addresses,
                &mut self.known_outputs,
                &mut touched,
                network,
                tx,
                TransactionIndexContext {
                    height: Some(block.header.height),
                    block_hash: Some(block.header.block_hash()),
                    timestamp: Some(block.header.timestamp),
                    fee_atoms: if tx.is_coinbase() { Some(0) } else { None },
                    source: "chain",
                },
            );
        }
        finalize_touched_addresses(&mut self.addresses, touched);
    }

    fn disconnect_block(&mut self, network: Network, block: &Block) {
        let mut touched = BTreeSet::new();
        for tx in block.transactions.iter().rev() {
            disconnect_transaction(
                &mut self.addresses,
                &mut self.known_outputs,
                &mut touched,
                network,
                tx,
                TransactionIndexContext {
                    height: Some(block.header.height),
                    block_hash: Some(block.header.block_hash()),
                    timestamp: Some(block.header.timestamp),
                    fee_atoms: if tx.is_coinbase() { Some(0) } else { None },
                    source: "chain",
                },
            );
        }
        finalize_touched_addresses(&mut self.addresses, touched);
    }
}

#[derive(Debug, Clone, Copy)]
struct TransactionIndexContext {
    height: Option<u64>,
    block_hash: Option<[u8; 48]>,
    timestamp: Option<u64>,
    fee_atoms: Option<u64>,
    source: &'static str,
}

fn index_transaction(
    addresses: &mut BTreeMap<String, IndexedAddressRecord>,
    known_outputs: &mut BTreeMap<OutputRef, KnownOutput>,
    network: Network,
    tx: &Transaction,
    context: TransactionIndexContext,
) {
    let TransactionIndexContext {
        height,
        block_hash,
        timestamp,
        mut fee_atoms,
        source,
    } = context;
    let txid = tx.txid();
    if fee_atoms.is_none() && !tx.is_coinbase() {
        fee_atoms = transaction_fee_from_known_outputs(tx, known_outputs);
    }
    let mut per_address = BTreeMap::<String, AddressTxAccumulator>::new();

    for input in &tx.inputs {
        if let Some(previous) =
            known_outputs.get(&OutputRef::new(input.previous_txid, input.output_index))
        {
            if let Some(address) = &previous.address {
                let accumulator = per_address.entry(address.clone()).or_default();
                accumulator.sent_atoms =
                    accumulator.sent_atoms.saturating_add(previous.value_atoms);
            }
        }
    }

    for (output_index, output) in tx.outputs.iter().enumerate() {
        let address = script_address_hint(network, &output.locking_script);
        known_outputs.insert(
            OutputRef::new(txid, output_index as u32),
            KnownOutput {
                address: address.clone(),
                value_atoms: output.value_atoms,
                locking_script: output.locking_script.clone(),
                created_height: height.unwrap_or_default(),
                is_coinbase: tx.is_coinbase(),
            },
        );
        if let Some(address) = address {
            let accumulator = per_address.entry(address).or_default();
            accumulator.received_atoms = accumulator
                .received_atoms
                .saturating_add(output.value_atoms);
        }
    }

    for (address, accumulator) in per_address {
        let net_atoms = accumulator.received_atoms as i128 - accumulator.sent_atoms as i128;
        let kind = if tx.is_coinbase() && accumulator.received_atoms > 0 {
            "mined"
        } else if accumulator.sent_atoms > 0 && accumulator.received_atoms > 0 {
            "self_transfer"
        } else if accumulator.sent_atoms > 0 {
            "sent"
        } else {
            "received"
        };
        let entry = AddressTransactionEntry {
            txid: hex::encode(txid),
            source: source.to_string(),
            block_hash: block_hash.map(hex::encode),
            height,
            timestamp,
            kind: kind.to_string(),
            received_atoms: accumulator.received_atoms,
            sent_atoms: accumulator.sent_atoms,
            net_atoms: net_atoms.to_string(),
            received_atho: format_atoms_decimal(accumulator.received_atoms),
            sent_atho: format_atoms_decimal(accumulator.sent_atoms),
            net_atho: format_signed_atoms_decimal(net_atoms),
            fee_atoms,
            confirmed: source == "chain",
        };
        let record = addresses
            .entry(address.clone())
            .or_insert_with(|| indexed_address_record_from_address(&address));
        record.transactions.push(entry);
    }
}

fn connect_transaction(
    addresses: &mut BTreeMap<String, IndexedAddressRecord>,
    known_outputs: &mut BTreeMap<OutputRef, KnownOutput>,
    touched: &mut BTreeSet<String>,
    network: Network,
    tx: &Transaction,
    mut context: TransactionIndexContext,
) {
    if context.fee_atoms.is_none() && !tx.is_coinbase() {
        context.fee_atoms = transaction_fee_from_known_outputs(tx, known_outputs);
    }
    let TransactionIndexContext {
        height,
        block_hash: _,
        timestamp: _,
        fee_atoms: _,
        source: _,
    } = context;
    let txid = tx.txid();
    let mut per_address = BTreeMap::<String, AddressTxAccumulator>::new();
    let mut spent_by_address = BTreeMap::<String, BTreeSet<OutputRef>>::new();

    for input in &tx.inputs {
        if let Some(previous) =
            known_outputs.get(&OutputRef::new(input.previous_txid, input.output_index))
        {
            if let Some(address) = previous.address.as_ref() {
                spent_by_address
                    .entry(address.clone())
                    .or_default()
                    .insert(OutputRef::new(input.previous_txid, input.output_index));
                let accumulator = per_address.entry(address.clone()).or_default();
                accumulator.sent_atoms =
                    accumulator.sent_atoms.saturating_add(previous.value_atoms);
            }
        }
    }

    for (address, spent_outputs) in spent_by_address {
        touched.insert(address.clone());
        let record = addresses
            .entry(address.clone())
            .or_insert_with(|| indexed_address_record_from_address(&address));
        let mut spent_atoms = 0u64;
        record.utxos.retain(|utxo| {
            if spent_outputs.contains(&OutputRef::new(utxo.txid, utxo.output_index)) {
                spent_atoms = spent_atoms.saturating_add(utxo.value_atoms);
                false
            } else {
                true
            }
        });
        record.balance_atoms = record.balance_atoms.saturating_sub(spent_atoms);
    }

    for (output_index, output) in tx.outputs.iter().enumerate() {
        let output_ref = OutputRef::new(txid, output_index as u32);
        let address = script_address_hint(network, &output.locking_script);
        known_outputs.insert(
            output_ref,
            KnownOutput {
                address: address.clone(),
                value_atoms: output.value_atoms,
                locking_script: output.locking_script.clone(),
                created_height: height.unwrap_or_default(),
                is_coinbase: tx.is_coinbase(),
            },
        );
        if let Some(address) = address {
            touched.insert(address.clone());
            let record = addresses
                .entry(address.clone())
                .or_insert_with(|| indexed_address_record_from_script(&output.locking_script));
            record.utxos.push(UtxoEntry::new(
                network,
                txid,
                output_index as u32,
                output.value_atoms,
                output.locking_script.clone(),
                height.unwrap_or_default(),
                tx.is_coinbase(),
            ));
            record.balance_atoms = record.balance_atoms.saturating_add(output.value_atoms);
            let accumulator = per_address.entry(address).or_default();
            accumulator.received_atoms = accumulator
                .received_atoms
                .saturating_add(output.value_atoms);
        }
    }

    push_transaction_entries(addresses, tx, context, per_address);
}

fn transaction_fee_from_known_outputs(
    tx: &Transaction,
    known_outputs: &BTreeMap<OutputRef, KnownOutput>,
) -> Option<u64> {
    let input_total = tx.inputs.iter().try_fold(0u64, |total, input| {
        total.checked_add(
            known_outputs
                .get(&OutputRef::new(input.previous_txid, input.output_index))?
                .value_atoms,
        )
    })?;
    let output_total = tx
        .outputs
        .iter()
        .try_fold(0u64, |total, output| total.checked_add(output.value_atoms))?;
    input_total.checked_sub(output_total)
}

fn disconnect_transaction(
    addresses: &mut BTreeMap<String, IndexedAddressRecord>,
    known_outputs: &mut BTreeMap<OutputRef, KnownOutput>,
    touched: &mut BTreeSet<String>,
    network: Network,
    tx: &Transaction,
    context: TransactionIndexContext,
) {
    let txid = tx.txid();
    let txid_hex = hex::encode(txid);

    for (output_index, _) in tx.outputs.iter().enumerate() {
        let output_ref = OutputRef::new(txid, output_index as u32);
        let Some(known_output) = known_outputs.remove(&output_ref) else {
            continue;
        };
        if let Some(address) = known_output.address {
            touched.insert(address.clone());
            if let Some(record) = addresses.get_mut(&address) {
                if let Some(index) = record
                    .utxos
                    .iter()
                    .position(|utxo| utxo.txid == txid && utxo.output_index == output_index as u32)
                {
                    let removed = record.utxos.remove(index);
                    record.balance_atoms = record.balance_atoms.saturating_sub(removed.value_atoms);
                }
            }
        }
    }

    for input in &tx.inputs {
        if let Some(previous) =
            known_outputs.get(&OutputRef::new(input.previous_txid, input.output_index))
        {
            if let Some(address) = previous.address.as_ref() {
                touched.insert(address.clone());
                let record = addresses
                    .entry(address.clone())
                    .or_insert_with(|| indexed_address_record_from_address(address));
                record.utxos.push(UtxoEntry::new(
                    network,
                    input.previous_txid,
                    input.output_index,
                    previous.value_atoms,
                    previous.locking_script.clone(),
                    previous.created_height,
                    previous.is_coinbase,
                ));
                record.balance_atoms = record.balance_atoms.saturating_add(previous.value_atoms);
            }
        }
    }

    for address in touched.iter() {
        if let Some(record) = addresses.get_mut(address) {
            record
                .transactions
                .retain(|entry| !(entry.txid == txid_hex && entry.source == context.source));
        }
    }
}

fn push_transaction_entries(
    addresses: &mut BTreeMap<String, IndexedAddressRecord>,
    tx: &Transaction,
    context: TransactionIndexContext,
    per_address: BTreeMap<String, AddressTxAccumulator>,
) {
    let TransactionIndexContext {
        height,
        block_hash,
        timestamp,
        fee_atoms,
        source,
    } = context;
    let txid = tx.txid();

    for (address, accumulator) in per_address {
        let net_atoms = accumulator.received_atoms as i128 - accumulator.sent_atoms as i128;
        let kind = if tx.is_coinbase() && accumulator.received_atoms > 0 {
            "mined"
        } else if accumulator.sent_atoms > 0 && accumulator.received_atoms > 0 {
            "self_transfer"
        } else if accumulator.sent_atoms > 0 {
            "sent"
        } else {
            "received"
        };
        let entry = AddressTransactionEntry {
            txid: hex::encode(txid),
            source: source.to_string(),
            block_hash: block_hash.map(hex::encode),
            height,
            timestamp,
            kind: kind.to_string(),
            received_atoms: accumulator.received_atoms,
            sent_atoms: accumulator.sent_atoms,
            net_atoms: net_atoms.to_string(),
            received_atho: format_atoms_decimal(accumulator.received_atoms),
            sent_atho: format_atoms_decimal(accumulator.sent_atoms),
            net_atho: format_signed_atoms_decimal(net_atoms),
            fee_atoms,
            confirmed: source == "chain",
        };
        let record = addresses
            .entry(address.clone())
            .or_insert_with(|| indexed_address_record_from_address(&address));
        record.transactions.push(entry);
    }
}

fn finalize_touched_addresses(
    addresses: &mut BTreeMap<String, IndexedAddressRecord>,
    touched: BTreeSet<String>,
) {
    for address in touched {
        let should_remove = if let Some(record) = addresses.get_mut(&address) {
            sort_address_record(record);
            record.transactions.is_empty() && record.utxos.is_empty()
        } else {
            false
        };
        if should_remove {
            addresses.remove(&address);
        }
    }
}

fn sort_address_record(record: &mut IndexedAddressRecord) {
    record.transactions.sort_by(|left, right| {
        right
            .confirmed
            .cmp(&left.confirmed)
            .then(right.timestamp.cmp(&left.timestamp))
            .then(right.height.cmp(&left.height))
            .then(right.txid.cmp(&left.txid))
    });
    record.utxos.sort_by(|left, right| {
        right
            .created_height
            .cmp(&left.created_height)
            .then(left.txid.cmp(&right.txid))
            .then(left.output_index.cmp(&right.output_index))
    });
}

fn indexed_address_record_from_address(address: &str) -> IndexedAddressRecord {
    let payment_digest = decode_payment_address_auto(address)
        .map(|decoded| compatibility_payment_digest(&decoded.locking_script))
        .unwrap_or([0; 32]);
    IndexedAddressRecord {
        payment_digest,
        ..IndexedAddressRecord::default()
    }
}

fn indexed_address_record_from_script(locking_script: &[u8]) -> IndexedAddressRecord {
    let payment_digest = compatibility_payment_digest(locking_script);
    IndexedAddressRecord {
        payment_digest,
        ..IndexedAddressRecord::default()
    }
}

fn script_address_hint(network: Network, locking_script: &[u8]) -> Option<String> {
    if let Some(digest) = atho_core::address::payment_digest_from_locking_script(locking_script) {
        return Some(encode_base56_address(network, &digest));
    }
    slh_commitment_from_locking_script(locking_script)
        .map(|commitment| encode_slh_address(network, &commitment))
}

fn compatibility_payment_digest(locking_script: &[u8]) -> [u8; 32] {
    atho_core::address::payment_lock_identifier(locking_script)
        .unwrap_or_else(|| sha3_256(locking_script))
}

fn decode_txid(encoded: &str) -> Option<[u8; 48]> {
    hex::decode(encoded).ok()?.try_into().ok()
}

fn wallet_confirmation_count(created_height: u64, tip_height: u64) -> u64 {
    tip_height
        .checked_sub(created_height)
        .map_or(0, |depth| depth.saturating_add(1))
}

fn indexed_wallet_label(prefix: &str, labels: &[String]) -> String {
    match labels {
        [] => prefix.to_string(),
        [label] => format!("{prefix} to {label}"),
        _ => format!("{prefix} to {} outputs", labels.len()),
    }
}

struct ConfirmedWalletActivity {
    height: u64,
    timestamp_unix: Option<u64>,
    wallet_addresses: Vec<String>,
    external_output_addresses: Vec<String>,
    outputs: Vec<WalletActivityOutput>,
    fee_atoms: Option<u64>,
    confirmations: u64,
    kind: WalletActivityKind,
    label: String,
    amount_atoms: i128,
    txid: [u8; 48],
}

fn confirmed_wallet_activity(activity: ConfirmedWalletActivity) -> WalletActivityEntry {
    WalletActivityEntry {
        height: activity.height,
        timestamp_unix: activity.timestamp_unix,
        wallet_addresses: activity.wallet_addresses,
        external_output_addresses: activity.external_output_addresses,
        outputs: activity.outputs,
        fee_atoms: activity.fee_atoms,
        reorg_details: None,
        pending: false,
        status: WalletActivityStatus::Confirmed,
        confirmations: activity.confirmations,
        settlement_confirmations_required: DEFAULT_WALLET_MIN_CONFIRMATIONS,
        settlement_eligible: activity.confirmations >= DEFAULT_WALLET_MIN_CONFIRMATIONS,
        settlement_quarantined: activity.confirmations < DEFAULT_WALLET_MIN_CONFIRMATIONS,
        settlement_quarantine_reason: (activity.confirmations < DEFAULT_WALLET_MIN_CONFIRMATIONS)
            .then(|| String::from("awaiting_confirmations")),
        fast_settlement_eligible: false,
        fast_settlement_status: None,
        kind: activity.kind,
        label: activity.label,
        amount_atoms: activity.amount_atoms,
        txid: activity.txid,
    }
}

fn render_utxo_value(
    spend_height: u64,
    network: Network,
    entry: &UtxoEntry,
    min_confirmations: u64,
) -> Value {
    let confirmations = entry.confirmation_count(spend_height);
    let required_confirmations = entry.required_confirmations();
    let address_hint = script_address_hint(network, &entry.locking_script);
    json!({
        "txid": hex::encode(entry.txid),
        "vout": entry.output_index,
        "value_atoms": entry.value_atoms,
        "value_atho": format_atoms_decimal(entry.value_atoms),
        "confirmations": confirmations,
        "coinbase": entry.is_coinbase,
        "required_confirmations": required_confirmations,
        "remaining_confirmations": required_confirmations.saturating_sub(confirmations),
        "meets_min_confirmations": confirmations >= min_confirmations,
        "spendable": entry.is_spendable_at(spend_height),
        "created_height": entry.created_height,
        "locking_script_hex": hex::encode(&entry.locking_script),
        "address_hint": address_hint,
        "address_typo_check": address_hint
            .as_deref()
            .and_then(|address| address_typo_check(address).ok()),
    })
}

fn format_atoms_decimal(atoms: u64) -> String {
    let whole = atoms / ATOMS_PER_ATHO;
    let fractional = atoms % ATOMS_PER_ATHO;
    format!("{whole}.{fractional:0DECIMALS$}")
}

fn format_signed_atoms_decimal(atoms: i128) -> String {
    let negative = atoms.is_negative();
    let magnitude = atoms.unsigned_abs();
    let whole = magnitude / ATOMS_PER_ATHO as u128;
    let fractional = magnitude % ATOMS_PER_ATHO as u128;
    if negative {
        format!("-{whole}.{fractional:0DECIMALS$}")
    } else {
        format!("{whole}.{fractional:0DECIMALS$}")
    }
}

fn paginate<T>(items: &[T], limit: usize, offset: usize) -> &[T] {
    if offset >= items.len() {
        return &items[0..0];
    }
    let end = offset.saturating_add(limit).min(items.len());
    &items[offset..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NodeConfig;
    use crate::service::NodeService;
    use atho_core::address::{
        address_typo_check_for_digest, encode_base56_address, encode_slh_address,
        slh_locking_script,
    };
    use atho_core::block::{merkle_root, witness_root, BlockHeader};
    use atho_core::transaction::{TxInput, TxOutput};
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_storage::utxo::UtxoEntry;
    use std::ffi::OsString;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
        _lock: crate::test_support::TestLockGuard,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &std::path::Path) -> Self {
            let lock = crate::test_support::acquire_global_test_lock();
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
            "atho-explorer-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn indexed_test_block(
        height: u64,
        previous_block_hash: [u8; 48],
        transactions: Vec<Transaction>,
    ) -> Block {
        Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Regnet,
                height,
                previous_block_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height,
                difficulty_target_or_bits: [0x0f; 48],
                nonce: height,
            },
            transactions,
        )
    }

    fn indexed_test_coinbase(locking_script: Vec<u8>, value_atoms: u64) -> Transaction {
        Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms,
                locking_script,
            }],
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    fn indexed_test_transfer(
        previous_txid: [u8; 48],
        previous_index: u32,
        outputs: Vec<TxOutput>,
    ) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                output_index: previous_index,
                unlocking_script: Vec::new(),
            }],
            outputs,
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    #[test]
    fn large_same_address_spend_updates_index_in_one_batch() {
        let network = Network::Regnet;
        let digest = [7u8; 32];
        let address = encode_base56_address(network, &digest);
        let mut record = indexed_address_record_from_address(&address);
        let mut known_outputs = BTreeMap::new();
        let mut inputs = Vec::new();
        for index in 0..5_000u32 {
            let mut previous_txid = [0u8; 48];
            previous_txid[..4].copy_from_slice(&index.to_le_bytes());
            let reference = OutputRef::new(previous_txid, 0);
            known_outputs.insert(
                reference,
                KnownOutput {
                    address: Some(address.clone()),
                    value_atoms: 1,
                    locking_script: atho_core::address::falcon_locking_script(&digest).to_vec(),
                    created_height: 1,
                    is_coinbase: false,
                },
            );
            record.utxos.push(UtxoEntry::new(
                network,
                previous_txid,
                0,
                1,
                atho_core::address::falcon_locking_script(&digest).to_vec(),
                1,
                false,
            ));
            inputs.push(TxInput {
                previous_txid,
                output_index: 0,
                unlocking_script: Vec::new(),
            });
        }
        record.balance_atoms = 5_000;
        let mut addresses = BTreeMap::from([(address.clone(), record)]);
        let transaction = Transaction {
            version: 1,
            inputs,
            outputs: Vec::new(),
            lock_time: 0,
            witness: Vec::new(),
        };
        let mut touched = BTreeSet::new();
        connect_transaction(
            &mut addresses,
            &mut known_outputs,
            &mut touched,
            network,
            &transaction,
            TransactionIndexContext {
                height: Some(2),
                block_hash: Some([9; 48]),
                timestamp: Some(2),
                fee_atoms: None,
                source: "chain",
            },
        );
        let updated = addresses.get(&address).expect("indexed address");
        assert_eq!(updated.balance_atoms, 0);
        assert!(updated.utxos.is_empty());
        assert_eq!(updated.transactions.len(), 1);
        assert_eq!(updated.transactions[0].sent_atoms, 5_000);
        assert!(touched.contains(&address));
    }

    #[test]
    fn indexed_wallet_view_matches_canonical_history_without_chain_rescan() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: encode_base56_address(Network::Regnet, &wallet_digest),
        }];

        let mined = indexed_test_coinbase(
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            500,
        );
        let block_one = indexed_test_block(1, [0; 48], vec![mined.clone()]);
        let external_seed = indexed_test_coinbase(
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            900,
        );
        let funding = indexed_test_transfer(
            external_seed.txid(),
            0,
            vec![TxOutput {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
        );
        let block_two = indexed_test_block(
            2,
            block_one.header.block_hash(),
            vec![external_seed, funding.clone()],
        );
        let spend = indexed_test_transfer(
            funding.txid(),
            0,
            vec![TxOutput {
                value_atoms: 250,
                locking_script: atho_core::address::falcon_locking_script(&external_digest)
                    .to_vec(),
            }],
        );
        let block_three = indexed_test_block(
            3,
            block_two.header.block_hash(),
            vec![indexed_test_coinbase(vec![9], 50), spend],
        );
        let blocks = vec![block_one, block_two, block_three];

        let mut index = ExplorerIndex::default_for_network(Network::Regnet);
        for block in &blocks {
            index.connect_block(Network::Regnet, block);
            index.canonical_hashes.push(CanonicalHash {
                hash: block.header.block_hash(),
            });
        }
        index.tip_height = 3;
        index.tip_hash = blocks.last().expect("tip").header.block_hash();

        let mut expected = crate::wallet_history::derive_wallet_activity(&blocks, &tracked);
        crate::wallet_history::sort_wallet_activity(&mut expected);
        let mut indexed = index
            .wallet_chain_view(&tracked)
            .expect("indexed wallet view");
        crate::wallet_history::sort_wallet_activity(&mut indexed.activity);

        assert_eq!(
            indexed
                .activity
                .iter()
                .find(|row| row.kind == WalletActivityKind::Sent)
                .and_then(|row| row.fee_atoms),
            Some(150)
        );
        for row in &mut indexed.activity {
            row.fee_atoms = None;
        }
        assert_eq!(indexed.activity, expected);
        assert_eq!(indexed.used_payment_digests, vec![wallet_digest]);
        assert_eq!(indexed.owned_chain_outputs.len(), 1);
        assert_eq!(indexed.owned_chain_outputs[0].txid, mined.txid());
    }

    #[test]
    fn indexed_wallet_view_tracks_slh_lock_and_checksum_address() {
        let commitment = [0x63; 32];
        let locking_script = slh_locking_script(&commitment).to_vec();
        let address = encode_slh_address(Network::Regnet, &commitment);
        let identifier = sha3_256(&locking_script);
        let tracked = vec![WalletHistoryAddress {
            payment_digest: identifier,
            address: address.clone(),
        }];
        let mined = indexed_test_coinbase(locking_script, 777);
        let block = indexed_test_block(1, [0; 48], vec![mined.clone()]);
        let mut index = ExplorerIndex::default_for_network(Network::Regnet);
        index.connect_block(Network::Regnet, &block);
        index.tip_height = 1;
        index.tip_hash = block.header.block_hash();

        let view = index.wallet_chain_view(&tracked).expect("Hash wallet view");
        assert_eq!(view.used_payment_digests, vec![identifier]);
        assert_eq!(view.owned_chain_outputs.len(), 1);
        assert_eq!(view.owned_chain_outputs[0].txid, mined.txid());
        let summary = index
            .address_summary_value(Network::Regnet, &address, 1, 10, 0)
            .expect("Hash explorer summary");
        assert_eq!(summary["address"], address);
        assert_eq!(
            summary["typo_check"],
            address_typo_check(&address).expect("Hash checksum and typo check")
        );
        assert_eq!(summary["balance_atoms"], 777);
    }

    #[test]
    fn rebuild_indexes_genesis_reward_address() {
        let root = temp_data_dir("genesis-address");
        fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        let digest = [7u8; 32];
        let address = encode_base56_address(Network::Regnet, &digest);
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                node.height(),
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    [0x33; 48],
                    0,
                    12_345,
                    atho_core::address::falcon_locking_script(&digest).to_vec(),
                    node.height(),
                    false,
                )],
            )
            .expect("seed visible utxo");
        });
        let index = ExplorerIndex::rebuild(service.node_ref()).expect("index");
        let summary = index
            .address_summary_value(Network::Regnet, &address, 1, 10, 0)
            .expect("address summary");
        assert_eq!(summary["address"], address);
        assert_eq!(
            summary["typo_check"],
            address_typo_check_for_digest(Network::Regnet, &digest)
        );
        assert_eq!(summary["utxo_count"], 1);
        assert_eq!(summary["balance_atoms"], 12_345);
        assert_eq!(summary["policy_balance_atoms"], 12_345);
        let utxos = index
            .address_utxos_value(
                Network::Regnet,
                service.node_ref().height(),
                &address,
                1,
                10,
                0,
            )
            .expect("address UTXOs");
        assert_eq!(
            utxos["utxos"][0]["address_typo_check"],
            address_typo_check_for_digest(Network::Regnet, &digest)
        );
    }
}

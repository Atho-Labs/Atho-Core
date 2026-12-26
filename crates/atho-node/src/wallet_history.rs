// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Wallet activity extraction from on-chain and mempool data.
use crate::mempool::MempoolEntry;
use atho_core::address::{
    authorization_profile_from_locking_script, decode_payment_address_auto, encode_base56_address,
    encode_slh_address, slh_commitment_from_locking_script,
};
use atho_core::block::Block;
use atho_core::constants::{COINBASE_MATURITY_BLOCKS, DEFAULT_WALLET_MIN_CONFIRMATIONS};
use atho_rpc::request::WalletHistoryAddress;
use atho_rpc::response::{
    WalletActivityEntry, WalletActivityKind, WalletActivityOutput, WalletActivityStatus,
};
use atho_storage::reorg::{ReorgEvent, ReorgTransactionOutcome, ReorgTransactionRecord};
use atho_storage::utxo::UtxoEntry;
use std::cmp::Ordering;
use std::collections::HashMap;

type WalletAddressMap = HashMap<Vec<u8>, ([u8; 32], String)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OutpointKey {
    txid: [u8; 48],
    output_index: u32,
}

pub fn derive_wallet_activity(
    blocks: &[Block],
    addresses: &[WalletHistoryAddress],
) -> Vec<WalletActivityEntry> {
    derive_wallet_activity_with_usage(blocks, addresses).0
}

pub fn derive_wallet_activity_with_usage(
    blocks: &[Block],
    addresses: &[WalletHistoryAddress],
) -> (Vec<WalletActivityEntry>, Vec<[u8; 32]>) {
    // Wallet history is derived from canonical blocks instead of dev TSV exports so the UI and
    // RPC paths see the same on-chain truth that consensus accepted.
    if blocks.is_empty() || addresses.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let address_map = wallet_address_map(addresses);
    let network = wallet_network(addresses);
    let mut known_outputs: HashMap<OutpointKey, u64> = HashMap::new();
    let mut used_payment_digests = std::collections::HashSet::new();
    let mut activities = Vec::new();
    let tip_height = blocks
        .iter()
        .map(|block| block.header.height)
        .max()
        .unwrap_or(0);

    for block in blocks {
        for (tx_index, tx) in block.transactions.iter().enumerate() {
            let txid = tx.txid();
            let mut wallet_input_total = 0u64;
            for input in &tx.inputs {
                if let Some(value) = known_outputs.get(&OutpointKey {
                    txid: input.previous_txid,
                    output_index: input.output_index,
                }) {
                    wallet_input_total = wallet_input_total.saturating_add(*value);
                }
            }

            let mut wallet_output_total = 0u64;
            let mut wallet_output_labels = Vec::new();
            let mut external_output_addresses = Vec::new();
            let mut output_details = Vec::new();
            let mut wallet_output_count = 0usize;
            for (output_index, output) in tx.outputs.iter().enumerate() {
                let Some(locking_script) = locking_script_key(&output.locking_script) else {
                    continue;
                };
                if let Some(network) = network {
                    if let Some(address) = visible_address_for_lock(network, &locking_script) {
                        output_details.push(WalletActivityOutput {
                            address,
                            amount_atoms: output.value_atoms,
                            wallet_owned: address_map.contains_key(&locking_script),
                        });
                    }
                }
                if let Some((identifier, address)) = address_map.get(&locking_script) {
                    used_payment_digests.insert(*identifier);
                    wallet_output_total = wallet_output_total.saturating_add(output.value_atoms);
                    wallet_output_count = wallet_output_count.saturating_add(1);
                    wallet_output_labels.push(address.clone());
                    known_outputs.insert(
                        OutpointKey {
                            txid,
                            output_index: output_index as u32,
                        },
                        output.value_atoms,
                    );
                } else if let Some(network) = network {
                    if let Some(address) = visible_address_for_lock(network, &locking_script) {
                        external_output_addresses.push(address);
                    }
                }
            }

            if tx.is_coinbase() && tx_index == 0 && wallet_output_total > 0 {
                activities.push(WalletActivityEntry {
                    height: block.header.height,
                    timestamp_unix: Some(block.header.timestamp),
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses: Vec::new(),
                    outputs: output_details.clone(),
                    fee_atoms: None,
                    reorg_details: None,
                    pending: false,
                    status: WalletActivityStatus::Confirmed,
                    confirmations: confirmation_count(block.header.height, tip_height),
                    settlement_confirmations_required: COINBASE_MATURITY_BLOCKS,
                    settlement_eligible: confirmation_count(block.header.height, tip_height)
                        >= COINBASE_MATURITY_BLOCKS,
                    settlement_quarantined: confirmation_count(block.header.height, tip_height)
                        < COINBASE_MATURITY_BLOCKS,
                    settlement_quarantine_reason: (confirmation_count(
                        block.header.height,
                        tip_height,
                    ) < COINBASE_MATURITY_BLOCKS)
                        .then(|| String::from("immature_coinbase")),
                    fast_settlement_eligible: false,
                    fast_settlement_status: None,
                    kind: WalletActivityKind::Mined,
                    label: format_wallet_label("coinbase reward", &wallet_output_labels),
                    amount_atoms: wallet_output_total as i128,
                    txid,
                });
                continue;
            }

            if wallet_input_total > 0 {
                let debit = wallet_input_total.saturating_sub(wallet_output_total);
                if debit == 0 {
                    continue;
                }
                let external_output_count = tx.outputs.len().saturating_sub(wallet_output_count);
                activities.push(WalletActivityEntry {
                    height: block.header.height,
                    timestamp_unix: Some(block.header.timestamp),
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses,
                    outputs: output_details.clone(),
                    fee_atoms: None,
                    reorg_details: None,
                    pending: false,
                    status: WalletActivityStatus::Confirmed,
                    confirmations: confirmation_count(block.header.height, tip_height),
                    settlement_confirmations_required: DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_eligible: confirmation_count(block.header.height, tip_height)
                        >= DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_quarantined: confirmation_count(block.header.height, tip_height)
                        < DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_quarantine_reason: (confirmation_count(
                        block.header.height,
                        tip_height,
                    ) < DEFAULT_WALLET_MIN_CONFIRMATIONS)
                        .then(|| String::from("awaiting_confirmations")),
                    fast_settlement_eligible: false,
                    fast_settlement_status: None,
                    kind: WalletActivityKind::Sent,
                    label: if external_output_count == 0 {
                        String::from("self transfer")
                    } else {
                        format!("{external_output_count} external output(s)")
                    },
                    amount_atoms: -(debit as i128),
                    txid,
                });
                continue;
            }

            if wallet_output_total > 0 {
                activities.push(WalletActivityEntry {
                    height: block.header.height,
                    timestamp_unix: Some(block.header.timestamp),
                    wallet_addresses: wallet_output_labels.clone(),
                    external_output_addresses: Vec::new(),
                    outputs: output_details,
                    fee_atoms: None,
                    reorg_details: None,
                    pending: false,
                    status: WalletActivityStatus::Confirmed,
                    confirmations: confirmation_count(block.header.height, tip_height),
                    settlement_confirmations_required: DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_eligible: confirmation_count(block.header.height, tip_height)
                        >= DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_quarantined: confirmation_count(block.header.height, tip_height)
                        < DEFAULT_WALLET_MIN_CONFIRMATIONS,
                    settlement_quarantine_reason: (confirmation_count(
                        block.header.height,
                        tip_height,
                    ) < DEFAULT_WALLET_MIN_CONFIRMATIONS)
                        .then(|| String::from("awaiting_confirmations")),
                    fast_settlement_eligible: false,
                    fast_settlement_status: None,
                    kind: WalletActivityKind::Received,
                    label: format_wallet_label("incoming transfer", &wallet_output_labels),
                    amount_atoms: wallet_output_total as i128,
                    txid,
                });
            }
        }
    }

    activities.reverse();
    let used_payment_digests = addresses
        .iter()
        .filter_map(|address| {
            used_payment_digests
                .contains(&address.payment_digest)
                .then_some(address.payment_digest)
        })
        .collect();
    (activities, used_payment_digests)
}

pub fn derive_pending_wallet_activity<'a>(
    entries: impl IntoIterator<Item = &'a MempoolEntry>,
    addresses: &[WalletHistoryAddress],
    owned_chain_outputs: &[UtxoEntry],
    height: u64,
) -> Vec<WalletActivityEntry> {
    if addresses.is_empty() {
        return Vec::new();
    }

    let mempool_entries = entries.into_iter().collect::<Vec<_>>();
    if mempool_entries.is_empty() {
        return Vec::new();
    }

    let address_map = wallet_address_map(addresses);
    let network = wallet_network(addresses);
    let mut known_outputs = owned_chain_outputs
        .iter()
        .filter_map(|utxo| {
            let locking_script = locking_script_key(&utxo.locking_script)?;
            address_map.contains_key(&locking_script).then_some((
                OutpointKey {
                    txid: utxo.txid,
                    output_index: utxo.output_index,
                },
                utxo.value_atoms,
            ))
        })
        .collect::<HashMap<_, _>>();
    let mut output_summaries = HashMap::with_capacity(mempool_entries.len());

    for entry in &mempool_entries {
        let txid = entry.txid();
        let mut summary = PendingOutputSummary::default();
        for (output_index, output) in entry.transaction.outputs.iter().enumerate() {
            let Some(locking_script) = locking_script_key(&output.locking_script) else {
                continue;
            };
            let Some((_, address)) = address_map.get(&locking_script) else {
                continue;
            };
            summary.total_atoms = summary.total_atoms.saturating_add(output.value_atoms);
            summary.labels.push(address.clone());
            summary.count = summary.count.saturating_add(1);
            known_outputs.insert(
                OutpointKey {
                    txid,
                    output_index: output_index as u32,
                },
                output.value_atoms,
            );
        }
        if summary.count > 0 {
            output_summaries.insert(txid, summary);
        }
    }

    let mut activities = Vec::new();
    for entry in mempool_entries {
        let tx = &entry.transaction;
        let txid = entry.txid();
        let output_details = tx
            .outputs
            .iter()
            .filter_map(|output| {
                let locking_script = locking_script_key(&output.locking_script)?;
                let network = network?;
                Some(WalletActivityOutput {
                    address: visible_address_for_lock(network, &locking_script)?,
                    amount_atoms: output.value_atoms,
                    wallet_owned: address_map.contains_key(&locking_script),
                })
            })
            .collect::<Vec<_>>();
        let mut wallet_input_total = 0u64;
        for input in &tx.inputs {
            if let Some(value) = known_outputs.get(&OutpointKey {
                txid: input.previous_txid,
                output_index: input.output_index,
            }) {
                wallet_input_total = wallet_input_total.saturating_add(*value);
            }
        }

        let empty_labels: &[String] = &[];
        let (wallet_output_total, wallet_output_count, wallet_output_labels) =
            if let Some(summary) = output_summaries.get(&txid) {
                (
                    summary.total_atoms,
                    summary.count,
                    summary.labels.as_slice(),
                )
            } else {
                (0, 0, empty_labels)
            };

        if wallet_input_total > 0 {
            let debit = wallet_input_total.saturating_sub(wallet_output_total);
            if debit == 0 {
                continue;
            }
            let external_output_count = tx.outputs.len().saturating_sub(wallet_output_count);
            let external_output_addresses = tx
                .outputs
                .iter()
                .filter_map(|output| locking_script_key(&output.locking_script))
                .filter(|locking_script| !address_map.contains_key(locking_script))
                .filter_map(|locking_script| {
                    network.and_then(|network| visible_address_for_lock(network, &locking_script))
                })
                .collect();
            activities.push(WalletActivityEntry {
                height,
                timestamp_unix: Some(entry.received_at_unix()),
                wallet_addresses: wallet_output_labels.to_vec(),
                external_output_addresses,
                outputs: output_details.clone(),
                fee_atoms: Some(entry.fee_atoms),
                reorg_details: None,
                pending: true,
                status: WalletActivityStatus::Pending,
                confirmations: 0,
                settlement_confirmations_required: DEFAULT_WALLET_MIN_CONFIRMATIONS,
                settlement_eligible: false,
                settlement_quarantined: true,
                settlement_quarantine_reason: Some(String::from("unconfirmed")),
                fast_settlement_eligible: false,
                fast_settlement_status: None,
                kind: WalletActivityKind::Sent,
                label: if external_output_count == 0 {
                    String::from("self transfer")
                } else {
                    format!("{external_output_count} external output(s)")
                },
                amount_atoms: -(debit as i128),
                txid,
            });
            continue;
        }

        if wallet_output_total > 0 {
            activities.push(WalletActivityEntry {
                height,
                timestamp_unix: Some(entry.received_at_unix()),
                wallet_addresses: wallet_output_labels.to_vec(),
                external_output_addresses: Vec::new(),
                outputs: output_details,
                fee_atoms: Some(entry.fee_atoms),
                reorg_details: None,
                pending: true,
                status: WalletActivityStatus::Pending,
                confirmations: 0,
                settlement_confirmations_required: DEFAULT_WALLET_MIN_CONFIRMATIONS,
                settlement_eligible: false,
                settlement_quarantined: true,
                settlement_quarantine_reason: Some(String::from("unconfirmed")),
                fast_settlement_eligible: false,
                fast_settlement_status: None,
                kind: WalletActivityKind::Received,
                label: format_wallet_label("incoming transfer", wallet_output_labels),
                amount_atoms: wallet_output_total as i128,
                txid,
            });
        }
    }

    sort_wallet_activity(&mut activities);
    activities
}

pub fn apply_reorg_wallet_activity(
    activities: &mut Vec<WalletActivityEntry>,
    events: &[ReorgEvent],
    addresses: &[WalletHistoryAddress],
) {
    if events.is_empty() || addresses.is_empty() {
        return;
    }
    let address_map = wallet_address_map(addresses);
    let mut seen = std::collections::HashSet::new();

    for (event, record) in events
        .iter()
        .rev()
        .flat_map(|event| event.transactions.iter().map(move |record| (event, record)))
    {
        if !seen.insert(record.txid) {
            continue;
        }
        let status = wallet_status_for_reorg_outcome(record.outcome);
        if let Some(existing) = activities
            .iter_mut()
            .find(|activity| activity.txid == record.txid)
        {
            existing.reorg_details = Some(reorg_record_details(record, event));
            if existing.status == WalletActivityStatus::Confirmed {
                if existing.confirmations < existing.settlement_confirmations_required {
                    existing.settlement_eligible = false;
                    existing.settlement_quarantined = true;
                    existing.settlement_quarantine_reason =
                        Some(String::from("reorg_reconfirmation"));
                }
            } else {
                existing.status = status;
                existing.pending =
                    matches!(record.outcome, ReorgTransactionOutcome::RestoredToMempool);
                existing.height = record.original_height;
                existing.timestamp_unix = Some(event.observed_at_unix);
                existing.confirmations = 0;
                existing.settlement_eligible = false;
                existing.settlement_quarantined = true;
                existing.settlement_quarantine_reason = Some(reorg_quarantine_reason(status));
            }
            continue;
        }
        if let Some(activity) = wallet_activity_from_reorg(record, status, &address_map, event) {
            activities.push(activity);
        }
    }
}

fn wallet_activity_from_reorg(
    record: &ReorgTransactionRecord,
    status: WalletActivityStatus,
    address_map: &WalletAddressMap,
    event: &ReorgEvent,
) -> Option<WalletActivityEntry> {
    let network = event.network;
    let mut wallet_input_total = 0u64;
    let mut wallet_input_found = false;
    for input in &record.inputs {
        let Some(locking_script) = locking_script_key(&input.locking_script) else {
            continue;
        };
        if address_map.contains_key(&locking_script) {
            wallet_input_found = true;
            wallet_input_total = wallet_input_total.saturating_add(input.value_atoms.unwrap_or(0));
        }
    }

    let mut wallet_output_total = 0u64;
    let mut wallet_output_labels = Vec::new();
    let mut external_output_addresses = Vec::new();
    let mut output_details = Vec::new();
    let mut wallet_output_count = 0usize;
    for output in &record.outputs {
        let Some(locking_script) = locking_script_key(&output.locking_script) else {
            continue;
        };
        if let Some(address) = visible_address_for_lock(network, &locking_script) {
            output_details.push(WalletActivityOutput {
                address,
                amount_atoms: output.value_atoms,
                wallet_owned: address_map.contains_key(&locking_script),
            });
        }
        if let Some((_, address)) = address_map.get(&locking_script) {
            wallet_output_total = wallet_output_total.saturating_add(output.value_atoms);
            wallet_output_count = wallet_output_count.saturating_add(1);
            wallet_output_labels.push(address.clone());
        } else {
            if let Some(address) = visible_address_for_lock(network, &locking_script) {
                external_output_addresses.push(address);
            }
        }
    }

    let (kind, label, amount_atoms) =
        if record.outcome == ReorgTransactionOutcome::RemovedCoinbase && wallet_output_total > 0 {
            (
                WalletActivityKind::Mined,
                format_wallet_label("coinbase reward", &wallet_output_labels),
                wallet_output_total as i128,
            )
        } else if wallet_input_found {
            let debit = wallet_input_total.saturating_sub(wallet_output_total);
            if debit == 0 && !record.details_truncated {
                return None;
            }
            let external_output_count = record.outputs.len().saturating_sub(wallet_output_count);
            (
                WalletActivityKind::Sent,
                if external_output_count == 0 {
                    String::from("self transfer")
                } else {
                    format!("{external_output_count} external output(s)")
                },
                -(debit as i128),
            )
        } else if wallet_output_total > 0 {
            (
                WalletActivityKind::Received,
                format_wallet_label("incoming transfer", &wallet_output_labels),
                wallet_output_total as i128,
            )
        } else {
            return None;
        };

    Some(WalletActivityEntry {
        height: record.original_height,
        timestamp_unix: Some(event.observed_at_unix),
        wallet_addresses: wallet_output_labels,
        external_output_addresses,
        outputs: output_details,
        fee_atoms: None,
        reorg_details: Some(reorg_record_details(record, event)),
        pending: record.outcome == ReorgTransactionOutcome::RestoredToMempool,
        status,
        confirmations: 0,
        settlement_confirmations_required: if kind == WalletActivityKind::Mined {
            COINBASE_MATURITY_BLOCKS
        } else {
            DEFAULT_WALLET_MIN_CONFIRMATIONS
        },
        settlement_eligible: false,
        settlement_quarantined: true,
        settlement_quarantine_reason: Some(reorg_quarantine_reason(status)),
        fast_settlement_eligible: false,
        fast_settlement_status: None,
        kind,
        label,
        amount_atoms,
        txid: record.txid,
    })
}

fn reorg_record_details(record: &ReorgTransactionRecord, event: &ReorgEvent) -> String {
    let outcome = match record.outcome {
        ReorgTransactionOutcome::ConfirmedOnWinningBranch => "Confirmed on the winning chain",
        ReorgTransactionOutcome::RestoredToMempool => "Returned to the mempool",
        ReorgTransactionOutcome::Conflicted => "Conflicted with a winning-chain spend",
        ReorgTransactionOutcome::Inactive => "No longer active on the winning chain",
        ReorgTransactionOutcome::RemovedCoinbase => "Mining reward removed",
    };
    let mut details = format!(
        "Outcome: {outcome}; original height: {}; fork height: {}; reorg depth: {}; old tip: {}; new tip: {}",
        record.original_height, event.fork_height, event.depth, event.old_tip.height, event.new_tip.height
    );
    if let Some(replacement) = record.replacement.as_ref() {
        details.push_str(&format!(
            "; replacement transaction: {}",
            hex::encode(replacement.txid)
        ));
    }
    if let Some(reason) = record.reason.as_deref() {
        details.push_str(&format!("; reason: {reason}"));
    }
    if record.details_truncated {
        details.push_str("; archived input/output details were truncated");
    }
    details
}

fn confirmation_count(created_height: u64, tip_height: u64) -> u64 {
    tip_height
        .checked_sub(created_height)
        .map_or(0, |depth| depth.saturating_add(1))
}

fn reorg_quarantine_reason(status: WalletActivityStatus) -> String {
    match status {
        WalletActivityStatus::Pending => "unconfirmed",
        WalletActivityStatus::Confirmed => "reorg_reconfirmation",
        WalletActivityStatus::Reorged => "reorged",
        WalletActivityStatus::Conflicted => "conflicted",
    }
    .to_string()
}

fn wallet_status_for_reorg_outcome(outcome: ReorgTransactionOutcome) -> WalletActivityStatus {
    match outcome {
        ReorgTransactionOutcome::ConfirmedOnWinningBranch => WalletActivityStatus::Confirmed,
        ReorgTransactionOutcome::RestoredToMempool
        | ReorgTransactionOutcome::Inactive
        | ReorgTransactionOutcome::RemovedCoinbase => WalletActivityStatus::Reorged,
        ReorgTransactionOutcome::Conflicted => WalletActivityStatus::Conflicted,
    }
}

pub fn sort_wallet_activity(entries: &mut [WalletActivityEntry]) {
    entries.sort_by(wallet_activity_order);
}

#[derive(Default)]
struct PendingOutputSummary {
    total_atoms: u64,
    labels: Vec<String>,
    count: usize,
}

fn format_wallet_label(prefix: &str, labels: &[String]) -> String {
    match labels {
        [] => prefix.to_string(),
        [label] => format!("{prefix} to {label}"),
        _ => format!("{prefix} to {} outputs", labels.len()),
    }
}

fn wallet_address_map(addresses: &[WalletHistoryAddress]) -> WalletAddressMap {
    addresses
        .iter()
        .map(|address| {
            let locking_script = decode_payment_address_auto(&address.address)
                .map(|decoded| decoded.locking_script)
                // RPC and HTTP entry points validate canonical addresses. The
                // fallback keeps internal callers and V1 serialized requests
                // compatible with the historical Standard digest contract.
                .unwrap_or_else(|_| {
                    atho_core::address::falcon_locking_script(&address.payment_digest).to_vec()
                });
            (
                locking_script,
                (address.payment_digest, address.address.clone()),
            )
        })
        .collect()
}

fn wallet_network(addresses: &[WalletHistoryAddress]) -> Option<atho_core::network::Network> {
    addresses
        .iter()
        .find_map(|address| decode_payment_address_auto(&address.address).ok())
        .map(|decoded| decoded.network)
}

fn locking_script_key(locking_script: &[u8]) -> Option<Vec<u8>> {
    authorization_profile_from_locking_script(locking_script).map(|_| locking_script.to_vec())
}

fn visible_address_for_lock(
    network: atho_core::network::Network,
    locking_script: &[u8],
) -> Option<String> {
    if let Some(digest) = atho_core::address::payment_digest_from_locking_script(locking_script) {
        return Some(encode_base56_address(network, &digest));
    }
    slh_commitment_from_locking_script(locking_script)
        .map(|commitment| encode_slh_address(network, &commitment))
}

fn wallet_activity_order(left: &WalletActivityEntry, right: &WalletActivityEntry) -> Ordering {
    right
        .timestamp_unix
        .cmp(&left.timestamp_unix)
        .then_with(|| right.height.cmp(&left.height))
        .then_with(|| right.pending.cmp(&left.pending))
        .then_with(|| wallet_status_rank(left.status).cmp(&wallet_status_rank(right.status)))
        .then_with(|| wallet_kind_rank(left.kind).cmp(&wallet_kind_rank(right.kind)))
        .then_with(|| right.txid.cmp(&left.txid))
}

fn wallet_status_rank(status: WalletActivityStatus) -> u8 {
    match status {
        WalletActivityStatus::Reorged => 0,
        WalletActivityStatus::Conflicted => 1,
        WalletActivityStatus::Pending => 2,
        WalletActivityStatus::Confirmed => 3,
    }
}

fn wallet_kind_rank(kind: WalletActivityKind) -> u8 {
    match kind {
        WalletActivityKind::Mined => 0,
        WalletActivityKind::Received => 1,
        WalletActivityKind::Sent => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::MempoolEntry;
    use atho_core::address::{encode_slh_address, slh_locking_script};
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::crypto::hash::sha3_256;
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput};
    use atho_storage::utxo::UtxoEntry;

    fn block(height: u64, previous_block_hash: [u8; 48], transactions: Vec<Transaction>) -> Block {
        let header = BlockHeader {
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
        };
        Block::new(header, transactions)
    }

    fn coinbase(locking_script: Vec<u8>, value_atoms: u64) -> Transaction {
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

    fn transfer(
        previous_txid: [u8; 48],
        previous_index: u32,
        input_script: Vec<u8>,
        outputs: Vec<TxOutput>,
    ) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                output_index: previous_index,
                unlocking_script: input_script,
            }],
            outputs,
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    #[test]
    fn canonical_history_derives_mined_received_and_sent_rows() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];

        let mined = coinbase(
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            500,
        );
        let block_one = block(1, [0; 48], vec![mined.clone()]);

        let external_seed = coinbase(
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            900,
        );
        let funding = transfer(
            external_seed.txid(),
            0,
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
        );
        let block_two = block(
            2,
            block_one.header.block_hash(),
            vec![external_seed, funding.clone()],
        );

        let spend = transfer(
            funding.txid(),
            0,
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 250,
                locking_script: atho_core::address::falcon_locking_script(&external_digest)
                    .to_vec(),
            }],
        );
        let block_three = block(
            3,
            block_two.header.block_hash(),
            vec![coinbase(vec![9], 50), spend.clone()],
        );

        let (activity, used_payment_digests) =
            derive_wallet_activity_with_usage(&[block_one, block_two, block_three], &tracked);
        assert_eq!(used_payment_digests, vec![wallet_digest]);
        assert_eq!(activity.len(), 3);
        assert_eq!(activity[0].kind, WalletActivityKind::Sent);
        assert_eq!(activity[0].amount_atoms, -400);
        assert_eq!(activity[0].txid, spend.txid());
        assert_eq!(activity[0].confirmations, 1);
        assert!(activity[0].settlement_quarantined);
        assert_eq!(activity[1].kind, WalletActivityKind::Received);
        assert_eq!(activity[1].amount_atoms, 400);
        assert_eq!(activity[1].txid, funding.txid());
        assert_eq!(activity[1].confirmations, 2);
        assert_eq!(
            activity[1].settlement_quarantine_reason.as_deref(),
            Some("awaiting_confirmations")
        );
        assert_eq!(activity[2].kind, WalletActivityKind::Mined);
        let mut older_reorg = activity[0].clone();
        older_reorg.status = WalletActivityStatus::Reorged;
        older_reorg.timestamp_unix = Some(1);
        older_reorg.height = 100;
        let mut newer_payment = activity[1].clone();
        newer_payment.timestamp_unix = Some(2);
        let mut mixed = vec![older_reorg, newer_payment];
        sort_wallet_activity(&mut mixed);
        assert_eq!(mixed[0].status, WalletActivityStatus::Confirmed);
        assert_eq!(activity[2].amount_atoms, 500);
        assert_eq!(activity[2].settlement_confirmations_required, 200);
        assert_eq!(
            activity[2].settlement_quarantine_reason.as_deref(),
            Some("immature_coinbase")
        );
    }

    #[test]
    fn canonical_history_tracks_full_slh_lock_and_preserves_slh_address() {
        let commitment = [0x5au8; 32];
        let locking_script = slh_locking_script(&commitment).to_vec();
        let address = encode_slh_address(Network::Regnet, &commitment);
        let identifier = sha3_256(&locking_script);
        let tracked = vec![WalletHistoryAddress {
            payment_digest: identifier,
            address: address.clone(),
        }];
        let mined = coinbase(locking_script, 500);
        let block_one = block(1, [0; 48], vec![mined]);

        let (activity, used) = derive_wallet_activity_with_usage(&[block_one], &tracked);

        assert_eq!(used, vec![identifier]);
        assert_eq!(activity.len(), 1);
        assert_eq!(activity[0].wallet_addresses, vec![address.clone()]);
        assert_eq!(activity[0].outputs[0].address, address);
        assert!(activity[0].outputs[0].wallet_owned);
    }

    #[test]
    fn mempool_history_derives_pending_received_rows() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];
        let funding = transfer(
            [9u8; 48],
            0,
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
        );
        let entry = MempoolEntry::new(funding.clone(), 600);

        let activity = derive_pending_wallet_activity([&entry], &tracked, &[], 42);

        assert_eq!(activity.len(), 1);
        assert_eq!(activity[0].height, 42);
        assert!(activity[0].pending);
        assert_eq!(activity[0].confirmations, 0);
        assert!(activity[0].settlement_quarantined);
        assert!(!activity[0].settlement_eligible);
        assert_eq!(
            activity[0].settlement_quarantine_reason.as_deref(),
            Some("unconfirmed")
        );
        assert_eq!(activity[0].kind, WalletActivityKind::Received);
        assert_eq!(activity[0].amount_atoms, 400);
        assert_eq!(activity[0].txid, funding.txid());
    }

    #[test]
    fn mempool_history_derives_pending_sent_rows_from_chain_utxos() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];
        let spend = transfer(
            [8u8; 48],
            0,
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            vec![
                TxOutput {
                    value_atoms: 300,
                    locking_script: atho_core::address::falcon_locking_script(&external_digest)
                        .to_vec(),
                },
                TxOutput {
                    value_atoms: 150,
                    locking_script: atho_core::address::falcon_locking_script(&wallet_digest)
                        .to_vec(),
                },
            ],
        );
        let owned = vec![UtxoEntry::new(
            Network::Regnet,
            [8u8; 48],
            0,
            500,
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            41,
            false,
        )];
        let entry = MempoolEntry::new(spend.clone(), 600);

        let activity = derive_pending_wallet_activity([&entry], &tracked, &owned, 42);

        assert_eq!(activity.len(), 1);
        assert!(activity[0].pending);
        assert_eq!(activity[0].kind, WalletActivityKind::Sent);
        assert_eq!(activity[0].amount_atoms, -350);
        assert_eq!(activity[0].txid, spend.txid());
    }

    #[test]
    fn mempool_history_detects_pending_child_spends_of_pending_wallet_outputs() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];
        let parent = transfer(
            [7u8; 48],
            0,
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
        );
        let child = transfer(
            parent.txid(),
            0,
            atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 300,
                locking_script: atho_core::address::falcon_locking_script(&external_digest)
                    .to_vec(),
            }],
        );
        let child_entry = MempoolEntry::new(child.clone(), 600);
        let parent_entry = MempoolEntry::new(parent.clone(), 600);

        let activity =
            derive_pending_wallet_activity([&child_entry, &parent_entry], &tracked, &[], 42);

        assert_eq!(activity.len(), 2);
        assert!(activity.iter().all(|entry| entry.pending));
        assert!(activity.iter().any(|entry| {
            entry.kind == WalletActivityKind::Received
                && entry.amount_atoms == 400
                && entry.txid == parent.txid()
        }));
        assert!(activity.iter().any(|entry| {
            entry.kind == WalletActivityKind::Sent
                && entry.amount_atoms == -400
                && entry.txid == child.txid()
        }));
    }

    #[test]
    fn reorg_history_exposes_reorged_and_conflicted_wallet_states() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];
        let restored_txid = [0x51; 48];
        let conflicted_txid = [0x52; 48];
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: 1,
            network: Network::Regnet,
            depth: 2,
            fork_height: 40,
            old_tip: atho_storage::reorg::ReorgTip {
                height: 42,
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            new_tip: atho_storage::reorg::ReorgTip {
                height: 43,
                block_hash: [2; 48],
                chainwork: vec![2],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 2,
            transactions: vec![
                ReorgTransactionRecord {
                    txid: restored_txid,
                    original_height: 41,
                    outcome: ReorgTransactionOutcome::RestoredToMempool,
                    replacement: None,
                    reason: None,
                    inputs: Vec::new(),
                    outputs: vec![atho_storage::reorg::ReorgOutputRecord {
                        value_atoms: 400,
                        locking_script: atho_core::address::falcon_locking_script(&wallet_digest)
                            .to_vec(),
                    }],
                    details_truncated: false,
                },
                ReorgTransactionRecord {
                    txid: conflicted_txid,
                    original_height: 42,
                    outcome: ReorgTransactionOutcome::Conflicted,
                    replacement: Some(atho_storage::reorg::ReorgTxRef { txid: [0x61; 48] }),
                    reason: None,
                    inputs: vec![atho_storage::reorg::ReorgInputRecord {
                        previous_txid: [0x31; 48],
                        output_index: 0,
                        value_atoms: Some(1_000),
                        locking_script: atho_core::address::falcon_locking_script(&wallet_digest)
                            .to_vec(),
                    }],
                    outputs: vec![atho_storage::reorg::ReorgOutputRecord {
                        value_atoms: 900,
                        locking_script: atho_core::address::falcon_locking_script(&external_digest)
                            .to_vec(),
                    }],
                    details_truncated: false,
                },
            ],
            transaction_records_truncated: false,
            settlement_pause_until_height: Some(63),
            settlement_reviewed_at_unix: None,
        };
        let mut activity = Vec::new();

        apply_reorg_wallet_activity(&mut activity, &[event], &tracked);

        let restored = activity
            .iter()
            .find(|entry| entry.txid == restored_txid)
            .expect("restored wallet row");
        assert_eq!(restored.status, WalletActivityStatus::Reorged);
        assert!(restored.pending);
        assert_eq!(restored.amount_atoms, 400);
        assert_eq!(restored.timestamp_unix, Some(1));
        assert!(restored
            .reorg_details
            .as_deref()
            .unwrap_or_default()
            .contains("original height"));
        let conflicted = activity
            .iter()
            .find(|entry| entry.txid == conflicted_txid)
            .expect("conflicted wallet row");
        assert_eq!(conflicted.status, WalletActivityStatus::Conflicted);
        assert!(!conflicted.pending);
        assert_eq!(conflicted.amount_atoms, -1_000);
        assert!(conflicted
            .reorg_details
            .as_deref()
            .unwrap_or_default()
            .contains(&hex::encode([0x61; 48])));
        assert!(restored.settlement_quarantined);
        assert_eq!(
            restored.settlement_quarantine_reason.as_deref(),
            Some("reorged")
        );
        assert!(conflicted.settlement_quarantined);
        assert_eq!(
            conflicted.settlement_quarantine_reason.as_deref(),
            Some("conflicted")
        );
    }

    #[test]
    fn reorg_touched_deposit_requires_six_canonical_confirmations() {
        let wallet_digest = [1u8; 32];
        let external_digest = [2u8; 32];
        let tracked = vec![WalletHistoryAddress {
            payment_digest: wallet_digest,
            address: String::from("R-test-wallet"),
        }];
        let external_seed = coinbase(
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            1_000,
        );
        let funding = transfer(
            external_seed.txid(),
            0,
            atho_core::address::falcon_locking_script(&external_digest).to_vec(),
            vec![TxOutput {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
        );
        let first = block(1, [0; 48], vec![external_seed, funding.clone()]);
        let mut blocks = vec![first];
        for height in 2..=6 {
            let previous = blocks.last().expect("previous block").header.block_hash();
            blocks.push(block(
                height,
                previous,
                vec![coinbase(
                    atho_core::address::falcon_locking_script(&external_digest).to_vec(),
                    50,
                )],
            ));
        }
        let record = ReorgTransactionRecord {
            txid: funding.txid(),
            original_height: 1,
            outcome: ReorgTransactionOutcome::ConfirmedOnWinningBranch,
            replacement: None,
            reason: Some(String::from(
                "transaction also appears on the winning branch",
            )),
            inputs: Vec::new(),
            outputs: vec![atho_storage::reorg::ReorgOutputRecord {
                value_atoms: 400,
                locking_script: atho_core::address::falcon_locking_script(&wallet_digest).to_vec(),
            }],
            details_truncated: false,
        };
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: 1,
            network: Network::Regnet,
            depth: 1,
            fork_height: 5,
            old_tip: atho_storage::reorg::ReorgTip {
                height: 6,
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            new_tip: atho_storage::reorg::ReorgTip {
                height: 6,
                block_hash: [2; 48],
                chainwork: vec![2],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 1,
            transactions: vec![record],
            transaction_records_truncated: false,
            settlement_pause_until_height: None,
            settlement_reviewed_at_unix: None,
        };

        let mut shallow = derive_wallet_activity(&blocks[..3], &tracked);
        apply_reorg_wallet_activity(&mut shallow, std::slice::from_ref(&event), &tracked);
        let deposit = shallow
            .iter()
            .find(|entry| entry.txid == funding.txid())
            .expect("three-confirmation deposit");
        assert_eq!(deposit.confirmations, 3);
        assert!(deposit.settlement_quarantined);
        assert!(!deposit.settlement_eligible);
        assert_eq!(
            deposit.settlement_quarantine_reason.as_deref(),
            Some("reorg_reconfirmation")
        );

        let mut settled = derive_wallet_activity(&blocks, &tracked);
        apply_reorg_wallet_activity(&mut settled, &[event], &tracked);
        let deposit = settled
            .iter()
            .find(|entry| entry.txid == funding.txid())
            .expect("six-confirmation deposit");
        assert_eq!(deposit.confirmations, 6);
        assert!(deposit.settlement_eligible);
        assert!(!deposit.settlement_quarantined);
        assert_eq!(deposit.settlement_quarantine_reason, None);
    }
}

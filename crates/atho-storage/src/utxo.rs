// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! UTXO entry types and the in-memory UTXO set representation.
use crate::error::StorageError;
use atho_core::block::Block;
use atho_core::consensus::params::consensus_params_for_network;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtxoKey {
    pub txid: [u8; 48],
    pub output_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub network: Network,
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub output_index: u32,
    pub value_atoms: u64,
    pub locking_script: Vec<u8>,
    pub created_height: u64,
    pub is_coinbase: bool,
}

/// Counts confirmations at a candidate block height, including that block.
///
/// Launch V1 uses this inclusive count for both ordinary spends and coinbase
/// maturity. Saturating the final increment keeps the helper total at the
/// `u64` height boundary without changing any reachable consensus result.
pub fn confirmation_count_at_height(created_height: u64, spend_height: u64) -> u64 {
    spend_height
        .checked_sub(created_height)
        .map_or(0, |age| age.saturating_add(1))
}

impl UtxoEntry {
    pub fn new(
        network: Network,
        txid: [u8; 48],
        output_index: u32,
        value_atoms: u64,
        locking_script: Vec<u8>,
        created_height: u64,
        is_coinbase: bool,
    ) -> Self {
        Self {
            network,
            txid,
            output_index,
            value_atoms,
            locking_script,
            created_height,
            is_coinbase,
        }
    }

    pub fn coinbase(
        network: Network,
        txid: [u8; 48],
        output_index: u32,
        value_atoms: u64,
        locking_script: Vec<u8>,
        created_height: u64,
    ) -> Self {
        Self::new(
            network,
            txid,
            output_index,
            value_atoms,
            locking_script,
            created_height,
            true,
        )
    }

    pub fn confirmation_count(&self, spend_height: u64) -> u64 {
        confirmation_count_at_height(self.created_height, spend_height)
    }

    pub fn required_confirmations(&self) -> u64 {
        let params = consensus_params_for_network(self.network);
        if self.is_coinbase {
            params.coinbase_maturity_blocks
        } else {
            params.normal_tx_valid_after_confirmations
        }
    }

    pub fn is_spendable_at(&self, spend_height: u64) -> bool {
        self.confirmation_count(spend_height) >= self.required_confirmations()
    }

    pub fn is_coinbase_mature(&self, spend_height: u64) -> bool {
        self.is_spendable_at(spend_height)
    }
}

#[derive(Debug, Clone)]
pub struct UtxoSet {
    network: Network,
    entries: BTreeMap<UtxoKey, UtxoEntry>,
}

impl UtxoSet {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            entries: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, entry: UtxoEntry) -> Result<(), StorageError> {
        if entry.network != self.network {
            return Err(StorageError::CrossNetworkReplay);
        }
        let key = UtxoKey {
            txid: entry.txid,
            output_index: entry.output_index,
        };
        match self.entries.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(entry);
                Ok(())
            }
            Entry::Occupied(_) => Err(StorageError::DuplicateUtxo),
        }
    }

    pub fn get(&self, txid: [u8; 48], output_index: u32) -> Option<&UtxoEntry> {
        let key = UtxoKey { txid, output_index };
        self.entries.get(&key)
    }

    pub fn remove(&mut self, txid: [u8; 48], output_index: u32) -> Result<UtxoEntry, StorageError> {
        let key = UtxoKey { txid, output_index };
        self.entries.remove(&key).ok_or(StorageError::MissingUtxo)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn entries(&self) -> impl Iterator<Item = &UtxoEntry> {
        self.entries.values()
    }

    /// Applies the UTXO delta for a block that has already passed full consensus
    /// validation for its active chain context.
    ///
    /// This method is deliberately named as a post-validation state transition:
    /// it does not re-check block ordering, coinbase maturity, duplicate inputs,
    /// rewards, signatures, proof-of-work, or timestamp policy. Callers must run
    /// `validation::validate_block_with_context*` first.
    pub fn apply_validated_block(&mut self, block: &Block) -> Result<BlockUndo, StorageError> {
        // The undo journal is built as we go so a partially applied block can
        // always be unwound back to the exact pre-apply state. Chainstate uses
        // the returned journal both for normal disconnection and for reorg
        // rollback when a competing branch fails midway through connection.
        let mut spent_before_block = Vec::new();
        let mut created_in_block = BTreeMap::new();

        for tx in &block.transactions {
            let spent = match spend_inputs(self, tx) {
                Ok(spent) => spent,
                Err(err) => {
                    self.disconnect_block(BlockUndo {
                        spent: spent_before_block,
                        created: created_in_block.into_values().collect(),
                    })
                    .map_err(|_| StorageError::RollbackFailure)?;
                    return Err(err);
                }
            };
            for entry in spent {
                let key = UtxoKey {
                    txid: entry.txid,
                    output_index: entry.output_index,
                };
                // An output created and spent in this block did not exist in
                // the pre-block image. Remove it from the creation journal
                // instead of recording it as something to resurrect.
                if created_in_block.remove(&key).is_none() {
                    spent_before_block.push(entry);
                }
            }

            let created = create_outputs(tx, self.network, block.header.height);
            for output in created {
                if let Err(err) = self.insert(output.clone()) {
                    self.disconnect_block(BlockUndo {
                        spent: spent_before_block,
                        created: created_in_block.into_values().collect(),
                    })
                    .map_err(|_| StorageError::RollbackFailure)?;
                    return Err(err);
                }
                let key = UtxoKey {
                    txid: output.txid,
                    output_index: output.output_index,
                };
                created_in_block.insert(key, output);
            }
        }

        Ok(BlockUndo {
            spent: spent_before_block,
            created: created_in_block.into_values().collect(),
        })
    }

    pub fn disconnect_block(&mut self, undo: BlockUndo) -> Result<(), StorageError> {
        // Reverse output creation before re-inserting spent entries so we
        // restore the precise pre-block UTXO image without duplicate keys.
        // Validate the complete inverse first: a corrupt persisted undo must
        // not partially mutate the active state before reporting failure.
        let mut created_keys = BTreeSet::new();
        for output in &undo.created {
            if output.network != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            let key = UtxoKey {
                txid: output.txid,
                output_index: output.output_index,
            };
            if !created_keys.insert(key) || self.entries.get(&key) != Some(output) {
                return Err(StorageError::CorruptData);
            }
        }
        let mut spent_keys = BTreeSet::new();
        for entry in &undo.spent {
            if entry.network != self.network {
                return Err(StorageError::CrossNetworkReplay);
            }
            let key = UtxoKey {
                txid: entry.txid,
                output_index: entry.output_index,
            };
            if !spent_keys.insert(key)
                || (self.entries.contains_key(&key) && !created_keys.contains(&key))
            {
                return Err(StorageError::CorruptData);
            }
        }
        for output in undo.created {
            self.remove(output.txid, output.output_index)?;
        }
        for entry in undo.spent {
            self.insert(entry)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    pub(crate) spent: Vec<UtxoEntry>,
    pub(crate) created: Vec<UtxoEntry>,
}

impl BlockUndo {
    #[allow(dead_code)]
    pub(crate) fn empty() -> Self {
        Self {
            spent: Vec::new(),
            created: Vec::new(),
        }
    }
}

fn spend_inputs(set: &mut UtxoSet, tx: &Transaction) -> Result<Vec<UtxoEntry>, StorageError> {
    let mut spent = Vec::with_capacity(tx.inputs.len());
    for input in &tx.inputs {
        match set.remove(input.previous_txid, input.output_index) {
            Ok(entry) => spent.push(entry),
            Err(err) => {
                for entry in spent.into_iter().rev() {
                    set.insert(entry)
                        .map_err(|_| StorageError::RollbackFailure)?;
                }
                return Err(err);
            }
        }
    }
    Ok(spent)
}

fn create_outputs(tx: &Transaction, network: Network, created_height: u64) -> Vec<UtxoEntry> {
    let txid = tx.txid();
    tx.outputs
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            !atho_core::genesis::is_mainnet_genesis_message_output(
                network,
                created_height,
                tx,
                *index,
            )
        })
        .map(|(output_index, output)| {
            UtxoEntry::new(
                network,
                txid,
                output_index as u32,
                output.value_atoms,
                output.locking_script.clone(),
                created_height,
                tx.is_coinbase(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_genesis_inscription_never_becomes_a_utxo() {
        let block = atho_core::genesis::genesis_block(Network::Mainnet);
        let txid = block.transactions[0].txid();
        let mut set = UtxoSet::new(Network::Mainnet);
        let undo = set
            .apply_validated_block(&block)
            .expect("apply frozen genesis");
        assert_eq!(set.len(), 1);
        assert!(set.get(txid, 0).is_some());
        assert!(set.get(txid, 1).is_none());
        assert_eq!(undo.created.len(), 1);
        set.disconnect_block(undo)
            .expect("undo without phantom data output");
        assert!(set.is_empty());
    }
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::constants::ADDRESS_DIGEST_BYTES;
    use atho_core::crypto::hash::sha3_256;
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use proptest::prelude::*;

    fn derive_sig_ref_short(txid: &[u8; 48], signature: &[u8], input_index: u32) -> [u8; 2] {
        let mut preimage = Vec::with_capacity(
            b"ATHO_SIG_REF_SHORT_V1".len()
                + txid.len()
                + signature.len()
                + core::mem::size_of::<u32>(),
        );
        preimage.extend_from_slice(b"ATHO_SIG_REF_SHORT_V1");
        preimage.extend_from_slice(txid);
        preimage.extend_from_slice(signature);
        preimage.extend_from_slice(&input_index.to_be_bytes());
        let digest = sha3_256(&preimage);
        [digest[0], digest[1]]
    }

    fn derive_witness_commit_ref(
        txid: &[u8; 48],
        witness_root: &[u8; 48],
        input_index: u32,
    ) -> [u8; 16] {
        let mut preimage = Vec::with_capacity(
            b"ATHO_WITNESS_COMMIT_REF_V1".len()
                + txid.len()
                + core::mem::size_of::<u32>()
                + witness_root.len(),
        );
        preimage.extend_from_slice(b"ATHO_WITNESS_COMMIT_REF_V1");
        preimage.extend_from_slice(txid);
        preimage.extend_from_slice(&input_index.to_be_bytes());
        preimage.extend_from_slice(witness_root);
        let digest = sha3_256(&preimage);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    fn witness_bytes_for_tx(tx: &Transaction) -> Vec<u8> {
        let signature = vec![9, 9, 9];
        let pubkey = vec![8, 8, 8];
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
            pubkey,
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

    #[test]
    fn utxo_set_accepts_entries_and_clears_for_reorg() {
        let mut set = UtxoSet::new(Network::Mainnet);
        let _ = set.insert(UtxoEntry::new(
            Network::Mainnet,
            [7; 48],
            0,
            500,
            vec![1],
            0,
            false,
        ));

        assert_eq!(set.len(), 1);
        set.clear();
        assert!(set.is_empty());
    }

    #[test]
    fn duplicate_insert_leaves_original_entry_unchanged() {
        let mut set = UtxoSet::new(Network::Mainnet);
        let original = UtxoEntry::new(Network::Mainnet, [7; 48], 0, 500, vec![1], 0, false);
        let conflicting = UtxoEntry::new(Network::Mainnet, [7; 48], 0, 900, vec![9], 42, true);

        set.insert(original.clone()).unwrap();
        let err = set.insert(conflicting).unwrap_err();

        assert!(matches!(err, StorageError::DuplicateUtxo));
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.get(original.txid, original.output_index),
            Some(&original)
        );
    }

    #[test]
    fn damaged_undo_never_partially_mutates_utxo_set() {
        let network = Network::Regnet;
        let created = UtxoEntry::new(network, [7; 48], 0, 400, vec![1], 2, false);
        let spent = UtxoEntry::new(network, [8; 48], 0, 500, vec![2], 1, false);
        let mut set = UtxoSet::new(network);
        set.insert(created.clone()).expect("current output");
        let unchanged = set.entries().cloned().collect::<Vec<_>>();

        let mut wrong_value = created.clone();
        wrong_value.value_atoms += 1;
        for undo in [
            BlockUndo {
                spent: vec![spent.clone()],
                created: vec![wrong_value],
            },
            BlockUndo {
                spent: vec![spent.clone()],
                created: vec![created.clone(), created.clone()],
            },
            BlockUndo {
                spent: vec![spent.clone(), spent.clone()],
                created: vec![created.clone()],
            },
        ] {
            assert!(matches!(
                set.disconnect_block(undo),
                Err(StorageError::CorruptData)
            ));
            assert_eq!(set.entries().cloned().collect::<Vec<_>>(), unchanged);
        }
    }

    #[test]
    fn utxo_set_applies_and_disconnects_block() {
        let mut set = UtxoSet::new(Network::Mainnet);
        set.insert(UtxoEntry::new(
            Network::Mainnet,
            [1; 48],
            0,
            500,
            vec![1],
            0,
            false,
        ))
        .unwrap();

        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![2],
            }],
            outputs: vec![TxOutput {
                value_atoms: 400,
                locking_script: vec![3],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            witness: witness_bytes_for_tx(&tx),
            ..tx
        };
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![9],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let transactions = vec![coinbase, tx];
        let mut block = Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 75,
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            transactions,
        );
        block.fees_miner_atoms = 500;

        let undo = set.apply_validated_block(&block).unwrap();
        assert_eq!(set.len(), 2);
        set.disconnect_block(undo).unwrap();
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn disconnect_does_not_resurrect_same_block_parent_output() {
        let mut set = UtxoSet::new(Network::Regnet);
        let funding = UtxoEntry::new(
            Network::Regnet,
            [0x41; 48],
            0,
            500,
            vec![0x11; ADDRESS_DIGEST_BYTES],
            0,
            false,
        );
        set.insert(funding.clone()).unwrap();
        let before = set.entries().cloned().collect::<Vec<_>>();

        let parent = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: funding.txid,
                output_index: funding.output_index,
                unlocking_script: funding.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 450,
                locking_script: vec![0x22; ADDRESS_DIGEST_BYTES],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let parent = Transaction {
            witness: witness_bytes_for_tx(&parent),
            ..parent
        };
        let parent_txid = parent.txid();
        let child = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: parent_txid,
                output_index: 0,
                unlocking_script: vec![0x22; ADDRESS_DIGEST_BYTES],
            }],
            outputs: vec![TxOutput {
                value_atoms: 400,
                locking_script: vec![0x33; ADDRESS_DIGEST_BYTES],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let child = Transaction {
            witness: witness_bytes_for_tx(&child),
            ..child
        };
        let child_txid = child.txid();
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 50,
                locking_script: vec![0x44; ADDRESS_DIGEST_BYTES],
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase, parent, child];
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
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Regnet,
                ),
                nonce: 0,
            },
            transactions,
        );

        let undo = set.apply_validated_block(&block).unwrap();
        assert!(set.get(parent_txid, 0).is_none());
        assert!(set.get(child_txid, 0).is_some());

        set.disconnect_block(undo).unwrap();
        assert_eq!(set.entries().cloned().collect::<Vec<_>>(), before);
        assert!(set.get(parent_txid, 0).is_none());
        assert!(set.get(child_txid, 0).is_none());
    }

    #[test]
    fn spendability_uses_current_confirmation_params() {
        let mainnet_coinbase = UtxoEntry::coinbase(Network::Mainnet, [1; 48], 0, 100, vec![1], 10);
        let testnet_coinbase = UtxoEntry::coinbase(Network::Testnet, [2; 48], 0, 100, vec![2], 10);
        let mainnet_payment = UtxoEntry::new(Network::Mainnet, [3; 48], 0, 100, vec![3], 10, false);
        let testnet_payment = UtxoEntry::new(Network::Testnet, [4; 48], 0, 100, vec![4], 10, false);

        assert_eq!(mainnet_coinbase.required_confirmations(), 200);
        assert!(!mainnet_coinbase.is_spendable_at(10 + 198));
        assert!(mainnet_coinbase.is_spendable_at(10 + 199));

        assert_eq!(testnet_coinbase.required_confirmations(), 200);
        assert!(!testnet_coinbase.is_spendable_at(10 + 198));
        assert!(testnet_coinbase.is_spendable_at(10 + 199));

        assert_eq!(mainnet_payment.required_confirmations(), 1);
        assert!(mainnet_payment.is_spendable_at(10));

        assert_eq!(testnet_payment.required_confirmations(), 1);
        assert!(testnet_payment.is_spendable_at(10));

        let future_payment = UtxoEntry::new(Network::Mainnet, [5; 48], 0, 100, vec![5], 10, false);
        assert_eq!(future_payment.confirmation_count(9), 0);
        assert!(!future_payment.is_spendable_at(9));
    }

    #[test]
    fn confirmation_count_handles_height_boundaries_without_overflow() {
        assert_eq!(confirmation_count_at_height(10, 9), 0);
        assert_eq!(confirmation_count_at_height(10, 10), 1);
        assert_eq!(confirmation_count_at_height(10, 109), 100);
        assert_eq!(confirmation_count_at_height(0, u64::MAX), u64::MAX);
        assert_eq!(confirmation_count_at_height(u64::MAX, u64::MAX), 1);
    }

    #[test]
    fn utxo_set_rolls_back_prior_transactions_when_later_input_fails() {
        let mut set = UtxoSet::new(Network::Mainnet);
        let funding = UtxoEntry::new(Network::Mainnet, [1; 48], 0, 500, vec![1], 0, false);
        set.insert(funding.clone()).unwrap();

        let spend = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: funding.txid,
                output_index: funding.output_index,
                unlocking_script: funding.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 400,
                locking_script: vec![3],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let spend = Transaction {
            witness: witness_bytes_for_tx(&spend),
            ..spend
        };
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![9],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let transactions = vec![coinbase, spend.clone(), spend];
        let block = Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 75,
                difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                    Network::Mainnet,
                ),
                nonce: 0,
            },
            transactions,
        );

        let err = set.apply_validated_block(&block).unwrap_err();
        assert!(matches!(err, StorageError::MissingUtxo));
        assert_eq!(set.len(), 1);
        assert!(set.get(funding.txid, funding.output_index).is_some());
    }

    proptest! {
        #[test]
        fn failed_multihop_delta_restores_every_preexisting_output(
            depth in 2usize..20,
            funding_value in 1_000u64..1_000_000,
            duplicate_spend in any::<bool>(),
        ) {
            // Exercise the state-transition/rollback layer independently of
            // signature validation; these synthetic blocks are not valid chain blocks.
            let network = Network::Regnet;
            let funding = UtxoEntry::new(network, [0xd1; 48], 0, funding_value,
                vec![1], 0, false);
            let unrelated = UtxoEntry::new(network, [0xd2; 48], 7, 777,
                vec![2], 0, false);
            let mut set = UtxoSet::new(network);
            set.insert(funding.clone()).unwrap();
            set.insert(unrelated).unwrap();
            let before = set.entries().cloned().collect::<Vec<_>>();
            let mut previous_txid = funding.txid;
            let mut transactions = Vec::new();
            for index in 0..depth {
                let tx = Transaction { version: 1,
                    inputs: vec![TxInput { previous_txid, output_index: 0,
                        unlocking_script: vec![1] }],
                    outputs: vec![TxOutput { value_atoms: funding_value - index as u64 - 1,
                        locking_script: vec![1] }], lock_time: 0, witness: vec![],
                };
                previous_txid = tx.txid();
                transactions.push(tx);
            }
            let mut fault = transactions.last().unwrap().clone();
            fault.inputs[0].previous_txid = if duplicate_spend { funding.txid } else { [0xee; 48] };
            transactions.push(fault);
            let mut block = Block::default();
            block.header.network_id = network;
            block.header.height = 1;
            block.transactions = transactions;
            prop_assert!(matches!(set.apply_validated_block(&block), Err(StorageError::MissingUtxo)));
            prop_assert_eq!(set.entries().cloned().collect::<Vec<_>>(), before);
        }

        #[test]
        fn apply_then_disconnect_restores_exact_utxo_image(
            funding_value in 2u64..1_000_000,
            spend_value in 1u64..1_000_000,
        ) {
            prop_assume!(spend_value < funding_value);

            let mut set = UtxoSet::new(Network::Regnet);
            let funding = UtxoEntry::new(
                Network::Regnet,
                [0x31; 48],
                0,
                funding_value,
                vec![0x11; ADDRESS_DIGEST_BYTES],
                0,
                false,
            );
            set.insert(funding.clone()).unwrap();
            let before = set.entries().cloned().collect::<Vec<_>>();

            let spend = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: funding.txid,
                    output_index: funding.output_index,
                    unlocking_script: funding.locking_script.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: spend_value,
                    locking_script: vec![0x22; ADDRESS_DIGEST_BYTES],
                }],
                lock_time: 0,
                witness: vec![],
            };
            let spend = Transaction {
                witness: witness_bytes_for_tx(&spend),
                ..spend
            };
            let coinbase = Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: 50,
                    locking_script: vec![0x33; ADDRESS_DIGEST_BYTES],
                }],
                lock_time: 1,
                witness: vec![],
            };
            let transactions = vec![coinbase, spend];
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
                    difficulty_target_or_bits: atho_core::consensus::pow::initial_target_for_network(
                        Network::Regnet,
                    ),
                    nonce: 0,
                },
                transactions,
            );

            let undo = set.apply_validated_block(&block).unwrap();
            set.disconnect_block(undo).unwrap();

            prop_assert_eq!(set.entries().cloned().collect::<Vec<_>>(), before);
        }
    }
}

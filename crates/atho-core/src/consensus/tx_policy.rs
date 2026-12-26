// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Transaction anti-spam policy shared across wallets and nodes.
//!
//! Atho uses profile-specific raw/virtual-byte fees, dust rules, and bounded output
//! counts. Transactions do not carry or solve a separate proof of work.

use crate::constants::{
    DUST_RELAY_VALUE_ATOMS, MAX_STANDARD_OUTPUTS, MIN_TX_FEE_ATOMS,
    MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
};
use crate::network::Network;
use crate::transaction::Transaction;

pub fn minimum_required_fee_atoms(network: Network, tx: &Transaction) -> u64 {
    let _ = network;
    let hash_only = !tx.inputs.is_empty()
        && tx.inputs.iter().all(|input| {
            crate::address::authorization_profile_from_locking_script(&input.unlocking_script)
                == Some(crate::address::AuthorizationProfile::HashSlhDsaShake128s)
        });
    minimum_required_fee_atoms_for_profile_sizes(tx.full_size_bytes(), tx.vsize_bytes(), hash_only)
}

/// Locks are checked against resolved UTXOs before contextual acceptance.
pub fn minimum_required_fee_atoms_for_profile_sizes(
    raw: usize,
    vbytes: usize,
    hash_only: bool,
) -> u64 {
    minimum_required_fee_atoms_for_serialized_size(if hash_only { vbytes } else { raw })
}

pub fn minimum_required_fee_atoms_for_serialized_size(serialized_size_bytes: usize) -> u64 {
    let size_floor =
        (serialized_size_bytes.max(1) as u64).saturating_mul(MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS);
    MIN_TX_FEE_ATOMS.max(size_floor)
}

pub fn minimum_output_amount_atoms(network: Network, tx: &Transaction) -> u64 {
    let _ = network;
    let _ = tx;
    DUST_RELAY_VALUE_ATOMS
}

pub fn maximum_standard_outputs(network: Network, tx: &Transaction) -> usize {
    let _ = network;
    let _ = tx;
    MAX_STANDARD_OUTPUTS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{Transaction, TxInput, TxOutput};

    fn transaction() -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![2; 32],
            }],
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    #[test]
    fn fee_floor_tracks_serialized_size() {
        let tx = transaction();
        assert_eq!(
            minimum_required_fee_atoms(Network::Regnet, &tx),
            minimum_required_fee_atoms_for_serialized_size(tx.full_size_bytes())
        );
    }

    #[test]
    fn dust_and_output_caps_remain_active() {
        let tx = transaction();
        assert_eq!(
            minimum_output_amount_atoms(Network::Mainnet, &tx),
            DUST_RELAY_VALUE_ATOMS
        );
        assert_eq!(
            maximum_standard_outputs(Network::Mainnet, &tx),
            MAX_STANDARD_OUTPUTS
        );
    }
}

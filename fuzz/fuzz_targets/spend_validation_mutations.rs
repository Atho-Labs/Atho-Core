#![no_main]
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

mod common;

use atho_core::network::Network;
use atho_node::validation::derive_sig_ref_short;
use atho_storage::validation::validate_transaction_with_context;
use libfuzzer_sys::fuzz_target;

fn mutation_position(data: &[u8], len: usize) -> (usize, u8) {
    let index = usize::from(data.get(1).copied().unwrap_or(0)) % len;
    let bit = 1u8 << (data.get(2).copied().unwrap_or(0) & 7);
    (index, bit)
}

fn flip_one_byte(bytes: &mut [u8], data: &[u8]) {
    let (index, bit) = mutation_position(data, bytes.len());
    bytes[index] ^= bit;
}

fn refresh_primary_sig_refs(tx: &mut atho_core::transaction::Transaction) {
    let Some(mut witness) = tx.witness_payload() else {
        return;
    };
    let txid = tx.txid();
    for input_ref in &mut witness.input_refs {
        input_ref.sig_ref_short =
            derive_sig_ref_short(&txid, &witness.signature, input_ref.input_index);
    }
    tx.witness = witness.canonical_bytes();
}

fuzz_target!(|data: &[u8]| {
    let fixture = common::validation_fixture();
    let mut tx = fixture.transactions[0].clone();
    let mut utxo = fixture.utxos[0].clone();
    let fee_atoms = fixture.fees[0];
    let mut network = fixture.network;

    match data.first().copied().unwrap_or(0) % 7 {
        0 => {
            flip_one_byte(&mut tx.inputs[0].unlocking_script, data);
            refresh_primary_sig_refs(&mut tx);
        }
        1 => {
            flip_one_byte(&mut utxo.locking_script, data);
        }
        2 => {
            let mut witness = tx.witness_payload().expect("fixture witness");
            flip_one_byte(&mut witness.pubkey, data);
            tx.witness = witness.canonical_bytes();
        }
        3 => {
            let mut witness = tx.witness_payload().expect("fixture witness");
            flip_one_byte(&mut witness.signature, data);
            tx.witness = witness.canonical_bytes();
            refresh_primary_sig_refs(&mut tx);
        }
        4 => {
            network = match data.get(1).copied().unwrap_or(0) % 3 {
                0 => Network::Mainnet,
                1 => Network::Testnet,
                _ => Network::Prunetest,
            };
        }
        5 => {
            let mut witness = tx.witness_payload().expect("fixture witness");
            match data.get(1).copied().unwrap_or(0) % 3 {
                0 => witness.input_refs.clear(),
                1 => witness.input_refs[0].input_index = 1,
                _ => witness.input_refs[0].sig_ref_short[0] ^= 1,
            }
            tx.witness = witness.canonical_bytes();
        }
        _ => {
            let mut witness = tx.witness_payload().expect("fixture witness");
            witness.input_refs[0].input_index = u32::MAX;
            tx.witness = witness.canonical_bytes();
        }
    }

    let result = validate_transaction_with_context(
        &tx,
        fee_atoms,
        network,
        fixture.spend_height,
        |txid, output_index| {
            (*txid == utxo.txid && output_index == utxo.output_index).then(|| utxo.clone())
        },
    );
    assert!(result.is_err(), "mutated spend unexpectedly validated");
});

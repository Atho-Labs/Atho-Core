#![no_main]
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::constants::{DUST_RELAY_VALUE_ATOMS, MAX_STANDARD_OUTPUTS};
use atho_core::network::Network;
use atho_wallet::hd::WalletSeed;
use atho_wallet::wallet::{
    Wallet, WalletSpendRecipient, WalletSpendRequest, WalletSpendUtxo,
};
use libfuzzer_sys::fuzz_target;

fn take_byte(data: &[u8], cursor: &mut usize) -> u8 {
    let value = data.get(*cursor).copied().unwrap_or(0);
    *cursor = cursor.saturating_add(1);
    value
}

fn take_u32(data: &[u8], cursor: &mut usize) -> u32 {
    let mut bytes = [0u8; 4];
    for byte in &mut bytes {
        *byte = take_byte(data, cursor);
    }
    u32::from_le_bytes(bytes)
}

fn take_u64(data: &[u8], cursor: &mut usize) -> u64 {
    let mut bytes = [0u8; 8];
    for byte in &mut bytes {
        *byte = take_byte(data, cursor);
    }
    u64::from_le_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    let mut cursor = 0usize;
    let mut seed = [0u8; 32];
    for byte in &mut seed {
        *byte = take_byte(data, &mut cursor);
    }

    let mut wallet = Wallet::from_seed(WalletSeed(seed), Network::Regnet);
    let funded_address = wallet.checkout_receive_address();
    let change_address = wallet.checkout_change_address();

    let input_count = 1 + usize::from(take_byte(data, &mut cursor) % 2);
    let mut selected_utxos = Vec::with_capacity(input_count);
    let mut total_input_atoms = 0u64;
    for index in 0..input_count {
        let value_atoms =
            DUST_RELAY_VALUE_ATOMS + 500 + (take_u64(data, &mut cursor) % 50_000);
        total_input_atoms = total_input_atoms.saturating_add(value_atoms);
        selected_utxos.push(WalletSpendUtxo {
            previous_txid: [index as u8; 48],
            output_index: take_u32(data, &mut cursor),
            value_atoms,
            locking_script: funded_address.payment_digest.to_vec(),
        });
    }

    let recipient_count =
        1 + usize::from(take_byte(data, &mut cursor) % (MAX_STANDARD_OUTPUTS.min(2) as u8));
    let mut recipient_outputs = Vec::with_capacity(recipient_count);
    let mut requested_recipient_atoms = 0u64;
    for _ in 0..recipient_count {
        let address = wallet.checkout_receive_address();
        let value_atoms =
            DUST_RELAY_VALUE_ATOMS + (take_u64(data, &mut cursor) % 25_000);
        requested_recipient_atoms = requested_recipient_atoms.saturating_add(value_atoms);
        recipient_outputs.push(WalletSpendRecipient {
            locking_script: address.payment_digest.to_vec(),
            amount_atoms: value_atoms,
        });
    }

    let fee_rate_atoms_per_vbyte = match take_byte(data, &mut cursor) % 4 {
        0 => None,
        1 => Some(0),
        2 => Some(1),
        _ => Some(8),
    };
    let include_fee_in_total = take_byte(data, &mut cursor) & 1 == 1;
    let use_split_change = take_byte(data, &mut cursor) & 1 == 1;
    let change_script_count = if use_split_change {
        1 + usize::from(take_byte(data, &mut cursor) % 2)
    } else {
        0
    };
    let change_locking_scripts = if use_split_change {
        (0..change_script_count)
            .map(|_| wallet.checkout_change_address().payment_digest.to_vec())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let recipient_digest = recipient_outputs[0]
        .locking_script
        .as_slice()
        .try_into()
        .expect("standard wallet address locking scripts are 32-byte payment digests");
    let request = WalletSpendRequest {
        selected_utxos,
        recipient_digest,
        amount_atoms: requested_recipient_atoms,
        recipient_outputs,
        include_fee_in_total,
        fee_rate_atoms_per_vbyte,
        transaction_version: 1,
        lock_time: take_u32(data, &mut cursor),
        change_address: (!use_split_change).then_some(change_address),
        change_locking_script: None,
        change_locking_scripts,
    };

    let result = wallet.build_signed_payment_transaction(request.clone());
    if let Ok(spend) = result {
        let output_total = spend
            .transaction
            .checked_output_value_atoms()
            .expect("wallet-built spend outputs should never overflow");
        assert_eq!(output_total.saturating_add(spend.fee_atoms), total_input_atoms);
        if let Some(rate) = request.fee_rate_atoms_per_vbyte.filter(|rate| *rate != 0) {
            assert!(
                spend.fee_atoms
                    >= (spend.transaction.vsize_bytes().max(1) as u64).saturating_mul(rate)
            );
        }
    }
});

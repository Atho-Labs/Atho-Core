// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
use atho_core::{
    address::AuthorizationProfile,
    consensus::tx_policy::minimum_required_fee_atoms,
    network::Network,
    transaction::{Transaction, TxOutput},
};
use atho_storage::{utxo::UtxoEntry, validation::validate_transaction_with_context};
use atho_wallet::{
    hd::WalletSeed,
    psat::Psat,
    wallet::{Wallet, WalletProfile, WalletSpendRecipient, WalletSpendRequest, WalletSpendUtxo},
};

#[test]
fn cross_profile_payments_offline_signing_and_tampering() {
    for source in [
        WalletProfile::StandardFalcon512,
        WalletProfile::HashSlhDsaShake128s,
    ] {
        let target = if source == WalletProfile::StandardFalcon512 {
            WalletProfile::HashSlhDsaShake128s
        } else {
            WalletProfile::StandardFalcon512
        };
        let mut sender = Wallet::from_seed(WalletSeed([0x72; 32]), Network::Regnet);
        sender.select_profile(source);
        let funding = sender.checkout_receive_address();
        let change = sender.checkout_change_address();
        let mut receiver = Wallet::from_seed(WalletSeed([0x73; 32]), Network::Regnet);
        receiver.select_profile(target);
        let recipient = receiver.checkout_receive_address();
        let previous = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 1_000_000,
                locking_script: funding.locking_script.clone(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 0,
            value_atoms: 1_000_000,
            locking_script: funding.locking_script.clone(),
        }];
        let request = WalletSpendRequest {
            selected_utxos: selected.clone(),
            recipient_digest: [0; 32],
            amount_atoms: 100_000,
            recipient_outputs: vec![WalletSpendRecipient {
                locking_script: recipient.locking_script.clone(),
                amount_atoms: 100_000,
            }],
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change),
            change_locking_script: None,
            change_locking_scripts: vec![],
        };
        let unsigned = sender
            .build_unsigned_payment_transaction(request.clone())
            .unwrap();
        let fee = unsigned.fee_atoms;
        let mut offline = Psat::from_unsigned_spend_with_prevouts(
            &sender,
            unsigned,
            &selected,
            vec![previous.clone()],
            10,
        )
        .unwrap();
        let txid = offline.unsigned_transaction.txid();
        assert_eq!(offline.sign_with_wallet(&sender).unwrap(), 1);
        let tx = offline.finalize_for_broadcast().unwrap();
        assert_eq!(tx.txid(), txid);
        assert_eq!(fee, minimum_required_fee_atoms(Network::Regnet, &tx));
        assert_eq!(
            fee,
            if source == WalletProfile::StandardFalcon512 {
                1800
            } else {
                2176
            }
        );
        let lookup = |id: &[u8; 48], index: u32| {
            (*id == previous.txid() && index == 0).then(|| {
                UtxoEntry::new(
                    Network::Regnet,
                    *id,
                    index,
                    1_000_000,
                    funding.locking_script.clone(),
                    1,
                    false,
                )
            })
        };
        assert_eq!(
            validate_transaction_with_context(&tx, fee, Network::Regnet, 10, lookup),
            Ok(fee)
        );
        let mut altered = tx.clone();
        altered.outputs[0].value_atoms += 1;
        assert!(
            validate_transaction_with_context(&altered, fee, Network::Regnet, 10, lookup).is_err()
        );
        assert!(
            validate_transaction_with_context(&tx, fee - 1, Network::Regnet, 10, lookup).is_err()
        );
        assert!(validate_transaction_with_context(&tx, fee, Network::Testnet, 10, lookup).is_err());
        let mut old = tx.clone();
        old.outputs[0].locking_script = vec![1; 65];
        assert!(validate_transaction_with_context(&old, fee, Network::Regnet, 10, lookup).is_err());

        // Real signing must bind two same-owner inputs with one signature,
        // not just satisfy the synthetic serialization/fee vectors.
        let mut grouped_request = request.clone();
        grouped_request.selected_utxos.push(WalletSpendUtxo {
            previous_txid: [0x77; 48],
            output_index: 1,
            value_atoms: 1_000_000,
            locking_script: funding.locking_script.clone(),
        });
        let grouped = sender
            .build_signed_payment_transaction(grouped_request)
            .unwrap();
        let witness = grouped.transaction.witness_payload().unwrap();
        assert_eq!(witness.signer_group_count(), 1);
        assert_eq!(witness.total_input_refs(), 2);
        assert_eq!(
            grouped.fee_atoms,
            if source == WalletProfile::StandardFalcon512 {
                1911
            } else {
                2271
            }
        );
        let grouped_lookup = |id: &[u8; 48], index: u32| {
            if *id == [0x77; 48] && index == 1 {
                Some(UtxoEntry::new(
                    Network::Regnet,
                    *id,
                    index,
                    1_000_000,
                    funding.locking_script.clone(),
                    1,
                    false,
                ))
            } else {
                lookup(id, index)
            }
        };
        assert_eq!(
            validate_transaction_with_context(
                &grouped.transaction,
                grouped.fee_atoms,
                Network::Regnet,
                10,
                grouped_lookup
            ),
            Ok(grouped.fee_atoms)
        );

        let mut mixed = request;
        mixed.selected_utxos.push(WalletSpendUtxo {
            previous_txid: [0x99; 48],
            output_index: 0,
            value_atoms: 1_000_000,
            locking_script: target
                .authorization_profile()
                .locking_script(
                    Network::Regnet,
                    &vec![0; target.authorization_profile().public_key_bytes()],
                )
                .to_vec(),
        });
        assert!(sender.build_unsigned_payment_transaction(mixed).is_err());
        assert_eq!(
            atho_core::address::authorization_profile_from_locking_script(
                &tx.outputs[0].locking_script
            ),
            Some(target.authorization_profile())
        );
        assert!(matches!(
            source.authorization_profile(),
            AuthorizationProfile::StandardFalcon512 | AuthorizationProfile::HashSlhDsaShake128s
        ));
    }
}

#[test]
fn profile_switch_preserves_independent_counters_and_encrypted_backups() {
    let mut wallet = Wallet::from_seed(WalletSeed([0x44; 32]), Network::Regnet);
    let lattice = wallet.checkout_receive_address();
    wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
    let hash = wallet.checkout_receive_address();
    assert_eq!(lattice.path.index, 0);
    assert_eq!(hash.path.index, 0);
    assert!(wallet.set_profile_restore_gap_limit(WalletProfile::StandardFalcon512, 48));
    assert_eq!(wallet.restore_gap_limit(), 16);
    assert_eq!(
        wallet
            .branch(WalletProfile::StandardFalcon512)
            .unwrap()
            .restore_gap_limit(),
        48
    );
    let path =
        std::env::temp_dir().join(format!("atho-dual-wallet-{}.datafile", std::process::id()));
    wallet
        .save_to_datafile_with_iterations(&path, "dual-test-password", 10_000)
        .unwrap();
    let mut loaded =
        Wallet::load_from_datafile_with_iterations(&path, "dual-test-password", 10_000).unwrap();
    assert_eq!(loaded.profile, WalletProfile::HashSlhDsaShake128s);
    assert_eq!(loaded.restore_gap_limit(), 16);
    assert_eq!(
        loaded
            .branch(WalletProfile::StandardFalcon512)
            .unwrap()
            .restore_gap_limit(),
        48
    );
    assert_eq!(loaded.checkout_receive_address().path.index, 1);
    loaded.select_profile(WalletProfile::StandardFalcon512);
    assert_eq!(loaded.checkout_receive_address().path.index, 1);
    let mut restored = Wallet::from_seed(WalletSeed([0x44; 32]), Network::Regnet);
    assert_eq!(restored.checkout_receive_address(), lattice);
    restored.select_profile(WalletProfile::HashSlhDsaShake128s);
    assert_eq!(restored.checkout_receive_address(), hash);
    std::fs::remove_file(path).unwrap();
}

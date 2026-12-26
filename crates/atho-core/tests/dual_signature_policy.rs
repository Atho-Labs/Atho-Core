use atho_core::{
    address::*, consensus::tx_policy::minimum_required_fee_atoms, constants::*, network::Network,
    transaction::*,
};

#[test]
fn independent_both_profile_address_and_typo_vectors_are_frozen() {
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../tests/vectors/dual_signature_addresses_v1.json"
    ))
    .unwrap();
    assert_eq!(rows.len(), 8);
    for row in rows {
        let network = Network::parse(row["network"].as_str().unwrap()).unwrap();
        let lock = hex::decode(row["lock"].as_str().unwrap()).unwrap();
        let address = row["address"].as_str().unwrap();
        let check = row["typo_check"].as_str().unwrap();
        assert_eq!(
            encode_payment_lock(network, &lock).as_deref(),
            Some(address)
        );
        assert_eq!(
            decode_payment_address(address, network)
                .unwrap()
                .locking_script,
            lock
        );
        assert_eq!(address_typo_check(address).unwrap(), check);
        assert_eq!(
            address_typo_check_machine(check).unwrap().len(),
            TYPO_CHECK_MACHINE_CHARS
        );
    }
}

#[test]
fn both_profiles_have_canonical_typed_53_character_addresses() {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ] {
        for profile in [
            AuthorizationProfile::StandardFalcon512,
            AuthorizationProfile::HashSlhDsaShake128s,
        ] {
            for byte in [0, 1, 255] {
                let mut lock = vec![byte; 33];
                lock[0] = profile.id();
                let address = encode_payment_lock(network, &lock).unwrap();
                assert_eq!(address.len(), 53);
                assert!(address.starts_with(network.visible_prefix()));
                let decoded = decode_payment_address_auto(&address).unwrap();
                assert_eq!(decoded.locking_script, lock);
                assert_eq!(decoded.profile, profile);
                assert_eq!(decoded.network, network);
                assert!(decode_payment_address(
                    &address,
                    if network == Network::Mainnet {
                        Network::Testnet
                    } else {
                        Network::Mainnet
                    }
                )
                .is_err());
                assert!(decode_payment_address_auto(&format!("A2{}", &address[1..])).is_err());
            }
        }
    }
    for length in [0, 32, 34, 65] {
        assert!(authorization_profile_from_locking_script(&vec![1; length]).is_none());
    }
    for tag in [0, 3, 4, 0xff] {
        let mut lock = vec![0; 33];
        lock[0] = tag;
        assert!(encode_payment_lock(Network::Mainnet, &lock).is_none());
    }
}

#[test]
fn serializer_matches_all_specification_sizes_and_fees() {
    let rows = [
        (1, 1, 1, 1755, 550, 8080, 2131),
        (1, 2, 1, 1800, 595, 8125, 2176),
        (2, 2, 1, 1911, 690, 8236, 2271),
        (5, 2, 1, 2244, 973, 8569, 2554),
        (10, 2, 1, 2799, 1446, 9124, 3027),
        (24, 2, 1, 4353, 2769, 10678, 4350),
        (25, 2, 1, 4464, 2863, 10789, 4444),
        (100, 2, 1, 12789, 9951, 19114, 11532),
        (2, 2, 2, 3486, 1083, 16136, 4246),
        (5, 2, 5, 8544, 2548, 40169, 10454),
        (10, 2, 10, 16974, 4989, 80224, 20802),
    ];
    for (n, o, g, fr, fv, hr, hv) in rows {
        for (profile, raw, vbytes) in [
            (AuthorizationProfile::StandardFalcon512, fr, fv),
            (AuthorizationProfile::HashSlhDsaShake128s, hr, hv),
        ] {
            let lock = profile
                .locking_script(Network::Regnet, &vec![1; profile.public_key_bytes()])
                .to_vec();
            let groups: Vec<_> = (0..g)
                .map(|group| WitnessSignerGroup {
                    signature: vec![0; profile.signature_bytes()],
                    pubkey: vec![0; profile.public_key_bytes()],
                    input_refs: (group..n)
                        .step_by(g)
                        .map(|i| WitnessInputRef {
                            input_index: i as u32,
                            sig_ref_short: [0; 2],
                            witness_commit_ref: [0; 16],
                        })
                        .collect(),
                })
                .collect();
            let mut tx = Transaction {
                version: 1,
                inputs: (0..n)
                    .map(|i| TxInput {
                        previous_txid: [i as u8; 48],
                        output_index: 0,
                        unlocking_script: lock.clone(),
                    })
                    .collect(),
                outputs: (0..o)
                    .map(|_| TxOutput {
                        value_atoms: 10_000,
                        locking_script: lock.clone(),
                    })
                    .collect(),
                lock_time: 0,
                witness: vec![],
            };
            tx.witness = TxWitness {
                signature: groups[0].signature.clone(),
                pubkey: groups[0].pubkey.clone(),
                input_refs: groups[0].input_refs.clone(),
                additional_signers: groups[1..].to_vec(),
            }
            .canonical_bytes();
            assert_eq!(tx.full_size_bytes(), raw, "{profile:?} {n}/{o}/{g}");
            assert_eq!(tx.vsize_bytes(), vbytes, "{profile:?} {n}/{o}/{g}");
            let expected = if profile == AuthorizationProfile::StandardFalcon512 {
                raw
            } else {
                vbytes
            };
            assert_eq!(
                minimum_required_fee_atoms(Network::Regnet, &tx),
                expected.max(600) as u64
            );
            assert_eq!(
                tx.witness_payload().unwrap().verification_units(),
                g * if profile == AuthorizationProfile::StandardFalcon512 {
                    1
                } else {
                    SLH_SIGNATURE_VERIFICATION_UNITS
                }
            );
        }
    }
}

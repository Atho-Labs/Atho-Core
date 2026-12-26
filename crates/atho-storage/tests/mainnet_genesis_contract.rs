// SPDX-License-Identifier: Apache-2.0
//! Public-entrypoint regression coverage for the frozen mainnet inscription.
use atho_core::{
    block::Block,
    genesis::{genesis_block, is_mainnet_genesis_coinbase, MAINNET_GENESIS_MESSAGE},
    network::Network,
};
use atho_storage::{
    chainstate::{snapshot_utxo_commitment, Chainstate},
    utxo::{UtxoEntry, UtxoSet},
    validation::*,
};

fn validate_all(block: &Block) -> [Result<(), ValidationError>; 6] {
    [
        validate_block(block, 0, Network::Mainnet),
        validate_block_without_pow(block, 0, Network::Mainnet),
        validate_block_stateless_with_active_limit(block, 0, Network::Mainnet, 1_000_000),
        validate_block_with_context_and_active_limit(
            block,
            0,
            Network::Mainnet,
            [0; 48],
            genesis_block(Network::Mainnet)
                .header
                .difficulty_target_or_bits,
            &[],
            1_000_000,
            &UtxoSet::new(Network::Mainnet),
        ),
        validate_block_with_context(
            block,
            0,
            Network::Mainnet,
            [0; 48],
            genesis_block(Network::Mainnet)
                .header
                .difficulty_target_or_bits,
            &[],
            &UtxoSet::new(Network::Mainnet),
        ),
        validate_block_with_context_and_schedule(
            block,
            BlockValidationContext {
                height: 0,
                network: Network::Mainnet,
                expected_previous_hash: [0; 48],
                expected_target: genesis_block(Network::Mainnet)
                    .header
                    .difficulty_target_or_bits,
                previous_blocks: &[],
                active_block_limit_vbytes: 1_000_000,
                utxos: &UtxoSet::new(Network::Mainnet),
            },
            &atho_core::consensus::rules::SCHEDULED_ACTIVATIONS,
        ),
    ]
}

fn data_script(message: &[u8]) -> Vec<u8> {
    let mut result = vec![0x6a, 0x4d];
    result.extend_from_slice(&u16::try_from(message.len()).unwrap().to_le_bytes());
    result.extend_from_slice(message);
    result
}

#[test]
fn canonical_mainnet_genesis_passes_every_block_validation_entrypoint() {
    for result in validate_all(&genesis_block(Network::Mainnet)) {
        result.expect("the complete frozen genesis is valid");
    }
}

#[test]
fn retired_prelaunch_chain_is_rejected_at_every_validation_entrypoint() {
    let mut retired = genesis_block(Network::Mainnet);
    retired.header.timestamp = 1_798_256_504;
    retired.header.nonce = 39_704;
    assert_eq!(
        hex::encode(retired.header.block_hash()),
        "000003c6a2b7d602fccc2e5ba81989b9de6d7c53034e1312b8253873e697f46db6adeb2b4edef767192d4c7b436cb68b"
    );
    assert!(atho_core::consensus::pow::meets_target(
        &retired.header.block_hash(),
        &retired.header.difficulty_target_or_bits
    ));
    for result in validate_all(&retired) {
        assert!(
            result.is_err(),
            "retired prelaunch genesis must never be accepted"
        );
    }
}

#[test]
fn inscription_mutation_matrix_is_rejected_even_with_recomputed_roots() {
    let original = genesis_block(Network::Mainnet);
    for mode in 0..32 {
        let mut block = original.clone();
        let tx = &mut block.transactions[0];
        match mode {
            0 => tx.outputs[1].locking_script.extend_from_slice(b" "),
            1 => tx.outputs[1].locking_script.extend_from_slice(b"\n"),
            2 => {
                tx.outputs[1].locking_script =
                    data_script(MAINNET_GENESIS_MESSAGE.replace('\n', "\r\n").as_bytes())
            }
            3 => tx.outputs[1]
                .locking_script
                .splice(4..4, [0xef, 0xbb, 0xbf])
                .for_each(drop),
            4 => tx.outputs[1].locking_script.truncate(4),
            5 => tx.outputs[1].locking_script[0] = 0x01,
            6 => tx.outputs[1].locking_script[1] = 0x4c,
            7 => tx.outputs[1].locking_script[2] ^= 1,
            8 => tx.outputs[1].locking_script[3] ^= 1,
            9 => {
                tx.outputs[1].locking_script.pop();
            }
            10 => tx.outputs[1].value_atoms = 1,
            11 => tx.outputs[0].value_atoms = 1,
            12 => tx.outputs[0].locking_script[1] ^= 1,
            13 => tx.outputs.swap(0, 1),
            14 => tx.outputs.push(tx.outputs[1].clone()),
            15 => {
                tx.outputs.remove(1);
            }
            16 => tx.version += 1,
            17 => tx.lock_time = 1,
            18 => tx.witness = vec![0],
            19 => {
                let duplicate = tx.clone();
                block.transactions.push(duplicate);
            }
            20 => block.header.timestamp += 1,
            21 => block.header.nonce += 1,
            22 => block.header.previous_block_hash[0] = 1,
            23 => block.header.difficulty_target_or_bits[47] ^= 1,
            24 => block.header.founders_hash_sha3_384[0] ^= 1,
            25 => block.header.founders_hash_sha3_512[0] ^= 1,
            26 => block.fees_total_atoms = 1,
            27 => block.fees_miner_atoms = 1,
            28 => {
                tx.outputs[1].locking_script = tx.outputs[1]
                    .locking_script
                    .iter()
                    .copied()
                    .filter(u8::is_ascii)
                    .collect()
            }
            29 => {
                tx.outputs[1].locking_script = data_script(
                    MAINNET_GENESIS_MESSAGE
                        .trim_end_matches("\n\n— Genull")
                        .as_bytes(),
                )
            }
            30 => {
                tx.outputs[1].locking_script =
                    data_script(MAINNET_GENESIS_MESSAGE.replace(['“', '”'], "\"").as_bytes())
            }
            _ => tx.outputs[1].locking_script.push(0),
        }
        // Text edits retain a well-formed data prefix and correct length.
        // Rejection must pin the wording, not just catch malformed encoding.
        if matches!(mode, 0 | 1 | 3 | 4 | 9 | 28 | 31) {
            let script = &mut block.transactions[0].outputs[1].locking_script;
            let length = u16::try_from(script.len() - 4).unwrap().to_le_bytes();
            script[2..4].copy_from_slice(&length);
        }
        block.header.merkle_root = block.merkle_root();
        block.header.witness_root = block.compute_witness_root();
        assert_ne!(
            block, original,
            "test case must actually change bytes: {mode}"
        );
        for result in validate_all(&block) {
            assert!(
                result.is_err(),
                "mutation {mode} must not be authorized by any validation entrypoint"
            );
        }
    }
}

#[test]
fn mainnet_inscription_has_no_height_or_network_allowance_elsewhere() {
    let main = genesis_block(Network::Mainnet);
    for network in [Network::Testnet, Network::Regnet, Network::Prunetest] {
        let mut transplanted = main.clone();
        transplanted.header.network_id = network;
        assert!(
            validate_block_stateless_with_active_limit(&transplanted, 0, network, 1_000_000)
                .is_err()
        );
    }
    for height in [1, 2, 199, 200, u32::MAX as u64, u64::MAX] {
        let mut block = main.clone();
        block.header.height = height;
        assert!(validate_block_stateless_with_active_limit(
            &block,
            height,
            Network::Mainnet,
            1_000_000
        )
        .is_err());
    }
    assert!(is_mainnet_genesis_coinbase(&main.transactions[0]));
    let mut changed = main.transactions[0].clone();
    changed.outputs[1].value_atoms = 1;
    assert!(!is_mainnet_genesis_coinbase(&changed));
}

#[test]
fn inscription_block_decoder_rejects_every_truncation_and_trailing_bytes() {
    let block = genesis_block(Network::Mainnet);
    let raw = block.canonical_bytes();
    for end in 0..raw.len() {
        assert!(
            Block::from_canonical_bytes(&raw[..end]).is_none(),
            "truncation {end}"
        );
    }
    assert_eq!(Block::from_canonical_bytes(&raw), Some(block));
    for suffix in [vec![0], vec![0xff], vec![0; 48]] {
        let mut trailing = raw.clone();
        trailing.extend(suffix);
        assert!(Block::from_canonical_bytes(&trailing).is_none());
    }
}

#[test]
fn snapshot_cannot_smuggle_an_inscription_utxo_even_with_a_matching_commitment() {
    let original = Chainstate::fresh(Network::Mainnet)
        .export_snapshot_bundle()
        .unwrap();
    for value in [0, 1, u64::MAX] {
        let mut bundle = original.clone();
        let tx = &bundle.blocks[0].transactions[0];
        bundle.utxos.push(UtxoEntry::coinbase(
            Network::Mainnet,
            tx.txid(),
            1,
            value,
            tx.outputs[1].locking_script.clone(),
            0,
        ));
        bundle.utxo_commitment =
            snapshot_utxo_commitment(Network::Mainnet, &bundle.snapshot, &bundle.utxos).unwrap();
        let mut receiver = Chainstate::fresh(Network::Mainnet);
        assert!(receiver.import_snapshot_bundle(bundle).is_err());
        let after = receiver.export_snapshot_bundle().unwrap();
        assert_eq!(after.utxos, original.utxos);
        assert_eq!(after.snapshot.tip_hash, original.snapshot.tip_hash);
    }
}

#[test]
fn valid_proof_of_work_from_the_old_mainnet_anchor_is_still_rejected() {
    let mut previous = genesis_block(Network::Mainnet);
    previous.transactions[0].outputs.pop();
    previous.header.merkle_root = previous.merkle_root();
    previous.header.witness_root = previous.compute_witness_root();
    previous.header.timestamp = 1_795_847_150;
    previous.header.nonce = 259_005;
    assert_eq!(hex::encode(previous.header.block_hash()), "0000521e2e2ad85055492d2cbcd33b61b76fcc9ac63eacdd4f638fd8878e1c7081925b50dacfc7e951cfa8bbf1ae1002");
    assert!(atho_core::consensus::pow::meets_target(
        &previous.header.block_hash(),
        &previous.header.difficulty_target_or_bits
    ));
    for result in validate_all(&previous) {
        assert!(
            result.is_err(),
            "valid PoW cannot authorize a retired genesis"
        );
    }
}

#[test]
fn retired_inscribed_mainnet_anchor_is_rejected_even_with_valid_pow() {
    let mut previous = genesis_block(Network::Mainnet);
    previous.header.timestamp = 1_795_847_150;
    previous.header.nonce = 107_688;
    assert_eq!(hex::encode(previous.header.block_hash()), "00002523669609d6d5790a65f4477babe5210839b553f7366f9d7ca0554baadb1b547bdf0a94f57b2a228a889064e31f");
    assert!(atho_core::consensus::pow::meets_target(
        &previous.header.block_hash(),
        &previous.header.difficulty_target_or_bits
    ));
    for result in validate_all(&previous) {
        assert!(
            result.is_err(),
            "a retired timestamp cannot authorize genesis"
        );
    }
}

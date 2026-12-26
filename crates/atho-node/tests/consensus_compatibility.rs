// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Frozen consensus probe shared by release-to-release comparisons.

use atho_core::address::public_key_digest;
use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
use atho_core::consensus::pow;
use atho_core::consensus::rules;
use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
use atho_core::consensus::subsidy;
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::constants::{ADDRESS_DIGEST_BYTES, BLOCK_TIME_SECONDS, MAX_STANDARD_INPUTS};
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
use atho_crypto::falcon::{generate_from_seed, sign, FalconKeypair};
use atho_node::miner::Miner;
use atho_node::validation::{
    derive_sig_ref_short, finalize_witness_commit_refs, validate_transaction_standard_policy,
    ValidationError,
};
use atho_storage::chainstate::Chainstate;
use atho_storage::error::StorageError;
use atho_storage::utxo::UtxoEntry;

const PRINT_ONLY_ENV: &str = "ATHO_CONSENSUS_FINGERPRINT_PRINT_ONLY";
// Commits P2P magic, resource rules, budgets and the mainnet inscription anchor.
// The legacy-probe assertion separately freezes the probe's non-anchor vectors.
const EXPECTED_CONSENSUS_FINGERPRINT: &str =
    "7775761c554bd57c491b6bd4d4d4875d05d78ee0bafc4283c840b0eb4b44050a37e9b3a326f01b53ebf15320d0a9898f";
const PRE_INSCRIPTION_FINGERPRINT: &str =
    "8106d8104727acb9cee638593e4e4d09e92ee5c04cbdb161860db27dd9ad88b5977a07e4316778ad36384c0b09c8bfb6";

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_usize(out: &mut Vec<u8>, value: usize) {
    push_u64(
        out,
        u64::try_from(value).expect("consensus probe length fits u64"),
    );
}

fn coinbase(network: Network, height: u64, fees: u64, locking_script: Vec<u8>) -> Transaction {
    Transaction {
        version: rules::transaction_version_at_height(height),
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: subsidy::block_subsidy_atoms_for_network(network, height)
                .checked_add(fees)
                .expect("probe coinbase reward"),
            locking_script,
        }],
        lock_time: u32::try_from(height).expect("probe height fits coinbase lock_time"),
        witness: vec![],
    }
}

fn solve_block(block: Block) -> Block {
    Miner::new(1).solve_block(block)
}

fn block_for_tip(state: &Chainstate, timestamp: u64, transactions: Vec<Transaction>) -> Block {
    let height = state.height.saturating_add(1);
    let block = Block::new(
        BlockHeader {
            version: rules::block_version_at_height(height),
            network_id: state.network,
            height,
            previous_block_hash: state.tip_hash,
            merkle_root: merkle_root(&transactions),
            witness_root: witness_root(&transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp,
            difficulty_target_or_bits: state.next_difficulty_target_for_timestamp(timestamp),
            nonce: 0,
        },
        transactions,
    );
    solve_block(block)
}

fn append_deterministic_chain(out: &mut Vec<u8>) {
    let network = Network::Regnet;
    let mut state = Chainstate::new(network);
    let genesis_timestamp = genesis::genesis_state(network).block.header.timestamp;
    let timestamp = genesis_timestamp
        .checked_add(BLOCK_TIME_SECONDS)
        .expect("probe timestamp");
    let block = block_for_tip(
        &state,
        timestamp,
        vec![coinbase(
            network,
            1,
            0,
            atho_core::address::falcon_locking_script(&[1; ADDRESS_DIGEST_BYTES]).to_vec(),
        )],
    );
    out.extend_from_slice(&block.canonical_bytes());
    state
        .connect_block(&block)
        .expect("connect deterministic block");

    push_u64(out, state.height);
    out.extend_from_slice(&state.tip_hash);
    let chainwork = state.chainwork_bytes();
    push_usize(out, chainwork.len());
    out.extend_from_slice(&chainwork);
    push_usize(out, state.utxo_count());
    for entry in state.utxo_entries() {
        out.extend_from_slice(&entry.txid);
        push_u32(out, entry.output_index);
        push_u64(out, entry.value_atoms);
        push_usize(out, entry.locking_script.len());
        out.extend_from_slice(&entry.locking_script);
        push_u64(out, entry.created_height);
        out.push(u8::from(entry.is_coinbase));
    }
}

fn append_difficulty_vectors(out: &mut Vec<u8>) {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ] {
        transcript_network_activation(out, network);
    }

    for spacing in [1u64, BLOCK_TIME_SECONDS, 300] {
        let mut blocks = Vec::new();
        for height in 0..59u64 {
            let mut target = [0u8; 48];
            target[2] = 0x10 + (height % 4) as u8;
            target[47] = height as u8;
            blocks.push(Block {
                header: BlockHeader {
                    version: rules::block_version_at_height(height),
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_700_000_000 + height.saturating_mul(spacing),
                    difficulty_target_or_bits: target,
                    nonce: 0,
                },
                ..Block::default()
            });
            out.extend_from_slice(&pow::target_for_next_block(Network::Mainnet, &blocks));
        }
    }

    let history_for = |network| {
        (1..=pow::POW_PROFILE.averaging_window_blocks)
            .map(|height| Block {
                header: BlockHeader {
                    version: rules::block_version_at_height(height),
                    network_id: network,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_700_100_000
                        + (height - 1).saturating_mul(pow::POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: pow::DIFFICULTY_PROFILE.max_difficulty_target,
                    nonce: height,
                },
                ..Block::default()
            })
            .collect::<Vec<_>>()
    };
    let mainnet = history_for(Network::Mainnet);
    let testnet = history_for(Network::Testnet);
    let tip_time = mainnet
        .last()
        .expect("mainnet parity history")
        .header
        .timestamp;

    out.extend_from_slice(b"mainnet-testnet-difficulty-parity");
    for gap in [1u64, BLOCK_TIME_SECONDS, 600, 601, 3_600, 86_400] {
        let candidate_time = tip_time.saturating_add(gap);
        let mainnet_target =
            pow::target_for_next_block_with_timestamp(Network::Mainnet, &mainnet, candidate_time);
        let testnet_target =
            pow::target_for_next_block_with_timestamp(Network::Testnet, &testnet, candidate_time);
        assert_eq!(testnet_target, mainnet_target, "gap={gap}");
        push_u64(out, gap);
        out.extend_from_slice(&mainnet_target);
        out.extend_from_slice(&testnet_target);
    }

    let mut outage_history = (0..59u64)
        .map(|height| {
            let mut target = [0u8; 48];
            target[2] = 0x10 + (height % 4) as u8;
            target[47] = height as u8;
            Block {
                header: BlockHeader {
                    version: rules::block_version_at_height(height),
                    network_id: Network::Mainnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_700_200_000 + height.saturating_mul(BLOCK_TIME_SECONDS),
                    difficulty_target_or_bits: target,
                    nonce: 0,
                },
                ..Block::default()
            }
        })
        .collect::<Vec<_>>();
    for block in outage_history.iter_mut().skip(35) {
        block.header.timestamp = block.header.timestamp.saturating_add(86_400);
    }
    out.extend_from_slice(b"isolated-outage-hardened-target");
    out.extend_from_slice(&pow::target_for_next_block(
        Network::Mainnet,
        &outage_history,
    ));
}

fn transcript_network_activation(out: &mut Vec<u8>, network: Network) {
    out.push(network.consensus_id());
    push_u64(out, pow::stall_hardening_activation_height(network));
}

fn assert_historical_failure_classes(out: &mut Vec<u8>) {
    let network = Network::Regnet;
    let timestamp = genesis::genesis_state(network)
        .block
        .header
        .timestamp
        .saturating_add(BLOCK_TIME_SECONDS);

    let mut duplicate_state = Chainstate::new(network);
    let duplicate_transaction = Transaction {
        version: rules::transaction_version_at_height(1),
        inputs: vec![TxInput {
            previous_txid: [0x91; 48],
            output_index: 0,
            unlocking_script: atho_core::address::falcon_locking_script(
                &[0x92; ADDRESS_DIGEST_BYTES],
            )
            .to_vec(),
        }],
        outputs: vec![TxOutput {
            value_atoms: 1_000,
            locking_script: atho_core::address::falcon_locking_script(
                &[0x93; ADDRESS_DIGEST_BYTES],
            )
            .to_vec(),
        }],
        lock_time: 0,
        witness: vec![],
    };
    let duplicate_block = block_for_tip(
        &duplicate_state,
        timestamp,
        vec![
            coinbase(
                network,
                1,
                0,
                atho_core::address::falcon_locking_script(&[0x94; ADDRESS_DIGEST_BYTES]).to_vec(),
            ),
            duplicate_transaction.clone(),
            duplicate_transaction,
        ],
    );
    assert!(matches!(
        duplicate_state.connect_block(&duplicate_block),
        Err(StorageError::Validation(
            ValidationError::DuplicateTransactionId
        ))
    ));
    out.extend_from_slice(b"duplicate-transaction-id:rejected");

    let mut inflation_state = Chainstate::new(network);
    let mut overpay = coinbase(
        network,
        1,
        0,
        atho_core::address::falcon_locking_script(&[0x95; ADDRESS_DIGEST_BYTES]).to_vec(),
    );
    overpay.outputs[0].value_atoms = overpay.outputs[0]
        .value_atoms
        .checked_add(1)
        .expect("probe overpayment");
    let inflation_block = block_for_tip(&inflation_state, timestamp, vec![overpay]);
    assert!(matches!(
        inflation_state.connect_block(&inflation_block),
        Err(StorageError::Validation(
            ValidationError::CoinbaseRewardMismatch
        ))
    ));
    out.extend_from_slice(b"coinbase-overpayment:rejected");

    let mut timestamp_state = Chainstate::new(network);
    let median_time = genesis::genesis_state(network).block.header.timestamp;
    let stale_timestamp_block = block_for_tip(
        &timestamp_state,
        median_time,
        vec![coinbase(
            network,
            1,
            0,
            atho_core::address::falcon_locking_script(&[0x96; ADDRESS_DIGEST_BYTES]).to_vec(),
        )],
    );
    assert!(matches!(
        timestamp_state.connect_block(&stale_timestamp_block),
        Err(StorageError::Validation(
            ValidationError::InvalidBlockTimestamp
        ))
    ));
    out.extend_from_slice(b"timestamp-at-mtp:rejected");
}

fn sign_fan_in_transaction(
    network: Network,
    keypair: &FalconKeypair,
    inputs: Vec<TxInput>,
    locking_script: Vec<u8>,
    input_total: u64,
) -> (Transaction, u64) {
    let mut output_value = input_total;
    for _ in 0..4 {
        let mut transaction = Transaction {
            version: rules::transaction_version_at_height(1),
            inputs: inputs.clone(),
            outputs: vec![TxOutput {
                value_atoms: output_value,
                locking_script: locking_script.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(network, &transaction),
        )
        .expect("fan-in Falcon signature");
        let signature_bytes = signature.0;
        let txid = transaction.txid();
        transaction.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: (0..transaction.inputs.len())
                .map(|index| WitnessInputRef {
                    input_index: index as u32,
                    sig_ref_short: derive_sig_ref_short(&txid, &signature_bytes, index as u32),
                    witness_commit_ref: [0; 16],
                })
                .collect(),
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee = minimum_required_fee_atoms(network, &transaction);
        let corrected_output = input_total
            .checked_sub(fee)
            .expect("fan-in input value covers fee");
        if corrected_output == output_value {
            return (transaction, fee);
        }
        output_value = corrected_output;
    }
    panic!("fan-in fee did not stabilize")
}

fn assert_large_fan_in_state_transition(out: &mut Vec<u8>) {
    let network = Network::Regnet;
    let keypair = generate_from_seed(b"atho-consensus-v1-fan-in").expect("fan-in keypair");
    let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
        network,
        &keypair.public_key.0,
    ))
    .to_vec();
    let value_per_input = 100_000u64;
    let mut state = Chainstate::new(network);
    let mut inputs = Vec::with_capacity(MAX_STANDARD_INPUTS);

    for index in 0..MAX_STANDARD_INPUTS {
        let mut txid = [0xa7; 48];
        txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
        state
            .insert_utxo(UtxoEntry::new(
                network,
                txid,
                0,
                value_per_input,
                locking_script.clone(),
                0,
                false,
            ))
            .expect("insert fan-in UTXO");
        inputs.push(TxInput {
            previous_txid: txid,
            output_index: 0,
            unlocking_script: locking_script.clone(),
        });
    }

    let input_total = value_per_input
        .checked_mul(MAX_STANDARD_INPUTS as u64)
        .expect("fan-in total");
    let (transaction, fee) = sign_fan_in_transaction(
        network,
        &keypair,
        inputs,
        locking_script.clone(),
        input_total,
    );
    assert_eq!(transaction.inputs.len(), MAX_STANDARD_INPUTS);
    assert_eq!(
        validate_transaction_standard_policy(&transaction, network),
        Ok(())
    );

    let mut one_over_limit = transaction.clone();
    one_over_limit.inputs.push(TxInput {
        previous_txid: [0xb8; 48],
        output_index: 0,
        unlocking_script: locking_script,
    });
    assert_eq!(
        validate_transaction_standard_policy(&one_over_limit, network),
        Err(ValidationError::TransactionTooLarge)
    );

    let height = 1;
    let coinbase = coinbase(
        network,
        height,
        fee,
        atho_core::address::falcon_locking_script(&[0xa8; ADDRESS_DIGEST_BYTES]).to_vec(),
    );
    let staged_transactions = vec![coinbase.clone(), transaction];
    let committed_witness_root = witness_root(&staged_transactions);
    let finalized_transaction =
        finalize_witness_commit_refs(&staged_transactions[1], committed_witness_root);
    let transactions = vec![coinbase, finalized_transaction];
    assert_eq!(witness_root(&transactions), committed_witness_root);

    let timestamp = genesis::genesis_state(network)
        .block
        .header
        .timestamp
        .saturating_add(BLOCK_TIME_SECONDS);
    let block = block_for_tip(&state, timestamp, transactions);
    state
        .connect_block(&block)
        .expect("connect exact-limit fan-in block");
    assert_eq!(state.height, 1);
    assert_eq!(state.utxo_count(), 3);
    let resulting_value = state
        .utxo_entries()
        .try_fold(0u64, |total, entry| total.checked_add(entry.value_atoms))
        .expect("fan-in resulting UTXO value");
    let expected_value = input_total
        .checked_add(genesis::genesis_utxo_value(network))
        .and_then(|value| {
            value.checked_add(subsidy::block_subsidy_atoms_for_network(network, height))
        })
        .expect("fan-in expected UTXO value");
    assert_eq!(resulting_value, expected_value);

    out.extend_from_slice(b"exact-standard-input-limit:accepted");
    push_usize(out, MAX_STANDARD_INPUTS);
    push_usize(out, state.utxo_count());
    push_u64(out, resulting_value);
}

fn consensus_fingerprint() -> String {
    let mut transcript = b"ATHO_LAUNCH_CONSENSUS_COMPATIBILITY_V1".to_vec();
    push_u32(&mut transcript, rules::PROTOCOL_VERSION);
    push_u32(&mut transcript, rules::STORAGE_SCHEMA_VERSION);
    push_u32(&mut transcript, rules::RULESET_VERSION_V1);
    push_u16(&mut transcript, rules::BLOCK_VERSION_V1);
    push_u16(&mut transcript, rules::TRANSACTION_VERSION_V1);

    let mut mainnet_anchor_offset = None;
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ] {
        transcript.push(network.consensus_id());
        transcript.extend_from_slice(&network.p2p_magic());
        if network == Network::Mainnet {
            mainnet_anchor_offset = Some(transcript.len());
        }
        transcript.extend_from_slice(&genesis::genesis_hash(network));
    }
    transcript.extend_from_slice(atho_core::consensus::signature_work::RESOURCE_RULE_ID.as_bytes());
    for v in [1_000_000, 1_500_000, 2_000_000, 3_000_000] {
        push_u64(
            &mut transcript,
            atho_core::consensus::signature_work::work_budget(v).unwrap(),
        );
    }
    for height in [0, 1, 1_000_000, 1_000_001, 7_000_000, 7_000_001, u64::MAX] {
        push_u64(&mut transcript, height);
        push_u64(
            &mut transcript,
            subsidy::block_subsidy_atoms_for_network(Network::Mainnet, height),
        );
        transcript
            .extend_from_slice(&subsidy::cumulative_issued_through_height(height).to_le_bytes());
    }

    append_deterministic_chain(&mut transcript);
    append_difficulty_vectors(&mut transcript);
    assert_historical_failure_classes(&mut transcript);
    assert_large_fan_in_state_transition(&mut transcript);
    // Prove that this probe changed only at the intentional mainnet anchor,
    // rather than accepting a new fingerprint that hides unrelated drift.
    let mut previous = transcript.clone();
    let offset = mainnet_anchor_offset.expect("mainnet probe anchor");
    previous[offset..offset + 48].copy_from_slice(&hex::decode(
        "0000521e2e2ad85055492d2cbcd33b61b76fcc9ac63eacdd4f638fd8878e1c7081925b50dacfc7e951cfa8bbf1ae1002"
    ).unwrap());
    assert_eq!(
        hex::encode(sha3_384(&previous)),
        PRE_INSCRIPTION_FINGERPRINT,
        "non-anchor consensus probe behaviour must remain unchanged"
    );
    hex::encode(sha3_384(&transcript))
}

#[test]
fn consensus_fingerprint_is_stable() {
    let actual = consensus_fingerprint();
    println!("ATHO_CONSENSUS_FINGERPRINT_V1={actual}");
    if std::env::var_os(PRINT_ONLY_ENV).is_none() {
        assert_eq!(actual, EXPECTED_CONSENSUS_FINGERPRINT);
    }
}

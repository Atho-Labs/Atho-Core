// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Adversarial validation harness for transaction and block edge cases.

use atho_core::address::public_key_digest;
use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::consensus::{pow, subsidy};
use atho_core::constants::{
    ADDRESS_DIGEST_BYTES, COINBASE_MATURITY_BLOCKS, DUST_RELAY_VALUE_ATOMS, MAX_BLOCK_RAW_BYTES,
    MAX_TRANSACTION_SIZE_BYTES,
};
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
use atho_crypto::falcon::{generate_from_seed, sign, FalconKeypair};
use atho_node::config::NodeConfig;
use atho_node::miner::Miner;
use atho_node::node::Node;
use atho_node::validation::{derive_sig_ref_short, finalize_witness_commit_refs, ValidationError};
use atho_storage::chainstate::Chainstate as StorageChainstate;
use atho_storage::utxo::UtxoEntry;

const ATTACK_TXID: [u8; 48] = [7; 48];

/// Entrypoint for the adversarial validation campaign.
fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

/// Executes the full set of negative and positive validation scenarios.
fn run() -> Result<(), String> {
    let network = parse_network();
    let miner = Miner::new(mining_cores());
    let mut passed = 0usize;
    let mut total = 0usize;

    total += 1;
    if tx_case("valid_tx_accepts", network, tx_valid(network))? {
        passed += 1;
    }

    total += 1;
    if tx_case("bad_signature_rejects", network, tx_bad_signature(network))? {
        passed += 1;
    }

    total += 1;
    if tx_case("bad_fee_rejects", network, tx_bad_fee(network))? {
        passed += 1;
    }

    total += 1;
    if tx_case("witness_ref_rejects", network, tx_bad_witness_ref(network))? {
        passed += 1;
    }

    total += 1;
    if immature_coinbase_spend_case(network)? {
        passed += 1;
    }

    total += 1;
    if tx_case("dust_like_spend_rejects", network, tx_dust_like(network))? {
        passed += 1;
    }

    total += 1;
    if tx_case(
        "duplicate_input_rejects",
        network,
        tx_duplicate_input(network),
    )? {
        passed += 1;
    }

    total += 1;
    if tx_case("zero_output_rejects", network, tx_zero_output(network))? {
        passed += 1;
    }

    total += 1;
    if oversized_tx_case(network)? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "valid_block_accepts",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [0; 48],
            subsidy::block_subsidy_atoms(7),
            0,
            network,
            valid_block_timestamp(network, 7),
        ),
        Ok(()),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "inflation_block_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [0; 48],
            subsidy::block_subsidy_atoms(7).saturating_add(1),
            0,
            network,
            valid_block_timestamp(network, 7),
        ),
        Err(ValidationError::CoinbaseRewardMismatch),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "second_coinbase_rejects",
        network,
        &miner,
        build_double_coinbase_block(network, 7, [0; 48]),
        Err(ValidationError::MultipleCoinbaseTransactions),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "wrong_parent_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [1; 48],
            subsidy::block_subsidy_atoms(7),
            0,
            network,
            valid_block_timestamp(network, 7),
        ),
        Err(ValidationError::BlockParentHashMismatch),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "wrong_network_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [0; 48],
            subsidy::block_subsidy_atoms(7),
            0,
            other_network(network),
            valid_block_timestamp(network, 7),
        ),
        Err(ValidationError::BlockNetworkMismatch),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "invalid_height_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            8,
            [0; 48],
            subsidy::block_subsidy_atoms(8),
            0,
            network,
            valid_block_timestamp(network, 8),
        ),
        Err(ValidationError::InvalidBlockHeight),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "oversized_block_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [0; 48],
            subsidy::block_subsidy_atoms(7),
            MAX_BLOCK_RAW_BYTES + 1,
            network,
            valid_block_timestamp(network, 7),
        ),
        Err(ValidationError::BlockTooLarge),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "double_spend_block_rejects",
        network,
        &miner,
        build_double_spend_block(network),
        Err(ValidationError::MempoolConflict),
    )? {
        passed += 1;
    }

    total += 1;
    if block_case(
        "timestamp_warp_rejects",
        network,
        &miner,
        build_coinbase_block(
            network,
            7,
            [0; 48],
            subsidy::block_subsidy_atoms(7),
            0,
            network,
            genesis::genesis_state(network)
                .block
                .header
                .timestamp
                .saturating_sub(1),
        ),
        Err(ValidationError::InvalidBlockTimestamp),
    )? {
        passed += 1;
    }

    total += 1;
    if direct_storage_injection(network)? {
        passed += 1;
    }

    println!(
        "tail_start_height={}",
        atho_core::consensus::subsidy::tail_start_height_for_network(network)
    );
    println!("summary passed={passed} total={total}");
    Ok(())
}

/// The mempool's package-size policy fires before the consensus size rule,
/// so check both: the node must refuse it, and consensus validation (what a
/// block containing it would face) must call it too large.
fn oversized_tx_case(network: Network) -> Result<bool, String> {
    let built = tx_oversized(network);
    let consensus = atho_storage::validation::validate_transaction(
        &built.transaction,
        built.fee_atoms,
        network,
    );
    if consensus != Err(ValidationError::TransactionTooLarge) {
        return Err(format!(
            "oversized_tx_rejects: consensus expected transaction too large, got {consensus:?}"
        ));
    }
    let mut node = seeded_node(network);
    match node.submit_transaction(atho_node::mempool::MempoolEntry::new(
        built.transaction,
        built.fee_atoms,
    )) {
        Err(atho_node::error::NodeError::Validation(
            err @ (ValidationError::TransactionTooLarge | ValidationError::MempoolPolicyLimit),
        )) => {
            println!("tx_case=oversized_tx_rejects verdict=reject {err} (consensus: too large)");
            Ok(true)
        }
        other => Err(format!(
            "oversized_tx_rejects: expected reject, got {other:?}"
        )),
    }
}

fn tx_case(name: &str, network: Network, tx: BuiltTransaction) -> Result<bool, String> {
    let mut node = seeded_node(network);
    let expected = tx.expected;
    let result = node.submit_transaction(atho_node::mempool::MempoolEntry::new(
        tx.transaction,
        tx.fee_atoms,
    ));
    let verdict = match (result, expected) {
        (Ok(_), Ok(())) => "accept".to_string(),
        (Err(atho_node::error::NodeError::Validation(err)), Err(expected_err)) => {
            if err == expected_err {
                format!("reject {err}")
            } else {
                return Err(format!("{name}: expected {expected_err}, got {err}"));
            }
        }
        (Ok(_), Err(expected_err)) => {
            return Err(format!(
                "{name}: expected reject {expected_err}, got accept"
            ));
        }
        (Err(err), Ok(())) => {
            return Err(format!("{name}: expected accept, got reject {err}"));
        }
        (Err(other), Err(expected_err)) => {
            return Err(format!("{name}: expected {expected_err}, got {other}"));
        }
    };
    println!("tx_case={name} verdict={verdict}");
    Ok(true)
}

fn block_case(
    name: &str,
    network: Network,
    miner: &Miner,
    block: Block,
    expected: Result<(), ValidationError>,
) -> Result<bool, String> {
    let mut node = seeded_node(network);
    let should_mine = matches!(
        &expected,
        Ok(())
            | Err(ValidationError::CoinbaseRewardMismatch)
            | Err(ValidationError::BlockParentHashMismatch)
            | Err(ValidationError::MultipleCoinbaseTransactions)
            | Err(ValidationError::NoInputs)
            | Err(ValidationError::MempoolConflict)
            | Err(ValidationError::MissingUtxo)
            | Err(ValidationError::InvalidBlockTimestamp)
    );
    let mined = if should_mine {
        miner.solve_block(block)
    } else {
        block
    };
    let result = node.submit_block(&mined);
    let verdict = match (result, expected) {
        (Ok(()), Ok(())) => "accept".to_string(),
        (Err(atho_node::error::NodeError::Validation(err)), Err(expected_err)) => {
            if err == expected_err {
                format!("reject {err}")
            } else {
                return Err(format!("{name}: expected {expected_err}, got {err}"));
            }
        }
        (Ok(()), Err(expected_err)) => {
            return Err(format!(
                "{name}: expected reject {expected_err}, got accept"
            ));
        }
        (Err(err), Ok(())) => {
            return Err(format!("{name}: expected accept, got reject {err}"));
        }
        (Err(other), Err(expected_err)) => {
            return Err(format!("{name}: expected {expected_err}, got {other}"));
        }
    };
    println!("block_case={name} verdict={verdict}");
    Ok(true)
}

fn direct_storage_injection(network: Network) -> Result<bool, String> {
    let mut chainstate = StorageChainstate::new(network);
    let inflated = build_coinbase_block(
        network,
        7,
        [0; 48],
        subsidy::block_subsidy_atoms(7).saturating_add(1),
        0,
        network,
        valid_block_timestamp(network, 7),
    );
    match chainstate.connect_block(&inflated) {
        Ok(()) => Err(String::from("storage_bypass=accepted_invalid_block")),
        Err(err) => {
            println!("storage_bypass=rejected_invalid_block reason={err}");
            Ok(true)
        }
    }
}

#[derive(Debug)]
/// Transaction fixture paired with the expected validation result.
struct BuiltTransaction {
    transaction: Transaction,
    fee_atoms: u64,
    expected: Result<(), ValidationError>,
}

fn tx_valid(network: Network) -> BuiltTransaction {
    let input_value = 10_000u64;
    let (tx, fee_atoms) = make_fee_floor_spend_tx(network, input_value, false, false, false);
    BuiltTransaction {
        transaction: tx,
        fee_atoms,
        expected: Ok(()),
    }
}

fn tx_bad_signature(network: Network) -> BuiltTransaction {
    let input_value = 10_000u64;
    let (tx, fee_atoms) = make_fee_floor_spend_tx(network, input_value, true, false, false);
    BuiltTransaction {
        transaction: tx,
        fee_atoms,
        expected: Err(ValidationError::InvalidWitness),
    }
}

fn tx_bad_fee(network: Network) -> BuiltTransaction {
    let output_value = 10_000u64;
    let tx = make_spend_tx(network, output_value, false, false, false);
    BuiltTransaction {
        transaction: tx,
        fee_atoms: 0,
        expected: Err(ValidationError::FeeBelowMinimum),
    }
}

fn tx_bad_witness_ref(network: Network) -> BuiltTransaction {
    let input_value = 10_000u64;
    let (tx, fee_atoms) = make_fee_floor_spend_tx(network, input_value, false, true, false);
    BuiltTransaction {
        transaction: tx,
        fee_atoms,
        expected: Err(ValidationError::WitnessInputReferenceMismatch),
    }
}

fn tx_dust_like(network: Network) -> BuiltTransaction {
    let output_value = DUST_RELAY_VALUE_ATOMS - 1;
    let tx = make_spend_tx(network, output_value, false, false, false);
    let fee_atoms = minimum_required_fee_atoms(network, &tx);
    BuiltTransaction {
        transaction: tx,
        fee_atoms,
        expected: Err(ValidationError::DustOutput),
    }
}

fn tx_duplicate_input(network: Network) -> BuiltTransaction {
    let keypair = attack_keypair();
    let attack_lock = attack_locking_script(network);
    let mut tx = Transaction {
        version: 1,
        inputs: vec![
            TxInput {
                previous_txid: ATTACK_TXID,
                output_index: 0,
                unlocking_script: attack_lock.clone(),
            },
            TxInput {
                previous_txid: ATTACK_TXID,
                output_index: 0,
                unlocking_script: attack_lock,
            },
        ],
        outputs: vec![TxOutput {
            value_atoms: 9_000,
            locking_script: canonical_output_lock(network),
        }],
        lock_time: 0,
        witness: vec![],
    };
    let signature = sign(
        AthoSignatureDomain::Transaction,
        &keypair.secret_key,
        &transaction_signing_digest(network, &tx),
    )
    .expect("falcon signature");
    let signature_bytes = signature.0.clone();
    let witness = TxWitness {
        signature: signature_bytes.clone(),
        pubkey: keypair.public_key.0.clone(),
        input_refs: vec![
            WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            },
            WitnessInputRef {
                input_index: 1,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 1),
                witness_commit_ref: [0; 16],
            },
        ],
        additional_signers: vec![],
    };
    tx.witness = witness.canonical_bytes();
    BuiltTransaction {
        transaction: tx,
        fee_atoms: 1_000,
        expected: Err(ValidationError::DuplicateInput),
    }
}

fn tx_zero_output(network: Network) -> BuiltTransaction {
    let input_value = 10_000u64;
    let tx = make_spend_tx(network, 0, false, false, false);
    BuiltTransaction {
        transaction: tx,
        fee_atoms: input_value,
        expected: Err(ValidationError::ZeroValueOutput),
    }
}

fn tx_oversized(network: Network) -> BuiltTransaction {
    let output_value = 9_000u64;
    let tx = make_spend_tx(network, output_value, false, false, true);
    let fee_atoms = minimum_required_fee_atoms(network, &tx);
    BuiltTransaction {
        transaction: tx,
        fee_atoms,
        expected: Err(ValidationError::TransactionTooLarge),
    }
}

fn make_spend_tx(
    network: Network,
    output_value: u64,
    mutate_signature: bool,
    bad_sig_ref: bool,
    huge_output_script: bool,
) -> Transaction {
    let keypair = attack_keypair();
    let attack_lock = attack_locking_script(network);
    let mut tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous_txid: ATTACK_TXID,
            output_index: 0,
            unlocking_script: attack_lock,
        }],
        outputs: vec![TxOutput {
            value_atoms: output_value,
            locking_script: if huge_output_script {
                vec![0; MAX_TRANSACTION_SIZE_BYTES + 1]
            } else {
                canonical_output_lock(network)
            },
        }],
        lock_time: 0,
        witness: vec![],
    };

    let signature = sign(
        AthoSignatureDomain::Transaction,
        &keypair.secret_key,
        &transaction_signing_digest(network, &tx),
    )
    .expect("falcon signature");
    let mut signature_bytes = signature.0.clone();
    if mutate_signature {
        signature_bytes[0] ^= 0xff;
    }
    let sig_ref_short = if bad_sig_ref {
        [0u8; 2]
    } else {
        derive_sig_ref_short(&tx.txid(), &signature_bytes, 0)
    };
    let witness = TxWitness {
        signature: signature_bytes,
        pubkey: keypair.public_key.0.clone(),
        input_refs: vec![WitnessInputRef {
            input_index: 0,
            sig_ref_short,
            witness_commit_ref: [0; 16],
        }],
        additional_signers: vec![],
    };
    tx.witness = witness.canonical_bytes();
    if huge_output_script {
        return tx;
    }
    tx
}

fn make_fee_floor_spend_tx(
    network: Network,
    input_value: u64,
    mutate_signature: bool,
    bad_sig_ref: bool,
    huge_output_script: bool,
) -> (Transaction, u64) {
    let provisional = make_spend_tx(
        network,
        input_value.saturating_sub(1),
        mutate_signature,
        bad_sig_ref,
        huge_output_script,
    );
    let required_fee = minimum_required_fee_atoms(network, &provisional);
    let tx = make_spend_tx(
        network,
        input_value.saturating_sub(required_fee),
        mutate_signature,
        bad_sig_ref,
        huge_output_script,
    );
    let fee_atoms = input_value.saturating_sub(tx.checked_output_value_atoms().unwrap_or_default());
    (tx, fee_atoms)
}

fn valid_block_timestamp(network: Network, height: u64) -> u64 {
    let genesis_timestamp = genesis::genesis_state(network).block.header.timestamp;
    genesis_timestamp.saturating_add(height.max(1))
}

fn build_coinbase_block(
    network: Network,
    height: u64,
    previous_block_hash: [u8; 48],
    coinbase_value_atoms: u64,
    script_len: usize,
    block_network: Network,
    timestamp: u64,
) -> Block {
    let coinbase = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: coinbase_value_atoms,
            locking_script: if script_len == 0 {
                canonical_output_lock(network)
            } else {
                vec![0; script_len]
            },
        }],
        lock_time: u32::try_from(height).unwrap_or(u32::MAX),
        witness: vec![],
    };
    let transactions = vec![coinbase];
    let header = BlockHeader {
        version: 1,
        network_id: block_network,
        height,
        previous_block_hash,
        merkle_root: merkle_root(&transactions),
        witness_root: witness_root(&transactions),
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp,
        difficulty_target_or_bits: pow::target_for_height(block_network, height),
        nonce: 0,
    };
    Block::new(header, transactions)
}

fn build_double_coinbase_block(
    network: Network,
    height: u64,
    previous_block_hash: [u8; 48],
) -> Block {
    let coinbase_a = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: subsidy::block_subsidy_atoms(height),
            locking_script: canonical_output_lock(network),
        }],
        lock_time: u32::try_from(height).unwrap_or(u32::MAX),
        witness: vec![],
    };
    let coinbase_b = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: 1,
            locking_script: vec![1; ADDRESS_DIGEST_BYTES],
        }],
        lock_time: u32::try_from(height).unwrap_or(u32::MAX),
        witness: vec![],
    };
    let transactions = vec![coinbase_a, coinbase_b];
    let header = BlockHeader {
        version: 1,
        network_id: network,
        height,
        previous_block_hash,
        merkle_root: merkle_root(&transactions),
        witness_root: witness_root(&transactions),
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp: valid_block_timestamp(network, height),
        difficulty_target_or_bits: pow::target_for_height(network, height),
        nonce: 0,
    };
    Block::new(header, transactions)
}

fn build_double_spend_block(network: Network) -> Block {
    let coinbase = Transaction {
        version: 1,
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: subsidy::block_subsidy_atoms(7),
            locking_script: canonical_output_lock(network),
        }],
        lock_time: 7,
        witness: vec![],
    };
    let spend_a = make_block_spend_tx(network);
    let mut spend_b = make_block_spend_tx(network);
    spend_b.outputs[0].value_atoms = spend_b.outputs[0].value_atoms.saturating_sub(1);
    let transactions = vec![coinbase, spend_a, spend_b];
    let block_witness_root = witness_root(&transactions);
    let transactions = transactions
        .into_iter()
        .map(|tx| finalize_witness_commit_refs(&tx, block_witness_root))
        .collect::<Vec<_>>();
    let header = BlockHeader {
        version: 1,
        network_id: network,
        height: 7,
        previous_block_hash: [0; 48],
        merkle_root: merkle_root(&transactions),
        witness_root: witness_root(&transactions),
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp: valid_block_timestamp(network, 7),
        difficulty_target_or_bits: pow::target_for_height(network, 7),
        nonce: 0,
    };
    Block::new(header, transactions)
}

fn make_block_spend_tx(network: Network) -> Transaction {
    let input_value = 10_000u64;
    let mut output_value = input_value.saturating_sub(1);
    for _ in 0..64 {
        let tx = make_spend_tx(network, output_value, false, false, false);
        let required_fee = minimum_required_fee_atoms(network, &tx);
        let Some(output_total_atoms) = tx.checked_output_value_atoms() else {
            break;
        };
        let Some(actual_fee) = input_value.checked_sub(output_total_atoms) else {
            break;
        };
        if actual_fee == required_fee {
            return tx;
        }
        output_value = input_value.saturating_sub(required_fee);
    }
    make_spend_tx(network, output_value, false, false, false)
}

fn immature_coinbase_spend_case(network: Network) -> Result<bool, String> {
    // Confirmations include the block that spends the output: a coinbase at
    // height 0 has MATURITY confirmations in a block at height MATURITY - 1,
    // i.e. it first becomes spendable with the tip at MATURITY - 2. The
    // last immature tip is therefore MATURITY - 3; check both sides.
    let mature_tip = COINBASE_MATURITY_BLOCKS.saturating_sub(2);
    if !coinbase_spend_accepted_at_tip(network, mature_tip)? {
        return Err(String::from(
            "immature_coinbase_spend_rejects: first mature height was rejected",
        ));
    }
    println!("tx_case=mature_coinbase_boundary_accepts verdict=accept");
    let mut node = Node::new(NodeConfig::new(network));
    let immature_spend_height = COINBASE_MATURITY_BLOCKS.saturating_sub(3);
    node.dev_seed_chainstate(
        immature_spend_height,
        [0; 48],
        [UtxoEntry::coinbase(
            network,
            ATTACK_TXID,
            0,
            10_000,
            attack_locking_script(network),
            0,
        )],
    )
    .map_err(|err| err.to_string())?;

    let (tx, fee_atoms) = make_fee_floor_spend_tx(network, 10_000, false, false, false);
    let result = node.submit_transaction(atho_node::mempool::MempoolEntry::new(tx, fee_atoms));
    match result {
        Err(atho_node::error::NodeError::Validation(
            ValidationError::InsufficientConfirmations,
        )) => {
            println!(
                "tx_case=immature_coinbase_spend_rejects verdict=reject insufficient confirmations"
            );
            Ok(true)
        }
        Err(other) => Err(format!(
            "immature_coinbase_spend_rejects: expected insufficient confirmations, got {other}"
        )),
        Ok(_) => Err(String::from(
            "immature_coinbase_spend_rejects: expected reject, got accept",
        )),
    }
}

fn coinbase_spend_accepted_at_tip(network: Network, tip: u64) -> Result<bool, String> {
    let mut node = Node::new(NodeConfig::new(network));
    node.dev_seed_chainstate(
        tip,
        [0; 48],
        [UtxoEntry::coinbase(
            network,
            ATTACK_TXID,
            0,
            10_000,
            attack_locking_script(network),
            0,
        )],
    )
    .map_err(|err| err.to_string())?;
    let (tx, fee_atoms) = make_fee_floor_spend_tx(network, 10_000, false, false, false);
    Ok(node
        .submit_transaction(atho_node::mempool::MempoolEntry::new(tx, fee_atoms))
        .is_ok())
}

fn seeded_node(network: Network) -> Node {
    let mut node = Node::new(NodeConfig::new(network));
    node.dev_seed_chainstate(
        6,
        [0; 48],
        [UtxoEntry::new(
            network,
            ATTACK_TXID,
            0,
            10_000,
            attack_locking_script(network),
            0,
            false,
        )],
    )
    .expect("seed utxo");
    node
}

fn attack_keypair() -> FalconKeypair {
    generate_from_seed(b"atho-attack-seed").expect("attack keypair")
}

fn attack_locking_script(network: Network) -> Vec<u8> {
    atho_core::address::falcon_locking_script(&public_key_digest(
        network,
        &attack_keypair().public_key.0,
    ))
    .to_vec()
}

fn canonical_output_lock(network: Network) -> Vec<u8> {
    attack_locking_script(network)
}

fn parse_network() -> Network {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--network" | "-n" => {
                if let Some(value) = args.next() {
                    return match value.as_str() {
                        "mainnet" => Network::Mainnet,
                        "testnet" => Network::Testnet,
                        "regnet" | "regtest" => Network::Regnet,
                        "prunetest" | "prune-test" | "prune_test" => Network::Prunetest,
                        _ => Network::Regnet,
                    };
                }
            }
            "mainnet" => return Network::Mainnet,
            "testnet" => return Network::Testnet,
            "regnet" | "regtest" => return Network::Regnet,
            "prunetest" | "prune-test" | "prune_test" => return Network::Prunetest,
            _ => {}
        }
    }
    Network::Regnet
}

fn mining_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|parallelism| parallelism.get().min(4) as u32)
        .unwrap_or(1)
}

fn other_network(network: Network) -> Network {
    match network {
        Network::Mainnet => Network::Testnet,
        Network::Testnet => Network::Regnet,
        Network::Regnet => Network::Mainnet,
        Network::Prunetest => Network::Regnet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_attack_fixture_exceeds_transaction_limit() {
        let tx = tx_oversized(Network::Regnet).transaction;
        assert!(tx.full_size_bytes() > MAX_TRANSACTION_SIZE_BYTES);
    }
}

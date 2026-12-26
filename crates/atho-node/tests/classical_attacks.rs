// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Classical blockchain attack vectors replayed against real consensus.
//!
//! Every scenario mines genuine regnet blocks on an in-memory chainstate and
//! calls `connect_block`, so the full block, transaction, witness and PoW
//! rules run exactly as they do for a block received from the network. Each
//! attack also checks that a rejected block leaves the chain state untouched.
//! Written for the FABLE pre-mainnet audit.

use atho_core::address::public_key_digest;
use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
use atho_core::consensus::pow;
use atho_core::consensus::rules;
use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
use atho_core::consensus::subsidy;
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::constants::{
    ADDRESS_DIGEST_BYTES, BLOCK_TIME_SECONDS, MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS,
};
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
use atho_crypto::falcon::{generate_from_seed, sign, FalconKeypair};
use atho_node::miner::Miner;
use atho_node::validation::{derive_sig_ref_short, finalize_witness_commit_refs, ValidationError};
use atho_storage::chainstate::Chainstate;
use atho_storage::error::StorageError;
use atho_storage::utxo::UtxoEntry;

const NETWORK: Network = Network::Regnet;
const FUNDING_VALUE: u64 = 1_000_000;

struct Harness {
    state: Chainstate,
    key: FalconKeypair,
    lock: Vec<u8>,
    last_timestamp: u64,
}

impl Harness {
    fn new(seed: &[u8]) -> Self {
        let key = generate_from_seed(seed).expect("falcon keypair");
        let lock = atho_core::address::falcon_locking_script(&public_key_digest(
            NETWORK,
            &key.public_key.0,
        ))
        .to_vec();
        Self {
            state: Chainstate::new(NETWORK),
            key,
            lock,
            last_timestamp: genesis::genesis_state(NETWORK).block.header.timestamp,
        }
    }

    /// Seeds a spendable, already-confirmed UTXO owned by the harness key.
    fn fund(&mut self, marker: u8) -> ([u8; 48], u32) {
        let mut txid = [0xf0; 48];
        txid[0] = marker;
        self.state
            .insert_utxo(UtxoEntry::new(
                NETWORK,
                txid,
                0,
                FUNDING_VALUE,
                self.lock.clone(),
                0,
                false,
            ))
            .expect("seed utxo");
        (txid, 0)
    }

    fn fingerprint(&self) -> (u64, [u8; 48], usize, Vec<u8>) {
        (
            self.state.height,
            self.state.tip_hash,
            self.state.utxo_count(),
            self.state.chainwork_bytes(),
        )
    }

    fn next_timestamp(&self) -> u64 {
        self.last_timestamp + BLOCK_TIME_SECONDS
    }

    /// Builds a solved block on the current tip with the given body.
    fn block(&self, timestamp: u64, transactions: Vec<Transaction>) -> Block {
        let height = self.state.height + 1;
        solve(Block::new(
            BlockHeader {
                version: rules::block_version_at_height(height),
                network_id: NETWORK,
                height,
                previous_block_hash: self.state.tip_hash,
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp,
                difficulty_target_or_bits: self
                    .state
                    .next_difficulty_target_for_timestamp(timestamp),
                nonce: 0,
            },
            transactions,
        ))
    }

    /// Coinbase + spends, with witness commit refs finalized for the body.
    fn body(&self, coinbase_value: u64, spends: Vec<Transaction>) -> Vec<Transaction> {
        let height = self.state.height + 1;
        let mut staged = vec![coinbase(height, coinbase_value)];
        staged.extend(spends);
        let root = witness_root(&staged);
        let mut finalized = vec![staged[0].clone()];
        finalized.extend(
            staged[1..]
                .iter()
                .map(|tx| finalize_witness_commit_refs(tx, root)),
        );
        assert_eq!(witness_root(&finalized), root);
        finalized
    }

    fn honest_body(&self, spends: Vec<(Transaction, u64)>) -> Vec<Transaction> {
        let fees: u64 = spends.iter().map(|(_, fee)| fee).sum();
        let reward =
            subsidy::block_subsidy_atoms_for_network(NETWORK, self.state.height + 1) + fees;
        self.body(reward, spends.into_iter().map(|(tx, _)| tx).collect())
    }

    fn connect(&mut self, block: &Block) -> Result<(), StorageError> {
        let result = self.state.connect_block(block);
        if result.is_ok() {
            self.last_timestamp = block.header.timestamp;
        }
        result
    }

    /// Asserts the block is rejected with `expected` and changes nothing.
    fn assert_rejected(&mut self, block: &Block, expected: ValidationError) {
        let before = self.fingerprint();
        match self.connect(block) {
            Err(StorageError::Validation(err)) => assert_eq!(err, expected),
            other => panic!("expected {expected:?}, got {other:?}"),
        }
        assert_eq!(self.fingerprint(), before, "rejected block mutated state");
    }

    /// Signs a spend of `inputs` paying `outputs`; fee is the remainder.
    fn sign_spend(
        &self,
        network: Network,
        inputs: &[([u8; 48], u32)],
        outputs: Vec<TxOutput>,
    ) -> Transaction {
        sign_with(&self.key, network, &self.lock, inputs, outputs)
    }

    /// One-input payment of the funding value minus exactly the minimum fee.
    fn pay(&self, input: ([u8; 48], u32), to: Vec<u8>) -> (Transaction, u64) {
        let mut value = FUNDING_VALUE;
        for _ in 0..4 {
            let tx = self.sign_spend(
                NETWORK,
                &[input],
                vec![TxOutput {
                    value_atoms: value,
                    locking_script: to.clone(),
                }],
            );
            let fee = minimum_required_fee_atoms(NETWORK, &tx);
            if FUNDING_VALUE - fee == value {
                return (tx, fee);
            }
            value = FUNDING_VALUE - fee;
        }
        panic!("fee did not stabilize");
    }
}

fn sign_with(
    key: &FalconKeypair,
    network: Network,
    lock: &[u8],
    inputs: &[([u8; 48], u32)],
    outputs: Vec<TxOutput>,
) -> Transaction {
    let mut tx = Transaction {
        version: rules::transaction_version_at_height(1),
        inputs: inputs
            .iter()
            .map(|(txid, index)| TxInput {
                previous_txid: *txid,
                output_index: *index,
                unlocking_script: lock.to_vec(),
            })
            .collect(),
        outputs,
        lock_time: 0,
        witness: vec![],
    };
    let signature = sign(
        AthoSignatureDomain::Transaction,
        &key.secret_key,
        &transaction_signing_digest(network, &tx),
    )
    .expect("falcon signature")
    .0;
    let txid = tx.txid();
    tx.witness = TxWitness {
        signature: signature.clone(),
        pubkey: key.public_key.0.clone(),
        input_refs: (0..tx.inputs.len())
            .map(|index| WitnessInputRef {
                input_index: index as u32,
                sig_ref_short: derive_sig_ref_short(&txid, &signature, index as u32),
                witness_commit_ref: [0; 16],
            })
            .collect(),
        additional_signers: vec![],
    }
    .canonical_bytes();
    tx
}

fn coinbase(height: u64, value: u64) -> Transaction {
    Transaction {
        version: rules::transaction_version_at_height(height),
        inputs: vec![],
        outputs: vec![TxOutput {
            value_atoms: value,
            locking_script: other_lock(0xc0),
        }],
        lock_time: u32::try_from(height).expect("height fits"),
        witness: vec![],
    }
}

fn other_lock(marker: u8) -> Vec<u8> {
    atho_core::address::falcon_locking_script(&[marker; ADDRESS_DIGEST_BYTES]).to_vec()
}

fn solve(block: Block) -> Block {
    Miner::new(1).solve_block(block)
}

fn subsidy_at(height: u64) -> u64 {
    subsidy::block_subsidy_atoms_for_network(NETWORK, height)
}

// ---------------------------------------------------------------------------
// Double spends
// ---------------------------------------------------------------------------

#[test]
fn double_spend_inside_one_block_is_rejected() {
    let mut h = Harness::new(b"attack-double-spend-block");
    let coin = h.fund(1);
    let (pay_a, fee_a) = h.pay(coin, other_lock(0xa1));
    let (pay_b, fee_b) = h.pay(coin, other_lock(0xb1));
    assert_ne!(pay_a.txid(), pay_b.txid());
    let body = h.honest_body(vec![(pay_a, fee_a), (pay_b, fee_b)]);
    let block = h.block(h.next_timestamp(), body);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn double_spend_across_blocks_is_rejected() {
    let mut h = Harness::new(b"attack-double-spend-chain");
    let coin = h.fund(2);
    let (pay_a, fee_a) = h.pay(coin, other_lock(0xa2));
    let body = h.honest_body(vec![(pay_a, fee_a)]);
    let first = h.block(h.next_timestamp(), body);
    h.connect(&first).expect("first spend confirms");

    let (pay_b, fee_b) = h.pay(coin, other_lock(0xb2));
    let body = h.honest_body(vec![(pay_b, fee_b)]);
    let second = h.block(h.next_timestamp(), body);
    h.assert_rejected(&second, ValidationError::MissingUtxo);
}

#[test]
fn spending_a_child_before_its_parent_in_one_block_is_rejected() {
    let mut h = Harness::new(b"attack-intra-block-order");
    let coin = h.fund(3);
    let (parent, parent_fee) = h.pay(coin, h.lock.clone());
    let child_input = (parent.txid(), 0);
    let child_value = parent.outputs[0].value_atoms;
    let mut child = h.sign_spend(
        NETWORK,
        &[child_input],
        vec![TxOutput {
            value_atoms: child_value,
            locking_script: other_lock(0xa3),
        }],
    );
    let child_fee = minimum_required_fee_atoms(NETWORK, &child);
    child = h.sign_spend(
        NETWORK,
        &[child_input],
        vec![TxOutput {
            value_atoms: child_value - child_fee,
            locking_script: other_lock(0xa3),
        }],
    );
    let reversed = h.honest_body(vec![(child, child_fee), (parent, parent_fee)]);
    let block = h.block(h.next_timestamp(), reversed);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

// ---------------------------------------------------------------------------
// Inflation and value overflow
// ---------------------------------------------------------------------------

#[test]
fn coinbase_cannot_claim_one_atom_more_than_subsidy_plus_fees() {
    let mut h = Harness::new(b"attack-inflation");
    let coin = h.fund(4);
    let (pay, fee) = h.pay(coin, other_lock(0xa4));
    let greedy = h.body(subsidy_at(1) + fee + 1, vec![pay.clone()]);
    let block = h.block(h.next_timestamp(), greedy);
    h.assert_rejected(&block, ValidationError::CoinbaseRewardMismatch);

    let exact = h.body(subsidy_at(1) + fee, vec![pay]);
    let block = h.block(h.next_timestamp(), exact);
    h.connect(&block).expect("exact reward is valid");
}

#[test]
fn output_value_overflow_and_overspend_are_rejected() {
    let mut h = Harness::new(b"attack-overflow");
    let coin = h.fund(5);
    // CVE-2010-5139 shape: outputs whose sum wraps u64.
    let half = u64::MAX / 2 + 1;
    let overflow = h.sign_spend(
        NETWORK,
        &[coin],
        vec![
            TxOutput {
                value_atoms: half,
                locking_script: other_lock(0xa5),
            },
            TxOutput {
                value_atoms: half,
                locking_script: other_lock(0xa5),
            },
        ],
    );
    let body = h.body(subsidy_at(1), vec![overflow]);
    let block = h.block(h.next_timestamp(), body);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);

    // Outputs worth more than the input.
    let overspend = h.sign_spend(
        NETWORK,
        &[coin],
        vec![TxOutput {
            value_atoms: FUNDING_VALUE + 1,
            locking_script: other_lock(0xa5),
        }],
    );
    let body = h.body(subsidy_at(1), vec![overspend]);
    let block = h.block(h.next_timestamp(), body);
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn zero_fee_transaction_is_rejected_in_a_block() {
    let mut h = Harness::new(b"attack-zero-fee");
    let coin = h.fund(6);
    let free = h.sign_spend(
        NETWORK,
        &[coin],
        vec![TxOutput {
            value_atoms: FUNDING_VALUE,
            locking_script: other_lock(0xa6),
        }],
    );
    let body = h.body(subsidy_at(1), vec![free]);
    let block = h.block(h.next_timestamp(), body);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

// ---------------------------------------------------------------------------
// Authorization: theft, signature coverage, replay, malleability
// ---------------------------------------------------------------------------

#[test]
fn spending_someone_elses_coin_with_your_own_key_is_rejected() {
    let mut victim = Harness::new(b"attack-theft-victim");
    let coin = victim.fund(7);
    let thief = generate_from_seed(b"attack-theft-thief").expect("thief key");
    // The thief must name the victim's lock (the UTXO's script) but can only
    // sign with their own key.
    let stolen = sign_with(
        &thief,
        NETWORK,
        &victim.lock,
        &[coin],
        vec![TxOutput {
            value_atoms: FUNDING_VALUE - 10_000,
            locking_script: other_lock(0xa7),
        }],
    );
    let body = victim.body(subsidy_at(1) + 10_000, vec![stolen]);
    let block = victim.block(victim.next_timestamp(), body);
    let before = victim.fingerprint();
    assert!(matches!(
        victim.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(victim.fingerprint(), before);
}

#[test]
fn signature_commits_to_outputs_and_inputs() {
    let mut h = Harness::new(b"attack-sighash");
    let coin = h.fund(8);
    let second = h.fund(9);
    let (pay, fee) = h.pay(coin, other_lock(0xa8));

    let mut redirected = pay.clone();
    redirected.outputs[0].locking_script = other_lock(0xee);
    let mut skimmed = pay.clone();
    skimmed.outputs[0].value_atoms -= 1;
    let mut swapped_input = pay.clone();
    swapped_input.inputs[0].previous_txid = second.0;

    for (tampered, extra_fee) in [(redirected, 0), (skimmed, 1), (swapped_input, 0)] {
        let body = h.body(subsidy_at(1) + fee + extra_fee, vec![tampered]);
        let block = h.block(h.next_timestamp(), body);
        let before = h.fingerprint();
        assert!(
            matches!(h.connect(&block), Err(StorageError::Validation(_))),
            "tampered transaction accepted"
        );
        assert_eq!(h.fingerprint(), before);
    }
}

#[test]
fn transaction_signed_for_another_network_cannot_be_replayed() {
    let mut h = Harness::new(b"attack-cross-network-tx");
    let coin = h.fund(10);
    let (honest, fee) = h.pay(coin, other_lock(0xa9));
    // Same transaction body, signed under the testnet signing digest.
    let replayed = h.sign_spend(Network::Testnet, &[coin], honest.outputs.clone());
    let body = h.body(subsidy_at(1) + fee, vec![replayed]);
    let block = h.block(h.next_timestamp(), body);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn block_for_another_network_is_rejected() {
    let mut h = Harness::new(b"attack-cross-network-block");
    let body = h.body(subsidy_at(1), vec![]);
    let mut block = h.block(h.next_timestamp(), body);
    block.header.network_id = Network::Testnet;
    let block = solve(block);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_)) | Err(StorageError::CrossNetworkReplay)
    ));
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn witness_malleation_keeps_txid_but_breaks_the_committed_witness_root() {
    let mut h = Harness::new(b"attack-malleability");
    let coin = h.fund(11);
    let (pay, fee) = h.pay(coin, other_lock(0xaa));
    // Falcon signing is randomized: a second signature over the same digest
    // is a different, equally valid witness for the same transaction.
    let resigned = h.sign_spend(NETWORK, &[coin], pay.outputs.clone());
    assert_eq!(pay.txid(), resigned.txid(), "txid must exclude the witness");
    assert_ne!(pay.witness, resigned.witness);

    let committed = h.honest_body(vec![(pay, fee)]);
    let mut mutated = committed.clone();
    let other_body = h.honest_body(vec![(resigned, fee)]);
    mutated[1] = other_body[1].clone();
    // Header commits to the original witness root; body carries the other.
    let mut block = h.block(h.next_timestamp(), committed);
    block.transactions = mutated;
    h.assert_rejected(&block, ValidationError::BlockWitnessRootMismatch);

    let honest = h.block(h.next_timestamp(), other_body);
    h.connect(&honest)
        .expect("re-signed transaction is valid on its own");
}

// ---------------------------------------------------------------------------
// Block structure, PoW, difficulty, timestamps
// ---------------------------------------------------------------------------

#[test]
fn merkle_duplication_cannot_alias_a_valid_block() {
    // CVE-2012-2459: if duplicating the last transaction kept the same
    // merkle root, a mutated copy of a valid block could share its hash.
    let mut h = Harness::new(b"attack-merkle-dup");
    let coin_a = h.fund(12);
    let coin_b = h.fund(13);
    let (pay_a, fee_a) = h.pay(coin_a, other_lock(0xab));
    let (pay_b, fee_b) = h.pay(coin_b, other_lock(0xac));
    let body = h.honest_body(vec![(pay_a, fee_a), (pay_b, fee_b)]);
    let mut duplicated = body.clone();
    duplicated.push(body[2].clone());
    let aliases = merkle_root(&body) == merkle_root(&duplicated);

    let valid = h.block(h.next_timestamp(), body);
    let mut mutated = valid.clone();
    mutated.transactions = duplicated;
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&mutated),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
    if aliases {
        assert_eq!(mutated.header.block_hash(), valid.header.block_hash());
    }
    // The genuine block with the same header must still connect.
    h.connect(&valid)
        .expect("valid block not poisoned by its mutated twin");
}

#[test]
fn coinbase_shape_rules_hold() {
    let mut h = Harness::new(b"attack-coinbase-shape");
    let coin = h.fund(14);
    let (pay, fee) = h.pay(coin, other_lock(0xad));
    let height = 1;

    // Coinbase not first.
    let mut not_first = h.honest_body(vec![(pay.clone(), fee)]);
    not_first.swap(0, 1);
    let block = h.block(h.next_timestamp(), not_first);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));

    // Two coinbases.
    let mut second_coinbase = coinbase(height, 1);
    second_coinbase.outputs[0].locking_script = other_lock(0xae);
    let two = vec![coinbase(height, subsidy_at(height)), second_coinbase];
    let block = h.block(h.next_timestamp(), two);
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));

    // Coinbase lock_time must commit to the height (unique coinbase txids).
    let mut wrong_height = coinbase(height, subsidy_at(height));
    wrong_height.lock_time = 999;
    let block = h.block(h.next_timestamp(), vec![wrong_height]);
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));

    // Empty block body.
    let block = h.block(h.next_timestamp(), vec![]);
    assert!(matches!(
        h.connect(&block),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn proof_of_work_and_difficulty_cannot_be_faked() {
    let mut h = Harness::new(b"attack-pow");
    let body = h.body(subsidy_at(1), vec![]);
    let valid = h.block(h.next_timestamp(), body);

    // Claim an easier target than the chain requires.
    let mut easier = valid.clone();
    easier.header.difficulty_target_or_bits = [0xff; 48];
    let easier = solve(easier);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&easier),
        Err(StorageError::Validation(_))
    ));

    // Keep the right target but present an unsolved nonce.
    let target = valid.header.difficulty_target_or_bits;
    let mut unsolved = valid.clone();
    let mut found = false;
    for nonce in 0..1_000_000u64 {
        unsolved.header.nonce = nonce;
        if !pow::meets_target(&unsolved.header.block_hash(), &target) {
            found = true;
            break;
        }
    }
    if found {
        assert!(matches!(
            h.connect(&unsolved),
            Err(StorageError::Validation(
                ValidationError::ProofOfWorkInvalid
            ))
        ));
    }
    assert_eq!(h.fingerprint(), before);
    h.connect(&valid).expect("honest block still valid");
}

#[test]
fn block_timestamped_at_or_before_its_parent_is_rejected() {
    let mut h = Harness::new(b"attack-timestamps");
    let first = h.body(subsidy_at(1), vec![]);
    let first = h.block(h.next_timestamp(), first);
    h.connect(&first).expect("first block");
    let body = h.body(subsidy_at(2), vec![]);
    let at_parent = h.block(h.last_timestamp, body);
    let before = h.fingerprint();
    assert!(matches!(
        h.connect(&at_parent),
        Err(StorageError::Validation(_))
    ));
    assert_eq!(h.fingerprint(), before);
}

/// Future drift is live-node admission policy (chainstate stays
/// deterministic for replay), so attack the real node intake.
#[test]
fn node_rejects_blocks_too_far_in_the_future() {
    let dir = std::env::temp_dir().join(format!("atho-attack-future-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, &dir);
    let mut node = atho_node::node::Node::new(atho_node::config::NodeConfig::new(NETWORK));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let retimed = |node: &atho_node::node::Node, timestamp: u64| {
        let mut block = node.build_candidate_block().expect("candidate");
        block.header.timestamp = timestamp;
        block.header.difficulty_target_or_bits =
            node.difficulty_target_for_next_block_at(timestamp);
        solve(block)
    };

    let future = retimed(&node, now + MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS + 3_600);
    assert!(matches!(
        node.submit_block(&future),
        Err(atho_node::error::NodeError::Validation(
            ValidationError::FutureBlockTimestamp
        ))
    ));
    assert!(!node.contains_block(&future.header.block_hash()));

    let present = retimed(&node, now);
    node.submit_block(&present)
        .expect("block at the present time is accepted");
    assert!(node.contains_block(&present.header.block_hash()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bunched_timestamps_cannot_make_difficulty_easier() {
    // Time-warp style: mine as fast as the median-time rule allows and check
    // the required target never loosens.
    let mut h = Harness::new(b"attack-time-warp");
    let initial = h
        .state
        .next_difficulty_target_for_timestamp(h.next_timestamp());
    for _ in 0..30 {
        let timestamp = h.last_timestamp + 1;
        let body = h.body(subsidy_at(h.state.height + 1), vec![]);
        let block = h.block(timestamp, body);
        if h.connect(&block).is_err() {
            break;
        }
    }
    assert!(h.state.height > 0, "no fast block was accepted");
    let after = h
        .state
        .next_difficulty_target_for_timestamp(h.last_timestamp + 1);
    assert!(after <= initial, "fast blocks made difficulty easier");
}

// ---------------------------------------------------------------------------
// Rollback integrity
// ---------------------------------------------------------------------------

#[test]
fn disconnect_restores_spent_coins_and_removes_created_ones() {
    let mut h = Harness::new(b"attack-rollback");
    let coin = h.fund(15);
    let before = h.fingerprint();
    let (pay, fee) = h.pay(coin, other_lock(0xaf));
    let paid_txid = pay.txid();
    let body = h.honest_body(vec![(pay, fee)]);
    let block = h.block(h.next_timestamp(), body);
    h.connect(&block).expect("block connects");
    assert!(h.state.utxo_entry(coin.0, coin.1).is_none());
    assert!(h.state.utxo_entry(paid_txid, 0).is_some());

    h.state.disconnect_last_block().expect("disconnect");
    assert_eq!(h.fingerprint(), before);
    assert!(h.state.utxo_entry(coin.0, coin.1).is_some());
    assert!(h.state.utxo_entry(paid_txid, 0).is_none());
}

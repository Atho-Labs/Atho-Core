// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Network-specific genesis block definitions.
//!
//! This module hard-codes the genesis profile for each supported Atho network
//! and exposes helpers used by startup, storage, and P2P identity checks.
//!
//! CONSENSUS: Genesis constants anchor the network identity. Changing them
//! creates a new network and invalidates all existing chain data.
use crate::block::{merkle_root, witness_root, Block, BlockHeader};
use crate::consensus::pow;
use crate::consensus::rules::{BLOCK_VERSION_V1, TRANSACTION_VERSION_V1};
use crate::consensus::subsidy;
use crate::constants::ADDRESS_DIGEST_BYTES;
use crate::network::Network;
use crate::transaction::{Transaction, TxOutput};
use hex_literal::hex;
use std::sync::OnceLock;

/// Exact UTF-8 inscription carried only by mainnet's genesis coinbase.
/// Paragraphs use two LF bytes; curly quotation marks and the em dash are
/// literal UTF-8. There is no BOM or trailing newline. These bytes are consensus.
pub const MAINNET_GENESIS_MESSAGE: &str = "“Intelligence without assured integrity is dangerous. Trust without centralized authority is fragile. Technology expands human power while quietly redrawing the boundaries of human freedom. The true measure of progress lies in who remains sovereign. Will humanity preserve its freedom to choose or surrender it for convenience?\n\nLeft unchecked, the ingenuity that has advanced civilization may become the instrument of its destruction.\n\nWisdom lies in distinguishing progress from dependence, and true power in possessing both the intelligence to create and the restraint to govern our creations.”\n\n— Genull";

/// Genesis-only data output. This is not general-purpose script/OP_RETURN
/// support: normal transactions and coinbases still require payment locks.
/// The exact output is zero-value, never enters the UTXO set, and is accepted
/// only as part of the byte-for-byte frozen mainnet genesis transaction.
pub fn mainnet_genesis_message_script() -> Vec<u8> {
    let message = MAINNET_GENESIS_MESSAGE.as_bytes();
    let length = u16::try_from(message.len()).expect("fixed genesis message fits PUSHDATA2");
    let mut script = Vec::with_capacity(message.len() + 4);
    script.extend_from_slice(&[0x6a, 0x4d]); // OP_RETURN, PUSHDATA2
    script.extend_from_slice(&length.to_le_bytes());
    script.extend_from_slice(message);
    script
}

fn genesis_outputs(network: Network, reward_script: &[u8; ADDRESS_DIGEST_BYTES]) -> Vec<TxOutput> {
    let mut outputs = vec![TxOutput {
        value_atoms: subsidy::genesis_coinbase_atoms_for_network(network),
        locking_script: crate::address::falcon_locking_script(reward_script).to_vec(),
    }];
    if network == Network::Mainnet {
        outputs.push(TxOutput {
            value_atoms: 0,
            locking_script: mainnet_genesis_message_script(),
        });
    }
    outputs
}

/// Recognizes the complete, fixed mainnet genesis coinbase, not merely a tag.
pub fn is_mainnet_genesis_coinbase(tx: &Transaction) -> bool {
    tx.version == MAINNET_GENESIS_TX_VERSION
        && tx.inputs.is_empty()
        && tx.lock_time == MAINNET_GENESIS_LOCK_TIME
        && tx.witness.is_empty()
        && tx.outputs == genesis_outputs(Network::Mainnet, &MAINNET_GENESIS_REWARD_SCRIPT)
}

/// Only this exact genesis data output is excluded from spendable chainstate.
pub fn is_mainnet_genesis_message_output(
    network: Network,
    height: u64,
    tx: &Transaction,
    output_index: usize,
) -> bool {
    network == Network::Mainnet
        && height == 0
        && output_index == 1
        && is_mainnet_genesis_coinbase(tx)
}

const MAINNET_GENESIS_REWARD_ADDRESS: &str =
    "A2Cv3ZeVHekyNfMcWhAU4gxUgWudXNwrKN49rgHJbVD2uTEAK5dzZ";
const MAINNET_GENESIS_REWARD_SCRIPT: [u8; ADDRESS_DIGEST_BYTES] =
    hex!("9529a6358612b193cc100b4150f46235505a948caacf331b15a171993ad3124c");
const MAINNET_GENESIS_BLOCK_VERSION: u16 = BLOCK_VERSION_V1;
const MAINNET_GENESIS_TX_VERSION: u16 = TRANSACTION_VERSION_V1;
const MAINNET_GENESIS_LOCK_TIME: u32 = 0;
// 2026-12-26T03:41:44Z (December 25 in Pacific time), replacement prelaunch anchor.
// Changing this profile requires fresh mainnet chain data.
const MAINNET_GENESIS_TIMESTAMP: u64 = 1_798_256_504;
const MAINNET_GENESIS_TARGET: [u8; 48] = pow::MAINNET_INITIAL_TARGET;
const MAINNET_GENESIS_NONCE: u64 = 208_198;
// Reproduction tooling skips the retired prelaunch nonce, 39,704.
// This search floor is not a runtime consensus rule; the exact anchor is frozen.
const MAINNET_GENESIS_SEARCH_START_NONCE: u64 = 39_705;
const MAINNET_GENESIS_COINBASE_TXID: [u8; 48] =
    hex!("92ed27be9c4c28c99aff9ba520cee93ca2cbb54c8596785cc42de8309fbdad6c0dddaafd60267fa05525ab2126f13a91");
const MAINNET_GENESIS_BLOCK_HASH: [u8; 48] =
    hex!("000049dbe2985cfffd77f44f96633536f97b2c7a8b125664dd2be4a9e96dfe21651222880fe5d5c45402084c066072a7");

const TESTNET_GENESIS_REWARD_ADDRESS: &str =
    "T29qdDhXHgKyURrSWECpRmGt7FVGDYTkWP7hA9aBksaqKrv7YXUvh";
const TESTNET_GENESIS_REWARD_SCRIPT: [u8; ADDRESS_DIGEST_BYTES] =
    hex!("22b5382e49b9a2dafb0d2c7b1c2afe643a3c14a23f7a90e4e5dce0162b754623");
const TESTNET_GENESIS_BLOCK_VERSION: u16 = BLOCK_VERSION_V1;
const TESTNET_GENESIS_TX_VERSION: u16 = TRANSACTION_VERSION_V1;
const TESTNET_GENESIS_LOCK_TIME: u32 = 0;
// 2026-11-30T04:26:10Z reset anchor for the 35-second launch ruleset.
const TESTNET_GENESIS_TIMESTAMP: u64 = 1_796_012_770;
const TESTNET_GENESIS_TARGET: [u8; 48] = pow::TESTNET_INITIAL_TARGET;
const TESTNET_GENESIS_NONCE: u64 = 118_174;
const TESTNET_GENESIS_COINBASE_TXID: [u8; 48] =
    hex!("f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e");
const TESTNET_GENESIS_BLOCK_HASH: [u8; 48] =
    hex!("00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786");

const REGNET_GENESIS_REWARD_ADDRESS: &str = "R29qdDhXHgKyURrSWECpRmGt7FVGDYTkWP7hA9aBksaqKrv5QnSYh";
const REGNET_GENESIS_REWARD_SCRIPT: [u8; ADDRESS_DIGEST_BYTES] = TESTNET_GENESIS_REWARD_SCRIPT;
const REGNET_GENESIS_BLOCK_VERSION: u16 = BLOCK_VERSION_V1;
const REGNET_GENESIS_TX_VERSION: u16 = TRANSACTION_VERSION_V1;
const REGNET_GENESIS_LOCK_TIME: u32 = 0;
const REGNET_GENESIS_TIMESTAMP: u64 = 1_789_970_031;
const REGNET_GENESIS_TARGET: [u8; 48] = pow::DIFFICULTY_PROFILE.genesis_target;
const REGNET_GENESIS_NONCE: u64 = 82_319;
const REGNET_GENESIS_COINBASE_TXID: [u8; 48] = TESTNET_GENESIS_COINBASE_TXID;
const REGNET_GENESIS_BLOCK_HASH: [u8; 48] =
    hex!("0000f3cc3368e2413e8428680d352a6809787afeea952b07c631c6cd6e3049ca64b873918e2a6d3324a8a15f724b5823");

const PRUNETEST_GENESIS_REWARD_ADDRESS: &str =
    "P29qdDhXHgKyURrSWECpRmGt7FVGDYTkWP7hA9aBksaqKrv3JTPMM";
const PRUNETEST_GENESIS_REWARD_SCRIPT: [u8; ADDRESS_DIGEST_BYTES] = TESTNET_GENESIS_REWARD_SCRIPT;
const PRUNETEST_GENESIS_BLOCK_VERSION: u16 = BLOCK_VERSION_V1;
const PRUNETEST_GENESIS_TX_VERSION: u16 = TRANSACTION_VERSION_V1;
const PRUNETEST_GENESIS_LOCK_TIME: u32 = 0;
const PRUNETEST_GENESIS_TIMESTAMP: u64 = 1_789_970_032;
const PRUNETEST_GENESIS_TARGET: [u8; 48] = pow::PRUNETEST_INITIAL_TARGET;
const PRUNETEST_GENESIS_NONCE: u64 = 4_116;
const PRUNETEST_GENESIS_COINBASE_TXID: [u8; 48] = TESTNET_GENESIS_COINBASE_TXID;
const PRUNETEST_GENESIS_BLOCK_HASH: [u8; 48] =
    hex!("0000098d6a6791a96a2506fc09c8cc7eb7c53583a00430f9af3a606174c7c225455ffb94b14f5c3c41d3f9b67d5c9317");

/// Fully materialized genesis state for one Atho network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisState {
    pub network: Network,
    pub block: Block,
    pub block_hash: [u8; 48],
    pub coinbase_txid: [u8; 48],
    pub reward_address: String,
    pub utxo_flag: &'static str,
}

/// Regenerated genesis profile including the solved nonce and block hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisProfile {
    pub network: Network,
    pub reward_address: String,
    pub reward_script: [u8; ADDRESS_DIGEST_BYTES],
    pub founders_hash_sha3_384: [u8; 48],
    pub founders_hash_sha3_512: [u8; 64],
    pub block_version: u16,
    pub tx_version: u16,
    pub lock_time: u32,
    pub timestamp: u64,
    pub target: [u8; 48],
    pub coinbase_txid: [u8; 48],
    pub merkle_root: [u8; 48],
    pub witness_root: [u8; 48],
    pub nonce: u64,
    pub block_hash: [u8; 48],
}

/// Returns the hard-coded genesis state for the selected network.
pub fn genesis_state(network: Network) -> GenesisState {
    match network {
        Network::Mainnet => mainnet(),
        Network::Testnet => testnet(),
        Network::Regnet => regnet(),
        Network::Prunetest => prunetest(),
    }
}

/// Returns the canonical genesis block for the selected network.
pub fn genesis_block(network: Network) -> Block {
    genesis_state(network).block
}

/// Returns the canonical genesis block hash for the selected network.
pub fn genesis_hash(network: Network) -> [u8; 48] {
    genesis_state(network).block_hash
}

/// Returns the genesis coinbase txid for the selected network.
pub fn genesis_coinbase_txid(network: Network) -> [u8; 48] {
    genesis_state(network).coinbase_txid
}

/// Returns the genesis reward address encoded for the selected network.
pub fn genesis_reward_address(network: Network) -> String {
    genesis_state(network).reward_address
}

/// Returns the network-specific UTXO tag seeded by genesis.
pub fn genesis_utxo_flag(network: Network) -> &'static str {
    genesis_state(network).utxo_flag
}

/// Returns the genesis coinbase value in atoms.
pub fn genesis_utxo_value(network: Network) -> u64 {
    subsidy::genesis_coinbase_atoms_for_network(network)
}

/// Re-solves the genesis profile from the static parameters.
///
/// This helper is for development tooling and verification. Production nodes
/// use the fixed constants above and do not mine genesis at startup.
pub fn regenerate_genesis_profile(network: Network) -> GenesisProfile {
    let (_reward_address, reward_script, block_version, tx_version, lock_time, timestamp, target) =
        match network {
            Network::Mainnet => (
                MAINNET_GENESIS_REWARD_ADDRESS,
                MAINNET_GENESIS_REWARD_SCRIPT,
                MAINNET_GENESIS_BLOCK_VERSION,
                MAINNET_GENESIS_TX_VERSION,
                MAINNET_GENESIS_LOCK_TIME,
                MAINNET_GENESIS_TIMESTAMP,
                MAINNET_GENESIS_TARGET,
            ),
            Network::Testnet => (
                TESTNET_GENESIS_REWARD_ADDRESS,
                TESTNET_GENESIS_REWARD_SCRIPT,
                TESTNET_GENESIS_BLOCK_VERSION,
                TESTNET_GENESIS_TX_VERSION,
                TESTNET_GENESIS_LOCK_TIME,
                TESTNET_GENESIS_TIMESTAMP,
                TESTNET_GENESIS_TARGET,
            ),
            Network::Regnet => (
                REGNET_GENESIS_REWARD_ADDRESS,
                REGNET_GENESIS_REWARD_SCRIPT,
                REGNET_GENESIS_BLOCK_VERSION,
                REGNET_GENESIS_TX_VERSION,
                REGNET_GENESIS_LOCK_TIME,
                REGNET_GENESIS_TIMESTAMP,
                REGNET_GENESIS_TARGET,
            ),
            Network::Prunetest => (
                PRUNETEST_GENESIS_REWARD_ADDRESS,
                PRUNETEST_GENESIS_REWARD_SCRIPT,
                PRUNETEST_GENESIS_BLOCK_VERSION,
                PRUNETEST_GENESIS_TX_VERSION,
                PRUNETEST_GENESIS_LOCK_TIME,
                PRUNETEST_GENESIS_TIMESTAMP,
                PRUNETEST_GENESIS_TARGET,
            ),
        };

    let coinbase = Transaction {
        version: tx_version,
        inputs: vec![],
        outputs: genesis_outputs(network, &reward_script),
        lock_time,
        witness: vec![],
    };
    let coinbase_txid = coinbase.txid();
    let transactions = vec![coinbase];
    let merkle_root = merkle_root(&transactions);
    let witness_root = witness_root(&transactions);

    let mut header = BlockHeader {
        version: block_version,
        network_id: network,
        height: 0,
        previous_block_hash: [0; 48],
        merkle_root,
        witness_root,
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp,
        difficulty_target_or_bits: target,
        nonce: if network == Network::Mainnet {
            MAINNET_GENESIS_SEARCH_START_NONCE
        } else {
            0
        },
    };

    loop {
        let block_hash = header.block_hash();
        if pow::meets_target(&block_hash, &target) {
            return GenesisProfile {
                network,
                reward_address: crate::address::encode_base56_address(network, &reward_script),
                reward_script,
                founders_hash_sha3_384: header.founders_hash_sha3_384,
                founders_hash_sha3_512: header.founders_hash_sha3_512,
                block_version,
                tx_version,
                lock_time,
                timestamp,
                target,
                coinbase_txid,
                merkle_root,
                witness_root,
                nonce: header.nonce,
                block_hash,
            };
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
}

fn mainnet() -> GenesisState {
    static STATE: OnceLock<GenesisState> = OnceLock::new();
    STATE
        .get_or_init(|| {
            genesis_state_from_parts(GenesisParts {
                network: Network::Mainnet,
                reward_address: MAINNET_GENESIS_REWARD_ADDRESS,
                reward_script: MAINNET_GENESIS_REWARD_SCRIPT,
                block_version: MAINNET_GENESIS_BLOCK_VERSION,
                tx_version: MAINNET_GENESIS_TX_VERSION,
                lock_time: MAINNET_GENESIS_LOCK_TIME,
                timestamp: MAINNET_GENESIS_TIMESTAMP,
                nonce: MAINNET_GENESIS_NONCE,
                target: MAINNET_GENESIS_TARGET,
                expected_coinbase_txid: MAINNET_GENESIS_COINBASE_TXID,
                expected_block_hash: MAINNET_GENESIS_BLOCK_HASH,
                utxo_flag: Network::Mainnet.utxo_flag(),
            })
        })
        .clone()
}

fn testnet() -> GenesisState {
    static STATE: OnceLock<GenesisState> = OnceLock::new();
    STATE
        .get_or_init(|| {
            genesis_state_from_parts(GenesisParts {
                network: Network::Testnet,
                reward_address: TESTNET_GENESIS_REWARD_ADDRESS,
                reward_script: TESTNET_GENESIS_REWARD_SCRIPT,
                block_version: TESTNET_GENESIS_BLOCK_VERSION,
                tx_version: TESTNET_GENESIS_TX_VERSION,
                lock_time: TESTNET_GENESIS_LOCK_TIME,
                timestamp: TESTNET_GENESIS_TIMESTAMP,
                nonce: TESTNET_GENESIS_NONCE,
                target: TESTNET_GENESIS_TARGET,
                expected_coinbase_txid: TESTNET_GENESIS_COINBASE_TXID,
                expected_block_hash: TESTNET_GENESIS_BLOCK_HASH,
                utxo_flag: Network::Testnet.utxo_flag(),
            })
        })
        .clone()
}

fn regnet() -> GenesisState {
    static STATE: OnceLock<GenesisState> = OnceLock::new();
    STATE
        .get_or_init(|| {
            genesis_state_from_parts(GenesisParts {
                network: Network::Regnet,
                reward_address: REGNET_GENESIS_REWARD_ADDRESS,
                reward_script: REGNET_GENESIS_REWARD_SCRIPT,
                block_version: REGNET_GENESIS_BLOCK_VERSION,
                tx_version: REGNET_GENESIS_TX_VERSION,
                lock_time: REGNET_GENESIS_LOCK_TIME,
                timestamp: REGNET_GENESIS_TIMESTAMP,
                nonce: REGNET_GENESIS_NONCE,
                target: REGNET_GENESIS_TARGET,
                expected_coinbase_txid: REGNET_GENESIS_COINBASE_TXID,
                expected_block_hash: REGNET_GENESIS_BLOCK_HASH,
                utxo_flag: Network::Regnet.utxo_flag(),
            })
        })
        .clone()
}

fn prunetest() -> GenesisState {
    static STATE: OnceLock<GenesisState> = OnceLock::new();
    STATE
        .get_or_init(|| {
            genesis_state_from_parts(GenesisParts {
                network: Network::Prunetest,
                reward_address: PRUNETEST_GENESIS_REWARD_ADDRESS,
                reward_script: PRUNETEST_GENESIS_REWARD_SCRIPT,
                block_version: PRUNETEST_GENESIS_BLOCK_VERSION,
                tx_version: PRUNETEST_GENESIS_TX_VERSION,
                lock_time: PRUNETEST_GENESIS_LOCK_TIME,
                timestamp: PRUNETEST_GENESIS_TIMESTAMP,
                nonce: PRUNETEST_GENESIS_NONCE,
                target: PRUNETEST_GENESIS_TARGET,
                expected_coinbase_txid: PRUNETEST_GENESIS_COINBASE_TXID,
                expected_block_hash: PRUNETEST_GENESIS_BLOCK_HASH,
                utxo_flag: Network::Prunetest.utxo_flag(),
            })
        })
        .clone()
}

struct GenesisParts {
    network: Network,
    reward_address: &'static str,
    reward_script: [u8; ADDRESS_DIGEST_BYTES],
    block_version: u16,
    tx_version: u16,
    lock_time: u32,
    timestamp: u64,
    nonce: u64,
    target: [u8; 48],
    expected_coinbase_txid: [u8; 48],
    expected_block_hash: [u8; 48],
    utxo_flag: &'static str,
}

fn genesis_state_from_parts(parts: GenesisParts) -> GenesisState {
    let GenesisParts {
        network,
        reward_address,
        reward_script,
        block_version,
        tx_version,
        lock_time,
        timestamp,
        nonce,
        target,
        expected_coinbase_txid,
        expected_block_hash,
        utxo_flag,
    } = parts;

    let coinbase = Transaction {
        version: tx_version,
        inputs: vec![],
        outputs: genesis_outputs(network, &reward_script),
        lock_time,
        witness: vec![],
    };
    let coinbase_txid = coinbase.txid();
    assert_eq!(coinbase_txid, expected_coinbase_txid);
    assert_eq!(
        coinbase.outputs[0].locking_script,
        crate::address::falcon_locking_script(&reward_script)
    );
    let transactions = vec![coinbase];
    let merkle_root = merkle_root(&transactions);
    let witness_root = witness_root(&transactions);

    let header = BlockHeader {
        version: block_version,
        network_id: network,
        height: 0,
        previous_block_hash: [0; 48],
        merkle_root,
        witness_root,
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp,
        difficulty_target_or_bits: target,
        nonce,
    };
    let block = Block {
        header,
        transactions,
        witnesses: Default::default(),
        fees_total_atoms: 0,
        fees_miner_atoms: 0,
    };
    assert_eq!(block.transactions[0].version, tx_version);
    assert_eq!(block.transactions[0].lock_time, lock_time);
    assert_eq!(block.header.version, block_version);
    assert_eq!(block.header.network_id, network);
    assert_eq!(block.header.height, 0);
    assert_eq!(block.header.merkle_root, merkle_root);
    assert_eq!(block.header.witness_root, witness_root);
    assert_eq!(block.header.merkle_root, block.merkle_root());
    assert_eq!(block.header.witness_root, block.compute_witness_root());
    let block_hash = block.header.block_hash();
    assert_eq!(block_hash, expected_block_hash);
    assert!(pow::meets_target(
        &block_hash,
        &block.header.difficulty_target_or_bits
    ));

    GenesisState {
        network,
        block,
        block_hash,
        coinbase_txid,
        reward_address: reward_address.to_string(),
        utxo_flag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_inscription_is_serialized_committed_and_genesis_only() {
        let main = genesis_block(Network::Mainnet);
        let tx = &main.transactions[0];
        let output = &tx.outputs[1];
        assert_eq!(output.value_atoms, 0);
        assert_eq!(&output.locking_script[..2], &[0x6a, 0x4d]);
        assert_eq!(
            u16::from_le_bytes(output.locking_script[2..4].try_into().unwrap()) as usize,
            MAINNET_GENESIS_MESSAGE.len()
        );
        assert_eq!(
            &output.locking_script[4..],
            MAINNET_GENESIS_MESSAGE.as_bytes()
        );
        assert!(!MAINNET_GENESIS_MESSAGE.ends_with('\n'));
        let bytes = main.canonical_bytes();
        assert!(bytes
            .windows(MAINNET_GENESIS_MESSAGE.len())
            .any(|part| part == MAINNET_GENESIS_MESSAGE.as_bytes()));
        assert_eq!(Block::from_canonical_bytes(&bytes), Some(main.clone()));
        assert!(is_mainnet_genesis_message_output(
            Network::Mainnet,
            0,
            tx,
            1
        ));
        for index in 0..MAINNET_GENESIS_MESSAGE.len() {
            let mut changed = main.clone();
            changed.transactions[0].outputs[1].locking_script[4 + index] ^= 1;
            assert!(!is_mainnet_genesis_coinbase(&changed.transactions[0]));
            assert_ne!(changed.transactions[0].txid(), tx.txid());
            changed.header.merkle_root = changed.merkle_root();
            changed.header.witness_root = changed.compute_witness_root();
            assert_ne!(changed.header.block_hash(), main.header.block_hash());
        }
        assert!(!is_mainnet_genesis_message_output(
            Network::Mainnet,
            1,
            tx,
            1
        ));
        assert!(!is_mainnet_genesis_message_output(
            Network::Mainnet,
            0,
            tx,
            0
        ));
        for network in [Network::Testnet, Network::Regnet, Network::Prunetest] {
            let block = genesis_block(network);
            assert_eq!(block.transactions[0].outputs.len(), 1);
            assert!(!block
                .canonical_bytes()
                .windows(MAINNET_GENESIS_MESSAGE.len())
                .any(|part| part == MAINNET_GENESIS_MESSAGE.as_bytes()));
            assert!(!is_mainnet_genesis_message_output(network, 0, tx, 1));
        }
    }

    #[test]
    fn genesis_state_is_network_scoped() {
        let main = genesis_state(Network::Mainnet);
        let test = genesis_state(Network::Testnet);
        let reg = genesis_state(Network::Regnet);
        let prune = genesis_state(Network::Prunetest);
        assert_eq!(main.network, Network::Mainnet);
        assert_eq!(test.network, Network::Testnet);
        assert_eq!(reg.network, Network::Regnet);
        assert_eq!(prune.network, Network::Prunetest);
        assert_ne!(main.block_hash, test.block_hash);
        assert_ne!(test.block_hash, reg.block_hash);
        assert_ne!(reg.block_hash, prune.block_hash);
        assert_eq!(
            main.block.transactions[0].outputs[0].value_atoms,
            subsidy::genesis_coinbase_atoms_for_network(Network::Mainnet)
        );
        assert_eq!(main.block.header.version, 1);
        assert_eq!(main.block.header.previous_block_hash, [0; 48]);
        assert_eq!(main.block.header.merkle_root, main.coinbase_txid);
        assert_eq!(
            main.block.header.founders_hash_sha3_384,
            BlockHeader::consensus_founders_hash_sha3_384()
        );
        assert_eq!(
            main.block.header.founders_hash_sha3_512,
            BlockHeader::consensus_founders_hash_sha3_512()
        );
        assert_eq!(
            main.block.header.difficulty_target_or_bits,
            pow::MAINNET_INITIAL_TARGET
        );
        assert_eq!(main.block.header.network_id, Network::Mainnet);
        assert_eq!(main.block.header.height, 0);
        assert!(pow::meets_target(
            &main.block_hash,
            &main.block.header.difficulty_target_or_bits
        ));
        assert_eq!(main.block.transactions[0].version, 1);
        assert_eq!(main.block.transactions[0].inputs.len(), 0);
        assert_eq!(main.block.transactions[0].outputs.len(), 2);
        assert_eq!(main.block.transactions[0].lock_time, 0);
        assert_eq!(main.block.transactions[0].witness.len(), 0);
        for state in [&main, &test, &reg, &prune] {
            let reward_lock = &state.block.transactions[0].outputs[0].locking_script;
            assert_eq!(reward_lock.len(), crate::constants::PAYMENT_LOCK_BYTES);
            let reward_digest = crate::address::payment_digest_from_locking_script(reward_lock)
                .expect("genesis reward lock");
            assert_eq!(
                state.reward_address,
                crate::address::encode_base56_address(state.network, &reward_digest)
            );
        }
        assert_eq!(
            main.block.transactions[0].outputs[0]
                .locking_script
                .as_slice(),
            crate::address::falcon_locking_script(&MAINNET_GENESIS_REWARD_SCRIPT)
        );
        assert_eq!(main.block.witnesses.len(), 0);
        assert_eq!(
            main.block.header.witness_root,
            main.block.compute_witness_root()
        );
        assert_eq!(main.block.fees_total_atoms, 0);
        assert_eq!(main.block.fees_miner_atoms, 0);
        assert_eq!(test.utxo_flag, "TEST-UTXO");
        assert_eq!(
            test.block.header.difficulty_target_or_bits,
            pow::TESTNET_INITIAL_TARGET
        );
        assert_eq!(reg.utxo_flag, "REG-UTXO");
        assert_eq!(prune.utxo_flag, "PRUNE-UTXO");
        assert_eq!(prune.reward_address, PRUNETEST_GENESIS_REWARD_ADDRESS);
        assert_eq!(prune.block.header.network_id, Network::Prunetest);
        assert_eq!(
            prune.block.header.difficulty_target_or_bits,
            PRUNETEST_GENESIS_TARGET
        );
    }

    #[test]
    fn regenerated_profiles_match_frozen_genesis_state() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let profile = regenerate_genesis_profile(network);
            let state = genesis_state(network);
            assert_eq!(profile.coinbase_txid, state.coinbase_txid);
            assert_eq!(profile.block_hash, state.block_hash);
            assert_eq!(profile.merkle_root, state.block.header.merkle_root);
            assert_eq!(profile.witness_root, state.block.header.witness_root);
            assert_eq!(
                profile.founders_hash_sha3_384,
                state.block.header.founders_hash_sha3_384
            );
            assert_eq!(
                profile.founders_hash_sha3_512,
                state.block.header.founders_hash_sha3_512
            );
            assert_eq!(profile.nonce, state.block.header.nonce);
        }
    }
}

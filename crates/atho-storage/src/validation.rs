// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Transaction and block validation against chainstate context.
//!
//! This module bridges the pure protocol types in `atho-core` with the live
//! UTXO set so the node can validate transactions for mempool admission and
//! blocks for chain acceptance.
//!
//! SECURITY: Duplicate inputs, missing UTXOs, immature coinbase spends, wrong
//! witness references, and wrong-network blocks are rejected here before the
//! chainstate mutates.
use crate::utxo::{UtxoEntry, UtxoKey, UtxoSet};
use atho_core::address::{
    authorization_profile_from_locking_script, public_key_digest, slh_locking_script,
    slh_public_key_commitment, AuthorizationProfile,
};
use atho_core::block::{merkle_root_with_mutation, witness_root_with_mutation, Block};
use atho_core::consensus::block_size::active_limit_for_height_from_blocks;
use atho_core::consensus::rules;
use atho_core::consensus::signatures::{
    slh_transaction_signing_digests_for_input_index_groups, transaction_signing_digest,
    transaction_signing_digest_for_input_indexes,
    transaction_signing_digests_for_input_index_groups,
};
use atho_core::consensus::tx_policy::{
    maximum_standard_outputs, minimum_output_amount_atoms, minimum_required_fee_atoms,
};
use atho_core::consensus::{pow, subsidy};
#[cfg(test)]
use atho_core::constants::ADDRESS_DIGEST_BYTES;
use atho_core::constants::{
    DUST_RELAY_VALUE_ATOMS, FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
    MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT, MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
    MAX_STANDARD_INPUTS, MAX_TRANSACTION_RAW_BYTES, MAX_TRANSACTION_VBYTES,
    SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
};
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxWitness, WitnessInputRef};
use atho_crypto::profiles;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, BLK_BLOCK_TOO_LARGE, BLK_COINBASE_REWARD_MISMATCH,
    BLK_DUPLICATE_TRANSACTION_ID, BLK_EMPTY_BLOCK, BLK_FALCON_CHECK_LIMIT, BLK_FUTURE_TIMESTAMP,
    BLK_INVALID_COINBASE, BLK_INVALID_FOUNDERS_HASH, BLK_INVALID_HEIGHT, BLK_INVALID_TIMESTAMP,
    BLK_INVALID_VERSION, BLK_MERKLE_ROOT_MISMATCH, BLK_MULTIPLE_COINBASE, BLK_PARENT_HASH_MISMATCH,
    BLK_POW_INVALID, BLK_TARGET_OUT_OF_BOUNDS, BLK_WITNESS_ROOT_MISMATCH, MEM_DUST_OUTPUT,
    MEM_MEMPOOL_CONFLICT, MEM_POLICY_LIMIT, NET_BLOCK_NETWORK_MISMATCH, SIG_INVALID_WITNESS,
    SIG_WITNESS_INPUT_REF_MISMATCH, TX_DUPLICATE_INPUT, TX_FEE_BELOW_MINIMUM, TX_FEE_MISMATCH,
    TX_INPUT_OWNERSHIP_MISMATCH, TX_INSUFFICIENT_CONFIRMATIONS, TX_INVALID_VERSION,
    TX_LEGACY_LOCK_FORMAT_REJECTED, TX_MISSING_UTXO, TX_NO_INPUTS, TX_NO_OUTPUTS, TX_TOO_LARGE,
    TX_TOO_MANY_OUTPUTS, TX_ZERO_VALUE_OUTPUT,
};
use rayon::prelude::*;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, OnceLock};
use thiserror::Error;

/// Validation failures raised while checking transactions or blocks.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum ValidationError {
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("transaction has no outputs")]
    NoOutputs,
    #[error("fee below policy minimum")]
    FeeBelowMinimum,
    #[error("transaction too large")]
    TransactionTooLarge,
    #[error("invalid transaction version")]
    InvalidTransactionVersion,
    #[error("duplicate transaction input")]
    DuplicateInput,
    #[error("zero-value output")]
    ZeroValueOutput,
    #[error("transaction output below the consensus minimum")]
    DustOutput,
    #[error("transaction has too many outputs")]
    TooManyOutputs,
    #[error("legacy lock format rejected")]
    LegacyLockFormatRejected,
    #[error("invalid witness")]
    InvalidWitness,
    #[error("coinbase transaction invalid")]
    InvalidCoinbase,
    #[error("coinbase reward mismatch")]
    CoinbaseRewardMismatch,
    #[error("block has no transactions")]
    EmptyBlock,
    #[error("block too large")]
    BlockTooLarge,
    #[error("block exceeds signature verification work budget")]
    BlockFalconCheckLimit,
    #[error("block merkle root mismatch")]
    BlockMerkleRootMismatch,
    #[error("block witness root mismatch")]
    BlockWitnessRootMismatch,
    #[error("block target out of bounds")]
    BlockTargetOutOfBounds,
    #[error("proof of work invalid")]
    ProofOfWorkInvalid,
    #[error("block parent hash mismatch")]
    BlockParentHashMismatch,
    #[error("duplicate transaction id")]
    DuplicateTransactionId,
    #[error("missing utxo")]
    MissingUtxo,
    #[error("input ownership mismatch")]
    InputOwnershipMismatch,
    #[error("input has insufficient confirmations")]
    InsufficientConfirmations,
    #[error("witness input reference mismatch")]
    WitnessInputReferenceMismatch,
    #[error("fee mismatch")]
    FeeMismatch,
    #[error("mempool conflict")]
    MempoolConflict,
    #[error("mempool policy limit exceeded")]
    MempoolPolicyLimit,
    #[error("invalid block height")]
    InvalidBlockHeight,
    #[error("invalid block version")]
    InvalidBlockVersion,
    #[error("invalid block timestamp")]
    InvalidBlockTimestamp,
    #[error("block timestamp too far in future")]
    FutureBlockTimestamp,
    #[error("invalid block founders hash")]
    InvalidFoundersHash,
    #[error("block network mismatch")]
    BlockNetworkMismatch,
    #[error("multiple coinbase transactions")]
    MultipleCoinbaseTransactions,
}

struct PreparedTransactionValidation {
    txid: [u8; 48],
    signer_groups: Vec<PreparedSignerGroup>,
    signer_group_by_input: Vec<usize>,
}

#[derive(Clone)]
struct PreparedSignerGroup {
    signature: Vec<u8>,
    pubkey: Vec<u8>,
    profile: AuthorizationProfile,
    locking_script: Vec<u8>,
    input_refs: Vec<WitnessInputRef>,
    signing_digest: [u8; 48],
}

#[derive(Clone, Copy)]
struct PreparedSignatureCheck<'a> {
    profile: AuthorizationProfile,
    signature: &'a [u8],
    pubkey: &'a [u8],
    signing_digest: &'a [u8; 48],
}

#[derive(Clone, Copy)]
struct WitnessSignerGroupRef<'a> {
    signature: &'a [u8],
    pubkey: &'a [u8],
    input_refs: &'a [WitnessInputRef],
}

const DEFAULT_SIGNATURE_CACHE_ENTRIES: usize = 50_000;
const MAX_VALIDATION_THREADS: usize = 16;

#[derive(Debug)]
struct SuccessfulSignatureCache {
    capacity: usize,
    entries: BTreeSet<[u8; 32]>,
    insertion_order: VecDeque<[u8; 32]>,
}

impl SuccessfulSignatureCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: BTreeSet::new(),
            insertion_order: VecDeque::new(),
        }
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.entries.contains(key)
    }

    fn insert(&mut self, key: [u8; 32]) {
        if !self.entries.insert(key) {
            return;
        }
        self.insertion_order.push_back(key);
        while self.entries.len() > self.capacity {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

fn successful_signature_cache() -> &'static Mutex<SuccessfulSignatureCache> {
    static CACHE: OnceLock<Mutex<SuccessfulSignatureCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let capacity = std::env::var("ATHO_SIGNATURE_CACHE_ENTRIES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(DEFAULT_SIGNATURE_CACHE_ENTRIES)
            .clamp(1_024, 200_000);
        Mutex::new(SuccessfulSignatureCache::new(capacity))
    })
}

fn validation_thread_count() -> usize {
    std::env::var("ATHO_VALIDATION_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| {
            let available = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            if available > 2 {
                available - 1
            } else {
                available
            }
        })
        .clamp(1, MAX_VALIDATION_THREADS)
}

fn validation_thread_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(validation_thread_count())
            .thread_name(|index| format!("atho-validation-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}

impl AthoErrorMeta for ValidationError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::NoInputs => &TX_NO_INPUTS,
            Self::NoOutputs => &TX_NO_OUTPUTS,
            Self::FeeBelowMinimum => &TX_FEE_BELOW_MINIMUM,
            Self::TransactionTooLarge => &TX_TOO_LARGE,
            Self::InvalidTransactionVersion => &TX_INVALID_VERSION,
            Self::DuplicateInput => &TX_DUPLICATE_INPUT,
            Self::ZeroValueOutput => &TX_ZERO_VALUE_OUTPUT,
            Self::DustOutput => &MEM_DUST_OUTPUT,
            Self::TooManyOutputs => &TX_TOO_MANY_OUTPUTS,
            Self::LegacyLockFormatRejected => &TX_LEGACY_LOCK_FORMAT_REJECTED,
            Self::InvalidWitness => &SIG_INVALID_WITNESS,
            Self::InvalidCoinbase => &BLK_INVALID_COINBASE,
            Self::CoinbaseRewardMismatch => &BLK_COINBASE_REWARD_MISMATCH,
            Self::EmptyBlock => &BLK_EMPTY_BLOCK,
            Self::BlockTooLarge => &BLK_BLOCK_TOO_LARGE,
            Self::BlockFalconCheckLimit => &BLK_FALCON_CHECK_LIMIT,
            Self::BlockMerkleRootMismatch => &BLK_MERKLE_ROOT_MISMATCH,
            Self::BlockWitnessRootMismatch => &BLK_WITNESS_ROOT_MISMATCH,
            Self::BlockTargetOutOfBounds => &BLK_TARGET_OUT_OF_BOUNDS,
            Self::ProofOfWorkInvalid => &BLK_POW_INVALID,
            Self::BlockParentHashMismatch => &BLK_PARENT_HASH_MISMATCH,
            Self::DuplicateTransactionId => &BLK_DUPLICATE_TRANSACTION_ID,
            Self::MissingUtxo => &TX_MISSING_UTXO,
            Self::InputOwnershipMismatch => &TX_INPUT_OWNERSHIP_MISMATCH,
            Self::InsufficientConfirmations => &TX_INSUFFICIENT_CONFIRMATIONS,
            Self::WitnessInputReferenceMismatch => &SIG_WITNESS_INPUT_REF_MISMATCH,
            Self::FeeMismatch => &TX_FEE_MISMATCH,
            Self::MempoolConflict => &MEM_MEMPOOL_CONFLICT,
            Self::MempoolPolicyLimit => &MEM_POLICY_LIMIT,
            Self::InvalidBlockHeight => &BLK_INVALID_HEIGHT,
            Self::InvalidBlockVersion => &BLK_INVALID_VERSION,
            Self::InvalidBlockTimestamp => &BLK_INVALID_TIMESTAMP,
            Self::FutureBlockTimestamp => &BLK_FUTURE_TIMESTAMP,
            Self::InvalidFoundersHash => &BLK_INVALID_FOUNDERS_HASH,
            Self::BlockNetworkMismatch => &NET_BLOCK_NETWORK_MISMATCH,
            Self::MultipleCoinbaseTransactions => &BLK_MULTIPLE_COINBASE,
        }
    }

    fn source_module(&self) -> &'static str {
        "atho-storage::validation"
    }
}

/// Derives the short witness reference committed per input.
///
/// CONSENSUS: Both signers and validators must derive the same two-byte tag for
/// the same txid, signature, and input index.
pub fn derive_sig_ref_short(txid: &[u8; 48], signature: &[u8], input_index: u32) -> [u8; 2] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"ATHO_SIG_REF_SHORT_V1");
    hasher.update(txid);
    hasher.update(signature);
    hasher.update(input_index.to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    [digest[0], digest[1]]
}

/// Derives the witness-commitment reference that binds an input to a block.
pub fn derive_witness_commit_ref(
    txid: &[u8; 48],
    block_witness_root: &[u8; 48],
    input_index: u32,
) -> [u8; 16] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"ATHO_WITNESS_COMMIT_REF_V1");
    hasher.update(txid);
    hasher.update(input_index.to_be_bytes());
    hasher.update(block_witness_root);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Rebuilds the transaction witness references against the selected block root.
pub fn finalize_witness_commit_refs(tx: &Transaction, block_witness_root: [u8; 48]) -> Transaction {
    let Some(mut witness) = tx.witness_payload() else {
        return tx.clone();
    };
    let txid = tx.txid();
    witness.for_each_input_ref_mut(|input_ref| {
        input_ref.witness_commit_ref =
            derive_witness_commit_ref(&txid, &block_witness_root, input_ref.input_index);
    });
    Transaction {
        witness: witness.canonical_bytes(),
        ..tx.clone()
    }
}

/// Verifies the Falcon witness signature carried by a transaction.
///
/// CONSENSUS: This check validates the canonical Atho signing digest. If wallet
/// signing and validator verification ever disagree on the digest bytes, spends
/// will fail network-wide.
pub fn verify_transaction_signature(
    tx: &Transaction,
    network: Network,
) -> Result<(), ValidationError> {
    if tx.is_coinbase() {
        return Err(ValidationError::NoInputs);
    }
    let witness = tx
        .witness_payload()
        .ok_or(ValidationError::InvalidWitness)?;
    verify_witness_signer_groups(tx, network, &witness)?;
    Ok(())
}

/// Verifies every non-coinbase transaction signature in a message-sized batch.
///
/// This is a context-free cryptographic precheck used by the network layer.
/// Chainstate validation still runs afterwards and remains the only acceptance
/// decision. Successful checks populate the bounded signature cache, allowing
/// the ordered contextual validation step to avoid repeating Falcon work.
pub fn verify_non_coinbase_transaction_signatures_parallel(
    transactions: &[Transaction],
    network: Network,
) -> Result<(), ValidationError> {
    let transactions = transactions
        .iter()
        .filter(|transaction| !transaction.is_coinbase())
        .collect::<Vec<_>>();
    if transactions.len() < 2 {
        return transactions
            .into_iter()
            .try_for_each(|transaction| verify_transaction_signature(transaction, network));
    }
    let Some(pool) = validation_thread_pool() else {
        return transactions
            .into_iter()
            .try_for_each(|transaction| verify_transaction_signature(transaction, network));
    };
    pool.install(|| {
        transactions
            .par_iter()
            .copied()
            .try_for_each(|transaction| verify_transaction_signature(transaction, network))
    })
}

fn verify_transaction_signature_prepared(
    prepared: &PreparedTransactionValidation,
) -> Result<(), ValidationError> {
    // Reuse the existing global bounded executor and eight-check threshold.
    // No per-request threads/pools; cheap structure/shape checks precede this.
    verify_transaction_signatures_parallel_prepared(std::slice::from_ref(prepared))
}

fn collect_unique_signature_checks(
    prepared_transactions: &[PreparedTransactionValidation],
) -> Result<Vec<PreparedSignatureCheck<'_>>, ValidationError> {
    let check_count = prepared_transactions
        .iter()
        .map(|prepared| prepared.signer_groups.len())
        .sum();
    let mut seen = BTreeSet::new();
    let mut checks = Vec::with_capacity(check_count);
    for signer_group in prepared_transactions
        .iter()
        .flat_map(|prepared| prepared.signer_groups.iter())
    {
        if signer_group.pubkey.len() != FALCON_512_PUBLIC_KEY_BYTES
            && signer_group.pubkey.len() != SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES
        {
            return Err(ValidationError::InvalidWitness);
        }
        if !matches!(
            (signer_group.pubkey.len(), signer_group.signature.len()),
            (FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES)
                | (
                    SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
                    SLH_DSA_SHAKE_128S_SIGNATURE_BYTES
                )
        ) {
            return Err(ValidationError::InvalidWitness);
        }
        let key = signature_check_cache_key(signer_group);
        if seen.insert(key) {
            checks.push(PreparedSignatureCheck {
                profile: signer_group.profile,
                signature: signer_group.signature.as_slice(),
                pubkey: signer_group.pubkey.as_slice(),
                signing_digest: &signer_group.signing_digest,
            });
        }
    }
    Ok(checks)
}

fn signature_check_cache_key(signer_group: &PreparedSignerGroup) -> [u8; 32] {
    signature_check_cache_key_parts(
        signer_group.profile,
        signer_group.pubkey.as_slice(),
        &signer_group.signing_digest,
        signer_group.signature.as_slice(),
    )
}

fn signature_check_cache_key_parts(
    profile: AuthorizationProfile,
    pubkey: &[u8],
    signing_digest: &[u8; 48],
    signature: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    // Local optimization only: bind the exact verification operation, including
    // its algorithm and unambiguous field boundaries. Never persist this key as
    // a consensus commitment or let a warm cache authorize another profile.
    hasher.update(b"ATHO_SIGNATURE_CHECK_CACHE_PROFILE_FRAMED_V1");
    hasher.update([profile.id()]);
    hasher.update((pubkey.len() as u64).to_le_bytes());
    hasher.update(pubkey);
    hasher.update(signing_digest);
    hasher.update((signature.len() as u64).to_le_bytes());
    hasher.update(signature);
    hasher.finalize().into()
}

fn verify_signature_check(check: PreparedSignatureCheck<'_>) -> Result<(), ValidationError> {
    // Enforce profile shape even on a cache hit, independently of callers.
    if check.pubkey.len() != check.profile.public_key_bytes()
        || check.signature.len() != check.profile.signature_bytes()
    {
        return Err(ValidationError::InvalidWitness);
    }
    let cache_key = signature_check_cache_key_parts(
        check.profile,
        check.pubkey,
        check.signing_digest,
        check.signature,
    );
    let cached = successful_signature_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&cache_key);
    if cached {
        return Ok(());
    }
    let verified = profiles::verify_transaction(
        check.profile,
        check.pubkey,
        check.signing_digest,
        check.signature,
    )
    .map_err(|_| ValidationError::InvalidWitness)?;
    if verified {
        successful_signature_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(cache_key);
        Ok(())
    } else {
        Err(ValidationError::InvalidWitness)
    }
}

fn verify_signature_checks_serial(
    checks: &[PreparedSignatureCheck<'_>],
) -> Result<(), ValidationError> {
    checks.iter().copied().try_for_each(verify_signature_check)
}

fn verify_signer_group(
    tx: &Transaction,
    network: Network,
    pubkey: &[u8],
    signature: &[u8],
    input_refs: &[WitnessInputRef],
) -> Result<(), ValidationError> {
    let profile = match (pubkey.len(), signature.len()) {
        (FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES) => {
            AuthorizationProfile::StandardFalcon512
        }
        (SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES) => {
            AuthorizationProfile::HashSlhDsaShake128s
        }
        _ => return Err(ValidationError::InvalidWitness),
    };
    let input_indexes = input_refs
        .iter()
        .map(|input_ref| input_ref.input_index)
        .collect::<Vec<_>>();
    let signing_digest = match profile {
        AuthorizationProfile::StandardFalcon512 => {
            if input_indexes.len() == tx.inputs.len() {
                transaction_signing_digest(network, tx)
            } else {
                transaction_signing_digest_for_input_indexes(network, tx, &input_indexes)
            }
        }
        AuthorizationProfile::HashSlhDsaShake128s => {
            slh_transaction_signing_digests_for_input_index_groups(
                network,
                tx,
                &[input_indexes.as_slice()],
            )[0]
        }
    };
    verify_signature_check(PreparedSignatureCheck {
        profile,
        signature,
        pubkey,
        signing_digest: &signing_digest,
    })
}

fn witness_signer_group_refs(
    witness: &TxWitness,
) -> impl Iterator<Item = WitnessSignerGroupRef<'_>> + '_ {
    (!witness.is_empty())
        .then_some(WitnessSignerGroupRef {
            signature: &witness.signature,
            pubkey: &witness.pubkey,
            input_refs: &witness.input_refs,
        })
        .into_iter()
        .chain(
            witness
                .additional_signers
                .iter()
                .map(|group| WitnessSignerGroupRef {
                    signature: &group.signature,
                    pubkey: &group.pubkey,
                    input_refs: &group.input_refs,
                }),
        )
}

fn verify_witness_signer_groups(
    tx: &Transaction,
    network: Network,
    witness: &TxWitness,
) -> Result<(), ValidationError> {
    for signer_group in witness_signer_group_refs(witness) {
        verify_signer_group(
            tx,
            network,
            signer_group.pubkey,
            signer_group.signature,
            signer_group.input_refs,
        )?;
    }
    Ok(())
}

fn prepare_transaction_validation(
    tx: &Transaction,
    _fee_atoms: u64,
    network: Network,
    height: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<PreparedTransactionValidation, ValidationError> {
    if tx.is_coinbase() {
        return Err(ValidationError::NoInputs);
    }
    let supported_version =
        rules::is_supported_transaction_version_with_schedule(tx.version, height, schedule);
    if !supported_version {
        return Err(ValidationError::InvalidTransactionVersion);
    }
    if tx.outputs.is_empty() {
        return Err(ValidationError::NoOutputs);
    }
    if tx.outputs.len() > maximum_standard_outputs(network, tx) {
        return Err(ValidationError::TooManyOutputs);
    }
    let raw_size_bytes = tx.full_size_bytes();
    let vsize_bytes = tx.vsize_bytes();
    if raw_size_bytes > MAX_TRANSACTION_RAW_BYTES || vsize_bytes > MAX_TRANSACTION_VBYTES {
        return Err(ValidationError::TransactionTooLarge);
    }
    if tx.outputs.iter().any(|output| output.value_atoms == 0) {
        return Err(ValidationError::ZeroValueOutput);
    }
    let mut seen = BTreeSet::new();
    for input in &tx.inputs {
        if !seen.insert((input.previous_txid, input.output_index)) {
            return Err(ValidationError::DuplicateInput);
        }
    }
    let dust_floor = minimum_output_amount_atoms(network, tx);
    if tx
        .outputs
        .iter()
        .any(|output| output.value_atoms < dust_floor)
    {
        return Err(ValidationError::DustOutput);
    }
    for output in &tx.outputs {
        canonical_payment_lock(output.locking_script.as_slice())?;
    }
    let witness = tx
        .witness_payload()
        .ok_or(ValidationError::InvalidWitness)?;
    if witness.signer_group_count() == 0 {
        return Err(ValidationError::InvalidWitness);
    }
    if witness.total_input_refs() != tx.inputs.len() {
        return Err(ValidationError::InvalidWitness);
    }
    let txid = tx.txid();
    let signer_group_count = witness.signer_group_count();
    let mut signer_group_by_input = vec![usize::MAX; tx.inputs.len()];
    let mut previous_first_input = None;
    let mut prepared_signer_groups = Vec::with_capacity(signer_group_count);
    let mut transaction_profile = None;
    let mut seen_signer_locks = BTreeSet::new();

    for (group_index, signer_group) in witness_signer_group_refs(&witness).enumerate() {
        // Reject malformed Falcon shapes before signer-map construction,
        // signing-digest hashing, prepared-group copies, or crypto decoding.
        let profile = match (signer_group.pubkey.len(), signer_group.signature.len()) {
            (FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES) => {
                AuthorizationProfile::StandardFalcon512
            }
            (SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES) => {
                AuthorizationProfile::HashSlhDsaShake128s
            }
            _ => return Err(ValidationError::InvalidWitness),
        };
        if signer_group.input_refs.is_empty() {
            return Err(ValidationError::InvalidWitness);
        }
        if transaction_profile.is_some_and(|selected| selected != profile) {
            return Err(ValidationError::InvalidWitness);
        }
        transaction_profile = Some(profile);
        let mut previous_input_index = None;
        let first_input_index = signer_group
            .input_refs
            .first()
            .map(|input_ref| input_ref.input_index)
            .ok_or(ValidationError::InvalidWitness)?;
        if previous_first_input.is_some_and(|previous| first_input_index <= previous) {
            return Err(ValidationError::InvalidWitness);
        }
        previous_first_input = Some(first_input_index);

        for input_ref in signer_group.input_refs {
            let input_index = input_ref.input_index as usize;
            if input_index >= tx.inputs.len() {
                return Err(ValidationError::InvalidWitness);
            }
            if previous_input_index.is_some_and(|previous| input_ref.input_index <= previous) {
                return Err(ValidationError::InvalidWitness);
            }
            previous_input_index = Some(input_ref.input_index);
            if signer_group_by_input[input_index] != usize::MAX {
                return Err(ValidationError::WitnessInputReferenceMismatch);
            }
            let expected_short =
                derive_sig_ref_short(&txid, signer_group.signature, input_ref.input_index);
            if input_ref.sig_ref_short != expected_short {
                return Err(ValidationError::WitnessInputReferenceMismatch);
            }
            signer_group_by_input[input_index] = group_index;
        }

        let locking_script = match profile {
            AuthorizationProfile::StandardFalcon512 => atho_core::address::falcon_locking_script(
                &public_key_digest(network, signer_group.pubkey),
            )
            .to_vec(),
            AuthorizationProfile::HashSlhDsaShake128s => {
                slh_locking_script(&slh_public_key_commitment(network, signer_group.pubkey))
                    .to_vec()
            }
        };
        // Canonical grouping is by the full typed UTXO lock. Splitting one
        // owner's inputs into extra groups must not create an alternate
        // witness shape or undermine the distinct-group fee/work model.
        if !seen_signer_locks.insert(locking_script.clone()) {
            return Err(ValidationError::InvalidWitness);
        }
        prepared_signer_groups.push(PreparedSignerGroup {
            signature: signer_group.signature.to_vec(),
            pubkey: signer_group.pubkey.to_vec(),
            profile,
            locking_script,
            input_refs: signer_group.input_refs.to_vec(),
            signing_digest: [0; 48],
        });
    }
    if signer_group_by_input.contains(&usize::MAX) {
        return Err(ValidationError::WitnessInputReferenceMismatch);
    }
    let input_index_groups = prepared_signer_groups
        .iter()
        .map(|group| {
            group
                .input_refs
                .iter()
                .map(|input_ref| input_ref.input_index)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let input_index_group_refs = input_index_groups
        .iter()
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    let signing_digests = match transaction_profile.ok_or(ValidationError::InvalidWitness)? {
        AuthorizationProfile::StandardFalcon512 => {
            transaction_signing_digests_for_input_index_groups(network, tx, &input_index_group_refs)
        }
        AuthorizationProfile::HashSlhDsaShake128s => {
            slh_transaction_signing_digests_for_input_index_groups(
                network,
                tx,
                &input_index_group_refs,
            )
        }
    };
    for (group, signing_digest) in prepared_signer_groups.iter_mut().zip(signing_digests) {
        group.signing_digest = signing_digest;
    }
    Ok(PreparedTransactionValidation {
        txid,
        signer_groups: prepared_signer_groups,
        signer_group_by_input,
    })
}

fn canonical_payment_lock(locking_script: &[u8]) -> Result<Vec<u8>, ValidationError> {
    authorization_profile_from_locking_script(locking_script)
        .map(|_| locking_script.to_vec())
        .ok_or(ValidationError::LegacyLockFormatRejected)
}

/// Performs context-free transaction validation with a caller-supplied fee.
pub fn validate_transaction(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
) -> Result<(), ValidationError> {
    validate_transaction_for_height(tx, fee_atoms, network, 0)
}

/// Returns `true` when a transaction contains nonzero outputs below the
/// consensus minimum.
pub fn transaction_contains_dust_outputs(tx: &Transaction) -> bool {
    tx.outputs
        .iter()
        .any(|output| output.value_atoms > 0 && output.value_atoms < DUST_RELAY_VALUE_ATOMS)
}

/// Enforces standard relay policy before contextual validation.
///
/// POLICY: The 1,024-input cap is a mempool restriction. The dust check also
/// rejects early here, while consensus validation enforces the same minimum
/// output amount for every non-coinbase transaction in a block.
pub fn validate_transaction_standard_policy(
    tx: &Transaction,
    network: Network,
) -> Result<(), ValidationError> {
    if tx.inputs.len() > MAX_STANDARD_INPUTS {
        return Err(ValidationError::TransactionTooLarge);
    }
    let dust_floor = minimum_output_amount_atoms(network, tx);
    if tx
        .outputs
        .iter()
        .any(|output| output.value_atoms > 0 && output.value_atoms < dust_floor)
    {
        return Err(ValidationError::DustOutput);
    }
    Ok(())
}

/// Validates transaction structure against the active rule schedule.
pub fn validate_transaction_for_height(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    height: u64,
) -> Result<(), ValidationError> {
    validate_transaction_for_height_with_schedule(
        tx,
        fee_atoms,
        network,
        height,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Performs context-free structural checks before UTXO lookup.
pub fn validate_transaction_structure_for_height_with_schedule(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    height: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    let _ = prepare_transaction_validation(tx, fee_atoms, network, height, schedule)?;
    Ok(())
}

/// Performs context-free validation and profile-specific signature verification.
pub fn validate_transaction_for_height_with_schedule(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    height: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    let prepared = prepare_transaction_validation(tx, fee_atoms, network, height, schedule)?;
    if fee_atoms < minimum_required_fee_atoms(network, tx) {
        return Err(ValidationError::FeeBelowMinimum);
    }
    verify_transaction_signature_prepared(&prepared)?;
    Ok(())
}

/// Validates a transaction against UTXO context and checks fee exactness.
pub fn validate_transaction_with_context_structure_and_schedule<F>(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
    schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let prepared = prepare_transaction_validation(tx, fee_atoms, network, spend_height, schedule)?;
    validate_transaction_with_context_exact_fee_prepared_and_schedule(
        tx,
        &prepared,
        fee_atoms,
        network,
        spend_height,
        lookup,
        schedule,
    )
}

/// Validates against UTXO context and the greater of the caller's fee floor and consensus minimum.
pub fn validate_transaction_with_context_minimum_fee<F>(
    tx: &Transaction,
    minimum_fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    validate_transaction_with_context_minimum_fee_and_schedule(
        tx,
        minimum_fee_atoms,
        network,
        spend_height,
        lookup,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Validates against UTXO context and the greater of the caller's fee floor and consensus minimum.
pub fn validate_transaction_with_context_minimum_fee_and_schedule<F>(
    tx: &Transaction,
    minimum_fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
    schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let prepared =
        prepare_transaction_validation(tx, minimum_fee_atoms, network, spend_height, schedule)?;
    let actual_fee = validate_transaction_with_context_minimum_fee_prepared_and_schedule(
        tx,
        &prepared,
        minimum_fee_atoms,
        network,
        spend_height,
        lookup,
        schedule,
    )?;
    verify_transaction_signature_prepared(&prepared)?;
    Ok(actual_fee)
}

fn validate_transaction_with_context_exact_fee_prepared_and_schedule<F>(
    tx: &Transaction,
    prepared: &PreparedTransactionValidation,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
    schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let actual_fee = validate_transaction_with_context_common_and_schedule(
        tx,
        prepared,
        network,
        spend_height,
        lookup,
        schedule,
    )?;
    if actual_fee != fee_atoms {
        return Err(ValidationError::FeeMismatch);
    }
    if actual_fee < minimum_required_fee_atoms(network, tx) {
        return Err(ValidationError::FeeBelowMinimum);
    }
    Ok(actual_fee)
}

fn validate_transaction_with_context_minimum_fee_prepared_and_schedule<F>(
    tx: &Transaction,
    prepared: &PreparedTransactionValidation,
    minimum_fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
    schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let actual_fee = validate_transaction_with_context_common_and_schedule(
        tx,
        prepared,
        network,
        spend_height,
        lookup,
        schedule,
    )?;
    // A caller may raise the local admission floor, never lower consensus.
    if actual_fee < minimum_fee_atoms.max(minimum_required_fee_atoms(network, tx)) {
        return Err(ValidationError::FeeBelowMinimum);
    }
    Ok(actual_fee)
}

fn validate_transaction_with_context_common_and_schedule<F>(
    tx: &Transaction,
    prepared: &PreparedTransactionValidation,
    network: Network,
    spend_height: u64,
    mut lookup: F,
    _schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let mut input_total = 0u64;

    for (index, input) in tx.inputs.iter().enumerate() {
        // SECURITY: A missing UTXO or mismatched locking script indicates an
        // attempt to spend coins the witness does not control.
        let utxo =
            lookup(&input.previous_txid, input.output_index).ok_or(ValidationError::MissingUtxo)?;
        let expected_lock = canonical_payment_lock(utxo.locking_script.as_slice())?;
        canonical_payment_lock(input.unlocking_script.as_slice())?;
        if utxo.locking_script != input.unlocking_script {
            return Err(ValidationError::InputOwnershipMismatch);
        }
        if utxo.network != network {
            return Err(ValidationError::InputOwnershipMismatch);
        }
        let signer_locking_script =
            &prepared.signer_groups[prepared.signer_group_by_input[index]].locking_script;
        if signer_locking_script != &expected_lock {
            return Err(ValidationError::InputOwnershipMismatch);
        }
        if !utxo.is_spendable_at(spend_height) {
            return Err(ValidationError::InsufficientConfirmations);
        }
        input_total = input_total
            .checked_add(utxo.value_atoms)
            .ok_or(ValidationError::FeeMismatch)?;
    }

    let output_total = tx
        .checked_output_value_atoms()
        .ok_or(ValidationError::FeeMismatch)?;
    // The fee is the remaining value after all outputs are funded. Checked
    // arithmetic prevents underflow from turning overspends into huge fees.
    let actual_fee = input_total
        .checked_sub(output_total)
        .ok_or(ValidationError::FeeMismatch)?;
    Ok(actual_fee)
}

/// Validates a transaction against chainstate and an exact fee value.
pub fn validate_transaction_with_context<F>(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    validate_transaction_with_context_and_schedule(
        tx,
        fee_atoms,
        network,
        spend_height,
        lookup,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Applies mempool policy before full chainstate validation.
pub fn validate_transaction_with_context_for_mempool<F>(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    validate_transaction_standard_policy(tx, network)?;
    let minimum_fee_atoms = minimum_required_fee_atoms(network, tx);
    let actual_fee = validate_transaction_with_context_minimum_fee(
        tx,
        minimum_fee_atoms,
        network,
        spend_height,
        lookup,
    )?;
    if actual_fee != fee_atoms {
        return Err(ValidationError::FeeMismatch);
    }
    Ok(actual_fee)
}

/// Re-checks a mempool transaction whose signatures were already verified.
///
/// PERFORMANCE: mempool revalidation and block-template assembly re-run the
/// policy, structural, UTXO-context and fee checks on every tip change, but
/// signature validity is a pure function of the transaction bytes and the
/// network (it never depends on chainstate or height). Callers must only pass
/// transactions that previously passed
/// [`validate_transaction_with_context_for_mempool`] unchanged; everything
/// except the cryptographic signature check is evaluated again.
pub fn revalidate_transaction_context_for_mempool<F>(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    validate_transaction_standard_policy(tx, network)?;
    let minimum_fee_atoms = minimum_required_fee_atoms(network, tx);
    let schedule = &rules::SCHEDULED_ACTIVATIONS;
    let prepared =
        prepare_transaction_validation(tx, minimum_fee_atoms, network, spend_height, schedule)?;
    let actual_fee = validate_transaction_with_context_minimum_fee_prepared_and_schedule(
        tx,
        &prepared,
        minimum_fee_atoms,
        network,
        spend_height,
        lookup,
        schedule,
    )?;
    if actual_fee != fee_atoms {
        return Err(ValidationError::FeeMismatch);
    }
    Ok(actual_fee)
}

/// Validates a transaction against chainstate and the active rule schedule.
pub fn validate_transaction_with_context_and_schedule<F>(
    tx: &Transaction,
    fee_atoms: u64,
    network: Network,
    spend_height: u64,
    lookup: F,
    schedule: &[rules::ScheduledActivation],
) -> Result<u64, ValidationError>
where
    F: FnMut(&[u8; 48], u32) -> Option<UtxoEntry>,
{
    let prepared = prepare_transaction_validation(tx, fee_atoms, network, spend_height, schedule)?;
    let actual_fee = validate_transaction_with_context_exact_fee_prepared_and_schedule(
        tx,
        &prepared,
        fee_atoms,
        network,
        spend_height,
        lookup,
        schedule,
    )?;
    verify_transaction_signature_prepared(&prepared)?;
    Ok(actual_fee)
}

/// Validates a coinbase transaction against the expected reward.
pub fn validate_coinbase_transaction(
    tx: &Transaction,
    expected_reward_atoms: u64,
    height: u64,
) -> Result<(), ValidationError> {
    validate_coinbase_transaction_with_schedule(
        tx,
        expected_reward_atoms,
        height,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Validates a coinbase transaction under a caller-supplied rule schedule.
pub fn validate_coinbase_transaction_with_schedule(
    tx: &Transaction,
    expected_reward_atoms: u64,
    height: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    validate_coinbase_transaction_shape_with_schedule(tx, height, schedule)?;
    let output_total = tx
        .checked_output_value_atoms()
        .ok_or(ValidationError::CoinbaseRewardMismatch)?;
    if output_total != expected_reward_atoms {
        return Err(ValidationError::CoinbaseRewardMismatch);
    }
    Ok(())
}

fn validate_coinbase_transaction_shape_with_schedule(
    tx: &Transaction,
    height: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    if !tx.is_coinbase() {
        return Err(ValidationError::InvalidCoinbase);
    }
    if !rules::is_supported_transaction_version_with_schedule(tx.version, height, schedule) {
        return Err(ValidationError::InvalidTransactionVersion);
    }
    if height == 0 && atho_core::genesis::is_mainnet_genesis_coinbase(tx) {
        return Ok(());
    }
    if tx.outputs.len() != 1 {
        return Err(ValidationError::InvalidCoinbase);
    }
    // CONSENSUS: The height commitment makes every canonical coinbase txid
    // unique across heights and prevents BIP30-style transaction replacement.
    let committed_height = u32::try_from(height).map_err(|_| ValidationError::InvalidCoinbase)?;
    if tx.lock_time != committed_height {
        return Err(ValidationError::InvalidCoinbase);
    }
    canonical_payment_lock(tx.outputs[0].locking_script.as_slice())?;
    if !tx.witness.is_empty() {
        return Err(ValidationError::InvalidCoinbase);
    }
    Ok(())
}

fn validate_block_size_metrics(
    block: &Block,
    active_block_limit_vbytes: u64,
) -> Result<(), ValidationError> {
    atho_core::consensus::signature_work::work_budget(active_block_limit_vbytes)
        .map_err(|_| ValidationError::BlockTooLarge)?;
    let size_metrics = block.size_metrics();
    if size_metrics.raw_size_bytes > MAX_BLOCK_RAW_BYTES
        || size_metrics.vsize_bytes > MAX_BLOCK_VBYTES
        || size_metrics.weight_bytes > MAX_BLOCK_WEIGHT
    {
        return Err(ValidationError::BlockTooLarge);
    }
    if size_metrics.vsize_bytes as u64 > active_block_limit_vbytes {
        return Err(ValidationError::BlockTooLarge);
    }
    Ok(())
}

fn validate_block_common_header_with_schedule(
    block: &Block,
    height: u64,
    network: Network,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    if block.transactions.is_empty() {
        return Err(ValidationError::EmptyBlock);
    }
    if !rules::is_supported_block_version_with_schedule(block.header.version, height, schedule) {
        return Err(ValidationError::InvalidBlockVersion);
    }
    if block.header.network_id != network {
        return Err(ValidationError::BlockNetworkMismatch);
    }
    if block.header.height != height {
        return Err(ValidationError::InvalidBlockHeight);
    }
    if block.header.timestamp == 0 {
        return Err(ValidationError::InvalidBlockTimestamp);
    }
    if !block.header.has_consensus_founders_hashes() {
        return Err(ValidationError::InvalidFoundersHash);
    }
    if block.transactions[0].outputs.len() != 1
        && !(network == Network::Mainnet
            && height == 0
            && atho_core::genesis::is_mainnet_genesis_coinbase(&block.transactions[0]))
    {
        return Err(ValidationError::InvalidCoinbase);
    }
    // Mainnet's inscription is a frozen genesis-only exception. Pin the full
    // block here so recomputed roots/PoW cannot authorize different wording.
    if network == Network::Mainnet
        && height == 0
        && *block != atho_core::genesis::genesis_block(network)
    {
        return Err(ValidationError::InvalidCoinbase);
    }
    Ok(())
}

fn validate_block_static_header_precheck_with_schedule(
    block: &Block,
    height: u64,
    network: Network,
    active_block_limit_vbytes: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    validate_block_common_header_with_schedule(block, height, network, schedule)?;
    validate_block_size_metrics(block, active_block_limit_vbytes)?;
    let target = block.header.difficulty_target_or_bits;
    if !pow::target_within_bounds(&target) {
        return Err(ValidationError::BlockTargetOutOfBounds);
    }
    Ok(())
}

fn validate_block_body_commitments(block: &Block) -> Result<(), ValidationError> {
    let merkle = merkle_root_with_mutation(&block.transactions);
    if merkle.root != block.header.merkle_root {
        return Err(ValidationError::BlockMerkleRootMismatch);
    }
    let witness = witness_root_with_mutation(&block.transactions);
    if witness.root != block.header.witness_root {
        return Err(ValidationError::BlockWitnessRootMismatch);
    }
    if merkle.mutated || witness.mutated || merkle.duplicate_leaves || witness.duplicate_leaves {
        return Err(ValidationError::DuplicateTransactionId);
    }
    Ok(())
}

fn validate_block_header_shape_with_schedule(
    block: &Block,
    height: u64,
    network: Network,
    active_block_limit_vbytes: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    validate_block_static_header_precheck_with_schedule(
        block,
        height,
        network,
        active_block_limit_vbytes,
        schedule,
    )?;
    validate_block_body_commitments(block)?;
    Ok(())
}

fn collect_prepared_block_transactions_with_schedule(
    block: &Block,
    height: u64,
    network: Network,
    active_block_limit_vbytes: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<Vec<PreparedTransactionValidation>, ValidationError> {
    let budget = atho_core::consensus::signature_work::work_budget(active_block_limit_vbytes)
        .map_err(|_| ValidationError::BlockTooLarge)? as usize;
    validate_coinbase_transaction_shape_with_schedule(&block.transactions[0], height, schedule)?;
    if block.transactions[1..].iter().any(Transaction::is_coinbase) {
        return Err(ValidationError::MultipleCoinbaseTransactions);
    }
    if !block_inputs_are_unique(&block.transactions) {
        return Err(ValidationError::MempoolConflict);
    }

    let mut prepared = Vec::with_capacity(block.transactions.len().saturating_sub(1));
    let mut falcon_checks = 0usize;
    let mut seen_txids = BTreeSet::new();
    if !seen_txids.insert(block.transactions[0].txid()) {
        return Err(ValidationError::DuplicateTransactionId);
    }
    for tx in &block.transactions[1..] {
        let prepared_transaction = prepare_transaction_validation(
            tx,
            minimum_required_fee_atoms(network, tx),
            network,
            height,
            schedule,
        )?;
        if !seen_txids.insert(prepared_transaction.txid) {
            return Err(ValidationError::DuplicateTransactionId);
        }
        falcon_checks = checked_falcon_signature_check_total(
            falcon_checks,
            prepared_transaction
                .signer_groups
                .iter()
                .map(|group| match group.profile {
                    AuthorizationProfile::StandardFalcon512 => 1,
                    AuthorizationProfile::HashSlhDsaShake128s => {
                        atho_core::constants::SLH_SIGNATURE_VERIFICATION_UNITS
                    }
                })
                .sum(),
            budget,
        )?;
        prepared.push(prepared_transaction);
    }
    Ok(prepared)
}

fn validate_block_impl(
    block: &Block,
    height: u64,
    network: Network,
    skip_pow: bool,
) -> Result<(), ValidationError> {
    validate_block_impl_with_schedule(
        block,
        height,
        network,
        skip_pow,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

fn validate_block_impl_with_schedule(
    block: &Block,
    height: u64,
    network: Network,
    skip_pow: bool,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    validate_block_impl_with_schedule_and_active_limit(
        block,
        height,
        network,
        skip_pow,
        MAX_BLOCK_VBYTES as u64,
        schedule,
    )
}

fn validate_block_impl_with_schedule_and_active_limit(
    block: &Block,
    height: u64,
    network: Network,
    skip_pow: bool,
    active_block_limit_vbytes: u64,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    validate_block_header_shape_with_schedule(
        block,
        height,
        network,
        active_block_limit_vbytes,
        schedule,
    )?;
    let target = block.header.difficulty_target_or_bits;
    if !skip_pow && !pow::meets_target(&block.header.block_hash(), &target) {
        return Err(ValidationError::ProofOfWorkInvalid);
    }

    let prepared_transactions = collect_prepared_block_transactions_with_schedule(
        block,
        height,
        network,
        active_block_limit_vbytes,
        schedule,
    )?;
    verify_transaction_signatures_parallel_prepared(&prepared_transactions)?;
    Ok(())
}

fn verify_transaction_signatures_parallel_prepared(
    prepared_transactions: &[PreparedTransactionValidation],
) -> Result<(), ValidationError> {
    let checks = collect_unique_signature_checks(prepared_transactions)?;
    if checks.len() < 8 {
        return verify_signature_checks_serial(&checks);
    }
    let Some(pool) = validation_thread_pool() else {
        return verify_signature_checks_serial(&checks);
    };
    pool.install(|| {
        checks
            .par_iter()
            .copied()
            .try_for_each(verify_signature_check)
    })
}

fn checked_falcon_signature_check_total(
    current: usize,
    additional: usize,
    budget: usize,
) -> Result<usize, ValidationError> {
    let total = current
        .checked_add(additional)
        .ok_or(ValidationError::BlockFalconCheckLimit)?;
    if total > budget || total > MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK {
        return Err(ValidationError::BlockFalconCheckLimit);
    }
    Ok(total)
}

fn block_inputs_are_unique(transactions: &[Transaction]) -> bool {
    let mut seen = BTreeSet::new();
    for tx in transactions {
        for input in &tx.inputs {
            if !seen.insert((input.previous_txid, input.output_index)) {
                return false;
            }
        }
    }
    true
}

/// Validates a block under the current rule schedule and performs PoW checks.
pub fn validate_block(block: &Block, height: u64, network: Network) -> Result<(), ValidationError> {
    validate_block_impl(block, height, network, false)
}

/// Checks a retained block's standalone commitments, work, transaction shape,
/// fee-independent policy, and profile-specific signatures without a UTXO view. The caller must
/// separately verify contextual parent/target/time, the epoch's adaptive
/// limit, fees, and spends; this is never sufficient for block acceptance.
pub fn validate_block_stateless_with_active_limit(
    block: &Block,
    height: u64,
    network: Network,
    active_block_limit_vbytes: u64,
) -> Result<(), ValidationError> {
    validate_block_impl_with_schedule_and_active_limit(
        block,
        height,
        network,
        false,
        active_block_limit_vbytes,
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Validates a block while skipping PoW checks for internal tooling.
///
/// WARNING(consensus): This helper is for diagnostics and tests. Network
/// acceptance must always validate proof of work.
pub fn validate_block_without_pow(
    block: &Block,
    height: u64,
    network: Network,
) -> Result<(), ValidationError> {
    validate_block_impl(block, height, network, true)
}

struct UtxoOverlay<'a> {
    base: &'a UtxoSet,
    added: BTreeMap<UtxoKey, UtxoEntry>,
    removed: BTreeSet<UtxoKey>,
}

impl<'a> UtxoOverlay<'a> {
    fn new(base: &'a UtxoSet) -> Self {
        Self {
            base,
            added: BTreeMap::new(),
            removed: BTreeSet::new(),
        }
    }

    fn get(&self, txid: [u8; 48], output_index: u32) -> Option<UtxoEntry> {
        let key = UtxoKey { txid, output_index };
        if let Some(entry) = self.added.get(&key) {
            return Some(entry.clone());
        }
        if self.removed.contains(&key) {
            return None;
        }
        self.base.get(txid, output_index).cloned()
    }

    fn remove(&mut self, txid: [u8; 48], output_index: u32) -> Result<UtxoEntry, ValidationError> {
        let key = UtxoKey { txid, output_index };
        if let Some(entry) = self.added.remove(&key) {
            return Ok(entry);
        }
        if self.removed.contains(&key) {
            return Err(ValidationError::MissingUtxo);
        }
        let entry = self
            .base
            .get(txid, output_index)
            .cloned()
            .ok_or(ValidationError::MissingUtxo)?;
        self.removed.insert(key);
        Ok(entry)
    }

    fn insert(&mut self, entry: UtxoEntry) -> Result<(), ValidationError> {
        let key = UtxoKey {
            txid: entry.txid,
            output_index: entry.output_index,
        };
        if self.added.contains_key(&key)
            || (!self.removed.contains(&key)
                && self.base.get(entry.txid, entry.output_index).is_some())
        {
            return Err(ValidationError::MempoolConflict);
        }
        self.added.insert(key, entry);
        Ok(())
    }
}

/// Validates a block against the expected parent, target, and live UTXO set.
pub fn validate_block_with_context(
    block: &Block,
    height: u64,
    network: Network,
    expected_previous_hash: [u8; 48],
    expected_target: [u8; 48],
    previous_blocks: &[Block],
    utxos: &UtxoSet,
) -> Result<(), ValidationError> {
    validate_block_with_context_and_active_limit(
        block,
        height,
        network,
        expected_previous_hash,
        expected_target,
        previous_blocks,
        active_limit_for_height_from_blocks(previous_blocks, height),
        utxos,
    )
}

/// Validates a block against the expected parent, target, live UTXO set, and a
/// caller-supplied active adaptive block limit.
#[expect(
    clippy::too_many_arguments,
    reason = "consensus validation entrypoints keep the contextual inputs explicit at the callsite"
)]
pub fn validate_block_with_context_and_active_limit(
    block: &Block,
    height: u64,
    network: Network,
    expected_previous_hash: [u8; 48],
    expected_target: [u8; 48],
    previous_blocks: &[Block],
    active_block_limit_vbytes: u64,
    utxos: &UtxoSet,
) -> Result<(), ValidationError> {
    validate_block_with_context_and_schedule(
        block,
        BlockValidationContext {
            height,
            network,
            expected_previous_hash,
            expected_target,
            previous_blocks,
            active_block_limit_vbytes,
            utxos,
        },
        &rules::SCHEDULED_ACTIVATIONS,
    )
}

/// Context needed to validate a candidate block against one active chain tip.
pub struct BlockValidationContext<'a> {
    pub height: u64,
    pub network: Network,
    pub expected_previous_hash: [u8; 48],
    pub expected_target: [u8; 48],
    pub previous_blocks: &'a [Block],
    pub active_block_limit_vbytes: u64,
    pub utxos: &'a UtxoSet,
}

/// Validates a block against chain context and an explicit activation schedule.
pub fn validate_block_with_context_and_schedule(
    block: &Block,
    context: BlockValidationContext<'_>,
    schedule: &[rules::ScheduledActivation],
) -> Result<(), ValidationError> {
    let BlockValidationContext {
        height,
        network,
        expected_previous_hash,
        expected_target,
        previous_blocks,
        active_block_limit_vbytes,
        utxos,
    } = context;

    validate_block_static_header_precheck_with_schedule(
        block,
        height,
        network,
        active_block_limit_vbytes,
        schedule,
    )?;
    validate_contextual_header_precheck(
        block,
        expected_previous_hash,
        expected_target,
        previous_blocks,
    )?;
    validate_block_body_commitments(block)?;
    let prepared_transactions = collect_prepared_block_transactions_with_schedule(
        block,
        height,
        network,
        active_block_limit_vbytes,
        schedule,
    )?;
    let block_witness_root = block.header.witness_root;
    let mut overlay = UtxoOverlay::new(utxos);
    // INVARIANT: No input may be spent twice within one block.
    let mut seen_inputs = BTreeSet::new();
    let mut sum_fees = 0u64;

    for (tx, prepared) in block.transactions[1..]
        .iter()
        .zip(prepared_transactions.iter())
    {
        let txid = prepared.txid;
        let fee_rate = minimum_required_fee_atoms(network, tx);
        let fee = validate_transaction_with_context_minimum_fee_prepared_and_schedule(
            tx,
            prepared,
            fee_rate,
            network,
            height,
            |txid, output_index| overlay.get(*txid, output_index),
            schedule,
        )?;

        for input in &tx.inputs {
            if !seen_inputs.insert((input.previous_txid, input.output_index)) {
                return Err(ValidationError::MempoolConflict);
            }
            overlay.remove(input.previous_txid, input.output_index)?;
        }

        for signer_group in &prepared.signer_groups {
            for input_ref in &signer_group.input_refs {
                let expected_commit =
                    derive_witness_commit_ref(&txid, &block_witness_root, input_ref.input_index);
                if input_ref.witness_commit_ref != expected_commit {
                    return Err(ValidationError::WitnessInputReferenceMismatch);
                }
            }
        }

        sum_fees = sum_fees
            .checked_add(fee)
            .ok_or(ValidationError::FeeMismatch)?;
        for (output_index, output) in tx.outputs.iter().enumerate() {
            overlay.insert(UtxoEntry::new(
                network,
                txid,
                output_index as u32,
                output.value_atoms,
                output.locking_script.clone(),
                height,
                false,
            ))?;
        }
    }

    let expected_coinbase_reward = subsidy::block_subsidy_atoms_for_network(network, height)
        .checked_add(sum_fees)
        .ok_or(ValidationError::CoinbaseRewardMismatch)?;
    validate_coinbase_transaction_with_schedule(
        &block.transactions[0],
        expected_coinbase_reward,
        height,
        schedule,
    )?;
    verify_transaction_signatures_parallel_prepared(&prepared_transactions)?;
    Ok(())
}

fn validate_contextual_header_precheck(
    block: &Block,
    expected_previous_hash: [u8; 48],
    expected_target: [u8; 48],
    previous_blocks: &[Block],
) -> Result<(), ValidationError> {
    // CONSENSUS: The parent hash check binds this block to one exact chain tip.
    if block.header.previous_block_hash != expected_previous_hash {
        return Err(ValidationError::BlockParentHashMismatch);
    }
    if !pow::next_block_timestamp_is_valid(previous_blocks, block.header.timestamp) {
        return Err(ValidationError::InvalidBlockTimestamp);
    }
    if block.header.difficulty_target_or_bits != expected_target {
        return Err(ValidationError::BlockTargetOutOfBounds);
    }
    if !pow::meets_target(&block.header.block_hash(), &expected_target) {
        return Err(ValidationError::ProofOfWorkInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_genesis_inscription_is_exact_and_not_a_general_coinbase_exception() {
        let block = atho_core::genesis::genesis_block(Network::Mainnet);
        let validate = |candidate: &Block| {
            validate_block_stateless_with_active_limit(candidate, 0, Network::Mainnet, 1_000_000)
        };
        validate(&block).expect("frozen mainnet inscription");
        validate_coinbase_transaction(&block.transactions[0], 0, 0).expect("zero emission");
        assert!(validate_coinbase_transaction(&block.transactions[0], 0, 1).is_err());
        assert!(canonical_payment_lock(&block.transactions[0].outputs[1].locking_script).is_err());
        for mode in 0..7 {
            let mut changed = block.clone();
            match mode {
                0 => changed.transactions[0].outputs[1].locking_script[4] ^= 1,
                1 => {
                    changed.transactions[0].outputs.pop();
                }
                2 => changed.transactions[0].outputs[1].value_atoms = 1,
                3 => changed.transactions[0].outputs[1].locking_script.push(b' '),
                4 => changed.transactions[0].outputs[1].locking_script[2] ^= 1,
                5 => changed.header.timestamp += 1,
                _ => changed.fees_miner_atoms = 1,
            }
            // Even updated commitments cannot replace the hard-coded anchor.
            changed.header.merkle_root = changed.merkle_root();
            changed.header.witness_root = changed.compute_witness_root();
            assert!(validate(&changed).is_err(), "mutation {mode}");
        }
        assert!(
            validate_block_stateless_with_active_limit(&block, 0, Network::Testnet, 1_000_000)
                .is_err()
        );
        let mut transplanted = block.clone();
        transplanted.header.network_id = Network::Testnet;
        assert!(matches!(
            validate_block_stateless_with_active_limit(
                &transplanted,
                0,
                Network::Testnet,
                1_000_000
            ),
            Err(ValidationError::InvalidCoinbase)
        ));
    }
    use atho_core::address::{public_key_digest, slh_locking_script, slh_public_key_commitment};
    use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
    use atho_core::consensus::rules::{
        ScheduledActivation, BLOCK_VERSION_V1, RULESET_VERSION_V1, TRANSACTION_VERSION_V1,
    };
    use atho_core::consensus::signatures::{
        slh_transaction_signing_digests_for_input_index_groups, transaction_signing_digest,
        AthoSignatureDomain,
    };
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::constants::{
        BASE_REWARD_ATOMS, DUST_RELAY_VALUE_ATOMS, EXPAND_STEP_VBYTES, HALVING_INTERVAL_BLOCKS,
        MAX_BLOCK_LIMIT_VBYTES, MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES, MAX_BLOCK_WEIGHT,
        MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK, MAX_STANDARD_INPUTS, MAX_TRANSACTION_RAW_BYTES,
        MIN_BLOCK_LIMIT_VBYTES, TAIL_REWARD_ATOMS, TAIL_START_HEIGHT, WITNESS_SCALE_FACTOR,
    };
    use atho_core::crypto::hash::sha3_384;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef};
    use atho_crypto::falcon::{
        generate_from_seed, sign, FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
    };
    use atho_crypto::slh_dsa;

    #[test]
    fn each_typed_owner_has_exactly_one_canonical_signer_group() {
        use atho_core::transaction::WitnessSignerGroup;
        for profile in [
            AuthorizationProfile::StandardFalcon512,
            AuthorizationProfile::HashSlhDsaShake128s,
        ] {
            let public_key = vec![0x43; profile.public_key_bytes()];
            let signature = vec![0x24; profile.signature_bytes()];
            let lock = profile
                .locking_script(Network::Regnet, &public_key)
                .to_vec();
            let mut tx = Transaction {
                version: TRANSACTION_VERSION_V1,
                inputs: (0..2)
                    .map(|index| TxInput {
                        previous_txid: [index; 48],
                        output_index: 0,
                        unlocking_script: lock.clone(),
                    })
                    .collect(),
                outputs: vec![TxOutput {
                    value_atoms: 10_000,
                    locking_script: lock,
                }],
                lock_time: 0,
                witness: vec![],
            };
            let refs = (0..2)
                .map(|index| WitnessInputRef {
                    input_index: index,
                    sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature, index),
                    witness_commit_ref: [0; 16],
                })
                .collect::<Vec<_>>();
            tx.witness = TxWitness {
                pubkey: public_key.clone(),
                signature: signature.clone(),
                input_refs: refs.clone(),
                additional_signers: vec![],
            }
            .canonical_bytes();
            // Structure preparation does not verify these synthetic signatures.
            assert!(prepare_transaction_validation(
                &tx,
                0,
                Network::Regnet,
                10,
                &rules::SCHEDULED_ACTIVATIONS
            )
            .is_ok());
            tx.witness = TxWitness {
                pubkey: public_key.clone(),
                signature: signature.clone(),
                input_refs: vec![refs[0].clone()],
                additional_signers: vec![WitnessSignerGroup {
                    pubkey: public_key,
                    signature,
                    input_refs: vec![refs[1].clone()],
                }],
            }
            .canonical_bytes();
            assert!(matches!(
                prepare_transaction_validation(
                    &tx,
                    0,
                    Network::Regnet,
                    10,
                    &rules::SCHEDULED_ACTIVATIONS
                ),
                Err(ValidationError::InvalidWitness)
            ));
        }
    }

    #[test]
    fn slh_slh_dsa_transaction_passes_full_contextual_validation() {
        let network = Network::Regnet;
        let keypair = slh_dsa::generate_from_seed(&[0x91; 48]).expect("SLH-DSA-SHAKE-128s keypair");
        let locking_script = slh_locking_script(&slh_public_key_commitment(
            network,
            keypair.public_key.as_bytes(),
        ))
        .to_vec();
        let utxo = UtxoEntry::new(network, [0x91; 48], 0, 20_000, locking_script, 10, false);
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: utxo.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(&[0x92; 32]).to_vec(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let digest =
            slh_transaction_signing_digests_for_input_index_groups(network, &tx, &[&[0]])[0];
        let signature = slh_dsa::sign(
            AthoSignatureDomain::TransactionHash,
            &keypair.secret_key,
            &digest,
        )
        .expect("SLH-DSA-SHAKE-128s signature");
        tx.witness = TxWitness {
            signature: signature.0.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature.0, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: Vec::new(),
        }
        .canonical_bytes();
        let fee_atoms = 5_000;

        let result =
            validate_transaction_with_context(&tx, fee_atoms, network, 20, |txid, output_index| {
                (*txid == utxo.txid && output_index == utxo.output_index).then_some(utxo.clone())
            });
        assert_eq!(result, Ok(fee_atoms));
    }

    #[test]
    fn aswb_signed_hash_block_exceeds_legacy_cap_with_cold_and_warm_verification() {
        let network = Network::Regnet;
        let genesis = atho_core::genesis::genesis_state(network).block;
        let keypair = slh_dsa::generate_from_seed(&[0xa7; 48]).unwrap();
        let lock = slh_locking_script(&slh_public_key_commitment(
            network,
            keypair.public_key.as_bytes(),
        ))
        .to_vec();
        let mut utxos = UtxoSet::new(network);
        let mut transactions = vec![Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(network, 1) + 79 * 5_000,
                locking_script: atho_core::address::falcon_locking_script(&[0xa8; 32]).to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        }];
        for index in 0..79u32 {
            let entry = UtxoEntry::new(network, [0xa7; 48], index, 20_000, lock.clone(), 0, false);
            let mut tx = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid: entry.txid,
                    output_index: index,
                    unlocking_script: lock.clone(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: 15_000,
                    locking_script: lock.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            let digest =
                slh_transaction_signing_digests_for_input_index_groups(network, &tx, &[&[0]])[0];
            let signature = slh_dsa::sign(
                AthoSignatureDomain::TransactionHash,
                &keypair.secret_key,
                &digest,
            )
            .unwrap();
            tx.witness = TxWitness {
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature.0, 0),
                    witness_commit_ref: [0; 16],
                }],
                signature: signature.0,
                pubkey: keypair.public_key.0.clone(),
                additional_signers: vec![],
            }
            .canonical_bytes();
            utxos.insert(entry).unwrap();
            transactions.push(tx);
        }
        let root = witness_root(&transactions);
        for tx in transactions.iter_mut().skip(1) {
            *tx = finalize_witness_commit_refs(tx, root);
        }
        let timestamp = genesis.header.timestamp + 35;
        let history = vec![genesis.clone()];
        let target = pow::target_for_next_block_with_timestamp(network, &history, timestamp);
        let mut header = genesis.header.clone();
        header.height = 1;
        header.previous_block_hash = genesis.header.block_hash();
        header.timestamp = timestamp;
        header.difficulty_target_or_bits = target;
        header.merkle_root = merkle_root(&transactions);
        header.witness_root = witness_root(&transactions);
        let block = solve_block(Block::new(header, transactions));
        assert_eq!(
            atho_core::consensus::signature_work::ResourceUsage::from_block(&block)
                .unwrap()
                .work,
            5_056
        );
        for mode in ["cold", "warm"] {
            let started = std::time::Instant::now();
            validate_block_with_context_and_active_limit(
                &block,
                1,
                network,
                genesis.header.block_hash(),
                target,
                &history,
                1_000_000,
                &utxos,
            )
            .unwrap();
            eprintln!(
                "ASWB 79-Hash block {mode} validation: {:?}",
                started.elapsed()
            );
        }
        assert_eq!(
            validate_block_with_context_and_active_limit(
                &block,
                1,
                network,
                genesis.header.block_hash(),
                target,
                &history,
                999_999,
                &utxos
            ),
            Err(ValidationError::BlockTooLarge)
        );
        let mut duplicate = block.clone();
        duplicate.transactions[2] = duplicate.transactions[1].clone();
        duplicate.header.merkle_root = merkle_root(&duplicate.transactions);
        duplicate.header.witness_root = witness_root(&duplicate.transactions);
        duplicate = solve_block(duplicate);
        assert_eq!(
            validate_block_with_context_and_active_limit(
                &duplicate,
                1,
                network,
                genesis.header.block_hash(),
                target,
                &history,
                1_000_000,
                &utxos,
            ),
            Err(ValidationError::DuplicateTransactionId)
        );
        // Distinct txid, identical input: reject the double spend before crypto.
        duplicate.transactions[2].outputs[0].value_atoms -= 1;
        duplicate.header.merkle_root = merkle_root(&duplicate.transactions);
        duplicate.header.witness_root = witness_root(&duplicate.transactions);
        duplicate = solve_block(duplicate);
        assert_eq!(
            validate_block_with_context_and_active_limit(
                &duplicate,
                1,
                network,
                genesis.header.block_hash(),
                target,
                &history,
                1_000_000,
                &utxos
            ),
            Err(ValidationError::MempoolConflict)
        );
        assert_eq!(
            utxos.len(),
            79,
            "validation must not mutate the UTXO input view"
        );
    }

    #[test]
    fn falcon_check_budget_accepts_exact_limit_and_rejects_one_more() {
        for v in [1_000_000u64, 1_000_001, 1_500_000, 2_000_000, 3_000_000] {
            let b = atho_core::consensus::signature_work::work_budget(v).unwrap() as usize;
            assert_eq!(checked_falcon_signature_check_total(0, b, b), Ok(b));
            assert_eq!(
                checked_falcon_signature_check_total(b, 1, b),
                Err(ValidationError::BlockFalconCheckLimit)
            );
        }
        assert_eq!(
            checked_falcon_signature_check_total(
                0,
                MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
                MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK
            ),
            Ok(MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK)
        );
        assert_eq!(
            checked_falcon_signature_check_total(
                MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK,
                1,
                MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK
            ),
            Err(ValidationError::BlockFalconCheckLimit)
        );
        assert_eq!(
            checked_falcon_signature_check_total(
                usize::MAX,
                1,
                MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK
            ),
            Err(ValidationError::BlockFalconCheckLimit)
        );
    }

    #[test]
    fn prepared_signature_checks_deduplicate_identical_work() {
        let signer_group = PreparedSignerGroup {
            signature: vec![0x11; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![0x22; FALCON_512_PUBLIC_KEY_BYTES],
            profile: AuthorizationProfile::StandardFalcon512,
            locking_script: atho_core::address::falcon_locking_script(
                &[0x23; ADDRESS_DIGEST_BYTES],
            )
            .to_vec(),
            input_refs: Vec::new(),
            signing_digest: [0x33; 48],
        };
        let prepared = PreparedTransactionValidation {
            txid: [0x44; 48],
            signer_groups: vec![signer_group.clone(), signer_group],
            signer_group_by_input: Vec::new(),
        };

        let prepared_transactions = [prepared];
        let checks =
            collect_unique_signature_checks(&prepared_transactions).expect("collect checks");

        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].signature.len(), FALCON_512_SIGNATURE_BYTES);
        assert_eq!(checks[0].pubkey.len(), FALCON_512_PUBLIC_KEY_BYTES);
        assert_eq!(checks[0].signing_digest, &[0x33u8; 48]);
    }

    #[test]
    fn single_transaction_parallel_verification_is_bounded_and_rejects_invalid_checks() {
        assert!((1..=MAX_VALIDATION_THREADS).contains(&validation_thread_count()));
        if let Some(pool) = validation_thread_pool() {
            assert!((1..=MAX_VALIDATION_THREADS).contains(&pool.current_num_threads()));
        }
        for profile in [
            AuthorizationProfile::StandardFalcon512,
            AuthorizationProfile::HashSlhDsaShake128s,
        ] {
            let groups = (0..8)
                .map(|index| PreparedSignerGroup {
                    profile,
                    signature: vec![0; profile.signature_bytes()],
                    pubkey: vec![0; profile.public_key_bytes()],
                    locking_script: vec![],
                    input_refs: vec![],
                    signing_digest: [index; 48],
                })
                .collect();
            let prepared = PreparedTransactionValidation {
                txid: [0; 48],
                signer_groups: groups,
                signer_group_by_input: vec![],
            };
            let checks = collect_unique_signature_checks(std::slice::from_ref(&prepared)).unwrap();
            assert_eq!(checks.len(), 8);
            assert_eq!(
                verify_transaction_signature_prepared(&prepared),
                verify_signature_checks_serial(&checks)
            );
            assert!(verify_transaction_signature_prepared(&prepared).is_err());
            if let Some(pool) = validation_thread_pool() {
                assert!(pool
                    .install(|| verify_transaction_signature_prepared(&prepared))
                    .is_err());
            }
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    let prepared = &prepared;
                    scope.spawn(move || {
                        assert!(verify_transaction_signature_prepared(prepared).is_err())
                    });
                }
            });
        }
    }

    #[test]
    fn signature_cache_keys_bind_profile_and_field_boundaries() {
        let digest = [0x35; 48];
        let lattice = AuthorizationProfile::StandardFalcon512;
        let hash = AuthorizationProfile::HashSlhDsaShake128s;
        let key = signature_check_cache_key_parts(lattice, b"key", &digest, b"5signature");
        assert_ne!(
            key,
            signature_check_cache_key_parts(hash, b"key", &digest, b"5signature")
        );
        // These tuples had identical concatenations before length framing.
        let mut shifted_key = b"key".to_vec();
        shifted_key.push(0x35);
        assert_ne!(
            key,
            signature_check_cache_key_parts(lattice, &shifted_key, &digest, b"signature")
        );
        let mut changed_digest = digest;
        changed_digest[47] ^= 1;
        assert_ne!(
            key,
            signature_check_cache_key_parts(lattice, b"key", &changed_digest, b"5signature")
        );
    }

    #[test]
    fn warm_signature_cache_cannot_authorize_another_profile() {
        let key = generate_from_seed(b"cache-profile-isolation-regression").unwrap();
        let digest = [0x36; 48];
        let signature = sign(AthoSignatureDomain::Transaction, &key.secret_key, &digest).unwrap();
        let check = PreparedSignatureCheck {
            profile: AuthorizationProfile::StandardFalcon512,
            pubkey: &key.public_key.0,
            signature: &signature.0,
            signing_digest: &digest,
        };
        assert_eq!(verify_signature_check(check), Ok(()));
        assert_eq!(verify_signature_check(check), Ok(()));
        assert_eq!(
            verify_signature_check(PreparedSignatureCheck {
                profile: AuthorizationProfile::HashSlhDsaShake128s,
                ..check
            }),
            Err(ValidationError::InvalidWitness)
        );
        assert_eq!(verify_signature_check(check), Ok(()));
    }

    #[test]
    fn successful_signature_cache_evicts_oldest_entries_at_capacity() {
        let mut cache = SuccessfulSignatureCache::new(2);
        let first = [1u8; 32];
        let second = [2u8; 32];
        let third = [3u8; 32];

        cache.insert(first);
        cache.insert(second);
        cache.insert(second);
        cache.insert(third);

        assert!(!cache.contains(&first));
        assert!(cache.contains(&second));
        assert!(cache.contains(&third));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.insertion_order.len(), 2);
    }

    #[test]
    fn finalizing_block_witness_refs_preserves_all_size_metrics() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [0x11; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x22; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x33; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: TxWitness {
                signature: vec![0x44; FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![0x55; FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [0x66; 2],
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        };
        let finalized = finalize_witness_commit_refs(&tx, [0x77; 48]);

        assert_eq!(finalized.txid(), tx.txid());
        assert_ne!(finalized.witness, tx.witness);
        assert_eq!(finalized.base_size_bytes(), tx.base_size_bytes());
        assert_eq!(finalized.full_size_bytes(), tx.full_size_bytes());
        assert_eq!(finalized.weight_bytes(), tx.weight_bytes());
        assert_eq!(finalized.vsize_bytes(), tx.vsize_bytes());
    }

    fn solve_block(mut block: Block) -> Block {
        let prefix = block.header.canonical_bytes_without_nonce();
        let target = block.header.difficulty_target_or_bits;
        for nonce in 0u64..=u32::MAX as u64 {
            let mut bytes = Vec::with_capacity(prefix.len() + 8);
            bytes.extend_from_slice(&prefix);
            bytes.extend_from_slice(&nonce.to_le_bytes());
            if pow::meets_target(&sha3_384(&bytes), &target) {
                block.header.nonce = nonce;
                return block;
            }
        }
        panic!("failed to solve test block");
    }

    fn block_with_target_raw_size(height: u64, target_size: usize) -> Block {
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(height),
                locking_script: Vec::new(),
            }],
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witness: vec![],
        };
        let mut block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height.max(1),
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            vec![coinbase],
        );
        let padding = target_size
            .checked_sub(block.full_size_bytes())
            .expect("target block size exceeds fixed block overhead");
        block.transactions[0].outputs[0]
            .locking_script
            .resize(padding, 0x33);
        assert_eq!(block.full_size_bytes(), target_size);
        block
    }

    fn block_with_target_vsize(height: u64, target_vsize: usize) -> Block {
        let mut block = block_with_target_raw_size(height, 1_000);
        let additional_base_bytes = target_vsize
            .checked_sub(block.vsize_bytes())
            .expect("target vsize exceeds fixed block overhead");
        let locking_script = &mut block.transactions[0].outputs[0].locking_script;
        locking_script.resize(locking_script.len() + additional_base_bytes, 0x34);
        assert_eq!(block.vsize_bytes(), target_vsize);
        block
    }

    fn regnet_part2_spend(
        output_count: usize,
        output_value_atoms: u64,
    ) -> (UtxoEntry, Transaction, u64) {
        let keypair = generate_from_seed(b"atho-validation-regnet-v1").expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x44; 48],
            0,
            100_000,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: (0..output_count)
                .map(|_| TxOutput {
                    value_atoms: output_value_atoms,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[7; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                })
                .collect(),
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Regnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        (utxo, tx, fee_atoms)
    }

    fn sign_single_input_transaction(
        network: Network,
        utxo: &UtxoEntry,
        output_locking_script: Vec<u8>,
        output_value_atoms: u64,
        seed: &[u8],
    ) -> (Transaction, u64) {
        // Callers supply a recipient digest; on-chain outputs are typed locks.
        let output_locking_script =
            if let Ok(digest) = <[u8; 32]>::try_from(output_locking_script.as_slice()) {
                atho_core::address::falcon_locking_script(&digest).to_vec()
            } else {
                output_locking_script
            };
        let keypair = generate_from_seed(seed).expect("keypair");
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: utxo.locking_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: output_value_atoms,
                locking_script: output_locking_script,
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(network, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        (tx, fee_atoms)
    }

    #[test]
    fn header_witness_root_must_match_body_commitment() {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let mut block = Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );
        block.header.witness_root[0] ^= 0xff;

        assert_eq!(
            validate_block_without_pow(&block, 1, Network::Mainnet),
            Err(ValidationError::BlockWitnessRootMismatch)
        );
    }

    #[test]
    fn future_block_version_is_rejected_before_activation() {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1.saturating_add(1),
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_without_pow(&block, 1, Network::Mainnet),
            Err(ValidationError::InvalidBlockVersion)
        );
    }

    #[test]
    fn multiple_coinbase_transactions_are_rejected_explicitly() {
        let first_coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let second_coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 1,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![first_coinbase, second_coinbase];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_without_pow(&block, 1, Network::Mainnet),
            Err(ValidationError::MultipleCoinbaseTransactions)
        );
    }

    #[test]
    fn coinbase_must_commit_to_its_exact_block_height() {
        let height = 10;
        let mut coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, height),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x60; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: height as u32,
            witness: vec![],
        };
        let canonical_txid = coinbase.txid();

        assert_eq!(
            validate_coinbase_transaction(
                &coinbase,
                subsidy::block_subsidy_atoms_for_network(Network::Regnet, height),
                height,
            ),
            Ok(())
        );

        coinbase.lock_time = (height - 1) as u32;
        assert_ne!(coinbase.txid(), canonical_txid);
        assert_eq!(
            validate_coinbase_transaction(
                &coinbase,
                subsidy::block_subsidy_atoms_for_network(Network::Regnet, height),
                height,
            ),
            Err(ValidationError::InvalidCoinbase)
        );

        let first_unrepresentable_height = u64::from(u32::MAX) + 1;
        coinbase.lock_time = u32::MAX;
        coinbase.outputs[0].value_atoms =
            subsidy::block_subsidy_atoms_for_network(Network::Regnet, first_unrepresentable_height);
        assert_eq!(
            validate_coinbase_transaction(
                &coinbase,
                coinbase.outputs[0].value_atoms,
                first_unrepresentable_height,
            ),
            Err(ValidationError::InvalidCoinbase)
        );
    }

    #[test]
    fn duplicate_transaction_ids_are_rejected_before_block_acceptance() {
        let keypair = generate_from_seed(b"atho-validation-duplicate-txid").expect("keypair");
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x61; 48],
            0,
            20_000,
            atho_core::address::falcon_locking_script(&public_key_digest(
                Network::Regnet,
                &keypair.public_key.0,
            ))
            .to_vec(),
            1,
            false,
        );
        let (spend_tx, _) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x62; ADDRESS_DIGEST_BYTES],
            18_000,
            b"atho-validation-duplicate-txid",
        );
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 10),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x63; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 10,
            witness: vec![],
        };
        let transactions = vec![coinbase, spend_tx.clone(), spend_tx];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height: 10,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 10,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_without_pow(&block, 10, Network::Regnet),
            Err(ValidationError::DuplicateTransactionId)
        );
    }

    #[test]
    fn duplicate_last_merkle_alias_is_rejected_with_matching_header_roots() {
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 10),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x70; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 10,
            witness: vec![],
        };
        let transaction = |salt| Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [salt; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[salt; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[salt.wrapping_add(1); ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![salt],
        };
        let clean_transactions = vec![coinbase, transaction(0x71), transaction(0x72)];
        let header = BlockHeader {
            version: BLOCK_VERSION_V1,
            network_id: Network::Regnet,
            height: 10,
            previous_block_hash: [0; 48],
            merkle_root: merkle_root(&clean_transactions),
            witness_root: witness_root(&clean_transactions),
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: 10,
            difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
            nonce: 0,
        };
        let clean = Block::new(header.clone(), clean_transactions.clone());
        let mut aliased_transactions = clean_transactions;
        aliased_transactions.push(aliased_transactions[2].clone());
        let aliased = Block::new(header, aliased_transactions);

        assert_eq!(clean.header.block_hash(), aliased.header.block_hash());
        assert_eq!(clean.merkle_root(), aliased.merkle_root());
        assert_eq!(clean.compute_witness_root(), aliased.compute_witness_root());
        assert_eq!(
            validate_block_without_pow(&aliased, 10, Network::Regnet),
            Err(ValidationError::DuplicateTransactionId)
        );
    }

    #[test]
    fn distinct_transactions_cannot_spend_the_same_input_in_one_block() {
        let keypair =
            generate_from_seed(b"atho-validation-duplicate-block-input").expect("keypair");
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x64; 48],
            0,
            20_000,
            atho_core::address::falcon_locking_script(&public_key_digest(
                Network::Regnet,
                &keypair.public_key.0,
            ))
            .to_vec(),
            1,
            false,
        );
        let (first_spend, _) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x65; ADDRESS_DIGEST_BYTES],
            18_000,
            b"atho-validation-duplicate-block-input",
        );
        let (second_spend, _) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x66; ADDRESS_DIGEST_BYTES],
            17_000,
            b"atho-validation-duplicate-block-input",
        );
        assert_ne!(first_spend.txid(), second_spend.txid());
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 10),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x67; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 10,
            witness: vec![],
        };
        let transactions = vec![coinbase, first_spend, second_spend];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height: 10,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 10,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_without_pow(&block, 10, Network::Regnet),
            Err(ValidationError::MempoolConflict)
        );
    }

    #[test]
    fn contextual_validation_rejects_unexpected_target() {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let initial_target = pow::initial_target_for_network(Network::Mainnet);
        let block = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: initial_target,
                nonce: 0,
            },
            transactions,
        ));
        let mut wrong_target = initial_target;
        wrong_target[0] ^= 0xff;

        assert_eq!(
            validate_block_with_context(
                &block,
                1,
                Network::Mainnet,
                [0; 48],
                wrong_target,
                &[],
                &UtxoSet::new(Network::Mainnet),
            ),
            Err(ValidationError::BlockTargetOutOfBounds)
        );
    }

    #[test]
    fn testnet_rejects_minimum_difficulty_after_a_long_stall() {
        let previous_blocks = (1..=pow::POW_PROFILE.averaging_window_blocks)
            .map(|height| Block {
                header: BlockHeader {
                    version: BLOCK_VERSION_V1,
                    network_id: Network::Testnet,
                    height,
                    previous_block_hash: [0; 48],
                    merkle_root: [0; 48],
                    witness_root: [0; 48],
                    founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                    founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                    timestamp: 1_000
                        + (height - 1).saturating_mul(pow::POW_PROFILE.target_block_time_seconds),
                    difficulty_target_or_bits: pow::DIFFICULTY_PROFILE.max_difficulty_target,
                    nonce: height,
                },
                ..Block::default()
            })
            .collect::<Vec<_>>();
        let parent = previous_blocks.last().expect("testnet history");
        let candidate_timestamp = parent.header.timestamp.saturating_add(601);
        let expected_target = pow::target_for_next_block_with_timestamp(
            Network::Testnet,
            &previous_blocks,
            candidate_timestamp,
        );
        assert_eq!(
            expected_target,
            pow::DIFFICULTY_PROFILE.max_difficulty_target
        );

        let candidate = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Testnet,
                height: parent.header.height + 1,
                previous_block_hash: parent.header.block_hash(),
                merkle_root: [0; 48],
                witness_root: [0; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: candidate_timestamp,
                difficulty_target_or_bits: pow::DIFFICULTY_PROFILE.min_difficulty_target,
                nonce: 0,
            },
            ..Block::default()
        };

        assert_eq!(
            validate_contextual_header_precheck(
                &candidate,
                parent.header.block_hash(),
                expected_target,
                &previous_blocks,
            ),
            Err(ValidationError::BlockTargetOutOfBounds)
        );
    }

    #[test]
    fn contextual_validation_rejects_wrong_parent_before_body_commitments() {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let target = pow::initial_target_for_network(Network::Mainnet);
        let block = solve_block(Block::new(
            BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [9; 48],
                merkle_root: [1; 48],
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));

        assert_eq!(
            validate_block_with_context(
                &block,
                1,
                Network::Mainnet,
                [0; 48],
                target,
                &[],
                &UtxoSet::new(Network::Mainnet),
            ),
            Err(ValidationError::BlockParentHashMismatch)
        );
    }

    #[test]
    fn scheduled_future_activation_changes_block_and_transaction_acceptance() {
        let next_ruleset_version = RULESET_VERSION_V1.saturating_add(1);
        let next_block_version = BLOCK_VERSION_V1.saturating_add(1);
        let next_transaction_version = TRANSACTION_VERSION_V1.saturating_add(1);
        let schedule = [
            ScheduledActivation {
                name: "atho-ruleset-v1",
                ruleset_version: RULESET_VERSION_V1,
                block_version: BLOCK_VERSION_V1,
                transaction_version: TRANSACTION_VERSION_V1,
                activation_height: Some(0),
            },
            ScheduledActivation {
                name: "test-future-ruleset",
                ruleset_version: next_ruleset_version,
                block_version: next_block_version,
                transaction_version: next_transaction_version,
                activation_height: Some(12),
            },
        ];

        let coinbase_v1 = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(11),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 11,
            witness: vec![],
        };
        let pre_activation_block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 11,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(std::slice::from_ref(&coinbase_v1)),
                witness_root: witness_root(std::slice::from_ref(&coinbase_v1)),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            vec![coinbase_v1.clone()],
        );
        assert_eq!(
            validate_block_impl_with_schedule(
                &pre_activation_block,
                11,
                Network::Mainnet,
                true,
                &schedule
            ),
            Ok(())
        );

        let coinbase_next = Transaction {
            version: next_transaction_version,
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(12),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 12,
            ..coinbase_v1.clone()
        };
        let activation_block = Block::new(
            BlockHeader {
                version: next_block_version,
                network_id: Network::Mainnet,
                height: 12,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(std::slice::from_ref(&coinbase_next)),
                witness_root: witness_root(std::slice::from_ref(&coinbase_next)),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            vec![coinbase_next.clone()],
        );
        assert_eq!(
            validate_block_impl_with_schedule(
                &activation_block,
                12,
                Network::Mainnet,
                true,
                &schedule
            ),
            Ok(())
        );

        let stale_v1_block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                ..activation_block.header.clone()
            },
            vec![coinbase_v1],
        );
        assert_eq!(
            validate_block_impl_with_schedule(
                &stale_v1_block,
                12,
                Network::Mainnet,
                true,
                &schedule
            ),
            Err(ValidationError::InvalidBlockVersion)
        );
    }

    #[test]
    fn oversized_transaction_raw_bytes_are_rejected() {
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 1,
                locking_script: vec![0; MAX_TRANSACTION_RAW_BYTES + 1],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let txid = tx.txid();
        let signature = vec![1u8; FALCON_512_SIGNATURE_BYTES];
        let witness = TxWitness {
            signature: signature.clone(),
            pubkey: vec![2u8; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&txid, &signature, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        };
        tx.witness = witness.canonical_bytes();

        assert_eq!(
            validate_transaction_structure_for_height_with_schedule(
                &tx,
                1,
                Network::Mainnet,
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::TransactionTooLarge)
        );
    }

    #[test]
    fn standard_policy_rejects_sub_dust_outputs() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [7; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS - 1,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };

        assert!(transaction_contains_dust_outputs(&tx));
        assert_eq!(
            validate_transaction_standard_policy(&tx, Network::Regnet),
            Err(ValidationError::DustOutput)
        );
    }

    #[test]
    fn standard_policy_rejects_input_fan_in_that_would_stall_relay() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: (0..MAX_STANDARD_INPUTS + 1)
                .map(|index| TxInput {
                    previous_txid: [index as u8; 48],
                    output_index: index as u32,
                    unlocking_script: atho_core::address::falcon_locking_script(
                        &[1; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                })
                .collect(),
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: atho_core::address::falcon_locking_script(
                    &[2; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };

        assert_eq!(
            validate_transaction_standard_policy(&tx, Network::Regnet),
            Err(ValidationError::TransactionTooLarge)
        );
    }

    #[test]
    fn regnet_v1_rejects_too_many_outputs() {
        let (_utxo, tx, fee_atoms) = regnet_part2_spend(65, 1_000);
        assert_eq!(
            validate_transaction(&tx, fee_atoms, Network::Regnet),
            Err(ValidationError::TooManyOutputs)
        );
    }

    #[test]
    fn regnet_v1_allows_exactly_sixty_four_outputs() {
        let keypair = generate_from_seed(b"atho-validation-regnet-v1-64").expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x45; 48],
            0,
            1_000_000,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: (0..64)
                .map(|_| TxOutput {
                    value_atoms: 1_000,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[7; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                })
                .collect(),
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Regnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };
        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Regnet, 20, lookup),
            Ok(fee_atoms)
        );
    }

    #[test]
    fn regnet_v1_allows_output_exactly_at_dust_floor() {
        let (utxo, tx, fee_atoms) = regnet_part2_spend(2, DUST_RELAY_VALUE_ATOMS);
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };
        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Regnet, 20, lookup),
            Ok(fee_atoms)
        );
    }

    #[test]
    fn cross_network_signature_replay_is_rejected() {
        let keypair = generate_from_seed(b"atho-validation-cross-network").expect("keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Mainnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Mainnet,
            [0x61; 48],
            0,
            20_000,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[7; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Testnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Mainnet, 20, lookup),
            Err(ValidationError::InvalidWitness)
        );
    }

    #[test]
    fn mainnet_signed_transaction_is_rejected_on_testnet() {
        let keypair =
            generate_from_seed(b"atho-validation-cross-network-symmetric").expect("keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Testnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Testnet,
            [0x62; 48],
            0,
            20_000,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[9; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Mainnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Testnet, 20, lookup),
            Err(ValidationError::InvalidWitness)
        );
    }

    #[test]
    fn mutated_signature_encoding_is_rejected_during_context_validation() {
        let keypair =
            generate_from_seed(b"atho-validation-mutated-signature-encoding").expect("keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Mainnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Mainnet,
            [0x63; 48],
            0,
            20_000,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x0b; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Mainnet, &tx),
        )
        .expect("signature");
        let mut signature_bytes = signature.0.clone();
        signature_bytes[0] = 0;
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = utxo
            .value_atoms
            .checked_sub(
                tx.checked_output_value_atoms()
                    .expect("test transaction output total"),
            )
            .expect("test fee atoms");
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Mainnet, 20, lookup),
            Err(ValidationError::InvalidWitness)
        );
    }

    #[test]
    fn output_total_overflow_is_rejected_during_context_validation() {
        let keypair = generate_from_seed(b"atho-validation-output-overflow").expect("keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Mainnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Mainnet,
            [0x51; 48],
            0,
            u64::MAX,
            locking_script.clone(),
            10,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: locking_script,
            }],
            outputs: vec![
                TxOutput {
                    value_atoms: u64::MAX,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[7; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                },
                TxOutput {
                    value_atoms: DUST_RELAY_VALUE_ATOMS,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[8; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                },
            ],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &transaction_signing_digest(Network::Mainnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee_atoms = minimum_required_fee_atoms(Network::Mainnet, &tx);
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Mainnet, 20, lookup),
            Err(ValidationError::FeeMismatch)
        );
    }

    #[test]
    fn wrong_public_key_for_standard_output_is_rejected() {
        let funding = generate_from_seed(b"atho-validation-funding").expect("funding keypair");
        let wrong = generate_from_seed(b"atho-validation-wrong").expect("wrong keypair");
        let lock_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Mainnet,
            &funding.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Mainnet,
            [9; 48],
            0,
            20_000,
            lock_script.clone(),
            1,
            false,
        );
        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: utxo.txid,
                output_index: utxo.output_index,
                unlocking_script: lock_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[7; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &wrong.secret_key,
            &transaction_signing_digest(Network::Regnet, &tx),
        )
        .expect("signature");
        let sig_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: sig_bytes.clone(),
            pubkey: wrong.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &sig_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();

        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(
                &tx,
                utxo.value_atoms
                    .checked_sub(tx.checked_output_value_atoms().expect("output total"))
                    .expect("fee atoms"),
                Network::Mainnet,
                1,
                lookup,
            ),
            Err(ValidationError::InputOwnershipMismatch)
        );
    }

    #[test]
    fn noncanonical_output_lock_is_rejected_before_witness_verification() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [0x11; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x22; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: vec![0x33],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &tx);

        assert_eq!(
            validate_transaction_structure_for_height_with_schedule(
                &tx,
                fee_atoms,
                Network::Regnet,
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::LegacyLockFormatRejected)
        );
    }

    #[test]
    fn malformed_falcon_lengths_are_rejected_before_crypto_verification() {
        let base = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [0x19; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x29; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x39; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };

        for (signature_len, public_key_len) in [
            (FALCON_512_SIGNATURE_BYTES - 1, FALCON_512_PUBLIC_KEY_BYTES),
            (FALCON_512_SIGNATURE_BYTES + 1, FALCON_512_PUBLIC_KEY_BYTES),
            (FALCON_512_SIGNATURE_BYTES, FALCON_512_PUBLIC_KEY_BYTES - 1),
            (FALCON_512_SIGNATURE_BYTES, FALCON_512_PUBLIC_KEY_BYTES + 1),
        ] {
            let mut tx = base.clone();
            let signature = vec![0x41; signature_len];
            tx.witness = TxWitness {
                signature: signature.clone(),
                pubkey: vec![0x42; public_key_len],
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature, 0),
                    witness_commit_ref: [0; 16],
                }],
                additional_signers: Vec::new(),
            }
            .canonical_bytes();
            let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &tx);

            assert_eq!(
                validate_transaction_structure_for_height_with_schedule(
                    &tx,
                    fee_atoms,
                    Network::Regnet,
                    1,
                    &rules::SCHEDULED_ACTIVATIONS,
                ),
                Err(ValidationError::InvalidWitness)
            );
        }
    }

    #[test]
    fn empty_output_lock_is_rejected_before_witness_verification() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: [0x12; 48],
                output_index: 0,
                unlocking_script: atho_core::address::falcon_locking_script(
                    &[0x44; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: vec![],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &tx);

        assert_eq!(
            validate_transaction_structure_for_height_with_schedule(
                &tx,
                fee_atoms,
                Network::Regnet,
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::LegacyLockFormatRejected)
        );
    }

    #[test]
    fn spending_legacy_locking_script_utxo_is_rejected() {
        let utxo = UtxoEntry::new(Network::Regnet, [0x51; 48], 0, 20_000, vec![0x77], 1, false);
        let (tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            15_000,
            b"atho-validation-legacy-utxo",
        );
        let lookup = |txid: &[u8; 48], output_index: u32| {
            if *txid == utxo.txid && output_index == utxo.output_index {
                Some(utxo.clone())
            } else {
                None
            }
        };

        assert_eq!(
            validate_transaction_with_context(&tx, fee_atoms, Network::Regnet, 10, lookup),
            Err(ValidationError::LegacyLockFormatRejected)
        );
    }

    #[test]
    fn coinbase_with_legacy_lock_is_rejected() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1),
                locking_script: vec![0x66],
            }],
            lock_time: 1,
            witness: vec![],
        };

        assert_eq!(
            validate_coinbase_transaction_with_schedule(
                &tx,
                subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1),
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::LegacyLockFormatRejected)
        );
    }

    #[test]
    fn coinbase_exact_subsidy_schedule_passes_at_bootstrap_and_tail_heights() {
        for height in [
            0,
            1,
            100,
            1_000,
            100_000,
            HALVING_INTERVAL_BLOCKS,
            HALVING_INTERVAL_BLOCKS.saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(2),
            HALVING_INTERVAL_BLOCKS.saturating_mul(2).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(3),
            HALVING_INTERVAL_BLOCKS.saturating_mul(3).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(4),
            HALVING_INTERVAL_BLOCKS.saturating_mul(4).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(5),
            HALVING_INTERVAL_BLOCKS.saturating_mul(5).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(6),
            HALVING_INTERVAL_BLOCKS.saturating_mul(6).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(7),
            HALVING_INTERVAL_BLOCKS.saturating_mul(7).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(8),
            TAIL_START_HEIGHT,
            TAIL_START_HEIGHT.saturating_add(1),
            u64::from(u32::MAX),
        ] {
            let expected_reward = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
            let tx = Transaction {
                version: TRANSACTION_VERSION_V1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: expected_reward,
                    locking_script: atho_core::address::falcon_locking_script(
                        &[0x66; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                }],
                lock_time: u32::try_from(height).expect("valid coinbase height"),
                witness: vec![],
            };

            assert_eq!(
                validate_coinbase_transaction_with_schedule(
                    &tx,
                    expected_reward,
                    height,
                    &rules::SCHEDULED_ACTIVATIONS,
                ),
                Ok(()),
                "height {height}"
            );
        }
    }

    #[test]
    fn coinbase_overpayment_is_rejected_across_subsidy_schedule() {
        for height in [
            0,
            1,
            100,
            1_000,
            100_000,
            HALVING_INTERVAL_BLOCKS,
            HALVING_INTERVAL_BLOCKS.saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(2),
            HALVING_INTERVAL_BLOCKS.saturating_mul(2).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(3),
            HALVING_INTERVAL_BLOCKS.saturating_mul(3).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(4),
            HALVING_INTERVAL_BLOCKS.saturating_mul(4).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(5),
            HALVING_INTERVAL_BLOCKS.saturating_mul(5).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(6),
            HALVING_INTERVAL_BLOCKS.saturating_mul(6).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(7),
            HALVING_INTERVAL_BLOCKS.saturating_mul(7).saturating_add(1),
            HALVING_INTERVAL_BLOCKS.saturating_mul(8),
            TAIL_START_HEIGHT,
            TAIL_START_HEIGHT.saturating_add(1),
            u64::from(u32::MAX),
        ] {
            let expected_reward = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
            let tx = Transaction {
                version: TRANSACTION_VERSION_V1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: expected_reward.saturating_add(1),
                    locking_script: atho_core::address::falcon_locking_script(
                        &[0x66; ADDRESS_DIGEST_BYTES],
                    )
                    .to_vec(),
                }],
                lock_time: u32::try_from(height).expect("valid coinbase height"),
                witness: vec![],
            };

            assert_eq!(
                validate_coinbase_transaction_with_schedule(
                    &tx,
                    expected_reward,
                    height,
                    &rules::SCHEDULED_ACTIVATIONS,
                ),
                Err(ValidationError::CoinbaseRewardMismatch),
                "height {height}"
            );
        }
    }

    #[test]
    fn structure_validation_is_fee_agnostic_but_reports_consensus_floor() {
        let seed = b"atho-validation-zero-tip";
        let keypair = generate_from_seed(seed).expect("fee floor keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x31; 48],
            0,
            100_000,
            locking_script,
            1,
            false,
        );
        let (tx, _actual_fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x33; ADDRESS_DIGEST_BYTES],
            95_000,
            seed,
        );
        let minimum_fee_atoms = minimum_required_fee_atoms(Network::Regnet, &tx);

        assert_eq!(minimum_fee_atoms, 600u64.max(tx.full_size_bytes() as u64));
        assert_eq!(
            validate_transaction_structure_for_height_with_schedule(
                &tx,
                0,
                Network::Regnet,
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Ok(())
        );
        assert_eq!(
            validate_transaction_structure_for_height_with_schedule(
                &tx,
                minimum_fee_atoms.saturating_add(1),
                Network::Regnet,
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Ok(())
        );
    }

    #[test]
    fn caller_minimum_cannot_disable_consensus_fee_floor() {
        let (utxo, tx, _) = regnet_part2_spend(1, 100_000);
        assert!(minimum_required_fee_atoms(Network::Regnet, &tx) > 0);
        assert_eq!(
            validate_transaction_with_context_minimum_fee(
                &tx,
                0,
                Network::Regnet,
                20,
                |txid, index| (*txid == utxo.txid && index == utxo.output_index)
                    .then_some(utxo.clone()),
            ),
            Err(ValidationError::FeeBelowMinimum)
        );
    }

    #[test]
    fn launch_adversarial_value_fee_and_maturity_matrix_both_profiles() {
        type SignDigest = Box<dyn Fn(&[u8; 48]) -> Vec<u8>>;
        let network = Network::Regnet;
        for hash in [false, true] {
            let (pubkey, sign_digest): (Vec<u8>, SignDigest) = if hash {
                let key = slh_dsa::generate_from_seed(&[0xb1; 48]).unwrap();
                (
                    key.public_key.0.clone(),
                    Box::new(move |digest| {
                        slh_dsa::sign(
                            AthoSignatureDomain::TransactionHash,
                            &key.secret_key,
                            digest,
                        )
                        .unwrap()
                        .0
                    }),
                )
            } else {
                let key = generate_from_seed(b"launch-adversarial-value-matrix").unwrap();
                (
                    key.public_key.0.clone(),
                    Box::new(move |digest| {
                        sign(AthoSignatureDomain::Transaction, &key.secret_key, digest)
                            .unwrap()
                            .0
                    }),
                )
            };
            let profile = if hash {
                AuthorizationProfile::HashSlhDsaShake128s
            } else {
                AuthorizationProfile::StandardFalcon512
            };
            let lock = profile.locking_script(network, &pubkey).to_vec();
            let entries = [0u8, 1].map(|index| {
                UtxoEntry::new(
                    network,
                    [0xb2 + index; 48],
                    0,
                    100_000,
                    lock.clone(),
                    10,
                    false,
                )
            });
            let mut tx = Transaction {
                version: 1,
                inputs: entries
                    .iter()
                    .map(|entry| TxInput {
                        previous_txid: entry.txid,
                        output_index: 0,
                        unlocking_script: lock.clone(),
                    })
                    .collect(),
                outputs: vec![TxOutput {
                    value_atoms: 150_000,
                    locking_script: lock.clone(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            let digest = if hash {
                slh_transaction_signing_digests_for_input_index_groups(network, &tx, &[&[0, 1]])[0]
            } else {
                transaction_signing_digest_for_input_indexes(network, &tx, &[0, 1])
            };
            let signature = sign_digest(&digest);
            tx.witness = TxWitness {
                pubkey,
                signature: signature.clone(),
                input_refs: (0..2)
                    .map(|input_index| WitnessInputRef {
                        input_index,
                        sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature, input_index),
                        witness_commit_ref: [0; 16],
                    })
                    .collect(),
                additional_signers: vec![],
            }
            .canonical_bytes();
            let check = |view: &[UtxoEntry], height, claimed| {
                validate_transaction_with_context(&tx, claimed, network, height, |txid, index| {
                    view.iter()
                        .find(|entry| entry.txid == *txid && entry.output_index == index)
                        .cloned()
                })
            };
            assert_eq!(check(&entries, 20, 50_000), Ok(50_000));
            // Reuse the same real signatures: every authenticated transaction
            // field and witness byte must remain bound to the original spend.
            let validate_mutant = |mutant: &Transaction| {
                validate_transaction_with_context(mutant, 50_000, network, 20, |txid, index| {
                    entries
                        .iter()
                        .find(|entry| entry.txid == *txid && entry.output_index == index)
                        .cloned()
                })
            };
            let mut mutations = Vec::new();
            // Coverage and order remain mandatory even after verification of
            // the original signature has warmed the global success cache.
            for refs in [vec![0], vec![0, 0], vec![1, 0], vec![0, u32::MAX]] {
                let mut changed = tx.clone();
                let mut witness = tx.witness_payload().unwrap();
                witness.input_refs = refs
                    .into_iter()
                    .map(|input_index| WitnessInputRef {
                        input_index,
                        sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature, input_index),
                        witness_commit_ref: [0; 16],
                    })
                    .collect();
                changed.witness = witness.canonical_bytes();
                mutations.push(changed);
            }
            let mut changed = tx.clone();
            changed.outputs[0].value_atoms += 1;
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.outputs[0].locking_script =
                profile.locking_script(network, &[0x71; 32]).to_vec();
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.lock_time = 1;
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.version = u16::MAX;
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.inputs.swap(0, 1);
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.inputs[0].output_index = 1;
            mutations.push(changed);
            let mut changed = tx.clone();
            changed.witness.clear();
            mutations.push(changed);
            for index in [0, tx.witness.len() / 2, tx.witness.len() - 1] {
                let mut changed = tx.clone();
                changed.witness[index] ^= 0x80;
                mutations.push(changed);
            }
            for (index, mutant) in mutations.iter().enumerate() {
                assert!(
                    validate_mutant(mutant).is_err(),
                    "hash={hash}, mutation={index}"
                );
            }
            assert_eq!(validate_mutant(&tx), Ok(50_000));
            assert_eq!(
                check(&entries, 20, 49_999),
                Err(ValidationError::FeeMismatch)
            );
            assert_eq!(
                check(&entries[..1], 20, 50_000),
                Err(ValidationError::MissingUtxo)
            );
            let mut view = entries.clone();
            let other_profile = if hash {
                AuthorizationProfile::StandardFalcon512
            } else {
                AuthorizationProfile::HashSlhDsaShake128s
            };
            // Identical commitment bytes with a different type tag are not
            // interchangeable ownership locks, even with a cached signature.
            view[1].locking_script[0] = other_profile.id();
            assert_eq!(
                check(&view, 20, 50_000),
                Err(ValidationError::InputOwnershipMismatch)
            );
            view = entries.clone();
            view[1].network = Network::Testnet;
            assert_eq!(
                check(&view, 20, 50_000),
                Err(ValidationError::InputOwnershipMismatch)
            );
            view = entries.clone();
            view[1].created_height = 21;
            assert_eq!(
                check(&view, 20, 50_000),
                Err(ValidationError::InsufficientConfirmations)
            );
            view = entries.clone();
            view[1].is_coinbase = true;
            assert_eq!(
                check(&view, 208, 50_000),
                Err(ValidationError::InsufficientConfirmations)
            );
            assert_eq!(check(&view, 209, 50_000), Ok(50_000));
            view = entries.clone();
            view[0].value_atoms = u64::MAX;
            view[1].value_atoms = u64::MAX;
            assert_eq!(check(&view, 20, 0), Err(ValidationError::FeeMismatch));
            view[0].value_atoms = 1;
            view[1].value_atoms = 1;
            assert_eq!(check(&view, 20, 0), Err(ValidationError::FeeMismatch));
            let floor = minimum_required_fee_atoms(network, &tx);
            for fee in [floor - 1, floor, floor + 1] {
                view = entries.clone();
                view[0].value_atoms = 100_000;
                view[1].value_atoms = 50_000 + fee;
                assert_eq!(
                    check(&view, 20, fee),
                    if fee < floor {
                        Err(ValidationError::FeeBelowMinimum)
                    } else {
                        Ok(fee)
                    },
                    "hash={hash}, fee={fee}"
                );
            }
            let mut double = tx.clone();
            double.inputs[1] = double.inputs[0].clone();
            assert_eq!(
                validate_transaction_with_context(&double, 50_000, network, 20, |_, _| Some(
                    entries[0].clone()
                )),
                Err(ValidationError::DuplicateInput)
            );
        }
    }

    #[test]
    fn mempool_policy_rejects_transaction_below_consensus_fee_floor() {
        let seed = b"atho-validation-below-floor";
        let keypair = generate_from_seed(seed).expect("fee floor keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x32; 48],
            0,
            100_000,
            locking_script,
            1,
            false,
        );
        let recipient = vec![0x44; ADDRESS_DIGEST_BYTES];
        let (reference_tx, _reference_fee_atoms) =
            sign_single_input_transaction(Network::Regnet, &utxo, recipient.clone(), 95_000, seed);
        let minimum_fee_atoms = minimum_required_fee_atoms(Network::Regnet, &reference_tx);
        let (tx, actual_fee_atoms) = (1..=128u64)
            .find_map(|delta| {
                let desired_fee_atoms = minimum_fee_atoms.saturating_sub(delta);
                let send_amount = utxo.value_atoms.checked_sub(desired_fee_atoms)?;
                let (tx, actual_fee_atoms) = sign_single_input_transaction(
                    Network::Regnet,
                    &utxo,
                    recipient.clone(),
                    send_amount,
                    seed,
                );
                (actual_fee_atoms < minimum_required_fee_atoms(Network::Regnet, &tx))
                    .then_some((tx, actual_fee_atoms))
            })
            .expect("construct below-floor transaction");

        assert_eq!(
            validate_transaction(&tx, actual_fee_atoms, Network::Regnet),
            Err(ValidationError::FeeBelowMinimum)
        );
        assert_eq!(
            validate_transaction_with_context(
                &tx,
                actual_fee_atoms,
                Network::Regnet,
                20,
                |txid, output_index| {
                    ((*txid == utxo.txid) && (output_index == utxo.output_index))
                        .then_some(utxo.clone())
                },
            ),
            Err(ValidationError::FeeBelowMinimum)
        );
        assert_eq!(
            validate_transaction_with_context_for_mempool(
                &tx,
                actual_fee_atoms,
                Network::Regnet,
                20,
                |txid, output_index| {
                    ((*txid == utxo.txid) && (output_index == utxo.output_index))
                        .then_some(utxo.clone())
                }
            ),
            Err(ValidationError::FeeBelowMinimum)
        );
    }

    #[test]
    fn block_can_collect_tail_reward_plus_transaction_tips() {
        let height = TAIL_START_HEIGHT;
        let seed = b"atho-validation-fixed-fee";
        let keypair = generate_from_seed(seed).expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x32; 48],
            0,
            100_000,
            locking_script,
            height.saturating_sub(200),
            false,
        );
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            95_000,
            seed,
        );
        let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
        assert_eq!(subsidy_atoms, TAIL_REWARD_ATOMS);

        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy_atoms.saturating_add(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos.insert(utxo).expect("seed fee-only utxo");

        assert_eq!(
            validate_block_with_context(
                &block,
                height,
                Network::Regnet,
                [0; 48],
                target,
                &[],
                &utxos,
            ),
            Ok(())
        );

        let mut overpay = block.transactions[0].clone();
        overpay.outputs[0].value_atoms = overpay.outputs[0].value_atoms.saturating_add(1);
        assert_eq!(
            validate_coinbase_transaction_with_schedule(
                &overpay,
                subsidy_atoms.saturating_add(fee_atoms),
                height,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::CoinbaseRewardMismatch)
        );
    }

    #[test]
    fn block_exact_active_limit_is_valid_during_first_epoch() {
        let block = block_with_target_vsize(1, MIN_BLOCK_LIMIT_VBYTES);

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                1,
                Network::Mainnet,
                MIN_BLOCK_LIMIT_VBYTES as u64,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Ok(())
        );
    }

    #[test]
    fn block_smaller_than_active_limit_is_valid() {
        let block = block_with_target_vsize(1, 250_000);

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                1,
                Network::Mainnet,
                MIN_BLOCK_LIMIT_VBYTES as u64,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Ok(())
        );
    }

    #[test]
    fn witness_raw_bytes_do_not_consume_the_adaptive_vbyte_limit() {
        let mut block = block_with_target_raw_size(1, 1_000);
        let active_weight_limit = MIN_BLOCK_LIMIT_VBYTES.saturating_mul(WITNESS_SCALE_FACTOR);
        let witness_padding = active_weight_limit
            .checked_sub(block.weight_bytes())
            .expect("test block starts below the launch adaptive weight limit");
        block.transactions[0].witness.resize(witness_padding, 0x5a);
        let metrics = block.size_metrics();

        assert!(metrics.raw_size_bytes > MIN_BLOCK_LIMIT_VBYTES);
        assert!(metrics.raw_size_bytes < active_weight_limit);
        assert_eq!(metrics.weight_bytes, active_weight_limit);
        assert_eq!(metrics.vsize_bytes, MIN_BLOCK_LIMIT_VBYTES);
        assert_eq!(
            validate_block_size_metrics(&block, MIN_BLOCK_LIMIT_VBYTES as u64),
            Ok(())
        );
    }

    #[test]
    fn max_adaptive_vbytes_can_fill_witness_discounted_raw_headroom() {
        let mut block = block_with_target_raw_size(1, 1_000);
        let witness_padding = MAX_BLOCK_WEIGHT
            .checked_sub(block.weight_bytes())
            .expect("test block starts below the hard weight limit");
        block.transactions[0].witness.resize(witness_padding, 0x5a);
        let metrics = block.size_metrics();

        assert_eq!(metrics.vsize_bytes, MAX_BLOCK_LIMIT_VBYTES);
        assert!(metrics.raw_size_bytes > MAX_BLOCK_LIMIT_VBYTES);
        assert!(metrics.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert_eq!(metrics.weight_bytes, MAX_BLOCK_WEIGHT);
        assert_eq!(
            MAX_BLOCK_RAW_BYTES - metrics.raw_size_bytes,
            metrics.base_size_bytes * (WITNESS_SCALE_FACTOR - 1)
        );
        assert_eq!(
            validate_block_size_metrics(&block, MAX_BLOCK_LIMIT_VBYTES as u64),
            Ok(())
        );
    }

    #[test]
    fn block_one_byte_above_active_limit_is_rejected_during_first_epoch() {
        let block = block_with_target_vsize(1, MIN_BLOCK_LIMIT_VBYTES.saturating_add(1));

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                1,
                Network::Mainnet,
                MIN_BLOCK_LIMIT_VBYTES as u64,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn block_exact_expanded_active_limit_is_valid() {
        let expanded_limit = MIN_BLOCK_LIMIT_VBYTES.saturating_add(EXPAND_STEP_VBYTES);
        let block = block_with_target_vsize(865, expanded_limit);

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                865,
                Network::Mainnet,
                expanded_limit as u64,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Ok(())
        );
    }

    #[test]
    fn block_one_byte_above_expanded_active_limit_is_rejected() {
        let expanded_limit = MIN_BLOCK_LIMIT_VBYTES.saturating_add(EXPAND_STEP_VBYTES);
        let block = block_with_target_vsize(865, expanded_limit.saturating_add(1));

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                865,
                Network::Mainnet,
                expanded_limit as u64,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn canonical_hard_cap_wins_even_if_active_limit_context_is_bogus() {
        let block = block_with_target_raw_size(1, MAX_BLOCK_RAW_BYTES.saturating_add(1));

        assert_eq!(
            validate_block_static_header_precheck_with_schedule(
                &block,
                1,
                Network::Mainnet,
                u64::MAX,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn hard_weight_and_vbyte_caps_have_the_same_integer_boundary() {
        assert_eq!(MAX_BLOCK_WEIGHT, MAX_BLOCK_VBYTES * WITNESS_SCALE_FACTOR);
        assert_eq!(MAX_BLOCK_RAW_BYTES, MAX_BLOCK_WEIGHT);
        for weight in (MAX_BLOCK_WEIGHT - 4)..=(MAX_BLOCK_WEIGHT + 4) {
            assert_eq!(
                weight <= MAX_BLOCK_WEIGHT,
                weight.div_ceil(WITNESS_SCALE_FACTOR) <= MAX_BLOCK_VBYTES
            );
        }
    }

    #[test]
    fn one_weight_unit_above_hard_cap_is_rejected_below_raw_cap() {
        let mut block = block_with_target_raw_size(1, 1_000);
        let witness_padding = MAX_BLOCK_WEIGHT
            .saturating_add(1)
            .checked_sub(block.weight_bytes())
            .expect("test block starts below the hard weight limit");
        block.transactions[0].witness.resize(witness_padding, 0x5a);
        let metrics = block.size_metrics();

        assert_eq!(metrics.weight_bytes, MAX_BLOCK_WEIGHT + 1);
        assert_eq!(metrics.vsize_bytes, MAX_BLOCK_VBYTES + 1);
        assert!(metrics.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert_eq!(
            validate_block_size_metrics(&block, u64::MAX),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn vbyte_and_weight_caps_reject_base_heavy_block_below_raw_cap() {
        let transaction = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: 0,
                locking_script: vec![0; MAX_BLOCK_VBYTES.saturating_add(1_024)],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let block = Block {
            transactions: vec![transaction],
            ..Block::default()
        };
        let metrics = block.size_metrics();
        assert!(metrics.raw_size_bytes < MAX_BLOCK_RAW_BYTES);
        assert!(metrics.vsize_bytes > MAX_BLOCK_VBYTES || metrics.weight_bytes > MAX_BLOCK_WEIGHT);
        assert_eq!(
            validate_block_size_metrics(&block, u64::MAX),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn raw_cap_rejects_witness_heavy_block_above_canonical_hard_caps() {
        let transaction = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witness: vec![0; MAX_BLOCK_RAW_BYTES],
        };
        let block = Block {
            transactions: vec![transaction],
            ..Block::default()
        };
        let metrics = block.size_metrics();
        assert!(metrics.raw_size_bytes > MAX_BLOCK_RAW_BYTES);
        assert!(metrics.vsize_bytes > MAX_BLOCK_VBYTES);
        assert!(metrics.weight_bytes > MAX_BLOCK_WEIGHT);
        assert_eq!(
            validate_block_size_metrics(&block, u64::MAX),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn tail_reward_coinbase_missing_subsidy_is_rejected() {
        let height = TAIL_START_HEIGHT;
        let seed = b"atho-validation-tail-fee-only";
        let keypair = generate_from_seed(seed).expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x34; 48],
            0,
            100_000,
            locking_script,
            height.saturating_sub(200),
            false,
        );
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            95_000,
            seed,
        );
        let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
        assert_eq!(subsidy_atoms, TAIL_REWARD_ATOMS);

        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: fee_atoms,
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos.insert(utxo).expect("seed tail-era utxo");

        assert_eq!(
            validate_block_with_context(
                &block,
                height,
                Network::Regnet,
                [0; 48],
                target,
                &[],
                &utxos,
            ),
            Err(ValidationError::CoinbaseRewardMismatch)
        );
    }

    #[test]
    fn tail_reward_coinbase_overclaims_even_one_atom_is_rejected() {
        let height = TAIL_START_HEIGHT.saturating_add(10);
        let seed = b"atho-validation-tail-overclaim";
        let keypair = generate_from_seed(seed).expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x35; 48],
            0,
            100_000,
            locking_script,
            height.saturating_sub(200),
            false,
        );
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            95_000,
            seed,
        );
        let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
        assert_eq!(subsidy_atoms, TAIL_REWARD_ATOMS);

        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: fee_atoms.saturating_add(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos.insert(utxo).expect("seed tail-era utxo");

        assert_eq!(
            validate_block_with_context(
                &block,
                height,
                Network::Regnet,
                [0; 48],
                target,
                &[],
                &utxos,
            ),
            Err(ValidationError::CoinbaseRewardMismatch)
        );
    }

    #[test]
    fn malformed_fee_math_is_rejected_during_coinbase_validation() {
        let height = 10u64;
        let seed = b"atho-validation-malformed-fee";
        let keypair = generate_from_seed(seed).expect("funding keypair");
        let locking_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Regnet,
            &keypair.public_key.0,
        ))
        .to_vec();
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x72; 48],
            0,
            100_000,
            locking_script,
            height.saturating_sub(200),
            false,
        );
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            95_000,
            seed,
        );
        let subsidy_atoms = subsidy::block_subsidy_atoms_for_network(Network::Regnet, height);
        assert_eq!(subsidy_atoms, BASE_REWARD_ATOMS);

        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy_atoms.saturating_add(fee_atoms).saturating_add(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: u32::try_from(height).unwrap_or(u32::MAX),
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: height,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms.saturating_add(1);
        block.fees_miner_atoms = fee_atoms.saturating_add(1);
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos.insert(utxo).expect("seed fee-only utxo");

        assert_eq!(
            validate_block_with_context(
                &block,
                height,
                Network::Regnet,
                [0; 48],
                target,
                &[],
                &utxos,
            ),
            Err(ValidationError::CoinbaseRewardMismatch)
        );
    }

    #[test]
    fn coinbase_witness_is_rejected() {
        let tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x66; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![0x01],
        };

        assert_eq!(
            validate_coinbase_transaction_with_schedule(
                &tx,
                subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1),
                1,
                &rules::SCHEDULED_ACTIVATIONS,
            ),
            Err(ValidationError::InvalidCoinbase)
        );
    }

    #[test]
    fn block_spending_legacy_locking_script_utxo_is_rejected() {
        let utxo = UtxoEntry::new(Network::Regnet, [0x52; 48], 0, 20_000, vec![0x88], 1, false);
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            19_000,
            b"atho-validation-legacy-block",
        );
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 10)
                    .checked_add(fee_atoms)
                    .expect("coinbase reward"),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 10,
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height: 10,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 10,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos
            .insert(utxo)
            .expect("seed legacy utxo for block validation");

        assert_eq!(
            validate_block_with_context(&block, 10, Network::Regnet, [0; 48], target, &[], &utxos,),
            Err(ValidationError::LegacyLockFormatRejected)
        );
    }

    #[test]
    fn oversized_block_raw_bytes_are_rejected() {
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: vec![0; MAX_BLOCK_RAW_BYTES + 1],
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_without_pow(&block, 1, Network::Mainnet),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn oversized_block_is_rejected_before_contextual_pow_checks() {
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: vec![0; MAX_BLOCK_RAW_BYTES + 1],
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );

        assert_eq!(
            validate_block_with_context(
                &block,
                1,
                Network::Mainnet,
                [0; 48],
                pow::initial_target_for_network(Network::Mainnet),
                &[],
                &UtxoSet::new(Network::Mainnet),
            ),
            Err(ValidationError::BlockTooLarge)
        );
    }

    #[test]
    fn noncanonical_founders_hash_is_rejected_before_contextual_pow_checks() {
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(1),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 1,
            witness: vec![],
        };
        let transactions = vec![coinbase];
        let target = pow::initial_target_for_network(Network::Mainnet);
        let block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: [0x11; 48],
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));

        assert_eq!(
            validate_block_with_context(
                &block,
                1,
                Network::Mainnet,
                [0; 48],
                target,
                &[],
                &UtxoSet::new(Network::Mainnet),
            ),
            Err(ValidationError::InvalidFoundersHash)
        );
    }

    #[test]
    fn higher_fee_transactions_are_accepted_in_blocks() {
        let funding_keypair =
            generate_from_seed(b"atho-validation-high-fee").expect("funding keypair");
        let funding_script = atho_core::address::falcon_locking_script(&public_key_digest(
            Network::Mainnet,
            &funding_keypair.public_key.0,
        ))
        .to_vec();
        let funding = UtxoEntry::new(
            Network::Mainnet,
            [11; 48],
            0,
            20_000,
            funding_script.clone(),
            0,
            false,
        );

        let mut tx = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![TxInput {
                previous_txid: funding.txid,
                output_index: funding.output_index,
                unlocking_script: funding_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: 15_000,
                locking_script: atho_core::address::falcon_locking_script(
                    &[7; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let fee_atoms = funding
            .value_atoms
            .checked_sub(tx.checked_output_value_atoms().expect("output total"))
            .expect("fee atoms");
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms(6).saturating_add(fee_atoms),
                locking_script: atho_core::address::falcon_locking_script(
                    &[1; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 6,
            witness: vec![],
        };
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &funding_keypair.secret_key,
            &transaction_signing_digest(Network::Mainnet, &tx),
        )
        .expect("signature");
        let signature_bytes = signature.0.clone();
        let staged_witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: funding_keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        };
        tx.witness = staged_witness.canonical_bytes();
        let staged_transactions = vec![coinbase.clone(), tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        tx.witness = TxWitness {
            signature: signature_bytes.clone(),
            pubkey: funding_keypair.public_key.0.clone(),
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&tx.txid(), &signature_bytes, 0),
                witness_commit_ref: derive_witness_commit_ref(&tx.txid(), &block_witness_root, 0),
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();

        let transactions = vec![coinbase, tx.clone()];
        let block = Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Mainnet,
                height: 6,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Mainnet),
                nonce: 0,
            },
            transactions,
        );
        let mut block = block;
        block.fees_total_atoms = fee_atoms;
        block.fees_miner_atoms = fee_atoms;
        let solved = solve_block(block);
        let mut utxos = UtxoSet::new(Network::Mainnet);
        utxos.insert(funding).unwrap();

        assert_eq!(
            validate_block_with_context(
                &solved,
                6,
                Network::Mainnet,
                [0; 48],
                pow::initial_target_for_network(Network::Mainnet),
                &[],
                &utxos,
            ),
            Ok(())
        );
    }

    #[test]
    fn contextual_block_validation_ignores_uncommitted_fee_metadata() {
        let utxo = UtxoEntry::new(
            Network::Regnet,
            [0x53; 48],
            0,
            20_000,
            atho_core::address::falcon_locking_script(&public_key_digest(
                Network::Regnet,
                &generate_from_seed(b"atho-validation-fee-metadata")
                    .expect("fee metadata keypair")
                    .public_key
                    .0,
            ))
            .to_vec(),
            1,
            false,
        );
        let (spend_tx, fee_atoms) = sign_single_input_transaction(
            Network::Regnet,
            &utxo,
            vec![0x55; ADDRESS_DIGEST_BYTES],
            15_000,
            b"atho-validation-fee-metadata",
        );
        let coinbase = Transaction {
            version: TRANSACTION_VERSION_V1,
            inputs: vec![],
            outputs: vec![TxOutput {
                value_atoms: subsidy::block_subsidy_atoms_for_network(Network::Regnet, 10)
                    .checked_add(fee_atoms)
                    .expect("coinbase reward"),
                locking_script: atho_core::address::falcon_locking_script(
                    &[0x99; ADDRESS_DIGEST_BYTES],
                )
                .to_vec(),
            }],
            lock_time: 10,
            witness: vec![],
        };
        let staged_transactions = vec![coinbase.clone(), spend_tx.clone()];
        let block_witness_root = witness_root(&staged_transactions);
        let spend_tx = finalize_witness_commit_refs(&spend_tx, block_witness_root);
        let transactions = vec![coinbase, spend_tx];
        let target = pow::initial_target_for_network(Network::Regnet);
        let mut block = solve_block(Block::new(
            BlockHeader {
                version: BLOCK_VERSION_V1,
                network_id: Network::Regnet,
                height: 10,
                previous_block_hash: [0; 48],
                merkle_root: merkle_root(&transactions),
                witness_root: witness_root(&transactions),
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 10,
                difficulty_target_or_bits: target,
                nonce: 0,
            },
            transactions,
        ));
        block.fees_total_atoms = fee_atoms.saturating_add(1);
        block.fees_miner_atoms = 0;
        let mut utxos = UtxoSet::new(Network::Regnet);
        utxos.insert(utxo).expect("seed utxo");

        assert_eq!(
            validate_block_with_context(&block, 10, Network::Regnet, [0; 48], target, &[], &utxos,),
            Ok(())
        );
    }

    #[test]
    fn validation_error_codes_are_stable_for_key_failures() {
        use atho_errors::AthoErrorMeta;

        assert_eq!(
            ValidationError::InvalidWitness
                .to_atho_error()
                .code()
                .as_str(),
            "ATHO-SIG-001"
        );
        assert_eq!(
            ValidationError::ProofOfWorkInvalid
                .to_atho_error()
                .code()
                .as_str(),
            "ATHO-BLK-005"
        );
        assert_eq!(
            ValidationError::MempoolConflict
                .to_atho_error()
                .code()
                .as_str(),
            "ATHO-MEM-001"
        );
        assert_eq!(
            ValidationError::BlockNetworkMismatch
                .to_atho_error()
                .code()
                .as_str(),
            "ATHO-NET-002"
        );
    }
}

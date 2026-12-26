// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! High-level Atho wallet model.
//!
//! The wallet combines deterministic seed derivation, HD address generation,
//! keypool reservation, address-book tracking, and encrypted datafile
//! persistence into one operator-facing model.
//!
//! WALLET SECURITY: Mnemonics and seeds remain optional so imported seed-only
//! wallets never fabricate phrase material they do not actually own.
use crate::address_book::AddressBook;
#[cfg(target_arch = "wasm32")]
use crate::browser_iter::IntoParallelIterator;
use crate::hd::{
    AddressExhausted, AddressKind, DerivationPath, HashWalletSeed, HdWallet, WalletSeed,
};
use crate::keypool::Keypool;
use crate::message::{sign_message_proof, MessageProofError, SignedMessageProof};
use crate::mnemonic::MnemonicPhrase;
use crate::snapshot::WalletSnapshot;
use atho_core::address::{
    address_parts_from_public_key, encode_slh_address, is_canonical_payment_locking_script,
    slh_locking_script, slh_public_key_commitment, AuthorizationProfile,
};
use atho_core::consensus::signatures::{
    message_signing_digest, slh_transaction_signing_digests_for_input_index_groups,
    transaction_signing_digests_for_input_index_groups, AthoSignatureDomain,
};
#[cfg(test)]
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::constants::{
    DUST_RELAY_VALUE_ATOMS, FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
    MAX_STANDARD_INPUTS, MAX_STANDARD_OUTPUTS, MAX_TRANSACTION_RAW_BYTES, MAX_TRANSACTION_VBYTES,
    MIN_TX_FEE_PER_VBYTE_ATOMS, SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
    SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
};
use atho_core::crypto::hash::{sha3_256, sha3_384, sha3_512};
use atho_core::encoding::{vsize_from_weight, weight_from_base_and_total};
use atho_core::network::Network;
use atho_core::transaction::{
    Transaction, TxInput, TxOutput, TxWitness, WitnessInputRef, WitnessSignerGroup,
};
use atho_crypto::falcon::{self, sign, FalconKeypair};
use atho_crypto::slh_dsa::{self, SlhDsaShake128sKeypair};
#[cfg(not(target_arch = "wasm32"))]
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "native")]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::{Arc, RwLock};
use thiserror::Error;
use zeroize::Zeroizing;

pub const DEFAULT_RESTORE_GAP_LIMIT: usize = 1_000;
pub const WALLET_DATAFILE_NAME: &str = ".datafile";
pub const OBVIOUS_BURN_PAYMENT_DIGEST: [u8; 32] = [0; 32];

// Share a bounded executor across all payments. Leave a CPU available for the
// UI/node where possible; do not put secret keys in a persistent cache. Failure
// to create workers falls back to the ordinary sequential signing path.
#[cfg(target_arch = "wasm32")]
fn payment_signing_pool() -> Option<&'static rayon::ThreadPool> {
    None
}

#[cfg(not(target_arch = "wasm32"))]
fn payment_signing_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|count| count.get().saturating_sub(1).clamp(1, 4))
            .unwrap_or(1);
        if workers == 1 {
            return None;
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|index| format!("atho-payment-sign-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}

/// Wallet authorization choice: Lattice (Falcon-512) or Hash (SLH-DSA).
/// The legacy `StandardFalcon512` Rust name is retained for serialized compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum WalletProfile {
    #[default]
    StandardFalcon512,
    HashSlhDsaShake128s,
}

impl WalletProfile {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::StandardFalcon512 => "Lattice",
            Self::HashSlhDsaShake128s => "Hash",
        }
    }

    pub const fn authorization_profile(self) -> AuthorizationProfile {
        match self {
            Self::StandardFalcon512 => AuthorizationProfile::StandardFalcon512,
            Self::HashSlhDsaShake128s => AuthorizationProfile::HashSlhDsaShake128s,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WalletKeypair {
    Standard(FalconKeypair),
    Hash(SlhDsaShake128sKeypair),
}

impl WalletKeypair {
    pub fn public_key_bytes(&self) -> &[u8] {
        match self {
            Self::Standard(keypair) => keypair.public_key.as_bytes(),
            Self::Hash(keypair) => keypair.public_key.as_bytes(),
        }
    }

    pub fn secret_key_bytes(&self) -> &[u8] {
        match self {
            Self::Standard(keypair) => keypair.secret_key.as_bytes(),
            Self::Hash(keypair) => keypair.secret_key.as_bytes(),
        }
    }

    pub fn sign_transaction(
        &self,
        digest: &[u8],
    ) -> Result<Vec<u8>, atho_crypto::error::CryptoError> {
        match self {
            Self::Standard(keypair) => Ok(sign(
                AthoSignatureDomain::Transaction,
                &keypair.secret_key,
                digest,
            )?
            .0),
            Self::Hash(keypair) => Ok(slh_dsa::sign(
                AthoSignatureDomain::TransactionHash,
                &keypair.secret_key,
                digest,
            )?
            .0),
        }
    }
}

/// Returns a non-blocking wallet warning for a known hazardous payment lock.
///
/// POLICY: The all-zero digest remains consensus-valid so deliberate burns are
/// possible, but normal wallet surfaces should present this warning before
/// submitting the transaction.
pub fn payment_digest_policy_warning(payment_digest: &[u8; 32]) -> Option<&'static str> {
    (*payment_digest == OBVIOUS_BURN_PAYMENT_DIGEST).then_some(
        "The all-zero payment lock has no known spend key. Funds sent to it are expected to be permanently unspendable; continue only for an intentional burn.",
    )
}

#[cfg(feature = "native")]
pub mod datafile;
mod signing;
#[cfg(feature = "native")]
pub use datafile::WalletDatafileMetadata;
pub use signing::{PaymentControl, WalletSigningProgress, WalletSigningSession};

/// One derived Atho address tracked by the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAddress {
    pub profile: WalletProfile,
    pub network: Network,
    pub path: DerivationPath,
    pub visible_prefix: char,
    pub address: String,
    pub hashed_public_key: String,
    pub public_key: Vec<u8>,
    pub payment_digest: [u8; 32],
    pub locking_script: Vec<u8>,
    pub checksum: [u8; 4],
}

/// Public-only derivation cache. No seed or Falcon secret key is retained here.
#[derive(Debug, Default)]
struct PublicAddressCache {
    by_path: BTreeMap<DerivationPath, WalletAddress>,
    by_digest: BTreeMap<[u8; 32], DerivationPath>,
    by_locking_script: BTreeMap<Vec<u8>, DerivationPath>,
}

/// Minimal spendable outpoint information required to build a wallet payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpendUtxo {
    pub previous_txid: [u8; 48],
    pub output_index: u32,
    pub value_atoms: u64,
    pub locking_script: Vec<u8>,
}

/// One wallet-built payment output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpendRecipient {
    pub locking_script: Vec<u8>,
    pub amount_atoms: u64,
}

/// Wallet-side spend request used to build and sign one payment transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpendRequest {
    pub selected_utxos: Vec<WalletSpendUtxo>,
    pub recipient_digest: [u8; 32],
    pub amount_atoms: u64,
    pub recipient_outputs: Vec<WalletSpendRecipient>,
    pub include_fee_in_total: bool,
    pub fee_rate_atoms_per_vbyte: Option<u64>,
    pub transaction_version: u16,
    pub lock_time: u32,
    pub change_address: Option<WalletAddress>,
    pub change_locking_script: Option<Vec<u8>>,
    pub change_locking_scripts: Vec<Vec<u8>>,
}

/// Final wallet-built transaction ready for backend submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBuiltSpend {
    pub transaction: Transaction,
    pub fee_atoms: u64,
    pub change_used: bool,
}

/// Canonical unsigned transaction body and its exact wallet-calculated fee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletUnsignedSpend {
    pub transaction: Transaction,
    pub fee_atoms: u64,
    pub change_used: bool,
}

/// Exact placeholder-witness size and fee estimate for a proposed spend shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletSpendSizeEstimate {
    pub input_count: usize,
    pub recipient_output_count: usize,
    pub change_output_count: usize,
    pub signer_group_count: usize,
    pub raw_size_bytes: usize,
    pub vsize_bytes: usize,
    pub max_raw_size_bytes: usize,
    pub max_vsize_bytes: usize,
    pub estimated_fee_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpendBatchChunk {
    pub selected_utxos: Vec<WalletSpendUtxo>,
    pub recipient: WalletSpendRecipient,
    pub requested_amount_atoms: u64,
    pub change_required: bool,
    pub estimate: WalletSpendSizeEstimate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpendBatchPlan {
    pub chunks: Vec<WalletSpendBatchChunk>,
    pub requested_amount_atoms: u64,
    pub estimated_total_fee_atoms: u64,
    pub total_input_atoms: u64,
}

impl WalletSpendSizeEstimate {
    pub fn is_standard(self) -> bool {
        self.input_count <= MAX_STANDARD_INPUTS
            && self
                .recipient_output_count
                .saturating_add(self.change_output_count)
                <= MAX_STANDARD_OUTPUTS
            && self.raw_size_bytes <= self.max_raw_size_bytes
            && self.vsize_bytes <= self.max_vsize_bytes
    }

    pub fn raw_bytes_over_limit(self) -> usize {
        self.raw_size_bytes.saturating_sub(self.max_raw_size_bytes)
    }

    pub fn vbytes_over_limit(self) -> usize {
        self.vsize_bytes.saturating_sub(self.max_vsize_bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletSpendProgressStage {
    Preparing,
    Signing,
    FinalizingTransaction,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WalletSpendBuildError {
    #[error("Payment cancelled before broadcast")]
    Cancelled,
    #[error("selected inputs are empty")]
    NoInputs,
    #[error("selected inputs contain a duplicate outpoint")]
    DuplicateInput,
    #[error("recipient outputs are empty")]
    NoRecipients,
    #[error("wallet request belongs to the wrong network")]
    WrongNetwork,
    #[error("selected inputs do not belong to the requested spend address")]
    InputOwnershipMismatch,
    #[error("selected input uses a non-canonical locking script")]
    NonCanonicalLockingScript,
    #[error("change output uses a non-canonical locking script")]
    NonCanonicalChangeScript,
    #[error("amount must be at least the minimum spendable output")]
    AmountBelowMinimumOutput,
    #[error("amount must exceed the required fee plus any selected optional tip")]
    AmountBelowFee,
    #[error("selected inputs do not cover the requested amount, required fee, and optional tip")]
    InsufficientFunds,
    #[error("missing change address for a spend that requires one")]
    MissingChangeAddress,
    #[error(
        "custom tip rate is below the suggested minimum nonzero rate: requested {requested_atoms_per_vbyte} atom/vbyte, minimum {minimum_atoms_per_vbyte} atom/vbyte"
    )]
    FeeRateBelowMinimum {
        requested_atoms_per_vbyte: u64,
        minimum_atoms_per_vbyte: u64,
    },
    #[error("transaction fee and optional tip calculation did not converge")]
    FeeLoopDidNotConverge,
    #[error("transaction has {output_count} outputs, maximum allowed is {max_outputs}")]
    TooManyOutputs {
        output_count: usize,
        max_outputs: usize,
    },
    #[error("transaction has {input_count} inputs, maximum allowed is {max_inputs}")]
    TooManyInputs {
        input_count: usize,
        max_inputs: usize,
    },
    #[error(
        "transaction too large before signing: raw {raw_size_bytes}/{max_raw_size_bytes} bytes, virtual {vsize_bytes}/{max_vsize_bytes} vbytes"
    )]
    TransactionTooLarge {
        raw_size_bytes: usize,
        max_raw_size_bytes: usize,
        vsize_bytes: usize,
        max_vsize_bytes: usize,
    },
    #[error("amount arithmetic overflowed")]
    AmountOverflow,
    #[error("wallet signing failed: {0}")]
    SigningFailed(String),
}

/// User wallet state including key material, address bookkeeping, and snapshot data.
#[derive(Debug, Clone)]
pub struct Wallet {
    pub network: Network,
    pub profile: WalletProfile,
    pub mnemonic: Option<MnemonicPhrase>,
    pub hd_wallet: HdWallet,
    pub keypool: Keypool,
    pub address_book: AddressBook,
    pub snapshot: WalletSnapshot,
    pub restore_gap_limit: usize,
    public_address_cache: Arc<RwLock<PublicAddressCache>>,
    master_seed: WalletSeed,
    alternate: Option<Box<Wallet>>,
    restricted_profile: Option<WalletProfile>,
}

#[derive(Debug, Clone)]
pub(crate) struct WalletSignerInputGroup {
    pub(crate) address: WalletAddress,
    pub(crate) input_indexes: Vec<u32>,
}

impl WalletSpendRequest {
    fn normalized_recipients(&self) -> Vec<WalletSpendRecipient> {
        if self.recipient_outputs.is_empty() {
            vec![WalletSpendRecipient {
                locking_script: atho_core::address::falcon_locking_script(&self.recipient_digest)
                    .to_vec(),
                amount_atoms: self.amount_atoms,
            }]
        } else {
            self.recipient_outputs.clone()
        }
    }

    fn change_script(&self) -> Option<Vec<u8>> {
        self.change_locking_script.clone().or_else(|| {
            self.change_address
                .as_ref()
                .map(|address| address.locking_script.clone())
        })
    }

    fn change_scripts(&self) -> Vec<Vec<u8>> {
        if !self.change_locking_scripts.is_empty() {
            return self.change_locking_scripts.clone();
        }
        self.change_script().into_iter().collect()
    }
}

impl Wallet {
    /// Plan only genuinely repeated keys; unique-address keys are never cached.
    pub fn signing_session_for_requests<'a>(
        &self,
        requests: impl IntoIterator<Item = &'a WalletSpendRequest>,
        control: PaymentControl,
    ) -> Result<WalletSigningSession, WalletSpendBuildError> {
        control.check()?;
        let mut counts = BTreeMap::new();
        for request in requests {
            let first = request
                .selected_utxos
                .first()
                .ok_or(WalletSpendBuildError::NoInputs)?;
            let profile = match atho_core::address::authorization_profile_from_locking_script(
                &first.locking_script,
            ) {
                Some(AuthorizationProfile::StandardFalcon512) => WalletProfile::StandardFalcon512,
                Some(AuthorizationProfile::HashSlhDsaShake128s) => {
                    WalletProfile::HashSlhDsaShake128s
                }
                _ => return Err(WalletSpendBuildError::NonCanonicalLockingScript),
            };
            let branch = self
                .branch(profile)
                .ok_or(WalletSpendBuildError::InputOwnershipMismatch)?;
            for group in branch.signer_input_groups(&request.selected_utxos)? {
                *counts
                    .entry(WalletSigningSession::key_id(branch, group.address.path))
                    .or_insert(0usize) += 1;
            }
            control.check()?;
        }
        Ok(WalletSigningSession::new(
            control,
            counts
                .into_iter()
                .filter_map(|(key, count)| (count > 1).then_some(key))
                .collect(),
        ))
    }

    pub fn estimate_spend_size(
        &self,
        selected_utxos: &[WalletSpendUtxo],
        recipient_output_count: usize,
        change_output_count: usize,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<WalletSpendSizeEstimate, WalletSpendBuildError> {
        if selected_utxos.is_empty() {
            return Err(WalletSpendBuildError::NoInputs);
        }
        ensure_unique_selected_outpoints(selected_utxos)?;
        let output_count = recipient_output_count
            .checked_add(change_output_count)
            .ok_or(WalletSpendBuildError::AmountOverflow)?;
        ensure_standard_output_count(output_count)?;
        let signer_groups = self.signer_input_groups(selected_utxos)?;
        self.estimate_canonical_spend_shape(
            selected_utxos.len(),
            signer_groups.len(),
            recipient_output_count,
            change_output_count,
            fee_rate_atoms_per_vbyte,
        )
    }

    // All payment locks are canonical 33-byte profile-tagged commitments.
    // Callers must validate ownership/canonicality before using these counts.
    fn estimate_canonical_spend_shape(
        &self,
        input_count: usize,
        signer_group_count: usize,
        recipient_output_count: usize,
        change_output_count: usize,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<WalletSpendSizeEstimate, WalletSpendBuildError> {
        ensure_standard_output_count(
            recipient_output_count
                .checked_add(change_output_count)
                .ok_or(WalletSpendBuildError::AmountOverflow)?,
        )?;
        let witness_bytes =
            wallet_placeholder_witness_size(input_count, signer_group_count, self.profile);
        let (raw_size_bytes, vsize_bytes) = wallet_spend_sizes_from_input_bytes(
            input_count.saturating_mul(48 + 4 + 4 + 33),
            recipient_output_count,
            recipient_output_count.saturating_mul(match self.profile {
                WalletProfile::StandardFalcon512 => 33,
                WalletProfile::HashSlhDsaShake128s => 33,
            }),
            change_output_count,
            change_output_count.saturating_mul(match self.profile {
                WalletProfile::StandardFalcon512 => 33,
                WalletProfile::HashSlhDsaShake128s => 33,
            }),
            witness_bytes,
        );
        let estimated_fee_atoms = requested_fee_atoms_for_sizes(
            raw_size_bytes,
            vsize_bytes,
            fee_rate_atoms_per_vbyte,
            self.profile,
        )?;
        Ok(WalletSpendSizeEstimate {
            input_count,
            recipient_output_count,
            change_output_count,
            signer_group_count,
            raw_size_bytes,
            vsize_bytes,
            max_raw_size_bytes: MAX_TRANSACTION_RAW_BYTES,
            max_vsize_bytes: MAX_TRANSACTION_VBYTES,
            estimated_fee_atoms,
        })
    }

    /// Splits a single-recipient payment across independent standard-size transactions.
    ///
    /// Each non-final chunk spends its selected inputs without change. The final chunk may
    /// return change. Callers must present the complete plan because broadcasts are not atomic.
    pub fn plan_single_recipient_batches(
        &self,
        available_utxos: &[WalletSpendUtxo],
        recipient: WalletSpendRecipient,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
    ) -> Result<WalletSpendBatchPlan, WalletSpendBuildError> {
        self.plan_single_recipient_batches_with_raw_limit(
            available_utxos,
            recipient,
            include_fee_in_total,
            fee_rate_atoms_per_vbyte,
            MAX_TRANSACTION_RAW_BYTES,
        )
    }

    /// A browser/mobile transport may lower the raw-byte cap but never raise
    /// consensus limits. The default native entrypoint preserves its old cap.
    pub fn plan_single_recipient_batches_with_raw_limit(
        &self,
        available_utxos: &[WalletSpendUtxo],
        recipient: WalletSpendRecipient,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
        raw_limit: usize,
    ) -> Result<WalletSpendBatchPlan, WalletSpendBuildError> {
        let raw_limit = raw_limit.min(MAX_TRANSACTION_RAW_BYTES);
        let original = self.plan_single_recipient_batches_ordered(
            available_utxos,
            recipient.clone(),
            include_fee_in_total,
            fee_rate_atoms_per_vbyte,
            false,
            raw_limit,
        );
        // Bounded second candidate, same profile and exactly the same eligible
        // coins. Never pay more or link more distinct addresses to save CPU.
        let grouped = self.plan_single_recipient_batches_ordered(
            available_utxos,
            recipient,
            include_fee_in_total,
            fee_rate_atoms_per_vbyte,
            true,
            raw_limit,
        );
        let distinct = |plan: &WalletSpendBatchPlan| {
            plan.chunks
                .iter()
                .flat_map(|chunk| {
                    chunk
                        .selected_utxos
                        .iter()
                        .map(|input| &input.locking_script)
                })
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        };
        match (original, grouped) {
            (Ok(a), Ok(b)) => {
                let score = |plan: &WalletSpendBatchPlan| {
                    (
                        plan.estimated_total_fee_atoms,
                        distinct(plan),
                        plan.chunks
                            .iter()
                            .map(|c| c.estimate.signer_group_count)
                            .sum::<usize>(),
                        plan.chunks.len(),
                        plan.chunks
                            .iter()
                            .map(|c| c.selected_utxos.len())
                            .sum::<usize>(),
                    )
                };
                if distinct(&b) <= distinct(&a) && score(&b) < score(&a) {
                    Ok(b)
                } else {
                    Ok(a)
                }
            }
            (Ok(a), Err(_)) => Ok(a),
            (Err(_), Ok(b)) => Ok(b),
            (Err(a), Err(_)) => Err(a),
        }
    }

    fn plan_single_recipient_batches_ordered(
        &self,
        available_utxos: &[WalletSpendUtxo],
        recipient: WalletSpendRecipient,
        include_fee_in_total: bool,
        fee_rate_atoms_per_vbyte: Option<u64>,
        group_first: bool,
        raw_limit: usize,
    ) -> Result<WalletSpendBatchPlan, WalletSpendBuildError> {
        if recipient.amount_atoms < DUST_RELAY_VALUE_ATOMS {
            return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
        }
        if available_utxos.is_empty() {
            return Err(WalletSpendBuildError::NoInputs);
        }
        ensure_unique_selected_outpoints(available_utxos)?;
        if !is_canonical_payment_locking_script(&recipient.locking_script) {
            return Err(WalletSpendBuildError::NonCanonicalLockingScript);
        }

        let mut candidates = available_utxos.to_vec();
        let mut group_totals = BTreeMap::<&[u8], u64>::new();
        if group_first {
            for input in available_utxos {
                let total = group_totals.entry(&input.locking_script).or_default();
                *total = total
                    .checked_add(input.value_atoms)
                    .ok_or(WalletSpendBuildError::AmountOverflow)?;
            }
        }
        candidates.sort_by(|left, right| {
            let grouped = if group_first {
                group_totals[right.locking_script.as_slice()]
                    .cmp(&group_totals[left.locking_script.as_slice()])
                    .then(left.locking_script.cmp(&right.locking_script))
            } else {
                std::cmp::Ordering::Equal
            };
            grouped.then_with(|| {
                right
                    .value_atoms
                    .cmp(&left.value_atoms)
                    .then(left.previous_txid.cmp(&right.previous_txid))
                    .then(left.output_index.cmp(&right.output_index))
            })
        });
        let mut remaining = recipient.amount_atoms;
        let mut cursor = 0usize;
        let mut chunks = Vec::new();
        let mut total_input_atoms = 0u64;
        let mut estimated_total_fee_atoms = 0u64;
        let mut validated_scripts = HashSet::new();

        while remaining > 0 {
            let mut selected = Vec::new();
            let mut selected_total = 0u64;
            let mut selected_scripts = HashSet::new();
            loop {
                let Some(next) = candidates.get(cursor).cloned() else {
                    return Err(WalletSpendBuildError::InsufficientFunds);
                };
                if validated_scripts.insert(next.locking_script.clone()) {
                    self.signer_input_groups(std::slice::from_ref(&next))?;
                }
                selected_scripts.insert(next.locking_script.clone());
                selected.push(next);
                // Extending a prefix must not repeatedly regroup, resolve and
                // copy all earlier inputs. Input uniqueness was checked above;
                // each distinct lock is ownership-checked once per plan.
                let mut no_change = self.estimate_canonical_spend_shape(
                    selected.len(),
                    selected_scripts.len(),
                    1,
                    0,
                    fee_rate_atoms_per_vbyte,
                )?;
                no_change.max_raw_size_bytes = raw_limit;
                if !no_change.is_standard() {
                    selected.pop();
                    if selected.is_empty() {
                        return Err(WalletSpendBuildError::TransactionTooLarge {
                            raw_size_bytes: no_change.raw_size_bytes,
                            max_raw_size_bytes: no_change.max_raw_size_bytes,
                            vsize_bytes: no_change.vsize_bytes,
                            max_vsize_bytes: no_change.max_vsize_bytes,
                        });
                    }
                    // A greedy full chunk must not strand an uneconomic tail
                    // (for example, 1,024 large inputs followed by one tiny
                    // input). Retain funding inputs for that final transaction
                    // instead of constructing a part whose fee exceeds its
                    // value. Cursor rollback makes those inputs available to
                    // the next chunk; no outpoint is duplicated or discarded.
                    while selected.len() > 1 {
                        let tail = &candidates[cursor..];
                        let mut tail_estimate =
                            self.estimate_spend_size(tail, 1, 0, fee_rate_atoms_per_vbyte)?;
                        tail_estimate.max_raw_size_bytes = raw_limit;
                        let tail_total = tail
                            .iter()
                            .try_fold(0u64, |sum, input| sum.checked_add(input.value_atoms))
                            .ok_or(WalletSpendBuildError::AmountOverflow)?;
                        let required = tail_estimate
                            .estimated_fee_atoms
                            .checked_add(DUST_RELAY_VALUE_ATOMS)
                            .ok_or(WalletSpendBuildError::AmountOverflow)?;
                        if !tail_estimate.is_standard() || tail_total >= required {
                            break;
                        }
                        let retained = selected.pop().expect("nonempty selected inputs");
                        selected_total = selected_total
                            .checked_sub(retained.value_atoms)
                            .ok_or(WalletSpendBuildError::AmountOverflow)?;
                        cursor -= 1;
                    }
                    let mut estimate =
                        self.estimate_spend_size(&selected, 1, 0, fee_rate_atoms_per_vbyte)?;
                    estimate.max_raw_size_bytes = raw_limit;
                    let mut allocated = if include_fee_in_total {
                        selected_total
                    } else {
                        selected_total.saturating_sub(estimate.estimated_fee_atoms)
                    };
                    let next_remainder = remaining.saturating_sub(allocated);
                    if next_remainder > 0 && next_remainder < DUST_RELAY_VALUE_ATOMS {
                        let reserve = DUST_RELAY_VALUE_ATOMS - next_remainder;
                        allocated = allocated
                            .checked_sub(reserve)
                            .filter(|amount| *amount >= DUST_RELAY_VALUE_ATOMS)
                            .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                    }
                    if allocated < DUST_RELAY_VALUE_ATOMS || allocated >= remaining {
                        return Err(WalletSpendBuildError::InsufficientFunds);
                    }
                    chunks.push(WalletSpendBatchChunk {
                        selected_utxos: selected,
                        recipient: WalletSpendRecipient {
                            locking_script: recipient.locking_script.clone(),
                            amount_atoms: allocated,
                        },
                        requested_amount_atoms: allocated,
                        change_required: false,
                        estimate,
                    });
                    remaining = remaining.saturating_sub(allocated);
                    total_input_atoms = total_input_atoms
                        .checked_add(selected_total)
                        .ok_or(WalletSpendBuildError::AmountOverflow)?;
                    estimated_total_fee_atoms = estimated_total_fee_atoms
                        .checked_add(estimate.estimated_fee_atoms)
                        .ok_or(WalletSpendBuildError::AmountOverflow)?;
                    break;
                }

                cursor += 1;
                selected_total = selected_total
                    .checked_add(selected.last().expect("selected input").value_atoms)
                    .ok_or(WalletSpendBuildError::AmountOverflow)?;
                let required_without_change = if include_fee_in_total {
                    remaining
                } else {
                    remaining
                        .checked_add(no_change.estimated_fee_atoms)
                        .ok_or(WalletSpendBuildError::AmountOverflow)?
                };
                if selected_total < required_without_change {
                    continue;
                }

                let raw_change_without_change = selected_total - required_without_change;
                let mut estimate = no_change;
                let mut change_required = raw_change_without_change >= DUST_RELAY_VALUE_ATOMS;
                if change_required {
                    estimate =
                        self.estimate_spend_size(&selected, 1, 1, fee_rate_atoms_per_vbyte)?;
                    estimate.max_raw_size_bytes = raw_limit;
                    let required_with_change = if include_fee_in_total {
                        remaining
                    } else {
                        remaining
                            .checked_add(estimate.estimated_fee_atoms)
                            .ok_or(WalletSpendBuildError::AmountOverflow)?
                    };
                    if selected_total < required_with_change {
                        continue;
                    }
                    change_required = selected_total.saturating_sub(required_with_change)
                        >= DUST_RELAY_VALUE_ATOMS;
                    if !change_required {
                        estimate = no_change;
                    }
                }
                if !estimate.is_standard() {
                    continue;
                }
                if !change_required && !include_fee_in_total {
                    // Sub-minimum change becomes fee in the final builder.
                    // Review the actual fee, not just its consensus floor.
                    estimate.estimated_fee_atoms = selected_total
                        .checked_sub(remaining)
                        .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                }
                chunks.push(WalletSpendBatchChunk {
                    selected_utxos: selected,
                    recipient: WalletSpendRecipient {
                        locking_script: recipient.locking_script.clone(),
                        amount_atoms: remaining,
                    },
                    requested_amount_atoms: remaining,
                    change_required,
                    estimate,
                });
                total_input_atoms = total_input_atoms
                    .checked_add(selected_total)
                    .ok_or(WalletSpendBuildError::AmountOverflow)?;
                estimated_total_fee_atoms = estimated_total_fee_atoms
                    .checked_add(estimate.estimated_fee_atoms)
                    .ok_or(WalletSpendBuildError::AmountOverflow)?;
                remaining = 0;
                break;
            }
        }

        Ok(WalletSpendBatchPlan {
            chunks,
            requested_amount_atoms: recipient.amount_atoms,
            estimated_total_fee_atoms,
            total_input_atoms,
        })
    }

    /// Builds a wallet from a mnemonic phrase and optional passphrase.
    pub fn from_mnemonic(mnemonic: MnemonicPhrase, passphrase: &str, network: Network) -> Self {
        Self::from_mnemonic_with_progress(mnemonic, passphrase, network, |_, _| {})
    }

    pub fn from_mnemonic_with_profile(
        mnemonic: MnemonicPhrase,
        passphrase: &str,
        network: Network,
        profile: WalletProfile,
    ) -> Self {
        Self::from_mnemonic_with_profile_and_progress(
            mnemonic,
            passphrase,
            network,
            profile,
            |_, _| {},
        )
    }

    pub fn from_mnemonic_with_progress<F>(
        mnemonic: MnemonicPhrase,
        passphrase: &str,
        network: Network,
        progress: F,
    ) -> Self
    where
        F: FnMut(usize, usize),
    {
        Self::from_mnemonic_with_profile_and_progress(
            mnemonic,
            passphrase,
            network,
            WalletProfile::StandardFalcon512,
            progress,
        )
    }

    pub fn from_mnemonic_with_profile_and_progress<F>(
        mnemonic: MnemonicPhrase,
        passphrase: &str,
        network: Network,
        profile: WalletProfile,
        progress: F,
    ) -> Self
    where
        F: FnMut(usize, usize),
    {
        let root_seed = Zeroizing::new(mnemonic.root_seed(passphrase));
        let master_seed = WalletSeed(sha3_256(root_seed.as_ref()));
        let hd_wallet = match profile {
            WalletProfile::StandardFalcon512 => {
                HdWallet::new(WalletSeed(sha3_256(root_seed.as_ref())))
            }
            WalletProfile::HashSlhDsaShake128s => {
                let mut preimage = Zeroizing::new(Vec::with_capacity(46 + root_seed.len()));
                preimage.extend_from_slice(b"ATHO_WALLET_SEED_SLH_SHAKE128S_V1");
                preimage.push(0);
                preimage.extend_from_slice(&master_seed.0);
                HdWallet::new_slh(HashWalletSeed(sha3_512(preimage.as_ref())))
            }
        };
        let mut wallet = Self {
            network,
            profile,
            master_seed,
            alternate: None,
            restricted_profile: None,
            mnemonic: Some(mnemonic),
            hd_wallet,
            keypool: Keypool::new(),
            address_book: AddressBook::new(),
            snapshot: WalletSnapshot::default(),
            restore_gap_limit: if profile == WalletProfile::HashSlhDsaShake128s {
                16
            } else {
                DEFAULT_RESTORE_GAP_LIMIT
            },
            public_address_cache: Arc::new(RwLock::new(PublicAddressCache::default())),
        };
        wallet.prefill_with_progress(progress);
        // Both recovery branches are retained from creation. Only public-key
        // derivation is deferred; reserving pool paths does not run SLH keygen.
        let other = if profile == WalletProfile::StandardFalcon512 {
            WalletProfile::HashSlhDsaShake128s
        } else {
            WalletProfile::StandardFalcon512
        };
        wallet.select_profile(other);
        wallet.select_profile(profile);
        wallet
    }

    /// Builds either a dual-profile wallet or a wallet restricted to its chosen
    /// profile. Scope never changes derivation, so existing phrases stay valid.
    pub fn from_mnemonic_with_scope_and_progress<F>(
        mnemonic: MnemonicPhrase,
        passphrase: &str,
        network: Network,
        profile: WalletProfile,
        single_profile: bool,
        progress: F,
    ) -> Self
    where
        F: FnMut(usize, usize),
    {
        let mut wallet = Self::from_mnemonic_with_profile_and_progress(
            mnemonic, passphrase, network, profile, progress,
        );
        if single_profile {
            wallet.alternate = None;
            wallet.restricted_profile = Some(profile);
        }
        wallet
    }

    pub fn supports_profile(&self, profile: WalletProfile) -> bool {
        self.restricted_profile
            .is_none_or(|allowed| allowed == profile)
    }

    pub fn is_single_profile(&self) -> bool {
        self.restricted_profile.is_some()
    }

    pub fn profile_scope_label(&self) -> &'static str {
        match self.restricted_profile {
            None => "both",
            Some(WalletProfile::StandardFalcon512) => "single-lattice",
            Some(WalletProfile::HashSlhDsaShake128s) => "single-hash",
        }
    }

    /// Restores an unrestricted dual-profile wallet from a mnemonic string.
    pub fn restore_from_phrase(
        phrase: &str,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, crate::mnemonic::MnemonicError> {
        let mnemonic = MnemonicPhrase::parse(phrase)?;
        Ok(Self::from_mnemonic_with_progress(
            mnemonic,
            passphrase,
            network,
            |_, _| {},
        ))
    }

    /// Builds a wallet from a raw seed instead of a mnemonic phrase.
    pub fn from_seed(seed: WalletSeed, network: Network) -> Self {
        Self::from_seed_with_progress(seed, network, |_, _| {})
    }

    pub fn from_seed_with_progress<F>(seed: WalletSeed, network: Network, progress: F) -> Self
    where
        F: FnMut(usize, usize),
    {
        let mut wallet = Self {
            network,
            profile: WalletProfile::StandardFalcon512,
            master_seed: seed.clone(),
            alternate: None,
            restricted_profile: None,
            mnemonic: None,
            hd_wallet: HdWallet::new(seed),
            keypool: Keypool::new(),
            address_book: AddressBook::new(),
            snapshot: WalletSnapshot::default(),
            restore_gap_limit: DEFAULT_RESTORE_GAP_LIMIT,
            public_address_cache: Arc::new(RwLock::new(PublicAddressCache::default())),
        };
        wallet.prefill_with_progress(progress);
        wallet
    }

    pub fn from_slh_seed(seed: HashWalletSeed, network: Network) -> Self {
        let mut wallet = Self {
            network,
            profile: WalletProfile::HashSlhDsaShake128s,
            master_seed: WalletSeed(sha3_256(&seed.0)),
            alternate: None,
            restricted_profile: None,
            mnemonic: None,
            hd_wallet: HdWallet::new_slh(seed),
            keypool: Keypool::new(),
            address_book: AddressBook::new(),
            snapshot: WalletSnapshot::default(),
            restore_gap_limit: 16,
            public_address_cache: Arc::new(RwLock::new(PublicAddressCache::default())),
        };
        wallet.prefill();
        wallet
    }

    pub fn restore_gap_limit(&self) -> usize {
        self.restore_gap_limit
    }

    /// Select the receiving/spending branch while retaining the other branch's
    /// independent reservations, labels, keypool and counters in the same file.
    pub fn select_profile(&mut self, profile: WalletProfile) -> bool {
        if !self.supports_profile(profile) {
            return false;
        }
        if self.profile == profile {
            return true;
        }
        let mut other = self.alternate.take().unwrap_or_else(|| {
            let mut branch = Self::from_seed(self.master_seed.clone(), self.network);
            branch.mnemonic = self.mnemonic.clone();
            branch.restore_gap_limit = if profile == WalletProfile::HashSlhDsaShake128s {
                16
            } else {
                DEFAULT_RESTORE_GAP_LIMIT
            };
            if profile == WalletProfile::HashSlhDsaShake128s {
                let mut bytes = Zeroizing::new(Vec::new());
                bytes.extend_from_slice(b"ATHO_WALLET_SEED_SLH_SHAKE128S_V1");
                bytes.push(0);
                bytes.extend_from_slice(&self.master_seed.0);
                branch.profile = profile;
                branch.hd_wallet = HdWallet::new_slh(HashWalletSeed(sha3_512(bytes.as_ref())));
                branch.keypool = Keypool::new();
                branch.prefill();
            }
            Box::new(branch)
        });
        std::mem::swap(self, &mut other);
        self.alternate = Some(other);
        true
    }

    /// Read-only access for offline signing and address-control proofs.
    pub fn branch(&self, profile: WalletProfile) -> Option<&Self> {
        if self.profile == profile {
            Some(self)
        } else {
            self.alternate
                .as_deref()
                .filter(|branch| branch.profile == profile)
        }
    }

    /// Grow one branch's recovery coverage without selecting or spending it.
    pub fn set_profile_restore_gap_limit(&mut self, profile: WalletProfile, limit: usize) -> bool {
        let branch = if self.profile == profile {
            Some(self)
        } else {
            self.alternate
                .as_deref_mut()
                .filter(|branch| branch.profile == profile)
        };
        if let Some(branch) = branch {
            branch.set_restore_gap_limit(limit);
            true
        } else {
            false
        }
    }

    pub fn set_restore_gap_limit(&mut self, limit: usize) {
        self.restore_gap_limit = limit.max(1);
    }

    /// Persists the wallet into an encrypted `.datafile`.
    #[cfg(feature = "native")]
    pub fn save_to_datafile(
        &self,
        path: &Path,
        password: &str,
    ) -> Result<(), datafile::WalletDatafileError> {
        datafile::WalletDataFile::save(self, password, path)
    }

    #[doc(hidden)]
    #[cfg(feature = "native")]
    pub fn save_to_datafile_with_iterations(
        &self,
        path: &Path,
        password: &str,
        iterations: u32,
    ) -> Result<(), datafile::WalletDatafileError> {
        datafile::WalletDataFile::save_with_iterations(self, password, path, iterations)
    }

    /// Loads a wallet from an encrypted `.datafile`.
    #[cfg(feature = "native")]
    pub fn load_from_datafile(
        path: &Path,
        password: &str,
    ) -> Result<Self, datafile::WalletDatafileError> {
        datafile::WalletDataFile::load(path, password)
    }

    #[doc(hidden)]
    #[cfg(feature = "native")]
    pub fn load_from_datafile_with_iterations(
        path: &Path,
        password: &str,
        iterations: u32,
    ) -> Result<Self, datafile::WalletDatafileError> {
        datafile::WalletDataFile::load_with_iterations(path, password, iterations)
    }

    #[cfg(feature = "native")]
    pub fn load_from_datafile_with_progress<F>(
        path: &Path,
        password: &str,
        progress: F,
    ) -> Result<Self, datafile::WalletDatafileError>
    where
        F: FnMut(usize, usize),
    {
        datafile::WalletDataFile::load_with_progress(path, password, progress)
    }

    #[cfg(feature = "native")]
    pub fn inspect_datafile(
        path: &Path,
    ) -> Result<WalletDatafileMetadata, datafile::WalletDatafileError> {
        datafile::WalletDataFile::inspect(path)
    }

    /// Authenticates an encrypted backup and atomically installs an unchanged local copy.
    #[cfg(feature = "native")]
    pub fn restore_encrypted_datafile(
        source: &Path,
        destination: &Path,
        password: &str,
    ) -> Result<Self, datafile::WalletDatafileError> {
        datafile::WalletDataFile::restore_encrypted(source, destination, password)
    }

    /// Authenticates and parses an encrypted backup without modifying it.
    #[cfg(feature = "native")]
    pub fn verify_encrypted_datafile(
        path: &Path,
        password: &str,
    ) -> Result<Self, datafile::WalletDatafileError> {
        datafile::WalletDataFile::verify_encrypted(path, password)
    }

    pub fn datafile_name() -> &'static str {
        WALLET_DATAFILE_NAME
    }

    /// Returns the mnemonic phrase when this wallet was created from one.
    pub fn mnemonic_phrase(&self) -> Option<&MnemonicPhrase> {
        self.mnemonic.as_ref()
    }

    /// Returns the mnemonic as a sentence for explicit wallet export flows.
    pub fn mnemonic_sentence(&self) -> Option<String> {
        self.mnemonic.as_ref().map(MnemonicPhrase::as_sentence)
    }

    /// Stable identifier shared by both authorization branches.
    pub fn wallet_fingerprint(&self) -> [u8; 32] {
        let mut preimage = Zeroizing::new(Vec::with_capacity(64));
        preimage.extend_from_slice(b"ATHO_WALLET_FINGERPRINT_V2");
        preimage.push(self.network.consensus_id());
        preimage.extend_from_slice(&self.master_seed.0);
        sha3_256(&preimage)
    }

    /// Reserves the next receive address from the keypool.
    ///
    /// # Panics
    /// Panics on index exhaustion. Applications should use
    /// [`Self::try_checkout_receive_address_with_label`] instead.
    pub fn checkout_receive_address(&mut self) -> WalletAddress {
        self.checkout(AddressKind::Receive, None)
    }

    /// Reserves the next change address from the keypool.
    ///
    /// # Panics
    /// Panics on index exhaustion. Applications should use
    /// [`Self::try_checkout_change_address_with_label`] instead.
    pub fn checkout_change_address(&mut self) -> WalletAddress {
        self.checkout(AddressKind::Change, None)
    }

    /// Compatibility convenience API; panics on exhaustion. Prefer the fallible variant.
    pub fn checkout_receive_address_with_label(&mut self, label: Option<String>) -> WalletAddress {
        self.checkout(AddressKind::Receive, label)
    }

    /// Compatibility convenience API; panics on exhaustion. Prefer the fallible variant.
    pub fn checkout_change_address_with_label(&mut self, label: Option<String>) -> WalletAddress {
        self.checkout(AddressKind::Change, label)
    }

    pub fn try_checkout_receive_address_with_label(
        &mut self,
        label: Option<String>,
    ) -> Result<WalletAddress, AddressExhausted> {
        self.try_checkout(AddressKind::Receive, label)
    }

    pub fn try_checkout_change_address_with_label(
        &mut self,
        label: Option<String>,
    ) -> Result<WalletAddress, AddressExhausted> {
        self.try_checkout(AddressKind::Change, label)
    }

    pub fn address_for_path(&self, path: DerivationPath) -> WalletAddress {
        self.derive_address(path)
    }

    /// Derives the deterministic Falcon keypair for one wallet path.
    ///
    /// WALLET SECURITY: The derivation mixes the network tag and path so keys
    /// are not silently reused across networks or address roles.
    pub fn keypair_for_path(&self, path: DerivationPath) -> WalletKeypair {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            32 + 4 + 1 + 4 + 1 + self.network.id().len(),
        ));
        bytes.extend_from_slice(self.hd_wallet.seed());
        bytes.extend_from_slice(self.network.domain_tag().as_bytes());
        bytes.extend_from_slice(&path.account.to_le_bytes());
        bytes.push(match path.kind {
            AddressKind::Receive => 0,
            AddressKind::Change => 1,
        });
        bytes.extend_from_slice(&path.index.to_le_bytes());
        match self.profile {
            WalletProfile::StandardFalcon512 => WalletKeypair::Standard(
                falcon::generate_from_seed(&sha3_384(bytes.as_ref()))
                    .expect("Falcon-512 keygen available"),
            ),
            WalletProfile::HashSlhDsaShake128s => {
                let mut preimage = Zeroizing::new(Vec::with_capacity(38 + bytes.len()));
                preimage.extend_from_slice(b"ATHO_HD_SLH_SHAKE128S_V1");
                preimage.push(0);
                preimage.extend_from_slice(bytes.as_ref());
                WalletKeypair::Hash(
                    slh_dsa::generate_from_seed(&sha3_384(preimage.as_ref()))
                        .expect("SLH-DSA-SHAKE-128s keygen available"),
                )
            }
        }
    }

    /// Signs a user-facing message with one wallet-owned address.
    ///
    /// The resulting proof is not a transaction authorization. It uses the
    /// `ATHO_MESSAGE_SIGN_V1` signature domain and includes the public key
    /// needed for independent verification.
    pub fn sign_message_for_address(
        &self,
        address: &WalletAddress,
        message: &str,
    ) -> Result<SignedMessageProof, MessageProofError> {
        if address.profile != self.profile {
            return self
                .branch(address.profile)
                .ok_or(MessageProofError::PublicKeyAddressMismatch)?
                .sign_message_for_address(address, message);
        }
        if message.len() > crate::message::MAX_SIGNED_MESSAGE_BYTES {
            return Err(MessageProofError::MessageTooLarge);
        }
        if address.network != self.network {
            return Err(MessageProofError::WrongNetwork);
        }
        let derived = self.address_for_path(address.path);
        if derived.address != address.address
            || derived.payment_digest != address.payment_digest
            || derived.public_key != address.public_key
        {
            return Err(MessageProofError::PublicKeyAddressMismatch);
        }
        let keypair = self.keypair_for_path(address.path);
        match keypair {
            WalletKeypair::Standard(keypair) => sign_message_proof(
                self.network,
                &address.address,
                keypair.public_key.as_bytes(),
                &keypair.secret_key,
                message.as_bytes(),
            ),
            WalletKeypair::Hash(keypair) => {
                if message.is_empty() {
                    return Err(MessageProofError::EmptyMessage);
                }
                let digest = message_signing_digest(
                    self.network,
                    &address.address,
                    keypair.public_key.as_bytes(),
                    message.as_bytes(),
                );
                let signature =
                    slh_dsa::sign(AthoSignatureDomain::Message, &keypair.secret_key, &digest)
                        .map_err(|error| MessageProofError::SigningFailed(error.to_string()))?;
                Ok(SignedMessageProof {
                    network: self.network,
                    address: address.address.clone(),
                    public_key: keypair.public_key.0,
                    message: message.as_bytes().to_vec(),
                    signature: signature.0,
                })
            }
        }
    }

    pub fn build_signed_payment_transaction(
        &self,
        request: WalletSpendRequest,
    ) -> Result<WalletBuiltSpend, WalletSpendBuildError> {
        self.build_signed_payment_transaction_with_progress(request, |_| {})
    }

    /// Builds the same canonical payment body as the normal send path without
    /// deriving a secret key, producing a body suitable for an offline PSAT signer.
    pub fn build_unsigned_payment_transaction(
        &self,
        request: WalletSpendRequest,
    ) -> Result<WalletUnsignedSpend, WalletSpendBuildError> {
        if request.selected_utxos.is_empty() {
            return Err(WalletSpendBuildError::NoInputs);
        }
        ensure_unique_selected_outpoints(&request.selected_utxos)?;
        if request
            .change_address
            .as_ref()
            .is_some_and(|address| address.network != self.network)
        {
            return Err(WalletSpendBuildError::WrongNetwork);
        }
        if request
            .change_locking_script
            .as_ref()
            .is_some_and(|script| !is_canonical_payment_locking_script(script.as_slice()))
            || request
                .change_locking_scripts
                .iter()
                .any(|script| !is_canonical_payment_locking_script(script.as_slice()))
        {
            return Err(WalletSpendBuildError::NonCanonicalChangeScript);
        }

        let min_output = DUST_RELAY_VALUE_ATOMS;
        let requested_recipients = request.normalized_recipients();
        let requested_recipient_atoms = validate_spend_recipients(
            &requested_recipients,
            request.include_fee_in_total,
            min_output,
        )?;
        let total_input_atoms = request
            .selected_utxos
            .iter()
            .try_fold(0u64, |sum, utxo| sum.checked_add(utxo.value_atoms))
            .ok_or(WalletSpendBuildError::AmountOverflow)?;
        let change_scripts = request.change_scripts();
        let signer_groups = self.signer_input_groups(&request.selected_utxos)?;
        let placeholder_witness_bytes = wallet_placeholder_witness_size(
            request.selected_utxos.len(),
            signer_groups.len(),
            self.profile,
        );
        // Start at the no-change fee, not the flat minimum. Otherwise an
        // exact sweep can appear to need change before the fee loop converges.
        let mut fee_atoms = self
            .estimate_spend_size(
                &request.selected_utxos,
                requested_recipients.len(),
                0,
                request.fee_rate_atoms_per_vbyte,
            )?
            .estimated_fee_atoms;

        for _ in 0..4 {
            if !request.include_fee_in_total {
                let available_fee_atoms = total_input_atoms
                    .checked_sub(requested_recipient_atoms)
                    .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                if available_fee_atoms < fee_atoms {
                    ensure_standard_output_count(requested_recipients.len())?;
                    let (raw_size_bytes, vsize_bytes) = wallet_spend_serialized_sizes(
                        &request.selected_utxos,
                        requested_recipients.len(),
                        requested_recipients
                            .iter()
                            .map(|recipient| recipient.locking_script.len())
                            .sum(),
                        0,
                        0,
                        placeholder_witness_bytes,
                    );
                    Self::ensure_standard_transaction_shape(
                        request.selected_utxos.len(),
                        raw_size_bytes,
                        vsize_bytes,
                    )?;
                    let actual_fee = requested_fee_atoms_for_sizes(
                        raw_size_bytes,
                        vsize_bytes,
                        request.fee_rate_atoms_per_vbyte,
                        self.profile,
                    )?;
                    if available_fee_atoms < actual_fee {
                        return Err(WalletSpendBuildError::InsufficientFunds);
                    }
                    let transaction = Self::build_spend_transaction_from_parts(
                        &request.selected_utxos,
                        request.transaction_version,
                        &requested_recipients,
                        &[],
                        request.lock_time,
                    );
                    return Ok(WalletUnsignedSpend {
                        transaction,
                        fee_atoms: available_fee_atoms,
                        change_used: false,
                    });
                }
            }

            let (recipient_outputs, change_atoms) = recipient_outputs_and_change(
                total_input_atoms,
                &requested_recipients,
                fee_atoms,
                request.include_fee_in_total,
                min_output,
            )?;
            let (change_output_count, change_script_bytes) = if change_atoms > 0 {
                if change_scripts.is_empty() {
                    return Err(WalletSpendBuildError::MissingChangeAddress);
                }
                if change_atoms / (change_scripts.len() as u64) < min_output {
                    return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
                }
                (
                    change_scripts.len(),
                    change_scripts.iter().map(Vec::len).sum(),
                )
            } else {
                (0, 0)
            };
            ensure_standard_output_count(recipient_outputs.len() + change_output_count)?;
            let (raw_size_bytes, vsize_bytes) = wallet_spend_serialized_sizes(
                &request.selected_utxos,
                recipient_outputs.len(),
                recipient_outputs
                    .iter()
                    .map(|recipient| recipient.locking_script.len())
                    .sum(),
                change_output_count,
                change_script_bytes,
                placeholder_witness_bytes,
            );
            Self::ensure_standard_transaction_shape(
                request.selected_utxos.len(),
                raw_size_bytes,
                vsize_bytes,
            )?;
            let actual_fee = requested_fee_atoms_for_sizes(
                raw_size_bytes,
                vsize_bytes,
                request.fee_rate_atoms_per_vbyte,
                self.profile,
            )?;
            // Adding change can increase the fee enough to make that change
            // dust. Do not alternate forever between one- and two-output
            // shapes: the no-change body is valid if its real remainder covers
            // the no-change floor. This applies only to exclusive-fee sends;
            // inclusive sends also change the recipient amount with the fee.
            if actual_fee == fee_atoms
                || (change_atoms == 0 && !request.include_fee_in_total && actual_fee < fee_atoms)
            {
                let change_outputs = if change_atoms > 0 {
                    split_change_outputs(change_atoms, &change_scripts, min_output)?
                } else {
                    Vec::new()
                };
                ensure_standard_output_count(recipient_outputs.len() + change_outputs.len())?;
                let transaction = Self::build_spend_transaction_from_parts(
                    &request.selected_utxos,
                    request.transaction_version,
                    &recipient_outputs,
                    &change_outputs,
                    request.lock_time,
                );
                let final_fee = total_input_atoms
                    .checked_sub(
                        transaction
                            .checked_output_value_atoms()
                            .ok_or(WalletSpendBuildError::AmountOverflow)?,
                    )
                    .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                if final_fee < actual_fee || (change_atoms > 0 && final_fee != actual_fee) {
                    return Err(WalletSpendBuildError::FeeLoopDidNotConverge);
                }
                return Ok(WalletUnsignedSpend {
                    transaction,
                    fee_atoms: final_fee,
                    change_used: change_atoms > 0,
                });
            }
            fee_atoms = actual_fee;
        }

        Err(WalletSpendBuildError::FeeLoopDidNotConverge)
    }

    pub fn build_signed_payment_transaction_with_progress<F>(
        &self,
        request: WalletSpendRequest,
        progress: F,
    ) -> Result<WalletBuiltSpend, WalletSpendBuildError>
    where
        F: FnMut(WalletSpendProgressStage),
    {
        self.build_signed_payment_transaction_with_session(
            request,
            &WalletSigningSession::default(),
            progress,
            |_| {},
        )
    }

    pub fn build_signed_payment_transaction_with_session<F, G>(
        &self,
        request: WalletSpendRequest,
        session: &WalletSigningSession,
        progress: F,
        signing_progress: G,
    ) -> Result<WalletBuiltSpend, WalletSpendBuildError>
    where
        F: FnMut(WalletSpendProgressStage),
        G: Fn(WalletSigningProgress) + Sync,
    {
        let mut attempt = session.attempt();
        let result = self.build_signed_payment_transaction_session_inner(
            request,
            session,
            progress,
            signing_progress,
        );
        attempt.finish(result.is_ok());
        result
    }

    fn build_signed_payment_transaction_session_inner<F, G>(
        &self,
        request: WalletSpendRequest,
        session: &WalletSigningSession,
        mut progress: F,
        signing_progress: G,
    ) -> Result<WalletBuiltSpend, WalletSpendBuildError>
    where
        F: FnMut(WalletSpendProgressStage),
        G: Fn(WalletSigningProgress) + Sync,
    {
        session.control.check()?;
        progress(WalletSpendProgressStage::Preparing);
        if request.selected_utxos.is_empty() {
            return Err(WalletSpendBuildError::NoInputs);
        }
        ensure_unique_selected_outpoints(&request.selected_utxos)?;
        if request
            .change_address
            .as_ref()
            .is_some_and(|address| address.network != self.network)
        {
            return Err(WalletSpendBuildError::WrongNetwork);
        }
        if request
            .change_locking_script
            .as_ref()
            .is_some_and(|script| !is_canonical_payment_locking_script(script.as_slice()))
        {
            return Err(WalletSpendBuildError::NonCanonicalChangeScript);
        }
        if request
            .change_locking_scripts
            .iter()
            .any(|script| !is_canonical_payment_locking_script(script.as_slice()))
        {
            return Err(WalletSpendBuildError::NonCanonicalChangeScript);
        }

        let min_output = DUST_RELAY_VALUE_ATOMS;
        let requested_recipients = request.normalized_recipients();
        let requested_recipient_atoms = validate_spend_recipients(
            &requested_recipients,
            request.include_fee_in_total,
            min_output,
        )?;

        let total_input_atoms = request
            .selected_utxos
            .iter()
            .try_fold(0u64, |sum, utxo| sum.checked_add(utxo.value_atoms))
            .ok_or(WalletSpendBuildError::AmountOverflow)?;
        let change_scripts = request.change_scripts();
        let signer_groups = self.signer_input_groups(&request.selected_utxos)?;
        let placeholder_witness_bytes = wallet_placeholder_witness_size(
            request.selected_utxos.len(),
            signer_groups.len(),
            self.profile,
        );
        // Match the unsigned builder for exact, profile-aware sweeps.
        let mut fee_atoms = self
            .estimate_spend_size(
                &request.selected_utxos,
                requested_recipients.len(),
                0,
                request.fee_rate_atoms_per_vbyte,
            )?
            .estimated_fee_atoms;

        for _ in 0..4 {
            if !request.include_fee_in_total {
                let available_fee_atoms = total_input_atoms
                    .checked_sub(requested_recipient_atoms)
                    .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                if available_fee_atoms < fee_atoms {
                    ensure_standard_output_count(requested_recipients.len())?;
                    let (raw_size_bytes, vsize_bytes) = wallet_spend_serialized_sizes(
                        &request.selected_utxos,
                        requested_recipients.len(),
                        requested_recipients
                            .iter()
                            .map(|recipient| recipient.locking_script.len())
                            .sum(),
                        0,
                        0,
                        placeholder_witness_bytes,
                    );
                    Self::ensure_standard_transaction_shape(
                        request.selected_utxos.len(),
                        raw_size_bytes,
                        vsize_bytes,
                    )?;
                    let actual_fee = requested_fee_atoms_for_sizes(
                        raw_size_bytes,
                        vsize_bytes,
                        request.fee_rate_atoms_per_vbyte,
                        self.profile,
                    )?;
                    if available_fee_atoms < actual_fee {
                        return Err(WalletSpendBuildError::InsufficientFunds);
                    }

                    progress(WalletSpendProgressStage::Signing);
                    let transaction = self.build_signed_spend_transaction_from_parts(
                        &request.selected_utxos,
                        (request.transaction_version, request.lock_time),
                        &requested_recipients,
                        &[],
                        session,
                        &signing_progress,
                    )?;
                    Self::ensure_standard_transaction_size(&transaction)?;
                    progress(WalletSpendProgressStage::FinalizingTransaction);
                    return Ok(WalletBuiltSpend {
                        transaction,
                        fee_atoms: available_fee_atoms,
                        change_used: false,
                    });
                }
            }

            let (recipient_outputs, change_atoms) = recipient_outputs_and_change(
                total_input_atoms,
                &requested_recipients,
                fee_atoms,
                request.include_fee_in_total,
                min_output,
            )?;
            let (change_output_count, change_script_bytes) = if change_atoms > 0 {
                if change_scripts.is_empty() {
                    return Err(WalletSpendBuildError::MissingChangeAddress);
                }
                if change_atoms / (change_scripts.len() as u64) < min_output {
                    return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
                }
                (
                    change_scripts.len(),
                    change_scripts.iter().map(Vec::len).sum(),
                )
            } else {
                (0, 0)
            };
            ensure_standard_output_count(recipient_outputs.len() + change_output_count)?;
            let (raw_size_bytes, vsize_bytes) = wallet_spend_serialized_sizes(
                &request.selected_utxos,
                recipient_outputs.len(),
                recipient_outputs
                    .iter()
                    .map(|recipient| recipient.locking_script.len())
                    .sum(),
                change_output_count,
                change_script_bytes,
                placeholder_witness_bytes,
            );
            Self::ensure_standard_transaction_shape(
                request.selected_utxos.len(),
                raw_size_bytes,
                vsize_bytes,
            )?;
            let actual_fee = requested_fee_atoms_for_sizes(
                raw_size_bytes,
                vsize_bytes,
                request.fee_rate_atoms_per_vbyte,
                self.profile,
            )?;
            if actual_fee == fee_atoms
                || (change_atoms == 0 && !request.include_fee_in_total && actual_fee < fee_atoms)
            {
                progress(WalletSpendProgressStage::Signing);
                let change_outputs = if change_atoms > 0 {
                    split_change_outputs(change_atoms, &change_scripts, min_output)?
                } else {
                    Vec::new()
                };
                ensure_standard_output_count(recipient_outputs.len() + change_outputs.len())?;
                let transaction = self.build_signed_spend_transaction_from_parts(
                    &request.selected_utxos,
                    (request.transaction_version, request.lock_time),
                    &recipient_outputs,
                    &change_outputs,
                    session,
                    &signing_progress,
                )?;
                Self::ensure_standard_transaction_size(&transaction)?;
                let final_fee = total_input_atoms
                    .checked_sub(
                        transaction
                            .checked_output_value_atoms()
                            .ok_or(WalletSpendBuildError::AmountOverflow)?,
                    )
                    .ok_or(WalletSpendBuildError::InsufficientFunds)?;
                if final_fee < actual_fee {
                    return Err(WalletSpendBuildError::FeeLoopDidNotConverge);
                }
                if change_atoms > 0 && final_fee != actual_fee {
                    return Err(WalletSpendBuildError::FeeLoopDidNotConverge);
                }
                progress(WalletSpendProgressStage::FinalizingTransaction);
                return Ok(WalletBuiltSpend {
                    transaction,
                    fee_atoms: final_fee,
                    change_used: change_atoms > 0,
                });
            }
            fee_atoms = actual_fee;
        }

        Err(WalletSpendBuildError::FeeLoopDidNotConverge)
    }

    fn ensure_standard_transaction_size(tx: &Transaction) -> Result<(), WalletSpendBuildError> {
        Self::ensure_standard_transaction_shape(
            tx.inputs.len(),
            tx.full_size_bytes(),
            tx.vsize_bytes(),
        )
    }

    fn ensure_standard_transaction_shape(
        input_count: usize,
        raw_size_bytes: usize,
        vsize_bytes: usize,
    ) -> Result<(), WalletSpendBuildError> {
        if input_count > MAX_STANDARD_INPUTS {
            return Err(WalletSpendBuildError::TooManyInputs {
                input_count,
                max_inputs: MAX_STANDARD_INPUTS,
            });
        }
        if raw_size_bytes > MAX_TRANSACTION_RAW_BYTES || vsize_bytes > MAX_TRANSACTION_VBYTES {
            return Err(WalletSpendBuildError::TransactionTooLarge {
                raw_size_bytes,
                max_raw_size_bytes: MAX_TRANSACTION_RAW_BYTES,
                vsize_bytes,
                max_vsize_bytes: MAX_TRANSACTION_VBYTES,
            });
        }
        Ok(())
    }

    pub fn address_for_payment_digest(&self, digest: &[u8; 32]) -> Option<WalletAddress> {
        if let Some(path) = self
            .public_address_cache
            .read()
            .expect("public address cache poisoned")
            .by_digest
            .get(digest)
            .copied()
        {
            return Some(self.derive_address(path));
        }
        self.all_addresses()
            .into_iter()
            .find(|address| &address.payment_digest == digest)
    }

    pub fn address_for_locking_script(&self, locking_script: &[u8]) -> Option<WalletAddress> {
        if let Some(path) = self
            .public_address_cache
            .read()
            .expect("public address cache poisoned")
            .by_locking_script
            .get(locking_script)
            .copied()
        {
            return Some(self.derive_address(path));
        }
        self.all_addresses()
            .into_iter()
            .find(|address| address.locking_script == locking_script)
    }

    pub fn all_addresses(&self) -> Vec<WalletAddress> {
        let mut addresses: Vec<_> = self
            .address_book
            .snapshot()
            .into_par_iter()
            .map(|record| self.derive_address(record.path))
            .collect();
        if let Some(other) = &self.alternate {
            addresses.extend(other.all_addresses());
        }
        addresses
    }

    pub fn discovery_addresses(&self) -> Vec<WalletAddress> {
        self.discovery_addresses_up_to(self.restore_gap_limit)
    }

    pub fn next_indices(&self) -> (u32, u32) {
        self.hd_wallet.counters()
    }

    pub fn keypool_depths(&self) -> (usize, usize) {
        (self.keypool.receive_len(), self.keypool.change_len())
    }

    pub fn highest_reserved_indices(&self) -> (Option<u32>, Option<u32>) {
        (
            self.keypool.highest_receive_index(),
            self.keypool.highest_change_index(),
        )
    }

    pub fn highest_generated_indices(&self) -> (Option<u32>, Option<u32>) {
        let mut highest_receive = None;
        let mut highest_change = None;
        for record in self.address_book.snapshot() {
            match record.path.kind {
                AddressKind::Receive => {
                    highest_receive = Some(
                        highest_receive
                            .map(|current: u32| current.max(record.path.index))
                            .unwrap_or(record.path.index),
                    );
                }
                AddressKind::Change => {
                    highest_change = Some(
                        highest_change
                            .map(|current: u32| current.max(record.path.index))
                            .unwrap_or(record.path.index),
                    );
                }
            }
        }
        (highest_receive, highest_change)
    }

    pub fn discovery_addresses_up_to(&self, limit: usize) -> Vec<WalletAddress> {
        self.discovery_addresses_up_to_while(limit, || false)
    }

    /// Derives the public recovery window while allowing callers to stop
    /// queued key work. Already-known addresses are retained in the partial
    /// result; callers that cancel should discard that result.
    pub fn discovery_addresses_up_to_while<F>(
        &self,
        limit: usize,
        should_cancel: F,
    ) -> Vec<WalletAddress>
    where
        F: Fn() -> bool + Sync,
    {
        if limit == 0 {
            return Vec::new();
        }

        let mut addresses = Vec::new();
        let mut seen = HashSet::new();

        for address in self.all_addresses() {
            if seen.insert(address.payment_digest) {
                addresses.push(address);
            }
        }

        let paths = (0..limit)
            .filter_map(|index| u32::try_from(index).ok())
            .flat_map(|index| {
                [AddressKind::Receive, AddressKind::Change]
                    .into_iter()
                    .map(move |kind| DerivationPath {
                        account: 0,
                        kind,
                        index,
                    })
            })
            .collect::<Vec<_>>();
        let discovered = paths
            .into_par_iter()
            .map(|path| {
                if should_cancel() {
                    None
                } else {
                    Some(self.derive_address(path))
                }
            })
            .collect::<Vec<_>>();
        for address in discovered.into_iter().flatten() {
            if seen.insert(address.payment_digest) {
                addresses.push(address);
            }
        }

        if let Some(other) = &self.alternate {
            let cancel: &(dyn Fn() -> bool + Sync) = &should_cancel;
            for address in other.discovery_addresses_up_to_while(other.restore_gap_limit, cancel) {
                if seen.insert(address.payment_digest) {
                    addresses.push(address);
                }
            }
        }

        addresses
    }

    fn discovered_address_for_payment_digest(&self, digest: &[u8]) -> Option<WalletAddress> {
        if let Some(address) = self.address_for_locking_script(digest) {
            return Some(address);
        }
        let _ = self.discovery_addresses_up_to(self.restore_gap_limit);
        self.address_for_locking_script(digest)
    }

    pub fn generated_receive_addresses(&self, limit: usize) -> Vec<WalletAddress> {
        self.generated_addresses(AddressKind::Receive, limit)
    }

    pub fn generated_change_addresses(&self, limit: usize) -> Vec<WalletAddress> {
        self.generated_addresses(AddressKind::Change, limit)
    }

    pub fn receive_addresses(&self, limit: usize) -> Vec<WalletAddress> {
        self.preview_addresses(AddressKind::Receive, limit)
    }

    pub fn change_addresses(&self, limit: usize) -> Vec<WalletAddress> {
        self.preview_addresses(AddressKind::Change, limit)
    }

    #[allow(dead_code)]
    fn prefill(&mut self) {
        self.prefill_with_progress(|_, _| {});
    }

    fn prefill_with_progress<F>(&mut self, progress: F)
    where
        F: FnMut(usize, usize),
    {
        self.keypool
            .refill_to_target_with_progress(&mut self.hd_wallet, progress);
    }

    fn checkout(&mut self, kind: AddressKind, label: Option<String>) -> WalletAddress {
        self.try_checkout(kind, label)
            .expect("wallet address range exhausted")
    }

    fn try_checkout(
        &mut self,
        kind: AddressKind,
        label: Option<String>,
    ) -> Result<WalletAddress, AddressExhausted> {
        let queued = match kind {
            AddressKind::Receive => self.keypool.take_receive(),
            AddressKind::Change => self.keypool.take_change(),
        };
        let path = match queued {
            Some(path) => path,
            None => self.hd_wallet.try_next_path(kind)?,
        };
        let address = self.derive_address(path);
        self.address_book.record(self.network, path, label);
        self.keypool.refill_to_target(&mut self.hd_wallet);
        match kind {
            AddressKind::Receive => self.snapshot.record_receive(),
            AddressKind::Change => self.snapshot.record_change(),
        }
        Ok(address)
    }

    fn preview_addresses(&self, kind: AddressKind, limit: usize) -> Vec<WalletAddress> {
        if limit == 0 {
            return Vec::new();
        }
        let (receive_queue, change_queue) = self.keypool.snapshot();
        let queue = match kind {
            AddressKind::Receive => receive_queue,
            AddressKind::Change => change_queue,
        };
        queue
            .into_iter()
            .take(limit)
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|path| self.derive_address(path))
            .collect()
    }

    fn generated_addresses(&self, kind: AddressKind, limit: usize) -> Vec<WalletAddress> {
        if limit == 0 {
            return Vec::new();
        }
        self.address_book
            .snapshot()
            .into_iter()
            .filter(|record| record.path.kind == kind)
            .take(limit)
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|record| self.derive_address(record.path))
            .collect()
    }

    fn derive_address(&self, path: DerivationPath) -> WalletAddress {
        if let Some(address) = self
            .public_address_cache
            .read()
            .expect("public address cache poisoned")
            .by_path
            .get(&path)
            .cloned()
        {
            return address;
        }

        let keypair = self.keypair_for_path(path);
        let public_key = keypair.public_key_bytes().to_vec();
        let address = match self.profile {
            WalletProfile::StandardFalcon512 => {
                let parts = address_parts_from_public_key(self.network, &public_key);
                WalletAddress {
                    profile: self.profile,
                    network: self.network,
                    path,
                    visible_prefix: parts.visible_prefix,
                    address: parts.base56_address,
                    hashed_public_key: parts.hashed_public_key,
                    public_key,
                    payment_digest: parts.payment_digest,
                    locking_script: atho_core::address::falcon_locking_script(
                        &parts.payment_digest,
                    )
                    .to_vec(),
                    checksum: parts.checksum,
                }
            }
            WalletProfile::HashSlhDsaShake128s => {
                let commitment = slh_public_key_commitment(self.network, &public_key);
                let locking_script = slh_locking_script(&commitment).to_vec();
                let address = encode_slh_address(self.network, &commitment);
                let payment_digest = sha3_256(&locking_script);
                let checksum =
                    atho_core::address::slh_address_checksum_bytes(self.network, &commitment);
                WalletAddress {
                    profile: self.profile,
                    network: self.network,
                    path,
                    visible_prefix: self.network.visible_prefix(),
                    address,
                    hashed_public_key: format!(
                        "{}-SLH1-{}",
                        self.network.internal_hpk_prefix(),
                        hex::encode(commitment)
                    ),
                    public_key,
                    payment_digest,
                    locking_script,
                    checksum,
                }
            }
        };
        let mut cache = self
            .public_address_cache
            .write()
            .expect("public address cache poisoned");
        if let Some(existing) = cache.by_path.get(&path) {
            return existing.clone();
        }
        cache.by_digest.insert(address.payment_digest, path);
        cache
            .by_locking_script
            .insert(address.locking_script.clone(), path);
        cache.by_path.insert(path, address.clone());
        address
    }

    #[cfg(any(feature = "native", test))]
    pub(crate) fn capture_state(&self) -> PersistedWalletState {
        let (next_receive_index, next_change_index) = self.hd_wallet.counters();
        let (receive_queue, change_queue) = self.keypool.snapshot();
        PersistedWalletState {
            restricted_profile: self.restricted_profile,
            profile: self.profile,
            wallet_seed: self.master_seed.0,
            slh_wallet_seed: self.hd_wallet.slh_seed().map(|seed| seed.to_vec()),
            mnemonic: self.mnemonic.clone(),
            next_receive_index,
            next_change_index,
            restore_gap_limit: self.restore_gap_limit as u32,
            snapshot: self.snapshot.clone(),
            address_book: self.address_book.snapshot(),
            receive_queue,
            change_queue,
            alternate: self.alternate.as_ref().map(|wallet| {
                PersistedBranchBytes(
                    bincode::serialize(&wallet.capture_state()).expect("wallet branch encodes"),
                )
            }),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn from_state(
        network: Network,
        mnemonic: Option<MnemonicPhrase>,
        state: PersistedWalletState,
    ) -> Self {
        Self::from_state_with_progress(network, mnemonic, state, |_, _| {})
    }

    pub(crate) fn from_state_with_progress<F>(
        network: Network,
        mnemonic: Option<MnemonicPhrase>,
        state: PersistedWalletState,
        progress: F,
    ) -> Self
    where
        F: FnMut(usize, usize),
    {
        let mut wallet = Self {
            network,
            profile: state.profile,
            restricted_profile: state.restricted_profile,
            master_seed: WalletSeed(state.wallet_seed),
            alternate: state.alternate.map(|bytes| {
                Box::new(Self::from_state(
                    network,
                    None,
                    bincode::deserialize(&bytes).expect("validated wallet branch"),
                ))
            }),
            mnemonic: mnemonic.or(state.mnemonic),
            hd_wallet: match state.profile {
                WalletProfile::StandardFalcon512 => HdWallet::with_counters(
                    WalletSeed(state.wallet_seed),
                    state.next_receive_index,
                    state.next_change_index,
                ),
                WalletProfile::HashSlhDsaShake128s => HdWallet::with_slh_counters(
                    HashWalletSeed(
                        state
                            .slh_wallet_seed
                            .expect("Hash state has seed")
                            .try_into()
                            .expect("Hash seed is exactly 64 bytes"),
                    ),
                    state.next_receive_index,
                    state.next_change_index,
                ),
            },
            keypool: Keypool::from_snapshot(state.receive_queue, state.change_queue),
            address_book: AddressBook::from_records(state.address_book),
            snapshot: state.snapshot,
            restore_gap_limit: state.restore_gap_limit as usize,
            public_address_cache: Arc::new(RwLock::new(PublicAddressCache::default())),
        };
        wallet
            .keypool
            .refill_to_target_with_progress(&mut wallet.hd_wallet, progress);
        wallet
    }
}

fn ensure_unique_selected_outpoints(
    selected_utxos: &[WalletSpendUtxo],
) -> Result<(), WalletSpendBuildError> {
    let mut seen = HashSet::with_capacity(selected_utxos.len());
    for utxo in selected_utxos {
        if !seen.insert((utxo.previous_txid, utxo.output_index)) {
            return Err(WalletSpendBuildError::DuplicateInput);
        }
    }
    Ok(())
}

fn validate_spend_recipients(
    recipients: &[WalletSpendRecipient],
    include_fee_in_total: bool,
    min_output: u64,
) -> Result<u64, WalletSpendBuildError> {
    if recipients.is_empty() {
        return Err(WalletSpendBuildError::NoRecipients);
    }
    ensure_standard_output_count(recipients.len())?;

    recipients.iter().try_fold(0u64, |sum, recipient| {
        if recipient.amount_atoms == 0
            || (!include_fee_in_total && recipient.amount_atoms < min_output)
        {
            return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
        }
        sum.checked_add(recipient.amount_atoms)
            .ok_or(WalletSpendBuildError::AmountOverflow)
    })
}

fn ensure_standard_output_count(output_count: usize) -> Result<(), WalletSpendBuildError> {
    if output_count == 0 {
        return Err(WalletSpendBuildError::NoRecipients);
    }
    if output_count > MAX_STANDARD_OUTPUTS {
        return Err(WalletSpendBuildError::TooManyOutputs {
            output_count,
            max_outputs: MAX_STANDARD_OUTPUTS,
        });
    }
    Ok(())
}

fn split_change_outputs(
    change_atoms: u64,
    change_scripts: &[Vec<u8>],
    min_output: u64,
) -> Result<Vec<(u64, Vec<u8>)>, WalletSpendBuildError> {
    if change_atoms == 0 {
        return Ok(Vec::new());
    }
    if change_scripts.is_empty() {
        return Err(WalletSpendBuildError::MissingChangeAddress);
    }
    let output_count = change_scripts.len();
    ensure_standard_output_count(output_count)?;
    let base_atoms = change_atoms / output_count as u64;
    let remainder_atoms = change_atoms % output_count as u64;
    if base_atoms < min_output {
        return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
    }
    Ok(change_scripts
        .iter()
        .enumerate()
        .map(|(index, script)| {
            let extra = u64::from((index as u64) < remainder_atoms);
            (base_atoms + extra, script.clone())
        })
        .collect())
}

fn recipient_outputs_and_change(
    total_input_atoms: u64,
    requested_recipients: &[WalletSpendRecipient],
    fee_atoms: u64,
    include_fee_in_total: bool,
    min_output: u64,
) -> Result<(Vec<WalletSpendRecipient>, u64), WalletSpendBuildError> {
    let amount_atoms =
        validate_spend_recipients(requested_recipients, include_fee_in_total, min_output)?;

    if include_fee_in_total {
        if amount_atoms <= fee_atoms {
            return Err(WalletSpendBuildError::AmountBelowFee);
        }
        let mut recipients = requested_recipients.to_vec();
        let primary = recipients
            .first_mut()
            .ok_or(WalletSpendBuildError::NoRecipients)?;
        primary.amount_atoms = primary
            .amount_atoms
            .checked_sub(fee_atoms)
            .ok_or(WalletSpendBuildError::AmountBelowFee)?;
        if recipients
            .iter()
            .any(|recipient| recipient.amount_atoms < min_output)
        {
            return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
        }
        let raw_change = total_input_atoms
            .checked_sub(amount_atoms)
            .ok_or(WalletSpendBuildError::InsufficientFunds)?;
        let change_atoms = if raw_change < min_output {
            0
        } else {
            raw_change
        };
        Ok((recipients, change_atoms))
    } else {
        if requested_recipients
            .iter()
            .any(|recipient| recipient.amount_atoms < min_output)
        {
            return Err(WalletSpendBuildError::AmountBelowMinimumOutput);
        }
        let raw_change = total_input_atoms
            .checked_sub(amount_atoms)
            .and_then(|value| value.checked_sub(fee_atoms))
            .ok_or(WalletSpendBuildError::InsufficientFunds)?;
        let change_atoms = if raw_change < min_output {
            0
        } else {
            raw_change
        };
        Ok((requested_recipients.to_vec(), change_atoms))
    }
}

fn wallet_spend_serialized_sizes(
    selected_utxos: &[WalletSpendUtxo],
    recipient_output_count: usize,
    recipient_script_bytes: usize,
    change_output_count: usize,
    change_script_bytes: usize,
    witness_bytes: usize,
) -> (usize, usize) {
    let inputs_size = selected_utxos.iter().fold(0usize, |size, utxo| {
        size.saturating_add(48 + 4 + 4)
            .saturating_add(utxo.locking_script.len())
    });
    wallet_spend_sizes_from_input_bytes(
        inputs_size,
        recipient_output_count,
        recipient_script_bytes,
        change_output_count,
        change_script_bytes,
        witness_bytes,
    )
}

fn wallet_spend_sizes_from_input_bytes(
    inputs_size: usize,
    recipient_output_count: usize,
    recipient_script_bytes: usize,
    change_output_count: usize,
    change_script_bytes: usize,
    witness_bytes: usize,
) -> (usize, usize) {
    let recipient_outputs_size = recipient_output_count
        .saturating_mul(8 + 4)
        .saturating_add(recipient_script_bytes);
    let change_outputs_size = change_output_count
        .saturating_mul(8 + 4)
        .saturating_add(change_script_bytes);
    let base_size_bytes = 14usize
        .saturating_add(inputs_size)
        .saturating_add(recipient_outputs_size)
        .saturating_add(change_outputs_size);
    let raw_size_bytes = base_size_bytes
        .saturating_add(2 + 4)
        .saturating_add(witness_bytes);
    let vsize_bytes =
        vsize_from_weight(weight_from_base_and_total(base_size_bytes, raw_size_bytes));
    (raw_size_bytes, vsize_bytes)
}

fn wallet_placeholder_witness_size(
    input_count: usize,
    signer_group_count: usize,
    profile: WalletProfile,
) -> usize {
    let signer_material_bytes = match profile {
        WalletProfile::StandardFalcon512 => {
            FALCON_512_SIGNATURE_BYTES.saturating_add(FALCON_512_PUBLIC_KEY_BYTES)
        }
        WalletProfile::HashSlhDsaShake128s => {
            SLH_DSA_SHAKE_128S_SIGNATURE_BYTES.saturating_add(SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES)
        }
    };
    16usize
        .saturating_add(signer_material_bytes)
        .saturating_add(input_count.saturating_mul(4 + 2 + 16))
        .saturating_add(
            signer_group_count
                .saturating_sub(1)
                .saturating_mul(12usize.saturating_add(signer_material_bytes)),
        )
}

fn requested_fee_atoms_for_sizes(
    raw_size_bytes: usize,
    vsize_bytes: usize,
    fee_rate_atoms_per_vbyte: Option<u64>,
    profile: WalletProfile,
) -> Result<u64, WalletSpendBuildError> {
    let minimum_fee = atho_core::consensus::tx_policy::minimum_required_fee_atoms_for_profile_sizes(
        raw_size_bytes,
        vsize_bytes,
        profile == WalletProfile::HashSlhDsaShake128s,
    );
    let Some(fee_rate) = fee_rate_atoms_per_vbyte else {
        return Ok(minimum_fee);
    };
    if fee_rate == 0 {
        return Ok(minimum_fee);
    }
    if fee_rate < MIN_TX_FEE_PER_VBYTE_ATOMS {
        return Err(WalletSpendBuildError::FeeRateBelowMinimum {
            requested_atoms_per_vbyte: fee_rate,
            minimum_atoms_per_vbyte: MIN_TX_FEE_PER_VBYTE_ATOMS,
        });
    }
    Ok(minimum_fee.max((vsize_bytes.max(1) as u64).saturating_mul(fee_rate)))
}

impl Wallet {
    fn build_spend_transaction_from_parts(
        selected_utxos: &[WalletSpendUtxo],
        version: u16,
        recipient_outputs: &[WalletSpendRecipient],
        change_outputs: &[(u64, Vec<u8>)],
        lock_time: u32,
    ) -> Transaction {
        let mut outputs = Vec::with_capacity(recipient_outputs.len() + change_outputs.len());
        outputs.extend(recipient_outputs.iter().map(|recipient| TxOutput {
            value_atoms: recipient.amount_atoms,
            locking_script: recipient.locking_script.clone(),
        }));
        for (change_atoms, change_script) in change_outputs {
            outputs.push(TxOutput {
                value_atoms: *change_atoms,
                locking_script: change_script.clone(),
            });
        }

        let mut inputs = Vec::with_capacity(selected_utxos.len());
        inputs.extend(selected_utxos.iter().map(|utxo| TxInput {
            previous_txid: utxo.previous_txid,
            output_index: utxo.output_index,
            unlocking_script: utxo.locking_script.clone(),
        }));

        Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            witness: vec![],
        }
    }

    fn signer_input_groups(
        &self,
        selected_utxos: &[WalletSpendUtxo],
    ) -> Result<Vec<WalletSignerInputGroup>, WalletSpendBuildError> {
        let mut grouped_inputs = BTreeMap::<Vec<u8>, Vec<u32>>::new();
        for (input_index, utxo) in selected_utxos.iter().enumerate() {
            if !is_canonical_payment_locking_script(utxo.locking_script.as_slice()) {
                return Err(WalletSpendBuildError::NonCanonicalLockingScript);
            }
            grouped_inputs
                .entry(utxo.locking_script.clone())
                .or_default()
                .push(input_index as u32);
        }

        let mut groups = Vec::with_capacity(grouped_inputs.len());
        for (locking_script, input_indexes) in grouped_inputs {
            let address = self
                .address_for_locking_script(&locking_script)
                .or_else(|| self.discovered_address_for_payment_digest(&locking_script))
                .ok_or(WalletSpendBuildError::InputOwnershipMismatch)?;
            if address.profile != self.profile {
                return Err(WalletSpendBuildError::InputOwnershipMismatch);
            }
            groups.push(WalletSignerInputGroup {
                address,
                input_indexes,
            });
        }
        groups.sort_by_key(|group| group.input_indexes.first().copied().unwrap_or(u32::MAX));
        Ok(groups)
    }

    fn build_signed_spend_transaction_from_parts(
        &self,
        selected_utxos: &[WalletSpendUtxo],
        transaction_header: (u16, u32),
        recipient_outputs: &[WalletSpendRecipient],
        change_outputs: &[(u64, Vec<u8>)],
        session: &WalletSigningSession,
        progress: &(impl Fn(WalletSigningProgress) + Sync),
    ) -> Result<Transaction, WalletSpendBuildError> {
        let (version, lock_time) = transaction_header;
        let mut tx = Self::build_spend_transaction_from_parts(
            selected_utxos,
            version,
            recipient_outputs,
            change_outputs,
            lock_time,
        );
        let txid = tx.txid();
        let signer_input_groups = self.signer_input_groups(selected_utxos)?;
        let input_index_group_refs = signer_input_groups
            .iter()
            .map(|group| group.input_indexes.as_slice())
            .collect::<Vec<_>>();
        let signing_digests = match self.profile {
            WalletProfile::StandardFalcon512 => transaction_signing_digests_for_input_index_groups(
                self.network,
                &tx,
                &input_index_group_refs,
            ),
            WalletProfile::HashSlhDsaShake128s => {
                slh_transaction_signing_digests_for_input_index_groups(
                    self.network,
                    &tx,
                    &input_index_group_refs,
                )
            }
        };
        let mut signer_groups = self.sign_input_groups_controlled(
            signer_input_groups,
            signing_digests,
            &txid,
            true,
            session,
            progress,
        )?;
        signer_groups.sort_by_key(|group| {
            group
                .input_refs
                .first()
                .map(|input_ref| input_ref.input_index)
                .unwrap_or(u32::MAX)
        });
        let mut signer_groups = signer_groups.into_iter();
        let primary_group = signer_groups
            .next()
            .ok_or(WalletSpendBuildError::InputOwnershipMismatch)?;
        tx.witness = TxWitness {
            signature: primary_group.signature,
            pubkey: primary_group.pubkey,
            input_refs: primary_group.input_refs,
            additional_signers: signer_groups.collect(),
        }
        .canonical_bytes();
        let witness_root = tx.witness_commitment_hash();
        let mut witness = tx
            .witness_payload()
            .ok_or(WalletSpendBuildError::SigningFailed(String::from(
                "invalid staged witness payload",
            )))?;
        witness.for_each_input_ref_mut(|input_ref| {
            input_ref.witness_commit_ref =
                derive_witness_commit_ref(&txid, &witness_root, input_ref.input_index);
        });
        tx.witness = witness.canonical_bytes();
        Ok(tx)
    }

    #[cfg(test)]
    fn sign_input_groups(
        &self,
        groups: Vec<WalletSignerInputGroup>,
        digests: Vec<[u8; 48]>,
        txid: &[u8; 48],
        parallel: bool,
    ) -> Result<Vec<WitnessSignerGroup>, WalletSpendBuildError> {
        self.sign_input_groups_controlled(
            groups,
            digests,
            txid,
            parallel,
            &WalletSigningSession::default(),
            &|_| {},
        )
    }

    pub(crate) fn sign_input_groups_controlled(
        &self,
        groups: Vec<WalletSignerInputGroup>,
        digests: Vec<[u8; 48]>,
        txid: &[u8; 48],
        parallel: bool,
        session: &WalletSigningSession,
        progress: &(impl Fn(WalletSigningProgress) + Sync),
    ) -> Result<Vec<WitnessSignerGroup>, WalletSpendBuildError> {
        #[cfg(not(target_arch = "wasm32"))]
        use std::time::Instant;
        #[cfg(target_arch = "wasm32")]
        use web_time::Instant;
        session.control.check()?;
        if groups.len() != digests.len() {
            return Err(WalletSpendBuildError::SigningFailed(
                "signer/digest count mismatch".into(),
            ));
        }
        let metrics = std::sync::Mutex::new(WalletSigningProgress {
            total: groups.len(),
            ..Default::default()
        });
        progress(*metrics.lock().unwrap_or_else(|p| p.into_inner()));
        let sign_group = |(group, digest): (WalletSignerInputGroup, [u8; 48])| {
            session.control.check()?;
            let started = Instant::now();
            let (keypair, reused) = session.key(self, group.address.path)?;
            let derivation_time = started.elapsed();
            session.control.check()?;
            let started = Instant::now();
            let sig_bytes = keypair
                .sign_transaction(&digest)
                .map_err(|err| WalletSpendBuildError::SigningFailed(err.to_string()))?;
            let signing_time = started.elapsed();
            let public_key = keypair.public_key_bytes().to_vec();
            drop(keypair);
            session.control.check()?;
            let report = {
                let mut metrics = metrics.lock().unwrap_or_else(|p| p.into_inner());
                metrics.completed += 1;
                metrics.derivation_time += derivation_time;
                metrics.signing_time += signing_time;
                metrics.reused_keys += usize::from(reused);
                metrics.derived_keys += usize::from(!reused);
                *metrics
            };
            progress(report);
            Ok(WitnessSignerGroup {
                signature: sig_bytes.clone(),
                pubkey: public_key,
                input_refs: group
                    .input_indexes
                    .iter()
                    .map(|input_index| WitnessInputRef {
                        input_index: *input_index,
                        sig_ref_short: derive_sig_ref_short(txid, &sig_bytes, *input_index),
                        witness_commit_ref: [0; 16],
                    })
                    .collect(),
            })
        };
        if parallel && groups.len() > 1 {
            if let Some(pool) = payment_signing_pool() {
                // Indexed zip/collect preserves canonical signer order even
                // when workers finish out of order. Every key remains local
                // to one task and is dropped/wiped there, including errors.
                let result = pool.install(|| {
                    groups
                        .into_par_iter()
                        .zip(digests.into_par_iter())
                        .map(sign_group)
                        .collect()
                });
                session.control.check()?;
                return result;
            }
        }
        let result = groups.into_iter().zip(digests).map(sign_group).collect();
        session.control.check()?;
        result
    }
}

fn derive_sig_ref_short(txid: &[u8; 48], signature: &[u8], input_index: u32) -> [u8; 2] {
    let mut preimage = Vec::with_capacity(
        b"ATHO_SIG_REF_SHORT_V1".len() + txid.len() + signature.len() + core::mem::size_of::<u32>(),
    );
    preimage.extend_from_slice(b"ATHO_SIG_REF_SHORT_V1");
    preimage.extend_from_slice(txid);
    preimage.extend_from_slice(signature);
    preimage.extend_from_slice(&input_index.to_be_bytes());
    let digest = sha3_256(&preimage);
    [digest[0], digest[1]]
}

fn derive_witness_commit_ref(
    txid: &[u8; 48],
    block_witness_root: &[u8; 48],
    input_index: u32,
) -> [u8; 16] {
    let mut preimage = Vec::with_capacity(
        b"ATHO_WITNESS_COMMIT_REF_V1".len()
            + txid.len()
            + core::mem::size_of::<u32>()
            + block_witness_root.len(),
    );
    preimage.extend_from_slice(b"ATHO_WITNESS_COMMIT_REF_V1");
    preimage.extend_from_slice(txid);
    preimage.extend_from_slice(&input_index.to_be_bytes());
    preimage.extend_from_slice(block_witness_root);
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedWalletState {
    // Runtime metadata encoded by the explicitly marked datafile envelope;
    // skipping it here preserves the original V1 branch bincode representation.
    #[serde(skip)]
    pub restricted_profile: Option<WalletProfile>,
    pub profile: WalletProfile,
    pub wallet_seed: [u8; 32],
    pub slh_wallet_seed: Option<Vec<u8>>,
    pub mnemonic: Option<MnemonicPhrase>,
    pub next_receive_index: u32,
    pub next_change_index: u32,
    pub restore_gap_limit: u32,
    pub snapshot: WalletSnapshot,
    pub address_book: Vec<crate::address_book::AddressRecord>,
    pub receive_queue: Vec<DerivationPath>,
    pub change_queue: Vec<DerivationPath>,
    /// One independently encoded inactive branch; nested branches are rejected.
    pub alternate: Option<PersistedBranchBytes>,
}

impl std::fmt::Debug for PersistedWalletState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedWalletState")
            .field("profile", &self.profile)
            .field("restricted_profile", &self.restricted_profile)
            .field("key_material", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Encoded branches contain a copy of the master seed. Keep bincode's Vec
/// wire representation, but wipe it on every normal/error/unwind exit path.
#[derive(
    Clone, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(transparent)]
pub(crate) struct PersistedBranchBytes(Vec<u8>);
impl std::ops::Deref for PersistedBranchBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl From<Vec<u8>> for PersistedBranchBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
impl std::fmt::Debug for PersistedBranchBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersistedBranchBytes(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::verify_signed_message;
    use crate::mnemonic::{MnemonicLength, MnemonicPhrase};
    use atho_core::address::{decode_base56_address, decode_payment_address};
    use atho_core::constants::{SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_LOCK_BYTES};
    use sha2::{Digest, Sha512};
    use std::collections::BTreeSet;

    const RECOVERY_CASES_PER_WORD_COUNT: usize = 100;
    const RECOVERY_LENGTHS: [MnemonicLength; 3] = [
        MnemonicLength::Words12,
        MnemonicLength::Words24,
        MnemonicLength::Words48,
    ];
    const RECOVERY_NETWORKS: [Network; 4] = [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ];

    fn phrase() -> MnemonicPhrase {
        MnemonicPhrase::from_entropy(&[0u8; 32], MnemonicLength::Words24).unwrap()
    }

    fn large_payment_fixture(hash: bool, count: usize) -> (Wallet, WalletSpendRequest) {
        let wallet = if hash {
            Wallet::from_slh_seed(HashWalletSeed([0x72; 64]), Network::Regnet)
        } else {
            Wallet::from_seed(WalletSeed([0x72; 32]), Network::Regnet)
        };
        let addresses = (0..count)
            .map(|index| {
                wallet.address_for_path(DerivationPath {
                    account: 0,
                    kind: AddressKind::Receive,
                    index: index as u32,
                })
            })
            .collect::<Vec<_>>();
        let inputs = addresses
            .iter()
            .enumerate()
            .flat_map(|(index, address)| {
                (0..2).map(move |output_index| {
                    let mut txid = [0x73; 48];
                    txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
                    WalletSpendUtxo {
                        previous_txid: txid,
                        output_index,
                        value_atoms: 1_000_000,
                        locking_script: address.locking_script.clone(),
                    }
                })
            })
            .collect::<Vec<_>>();
        let total = inputs.len() as u64 * 1_000_000;
        let request = WalletSpendRequest {
            selected_utxos: inputs,
            recipient_digest: addresses[0].payment_digest,
            amount_atoms: total,
            recipient_outputs: vec![WalletSpendRecipient {
                locking_script: addresses[0].locking_script.clone(),
                amount_atoms: total,
            }],
            include_fee_in_total: true,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: None,
            change_locking_script: None,
            change_locking_scripts: vec![],
        };
        (wallet, request)
    }

    #[test]
    fn large_payment_parallel_signing_preserves_order_fees_and_consensus_both_profiles() {
        for hash in [false, true] {
            let (wallet, request) = large_payment_fixture(hash, 4);
            let inputs = request.selected_utxos.clone();
            let expected = wallet
                .build_unsigned_payment_transaction(request.clone())
                .unwrap();
            let built = wallet.build_signed_payment_transaction(request).unwrap();
            assert_eq!(built.transaction.txid(), expected.transaction.txid());
            assert_eq!(built.fee_atoms, expected.fee_atoms);
            let witness = built.transaction.witness_payload().unwrap();
            let mut first_indexes = vec![witness.input_refs[0].input_index];
            first_indexes.extend(
                witness
                    .additional_signers
                    .iter()
                    .map(|g| g.input_refs[0].input_index),
            );
            assert_eq!(first_indexes, vec![0, 2, 4, 6]);
            atho_storage::validation::validate_transaction_with_context(
                &built.transaction,
                built.fee_atoms,
                Network::Regnet,
                20,
                |txid, index| {
                    inputs
                        .iter()
                        .find(|input| &input.previous_txid == txid && input.output_index == index)
                        .map(|input| {
                            atho_storage::utxo::UtxoEntry::new(
                                Network::Regnet,
                                input.previous_txid,
                                input.output_index,
                                input.value_atoms,
                                input.locking_script.clone(),
                                1,
                                false,
                            )
                        })
                },
            )
            .unwrap();
            // Do not silently truncate a signer list if digest generation ever
            // regresses. Failure happens before key derivation/signing.
            let groups = wallet.signer_input_groups(&inputs).unwrap();
            assert!(wallet
                .sign_input_groups(groups, vec![], &built.transaction.txid(), true)
                .is_err());
            let counts = wallet
                .estimate_canonical_spend_shape(inputs.len(), 4, 1, 0, None)
                .unwrap();
            let full = wallet.estimate_spend_size(&inputs, 1, 0, None).unwrap();
            assert_eq!(counts.raw_size_bytes, full.raw_size_bytes);
            assert_eq!(counts.vsize_bytes, full.vsize_bytes);
            assert_eq!(counts.estimated_fee_atoms, built.fee_atoms);
            if let Some(pool) = payment_signing_pool() {
                assert!((2..=4).contains(&pool.current_num_threads()));
            }
        }
    }

    #[test]
    fn signer_aware_planning_reduces_fees_without_linking_more_addresses() {
        for hash in [false, true] {
            let (wallet, request) = large_payment_fixture(hash, 3);
            let mut inputs = Vec::new();
            for index in 0..3 {
                let mut input = request.selected_utxos[0].clone();
                input.output_index = index;
                input.value_atoms = 4_000;
                inputs.push(input);
            }
            for source in [2, 4] {
                let mut input = request.selected_utxos[source].clone();
                input.value_atoms = 6_000;
                inputs.push(input);
            }
            let recipient = WalletSpendRecipient {
                amount_atoms: 10_000,
                ..request.recipient_outputs[0].clone()
            };
            let baseline = wallet
                .plan_single_recipient_batches_ordered(
                    &inputs,
                    recipient.clone(),
                    true,
                    None,
                    false,
                    MAX_TRANSACTION_RAW_BYTES,
                )
                .unwrap();
            let optimized = wallet
                .plan_single_recipient_batches(&inputs, recipient, true, None)
                .unwrap();
            assert_eq!(optimized.chunks[0].estimate.signer_group_count, 1);
            assert!(optimized.estimated_total_fee_atoms < baseline.estimated_total_fee_atoms);
            assert_eq!(optimized.chunks[0].selected_utxos.len(), 3);
        }
    }

    #[test]
    fn payment_session_reuses_only_repeated_paths_and_clears_both_profiles() {
        for hash in [false, true] {
            let (wallet, request) = large_payment_fixture(hash, 2);
            let mut second = request.clone();
            for input in &mut second.selected_utxos {
                input.output_index += 100;
            }
            let control = PaymentControl::default();
            let session = wallet
                .signing_session_for_requests([&request, &second], control.clone())
                .unwrap();
            let mut invalid_request = request.clone();
            invalid_request.selected_utxos.clear();
            let reports = std::sync::Mutex::new(Vec::new());
            let first = wallet
                .build_signed_payment_transaction_with_session(
                    request,
                    &session,
                    |_| {},
                    |p| reports.lock().unwrap().push(p),
                )
                .unwrap();
            let report = *reports.lock().unwrap().last().unwrap();
            assert_eq!((report.derived_keys, report.reused_keys), (2, 0));
            eprintln!("operation-local derivation: hash={hash}, part=1, derived={}, reused={}, aggregate_derivation_ms={:.2}, aggregate_signing_ms={:.2}", report.derived_keys, report.reused_keys, report.derivation_time.as_secs_f64()*1000.0, report.signing_time.as_secs_f64()*1000.0);
            let second = wallet
                .build_signed_payment_transaction_with_session(
                    second,
                    &session,
                    |_| {},
                    |p| reports.lock().unwrap().push(p),
                )
                .unwrap();
            let report = *reports.lock().unwrap().last().unwrap();
            assert_eq!((report.derived_keys, report.reused_keys), (0, 2));
            eprintln!("operation-local derivation: hash={hash}, part=2, derived={}, reused={}, aggregate_derivation_ms={:.2}, aggregate_signing_ms={:.2}", report.derived_keys, report.reused_keys, report.derivation_time.as_secs_f64()*1000.0, report.signing_time.as_secs_f64()*1000.0);
            assert_ne!(first.transaction.txid(), second.transaction.txid());
            let path = DerivationPath {
                account: 0,
                kind: AddressKind::Receive,
                index: 0,
            };
            let (key, reused) = session.key(&wallet, path).unwrap();
            assert!(reused);
            let weak = Arc::downgrade(&key);
            drop(key);
            assert!(wallet
                .build_signed_payment_transaction_with_session(
                    invalid_request,
                    &session,
                    |_| {},
                    |_| {}
                )
                .is_err());
            assert!(
                weak.upgrade().is_none(),
                "failed attempts must drop cached key owners"
            );
            let (key, reused) = session.key(&wallet, path).unwrap();
            assert!(!reused);
            let weak = Arc::downgrade(&key);
            drop(key);
            session.clear_keys();
            assert!(
                weak.upgrade().is_none(),
                "clearing drops the final cached key owner"
            );
            assert!(!format!("{session:?}").contains("72"));
            assert!(control.begin_broadcast());
            assert!(
                session.key(&wallet, path).is_err(),
                "sealed sessions cannot derive more keys"
            );
        }
    }

    #[test]
    fn payment_cancellation_never_returns_a_partially_signed_transaction() {
        let (wallet, request) = large_payment_fixture(false, 4);
        let control = PaymentControl::default();
        let session = wallet
            .signing_session_for_requests([&request], control.clone())
            .unwrap();
        let result = wallet.build_signed_payment_transaction_with_session(
            request,
            &session,
            |_| {},
            |progress| {
                if progress.completed == 1 {
                    control.cancel();
                }
            },
        );
        assert!(matches!(result, Err(WalletSpendBuildError::Cancelled)));
        assert!(!control.begin_broadcast());
        for hash in [false, true] {
            let (wallet, request) = large_payment_fixture(hash, 1);
            let session = WalletSigningSession::default();
            assert!(session.control.cancel());
            assert!(matches!(
                wallet.build_signed_payment_transaction_with_session(
                    request,
                    &session,
                    |_| panic!("cancel before preparation"),
                    |_| panic!("cancel before signing")
                ),
                Err(WalletSpendBuildError::Cancelled)
            ));
        }
    }

    #[test]
    fn offline_parallel_signing_and_large_single_tx_verification_both_profiles() {
        for hash in [false, true] {
            let (wallet, mut request) = large_payment_fixture(hash, 8);
            let previous = Transaction {
                version: 1,
                inputs: vec![],
                outputs: request
                    .selected_utxos
                    .iter()
                    .map(|input| TxOutput {
                        value_atoms: input.value_atoms,
                        locking_script: input.locking_script.clone(),
                    })
                    .collect(),
                lock_time: 0,
                witness: vec![],
            };
            for (index, input) in request.selected_utxos.iter_mut().enumerate() {
                input.previous_txid = previous.txid();
                input.output_index = index as u32;
            }
            let selected = request.selected_utxos.clone();
            let unsigned = wallet.build_unsigned_payment_transaction(request).unwrap();
            let mut psat = crate::psat::Psat::from_unsigned_spend_with_prevouts(
                &wallet,
                unsigned,
                &selected,
                vec![previous; selected.len()],
                20,
            )
            .unwrap();
            let cancelled = WalletSigningSession::default();
            cancelled.control.cancel();
            assert!(psat
                .sign_with_wallet_controlled(&wallet, &cancelled, |_| panic!("cancelled"))
                .is_err());
            assert!(psat.signatures.is_empty());
            let reports = std::sync::Mutex::new(Vec::new());
            assert_eq!(
                psat.sign_with_wallet_controlled(
                    &wallet,
                    &WalletSigningSession::default(),
                    |report| reports.lock().unwrap().push(report)
                )
                .unwrap(),
                8
            );
            let report = *reports.lock().unwrap().last().unwrap();
            assert_eq!(
                (report.completed, report.total, report.derived_keys),
                (8, 8, 8)
            );
            let transaction = psat.finalize().unwrap();
            atho_storage::validation::validate_transaction_with_context(
                &transaction,
                psat.fee_atoms().unwrap(),
                wallet.network,
                20,
                |txid, index| {
                    selected
                        .iter()
                        .find(|input| input.previous_txid == *txid && input.output_index == index)
                        .map(|input| {
                            atho_storage::utxo::UtxoEntry::new(
                                wallet.network,
                                input.previous_txid,
                                input.output_index,
                                input.value_atoms,
                                input.locking_script.clone(),
                                1,
                                false,
                            )
                        })
                },
            )
            .unwrap();
            let mut corrupt = transaction.clone();
            let mut witness = corrupt.witness_payload().unwrap();
            let last = witness.additional_signers.last_mut().unwrap();
            last.signature[0] ^= 1;
            for input in &mut last.input_refs {
                input.sig_ref_short =
                    derive_sig_ref_short(&corrupt.txid(), &last.signature, input.input_index);
            }
            // Repair public reference commitments, so rejection must reach
            // cryptographic verification rather than stop at stale references.
            corrupt.witness = witness.canonical_bytes();
            let root = corrupt.witness_commitment_hash();
            witness.for_each_input_ref_mut(|input| {
                input.witness_commit_ref =
                    derive_witness_commit_ref(&corrupt.txid(), &root, input.input_index);
            });
            corrupt.witness = witness.canonical_bytes();
            assert!(atho_storage::validation::verify_transaction_signature(
                &corrupt,
                wallet.network
            )
            .is_err());
            assert!(atho_storage::validation::verify_transaction_signature(
                &corrupt,
                wallet.network
            )
            .is_err());
        }
    }

    #[test]
    #[ignore = "manual serial/parallel payment-signing and planning benchmark"]
    fn large_payment_signing_benchmark_both_profiles() {
        use std::time::Instant;
        for hash in [false, true] {
            let (wallet, request) = large_payment_fixture(hash, 8);
            let planning_inputs = (0..MAX_STANDARD_INPUTS)
                .map(|index| {
                    let mut input =
                        request.selected_utxos[index % request.selected_utxos.len()].clone();
                    input.previous_txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
                    input.output_index = 0;
                    input
                })
                .collect::<Vec<_>>();
            let start = Instant::now();
            for end in 1..=planning_inputs.len() {
                std::hint::black_box(
                    wallet
                        .estimate_spend_size(&planning_inputs[..end], 1, 0, None)
                        .unwrap(),
                );
            }
            let old_prefix_time = start.elapsed();
            let start = Instant::now();
            let plan = wallet
                .plan_single_recipient_batches(
                    &planning_inputs,
                    WalletSpendRecipient {
                        locking_script: request.recipient_outputs[0].locking_script.clone(),
                        amount_atoms: planning_inputs.len() as u64 * 1_000_000,
                    },
                    true,
                    None,
                )
                .unwrap();
            let plan_time = start.elapsed();
            assert_eq!(plan.chunks.len(), 1);
            assert_eq!(plan.chunks[0].selected_utxos.len(), planning_inputs.len());
            assert_eq!(
                plan.estimated_total_fee_atoms,
                wallet
                    .estimate_spend_size(&planning_inputs, 1, 0, None)
                    .unwrap()
                    .estimated_fee_atoms
            );
            eprintln!("payment planning: hash={hash}, inputs={}, old_prefix_requotes_ms={:.2}, new_complete_plan_ms={:.2}", planning_inputs.len(), old_prefix_time.as_secs_f64()*1000.0, plan_time.as_secs_f64()*1000.0);
            let unsigned = wallet
                .build_unsigned_payment_transaction(request.clone())
                .unwrap();
            let groups = wallet.signer_input_groups(&request.selected_utxos).unwrap();
            let refs = groups
                .iter()
                .map(|g| g.input_indexes.as_slice())
                .collect::<Vec<_>>();
            let digests = if hash {
                slh_transaction_signing_digests_for_input_index_groups(
                    wallet.network,
                    &unsigned.transaction,
                    &refs,
                )
            } else {
                transaction_signing_digests_for_input_index_groups(
                    wallet.network,
                    &unsigned.transaction,
                    &refs,
                )
            };
            for parallel in [false, true] {
                let start = Instant::now();
                let signed = wallet
                    .sign_input_groups(
                        groups.clone(),
                        digests.clone(),
                        &unsigned.transaction.txid(),
                        parallel,
                    )
                    .unwrap();
                let elapsed = start.elapsed();
                assert_eq!(signed.len(), groups.len());
                for (group, digest) in signed.iter().zip(&digests) {
                    let valid = if hash {
                        slh_dsa::verify_bytes(
                            AthoSignatureDomain::TransactionHash,
                            &group.pubkey,
                            digest,
                            &group.signature,
                        )
                    } else {
                        falcon::verify_bytes(
                            AthoSignatureDomain::Transaction,
                            &group.pubkey,
                            digest,
                            &group.signature,
                        )
                    }
                    .unwrap();
                    assert!(valid);
                }
                eprintln!("payment signing: hash={hash}, groups={}, parallel={parallel}, workers={}, elapsed_ms={:.2}", signed.len(), payment_signing_pool().map(|p| p.current_num_threads()).unwrap_or(1), elapsed.as_secs_f64()*1000.0);
            }
        }
    }

    #[test]
    fn slh_wallet_derivation_address_and_message_proof_are_deterministic() {
        let mnemonic = phrase();
        let mut wallet = Wallet::from_mnemonic_with_profile(
            mnemonic.clone(),
            "slh-passphrase",
            Network::Regnet,
            WalletProfile::HashSlhDsaShake128s,
        );
        let first = wallet.checkout_receive_address();
        assert_eq!(wallet.profile, WalletProfile::HashSlhDsaShake128s);
        assert!(first.address.starts_with('R'));
        assert_eq!(first.public_key.len(), SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES);
        assert_eq!(first.locking_script.len(), SLH_LOCK_BYTES);
        assert_eq!(
            first.checksum,
            atho_core::address::slh_address_checksum_bytes(
                Network::Regnet,
                &first.locking_script[1..].try_into().unwrap(),
            )
        );
        let decoded = decode_payment_address(&first.address, Network::Regnet).unwrap();
        assert_eq!(decoded.locking_script, first.locking_script);

        let proof = wallet
            .sign_message_for_address(&first, "Atho Hash ownership proof")
            .expect("sign Hash message");
        let verified = verify_signed_message(&proof.to_armored()).expect("verify Hash message");
        assert_eq!(verified.message, b"Atho Hash ownership proof");

        let mut restored = Wallet::from_mnemonic_with_profile(
            mnemonic,
            "slh-passphrase",
            Network::Regnet,
            WalletProfile::HashSlhDsaShake128s,
        );
        assert_eq!(restored.checkout_receive_address(), first);
    }

    fn recovery_entropy(length: MnemonicLength, case: usize) -> Vec<u8> {
        let mut hasher = Sha512::new();
        hasher.update(b"ATHO_WALLET_RECOVERY_CAMPAIGN_V1");
        hasher.update((length.word_count() as u32).to_le_bytes());
        hasher.update((case as u32).to_le_bytes());
        hasher.finalize()[..length.entropy_bytes()].to_vec()
    }

    fn recovery_passphrase(case: usize) -> String {
        match case % 3 {
            0 => String::new(),
            1 => "atho-recovery-passphrase".to_string(),
            _ => format!("atho-recovery-case-{case}"),
        }
    }

    fn assert_wallet_recovery_case(length: MnemonicLength, case: usize) {
        let phrase = MnemonicPhrase::from_entropy(&recovery_entropy(length, case), length)
            .expect("build recovery phrase");
        let sentence = phrase.as_sentence();
        let parsed = MnemonicPhrase::parse(&sentence).expect("parse recovery phrase");
        let passphrase = recovery_passphrase(case);
        let root_seed = Zeroizing::new(parsed.root_seed(&passphrase));
        let expected_wallet_seed = sha3_256(root_seed.as_ref());
        let mut network_addresses = BTreeSet::new();

        for network in RECOVERY_NETWORKS {
            let reference = Wallet::from_seed(WalletSeed(expected_wallet_seed), network);
            let recovered = Wallet::restore_from_phrase(&sentence, &passphrase, network)
                .expect("restore wallet from phrase");

            assert_eq!(recovered.network, network);
            assert_eq!(
                recovered.mnemonic_sentence().as_deref(),
                Some(sentence.as_str())
            );
            assert_eq!(recovered.hd_wallet.seed(), &expected_wallet_seed);
            assert_eq!(recovered.next_indices(), reference.next_indices());
            assert_eq!(recovered.keypool_depths(), reference.keypool_depths());

            let paths = [
                DerivationPath {
                    account: 0,
                    kind: AddressKind::Receive,
                    index: case as u32,
                },
                DerivationPath {
                    account: 0,
                    kind: AddressKind::Change,
                    index: (RECOVERY_CASES_PER_WORD_COUNT - 1 - case) as u32,
                },
            ];

            for path in paths {
                let expected_address = reference.address_for_path(path);
                let recovered_address = recovered.address_for_path(path);
                assert_eq!(recovered_address, expected_address);

                let expected_keypair = reference.keypair_for_path(path);
                let recovered_keypair = recovered.keypair_for_path(path);
                assert_eq!(
                    recovered_keypair.public_key_bytes(),
                    expected_keypair.public_key_bytes()
                );
                assert_eq!(
                    recovered_keypair.secret_key_bytes(),
                    expected_keypair.secret_key_bytes()
                );
            }

            let receive = recovered.address_for_path(paths[0]);
            let (decoded_digest, decoded_network) =
                decode_base56_address(&receive.address).expect("decode recovered address");
            assert_eq!(decoded_digest, receive.payment_digest);
            assert_eq!(decoded_network, network);
            assert!(network_addresses.insert(receive.address.clone()));

            let message = format!(
                "Atho wallet recovery {} words case {} on {}",
                length.word_count(),
                case,
                network.id()
            );
            let proof = recovered
                .sign_message_for_address(&receive, &message)
                .expect("sign with recovered wallet");
            let verified = verify_signed_message(&proof.to_armored())
                .expect("verify recovered wallet signature");
            assert_eq!(verified.network, network);
            assert_eq!(verified.address, receive.address);
            assert_eq!(verified.message, message.as_bytes());
        }

        assert_eq!(network_addresses.len(), RECOVERY_NETWORKS.len());
    }

    #[test]
    fn wallet_restore_reproduces_deterministic_addresses() {
        let mut a = Wallet::from_mnemonic(phrase(), "", Network::Mainnet);
        let mut b =
            Wallet::restore_from_phrase(&phrase().as_sentence(), "", Network::Mainnet).unwrap();

        let a1 = a.checkout_receive_address();
        let b1 = b.checkout_receive_address();
        assert_eq!(a1.payment_digest, b1.payment_digest);
        assert_eq!(a1.checksum, b1.checksum);
        assert_eq!(a1.visible_prefix, 'A');
        assert_eq!(a1.address, b1.address);
        assert!(a1
            .hashed_public_key
            .starts_with(Network::Mainnet.internal_hpk_prefix()));
        let (decoded, network) = decode_base56_address(&a1.address).unwrap();
        assert_eq!(decoded, a1.payment_digest);
        assert_eq!(network, Network::Mainnet);
    }

    #[test]
    fn public_derivation_cache_reuses_addresses_without_secret_material() {
        let wallet = Wallet::from_seed(WalletSeed([0x31; 32]), Network::Regnet);
        let path = DerivationPath {
            account: 0,
            kind: AddressKind::Receive,
            index: 7,
        };
        let first = wallet.address_for_path(path);
        let second = wallet.address_for_path(path);
        assert_eq!(first, second);

        let cache = wallet
            .public_address_cache
            .read()
            .expect("public address cache");
        assert_eq!(cache.by_path.len(), 1);
        assert_eq!(cache.by_digest.get(&first.payment_digest), Some(&path));
        drop(cache);
        assert_eq!(
            wallet.address_for_payment_digest(&first.payment_digest),
            Some(first)
        );
    }

    #[test]
    fn discovery_cache_expands_deterministically_and_is_shared_by_clones() {
        let wallet = Wallet::from_seed(WalletSeed([0x32; 32]), Network::Regnet);
        let first = wallet.discovery_addresses_up_to(3);
        assert_eq!(first.len(), 6);
        let cloned = wallet.clone();
        let expanded = cloned.discovery_addresses_up_to(5);
        assert_eq!(expanded.len(), 10);
        assert_eq!(&expanded[..first.len()], first.as_slice());
        assert_eq!(
            wallet
                .public_address_cache
                .read()
                .expect("public address cache")
                .by_path
                .len(),
            10
        );
    }

    #[test]
    fn discovery_derivation_can_cancel_before_queued_key_work() {
        let wallet = Wallet::from_seed(WalletSeed([0x33; 32]), Network::Regnet);
        let addresses = wallet.discovery_addresses_up_to_while(1_000, || true);
        assert!(addresses.is_empty());
        assert!(wallet
            .public_address_cache
            .read()
            .expect("public address cache")
            .by_path
            .is_empty());
    }

    #[test]
    fn wallet_restore_preserves_derivation_sequence() {
        let mut original = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let first_receive = original.checkout_receive_address();
        let second_receive = original.checkout_receive_address();
        let first_change = original.checkout_change_address();

        let mut restored =
            Wallet::restore_from_phrase(&phrase().as_sentence(), "", Network::Regnet).unwrap();
        assert_eq!(
            restored.checkout_receive_address().address,
            first_receive.address
        );
        assert_eq!(
            restored.checkout_receive_address().address,
            second_receive.address
        );
        assert_eq!(
            restored.checkout_change_address().address,
            first_change.address
        );
    }

    #[test]
    fn wallet_uses_restore_gap_limit_and_keypool_checkout() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Testnet);
        assert_eq!(wallet.restore_gap_limit(), DEFAULT_RESTORE_GAP_LIMIT);
        assert_eq!(wallet.snapshot.receive_count, 0);
        assert_eq!(wallet.snapshot.change_count, 0);

        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        assert_ne!(first.payment_digest, second.payment_digest);
        assert!(first
            .hashed_public_key
            .starts_with(Network::Testnet.internal_hpk_prefix()));
        assert_eq!(wallet.snapshot.receive_count, 2);
        assert_eq!(wallet.address_book.len(), 2);
        assert!(first.address.starts_with('T'));
    }

    #[test]
    fn exhausted_checkout_is_fallible_and_preserves_wallet_state() {
        for hash in [false, true] {
            let mut wallet = if hash {
                Wallet::from_slh_seed(HashWalletSeed([0xb3; 64]), Network::Regnet)
            } else {
                Wallet::from_seed(WalletSeed([0xb3; 32]), Network::Regnet)
            };
            wallet.keypool = Keypool::new();
            wallet.hd_wallet = if hash {
                HdWallet::with_slh_counters(HashWalletSeed([0xb3; 64]), u32::MAX, u32::MAX)
            } else {
                HdWallet::with_counters(WalletSeed([0xb3; 32]), u32::MAX, u32::MAX)
            };
            let before = wallet.capture_state();
            for _ in 0..2 {
                assert_eq!(
                    wallet.try_checkout_receive_address_with_label(Some("new".into())),
                    Err(AddressExhausted)
                );
                assert_eq!(
                    wallet.try_checkout_change_address_with_label(None),
                    Err(AddressExhausted)
                );
                assert_eq!(wallet.capture_state(), before);
            }
        }
    }

    #[test]
    fn wallet_prefills_keypool_and_exposes_receive_preview() {
        let wallet = Wallet::from_seed(WalletSeed([5; 32]), Network::Mainnet);
        let receive_preview = wallet.receive_addresses(100);
        let (receive_queue, change_queue) = wallet.keypool.snapshot();
        assert_eq!(receive_preview.len(), 100);
        assert_eq!(receive_preview[0].path.kind, AddressKind::Receive);
        assert_eq!(receive_preview[0].path.index, 0);
        assert_eq!(receive_queue.len(), crate::keypool::KEYPOOL_TARGET_SIZE);
        assert_eq!(change_queue.len(), crate::keypool::KEYPOOL_TARGET_SIZE);
    }

    #[test]
    fn wallet_discovery_addresses_include_restore_window() {
        let wallet = Wallet::from_seed(WalletSeed([7; 32]), Network::Regnet);
        let discovery = wallet.discovery_addresses_up_to(4);

        assert!(discovery.len() >= 8);
        assert_eq!(discovery[0].path.kind, AddressKind::Receive);
        assert_eq!(discovery[0].path.index, 0);
        assert_eq!(discovery[1].path.kind, AddressKind::Change);
        assert_eq!(discovery[1].path.index, 0);
        assert_eq!(discovery[2].path.kind, AddressKind::Receive);
        assert_eq!(discovery[2].path.index, 1);
        assert!(discovery
            .iter()
            .any(|address| address.path.kind == AddressKind::Change));
    }

    #[test]
    fn wallet_restore_and_preview_are_stable_for_same_phrase() {
        let phrase = phrase();
        let a = Wallet::from_mnemonic(phrase.clone(), "pass", Network::Regnet);
        let b = Wallet::restore_from_phrase(&phrase.as_sentence(), "pass", Network::Regnet)
            .expect("wallet restore");
        assert_eq!(a.receive_addresses(100), b.receive_addresses(100));
    }

    #[test]
    fn wallet_generated_receive_addresses_follow_checked_out_history() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Testnet);
        assert!(wallet.generated_receive_addresses(4).is_empty());

        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let preview = wallet.generated_receive_addresses(4);

        assert_eq!(preview.len(), 2);
        assert_eq!(preview[0].address, first.address);
        assert_eq!(preview[1].address, second.address);
    }

    #[test]
    fn wallet_reports_generated_and_reserved_index_tips() {
        let mut wallet = Wallet::from_seed(WalletSeed([3; 32]), Network::Mainnet);

        let (receive_depth, change_depth) = wallet.keypool_depths();
        assert_eq!(receive_depth, crate::keypool::KEYPOOL_TARGET_SIZE);
        assert_eq!(change_depth, crate::keypool::KEYPOOL_TARGET_SIZE);
        assert_eq!(
            wallet.highest_reserved_indices(),
            (
                Some((crate::keypool::KEYPOOL_TARGET_SIZE - 1) as u32),
                Some((crate::keypool::KEYPOOL_TARGET_SIZE - 1) as u32)
            )
        );
        assert_eq!(wallet.highest_generated_indices(), (None, None));

        let receive = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();

        assert_eq!(
            wallet.highest_generated_indices(),
            (Some(receive.path.index), Some(change.path.index))
        );
        assert_eq!(
            wallet.next_indices(),
            (
                crate::keypool::KEYPOOL_TARGET_SIZE as u32 + 1,
                crate::keypool::KEYPOOL_TARGET_SIZE as u32 + 1
            )
        );
    }

    #[test]
    fn wallet_restore_reproduces_first_hundred_receive_and_change_addresses() {
        let phrase = phrase();
        let mut original = Wallet::from_mnemonic(phrase.clone(), "pass", Network::Mainnet);
        let mut restored =
            Wallet::restore_from_phrase(&phrase.as_sentence(), "pass", Network::Mainnet)
                .expect("wallet restore");

        let original_receive: Vec<String> = (0..100)
            .map(|_| original.checkout_receive_address().address)
            .collect();
        let restored_receive: Vec<String> = (0..100)
            .map(|_| restored.checkout_receive_address().address)
            .collect();
        assert_eq!(original_receive, restored_receive);

        let original_change: Vec<String> = (0..100)
            .map(|_| original.checkout_change_address().address)
            .collect();
        let restored_change: Vec<String> = (0..100)
            .map(|_| restored.checkout_change_address().address)
            .collect();
        assert_eq!(original_change, restored_change);
    }

    #[test]
    #[ignore = "release-scale 1,200-wallet mnemonic recovery campaign"]
    fn wallet_recovery_campaign_100_of_100_per_word_count_and_network() {
        let cases = RECOVERY_LENGTHS
            .into_iter()
            .flat_map(|length| (0..RECOVERY_CASES_PER_WORD_COUNT).map(move |case| (length, case)))
            .collect::<Vec<_>>();

        cases
            .into_par_iter()
            .for_each(|(length, case)| assert_wallet_recovery_case(length, case));

        eprintln!(
            "wallet recovery campaign passed: {} phrases, {} networks, {} recoveries",
            RECOVERY_LENGTHS.len() * RECOVERY_CASES_PER_WORD_COUNT,
            RECOVERY_NETWORKS.len(),
            RECOVERY_LENGTHS.len() * RECOVERY_CASES_PER_WORD_COUNT * RECOVERY_NETWORKS.len()
        );
    }

    #[test]
    fn restored_discovered_utxo_maps_to_signer_without_checked_out_address() {
        let phrase = phrase();
        let mut original = Wallet::from_mnemonic(phrase.clone(), "", Network::Regnet);
        let funded_address = original.checkout_receive_address();
        let restored =
            Wallet::restore_from_phrase(&phrase.as_sentence(), "", Network::Regnet).unwrap();

        assert!(restored.all_addresses().is_empty());

        let selected_utxos = vec![WalletSpendUtxo {
            previous_txid: [0x77; 48],
            output_index: 0,
            value_atoms: 10_000,
            locking_script: funded_address.locking_script.clone(),
        }];

        let groups = restored
            .signer_input_groups(&selected_utxos)
            .expect("restored discovered address should map to signer");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].address.path, funded_address.path);
        assert_eq!(groups[0].input_indexes, vec![0]);
    }

    #[test]
    fn signer_input_groups_reject_noncanonical_selected_locking_script() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let selected_utxos = vec![WalletSpendUtxo {
            previous_txid: [0x78; 48],
            output_index: 0,
            value_atoms: 10_000,
            locking_script: funded_address.payment_digest[..31].to_vec(),
        }];

        let err = wallet
            .signer_input_groups(&selected_utxos)
            .expect_err("legacy lock should be rejected before signer selection");
        assert_eq!(err, WalletSpendBuildError::NonCanonicalLockingScript);
    }

    #[test]
    fn wallet_default_spend_uses_minimum_required_fee_without_extra_tip() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x79; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0x55; 32],
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("default zero-tip spend should build");
        assert_eq!(
            spend.fee_atoms,
            minimum_required_fee_atoms(Network::Regnet, &spend.transaction)
        );
    }

    #[test]
    fn batch_review_fee_matches_builder_at_both_profile_dust_boundaries() {
        for hash in [false, true] {
            let mut wallet = if hash {
                Wallet::from_slh_seed(crate::hd::HashWalletSeed([0x62; 64]), Network::Regnet)
            } else {
                Wallet::from_seed(WalletSeed([0x62; 32]), Network::Regnet)
            };
            let address = wallet.checkout_receive_address();
            let mut input = WalletSpendUtxo {
                previous_txid: [0x63; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: address.locking_script.clone(),
            };
            let floor = wallet
                .estimate_spend_size(&[input.clone()], 1, 0, None)
                .unwrap()
                .estimated_fee_atoms;
            for dust in [0, 1, 99, 100, 145, 146, 1_000] {
                input.value_atoms = 100_000 + floor + dust;
                let plan = wallet
                    .plan_single_recipient_batches(
                        &[input.clone()],
                        WalletSpendRecipient {
                            locking_script: address.locking_script.clone(),
                            amount_atoms: 100_000,
                        },
                        false,
                        None,
                    )
                    .unwrap();
                assert_eq!(plan.chunks.len(), 1);
                let request = WalletSpendRequest {
                    selected_utxos: plan.chunks[0].selected_utxos.clone(),
                    recipient_digest: address.payment_digest,
                    amount_atoms: 100_000,
                    recipient_outputs: vec![WalletSpendRecipient {
                        locking_script: address.locking_script.clone(),
                        amount_atoms: 100_000,
                    }],
                    include_fee_in_total: false,
                    fee_rate_atoms_per_vbyte: None,
                    transaction_version: 1,
                    lock_time: 0,
                    change_address: Some(address.clone()),
                    change_locking_script: None,
                    change_locking_scripts: vec![],
                };
                let built = wallet
                    .build_unsigned_payment_transaction(request.clone())
                    .unwrap();
                if dust == 100 {
                    let signed = wallet.build_signed_payment_transaction(request).unwrap();
                    assert_eq!(signed.fee_atoms, built.fee_atoms);
                    assert_eq!(signed.transaction.txid(), built.transaction.txid());
                    atho_storage::validation::validate_transaction_with_context(
                        &signed.transaction,
                        signed.fee_atoms,
                        Network::Regnet,
                        20,
                        |txid, index| {
                            (*txid == input.previous_txid && index == input.output_index).then(
                                || {
                                    atho_storage::utxo::UtxoEntry::new(
                                        Network::Regnet,
                                        input.previous_txid,
                                        input.output_index,
                                        input.value_atoms,
                                        input.locking_script.clone(),
                                        1,
                                        false,
                                    )
                                },
                            )
                        },
                    )
                    .unwrap();
                }
                assert_eq!(
                    plan.estimated_total_fee_atoms, built.fee_atoms,
                    "hash={hash}, dust={dust}"
                );
                assert_eq!(plan.chunks[0].change_required, built.change_used);
                assert_eq!(
                    input.value_atoms,
                    built.transaction.checked_output_value_atoms().unwrap() + built.fee_atoms
                );
            }
            assert!(matches!(
                wallet.estimate_spend_size(&[input.clone(), input.clone()], 1, 0, None),
                Err(WalletSpendBuildError::DuplicateInput)
            ));
            assert!(matches!(
                wallet.plan_single_recipient_batches(
                    &[input],
                    WalletSpendRecipient {
                        locking_script: vec![0; 32],
                        amount_atoms: 100_000,
                    },
                    false,
                    None
                ),
                Err(WalletSpendBuildError::NonCanonicalLockingScript)
            ));
        }
    }

    #[test]
    fn batch_sweeps_both_profiles_rebalance_small_tail_and_conserve_all_atoms() {
        for hash in [false, true] {
            let mut wallet = if hash {
                Wallet::from_slh_seed(crate::hd::HashWalletSeed([0x65; 64]), Network::Regnet)
            } else {
                Wallet::from_seed(WalletSeed([0x65; 32]), Network::Regnet)
            };
            let address = wallet.checkout_receive_address();
            let inputs = (0..=MAX_STANDARD_INPUTS)
                .map(|index| {
                    let mut txid = [0x66; 48];
                    txid[..8].copy_from_slice(&(index as u64).to_le_bytes());
                    WalletSpendUtxo {
                        previous_txid: txid,
                        output_index: 0,
                        value_atoms: if index == MAX_STANDARD_INPUTS {
                            DUST_RELAY_VALUE_ATOMS
                        } else {
                            1_000_000
                        },
                        locking_script: address.locking_script.clone(),
                    }
                })
                .collect::<Vec<_>>();
            let total = inputs.iter().map(|input| input.value_atoms).sum::<u64>();
            let recipient = WalletSpendRecipient {
                locking_script: address.locking_script.clone(),
                amount_atoms: total,
            };
            let plan = wallet
                .plan_single_recipient_batches(&inputs, recipient, true, None)
                .unwrap();
            assert_eq!(plan.chunks.len(), 2);
            assert_eq!(plan.total_input_atoms, total);
            let mut seen = std::collections::BTreeSet::new();
            let mut total_received = 0u64;
            let mut total_fees = 0u64;
            for chunk in plan.chunks {
                assert!(chunk.estimate.is_standard());
                assert!(!chunk.change_required);
                for input in &chunk.selected_utxos {
                    assert!(seen.insert((input.previous_txid, input.output_index)));
                }
                let built = wallet
                    .build_unsigned_payment_transaction(WalletSpendRequest {
                        selected_utxos: chunk.selected_utxos,
                        recipient_digest: address.payment_digest,
                        amount_atoms: chunk.requested_amount_atoms,
                        recipient_outputs: vec![chunk.recipient],
                        include_fee_in_total: true,
                        fee_rate_atoms_per_vbyte: None,
                        transaction_version: 1,
                        lock_time: 0,
                        change_address: None,
                        change_locking_script: None,
                        change_locking_scripts: vec![],
                    })
                    .unwrap();
                assert_eq!(built.fee_atoms, chunk.estimate.estimated_fee_atoms);
                total_received += built.transaction.checked_output_value_atoms().unwrap();
                total_fees += built.fee_atoms;
            }
            assert_eq!(seen.len(), inputs.len());
            assert_eq!(total_fees, plan.estimated_total_fee_atoms);
            assert_eq!(total_received + total_fees, total);
        }
    }

    #[test]
    fn wallet_rejects_duplicate_outpoints_before_signing_or_planning() {
        let wallet = Wallet::from_seed(WalletSeed([0x46; 32]), Network::Regnet);
        let utxo = WalletSpendUtxo {
            previous_txid: [0x47; 48],
            output_index: 3,
            value_atoms: 1_000_000,
            locking_script: vec![0x48; 32],
        };
        let request = WalletSpendRequest {
            selected_utxos: vec![utxo.clone(), utxo],
            recipient_digest: [0x49; 32],
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: None,
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        assert_eq!(
            wallet.build_unsigned_payment_transaction(request.clone()),
            Err(WalletSpendBuildError::DuplicateInput)
        );
        let mut stages = Vec::new();
        assert_eq!(
            wallet.build_signed_payment_transaction_with_progress(request.clone(), |stage| {
                stages.push(stage)
            }),
            Err(WalletSpendBuildError::DuplicateInput)
        );
        assert_eq!(stages, vec![WalletSpendProgressStage::Preparing]);
        assert_eq!(
            wallet.plan_single_recipient_batches(
                &request.selected_utxos,
                WalletSpendRecipient {
                    locking_script: request.recipient_digest.to_vec(),
                    amount_atoms: request.amount_atoms,
                },
                false,
                None,
            ),
            Err(WalletSpendBuildError::DuplicateInput)
        );
    }

    #[test]
    fn wallet_warns_about_all_zero_burn_lock_without_rejecting_it() {
        assert!(payment_digest_policy_warning(&OBVIOUS_BURN_PAYMENT_DIGEST).is_some());
        assert!(payment_digest_policy_warning(&[1; 32]).is_none());

        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x7e; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: OBVIOUS_BURN_PAYMENT_DIGEST,
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("an intentional burn remains buildable");
        assert_eq!(
            spend.transaction.outputs[0].locking_script,
            atho_core::address::falcon_locking_script(&OBVIOUS_BURN_PAYMENT_DIGEST)
        );
    }

    #[test]
    fn explicit_zero_tip_rate_is_allowed() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x7b; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0x55; 32],
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(0),
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("explicit zero tip should build");
        assert_eq!(
            spend.fee_atoms,
            minimum_required_fee_atoms(Network::Regnet, &spend.transaction)
        );
    }

    #[test]
    fn zero_tip_spend_can_absorb_subdust_remainder_without_forcing_change() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let recipient_digest = [0x55; 32];
        let baseline_request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x7c; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest,
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(0),
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address.clone()),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };
        let baseline_spend = wallet
            .build_signed_payment_transaction(baseline_request)
            .expect("baseline spend");
        let baseline_fee = minimum_required_fee_atoms(Network::Regnet, &baseline_spend.transaction);
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x7d; 48],
                output_index: 0,
                value_atoms: 100_000 + baseline_fee + 50,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest,
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(0),
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("subdust remainder should not force a paid tip");
        assert_eq!(spend.transaction.outputs.len(), 1);
        assert!(!spend.change_used);
        assert_eq!(spend.transaction.outputs[0].value_atoms, 100_000);
        assert_eq!(spend.fee_atoms, baseline_fee + 50);
    }

    #[test]
    fn custom_fee_rate_above_floor_is_used_for_wallet_spend() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let fee_rate = MIN_TX_FEE_PER_VBYTE_ATOMS + 7;
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x7a; 48],
                output_index: 0,
                value_atoms: 2_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0x55; 32],
            amount_atoms: 100_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(fee_rate),
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("above-floor custom fee should build");
        assert!(spend.fee_atoms >= spend.transaction.vsize_bytes() as u64 * fee_rate);
    }

    #[test]
    fn wallet_spend_can_build_multiple_recipients_with_custom_change() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let custom_change_script = atho_core::address::falcon_locking_script(&[0x77; 32]).to_vec();
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x71; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0; 32],
            amount_atoms: 0,
            recipient_outputs: vec![
                WalletSpendRecipient {
                    locking_script: atho_core::address::falcon_locking_script(&[0x55; 32]).to_vec(),
                    amount_atoms: 100_000,
                },
                WalletSpendRecipient {
                    locking_script: atho_core::address::falcon_locking_script(&[0x56; 32]).to_vec(),
                    amount_atoms: 200_000,
                },
            ],
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(MIN_TX_FEE_PER_VBYTE_ATOMS),
            transaction_version: 1,
            lock_time: 0,
            change_address: None,
            change_locking_script: Some(custom_change_script.clone()),
            change_locking_scripts: Vec::new(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("multi-output spend should build");

        assert!(spend.change_used);
        assert_eq!(spend.transaction.outputs.len(), 3);
        assert_eq!(spend.transaction.outputs[0].value_atoms, 100_000);
        assert_eq!(
            spend.transaction.outputs[0].locking_script,
            atho_core::address::falcon_locking_script(&[0x55; 32]).to_vec()
        );
        assert_eq!(spend.transaction.outputs[1].value_atoms, 200_000);
        assert_eq!(
            spend.transaction.outputs[1].locking_script,
            atho_core::address::falcon_locking_script(&[0x56; 32]).to_vec()
        );
        assert_eq!(
            spend.transaction.outputs[2].locking_script,
            custom_change_script
        );
        assert_eq!(
            spend
                .transaction
                .checked_output_value_atoms()
                .expect("outputs sum")
                + spend.fee_atoms,
            1_000_000
        );
    }

    #[test]
    fn wallet_spend_rejects_recipient_outputs_above_policy_limit() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let recipients = (0..=MAX_STANDARD_OUTPUTS)
            .map(|index| WalletSpendRecipient {
                locking_script: vec![index as u8; 32],
                amount_atoms: DUST_RELAY_VALUE_ATOMS,
            })
            .collect::<Vec<_>>();
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x72; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0; 32],
            amount_atoms: 0,
            recipient_outputs: recipients,
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: None,
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };

        let err = wallet
            .build_signed_payment_transaction(request)
            .expect_err("too many outputs should be rejected");
        assert_eq!(
            err,
            WalletSpendBuildError::TooManyOutputs {
                output_count: MAX_STANDARD_OUTPUTS + 1,
                max_outputs: MAX_STANDARD_OUTPUTS,
            }
        );
    }

    #[test]
    fn change_outputs_split_evenly_without_creating_atoms() {
        let scripts = vec![
            atho_core::address::falcon_locking_script(&[0x11; 32]).to_vec(),
            atho_core::address::falcon_locking_script(&[0x22; 32]).to_vec(),
            atho_core::address::falcon_locking_script(&[0x33; 32]).to_vec(),
        ];
        let outputs = split_change_outputs(1_000_001, &scripts, DUST_RELAY_VALUE_ATOMS)
            .expect("split change");
        let values = outputs
            .iter()
            .map(|(value_atoms, _)| *value_atoms)
            .collect::<Vec<_>>();

        assert_eq!(values, vec![333_334, 333_334, 333_333]);
        assert_eq!(values.iter().sum::<u64>(), 1_000_001);
        assert_eq!(
            outputs[0].1,
            atho_core::address::falcon_locking_script(&[0x11; 32]).to_vec()
        );
        assert_eq!(
            outputs[1].1,
            atho_core::address::falcon_locking_script(&[0x22; 32]).to_vec()
        );
        assert_eq!(
            outputs[2].1,
            atho_core::address::falcon_locking_script(&[0x33; 32]).to_vec()
        );
    }

    #[test]
    fn wallet_spend_can_build_multiple_hd_change_outputs() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let funded_address = wallet.checkout_receive_address();
        let change_scripts = vec![
            atho_core::address::falcon_locking_script(&[0x21; 32]).to_vec(),
            atho_core::address::falcon_locking_script(&[0x22; 32]).to_vec(),
            atho_core::address::falcon_locking_script(&[0x23; 32]).to_vec(),
        ];
        let request = WalletSpendRequest {
            selected_utxos: vec![WalletSpendUtxo {
                previous_txid: [0x73; 48],
                output_index: 0,
                value_atoms: 2_000_000,
                locking_script: funded_address.locking_script.clone(),
            }],
            recipient_digest: [0x55; 32],
            amount_atoms: 300_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: Some(MIN_TX_FEE_PER_VBYTE_ATOMS),
            transaction_version: 1,
            lock_time: 0,
            change_address: None,
            change_locking_script: None,
            change_locking_scripts: change_scripts.clone(),
        };

        let spend = wallet
            .build_signed_payment_transaction(request)
            .expect("multi-change spend should build");
        let change_values = spend.transaction.outputs[1..]
            .iter()
            .map(|output| output.value_atoms)
            .collect::<Vec<_>>();

        assert!(spend.change_used);
        assert_eq!(spend.transaction.outputs.len(), 4);
        assert_eq!(spend.transaction.outputs[0].value_atoms, 300_000);
        assert_eq!(
            spend.transaction.outputs[1].locking_script,
            change_scripts[0]
        );
        assert_eq!(
            spend.transaction.outputs[2].locking_script,
            change_scripts[1]
        );
        assert_eq!(
            spend.transaction.outputs[3].locking_script,
            change_scripts[2]
        );
        assert!(change_values.iter().max().unwrap() - change_values.iter().min().unwrap() <= 1);
        assert_eq!(
            spend
                .transaction
                .checked_output_value_atoms()
                .expect("outputs sum")
                + spend.fee_atoms,
            2_000_000
        );
    }

    #[test]
    fn wallet_exposes_mnemonic_sentence_when_present() {
        let wallet = Wallet::from_mnemonic(phrase(), "", Network::Mainnet);
        assert!(wallet.mnemonic_phrase().is_some());
        assert_eq!(
            wallet.mnemonic_sentence(),
            Some(wallet.mnemonic_phrase().unwrap().as_sentence())
        );
    }

    #[test]
    fn wallet_debug_does_not_expose_mnemonic_or_seed_material() {
        let phrase = phrase();
        let sentence = phrase.as_sentence();
        let wallet = Wallet::from_mnemonic(phrase, "pass", Network::Mainnet);
        let rendered = format!("{wallet:?}");

        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&sentence));
        assert!(!rendered.contains("WalletSeed(["));
        assert!(!rendered.contains("SecretBytes(["));
    }

    #[test]
    fn wallet_passphrase_changes_root_material() {
        let a = Wallet::from_mnemonic(phrase(), "", Network::Regnet).checkout_receive_address();
        let b =
            Wallet::from_mnemonic(phrase(), "secret", Network::Regnet).checkout_receive_address();
        assert_ne!(a.payment_digest, b.payment_digest);
    }

    #[test]
    fn over_limit_wallet_spend_is_rejected_before_signing() {
        let mut wallet = Wallet::from_seed(WalletSeed([0x44; 32]), Network::Regnet);
        let spend_address = wallet.checkout_receive_address();
        let change_address = wallet.checkout_change_address();
        let input_count = 3_000usize;
        let selected_utxos = (0..input_count)
            .map(|index| WalletSpendUtxo {
                previous_txid: [0x44; 48],
                output_index: index as u32,
                value_atoms: 1_000_000,
                locking_script: spend_address.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let request = WalletSpendRequest {
            selected_utxos,
            recipient_digest: [0x55; 32],
            amount_atoms: 2_900_000_000,
            recipient_outputs: Vec::new(),
            include_fee_in_total: false,
            fee_rate_atoms_per_vbyte: None,
            transaction_version: 1,
            lock_time: 0,
            change_address: Some(change_address),
            change_locking_script: None,
            change_locking_scripts: Vec::new(),
        };
        let mut stages = Vec::new();

        let result = wallet
            .build_signed_payment_transaction_with_progress(request, |stage| stages.push(stage));

        assert!(matches!(
            result,
            Err(WalletSpendBuildError::TooManyInputs {
                input_count,
                max_inputs: MAX_STANDARD_INPUTS,
            }) if input_count == 3_000
        ));
        assert_eq!(stages, vec![WalletSpendProgressStage::Preparing]);
    }

    #[test]
    fn raw_size_limit_still_rejects_a_transaction_with_few_inputs() {
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0x44; 48],
                output_index: 0,
                unlocking_script: vec![0x44; 32],
            }],
            outputs: vec![TxOutput {
                value_atoms: DUST_RELAY_VALUE_ATOMS,
                locking_script: vec![0x55; MAX_TRANSACTION_RAW_BYTES],
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        assert!(matches!(
            Wallet::ensure_standard_transaction_size(&transaction),
            Err(WalletSpendBuildError::TransactionTooLarge {
                raw_size_bytes,
                max_raw_size_bytes: MAX_TRANSACTION_RAW_BYTES,
                ..
            }) if raw_size_bytes > MAX_TRANSACTION_RAW_BYTES
        ));
    }

    #[test]
    fn transport_raw_limit_covers_both_profiles_fee_modes_and_exact_boundary() {
        for hash in [false, true] {
            let mut wallet = if hash {
                Wallet::from_slh_seed(HashWalletSeed([0x47; 64]), Network::Regnet)
            } else {
                Wallet::from_seed(WalletSeed([0x47; 32]), Network::Regnet)
            };
            let address = wallet.checkout_receive_address();
            let inputs = vec![WalletSpendUtxo {
                previous_txid: [0x48; 48],
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: address.locking_script.clone(),
            }];
            let recipient = WalletSpendRecipient {
                locking_script: address.locking_script,
                amount_atoms: 500_000,
            };
            for include_fee in [false, true] {
                let reference = wallet
                    .plan_single_recipient_batches(&inputs, recipient.clone(), include_fee, Some(1))
                    .unwrap();
                let exact = reference.chunks[0].estimate.raw_size_bytes;
                let bounded = wallet
                    .plan_single_recipient_batches_with_raw_limit(
                        &inputs,
                        recipient.clone(),
                        include_fee,
                        Some(1),
                        exact,
                    )
                    .unwrap();
                assert_eq!(bounded.chunks.len(), 1);
                assert_eq!(bounded.chunks[0].estimate.raw_size_bytes, exact);
                assert!(bounded.chunks[0].estimate.is_standard());
                assert_eq!(
                    bounded.estimated_total_fee_atoms,
                    reference.estimated_total_fee_atoms
                );
                assert!(wallet
                    .plan_single_recipient_batches_with_raw_limit(
                        &inputs,
                        recipient.clone(),
                        include_fee,
                        Some(1),
                        exact - 1,
                    )
                    .is_err());
            }
        }
    }

    #[test]
    fn transport_raw_limit_preserves_native_default_and_only_tightens_batches() {
        let mut wallet = Wallet::from_seed(WalletSeed([0x46; 32]), Network::Regnet);
        let address = wallet.checkout_receive_address();
        let inputs = (0..200usize)
            .map(|n| WalletSpendUtxo {
                previous_txid: sha3_384(&(n as u64).to_le_bytes()),
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: address.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let recipient = WalletSpendRecipient {
            locking_script: address.locking_script,
            amount_atoms: 150_000_000,
        };
        let native = wallet
            .plan_single_recipient_batches(&inputs, recipient.clone(), false, Some(1))
            .unwrap();
        let explicit = wallet
            .plan_single_recipient_batches_with_raw_limit(
                &inputs,
                recipient.clone(),
                false,
                Some(1),
                usize::MAX,
            )
            .unwrap();
        assert_eq!(
            native.estimated_total_fee_atoms,
            explicit.estimated_total_fee_atoms
        );
        assert_eq!(native.chunks.len(), explicit.chunks.len());
        let narrow = wallet
            .plan_single_recipient_batches_with_raw_limit(
                &inputs,
                recipient.clone(),
                false,
                Some(1),
                5_000,
            )
            .unwrap();
        assert!(narrow.chunks.len() > native.chunks.len());
        assert_eq!(
            narrow
                .chunks
                .iter()
                .map(|c| c.requested_amount_atoms)
                .sum::<u64>(),
            150_000_000
        );
        assert!(narrow
            .chunks
            .iter()
            .all(|c| c.estimate.raw_size_bytes <= 5_000));
        assert!(wallet
            .plan_single_recipient_batches_with_raw_limit(&inputs, recipient, false, Some(1), 0)
            .is_err());
    }

    #[test]
    fn oversized_single_recipient_spend_is_split_into_standard_batches() {
        let mut wallet = Wallet::from_seed(WalletSeed([0x45; 32]), Network::Regnet);
        let spend_address = wallet.checkout_receive_address();
        let selected_utxos = (0..3_000usize)
            .map(|index| WalletSpendUtxo {
                previous_txid: sha3_384(&(index as u64).to_le_bytes()),
                output_index: 0,
                value_atoms: 1_000_000,
                locking_script: spend_address.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let requested_amount = 2_900_000_000;

        let plan = wallet
            .plan_single_recipient_batches(
                &selected_utxos,
                WalletSpendRecipient {
                    locking_script: atho_core::address::falcon_locking_script(&[0x56; 32]).to_vec(),
                    amount_atoms: requested_amount,
                },
                false,
                Some(MIN_TX_FEE_PER_VBYTE_ATOMS),
            )
            .expect("oversized payment should produce a batch plan");

        assert!(plan.chunks.len() > 1);
        assert_eq!(
            plan.chunks
                .iter()
                .map(|chunk| chunk.requested_amount_atoms)
                .sum::<u64>(),
            requested_amount
        );
        assert!(plan.chunks.iter().all(|chunk| chunk.estimate.is_standard()));
        assert!(plan
            .chunks
            .iter()
            .all(|chunk| chunk.requested_amount_atoms >= DUST_RELAY_VALUE_ATOMS));

        let full_balance = selected_utxos.iter().map(|utxo| utxo.value_atoms).sum();
        let sweep = wallet
            .plan_single_recipient_batches(
                &selected_utxos,
                WalletSpendRecipient {
                    locking_script: atho_core::address::falcon_locking_script(&[0x56; 32]).to_vec(),
                    amount_atoms: full_balance,
                },
                true,
                Some(MIN_TX_FEE_PER_VBYTE_ATOMS),
            )
            .expect("full-balance sweep should produce a batch plan");
        assert!(sweep.chunks.len() > 1);
        assert_eq!(sweep.total_input_atoms, full_balance);
        assert_eq!(sweep.requested_amount_atoms, full_balance);
        assert!(sweep
            .chunks
            .iter()
            .all(|chunk| chunk.estimate.is_standard()));
        assert!(sweep
            .chunks
            .iter()
            .all(|chunk| chunk.selected_utxos.len() <= MAX_STANDARD_INPUTS));
    }
}

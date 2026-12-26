// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Portable, partially signed Atho transactions for offline signing workflows.
use crate::hd::DerivationPath;
use crate::wallet::{
    Wallet, WalletProfile, WalletSignerInputGroup, WalletSigningProgress, WalletSigningSession,
    WalletSpendUtxo, WalletUnsignedSpend,
};
use atho_core::address::{
    authorization_profile_from_locking_script, slh_locking_script, slh_public_key_commitment,
    AuthorizationProfile,
};
use atho_core::consensus::rules;
use atho_core::consensus::signatures::{
    slh_transaction_signing_digests_for_input_index_groups,
    transaction_signing_digest_for_input_indexes,
    transaction_signing_digests_for_input_index_groups, AthoSignatureDomain,
};
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::constants::{
    DUST_RELAY_VALUE_ATOMS, FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
    MAX_STANDARD_OUTPUTS, MAX_TRANSACTION_RAW_BYTES, SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
    SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxWitness, WitnessInputRef, WitnessSignerGroup};
use atho_crypto::{falcon, slh_dsa};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

const PSAT_MAGIC: [u8; 8] = *b"ATHOPSAT";
pub const PSAT_VERSION: u32 = 1;
pub const PSAT_FILE_EXTENSION: &str = "psat";
pub const MAX_PSAT_FILE_BYTES: usize = 16 * 1024 * 1024;
const PSAT_CHECKSUM_BYTES: usize = 32;
const MAX_PSAT_INPUTS: usize = 16_384;
const MAX_PSAT_SIGNATURE_GROUPS: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsatInput {
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_txid: [u8; 48],
    pub output_index: u32,
    pub value_atoms: u64,
    pub locking_script: Vec<u8>,
    pub derivation_path: Option<DerivationPath>,
    /// Complete source transaction used by an offline signer to authenticate
    /// the outpoint value and locking script without trusting the coordinator.
    pub previous_transaction: Option<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsatSignatureGroup {
    pub input_indexes: Vec<u32>,
    pub derivation_path: Option<DerivationPath>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Psat {
    pub version: u32,
    pub network: Network,
    #[serde(with = "serde_big_array::BigArray")]
    pub genesis_hash: [u8; 48],
    pub reference_height: u64,
    pub ruleset_version: u32,
    pub unsigned_transaction: Transaction,
    pub inputs: Vec<PsatInput>,
    pub signatures: Vec<PsatSignatureGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsatSummary {
    pub network: Network,
    pub txid: [u8; 48],
    pub input_count: usize,
    pub output_count: usize,
    pub input_atoms: u64,
    pub output_atoms: u64,
    pub fee_atoms: u64,
    pub authenticated_input_count: usize,
    pub signed_input_count: usize,
    pub complete: bool,
    pub output_addresses: Vec<String>,
    pub output_amounts: Vec<u64>,
}

#[derive(Debug, Error)]
pub enum PsatError {
    #[error("unsupported PSAT version")]
    UnsupportedVersion,
    #[error("PSAT belongs to a different Atho network or genesis")]
    WrongNetwork,
    #[error("PSAT ruleset does not match this transaction")]
    RulesetMismatch,
    #[error("PSAT transaction must remain unsigned")]
    NonCanonicalUnsignedTransaction,
    #[error("PSAT transaction violates canonical validation: {0}")]
    FinalValidation(String),
    #[error("PSAT input metadata does not exactly match the transaction inputs")]
    InputMismatch,
    #[error("PSAT does not authenticate every prevout; recreate it online as PSAT V1")]
    UnauthenticatedPrevout,
    #[error("PSAT contains an invalid amount or fee")]
    InvalidAmount,
    #[error("PSAT contains an invalid or conflicting signature group")]
    InvalidSignatureGroup,
    #[error("wallet does not own any unsigned PSAT inputs")]
    NoOwnedInputs,
    #[error("PSAT is missing signatures for one or more inputs")]
    Incomplete,
    #[error("PSAT file is malformed, truncated, or has trailing data")]
    MalformedFile,
    #[error("PSAT file exceeds the maximum supported size")]
    FileTooLarge,
    #[error("PSAT output already exists")]
    OutputExists,
    #[error("PSAT I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Signature operation failed: {0}")]
    Falcon(String),
}

impl Psat {
    pub fn from_unsigned_spend_with_prevouts(
        wallet: &Wallet,
        unsigned: WalletUnsignedSpend,
        selected_utxos: &[WalletSpendUtxo],
        previous_transactions: Vec<Transaction>,
        reference_height: u64,
    ) -> Result<Self, PsatError> {
        if previous_transactions.len() != selected_utxos.len() {
            return Err(PsatError::UnauthenticatedPrevout);
        }
        Self::from_unsigned_spend_internal(
            wallet,
            unsigned,
            selected_utxos,
            reference_height,
            previous_transactions.into_iter().map(Some).collect(),
        )
    }

    fn from_unsigned_spend_internal(
        wallet: &Wallet,
        unsigned: WalletUnsignedSpend,
        selected_utxos: &[WalletSpendUtxo],
        reference_height: u64,
        previous_transactions: Vec<Option<Transaction>>,
    ) -> Result<Self, PsatError> {
        let inputs = selected_utxos
            .iter()
            .zip(previous_transactions)
            .map(|(utxo, previous_transaction)| {
                let derivation_path = wallet
                    .address_for_locking_script(&utxo.locking_script)
                    .map(|address| address.path);
                PsatInput {
                    previous_txid: utxo.previous_txid,
                    output_index: utxo.output_index,
                    value_atoms: utxo.value_atoms,
                    locking_script: utxo.locking_script.clone(),
                    derivation_path,
                    previous_transaction,
                }
            })
            .collect();
        let psat = Self {
            version: PSAT_VERSION,
            network: wallet.network,
            genesis_hash: genesis::genesis_hash(wallet.network),
            reference_height,
            ruleset_version: rules::ruleset_version_at_height(reference_height),
            unsigned_transaction: unsigned.transaction,
            inputs,
            signatures: Vec::new(),
        };
        if psat.fee_atoms()? != unsigned.fee_atoms {
            return Err(PsatError::InvalidAmount);
        }
        psat.validate()?;
        Ok(psat)
    }

    pub fn validate(&self) -> Result<(), PsatError> {
        if self.version != PSAT_VERSION {
            return Err(PsatError::UnsupportedVersion);
        }
        if self.genesis_hash != genesis::genesis_hash(self.network) {
            return Err(PsatError::WrongNetwork);
        }
        if self.ruleset_version != rules::ruleset_version_at_height(self.reference_height) {
            return Err(PsatError::RulesetMismatch);
        }
        if !self.unsigned_transaction.witness.is_empty() {
            return Err(PsatError::NonCanonicalUnsignedTransaction);
        }
        if !rules::is_supported_transaction_version(
            self.unsigned_transaction.version,
            self.reference_height,
        ) || self.unsigned_transaction.full_size_bytes() > MAX_TRANSACTION_RAW_BYTES
        {
            return Err(PsatError::NonCanonicalUnsignedTransaction);
        }
        if self.inputs.is_empty()
            || self.inputs.len() != self.unsigned_transaction.inputs.len()
            || self.inputs.len() > MAX_PSAT_INPUTS
            || self.unsigned_transaction.outputs.is_empty()
            || self.unsigned_transaction.outputs.len() > MAX_STANDARD_OUTPUTS
        {
            return Err(PsatError::InputMismatch);
        }
        let mut outpoints = BTreeSet::new();
        let mut input_profile = None;
        for (input, metadata) in self.unsigned_transaction.inputs.iter().zip(&self.inputs) {
            let profile = authorization_profile_from_locking_script(&metadata.locking_script)
                .ok_or(PsatError::InputMismatch)?;
            if input.previous_txid != metadata.previous_txid
                || input.output_index != metadata.output_index
                || input.unlocking_script != metadata.locking_script
                || !outpoints.insert((metadata.previous_txid, metadata.output_index))
            {
                return Err(PsatError::InputMismatch);
            }
            if input_profile.is_some_and(|selected| selected != profile) {
                return Err(PsatError::InputMismatch);
            }
            input_profile = Some(profile);
            if let Some(path) = metadata.derivation_path {
                if path.account > 1_000_000 {
                    return Err(PsatError::InputMismatch);
                }
            }
            match &metadata.previous_transaction {
                Some(previous) => {
                    let output = previous
                        .outputs
                        .get(metadata.output_index as usize)
                        .ok_or(PsatError::InputMismatch)?;
                    if previous.txid() != metadata.previous_txid
                        || output.value_atoms != metadata.value_atoms
                        || output.locking_script != metadata.locking_script
                    {
                        return Err(PsatError::InputMismatch);
                    }
                }
                None => {
                    return Err(PsatError::UnauthenticatedPrevout);
                }
            }
        }
        if self.unsigned_transaction.outputs.iter().any(|output| {
            authorization_profile_from_locking_script(&output.locking_script).is_none()
        }) {
            return Err(PsatError::InputMismatch);
        }
        if self
            .unsigned_transaction
            .outputs
            .iter()
            .any(|output| output.value_atoms < DUST_RELAY_VALUE_ATOMS)
        {
            return Err(PsatError::InvalidAmount);
        }
        self.fee_atoms()?;
        if self.signatures.len() > MAX_PSAT_SIGNATURE_GROUPS {
            return Err(PsatError::InvalidSignatureGroup);
        }
        let mut covered = BTreeSet::new();
        for group in &self.signatures {
            self.validate_signature_group(group)?;
            for index in &group.input_indexes {
                if !covered.insert(*index) {
                    return Err(PsatError::InvalidSignatureGroup);
                }
            }
        }
        Ok(())
    }

    fn validate_signature_group(&self, group: &PsatSignatureGroup) -> Result<(), PsatError> {
        let profile = match (group.public_key.len(), group.signature.len()) {
            (FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES) => {
                AuthorizationProfile::StandardFalcon512
            }
            (SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES) => {
                AuthorizationProfile::HashSlhDsaShake128s
            }
            _ => return Err(PsatError::InvalidSignatureGroup),
        };
        if group.input_indexes.is_empty()
            || !group.input_indexes.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(PsatError::InvalidSignatureGroup);
        }
        let expected_lock = match profile {
            AuthorizationProfile::StandardFalcon512 => {
                atho_core::address::AuthorizationProfile::StandardFalcon512
                    .locking_script(self.network, &group.public_key)
                    .to_vec()
            }
            AuthorizationProfile::HashSlhDsaShake128s => {
                slh_locking_script(&slh_public_key_commitment(self.network, &group.public_key))
                    .to_vec()
            }
        };
        for index in &group.input_indexes {
            let metadata = self
                .inputs
                .get(*index as usize)
                .ok_or(PsatError::InvalidSignatureGroup)?;
            if metadata.locking_script != expected_lock {
                return Err(PsatError::InvalidSignatureGroup);
            }
        }
        let digest = match profile {
            AuthorizationProfile::StandardFalcon512 => {
                transaction_signing_digest_for_input_indexes(
                    self.network,
                    &self.unsigned_transaction,
                    &group.input_indexes,
                )
            }
            AuthorizationProfile::HashSlhDsaShake128s => {
                slh_transaction_signing_digests_for_input_index_groups(
                    self.network,
                    &self.unsigned_transaction,
                    &[group.input_indexes.as_slice()],
                )[0]
            }
        };
        let verified = match profile {
            AuthorizationProfile::StandardFalcon512 => falcon::verify_bytes(
                AthoSignatureDomain::Transaction,
                &group.public_key,
                &digest,
                &group.signature,
            ),
            AuthorizationProfile::HashSlhDsaShake128s => slh_dsa::verify_bytes(
                AthoSignatureDomain::TransactionHash,
                &group.public_key,
                &digest,
                &group.signature,
            ),
        };
        if !verified.map_err(|err| PsatError::Falcon(err.to_string()))? {
            return Err(PsatError::InvalidSignatureGroup);
        }
        Ok(())
    }

    pub fn sign_with_wallet(&mut self, wallet: &Wallet) -> Result<usize, PsatError> {
        self.sign_with_wallet_controlled(wallet, &WalletSigningSession::default(), |_| {})
    }

    pub fn sign_with_wallet_controlled(
        &mut self,
        wallet: &Wallet,
        session: &WalletSigningSession,
        progress: impl Fn(WalletSigningProgress) + Sync,
    ) -> Result<usize, PsatError> {
        let mut attempt = session.attempt();
        let result = self.sign_with_wallet_controlled_inner(wallet, session, progress);
        attempt.finish(result.is_ok());
        result
    }

    fn sign_with_wallet_controlled_inner(
        &mut self,
        wallet: &Wallet,
        session: &WalletSigningSession,
        progress: impl Fn(WalletSigningProgress) + Sync,
    ) -> Result<usize, PsatError> {
        session
            .control
            .check()
            .map_err(|err| PsatError::Falcon(err.to_string()))?;
        self.validate()?;
        self.require_authenticated_prevouts()?;
        let profile =
            match authorization_profile_from_locking_script(&self.inputs[0].locking_script)
                .ok_or(PsatError::InputMismatch)?
            {
                AuthorizationProfile::StandardFalcon512 => WalletProfile::StandardFalcon512,
                AuthorizationProfile::HashSlhDsaShake128s => WalletProfile::HashSlhDsaShake128s,
            };
        let wallet = wallet.branch(profile).ok_or(PsatError::NoOwnedInputs)?;
        if wallet.network != self.network {
            return Err(PsatError::WrongNetwork);
        }
        let already_covered = self
            .signatures
            .iter()
            .flat_map(|group| group.input_indexes.iter().copied())
            .collect::<BTreeSet<_>>();
        let mut owned = BTreeMap::<DerivationPath, Vec<u32>>::new();
        for (index, input) in self.inputs.iter().enumerate() {
            let index = index as u32;
            if already_covered.contains(&index) {
                continue;
            }
            let address = input
                .derivation_path
                .map(|path| wallet.address_for_path(path))
                .filter(|address| address.locking_script == input.locking_script)
                .or_else(|| wallet.address_for_locking_script(&input.locking_script));
            if let Some(address) = address {
                owned.entry(address.path).or_default().push(index);
            }
        }
        if owned.is_empty() {
            return Err(PsatError::NoOwnedInputs);
        }
        let mut groups = owned
            .into_iter()
            .map(|(path, input_indexes)| WalletSignerInputGroup {
                address: wallet.address_for_path(path),
                input_indexes,
            })
            .collect::<Vec<_>>();
        groups.sort_by_key(|group| group.input_indexes[0]);
        let paths = groups
            .iter()
            .map(|group| group.address.path)
            .collect::<Vec<_>>();
        let refs = groups
            .iter()
            .map(|group| group.input_indexes.as_slice())
            .collect::<Vec<_>>();
        let digests = match wallet.profile {
            WalletProfile::StandardFalcon512 => transaction_signing_digests_for_input_index_groups(
                self.network,
                &self.unsigned_transaction,
                &refs,
            ),
            WalletProfile::HashSlhDsaShake128s => {
                slh_transaction_signing_digests_for_input_index_groups(
                    self.network,
                    &self.unsigned_transaction,
                    &refs,
                )
            }
        };
        let signed = wallet
            .sign_input_groups_controlled(
                groups,
                digests,
                &self.unsigned_transaction.txid(),
                true,
                session,
                &progress,
            )
            .map_err(|err| PsatError::Falcon(err.to_string()))?;
        let staged = signed
            .into_iter()
            .zip(paths)
            .map(|(group, path)| PsatSignatureGroup {
                input_indexes: group
                    .input_refs
                    .into_iter()
                    .map(|input| input.input_index)
                    .collect(),
                derivation_path: Some(path),
                public_key: group.pubkey,
                signature: group.signature,
            })
            .collect::<Vec<_>>();
        let added = staged.len();
        let mut candidate = self.clone();
        candidate.signatures.extend(staged);
        candidate
            .signatures
            .sort_by_key(|group| group.input_indexes[0]);
        candidate.validate()?;
        session
            .control
            .check()
            .map_err(|err| PsatError::Falcon(err.to_string()))?;
        self.signatures = candidate.signatures;
        Ok(added)
    }

    pub fn combine(&mut self, other: &Self) -> Result<usize, PsatError> {
        self.validate()?;
        other.validate()?;
        if self.version != other.version
            || self.network != other.network
            || self.genesis_hash != other.genesis_hash
            || self.reference_height != other.reference_height
            || self.ruleset_version != other.ruleset_version
            || self.unsigned_transaction != other.unsigned_transaction
            || self.inputs != other.inputs
        {
            return Err(PsatError::InputMismatch);
        }
        let mut merged = self.signatures.clone();
        let mut added = 0usize;
        for incoming in &other.signatures {
            if let Some(existing) = merged
                .iter()
                .find(|group| group.input_indexes == incoming.input_indexes)
            {
                if existing != incoming {
                    return Err(PsatError::InvalidSignatureGroup);
                }
                continue;
            }
            if merged.iter().any(|group| {
                group
                    .input_indexes
                    .iter()
                    .any(|index| incoming.input_indexes.contains(index))
            }) {
                return Err(PsatError::InvalidSignatureGroup);
            }
            merged.push(incoming.clone());
            added += 1;
        }
        merged.sort_by_key(|group| group.input_indexes[0]);
        let mut candidate = self.clone();
        candidate.signatures = merged;
        candidate.validate()?;
        self.signatures = candidate.signatures;
        Ok(added)
    }

    pub fn fee_atoms(&self) -> Result<u64, PsatError> {
        let input_atoms = self
            .inputs
            .iter()
            .try_fold(0u64, |sum, input| sum.checked_add(input.value_atoms))
            .ok_or(PsatError::InvalidAmount)?;
        let output_atoms = self
            .unsigned_transaction
            .checked_output_value_atoms()
            .ok_or(PsatError::InvalidAmount)?;
        input_atoms
            .checked_sub(output_atoms)
            .ok_or(PsatError::InvalidAmount)
    }

    pub fn require_authenticated_prevouts(&self) -> Result<(), PsatError> {
        if self.version != PSAT_VERSION
            || self
                .inputs
                .iter()
                .any(|input| input.previous_transaction.is_none())
        {
            return Err(PsatError::UnauthenticatedPrevout);
        }
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        let covered = self
            .signatures
            .iter()
            .flat_map(|group| group.input_indexes.iter().copied())
            .collect::<BTreeSet<_>>();
        covered.len() == self.inputs.len()
            && (0..self.inputs.len() as u32).all(|index| covered.contains(&index))
    }

    pub fn finalize(&self) -> Result<Transaction, PsatError> {
        self.validate()?;
        if !self.is_complete() {
            return Err(PsatError::Incomplete);
        }
        let txid = self.unsigned_transaction.txid();
        let mut groups = self
            .signatures
            .iter()
            .map(|group| WitnessSignerGroup {
                signature: group.signature.clone(),
                pubkey: group.public_key.clone(),
                input_refs: group
                    .input_indexes
                    .iter()
                    .map(|input_index| WitnessInputRef {
                        input_index: *input_index,
                        sig_ref_short: derive_sig_ref_short(&txid, &group.signature, *input_index),
                        witness_commit_ref: [0; 16],
                    })
                    .collect(),
            })
            .collect::<Vec<_>>();
        groups.sort_by_key(|group| group.input_refs[0].input_index);
        let primary = groups.remove(0);
        let mut transaction = self.unsigned_transaction.clone();
        transaction.witness = TxWitness {
            signature: primary.signature,
            pubkey: primary.pubkey,
            input_refs: primary.input_refs,
            additional_signers: groups,
        }
        .canonical_bytes();
        let witness_root = transaction.witness_commitment_hash();
        let mut witness = transaction
            .witness_payload()
            .ok_or(PsatError::InvalidSignatureGroup)?;
        witness.for_each_input_ref_mut(|input_ref| {
            input_ref.witness_commit_ref =
                derive_witness_commit_ref(&txid, &witness_root, input_ref.input_index);
        });
        transaction.witness = witness.canonical_bytes();
        if self.fee_atoms()? < minimum_required_fee_atoms(self.network, &transaction) {
            return Err(PsatError::InvalidAmount);
        }
        // Do not label an artifact broadcast-ready unless the canonical node
        // validator agrees on shape, limits, signer grouping and signatures.
        // Prevout unspentness/maturity still require the online chain context.
        atho_storage::validation::validate_transaction_for_height(
            &transaction,
            self.fee_atoms()?,
            self.network,
            self.reference_height,
        )
        .map_err(|error| PsatError::FinalValidation(error.to_string()))?;
        Ok(transaction)
    }

    pub fn finalize_for_broadcast(&self) -> Result<Transaction, PsatError> {
        self.finalize()
    }

    pub fn summary(&self) -> Result<PsatSummary, PsatError> {
        self.validate()?;
        let input_atoms = self.inputs.iter().map(|input| input.value_atoms).sum();
        let output_atoms = self
            .unsigned_transaction
            .checked_output_value_atoms()
            .ok_or(PsatError::InvalidAmount)?;
        let signed = self
            .signatures
            .iter()
            .flat_map(|group| group.input_indexes.iter().copied())
            .collect::<BTreeSet<_>>();
        Ok(PsatSummary {
            network: self.network,
            txid: self.unsigned_transaction.txid(),
            input_count: self.inputs.len(),
            output_count: self.unsigned_transaction.outputs.len(),
            input_atoms,
            output_atoms,
            fee_atoms: input_atoms
                .checked_sub(output_atoms)
                .ok_or(PsatError::InvalidAmount)?,
            authenticated_input_count: self
                .inputs
                .iter()
                .filter(|input| input.previous_transaction.is_some())
                .count(),
            signed_input_count: signed.len(),
            complete: self.is_complete(),
            output_addresses: self
                .unsigned_transaction
                .outputs
                .iter()
                .map(|output| {
                    atho_core::address::encode_payment_lock(self.network, &output.locking_script)
                        .expect("validated PSAT output lock")
                })
                .collect(),
            output_amounts: self
                .unsigned_transaction
                .outputs
                .iter()
                .map(|output| output.value_atoms)
                .collect(),
        })
    }

    pub fn read(path: &Path) -> Result<Self, PsatError> {
        let bytes =
            crate::bounded_io::read_file(path, MAX_PSAT_FILE_BYTES).map_err(
                |error| match error {
                    crate::bounded_io::BoundedReadError::TooLarge => PsatError::FileTooLarge,
                    crate::bounded_io::BoundedReadError::Io(error) => PsatError::Io(error),
                },
            )?;
        if bytes.len() < PSAT_MAGIC.len() + PSAT_CHECKSUM_BYTES
            || bytes[..PSAT_MAGIC.len()] != PSAT_MAGIC
        {
            return Err(PsatError::MalformedFile);
        }
        let checksum_offset = bytes.len() - PSAT_CHECKSUM_BYTES;
        let payload = &bytes[PSAT_MAGIC.len()..checksum_offset];
        if sha3_256(payload) != bytes[checksum_offset..] {
            return Err(PsatError::MalformedFile);
        }
        let psat = bincode::DefaultOptions::new()
            .with_limit(MAX_PSAT_FILE_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize::<Self>(payload)
            .map_err(|_| PsatError::MalformedFile)?;
        psat.validate()?;
        Ok(psat)
    }

    pub fn write_read_only(&self, path: &Path) -> Result<(), PsatError> {
        self.validate()?;
        if path.exists() {
            return Err(PsatError::OutputExists);
        }
        let payload = bincode::DefaultOptions::new()
            .with_limit(MAX_PSAT_FILE_BYTES as u64)
            .serialize(self)
            .map_err(|_| PsatError::MalformedFile)?;
        if payload.len() + PSAT_MAGIC.len() + PSAT_CHECKSUM_BYTES > MAX_PSAT_FILE_BYTES {
            return Err(PsatError::FileTooLarge);
        }
        let mut bytes = Vec::with_capacity(PSAT_MAGIC.len() + payload.len() + PSAT_CHECKSUM_BYTES);
        bytes.extend_from_slice(&PSAT_MAGIC);
        bytes.extend_from_slice(&payload);
        bytes.extend_from_slice(&sha3_256(&payload));
        let temporary = temporary_path(path)?;
        let result = (|| -> Result<(), PsatError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            set_read_only(&temporary)?;
            fs::hard_link(&temporary, path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PsatError::OutputExists
                } else {
                    PsatError::Io(err)
                }
            })?;
            fs::remove_file(&temporary)?;
            sync_parent_directory(path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn derive_sig_ref_short(txid: &[u8; 48], signature: &[u8], input_index: u32) -> [u8; 2] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"ATHO_SIG_REF_SHORT_V1");
    preimage.extend_from_slice(txid);
    preimage.extend_from_slice(signature);
    preimage.extend_from_slice(&input_index.to_be_bytes());
    let digest = sha3_256(&preimage);
    [digest[0], digest[1]]
}

fn derive_witness_commit_ref(
    txid: &[u8; 48],
    witness_root: &[u8; 48],
    input_index: u32,
) -> [u8; 16] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"ATHO_WITNESS_COMMIT_REF_V1");
    preimage.extend_from_slice(txid);
    preimage.extend_from_slice(&input_index.to_be_bytes());
    preimage.extend_from_slice(witness_root);
    let digest = sha3_256(&preimage);
    digest[..16].try_into().expect("witness reference length")
}

fn temporary_path(path: &Path) -> Result<PathBuf, PsatError> {
    let mut suffix = [0u8; 8];
    getrandom::getrandom(&mut suffix).map_err(|err| std::io::Error::other(err.to_string()))?;
    Ok(path.with_extension(format!(
        "{}.tmp-{}",
        PSAT_FILE_EXTENSION,
        hex::encode(suffix)
    )))
}

fn set_read_only(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions)
    }
}

fn sync_parent_directory(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::HashWalletSeed;
    use crate::mnemonic::{MnemonicLength, MnemonicPhrase};
    use crate::wallet::{WalletSpendRequest, WalletSpendUtxo};
    use atho_storage::validation::verify_transaction_signature;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn wallet() -> Wallet {
        let phrase = MnemonicPhrase::from_entropy(&[0x2a; 32], MnemonicLength::Words24)
            .expect("test phrase");
        Wallet::from_mnemonic(phrase, "", Network::Regnet)
    }

    fn unsigned_psat() -> (Wallet, Psat) {
        let mut wallet = wallet();
        let funded = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        let previous = Transaction {
            outputs: vec![
                atho_core::transaction::TxOutput {
                    value_atoms: 0,
                    locking_script: vec![0; 32],
                },
                atho_core::transaction::TxOutput {
                    value_atoms: 0,
                    locking_script: vec![0; 32],
                },
                atho_core::transaction::TxOutput {
                    value_atoms: 0,
                    locking_script: vec![0; 32],
                },
                atho_core::transaction::TxOutput {
                    value_atoms: 1_000_000,
                    locking_script: funded.locking_script.clone(),
                },
            ],
            version: 1,
            inputs: Vec::new(),
            lock_time: 0,
            witness: Vec::new(),
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 3,
            value_atoms: 1_000_000,
            locking_script: funded.locking_script.clone(),
        }];
        let unsigned = wallet
            .build_unsigned_payment_transaction(WalletSpendRequest {
                selected_utxos: selected.clone(),
                recipient_digest: [0x55; 32],
                amount_atoms: 100_000,
                recipient_outputs: Vec::new(),
                include_fee_in_total: false,
                fee_rate_atoms_per_vbyte: None,
                transaction_version: 1,
                lock_time: 0,
                change_address: Some(change),
                change_locking_script: None,
                change_locking_scripts: Vec::new(),
            })
            .expect("unsigned spend");
        let psat = Psat::from_unsigned_spend_with_prevouts(
            &wallet,
            unsigned,
            &selected,
            vec![previous],
            0,
        )
        .expect("PSAT creation");
        (wallet, psat)
    }

    fn temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("atho-{label}-{}-{nanos}.psat", std::process::id()))
    }

    #[test]
    fn offline_signer_rejects_noncanonical_payment_before_signing() {
        let (wallet, original) = unsigned_psat();
        for mutation in 0..4 {
            let mut psat = original.clone();
            match mutation {
                0 => psat.unsigned_transaction.version = 2,
                1 => psat.unsigned_transaction.inputs[0].unlocking_script.clear(),
                2 => psat.unsigned_transaction.outputs[0].value_atoms = 0,
                _ => psat.unsigned_transaction.outputs[0].value_atoms = 99,
            }
            assert!(
                psat.sign_with_wallet(&wallet).is_err(),
                "mutation {mutation}"
            );
            assert!(psat.signatures.is_empty(), "failed signing must be atomic");
        }
    }

    #[test]
    fn psat_round_trip_signs_offline_and_finalizes_consensus_valid_witness() {
        let (wallet, mut psat) = unsigned_psat();
        let original_txid = psat.unsigned_transaction.txid();
        assert!(!psat.is_complete());
        assert_eq!(psat.sign_with_wallet(&wallet).expect("offline sign"), 1);
        assert!(psat.is_complete());

        let transaction = psat.finalize().expect("finalize");
        assert_eq!(transaction.txid(), original_txid);
        assert!(!transaction.witness.is_empty());
        verify_transaction_signature(&transaction, Network::Regnet)
            .expect("consensus signature verification");
        assert!(
            psat.fee_atoms().expect("fee")
                >= minimum_required_fee_atoms(Network::Regnet, &transaction)
        );
    }

    #[test]
    fn slh_psat_signs_finalizes_and_renders_slh_change_address() {
        let mut wallet = Wallet::from_slh_seed(HashWalletSeed([0x3c; 64]), Network::Regnet);
        let funded = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        let previous = Transaction {
            outputs: vec![atho_core::transaction::TxOutput {
                value_atoms: 1_000_000,
                locking_script: funded.locking_script.clone(),
            }],
            version: 1,
            inputs: Vec::new(),
            lock_time: 0,
            witness: Vec::new(),
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 0,
            value_atoms: 1_000_000,
            locking_script: funded.locking_script,
        }];
        let unsigned = wallet
            .build_unsigned_payment_transaction(WalletSpendRequest {
                selected_utxos: selected.clone(),
                recipient_digest: [0x55; 32],
                amount_atoms: 100_000,
                recipient_outputs: Vec::new(),
                include_fee_in_total: false,
                fee_rate_atoms_per_vbyte: None,
                transaction_version: 1,
                lock_time: 0,
                change_address: Some(change.clone()),
                change_locking_script: None,
                change_locking_scripts: Vec::new(),
            })
            .expect("Hash unsigned spend");
        let mut psat = Psat::from_unsigned_spend_with_prevouts(
            &wallet,
            unsigned,
            &selected,
            vec![previous],
            0,
        )
        .expect("Hash PSAT");

        assert_eq!(psat.sign_with_wallet(&wallet).unwrap(), 1);
        let transaction = psat.finalize().expect("finalize Hash PSAT");
        verify_transaction_signature(&transaction, Network::Regnet)
            .expect("verify Hash PSAT witness");
        assert!(psat
            .summary()
            .unwrap()
            .output_addresses
            .contains(&change.address));
    }

    #[test]
    fn psat_file_round_trip_is_read_only_and_detects_tampering() {
        let (_, psat) = unsigned_psat();
        let path = temp_path("round-trip");
        psat.write_read_only(&path).expect("write PSAT");
        assert!(matches!(
            psat.write_read_only(&path),
            Err(PsatError::OutputExists)
        ));
        let loaded = Psat::read(&path).expect("read PSAT");
        assert_eq!(loaded, psat);
        assert!(fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .readonly());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o400
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("make test artifact owner-writable");
        }
        #[cfg(not(unix))]
        {
            let mut permissions = fs::metadata(&path).expect("metadata").permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&path, permissions).expect("make test artifact writable");
        }
        let mut bytes = fs::read(&path).expect("read bytes");
        bytes[PSAT_MAGIC.len() + 1] ^= 0x80;
        fs::write(&path, bytes).expect("tamper test file");
        assert!(matches!(Psat::read(&path), Err(PsatError::MalformedFile)));
        fs::remove_file(path).expect("remove test file");
    }

    #[test]
    fn signer_rejects_psat_from_another_network() {
        let (_, mut psat) = unsigned_psat();
        let phrase = MnemonicPhrase::from_entropy(&[0x2a; 32], MnemonicLength::Words24)
            .expect("test phrase");
        let mainnet_wallet = Wallet::from_mnemonic(phrase, "", Network::Mainnet);
        assert!(matches!(
            psat.sign_with_wallet(&mainnet_wallet),
            Err(PsatError::WrongNetwork)
        ));
    }

    #[test]
    fn psat_v1_rejects_tampered_authenticated_prevout_value() {
        let (_, mut psat) = unsigned_psat();
        psat.inputs[0]
            .previous_transaction
            .as_mut()
            .expect("authenticated prevout")
            .outputs[3]
            .value_atoms += 1;
        assert!(matches!(psat.validate(), Err(PsatError::InputMismatch)));
    }

    #[test]
    fn prelaunch_higher_version_file_is_rejected() {
        let (_, mut psat) = unsigned_psat();
        psat.version = PSAT_VERSION.saturating_add(1);
        let payload = bincode::DefaultOptions::new().serialize(&psat).unwrap();
        let mut bytes = PSAT_MAGIC.to_vec();
        bytes.extend_from_slice(&payload);
        bytes.extend_from_slice(&sha3_256(&payload));
        let path = temp_path("prelaunch-higher-version");
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            Psat::read(&path),
            Err(PsatError::UnsupportedVersion)
        ));
        fs::remove_file(path).unwrap();
    }
}

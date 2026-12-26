// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Canonical Atho transaction and witness encoding.
//!
//! This module defines the transaction body, the attached witness payload, and
//! the byte serialization routines used for txids, wtxids, relay, and wallet
//! signing.
//!
//! CONSENSUS: Transaction hashing must only use canonical byte layouts.
use crate::constants::{
    FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES, MAX_WITNESS_INPUT_REFS,
    SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
    TX_WITNESS_INPUT_REF_BYTES,
};
use crate::encoding::{
    compact_size_len, vsize_from_weight, weight_from_base_and_total, write_compact_size,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_384};

const MIN_TRANSACTION_INPUT_BYTES: usize = 48 + 4 + 4;
const MIN_TRANSACTION_OUTPUT_BYTES: usize = 8 + 4;
const MIN_ADDITIONAL_SIGNER_BYTES: usize =
    4 + FALCON_512_SIGNATURE_BYTES + 4 + FALCON_512_PUBLIC_KEY_BYTES + 4;

fn is_canonical_witness_key_signature_shape(signature_len: usize, public_key_len: usize) -> bool {
    matches!(
        (signature_len, public_key_len),
        (FALCON_512_SIGNATURE_BYTES, FALCON_512_PUBLIC_KEY_BYTES)
            | (
                SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
                SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES
            )
    )
}

/// Compact witness reference that binds an input to the shared witness payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessInputRef {
    pub input_index: u32,
    #[serde(with = "serde_big_array::BigArray")]
    pub sig_ref_short: [u8; 2],
    #[serde(with = "serde_big_array::BigArray")]
    pub witness_commit_ref: [u8; 16],
}

/// One signer group inside a transaction witness bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WitnessSignerGroup {
    pub signature: Vec<u8>,
    pub pubkey: Vec<u8>,
    pub input_refs: Vec<WitnessInputRef>,
}

/// Shared witness payload carried by an Atho transaction.
///
/// Atho keeps one primary signer group plus optional additional signer groups
/// inside one canonical witness blob so transactions can spend multiple wallet
/// address groups without paying a Falcon signature per input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TxWitness {
    pub signature: Vec<u8>,
    pub pubkey: Vec<u8>,
    pub input_refs: Vec<WitnessInputRef>,
    pub additional_signers: Vec<WitnessSignerGroup>,
}

impl TxWitness {
    fn write_commitment_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&(self.pubkey.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.pubkey);
        out.extend_from_slice(&(self.input_refs.len() as u32).to_le_bytes());
        for input_ref in &self.input_refs {
            out.extend_from_slice(&input_ref.input_index.to_le_bytes());
            out.extend_from_slice(&input_ref.sig_ref_short);
        }
        out.extend_from_slice(&(self.additional_signers.len() as u32).to_le_bytes());
        for group in &self.additional_signers {
            out.extend_from_slice(&(group.signature.len() as u32).to_le_bytes());
            out.extend_from_slice(&group.signature);
            out.extend_from_slice(&(group.pubkey.len() as u32).to_le_bytes());
            out.extend_from_slice(&group.pubkey);
            out.extend_from_slice(&(group.input_refs.len() as u32).to_le_bytes());
            for input_ref in &group.input_refs {
                out.extend_from_slice(&input_ref.input_index.to_le_bytes());
                out.extend_from_slice(&input_ref.sig_ref_short);
            }
        }
    }

    pub fn update_commitment_hasher<D: Digest>(&self, hasher: &mut D) {
        hasher.update((self.signature.len() as u32).to_le_bytes());
        hasher.update(&self.signature);
        hasher.update((self.pubkey.len() as u32).to_le_bytes());
        hasher.update(&self.pubkey);
        hasher.update((self.input_refs.len() as u32).to_le_bytes());
        for input_ref in &self.input_refs {
            hasher.update(input_ref.input_index.to_le_bytes());
            hasher.update(input_ref.sig_ref_short);
        }
        hasher.update((self.additional_signers.len() as u32).to_le_bytes());
        for group in &self.additional_signers {
            hasher.update((group.signature.len() as u32).to_le_bytes());
            hasher.update(&group.signature);
            hasher.update((group.pubkey.len() as u32).to_le_bytes());
            hasher.update(&group.pubkey);
            hasher.update((group.input_refs.len() as u32).to_le_bytes());
            for input_ref in &group.input_refs {
                hasher.update(input_ref.input_index.to_le_bytes());
                hasher.update(input_ref.sig_ref_short);
            }
        }
    }

    /// Returns `true` when no witness fields are populated.
    pub fn is_empty(&self) -> bool {
        self.signature.is_empty()
            && self.pubkey.is_empty()
            && self.input_refs.is_empty()
            && self.additional_signers.is_empty()
    }

    pub fn signer_group_count(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            1 + self.additional_signers.len()
        }
    }

    pub fn total_input_refs(&self) -> usize {
        self.input_refs.len()
            + self
                .additional_signers
                .iter()
                .map(|group| group.input_refs.len())
                .sum::<usize>()
    }

    /// Deterministic work charged independently of verification caching.
    pub fn verification_units(&self) -> usize {
        let mut total = 0usize;
        self.for_each_signer_group(|signature, public_key, _| {
            let units = match (signature.len(), public_key.len()) {
                (FALCON_512_SIGNATURE_BYTES, FALCON_512_PUBLIC_KEY_BYTES) => 1,
                (SLH_DSA_SHAKE_128S_SIGNATURE_BYTES, SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES) => {
                    crate::constants::SLH_SIGNATURE_VERIFICATION_UNITS
                }
                _ => usize::MAX,
            };
            total = total.saturating_add(units);
        });
        total
    }

    pub fn for_each_signer_group<F>(&self, mut visitor: F)
    where
        F: FnMut(&[u8], &[u8], &[WitnessInputRef]),
    {
        if !self.is_empty() {
            visitor(&self.signature, &self.pubkey, &self.input_refs);
            for group in &self.additional_signers {
                visitor(&group.signature, &group.pubkey, &group.input_refs);
            }
        }
    }

    pub fn for_each_input_ref_mut<F>(&mut self, mut visitor: F)
    where
        F: FnMut(&mut WitnessInputRef),
    {
        for input_ref in &mut self.input_refs {
            visitor(input_ref);
        }
        for group in &mut self.additional_signers {
            for input_ref in &mut group.input_refs {
                visitor(input_ref);
            }
        }
    }

    /// Serializes the witness in the canonical full-transaction form.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&(self.pubkey.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.pubkey);
        out.extend_from_slice(&(self.input_refs.len() as u32).to_le_bytes());
        for item in &self.input_refs {
            out.extend_from_slice(&item.input_index.to_le_bytes());
            out.extend_from_slice(&item.sig_ref_short);
            out.extend_from_slice(&item.witness_commit_ref);
        }
        out.extend_from_slice(&(self.additional_signers.len() as u32).to_le_bytes());
        for group in &self.additional_signers {
            out.extend_from_slice(&(group.signature.len() as u32).to_le_bytes());
            out.extend_from_slice(&group.signature);
            out.extend_from_slice(&(group.pubkey.len() as u32).to_le_bytes());
            out.extend_from_slice(&group.pubkey);
            out.extend_from_slice(&(group.input_refs.len() as u32).to_le_bytes());
            for item in &group.input_refs {
                out.extend_from_slice(&item.input_index.to_le_bytes());
                out.extend_from_slice(&item.sig_ref_short);
                out.extend_from_slice(&item.witness_commit_ref);
            }
        }
        out
    }

    /// Serializes the witness using compact-size prefixes for relay paths.
    pub fn compact_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            compact_size_len(self.signature.len())
                + self.signature.len()
                + compact_size_len(self.pubkey.len())
                + self.pubkey.len()
                + compact_size_len(self.input_refs.len())
                + self.input_refs.len() * 22
                + compact_size_len(self.additional_signers.len())
                + self
                    .additional_signers
                    .iter()
                    .map(|group| {
                        compact_size_len(group.signature.len())
                            + group.signature.len()
                            + compact_size_len(group.pubkey.len())
                            + group.pubkey.len()
                            + compact_size_len(group.input_refs.len())
                            + group.input_refs.len() * 22
                    })
                    .sum::<usize>(),
        );
        write_compact_size(&mut out, self.signature.len());
        out.extend_from_slice(&self.signature);
        write_compact_size(&mut out, self.pubkey.len());
        out.extend_from_slice(&self.pubkey);
        write_compact_size(&mut out, self.input_refs.len());
        for item in &self.input_refs {
            out.extend_from_slice(&item.input_index.to_le_bytes());
            out.extend_from_slice(&item.sig_ref_short);
            out.extend_from_slice(&item.witness_commit_ref);
        }
        write_compact_size(&mut out, self.additional_signers.len());
        for group in &self.additional_signers {
            write_compact_size(&mut out, group.signature.len());
            out.extend_from_slice(&group.signature);
            write_compact_size(&mut out, group.pubkey.len());
            out.extend_from_slice(&group.pubkey);
            write_compact_size(&mut out, group.input_refs.len());
            for item in &group.input_refs {
                out.extend_from_slice(&item.input_index.to_le_bytes());
                out.extend_from_slice(&item.sig_ref_short);
                out.extend_from_slice(&item.witness_commit_ref);
            }
        }
        out
    }

    /// Returns the subset of witness bytes committed by the witness tree.
    pub fn commitment_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_commitment_bytes(&mut out);
        out
    }

    /// Parses a canonical witness blob.
    ///
    /// SECURITY: Length checks reject malformed Falcon material before higher
    /// layers attempt signature verification.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut offset = 0usize;
        let read_u32 = |bytes: &[u8], offset: &mut usize| -> Option<u32> {
            let end = offset.checked_add(4)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 4];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u32::from_le_bytes(buf))
        };
        let read_vec = |bytes: &[u8], offset: &mut usize, len: usize| -> Option<Vec<u8>> {
            let end = offset.checked_add(len)?;
            let slice = bytes.get(*offset..end)?;
            *offset = end;
            Some(slice.to_vec())
        };

        let sig_len = read_u32(bytes, &mut offset)? as usize;
        if sig_len != FALCON_512_SIGNATURE_BYTES && sig_len != SLH_DSA_SHAKE_128S_SIGNATURE_BYTES {
            return None;
        }
        let signature = read_vec(bytes, &mut offset, sig_len)?;
        let pubkey_len = read_u32(bytes, &mut offset)? as usize;
        if !is_canonical_witness_key_signature_shape(sig_len, pubkey_len) {
            return None;
        }
        let pubkey = read_vec(bytes, &mut offset, pubkey_len)?;
        let ref_count = read_u32(bytes, &mut offset)? as usize;
        if ref_count > MAX_WITNESS_INPUT_REFS {
            return None;
        }
        if ref_count > bytes.len().saturating_sub(offset) / TX_WITNESS_INPUT_REF_BYTES {
            return None;
        }
        let mut input_refs = Vec::with_capacity(ref_count);
        for _ in 0..ref_count {
            let input_index = read_u32(bytes, &mut offset)?;
            let sig_ref_short = {
                let bytes = bytes.get(offset..offset.checked_add(2)?)?;
                let mut out = [0u8; 2];
                out.copy_from_slice(bytes);
                offset += 2;
                out
            };
            let witness_commit_ref = {
                let bytes = bytes.get(offset..offset.checked_add(16)?)?;
                let mut out = [0u8; 16];
                out.copy_from_slice(bytes);
                offset += 16;
                out
            };
            input_refs.push(WitnessInputRef {
                input_index,
                sig_ref_short,
                witness_commit_ref,
            });
        }
        let additional_group_count = read_u32(bytes, &mut offset)? as usize;
        if additional_group_count
            > bytes.len().saturating_sub(offset) / MIN_ADDITIONAL_SIGNER_BYTES.max(1)
        {
            return None;
        }
        let mut additional_signers = Vec::with_capacity(additional_group_count);
        let mut total_ref_count = ref_count;
        for _ in 0..additional_group_count {
            let signature_len = read_u32(bytes, &mut offset)? as usize;
            if signature_len != FALCON_512_SIGNATURE_BYTES
                && signature_len != SLH_DSA_SHAKE_128S_SIGNATURE_BYTES
            {
                return None;
            }
            let signature = read_vec(bytes, &mut offset, signature_len)?;
            let pubkey_len = read_u32(bytes, &mut offset)? as usize;
            if !is_canonical_witness_key_signature_shape(signature_len, pubkey_len) {
                return None;
            }
            let pubkey = read_vec(bytes, &mut offset, pubkey_len)?;
            let group_ref_count = read_u32(bytes, &mut offset)? as usize;
            total_ref_count = total_ref_count.checked_add(group_ref_count)?;
            if total_ref_count > MAX_WITNESS_INPUT_REFS {
                return None;
            }
            if group_ref_count > bytes.len().saturating_sub(offset) / TX_WITNESS_INPUT_REF_BYTES {
                return None;
            }
            let mut group_input_refs = Vec::with_capacity(group_ref_count);
            for _ in 0..group_ref_count {
                let input_index = read_u32(bytes, &mut offset)?;
                let sig_ref_short = {
                    let bytes = bytes.get(offset..offset.checked_add(2)?)?;
                    let mut out = [0u8; 2];
                    out.copy_from_slice(bytes);
                    offset += 2;
                    out
                };
                let witness_commit_ref = {
                    let bytes = bytes.get(offset..offset.checked_add(16)?)?;
                    let mut out = [0u8; 16];
                    out.copy_from_slice(bytes);
                    offset += 16;
                    out
                };
                group_input_refs.push(WitnessInputRef {
                    input_index,
                    sig_ref_short,
                    witness_commit_ref,
                });
            }
            additional_signers.push(WitnessSignerGroup {
                signature,
                pubkey,
                input_refs: group_input_refs,
            });
        }
        if offset != bytes.len() {
            return None;
        }
        Some(Self {
            signature,
            pubkey,
            input_refs,
            additional_signers,
        })
    }
}

/// Reference to one previously created output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_txid: [u8; 48],
    pub output_index: u32,
    pub unlocking_script: Vec<u8>,
}

/// Spendable output created by a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub value_atoms: u64,
    pub locking_script: Vec<u8>,
}

/// Canonical Atho transaction body.
///
/// The `witness` field stores the canonical serialized [`TxWitness`] bytes so
/// the transaction can move through storage and the network as a single object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u16,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u32,
    pub witness: Vec<u8>,
}

impl Transaction {
    /// Returns `true` when the transaction is a coinbase.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty()
    }

    /// Returns the sum of all output values in atoms.
    pub fn checked_output_value_atoms(&self) -> Option<u64> {
        self.outputs
            .iter()
            .try_fold(0u64, |total, output| total.checked_add(output.value_atoms))
    }

    /// Returns the canonical bytes used for txid calculation.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.base_bytes()
    }

    pub fn write_base_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            out.extend_from_slice(&input.previous_txid);
            out.extend_from_slice(&input.output_index.to_le_bytes());
            out.extend_from_slice(&(input.unlocking_script.len() as u32).to_le_bytes());
            out.extend_from_slice(&input.unlocking_script);
        }
        out.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            out.extend_from_slice(&output.value_atoms.to_le_bytes());
            out.extend_from_slice(&(output.locking_script.len() as u32).to_le_bytes());
            out.extend_from_slice(&output.locking_script);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
    }

    pub fn update_base_hasher<D: Digest>(&self, hasher: &mut D) {
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            hasher.update(input.previous_txid);
            hasher.update(input.output_index.to_le_bytes());
            hasher.update((input.unlocking_script.len() as u32).to_le_bytes());
            hasher.update(&input.unlocking_script);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            hasher.update(output.value_atoms.to_le_bytes());
            hasher.update((output.locking_script.len() as u32).to_le_bytes());
            hasher.update(&output.locking_script);
        }
        hasher.update(self.lock_time.to_le_bytes());
    }

    pub fn base_size_bytes(&self) -> usize {
        let inputs_size = self.inputs.iter().fold(0usize, |size, input| {
            size.saturating_add(MIN_TRANSACTION_INPUT_BYTES)
                .saturating_add(input.unlocking_script.len())
        });
        let outputs_size = self.outputs.iter().fold(0usize, |size, output| {
            size.saturating_add(MIN_TRANSACTION_OUTPUT_BYTES)
                .saturating_add(output.locking_script.len())
        });
        2usize
            .saturating_add(4)
            .saturating_add(inputs_size)
            .saturating_add(4)
            .saturating_add(outputs_size)
            .saturating_add(4)
    }

    pub fn full_size_bytes(&self) -> usize {
        self.base_size_bytes()
            .saturating_add(2)
            .saturating_add(4)
            .saturating_add(self.witness.len())
    }

    pub fn write_full_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0x00);
        out.push(0x01);
        out.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            out.extend_from_slice(&input.previous_txid);
            out.extend_from_slice(&input.output_index.to_le_bytes());
            out.extend_from_slice(&(input.unlocking_script.len() as u32).to_le_bytes());
            out.extend_from_slice(&input.unlocking_script);
        }
        out.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            out.extend_from_slice(&output.value_atoms.to_le_bytes());
            out.extend_from_slice(&(output.locking_script.len() as u32).to_le_bytes());
            out.extend_from_slice(&output.locking_script);
        }
        out.extend_from_slice(&(self.witness.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.witness);
        out.extend_from_slice(&self.lock_time.to_le_bytes());
    }

    pub fn update_full_hasher<D: Digest>(&self, hasher: &mut D) {
        hasher.update(self.version.to_le_bytes());
        hasher.update([0x00, 0x01]);
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            hasher.update(input.previous_txid);
            hasher.update(input.output_index.to_le_bytes());
            hasher.update((input.unlocking_script.len() as u32).to_le_bytes());
            hasher.update(&input.unlocking_script);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for output in &self.outputs {
            hasher.update(output.value_atoms.to_le_bytes());
            hasher.update((output.locking_script.len() as u32).to_le_bytes());
            hasher.update(&output.locking_script);
        }
        hasher.update((self.witness.len() as u32).to_le_bytes());
        hasher.update(&self.witness);
        hasher.update(self.lock_time.to_le_bytes());
    }

    pub fn compact_size_bytes(&self) -> usize {
        2 + compact_size_len(self.inputs.len())
            + self
                .inputs
                .iter()
                .map(|input| {
                    48 + 4
                        + compact_size_len(input.unlocking_script.len())
                        + input.unlocking_script.len()
                })
                .sum::<usize>()
            + compact_size_len(self.outputs.len())
            + self
                .outputs
                .iter()
                .map(|output| {
                    8 + compact_size_len(output.locking_script.len()) + output.locking_script.len()
                })
                .sum::<usize>()
            + 4
            + compact_size_len(self.witness.len())
            + self.witness.len()
    }

    /// Serializes the full transaction including witness bytes.
    pub fn full_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.full_size_bytes());
        self.write_full_bytes(&mut out);
        out
    }

    /// Appends the exact full transaction encoding to an existing buffer.
    /// Serializes the transaction using compact-size prefixes for relay paths.
    pub fn compact_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.compact_size_bytes());
        self.write_compact_bytes(&mut out);
        out
    }

    /// Appends the compact relay encoding to an existing buffer.
    pub fn write_compact_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(out, self.inputs.len());
        for input in &self.inputs {
            out.extend_from_slice(&input.previous_txid);
            out.extend_from_slice(&input.output_index.to_le_bytes());
            write_compact_size(out, input.unlocking_script.len());
            out.extend_from_slice(&input.unlocking_script);
        }
        write_compact_size(out, self.outputs.len());
        for output in &self.outputs {
            out.extend_from_slice(&output.value_atoms.to_le_bytes());
            write_compact_size(out, output.locking_script.len());
            out.extend_from_slice(&output.locking_script);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        write_compact_size(out, self.witness.len());
        out.extend_from_slice(&self.witness);
    }

    /// Serializes the base transaction form used for txid hashing.
    pub fn base_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.base_size_bytes());
        self.write_base_bytes(&mut out);
        out
    }

    /// Returns the witness byte count carried by the transaction.
    pub fn witness_bytes(&self) -> usize {
        self.witness.len()
    }

    pub fn weight_bytes(&self) -> usize {
        weight_from_base_and_total(self.base_size_bytes(), self.full_size_bytes())
    }

    pub fn vsize_bytes(&self) -> usize {
        vsize_from_weight(self.weight_bytes())
    }

    /// Returns the effective feerate for the provided absolute fee.
    pub fn feerate_atoms_per_vbyte(&self, fee_atoms: u64) -> (u64, usize) {
        let vsize = self.vsize_bytes().max(1);
        (fee_atoms / vsize as u64, vsize)
    }

    /// Computes the canonical transaction identifier.
    ///
    /// CONSENSUS: Atho txids exclude witness bytes, matching the canonical base
    /// serialization used in UTXO references and Merkle roots.
    pub fn txid(&self) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.update_base_hasher(&mut hasher);
        hasher.finalize().into()
    }

    pub fn wtxid(&self) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.update_full_hasher(&mut hasher);
        hasher.finalize().into()
    }

    pub fn witness_commitment_hash(&self) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.update_base_hasher(&mut hasher);
        if self.witness.is_empty() {
            // Preserve the historical empty-coinbase commitment so genesis and
            // zero-witness block templates remain stable.
        } else if let Some(witness) = self.witness_payload() {
            hasher.update([1u8]);
            witness.update_commitment_hasher(&mut hasher);
        } else {
            hasher.update([2u8]);
            hasher.update((self.witness.len() as u32).to_le_bytes());
            hasher.update(&self.witness);
        }
        hasher.finalize().into()
    }

    fn update_signing_hasher_for_input_indexes<D: Digest>(
        &self,
        hasher: &mut D,
        input_indexes: &[u32],
    ) {
        self.update_base_hasher(hasher);
        hasher.update((input_indexes.len() as u32).to_le_bytes());
        for input_index in input_indexes {
            hasher.update(input_index.to_le_bytes());
        }
    }

    /// Canonical prehash for Atho transaction signatures that cover all inputs.
    pub fn signing_digest(&self) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.update_base_hasher(&mut hasher);
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for input_index in 0..self.inputs.len() {
            hasher.update((input_index as u32).to_le_bytes());
        }
        hasher.finalize().into()
    }

    /// Canonical prehash for one grouped signer inside a transaction.
    pub fn signing_digest_for_input_indexes(&self, input_indexes: &[u32]) -> [u8; 48] {
        let mut hasher = Sha3_384::new();
        self.update_signing_hasher_for_input_indexes(&mut hasher, input_indexes);
        hasher.finalize().into()
    }

    /// Computes grouped-signer prehashes while hashing the transaction body once.
    ///
    /// CONSENSUS: Each returned digest is byte-for-byte identical to calling
    /// [`Transaction::signing_digest_for_input_indexes`] for the same group.
    pub fn signing_digests_for_input_index_groups(
        &self,
        input_index_groups: &[&[u32]],
    ) -> Vec<[u8; 48]> {
        let mut base_hasher = Sha3_384::new();
        self.update_base_hasher(&mut base_hasher);
        input_index_groups
            .iter()
            .map(|input_indexes| {
                let mut hasher = base_hasher.clone();
                hasher.update((input_indexes.len() as u32).to_le_bytes());
                for input_index in *input_indexes {
                    hasher.update(input_index.to_le_bytes());
                }
                hasher.finalize().into()
            })
            .collect()
    }

    pub fn witness_payload(&self) -> Option<TxWitness> {
        if self.witness.is_empty() {
            return None;
        }
        TxWitness::from_bytes(&self.witness)
    }

    /// Parses the canonical full-transaction byte layout emitted by
    /// [`Transaction::full_bytes`].
    ///
    /// CONSENSUS: Disk and recovery code must decode exactly the same bytes
    /// that hashing and relay code produce. Diverging decoders would create
    /// storage-only transaction shapes that the rest of the node cannot verify.
    pub fn from_full_bytes(bytes: &[u8]) -> Option<Self> {
        fn read_u16(bytes: &[u8], offset: &mut usize) -> Option<u16> {
            let end = offset.checked_add(2)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 2];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u16::from_le_bytes(buf))
        }

        fn read_u32(bytes: &[u8], offset: &mut usize) -> Option<u32> {
            let end = offset.checked_add(4)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 4];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u32::from_le_bytes(buf))
        }

        fn read_u64(bytes: &[u8], offset: &mut usize) -> Option<u64> {
            let end = offset.checked_add(8)?;
            let slice = bytes.get(*offset..end)?;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(slice);
            *offset = end;
            Some(u64::from_le_bytes(buf))
        }

        fn read_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> Option<[u8; N]> {
            let end = offset.checked_add(N)?;
            let slice = bytes.get(*offset..end)?;
            let mut out = [0u8; N];
            out.copy_from_slice(slice);
            *offset = end;
            Some(out)
        }

        fn read_vec(bytes: &[u8], offset: &mut usize, len: usize) -> Option<Vec<u8>> {
            let end = offset.checked_add(len)?;
            let slice = bytes.get(*offset..end)?;
            *offset = end;
            Some(slice.to_vec())
        }

        let mut offset = 0usize;
        let version = read_u16(bytes, &mut offset)?;
        if bytes.get(offset..offset.checked_add(2)?)? != [0x00, 0x01] {
            return None;
        }
        offset += 2;

        let input_count = read_u32(bytes, &mut offset)? as usize;
        if input_count > bytes.len().saturating_sub(offset) / MIN_TRANSACTION_INPUT_BYTES {
            return None;
        }
        let mut inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            let previous_txid = read_array::<48>(bytes, &mut offset)?;
            let output_index = read_u32(bytes, &mut offset)?;
            let unlocking_len = read_u32(bytes, &mut offset)? as usize;
            let unlocking_script = read_vec(bytes, &mut offset, unlocking_len)?;
            inputs.push(TxInput {
                previous_txid,
                output_index,
                unlocking_script,
            });
        }

        let output_count = read_u32(bytes, &mut offset)? as usize;
        if output_count > bytes.len().saturating_sub(offset) / MIN_TRANSACTION_OUTPUT_BYTES {
            return None;
        }
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            let value_atoms = read_u64(bytes, &mut offset)?;
            let locking_len = read_u32(bytes, &mut offset)? as usize;
            let locking_script = read_vec(bytes, &mut offset, locking_len)?;
            outputs.push(TxOutput {
                value_atoms,
                locking_script,
            });
        }

        let witness_len = read_u32(bytes, &mut offset)? as usize;
        let witness = read_vec(bytes, &mut offset, witness_len)?;
        if !witness.is_empty() && TxWitness::from_bytes(&witness).is_none() {
            return None;
        }
        let lock_time = read_u32(bytes, &mut offset)?;
        if offset != bytes.len() {
            return None;
        }
        Some(Self {
            version,
            inputs,
            outputs,
            lock_time,
            witness,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES, MAX_TRANSACTION_RAW_BYTES,
        MAX_WITNESS_INPUT_REFS, MIN_TRANSACTION_FULL_BYTES_WITH_ONE_INPUT_AND_ONE_OUTPUT,
        TX_WITNESS_FIXED_BYTES, WITNESS_SCALE_FACTOR,
    };

    #[test]
    fn serialized_sizes_and_weight_match_canonical_bytes_across_boundaries() {
        let cases = [
            (0, 0, 0, 0, 0),
            (1, 1, 0, 0, 0),
            (1, 2, 1, 32, 1),
            (2, 1, 252, 253, 3),
            (1, 1, 253, 252, 4),
            (1, 1, 65_535, 65_536, 65_536),
            (253, 253, 0, 0, 253),
        ];

        for (input_count, output_count, unlocking_len, locking_len, witness_len) in cases {
            let tx = Transaction {
                version: 1,
                inputs: (0..input_count)
                    .map(|index| TxInput {
                        previous_txid: [index as u8; 48],
                        output_index: index as u32,
                        unlocking_script: vec![0x11; unlocking_len],
                    })
                    .collect(),
                outputs: (0..output_count)
                    .map(|index| TxOutput {
                        value_atoms: index as u64,
                        locking_script: vec![0x22; locking_len],
                    })
                    .collect(),
                lock_time: 7,
                witness: vec![0x33; witness_len],
            };
            let base_bytes = tx.base_bytes();
            let full_bytes = tx.full_bytes();
            let compact_bytes = tx.compact_bytes();
            let extension_bytes = full_bytes
                .len()
                .checked_sub(base_bytes.len())
                .expect("full encoding includes the base fields");

            assert_eq!(base_bytes.len(), tx.base_size_bytes());
            assert_eq!(full_bytes.len(), tx.full_size_bytes());
            assert_eq!(compact_bytes.len(), tx.compact_size_bytes());
            assert_eq!(tx.canonical_bytes(), base_bytes);
            assert_eq!(extension_bytes, 2 + 4 + witness_len);
            assert_eq!(
                tx.weight_bytes(),
                base_bytes.len() * WITNESS_SCALE_FACTOR + extension_bytes
            );
            assert_eq!(
                tx.vsize_bytes(),
                base_bytes.len() + extension_bytes.div_ceil(WITNESS_SCALE_FACTOR)
            );
            assert!(base_bytes.len() <= tx.vsize_bytes());
            assert!(tx.vsize_bytes() <= full_bytes.len());
        }
    }

    #[test]
    fn canonical_minimum_and_witness_budget_constants_match_the_layout() {
        let minimum = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [0; 48],
                output_index: 0,
                unlocking_script: vec![],
            }],
            outputs: vec![TxOutput {
                value_atoms: 0,
                locking_script: vec![],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let fixed_witness = TxWitness {
            signature: vec![0; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![0; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![],
            additional_signers: vec![],
        };

        assert_eq!(
            minimum.full_bytes().len(),
            MIN_TRANSACTION_FULL_BYTES_WITH_ONE_INPUT_AND_ONE_OUTPUT
        );
        assert_eq!(
            fixed_witness.canonical_bytes().len(),
            TX_WITNESS_FIXED_BYTES
        );

        let maximum_ref_layout = MIN_TRANSACTION_FULL_BYTES_WITH_ONE_INPUT_AND_ONE_OUTPUT
            + TX_WITNESS_FIXED_BYTES
            + MAX_WITNESS_INPUT_REFS * TX_WITNESS_INPUT_REF_BYTES;
        let one_more_ref_layout = maximum_ref_layout + TX_WITNESS_INPUT_REF_BYTES;
        assert!(maximum_ref_layout <= MAX_TRANSACTION_RAW_BYTES);
        assert!(one_more_ref_layout > MAX_TRANSACTION_RAW_BYTES);
    }

    #[test]
    fn four_more_witness_bytes_add_exactly_one_vbyte() {
        let mut tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witness: vec![0; 1],
        };
        let before_raw = tx.full_size_bytes();
        let before_weight = tx.weight_bytes();
        let before_vsize = tx.vsize_bytes();
        tx.witness.extend_from_slice(&[0; WITNESS_SCALE_FACTOR]);

        assert_eq!(tx.full_size_bytes(), before_raw + WITNESS_SCALE_FACTOR);
        assert_eq!(tx.weight_bytes(), before_weight + WITNESS_SCALE_FACTOR);
        assert_eq!(tx.vsize_bytes(), before_vsize + 1);
    }

    #[test]
    fn txid_is_stable_for_canonical_encoding() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![4, 5],
            }],
            lock_time: 0,
            witness: vec![],
        };

        assert_ne!(tx.txid(), tx.signing_digest());
        assert!(!tx.canonical_bytes().is_empty());
        assert_eq!(tx.vsize_bytes(), tx.weight_bytes().div_ceil(4));
    }

    #[test]
    fn witness_changes_wtxid_but_not_txid() {
        let base = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![4, 5],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let mut with_witness = base.clone();
        with_witness.witness = vec![9, 8, 7, 6];

        assert_eq!(base.txid(), with_witness.txid());
        assert_eq!(base.signing_digest(), with_witness.signing_digest());
        assert_ne!(base.wtxid(), with_witness.wtxid());
    }

    #[test]
    fn witness_commitment_hash_ignores_block_specific_commit_refs() {
        let mut base = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![4; 32],
            }],
            lock_time: 0,
            witness: TxWitness {
                signature: vec![1; FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![2; FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [3, 4],
                    witness_commit_ref: [5; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        };
        let base_hash = base.witness_commitment_hash();
        let mut witness = TxWitness::from_bytes(&base.witness).expect("decode witness");
        witness.input_refs[0].witness_commit_ref = [9; 16];
        base.witness = witness.canonical_bytes();
        assert_eq!(base_hash, base.witness_commitment_hash());
    }

    #[test]
    fn malformed_witness_bytes_change_commitment_hash() {
        let base = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![4; 32],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let mut malformed = base.clone();
        malformed.witness = vec![0xde, 0xad, 0xbe, 0xef];
        assert_ne!(
            base.witness_commitment_hash(),
            malformed.witness_commitment_hash()
        );
    }

    #[test]
    fn compact_bytes_are_not_larger_than_full_bytes() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![4, 5],
            }],
            lock_time: 0,
            witness: vec![9, 9, 9],
        };

        assert!(tx.compact_bytes().len() <= tx.full_bytes().len());
    }

    #[test]
    fn witness_payload_round_trips() {
        let payload = TxWitness {
            signature: vec![1; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![4; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![
                WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [6, 7],
                    witness_commit_ref: [8; 16],
                },
                WitnessInputRef {
                    input_index: 1,
                    sig_ref_short: [9, 10],
                    witness_commit_ref: [11; 16],
                },
            ],
            additional_signers: vec![],
        };
        let encoded = payload.canonical_bytes();
        let decoded = TxWitness::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn witness_payload_with_additional_standard_and_slh_signers_round_trips() {
        let payload = TxWitness {
            signature: vec![1; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![2; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [3, 4],
                witness_commit_ref: [5; 16],
            }],
            additional_signers: vec![WitnessSignerGroup {
                signature: vec![6; SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
                pubkey: vec![7; SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
                input_refs: vec![WitnessInputRef {
                    input_index: 1,
                    sig_ref_short: [8, 9],
                    witness_commit_ref: [10; 16],
                }],
            }],
        };

        let encoded = payload.canonical_bytes();
        assert_eq!(TxWitness::from_bytes(&encoded), Some(payload));
    }

    #[test]
    fn slh_witness_payload_round_trips_and_mixed_shape_is_rejected() {
        let payload = TxWitness {
            signature: vec![1; SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
            pubkey: vec![4; SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [6, 7],
                witness_commit_ref: [8; 16],
            }],
            additional_signers: Vec::new(),
        };
        assert_eq!(
            TxWitness::from_bytes(&payload.canonical_bytes()),
            Some(payload)
        );

        let mixed = TxWitness {
            signature: vec![1; SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
            pubkey: vec![4; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: Vec::new(),
            additional_signers: Vec::new(),
        };
        assert!(TxWitness::from_bytes(&mixed.canonical_bytes()).is_none());
    }

    #[test]
    fn witness_payload_rejects_oversized_signature_length() {
        let payload = TxWitness {
            signature: vec![1; FALCON_512_SIGNATURE_BYTES + 1],
            pubkey: vec![4; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [6, 7],
                witness_commit_ref: [8; 16],
            }],
            additional_signers: vec![],
        };
        let encoded = payload.canonical_bytes();
        assert!(TxWitness::from_bytes(&encoded).is_none());
    }

    #[test]
    fn witness_payload_rejects_oversized_pubkey_length() {
        let payload = TxWitness {
            signature: vec![1; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![4; FALCON_512_PUBLIC_KEY_BYTES + 1],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [6, 7],
                witness_commit_ref: [8; 16],
            }],
            additional_signers: vec![],
        };
        let encoded = payload.canonical_bytes();
        assert!(TxWitness::from_bytes(&encoded).is_none());
    }

    #[test]
    fn witness_payload_rejects_truncated_payload() {
        let payload = TxWitness {
            signature: vec![1; FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![4; FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [6, 7],
                witness_commit_ref: [8; 16],
            }],
            additional_signers: vec![],
        };
        let mut encoded = payload.canonical_bytes();
        encoded.pop();
        assert!(TxWitness::from_bytes(&encoded).is_none());
    }

    #[test]
    fn witness_payload_rejects_ref_count_above_budget() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&(FALCON_512_SIGNATURE_BYTES as u32).to_le_bytes());
        encoded.extend_from_slice(&vec![1u8; FALCON_512_SIGNATURE_BYTES]);
        encoded.extend_from_slice(&(FALCON_512_PUBLIC_KEY_BYTES as u32).to_le_bytes());
        encoded.extend_from_slice(&vec![4u8; FALCON_512_PUBLIC_KEY_BYTES]);
        encoded.extend_from_slice(&((MAX_WITNESS_INPUT_REFS + 1) as u32).to_le_bytes());
        assert!(TxWitness::from_bytes(&encoded).is_none());
    }

    #[test]
    fn full_bytes_round_trip() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [9; 48],
                output_index: 3,
                unlocking_script: vec![1, 2, 3, 4],
            }],
            outputs: vec![
                TxOutput {
                    value_atoms: 500,
                    locking_script: vec![5, 6],
                },
                TxOutput {
                    value_atoms: 700,
                    locking_script: vec![7, 8, 9],
                },
            ],
            lock_time: 44,
            witness: TxWitness {
                signature: vec![1; FALCON_512_SIGNATURE_BYTES],
                pubkey: vec![2; FALCON_512_PUBLIC_KEY_BYTES],
                input_refs: vec![WitnessInputRef {
                    input_index: 0,
                    sig_ref_short: [3, 4],
                    witness_commit_ref: [5; 16],
                }],
                additional_signers: vec![],
            }
            .canonical_bytes(),
        };
        let encoded = tx.full_bytes();
        let decoded = Transaction::from_full_bytes(&encoded).expect("decode tx");
        assert_eq!(decoded, tx);
    }

    #[test]
    fn full_bytes_rejects_trailing_bytes_and_bad_marker() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [9; 48],
                output_index: 3,
                unlocking_script: vec![1, 2, 3, 4],
            }],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![5; 32],
            }],
            lock_time: 44,
            witness: vec![],
        };

        let mut trailing = tx.full_bytes();
        trailing.push(0);
        assert!(Transaction::from_full_bytes(&trailing).is_none());

        let mut bad_marker = tx.full_bytes();
        bad_marker[2] = 0x01;
        assert!(Transaction::from_full_bytes(&bad_marker).is_none());
    }

    #[test]
    fn checked_output_value_atoms_rejects_overflow() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [9; 48],
                output_index: 3,
                unlocking_script: vec![1, 2, 3, 4],
            }],
            outputs: vec![
                TxOutput {
                    value_atoms: u64::MAX,
                    locking_script: vec![5, 6],
                },
                TxOutput {
                    value_atoms: 1,
                    locking_script: vec![7, 8, 9],
                },
            ],
            lock_time: 44,
            witness: vec![],
        };

        assert_eq!(tx.checked_output_value_atoms(), None);
    }
}

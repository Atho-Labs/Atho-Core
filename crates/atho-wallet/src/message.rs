// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho wallet message-signing proof format.
//!
//! Message proofs are intentionally separate from transaction signatures. They
//! prove control of a wallet address without authorizing a spend.

use atho_core::address::{
    decode_payment_address, public_key_digest, slh_locking_script, slh_public_key_commitment,
    AuthorizationProfile,
};
use atho_core::consensus::signatures::{message_signing_digest, AthoSignatureDomain};
use atho_core::network::Network;
use atho_crypto::falcon::{
    sign, verify_bytes, FalconPublicKey, FalconSecretKey, FalconSignature,
    FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
};
use atho_crypto::slh_dsa::{
    self, SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
};
use std::collections::BTreeMap;
use thiserror::Error;

pub const ATHO_SIGNED_MESSAGE_BEGIN: &str = "-----BEGIN ATHO SIGNED MESSAGE-----";
pub const ATHO_SIGNED_MESSAGE_END: &str = "-----END ATHO SIGNED MESSAGE-----";
pub const ATHO_SIGNED_MESSAGE_VERSION: u32 = 1;
pub const MAX_SIGNED_MESSAGE_BYTES: usize = 64 * 1024;
/// Bound untrusted armor before normalization, field collection or hex allocation.
pub const MAX_ARMORED_MESSAGE_BYTES: usize = 2
    * (MAX_SIGNED_MESSAGE_BYTES + FALCON_512_PUBLIC_KEY_BYTES + SLH_DSA_SHAKE_128S_SIGNATURE_BYTES)
    + 2048;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MessageProofError {
    #[error("message must not be empty")]
    EmptyMessage,
    #[error("message is too large")]
    MessageTooLarge,
    #[error("address is invalid: {0}")]
    InvalidAddress(String),
    #[error("address belongs to the wrong network")]
    WrongNetwork,
    #[error("public key does not match the address")]
    PublicKeyAddressMismatch,
    #[error("invalid signed message proof: {0}")]
    InvalidProof(&'static str),
    #[error("invalid hex in {0}")]
    InvalidHex(&'static str),
    #[error("unsupported signed message version")]
    UnsupportedVersion,
    #[error("unsupported network")]
    UnsupportedNetwork,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("signature verification failed")]
    SignatureVerificationFailed,
    #[error("message signing failed: {0}")]
    SigningFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMessageProof {
    pub network: Network,
    pub address: String,
    pub public_key: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedMessageProof {
    pub fn to_armored(&self) -> String {
        format!(
            "{begin}\n\
             Version: {version}\n\
             Network: {network}\n\
             Address: {address}\n\
             PublicKeyHex: {public_key}\n\
             MessageHex: {message}\n\
             SignatureHex: {signature}\n\
             {end}\n",
            begin = ATHO_SIGNED_MESSAGE_BEGIN,
            version = ATHO_SIGNED_MESSAGE_VERSION,
            network = self.network.id(),
            address = self.address,
            public_key = hex::encode(&self.public_key),
            message = hex::encode(&self.message),
            signature = hex::encode(&self.signature),
            end = ATHO_SIGNED_MESSAGE_END,
        )
    }

    pub fn message_text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.message).into_owned()
    }
}

pub fn sign_message_proof(
    network: Network,
    address: &str,
    public_key: &[u8],
    secret_key: &FalconSecretKey,
    message: &[u8],
) -> Result<SignedMessageProof, MessageProofError> {
    validate_message_size(message)?;
    if validate_address_public_key(network, address, public_key)?
        != AuthorizationProfile::StandardFalcon512
    {
        return Err(MessageProofError::InvalidPublicKey);
    }
    let digest = message_signing_digest(network, address, public_key, message);
    let signature = sign(AthoSignatureDomain::Message, secret_key, &digest)
        .map_err(|err| MessageProofError::SigningFailed(err.to_string()))?;
    Ok(SignedMessageProof {
        network,
        address: address.to_string(),
        public_key: public_key.to_vec(),
        message: message.to_vec(),
        signature: signature.0,
    })
}

pub fn verify_signed_message(armored: &str) -> Result<SignedMessageProof, MessageProofError> {
    let proof = parse_signed_message(armored)?;
    validate_message_size(&proof.message)?;
    let profile = validate_address_public_key(proof.network, &proof.address, &proof.public_key)?;
    match profile {
        AuthorizationProfile::StandardFalcon512 => {
            FalconSignature::from_bytes(&proof.signature)
                .map_err(|_| MessageProofError::InvalidSignature)?;
        }
        AuthorizationProfile::HashSlhDsaShake128s => {
            slh_dsa::SlhDsaShake128sSignature::from_bytes(&proof.signature)
                .map_err(|_| MessageProofError::InvalidSignature)?;
        }
    }
    let digest = message_signing_digest(
        proof.network,
        &proof.address,
        &proof.public_key,
        &proof.message,
    );
    let verified = match profile {
        AuthorizationProfile::StandardFalcon512 => verify_bytes(
            AthoSignatureDomain::Message,
            &proof.public_key,
            &digest,
            &proof.signature,
        ),
        AuthorizationProfile::HashSlhDsaShake128s => slh_dsa::verify_bytes(
            AthoSignatureDomain::Message,
            &proof.public_key,
            &digest,
            &proof.signature,
        ),
    }
    .map_err(|err| MessageProofError::SigningFailed(err.to_string()))?;
    if !verified {
        return Err(MessageProofError::SignatureVerificationFailed);
    }
    Ok(proof)
}

fn validate_message_size(message: &[u8]) -> Result<(), MessageProofError> {
    if message.is_empty() {
        return Err(MessageProofError::EmptyMessage);
    }
    if message.len() > MAX_SIGNED_MESSAGE_BYTES {
        return Err(MessageProofError::MessageTooLarge);
    }
    Ok(())
}

fn validate_address_public_key(
    network: Network,
    address: &str,
    public_key: &[u8],
) -> Result<AuthorizationProfile, MessageProofError> {
    if matches!(address.as_bytes().first(), Some(b'A' | b'T' | b'R' | b'P')) {
        let encoded_network = atho_core::address::decode_payment_address_auto(address)
            .map_err(|err| MessageProofError::InvalidAddress(err.to_string()))?;
        if encoded_network.network != network {
            return Err(MessageProofError::WrongNetwork);
        }
    } else if (address.starts_with('V') && network != Network::Mainnet)
        || (address.starts_with('N') && network == Network::Mainnet)
    {
        return Err(MessageProofError::WrongNetwork);
    }
    let destination = decode_payment_address(address, network)
        .map_err(|err| MessageProofError::InvalidAddress(err.to_string()))?;
    let expected_lock = match destination.profile {
        AuthorizationProfile::StandardFalcon512 => {
            FalconPublicKey::from_bytes(public_key)
                .map_err(|_| MessageProofError::InvalidPublicKey)?;
            atho_core::address::falcon_locking_script(&public_key_digest(network, public_key))
                .to_vec()
        }
        AuthorizationProfile::HashSlhDsaShake128s => {
            slh_dsa::SlhDsaShake128sPublicKey::from_bytes(public_key)
                .map_err(|_| MessageProofError::InvalidPublicKey)?;
            slh_locking_script(&slh_public_key_commitment(network, public_key)).to_vec()
        }
    };
    if expected_lock != destination.locking_script {
        return Err(MessageProofError::PublicKeyAddressMismatch);
    }
    Ok(destination.profile)
}

fn parse_signed_message(armored: &str) -> Result<SignedMessageProof, MessageProofError> {
    if armored.len() > MAX_ARMORED_MESSAGE_BYTES {
        return Err(MessageProofError::InvalidProof("proof is too large"));
    }
    let normalized = armored.replace("\r\n", "\n");
    let lines = normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if lines.first().copied() != Some(ATHO_SIGNED_MESSAGE_BEGIN) {
        return Err(MessageProofError::InvalidProof("missing begin marker"));
    }
    if lines.last().copied() != Some(ATHO_SIGNED_MESSAGE_END) {
        return Err(MessageProofError::InvalidProof("missing end marker"));
    }

    let mut fields = BTreeMap::<&str, &str>::new();
    for line in &lines[1..lines.len().saturating_sub(1)] {
        let Some((key, value)) = line.split_once(':') else {
            return Err(MessageProofError::InvalidProof("malformed field"));
        };
        let key = key.trim();
        let value = value.trim();
        if !matches!(
            key,
            "Version" | "Network" | "Address" | "PublicKeyHex" | "MessageHex" | "SignatureHex"
        ) {
            return Err(MessageProofError::InvalidProof("unknown field"));
        }
        if fields.insert(key, value).is_some() {
            return Err(MessageProofError::InvalidProof("duplicate field"));
        }
    }

    let version = required_field(&fields, "Version")?
        .parse::<u32>()
        .map_err(|_| MessageProofError::UnsupportedVersion)?;
    if version != ATHO_SIGNED_MESSAGE_VERSION {
        return Err(MessageProofError::UnsupportedVersion);
    }
    let network = Network::parse(required_field(&fields, "Network")?)
        .ok_or(MessageProofError::UnsupportedNetwork)?;
    let address = required_field(&fields, "Address")?.to_string();
    if address.len() != atho_core::address::ADDRESS_MAX_BASE56_CHARS {
        return Err(MessageProofError::InvalidAddress(
            "noncanonical address length".into(),
        ));
    }
    let public_key_hex_len = required_field(&fields, "PublicKeyHex")?.len();
    let signature_hex_len = required_field(&fields, "SignatureHex")?.len();
    if ![
        2 * FALCON_512_PUBLIC_KEY_BYTES,
        2 * SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
    ]
    .contains(&public_key_hex_len)
    {
        return Err(MessageProofError::InvalidPublicKey);
    }
    if ![
        2 * FALCON_512_SIGNATURE_BYTES,
        2 * SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
    ]
    .contains(&signature_hex_len)
    {
        return Err(MessageProofError::InvalidSignature);
    }
    if required_field(&fields, "MessageHex")?.len() > 2 * MAX_SIGNED_MESSAGE_BYTES {
        return Err(MessageProofError::MessageTooLarge);
    }
    let public_key = decode_hex_field(&fields, "PublicKeyHex")?;
    if public_key.len() != FALCON_512_PUBLIC_KEY_BYTES
        && public_key.len() != SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES
    {
        return Err(MessageProofError::InvalidPublicKey);
    }
    let message = decode_hex_field(&fields, "MessageHex")?;
    let signature = decode_hex_field(&fields, "SignatureHex")?;
    if !matches!(
        (public_key.len(), signature.len()),
        (FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES)
            | (
                SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
                SLH_DSA_SHAKE_128S_SIGNATURE_BYTES
            )
    ) {
        return Err(MessageProofError::InvalidSignature);
    }

    Ok(SignedMessageProof {
        network,
        address,
        public_key,
        message,
        signature,
    })
}

fn required_field<'a>(
    fields: &'a BTreeMap<&str, &str>,
    name: &'static str,
) -> Result<&'a str, MessageProofError> {
    fields
        .get(name)
        .copied()
        .filter(|value| !value.is_empty())
        .ok_or(MessageProofError::InvalidProof(name))
}

fn decode_hex_field(
    fields: &BTreeMap<&str, &str>,
    name: &'static str,
) -> Result<Vec<u8>, MessageProofError> {
    hex::decode(required_field(fields, name)?).map_err(|_| MessageProofError::InvalidHex(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mnemonic::MnemonicLength;
    use crate::mnemonic::MnemonicPhrase;
    use crate::wallet::Wallet;
    use atho_core::address::address_from_public_key;
    use atho_core::network::Network;

    fn phrase() -> MnemonicPhrase {
        MnemonicPhrase::from_entropy(&[0u8; 32], MnemonicLength::Words24).expect("test phrase")
    }

    #[test]
    fn wallet_message_proof_round_trips() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let address = wallet.checkout_receive_address();
        let proof = wallet
            .sign_message_for_address(&address, "Atho address control proof")
            .expect("sign proof");
        let armored = proof.to_armored();
        assert!(armored.contains(ATHO_SIGNED_MESSAGE_BEGIN));
        assert!(armored.contains("Network: atho-regnet"));
        assert!(armored.contains(&format!("Address: {}", address.address)));

        let verified = verify_signed_message(&armored).expect("verify proof");
        assert_eq!(verified.network, Network::Regnet);
        assert_eq!(verified.address, address.address);
        assert_eq!(verified.message_text_lossy(), "Atho address control proof");
    }

    #[test]
    fn changed_message_fails_verification() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let address = wallet.checkout_receive_address();
        let proof = wallet
            .sign_message_for_address(&address, "original")
            .expect("sign proof")
            .to_armored();
        let tampered = proof.replace(&hex::encode("original"), &hex::encode("tampered"));
        let err = verify_signed_message(&tampered).expect_err("tampered message must fail");
        assert_eq!(err, MessageProofError::SignatureVerificationFailed);
    }

    #[test]
    fn replaced_address_fails_verification() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let first = wallet.checkout_receive_address();
        let second = wallet.checkout_receive_address();
        let proof = wallet
            .sign_message_for_address(&first, "address proof")
            .expect("sign proof")
            .to_armored();
        let tampered = proof.replace(&first.address, &second.address);
        let err = verify_signed_message(&tampered).expect_err("wrong address must fail");
        assert_eq!(err, MessageProofError::PublicKeyAddressMismatch);
    }

    #[test]
    fn wallet_rejects_foreign_address_for_signing() {
        let wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let mut other_wallet = Wallet::from_mnemonic(phrase(), "other", Network::Regnet);
        let foreign = other_wallet.checkout_receive_address();
        let err = wallet
            .sign_message_for_address(&foreign, "not ours")
            .expect_err("foreign address must not sign");
        assert_eq!(err, MessageProofError::PublicKeyAddressMismatch);
    }

    #[test]
    fn wrong_network_in_proof_fails_before_signature_acceptance() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let address = wallet.checkout_receive_address();
        let proof = wallet
            .sign_message_for_address(&address, "network proof")
            .expect("sign proof")
            .to_armored();
        let tampered = proof.replace("Network: atho-regnet", "Network: atho-mainnet");
        let err = verify_signed_message(&tampered).expect_err("wrong network must fail");
        assert_eq!(err, MessageProofError::WrongNetwork);
    }

    #[test]
    fn malformed_signature_encoding_is_rejected_during_parse_validation() {
        let mut wallet = Wallet::from_mnemonic(phrase(), "", Network::Regnet);
        let address = wallet.checkout_receive_address();
        let mut proof = wallet
            .sign_message_for_address(&address, "signature encoding proof")
            .expect("sign proof");
        proof.signature[0] = 0;

        let err = verify_signed_message(&proof.to_armored()).expect_err("malformed signature");
        assert_eq!(err, MessageProofError::InvalidSignature);
    }

    #[test]
    fn sign_message_proof_rejects_malformed_public_key_even_if_length_matches() {
        let keypair =
            atho_crypto::falcon::generate_from_seed(b"atho-message-proof-pubkey").expect("keypair");
        let address = address_from_public_key(Network::Regnet, keypair.public_key.as_bytes());
        let mut malformed_public_key = keypair.public_key.as_bytes().to_vec();
        malformed_public_key[0] ^= 0x80;

        let err = sign_message_proof(
            Network::Regnet,
            &address,
            &malformed_public_key,
            &keypair.secret_key,
            b"proof",
        )
        .expect_err("malformed public key must fail");
        assert_eq!(err, MessageProofError::InvalidPublicKey);
    }
}

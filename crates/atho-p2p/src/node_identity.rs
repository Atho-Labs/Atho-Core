// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! P2P node identity authentication helpers.
//!
//! Node identity is deliberately separate from wallet keys and consensus
//! signing. It authenticates one encrypted peer connection; it does not decide
//! whether blocks or transactions are valid.

use crate::encrypted_transport::{DEFAULT_REKEY_AFTER_BYTES, DEFAULT_REKEY_AFTER_RECORDS};
use crate::protocol::{
    PeerAuthMessage, TransportFeaturesMessage, P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY,
    P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES, P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH,
    P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING, P2P_PRIVACY_FEATURE_VERSION,
};
use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::crypto::hash::{sha3_256, sha3_384};
use atho_core::genesis::genesis_hash;
use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconPublicKey, FalconSecretKey, FalconSignature};
use thiserror::Error;

pub const DEFAULT_SMALL_RECORD_PADDING_MAX: u8 = 31;
pub const DEFAULT_TX_RELAY_JITTER_MS: u64 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportAuthRole {
    Initiator,
    Responder,
}

impl TransportAuthRole {
    fn as_byte(self) -> u8 {
        match self {
            Self::Initiator => 1,
            Self::Responder => 2,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NodeIdentityAuthError {
    #[error("node identity authentication public key is invalid")]
    InvalidPublicKey,
    #[error("node identity authentication signature is invalid")]
    InvalidSignature,
    #[error("node identity fingerprint does not match the public key")]
    FingerprintMismatch,
    #[error("node identity authentication signature failed")]
    SigningFailed,
    #[error("node identity authentication verification failed")]
    VerificationFailed,
}

pub fn default_transport_features() -> TransportFeaturesMessage {
    TransportFeaturesMessage {
        version: P2P_PRIVACY_FEATURE_VERSION,
        feature_flags: P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH
            | P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY
            | P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES
            | P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING,
        rekey_after_records: DEFAULT_REKEY_AFTER_RECORDS,
        rekey_after_bytes: DEFAULT_REKEY_AFTER_BYTES,
        small_record_padding_max: DEFAULT_SMALL_RECORD_PADDING_MAX,
        tx_relay_jitter_ms: DEFAULT_TX_RELAY_JITTER_MS,
    }
}

pub fn node_identity_fingerprint(network: Network, public_key: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(
        b"ATHO_P2P_NODE_IDENTITY_FINGERPRINT_V1".len() + 1 + 48 + public_key.len(),
    );
    preimage.extend_from_slice(b"ATHO_P2P_NODE_IDENTITY_FINGERPRINT_V1");
    preimage.push(network.consensus_id());
    preimage.extend_from_slice(&genesis_hash(network));
    preimage.extend_from_slice(public_key);
    sha3_256(&preimage)
}

pub fn node_identity_id_hex(network: Network, public_key: &[u8]) -> String {
    hex::encode(node_identity_fingerprint(network, public_key))
}

pub fn sign_peer_auth(
    network: Network,
    role: TransportAuthRole,
    transport_transcript: [u8; 32],
    public_key: &FalconPublicKey,
    secret_key: &FalconSecretKey,
    features: TransportFeaturesMessage,
) -> Result<PeerAuthMessage, NodeIdentityAuthError> {
    let fingerprint = node_identity_fingerprint(network, public_key.as_bytes());
    let preimage = auth_preimage(
        network,
        role,
        transport_transcript,
        &features,
        public_key.as_bytes(),
        fingerprint,
    );
    let digest = sha3_384(&preimage);
    let signature = falcon::sign(AthoSignatureDomain::NodeIdentity, secret_key, &digest)
        .map_err(|_| NodeIdentityAuthError::SigningFailed)?;
    Ok(PeerAuthMessage {
        features,
        node_public_key: public_key.as_bytes().to_vec(),
        node_fingerprint: fingerprint,
        signature: signature.as_bytes().to_vec(),
    })
}

pub fn verify_peer_auth(
    network: Network,
    remote_role: TransportAuthRole,
    transport_transcript: [u8; 32],
    message: &PeerAuthMessage,
) -> Result<(), NodeIdentityAuthError> {
    let expected = node_identity_fingerprint(network, &message.node_public_key);
    if expected != message.node_fingerprint {
        return Err(NodeIdentityAuthError::FingerprintMismatch);
    }
    let public_key = FalconPublicKey::from_bytes(&message.node_public_key)
        .map_err(|_| NodeIdentityAuthError::InvalidPublicKey)?;
    let signature = FalconSignature::from_bytes(&message.signature)
        .map_err(|_| NodeIdentityAuthError::InvalidSignature)?;
    let preimage = auth_preimage(
        network,
        remote_role,
        transport_transcript,
        &message.features,
        &message.node_public_key,
        message.node_fingerprint,
    );
    let digest = sha3_384(&preimage);
    let verified = falcon::verify(
        AthoSignatureDomain::NodeIdentity,
        &public_key,
        &digest,
        &signature,
    )
    .map_err(|_| NodeIdentityAuthError::VerificationFailed)?;
    verified
        .then_some(())
        .ok_or(NodeIdentityAuthError::VerificationFailed)
}

fn auth_preimage(
    network: Network,
    role: TransportAuthRole,
    transport_transcript: [u8; 32],
    features: &TransportFeaturesMessage,
    public_key: &[u8],
    fingerprint: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + public_key.len());
    out.extend_from_slice(b"ATHO_P2P_NODE_IDENTITY_AUTH_V1");
    out.push(network.consensus_id());
    out.extend_from_slice(&genesis_hash(network));
    out.push(role.as_byte());
    out.extend_from_slice(&transport_transcript);
    out.push(features.version);
    out.extend_from_slice(&features.feature_flags.to_le_bytes());
    out.extend_from_slice(&features.rekey_after_records.to_le_bytes());
    out.extend_from_slice(&features.rekey_after_bytes.to_le_bytes());
    out.push(features.small_record_padding_max);
    out.extend_from_slice(&features.tx_relay_jitter_ms.to_le_bytes());
    out.extend_from_slice(&fingerprint);
    out.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    out.extend_from_slice(public_key);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_crypto::falcon;

    #[test]
    fn peer_auth_signs_transport_transcript_and_role() {
        let keypair = falcon::generate_from_seed(b"node identity auth test").unwrap();
        let transcript = [7u8; 32];
        let auth = sign_peer_auth(
            Network::Regnet,
            TransportAuthRole::Initiator,
            transcript,
            &keypair.public_key,
            &keypair.secret_key,
            default_transport_features(),
        )
        .expect("sign");
        verify_peer_auth(
            Network::Regnet,
            TransportAuthRole::Initiator,
            transcript,
            &auth,
        )
        .expect("verify");
        assert!(matches!(
            verify_peer_auth(
                Network::Regnet,
                TransportAuthRole::Responder,
                transcript,
                &auth
            ),
            Err(NodeIdentityAuthError::VerificationFailed)
        ));
        assert!(matches!(
            verify_peer_auth(
                Network::Testnet,
                TransportAuthRole::Initiator,
                transcript,
                &auth
            ),
            Err(NodeIdentityAuthError::FingerprintMismatch)
        ));
    }
}

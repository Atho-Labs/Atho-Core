// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Wire framing and checksum validation for Atho P2P messages.
use crate::config::{network_from_magic, network_params};
use crate::protocol::{MessageCommand, NetworkMessage, ProtocolError};
use atho_core::crypto::hash::sha3_256;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, HASH_CHECKSUM_MISMATCH, NET_INVALID_MAGIC,
    P2P_MALFORMED_PAYLOAD, P2P_MESSAGE_TOO_SHORT, P2P_PAYLOAD_TOO_LARGE,
};
use thiserror::Error;

const FRAME_HEADER_BYTES: usize = 24;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodecError {
    #[error("message too short")]
    MessageTooShort,
    #[error("invalid network magic")]
    InvalidMagic,
    #[error("checksum mismatch")]
    ChecksumMismatch,
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("trailing bytes after frame payload")]
    TrailingBytes,
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

impl AthoErrorMeta for CodecError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::MessageTooShort => &P2P_MESSAGE_TOO_SHORT,
            Self::InvalidMagic => &NET_INVALID_MAGIC,
            Self::ChecksumMismatch => &HASH_CHECKSUM_MISMATCH,
            Self::PayloadTooLarge => &P2P_PAYLOAD_TOO_LARGE,
            Self::TrailingBytes => &P2P_MALFORMED_PAYLOAD,
            Self::Protocol(error) => error.descriptor(),
        }
    }

    fn source_module(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.source_module(),
            _ => "atho-p2p::codec",
        }
    }
}

#[derive(Debug, Default)]
pub struct WireCodec;

impl WireCodec {
    pub fn encode(message: &NetworkMessage) -> Result<Vec<u8>, CodecError> {
        let params = network_params(message.network);
        let mut out = vec![0u8; FRAME_HEADER_BYTES];
        message.encode_payload_into(&mut out)?;
        let payload_len_usize = out.len().saturating_sub(FRAME_HEADER_BYTES);
        let payload_len =
            u32::try_from(payload_len_usize).map_err(|_| CodecError::PayloadTooLarge)?;
        if payload_len > params.limits.max_message_size {
            return Err(CodecError::PayloadTooLarge);
        }

        let checksum = payload_checksum(&out[FRAME_HEADER_BYTES..]);
        out[..4].copy_from_slice(&params.magic);
        out[4..16].copy_from_slice(&message.command().as_padded_bytes());
        out[16..20].copy_from_slice(&payload_len.to_le_bytes());
        out[20..FRAME_HEADER_BYTES].copy_from_slice(&checksum);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<NetworkMessage, CodecError> {
        if bytes.len() < FRAME_HEADER_BYTES {
            return Err(CodecError::MessageTooShort);
        }
        let magic: [u8; 4] = bytes[..4].try_into().expect("slice length");
        let network = network_from_magic(magic).ok_or(CodecError::InvalidMagic)?;
        let command = MessageCommand::from_bytes(bytes[4..16].try_into().expect("slice length"))?;
        let payload_len =
            u32::from_le_bytes(bytes[16..20].try_into().expect("slice length")) as usize;
        if payload_len > network_params(network).limits.max_message_size as usize {
            return Err(CodecError::PayloadTooLarge);
        }
        let frame_len = FRAME_HEADER_BYTES + payload_len;
        if bytes.len() < frame_len {
            return Err(CodecError::MessageTooShort);
        }
        if bytes.len() != frame_len {
            return Err(CodecError::TrailingBytes);
        }
        let expected_checksum: [u8; 4] = bytes[20..24].try_into().expect("slice length");
        let payload = &bytes[24..frame_len];
        if payload_checksum(payload) != expected_checksum {
            return Err(CodecError::ChecksumMismatch);
        }
        NetworkMessage::decode(network, command, payload).map_err(CodecError::Protocol)
    }
}

fn payload_checksum(payload: &[u8]) -> [u8; 4] {
    let digest = sha3_256(payload);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::network_params;
    use crate::protocol::{
        Hash48, MessageCommand, MessagePayload, VersionMessage, LOCAL_NODE_SERVICES,
    };
    use atho_core::consensus::rules;
    use atho_core::genesis;
    use atho_core::network::Network;

    #[test]
    fn bitcoin_style_frame_round_trips_version_messages() {
        let message = NetworkMessage::new(
            Network::Mainnet,
            MessagePayload::Version(VersionMessage {
                protocol_version: rules::PROTOCOL_VERSION,
                min_protocol_version: crate::config::MIN_SUPPORTED_PROTOCOL_VERSION,
                services: LOCAL_NODE_SERVICES,
                timestamp_unix: 1_700_000_000,
                network: Network::Mainnet,
                user_agent: atho_core::version::user_agent("Atho"),
                best_height: 0,
                ruleset_version: rules::RULESET_VERSION_V1,
                relay: true,
                genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
                tip_hash: Hash48::ZERO,
                chainwork: Hash48::ZERO,
            }),
        );
        let bytes = WireCodec::encode(&message).expect("encode");
        let decoded = WireCodec::decode(&bytes).expect("decode");
        assert_eq!(decoded, message);
    }

    #[test]
    fn one_buffer_frame_matches_reference_frame_layout() {
        let message = NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 42 });
        let payload = message.encode_payload().expect("reference payload");
        let params = network_params(Network::Regnet);
        let mut reference = Vec::new();
        reference.extend_from_slice(&params.magic);
        reference.extend_from_slice(&message.command().as_padded_bytes());
        reference.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        reference.extend_from_slice(&payload_checksum(&payload));
        reference.extend_from_slice(&payload);

        assert_eq!(
            WireCodec::encode(&message).expect("one-buffer frame"),
            reference
        );
    }

    #[test]
    fn checksum_mismatch_is_rejected() {
        let message = NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 42 });
        let mut bytes = WireCodec::encode(&message).expect("encode");
        *bytes.last_mut().expect("payload byte") ^= 0xff;
        assert_eq!(WireCodec::decode(&bytes), Err(CodecError::ChecksumMismatch));
    }

    #[test]
    fn trailing_bytes_after_valid_frame_are_rejected() {
        let message = NetworkMessage::new(Network::Testnet, MessagePayload::Ping { nonce: 7 });
        let mut bytes = WireCodec::encode(&message).expect("encode");
        bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(WireCodec::decode(&bytes), Err(CodecError::TrailingBytes));
    }

    #[test]
    fn declared_payloads_above_network_limit_are_rejected_before_decode() {
        let params = network_params(Network::Mainnet);
        let oversized = params.limits.max_message_size.saturating_add(1);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&params.magic);
        bytes.extend_from_slice(&MessageCommand::Ping.as_padded_bytes());
        bytes.extend_from_slice(&oversized.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 4]);

        assert_eq!(WireCodec::decode(&bytes), Err(CodecError::PayloadTooLarge));
    }

    #[test]
    fn adversarial_frame_mutations_never_accept_noncanonical_encodings() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            for nonce in [0, 1, u64::MAX] {
                let message = NetworkMessage::new(network, MessagePayload::Ping { nonce });
                let valid = WireCodec::encode(&message).unwrap();
                for end in 0..valid.len() {
                    assert!(WireCodec::decode(&valid[..end]).is_err());
                }
                for offset in 0..valid.len() {
                    for bit in 0..8 {
                        let mut mutated = valid.clone();
                        mutated[offset] ^= 1 << bit;
                        if let Ok(decoded) = WireCodec::decode(&mutated) {
                            // A mutation may name another canonical network or
                            // command; accepted bytes must still round-trip exactly.
                            assert_eq!(WireCodec::encode(&decoded).unwrap(), mutated);
                        }
                    }
                }
                let mut trailing = valid;
                trailing.push(0);
                assert_eq!(WireCodec::decode(&trailing), Err(CodecError::TrailingBytes));
            }
        }
    }
}

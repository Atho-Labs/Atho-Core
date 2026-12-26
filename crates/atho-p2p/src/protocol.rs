// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho P2P message definitions and protocol validation.
use crate::config::{network_params, MIN_SUPPORTED_PROTOCOL_VERSION};
use crate::external_address::EndpointAnnouncement;
use atho_core::block::{Block, BlockHeader};
use atho_core::consensus::rules;
use atho_core::constants::{
    FALCON_512_PUBLIC_KEY_BYTES, FALCON_512_SIGNATURE_BYTES, MAX_BLOCK_SIZE_BYTES,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, NET_GENESIS_MISMATCH, NET_RULESET_MISMATCH,
    NET_UNSUPPORTED_NETWORK, P2P_HANDSHAKE_INCOMPLETE, P2P_INVALID_COMPACT_BLOCK,
    P2P_INVALID_HEADERS_SEQUENCE, P2P_MALFORMED_PAYLOAD, P2P_MISSING_REQUIRED_SERVICES,
    P2P_PAYLOAD_TOO_LARGE, P2P_PEER_BOOK_FULL, P2P_TOO_MANY_HEADERS, P2P_TOO_MANY_INVENTORY,
    P2P_TOO_MANY_LOCATORS, P2P_TOO_MANY_PEER_ADDRESSES, P2P_UNEXPECTED_PAYLOAD,
    P2P_UNKNOWN_COMMAND, P2P_UNSUPPORTED_PROTOCOL, P2P_USER_AGENT_TOO_LONG,
};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use thiserror::Error;

pub const NODE_NETWORK: u64 = 1 << 0;
pub const NODE_WITNESS: u64 = 1 << 3;
pub const NODE_NETWORK_LIMITED: u64 = 1 << 10;
pub const NODE_PQC_TRANSPORT: u64 = 1 << 8;
pub const NODE_MEMPOOL_RECONCILIATION: u64 = 1 << 11;
pub const NODE_ZSTD_COMPRESSION: u64 = 1 << 12;
pub const NODE_ENDPOINT_MIGRATION: u64 = 1 << 13;
pub const LOCAL_NODE_SERVICES: u64 = NODE_NETWORK
    | NODE_WITNESS
    | NODE_PQC_TRANSPORT
    | NODE_MEMPOOL_RECONCILIATION
    | NODE_ZSTD_COMPRESSION
    | NODE_ENDPOINT_MIGRATION;
pub const LOCAL_LIMITED_NODE_SERVICES: u64 = NODE_NETWORK_LIMITED
    | NODE_WITNESS
    | NODE_PQC_TRANSPORT
    | NODE_MEMPOOL_RECONCILIATION
    | NODE_ZSTD_COMPRESSION
    | NODE_ENDPOINT_MIGRATION;
pub const LIMITED_HISTORY_MIN_BLOCKS: u64 = 288;

pub const fn node_services(serves_full_history: bool) -> u64 {
    if serves_full_history {
        LOCAL_NODE_SERVICES
    } else {
        LOCAL_LIMITED_NODE_SERVICES
    }
}

pub const fn serves_blocks(services: u64) -> bool {
    services & (NODE_NETWORK | NODE_NETWORK_LIMITED) != 0
}

pub const fn serves_full_history(services: u64) -> bool {
    services & NODE_NETWORK != 0
}
pub const P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH: u64 = 1 << 0;
pub const P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY: u64 = 1 << 1;
pub const P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES: u64 = 1 << 2;
pub const P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING: u64 = 1 << 3;
pub const P2P_PRIVACY_FEATURES_KNOWN: u64 = P2P_PRIVACY_FEATURE_NODE_IDENTITY_AUTH
    | P2P_PRIVACY_FEATURE_DIRECTIONAL_REKEY
    | P2P_PRIVACY_FEATURE_ENCRYPTED_FEATURES
    | P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING;
pub const P2P_PRIVACY_FEATURES_REQUIRED_V1: u64 = P2P_PRIVACY_FEATURES_KNOWN;
pub const P2P_PRIVACY_FEATURE_VERSION: u8 = 1;
pub const MAX_PEER_AUTH_PAYLOAD_BYTES: usize = 2_048;
// version + marker + input_count + output_count + witness_len + lock_time +
// strict full-transaction framing.
const MIN_SERIALIZED_TRANSACTION_BYTES: usize = 29;
const MAX_ENDPOINT_TEXT_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hash48(#[serde(with = "serde_big_array::BigArray")] pub [u8; 48]);

impl Hash48 {
    pub const ZERO: Self = Self([0; 48]);

    pub fn into_inner(self) -> [u8; 48] {
        self.0
    }
}

impl From<[u8; 48]> for Hash48 {
    fn from(value: [u8; 48]) -> Self {
        Self(value)
    }
}

impl From<Hash48> for [u8; 48] {
    fn from(value: Hash48) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageCommand {
    PeerAuth,
    Version,
    Verack,
    Ping,
    Pong,
    GetAddr,
    Addr,
    Inv,
    GetData,
    NotFound,
    GetHeaders,
    Headers,
    Block,
    Tx,
    MemPool,
    MempoolReconcile,
    CompactBlock,
    GetBlockTxn,
    BlockTxn,
    EndpointObservation,
    EndpointChallenge,
    EndpointChallengeResult,
    EndpointAnnouncement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryKind {
    Transaction,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryVector {
    pub kind: InventoryKind,
    pub hash: Hash48,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAddress {
    pub host: String,
    pub port: u16,
    pub services: u64,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMessage {
    pub protocol_version: u32,
    pub min_protocol_version: u32,
    pub services: u64,
    pub timestamp_unix: i64,
    pub network: Network,
    pub user_agent: String,
    pub best_height: u64,
    pub ruleset_version: u32,
    pub relay: bool,
    pub genesis_hash: Hash48,
    pub tip_hash: Hash48,
    pub chainwork: Hash48,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportFeaturesMessage {
    pub version: u8,
    pub feature_flags: u64,
    pub rekey_after_records: u64,
    pub rekey_after_bytes: u64,
    pub small_record_padding_max: u8,
    pub tx_relay_jitter_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAuthMessage {
    pub features: TransportFeaturesMessage,
    pub node_public_key: Vec<u8>,
    pub node_fingerprint: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointObservationMessage {
    pub observed_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointChallengeMessage {
    pub endpoint: String,
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointChallengeResultMessage {
    pub endpoint: String,
    pub nonce: u64,
    pub reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetHeadersMessage {
    pub locator_hashes: Vec<Hash48>,
    pub stop_hash: Hash48,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefilledTransaction {
    pub index: u32,
    pub transaction: Transaction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactBlockMessage {
    pub header: BlockHeader,
    pub tx_count: usize,
    pub short_ids: Vec<u64>,
    pub prefilled_transactions: Vec<PrefilledTransaction>,
    pub fees_total_atoms: u64,
    pub fees_miner_atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetBlockTxnMessage {
    pub block_hash: Hash48,
    pub indexes: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTxnMessage {
    pub block_hash: Hash48,
    pub indexes: Vec<u32>,
    pub transactions: Vec<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolReconcileMessage {
    pub salt: u64,
    pub short_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessagePayload {
    PeerAuth(PeerAuthMessage),
    Version(VersionMessage),
    Verack,
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    GetAddr,
    Addr { addresses: Vec<PeerAddress> },
    Inv { inventory: Vec<InventoryVector> },
    GetData { inventory: Vec<InventoryVector> },
    NotFound { inventory: Vec<InventoryVector> },
    GetHeaders(GetHeadersMessage),
    Headers { headers: Vec<BlockHeader> },
    Block(Block),
    Tx(Transaction),
    MemPool,
    MempoolReconcile(MempoolReconcileMessage),
    CompactBlock(CompactBlockMessage),
    GetBlockTxn(GetBlockTxnMessage),
    BlockTxn(BlockTxnMessage),
    EndpointObservation(EndpointObservationMessage),
    EndpointChallenge(EndpointChallengeMessage),
    EndpointChallengeResult(EndpointChallengeResultMessage),
    EndpointAnnouncement(EndpointAnnouncement),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMessage {
    pub network: Network,
    pub payload: MessagePayload,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported network")]
    UnsupportedNetwork,
    #[error("unknown message command")]
    UnknownMessageCommand,
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("malformed payload")]
    MalformedPayload,
    #[error("unexpected payload for message command")]
    UnexpectedPayload,
    #[error("unsupported protocol version")]
    UnsupportedProtocolVersion,
    #[error("user agent too long")]
    UserAgentTooLong,
    #[error("genesis mismatch")]
    GenesisMismatch,
    #[error("ruleset mismatch")]
    RulesetMismatch,
    #[error("too many peer addresses")]
    TooManyPeerAddresses,
    #[error("too many inventory entries")]
    TooManyInventoryEntries,
    #[error("too many headers")]
    TooManyHeaders,
    #[error("invalid headers sequence")]
    InvalidHeadersSequence,
    #[error("peer book full")]
    PeerBookFull,
    #[error("handshake incomplete")]
    HandshakeIncomplete,
    #[error("too many locator hashes")]
    TooManyLocatorHashes,
    #[error("invalid compact block")]
    InvalidCompactBlock,
    #[error("peer is missing required services")]
    MissingRequiredServices,
}

impl AthoErrorMeta for ProtocolError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::UnsupportedNetwork => &NET_UNSUPPORTED_NETWORK,
            Self::UnknownMessageCommand => &P2P_UNKNOWN_COMMAND,
            Self::PayloadTooLarge => &P2P_PAYLOAD_TOO_LARGE,
            Self::MalformedPayload => &P2P_MALFORMED_PAYLOAD,
            Self::UnexpectedPayload => &P2P_UNEXPECTED_PAYLOAD,
            Self::UnsupportedProtocolVersion => &P2P_UNSUPPORTED_PROTOCOL,
            Self::UserAgentTooLong => &P2P_USER_AGENT_TOO_LONG,
            Self::GenesisMismatch => &NET_GENESIS_MISMATCH,
            Self::RulesetMismatch => &NET_RULESET_MISMATCH,
            Self::TooManyPeerAddresses => &P2P_TOO_MANY_PEER_ADDRESSES,
            Self::TooManyInventoryEntries => &P2P_TOO_MANY_INVENTORY,
            Self::TooManyHeaders => &P2P_TOO_MANY_HEADERS,
            Self::InvalidHeadersSequence => &P2P_INVALID_HEADERS_SEQUENCE,
            Self::PeerBookFull => &P2P_PEER_BOOK_FULL,
            Self::HandshakeIncomplete => &P2P_HANDSHAKE_INCOMPLETE,
            Self::TooManyLocatorHashes => &P2P_TOO_MANY_LOCATORS,
            Self::InvalidCompactBlock => &P2P_INVALID_COMPACT_BLOCK,
            Self::MissingRequiredServices => &P2P_MISSING_REQUIRED_SERVICES,
        }
    }

    fn source_module(&self) -> &'static str {
        "atho-p2p::protocol"
    }
}

impl MessageCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PeerAuth => "peerauth",
            Self::Version => "version",
            Self::Verack => "verack",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::GetAddr => "getaddr",
            Self::Addr => "addr",
            Self::Inv => "inv",
            Self::GetData => "getdata",
            Self::NotFound => "notfound",
            Self::GetHeaders => "getheaders",
            Self::Headers => "headers",
            Self::Block => "block",
            Self::Tx => "tx",
            Self::MemPool => "mempool",
            Self::MempoolReconcile => "mempoolrec",
            Self::CompactBlock => "cmpctblock",
            Self::GetBlockTxn => "getblocktxn",
            Self::BlockTxn => "blocktxn",
            Self::EndpointObservation => "epobserve",
            Self::EndpointChallenge => "epchallenge",
            Self::EndpointChallengeResult => "epchallres",
            Self::EndpointAnnouncement => "epannounce",
        }
    }

    pub fn from_bytes(raw: [u8; 12]) -> Result<Self, ProtocolError> {
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        if raw[end..].iter().any(|byte| *byte != 0) {
            return Err(ProtocolError::UnknownMessageCommand);
        }
        let name =
            std::str::from_utf8(&raw[..end]).map_err(|_| ProtocolError::UnknownMessageCommand)?;
        match name {
            "peerauth" => Ok(Self::PeerAuth),
            "version" => Ok(Self::Version),
            "verack" => Ok(Self::Verack),
            "ping" => Ok(Self::Ping),
            "pong" => Ok(Self::Pong),
            "getaddr" => Ok(Self::GetAddr),
            "addr" => Ok(Self::Addr),
            "inv" => Ok(Self::Inv),
            "getdata" => Ok(Self::GetData),
            "notfound" => Ok(Self::NotFound),
            "getheaders" => Ok(Self::GetHeaders),
            "headers" => Ok(Self::Headers),
            "block" => Ok(Self::Block),
            "tx" => Ok(Self::Tx),
            "mempool" => Ok(Self::MemPool),
            "mempoolrec" => Ok(Self::MempoolReconcile),
            "cmpctblock" => Ok(Self::CompactBlock),
            "getblocktxn" => Ok(Self::GetBlockTxn),
            "blocktxn" => Ok(Self::BlockTxn),
            "epobserve" => Ok(Self::EndpointObservation),
            "epchallenge" => Ok(Self::EndpointChallenge),
            "epchallres" => Ok(Self::EndpointChallengeResult),
            "epannounce" => Ok(Self::EndpointAnnouncement),
            _ => Err(ProtocolError::UnknownMessageCommand),
        }
    }

    pub fn as_padded_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        let name = self.as_str().as_bytes();
        out[..name.len()].copy_from_slice(name);
        out
    }
}

impl MessagePayload {
    pub fn command(&self) -> MessageCommand {
        match self {
            Self::PeerAuth(_) => MessageCommand::PeerAuth,
            Self::Version(_) => MessageCommand::Version,
            Self::Verack => MessageCommand::Verack,
            Self::Ping { .. } => MessageCommand::Ping,
            Self::Pong { .. } => MessageCommand::Pong,
            Self::GetAddr => MessageCommand::GetAddr,
            Self::Addr { .. } => MessageCommand::Addr,
            Self::Inv { .. } => MessageCommand::Inv,
            Self::GetData { .. } => MessageCommand::GetData,
            Self::NotFound { .. } => MessageCommand::NotFound,
            Self::GetHeaders(_) => MessageCommand::GetHeaders,
            Self::Headers { .. } => MessageCommand::Headers,
            Self::Block(_) => MessageCommand::Block,
            Self::Tx(_) => MessageCommand::Tx,
            Self::MemPool => MessageCommand::MemPool,
            Self::MempoolReconcile(_) => MessageCommand::MempoolReconcile,
            Self::CompactBlock(_) => MessageCommand::CompactBlock,
            Self::GetBlockTxn(_) => MessageCommand::GetBlockTxn,
            Self::BlockTxn(_) => MessageCommand::BlockTxn,
            Self::EndpointObservation(_) => MessageCommand::EndpointObservation,
            Self::EndpointChallenge(_) => MessageCommand::EndpointChallenge,
            Self::EndpointChallengeResult(_) => MessageCommand::EndpointChallengeResult,
            Self::EndpointAnnouncement(_) => MessageCommand::EndpointAnnouncement,
        }
    }
}

impl NetworkMessage {
    pub fn new(network: Network, payload: MessagePayload) -> Self {
        Self { network, payload }
    }

    pub fn command(&self) -> MessageCommand {
        self.payload.command()
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::new();
        self.encode_payload_into(&mut out)?;
        Ok(out)
    }

    /// Appends the bincode payload directly to a caller-owned frame buffer.
    pub fn encode_payload_into(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        match &self.payload {
            MessagePayload::PeerAuth(message) => {
                let start = out.len();
                validate_peer_auth_message(message)?;
                serialize_into(out, message)?;
                if out.len().saturating_sub(start) > MAX_PEER_AUTH_PAYLOAD_BYTES {
                    out.truncate(start);
                    return Err(ProtocolError::PayloadTooLarge);
                }
                Ok(())
            }
            MessagePayload::Version(message) => serialize_into(out, message),
            MessagePayload::Verack | MessagePayload::GetAddr | MessagePayload::MemPool => Ok(()),
            MessagePayload::Ping { nonce } | MessagePayload::Pong { nonce } => {
                serialize_into(out, nonce)
            }
            MessagePayload::Addr { addresses } => {
                if addresses.len() > network_params(self.network).limits.max_addr_per_message {
                    return Err(ProtocolError::TooManyPeerAddresses);
                }
                serialize_into(out, addresses)
            }
            MessagePayload::Inv { inventory }
            | MessagePayload::GetData { inventory }
            | MessagePayload::NotFound { inventory } => {
                if inventory.len() > network_params(self.network).limits.max_inv_per_message {
                    return Err(ProtocolError::TooManyInventoryEntries);
                }
                serialize_into(out, inventory)
            }
            MessagePayload::GetHeaders(message) => {
                if message.locator_hashes.len() > 32 {
                    return Err(ProtocolError::TooManyLocatorHashes);
                }
                serialize_into(out, message)
            }
            MessagePayload::Headers { headers } => {
                if headers.len() > network_params(self.network).limits.max_headers_per_message {
                    return Err(ProtocolError::TooManyHeaders);
                }
                serialize_into(out, headers)
            }
            MessagePayload::Block(block) => serialize_into(out, block),
            MessagePayload::Tx(transaction) => serialize_into(out, transaction),
            MessagePayload::MempoolReconcile(message) => {
                validate_mempool_reconcile_message(self.network, message)?;
                serialize_into(out, message)
            }
            MessagePayload::CompactBlock(message) => {
                validate_compact_block_message(message)?;
                serialize_into(out, message)
            }
            MessagePayload::GetBlockTxn(message) => {
                validate_getblocktxn_message(message)?;
                serialize_into(out, message)
            }
            MessagePayload::BlockTxn(message) => {
                validate_blocktxn_message(message)?;
                serialize_into(out, message)
            }
            MessagePayload::EndpointObservation(message) => {
                validate_endpoint_text(&message.observed_ip)?;
                serialize_into(out, message)
            }
            MessagePayload::EndpointChallenge(message) => {
                validate_endpoint_text(&message.endpoint)?;
                serialize_into(out, message)
            }
            MessagePayload::EndpointChallengeResult(message) => {
                validate_endpoint_text(&message.endpoint)?;
                serialize_into(out, message)
            }
            MessagePayload::EndpointAnnouncement(message) => {
                validate_endpoint_announcement_shape(message)?;
                serialize_into(out, message)
            }
        }
    }

    pub fn decode(
        network: Network,
        command: MessageCommand,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        let payload = match command {
            MessageCommand::PeerAuth => {
                if payload.len() > MAX_PEER_AUTH_PAYLOAD_BYTES {
                    return Err(ProtocolError::PayloadTooLarge);
                }
                let message: PeerAuthMessage = deserialize(payload)?;
                validate_peer_auth_message(&message)?;
                MessagePayload::PeerAuth(message)
            }
            MessageCommand::Version => MessagePayload::Version(deserialize(payload)?),
            MessageCommand::Verack => {
                expect_empty(payload)?;
                MessagePayload::Verack
            }
            MessageCommand::Ping => MessagePayload::Ping {
                nonce: deserialize(payload)?,
            },
            MessageCommand::Pong => MessagePayload::Pong {
                nonce: deserialize(payload)?,
            },
            MessageCommand::GetAddr => {
                expect_empty(payload)?;
                MessagePayload::GetAddr
            }
            MessageCommand::Addr => {
                let addresses: Vec<PeerAddress> = deserialize(payload)?;
                if addresses.len() > network_params(network).limits.max_addr_per_message {
                    return Err(ProtocolError::TooManyPeerAddresses);
                }
                MessagePayload::Addr { addresses }
            }
            MessageCommand::Inv => {
                let inventory: Vec<InventoryVector> = deserialize(payload)?;
                if inventory.len() > network_params(network).limits.max_inv_per_message {
                    return Err(ProtocolError::TooManyInventoryEntries);
                }
                MessagePayload::Inv { inventory }
            }
            MessageCommand::GetData => {
                let inventory: Vec<InventoryVector> = deserialize(payload)?;
                if inventory.len() > network_params(network).limits.max_inv_per_message {
                    return Err(ProtocolError::TooManyInventoryEntries);
                }
                MessagePayload::GetData { inventory }
            }
            MessageCommand::NotFound => {
                let inventory: Vec<InventoryVector> = deserialize(payload)?;
                if inventory.len() > network_params(network).limits.max_inv_per_message {
                    return Err(ProtocolError::TooManyInventoryEntries);
                }
                MessagePayload::NotFound { inventory }
            }
            MessageCommand::GetHeaders => {
                let message: GetHeadersMessage = deserialize(payload)?;
                if message.locator_hashes.len() > 32 {
                    return Err(ProtocolError::TooManyLocatorHashes);
                }
                MessagePayload::GetHeaders(message)
            }
            MessageCommand::Headers => {
                let headers: Vec<BlockHeader> = deserialize(payload)?;
                if headers.len() > network_params(network).limits.max_headers_per_message {
                    return Err(ProtocolError::TooManyHeaders);
                }
                MessagePayload::Headers { headers }
            }
            MessageCommand::Block => MessagePayload::Block(deserialize(payload)?),
            MessageCommand::Tx => MessagePayload::Tx(deserialize(payload)?),
            MessageCommand::MemPool => {
                expect_empty(payload)?;
                MessagePayload::MemPool
            }
            MessageCommand::MempoolReconcile => {
                let message: MempoolReconcileMessage = deserialize(payload)?;
                validate_mempool_reconcile_message(network, &message)?;
                MessagePayload::MempoolReconcile(message)
            }
            MessageCommand::CompactBlock => {
                let message: CompactBlockMessage = deserialize(payload)?;
                validate_compact_block_message(&message)?;
                MessagePayload::CompactBlock(message)
            }
            MessageCommand::GetBlockTxn => {
                let message: GetBlockTxnMessage = deserialize(payload)?;
                validate_getblocktxn_message(&message)?;
                MessagePayload::GetBlockTxn(message)
            }
            MessageCommand::BlockTxn => {
                let message: BlockTxnMessage = deserialize(payload)?;
                validate_blocktxn_message(&message)?;
                MessagePayload::BlockTxn(message)
            }
            MessageCommand::EndpointObservation => {
                let message: EndpointObservationMessage = deserialize(payload)?;
                validate_endpoint_text(&message.observed_ip)?;
                MessagePayload::EndpointObservation(message)
            }
            MessageCommand::EndpointChallenge => {
                let message: EndpointChallengeMessage = deserialize(payload)?;
                validate_endpoint_text(&message.endpoint)?;
                MessagePayload::EndpointChallenge(message)
            }
            MessageCommand::EndpointChallengeResult => {
                let message: EndpointChallengeResultMessage = deserialize(payload)?;
                validate_endpoint_text(&message.endpoint)?;
                MessagePayload::EndpointChallengeResult(message)
            }
            MessageCommand::EndpointAnnouncement => {
                let message: EndpointAnnouncement = deserialize(payload)?;
                validate_endpoint_announcement_shape(&message)?;
                MessagePayload::EndpointAnnouncement(message)
            }
        };
        Ok(Self::new(network, payload))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactBlockReconstruction {
    Complete(Box<Block>),
    Missing {
        block_hash: [u8; 48],
        indexes: Vec<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactTransactionLookup {
    Missing,
    Unique(Arc<Transaction>),
    Collision,
}

/// Derives a block-scoped compact transaction identifier.
///
/// The header key prevents a peer from precomputing one reusable collision set
/// for every compact block. The full witness commitment identity also binds
/// witness data, not only the base txid.
pub fn compact_short_id(header: &BlockHeader, transaction_identity: [u8; 48]) -> u64 {
    compact_short_id_with_key(&compact_short_id_key(header), transaction_identity)
}

/// Derives the per-block short-id key once.
///
/// PERFORMANCE: matching a compact block against the mempool computes one
/// short id per entry; deriving the header key per entry would rehash the
/// header thousands of times per block.
pub fn compact_short_id_key(header: &BlockHeader) -> [u8; 32] {
    let header_bytes = header.canonical_bytes();
    let mut key_preimage =
        Vec::with_capacity(b"ATHO_COMPACT_SHORTID_KEY_V1".len() + header_bytes.len());
    key_preimage.extend_from_slice(b"ATHO_COMPACT_SHORTID_KEY_V1");
    key_preimage.extend_from_slice(&header_bytes);
    sha3_256(&key_preimage)
}

/// Computes a short id from a key returned by [`compact_short_id_key`].
pub fn compact_short_id_with_key(key: &[u8; 32], transaction_identity: [u8; 48]) -> u64 {
    let mut preimage = [0u8; b"ATHO_COMPACT_SHORTID_V1".len() + 32 + 48];
    let tag = b"ATHO_COMPACT_SHORTID_V1";
    preimage[..tag.len()].copy_from_slice(tag);
    preimage[tag.len()..tag.len() + 32].copy_from_slice(key);
    preimage[tag.len() + 32..].copy_from_slice(&transaction_identity);
    let digest = sha3_256(&preimage);
    u64::from_le_bytes(digest[..8].try_into().expect("compact short id"))
}

pub fn compact_block_from_block(block: &Block) -> CompactBlockMessage {
    let short_id_key = compact_short_id_key(&block.header);
    CompactBlockMessage {
        header: block.header.clone(),
        tx_count: block.transactions.len(),
        short_ids: block
            .transactions
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != 0)
            .map(|(_, tx)| compact_short_id_with_key(&short_id_key, tx.witness_commitment_hash()))
            .collect(),
        prefilled_transactions: block
            .transactions
            .first()
            .cloned()
            .map(|transaction| {
                vec![PrefilledTransaction {
                    index: 0,
                    transaction,
                }]
            })
            .unwrap_or_default(),
        fees_total_atoms: block.fees_total_atoms,
        fees_miner_atoms: block.fees_miner_atoms,
    }
}

pub fn reconstruct_compact_block<F>(
    message: &CompactBlockMessage,
    mut lookup_short_id: F,
    overrides: &BTreeMap<u32, Transaction>,
) -> Result<CompactBlockReconstruction, ProtocolError>
where
    F: FnMut(u64) -> CompactTransactionLookup,
{
    validate_compact_block_message(message)?;

    let mut slots: Vec<Option<Arc<Transaction>>> = vec![None; message.tx_count];
    for prefilled in &message.prefilled_transactions {
        let index = prefilled.index as usize;
        if index >= slots.len() || slots[index].is_some() {
            return Err(ProtocolError::InvalidCompactBlock);
        }
        slots[index] = Some(Arc::new(prefilled.transaction.clone()));
    }
    let non_prefilled_indexes = slots
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| slot.is_none().then_some(index))
        .collect::<Vec<_>>();
    if non_prefilled_indexes.len() != message.short_ids.len() {
        return Err(ProtocolError::InvalidCompactBlock);
    }

    let mut seen_short_ids = BTreeSet::new();
    let mut duplicate_short_ids = BTreeSet::new();
    for short_id in &message.short_ids {
        if !seen_short_ids.insert(*short_id) {
            duplicate_short_ids.insert(*short_id);
        }
    }
    let mut missing = Vec::new();
    for (index, short_id) in non_prefilled_indexes
        .into_iter()
        .zip(message.short_ids.iter())
    {
        if let Some(transaction) = overrides.get(&(index as u32)).cloned() {
            slots[index] = Some(Arc::new(transaction));
        } else {
            match lookup_short_id(*short_id) {
                CompactTransactionLookup::Unique(transaction)
                    if !duplicate_short_ids.contains(short_id) =>
                {
                    slots[index] = Some(transaction);
                }
                CompactTransactionLookup::Missing
                | CompactTransactionLookup::Collision
                | CompactTransactionLookup::Unique(_) => missing.push(index as u32),
            }
        }
    }

    if !missing.is_empty() {
        return Ok(CompactBlockReconstruction::Missing {
            block_hash: message.header.block_hash(),
            indexes: missing,
        });
    }

    let transactions = slots
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(ProtocolError::InvalidCompactBlock)?
        .into_iter()
        .map(Arc::unwrap_or_clone)
        .collect();
    Ok(CompactBlockReconstruction::Complete(Box::new(Block {
        header: message.header.clone(),
        transactions,
        witnesses: Default::default(),
        fees_total_atoms: message.fees_total_atoms,
        fees_miner_atoms: message.fees_miner_atoms,
    })))
}

pub fn validate_version_message(
    message: &VersionMessage,
    expected_network: Network,
) -> Result<(), ProtocolError> {
    if message.network != expected_network {
        return Err(ProtocolError::UnsupportedNetwork);
    }
    let params = network_params(expected_network);
    if message.protocol_version < MIN_SUPPORTED_PROTOCOL_VERSION
        || message.protocol_version < params.min_supported_protocol_version
    {
        return Err(ProtocolError::UnsupportedProtocolVersion);
    }
    if message.min_protocol_version > params.protocol_version {
        return Err(ProtocolError::UnsupportedProtocolVersion);
    }
    let required_transport = NODE_WITNESS | NODE_PQC_TRANSPORT;
    if message.services & required_transport != required_transport
        || !serves_blocks(message.services)
    {
        return Err(ProtocolError::MissingRequiredServices);
    }
    if message.user_agent.len() > params.limits.max_user_agent_bytes {
        return Err(ProtocolError::UserAgentTooLong);
    }
    if message.genesis_hash != Hash48::from(genesis::genesis_hash(expected_network)) {
        return Err(ProtocolError::GenesisMismatch);
    }
    if message.ruleset_version != rules::ruleset_version_at_height(message.best_height) {
        return Err(ProtocolError::RulesetMismatch);
    }
    Ok(())
}

fn expect_empty(payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(ProtocolError::UnexpectedPayload)
    }
}

fn validate_peer_auth_message(message: &PeerAuthMessage) -> Result<(), ProtocolError> {
    if message.features.version != P2P_PRIVACY_FEATURE_VERSION
        || message.features.feature_flags & !P2P_PRIVACY_FEATURES_KNOWN != 0
        || message.features.feature_flags & P2P_PRIVACY_FEATURES_REQUIRED_V1
            != P2P_PRIVACY_FEATURES_REQUIRED_V1
        || message.node_public_key.len() != FALCON_512_PUBLIC_KEY_BYTES
        || message.signature.len() != FALCON_512_SIGNATURE_BYTES
    {
        return Err(ProtocolError::MalformedPayload);
    }
    Ok(())
}

fn validate_endpoint_text(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > MAX_ENDPOINT_TEXT_BYTES || value.bytes().any(|b| b == 0) {
        return Err(ProtocolError::MalformedPayload);
    }
    Ok(())
}

fn validate_endpoint_announcement_shape(
    message: &EndpointAnnouncement,
) -> Result<(), ProtocolError> {
    validate_endpoint_text(&message.endpoint)?;
    if message.node_public_key.len() != FALCON_512_PUBLIC_KEY_BYTES
        || message.signature.len() != FALCON_512_SIGNATURE_BYTES
        || message.expires_at <= message.created_at
    {
        return Err(ProtocolError::MalformedPayload);
    }
    Ok(())
}

#[cfg(test)]
fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    bincode_options()
        .serialize(value)
        .map_err(|_| ProtocolError::MalformedPayload)
}

fn serialize_into<T: Serialize>(out: &mut Vec<u8>, value: &T) -> Result<(), ProtocolError> {
    bincode_options()
        .serialize_into(out, value)
        .map_err(|_| ProtocolError::MalformedPayload)
}

fn deserialize<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, ProtocolError> {
    bincode_options()
        .with_limit(payload.len() as u64)
        .reject_trailing_bytes()
        .deserialize(payload)
        .map_err(|_| ProtocolError::MalformedPayload)
}

fn bincode_options() -> impl Options {
    bincode::DefaultOptions::new()
}

fn max_block_transaction_count() -> usize {
    MAX_BLOCK_SIZE_BYTES / MIN_SERIALIZED_TRANSACTION_BYTES
}

pub fn mempool_short_id(salt: u64, txid: [u8; 48]) -> u64 {
    let mut preimage = Vec::with_capacity(8 + txid.len());
    preimage.extend_from_slice(&salt.to_le_bytes());
    preimage.extend_from_slice(&txid);
    let digest = sha3_256(&preimage);
    u64::from_le_bytes(digest[..8].try_into().expect("eight-byte short id"))
}

fn validate_mempool_reconcile_message(
    network: Network,
    message: &MempoolReconcileMessage,
) -> Result<(), ProtocolError> {
    if message.short_ids.len() > network_params(network).limits.max_inv_per_message
        || !message.short_ids.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(ProtocolError::TooManyInventoryEntries);
    }
    Ok(())
}

fn validate_compact_block_message(message: &CompactBlockMessage) -> Result<(), ProtocolError> {
    if message.tx_count == 0 || message.tx_count > max_block_transaction_count() {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    if message.prefilled_transactions.len() > message.tx_count
        || message.short_ids.len() > message.tx_count
    {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    if message
        .prefilled_transactions
        .len()
        .checked_add(message.short_ids.len())
        != Some(message.tx_count)
    {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    if message.prefilled_transactions.first().map(|tx| tx.index) != Some(0)
        || !message
            .prefilled_transactions
            .windows(2)
            .all(|pair| pair[0].index < pair[1].index)
        || message
            .prefilled_transactions
            .last()
            .is_some_and(|tx| tx.index as usize >= message.tx_count)
    {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    Ok(())
}

fn validate_getblocktxn_message(message: &GetBlockTxnMessage) -> Result<(), ProtocolError> {
    if message.indexes.is_empty()
        || message.indexes.len() > max_block_transaction_count()
        || !indexes_are_strictly_increasing(&message.indexes)
    {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    Ok(())
}

fn validate_blocktxn_message(message: &BlockTxnMessage) -> Result<(), ProtocolError> {
    if message.indexes.is_empty()
        || message.indexes.len() != message.transactions.len()
        || message.indexes.len() > max_block_transaction_count()
        || !indexes_are_strictly_increasing(&message.indexes)
    {
        return Err(ProtocolError::InvalidCompactBlock);
    }
    Ok(())
}

fn indexes_are_strictly_increasing(indexes: &[u32]) -> bool {
    indexes.windows(2).all(|pair| pair[0] < pair[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_names_round_trip_to_padded_bytes() {
        for command in [
            MessageCommand::PeerAuth,
            MessageCommand::Version,
            MessageCommand::Verack,
            MessageCommand::Ping,
            MessageCommand::Pong,
            MessageCommand::GetAddr,
            MessageCommand::Addr,
            MessageCommand::Inv,
            MessageCommand::GetData,
            MessageCommand::NotFound,
            MessageCommand::GetHeaders,
            MessageCommand::Headers,
            MessageCommand::Block,
            MessageCommand::Tx,
            MessageCommand::MemPool,
            MessageCommand::MempoolReconcile,
            MessageCommand::CompactBlock,
            MessageCommand::GetBlockTxn,
            MessageCommand::BlockTxn,
        ] {
            assert_eq!(
                MessageCommand::from_bytes(command.as_padded_bytes()).expect("decode"),
                command
            );
        }
    }

    #[test]
    fn mempool_reconciliation_round_trips_sorted_short_ids() {
        let message = NetworkMessage::new(
            Network::Regnet,
            MessagePayload::MempoolReconcile(MempoolReconcileMessage {
                salt: 42,
                short_ids: vec![1, 5, 9],
            }),
        );
        let payload = message.encode_payload().expect("encode reconciliation");
        assert_eq!(
            NetworkMessage::decode(Network::Regnet, MessageCommand::MempoolReconcile, &payload)
                .expect("decode reconciliation"),
            message
        );
    }

    #[test]
    fn mempool_reconciliation_rejects_duplicate_or_unsorted_short_ids() {
        let message = NetworkMessage::new(
            Network::Regnet,
            MessagePayload::MempoolReconcile(MempoolReconcileMessage {
                salt: 7,
                short_ids: vec![9, 9],
            }),
        );
        assert_eq!(
            message.encode_payload(),
            Err(ProtocolError::TooManyInventoryEntries)
        );
    }

    #[test]
    fn command_names_reject_nonzero_bytes_after_nul_padding() {
        let mut raw = MessageCommand::Ping.as_padded_bytes();
        raw[5] = b'x';

        assert_eq!(
            MessageCommand::from_bytes(raw),
            Err(ProtocolError::UnknownMessageCommand)
        );
    }

    #[test]
    fn version_message_validation_rejects_wrong_genesis() {
        let message = VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: atho_core::version::user_agent("Atho"),
            best_height: 0,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48([9; 48]),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };
        assert_eq!(
            validate_version_message(&message, Network::Mainnet),
            Err(ProtocolError::GenesisMismatch)
        );
    }

    #[test]
    fn version_message_validation_rejects_prelaunch_higher_protocol() {
        let mut message = VersionMessage {
            protocol_version: 4,
            min_protocol_version: 4,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: atho_core::version::user_agent("Atho prelaunch"),
            best_height: 0,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };

        assert_eq!(rules::PROTOCOL_VERSION, 1);
        assert_eq!(MIN_SUPPORTED_PROTOCOL_VERSION, 1);
        for version in [0, 2, 4, 5] {
            message.protocol_version = version;
            message.min_protocol_version = version;
            assert_eq!(
                validate_version_message(&message, Network::Mainnet),
                Err(ProtocolError::UnsupportedProtocolVersion)
            );
        }
    }

    #[test]
    fn version_message_validation_rejects_oversized_user_agent() {
        let message = VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: "A".repeat(
                network_params(Network::Mainnet)
                    .limits
                    .max_user_agent_bytes
                    .saturating_add(1),
            ),
            best_height: 0,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };
        assert_eq!(
            validate_version_message(&message, Network::Mainnet),
            Err(ProtocolError::UserAgentTooLong)
        );
    }

    #[test]
    fn version_message_validation_requires_block_witness_and_encrypted_transport_services() {
        let mut message = VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: NODE_NETWORK,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: atho_core::version::user_agent("Atho"),
            best_height: 0,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };

        assert_eq!(
            validate_version_message(&message, Network::Mainnet),
            Err(ProtocolError::MissingRequiredServices)
        );
        message.services = NODE_WITNESS;
        assert_eq!(
            validate_version_message(&message, Network::Mainnet),
            Err(ProtocolError::MissingRequiredServices)
        );
        message.services = LOCAL_NODE_SERVICES;
        assert_eq!(validate_version_message(&message, Network::Mainnet), Ok(()));
        message.services = LOCAL_LIMITED_NODE_SERVICES;
        assert_eq!(validate_version_message(&message, Network::Mainnet), Ok(()));
        assert!(serves_blocks(message.services));
        assert!(!serves_full_history(message.services));
    }

    #[test]
    fn getheaders_rejects_locator_above_cap() {
        let message = NetworkMessage::new(
            Network::Mainnet,
            MessagePayload::GetHeaders(GetHeadersMessage {
                locator_hashes: vec![Hash48::ZERO; 33],
                stop_hash: Hash48::ZERO,
            }),
        );
        assert_eq!(
            message.encode_payload(),
            Err(ProtocolError::TooManyLocatorHashes)
        );
    }

    #[test]
    fn malformed_and_oversized_peer_discovery_payloads_are_rejected() {
        let limit = network_params(Network::Mainnet).limits.max_addr_per_message;
        let addresses = (0..=limit)
            .map(|index| PeerAddress {
                host: format!("203.0.113.{}", index % 255),
                port: 56000,
                services: 0,
                last_seen_unix: 1_700_000_000,
            })
            .collect::<Vec<_>>();
        let payload = serialize(&addresses).expect("serialize oversized addr payload");

        assert_eq!(
            NetworkMessage::decode(Network::Mainnet, MessageCommand::Addr, &payload),
            Err(ProtocolError::TooManyPeerAddresses)
        );
        assert_eq!(
            NetworkMessage::decode(Network::Mainnet, MessageCommand::GetAddr, &[1]),
            Err(ProtocolError::UnexpectedPayload)
        );
        assert_eq!(
            NetworkMessage::decode(Network::Mainnet, MessageCommand::Ping, &[]),
            Err(ProtocolError::MalformedPayload)
        );
    }

    #[test]
    fn peer_auth_payload_is_small_and_requires_v1_privacy_flags() {
        let valid = PeerAuthMessage {
            features: TransportFeaturesMessage {
                version: P2P_PRIVACY_FEATURE_VERSION,
                feature_flags: P2P_PRIVACY_FEATURES_REQUIRED_V1,
                rekey_after_records: 1_000_000,
                rekey_after_bytes: 1_073_741_824,
                small_record_padding_max: 31,
                tx_relay_jitter_ms: 250,
            },
            node_public_key: vec![1; FALCON_512_PUBLIC_KEY_BYTES],
            node_fingerprint: [2; 32],
            signature: vec![3; FALCON_512_SIGNATURE_BYTES],
        };
        let message = NetworkMessage::new(Network::Regnet, MessagePayload::PeerAuth(valid));
        let payload = message.encode_payload().expect("encode peer auth");
        assert!(payload.len() <= MAX_PEER_AUTH_PAYLOAD_BYTES);

        assert_eq!(
            NetworkMessage::decode(
                Network::Regnet,
                MessageCommand::PeerAuth,
                &vec![0; MAX_PEER_AUTH_PAYLOAD_BYTES + 1]
            ),
            Err(ProtocolError::PayloadTooLarge)
        );

        let valid_features = match &message.payload {
            MessagePayload::PeerAuth(auth) => auth.features.clone(),
            _ => unreachable!(),
        };
        let downgraded = PeerAuthMessage {
            features: TransportFeaturesMessage {
                feature_flags: P2P_PRIVACY_FEATURES_REQUIRED_V1
                    & !P2P_PRIVACY_FEATURE_TX_ORIGIN_BATCHING,
                ..valid_features
            },
            node_public_key: vec![1; FALCON_512_PUBLIC_KEY_BYTES],
            node_fingerprint: [2; 32],
            signature: vec![3; FALCON_512_SIGNATURE_BYTES],
        };
        assert_eq!(
            NetworkMessage::new(Network::Regnet, MessagePayload::PeerAuth(downgraded))
                .encode_payload(),
            Err(ProtocolError::MalformedPayload)
        );
    }

    #[test]
    fn compact_block_round_trips_through_prefill_and_short_ids() {
        let coinbase = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![atho_core::transaction::TxOutput {
                value_atoms: 1,
                locking_script: vec![0],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![atho_core::transaction::TxOutput {
                value_atoms: 1,
                locking_script: vec![1],
            }],
            lock_time: 0,
            witness: vec![],
        };
        let block = Block {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [1; 48],
                witness_root: [2; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: [3; 48],
                nonce: 4,
            },
            transactions: vec![coinbase, tx.clone()],
            witnesses: Default::default(),
            fees_total_atoms: 5,
            fees_miner_atoms: 5,
        };
        let compact = compact_block_from_block(&block);
        let reconstructed = reconstruct_compact_block(
            &compact,
            |short_id| {
                if short_id == compact_short_id(&block.header, tx.witness_commitment_hash()) {
                    CompactTransactionLookup::Unique(Arc::new(tx.clone()))
                } else {
                    CompactTransactionLookup::Missing
                }
            },
            &BTreeMap::new(),
        )
        .expect("reconstruct");
        assert_eq!(
            reconstructed,
            CompactBlockReconstruction::Complete(Box::new(block))
        );
    }

    #[test]
    fn keyed_compact_short_ids_match_the_original_wire_derivation() {
        // Reference: the pre-refactor derivation, rebuilt byte for byte.
        fn reference(header: &BlockHeader, identity: [u8; 48]) -> u64 {
            let mut key_preimage = b"ATHO_COMPACT_SHORTID_KEY_V1".to_vec();
            key_preimage.extend_from_slice(&header.canonical_bytes());
            let key = sha3_256(&key_preimage);
            let mut preimage = b"ATHO_COMPACT_SHORTID_V1".to_vec();
            preimage.extend_from_slice(&key);
            preimage.extend_from_slice(&identity);
            let digest = sha3_256(&preimage);
            u64::from_le_bytes(digest[..8].try_into().unwrap())
        }
        for height in 1..4u8 {
            let header = test_header(height as u64);
            let key = compact_short_id_key(&header);
            for marker in [0u8, 7, 255] {
                let identity = [marker; 48];
                let expected = reference(&header, identity);
                assert_eq!(compact_short_id(&header, identity), expected);
                assert_eq!(compact_short_id_with_key(&key, identity), expected);
            }
        }
    }

    #[test]
    fn compact_short_ids_are_keyed_to_each_block_header() {
        let transaction_identity = [7; 48];
        assert_ne!(
            compact_short_id(&test_header(1), transaction_identity),
            compact_short_id(&test_header(2), transaction_identity)
        );
    }

    #[test]
    fn compact_block_requires_coinbase_prefill_at_index_zero() {
        let transaction = dummy_transaction();
        let header = test_header(1);
        let message = CompactBlockMessage {
            header: header.clone(),
            tx_count: 1,
            short_ids: vec![],
            prefilled_transactions: vec![PrefilledTransaction {
                index: 1,
                transaction,
            }],
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
        };

        assert_eq!(
            reconstruct_compact_block(
                &message,
                |_| CompactTransactionLookup::Missing,
                &BTreeMap::new()
            ),
            Err(ProtocolError::InvalidCompactBlock)
        );
    }

    #[test]
    fn duplicate_short_ids_are_recovered_as_ambiguous() {
        let coinbase = dummy_transaction();
        let candidate = Transaction {
            outputs: vec![atho_core::transaction::TxOutput {
                value_atoms: 1,
                locking_script: vec![1],
            }],
            ..dummy_transaction()
        };
        let header = test_header(1);
        let short_id = compact_short_id(&header, candidate.witness_commitment_hash());
        let message = CompactBlockMessage {
            header: header.clone(),
            tx_count: 3,
            short_ids: vec![short_id, short_id],
            prefilled_transactions: vec![PrefilledTransaction {
                index: 0,
                transaction: coinbase,
            }],
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
        };

        assert_eq!(
            reconstruct_compact_block(
                &message,
                |_| CompactTransactionLookup::Unique(Arc::new(candidate.clone())),
                &BTreeMap::new()
            ),
            Ok(CompactBlockReconstruction::Missing {
                block_hash: header.block_hash(),
                indexes: vec![1, 2],
            })
        );
    }

    #[test]
    fn compact_block_rejects_excessive_tx_count_before_slot_allocation() {
        let message = CompactBlockMessage {
            header: BlockHeader {
                version: 1,
                network_id: Network::Mainnet,
                height: 1,
                previous_block_hash: [0; 48],
                merkle_root: [1; 48],
                witness_root: [2; 48],
                founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 1,
                difficulty_target_or_bits: [3; 48],
                nonce: 4,
            },
            tx_count: max_block_transaction_count() + 1,
            short_ids: Vec::new(),
            prefilled_transactions: vec![PrefilledTransaction {
                index: 0,
                transaction: Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![],
                    lock_time: 0,
                    witness: vec![],
                },
            }],
            fees_total_atoms: 0,
            fees_miner_atoms: 0,
        };
        assert_eq!(
            reconstruct_compact_block(
                &message,
                |_| CompactTransactionLookup::Missing,
                &BTreeMap::new()
            ),
            Err(ProtocolError::InvalidCompactBlock)
        );
    }

    #[test]
    fn getblocktxn_rejects_index_count_above_reasonable_block_bound() {
        let message = NetworkMessage::new(
            Network::Mainnet,
            MessagePayload::GetBlockTxn(GetBlockTxnMessage {
                block_hash: Hash48::ZERO,
                indexes: vec![0; max_block_transaction_count() + 1],
            }),
        );
        assert_eq!(
            message.encode_payload(),
            Err(ProtocolError::InvalidCompactBlock)
        );
    }

    fn dummy_transaction() -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witness: vec![],
        }
    }

    fn test_header(height: u64) -> BlockHeader {
        BlockHeader {
            version: 1,
            network_id: Network::Mainnet,
            height,
            previous_block_hash: [0; 48],
            merkle_root: [1; 48],
            witness_root: [2; 48],
            founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
            founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
            timestamp: height.max(1),
            difficulty_target_or_bits: [3; 48],
            nonce: 4,
        }
    }

    #[test]
    fn compact_block_transaction_indexes_must_be_strictly_increasing() {
        let duplicate_request = NetworkMessage::new(
            Network::Mainnet,
            MessagePayload::GetBlockTxn(GetBlockTxnMessage {
                block_hash: Hash48::ZERO,
                indexes: vec![1, 1],
            }),
        );
        assert_eq!(
            duplicate_request.encode_payload(),
            Err(ProtocolError::InvalidCompactBlock)
        );

        let unsorted_response = NetworkMessage::new(
            Network::Mainnet,
            MessagePayload::BlockTxn(BlockTxnMessage {
                block_hash: Hash48::ZERO,
                indexes: vec![2, 1],
                transactions: vec![dummy_transaction(), dummy_transaction()],
            }),
        );
        assert_eq!(
            unsorted_response.encode_payload(),
            Err(ProtocolError::InvalidCompactBlock)
        );
    }
}

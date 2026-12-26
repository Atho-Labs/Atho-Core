// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Live peer connection state and event reporting.
use crate::address_manager::{format_remote_addr, normalized_peer_host, AddressManager};
use crate::banlist::BanList;
use crate::config::network_params;
use crate::handshake::{HandshakeAction, HandshakeState};
use crate::protocol::{
    Hash48, MessagePayload, NetworkMessage, PeerAddress, ProtocolError, VersionMessage,
};
use atho_core::network::Network;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, P2P_BANNED_PEER, P2P_INBOUND_LIMIT, P2P_OUTBOUND_LIMIT,
    P2P_PEER_ALREADY_CONNECTED, P2P_UNKNOWN_PEER,
};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone)]
struct PeerSession {
    direction: ConnectionDirection,
    feeler: bool,
    handshake: HandshakeState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSessionSnapshot {
    pub remote_addr: String,
    pub direction: ConnectionDirection,
    pub feeler: bool,
    pub handshake_ready: bool,
    pub best_height: Option<u64>,
    pub tip_hash: Option<Hash48>,
    pub chainwork: Option<Hash48>,
    pub protocol_version: Option<u32>,
    pub services: Option<u64>,
    pub user_agent: Option<String>,
    pub ruleset_version: Option<u32>,
    pub relay: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEvent {
    Send {
        peer: String,
        message: NetworkMessage,
    },
    Ready {
        peer: String,
        best_height: u64,
    },
    Message {
        peer: String,
        message: NetworkMessage,
    },
    Disconnect {
        peer: String,
        reason: String,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConnectionError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error("peer already connected")]
    PeerAlreadyConnected,
    #[error("unknown peer session")]
    UnknownPeer,
    #[error("peer is banned")]
    BannedPeer,
    #[error("inbound peer limit reached")]
    InboundLimitReached,
    #[error("outbound peer limit reached")]
    OutboundLimitReached,
}

impl AthoErrorMeta for ConnectionError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::Protocol(error) => error.descriptor(),
            Self::PeerAlreadyConnected => &P2P_PEER_ALREADY_CONNECTED,
            Self::UnknownPeer => &P2P_UNKNOWN_PEER,
            Self::BannedPeer => &P2P_BANNED_PEER,
            Self::InboundLimitReached => &P2P_INBOUND_LIMIT,
            Self::OutboundLimitReached => &P2P_OUTBOUND_LIMIT,
        }
    }

    fn source_module(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.source_module(),
            _ => "atho-p2p::connection",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionManager {
    network: Network,
    address_manager: AddressManager,
    banlist: BanList,
    sessions: BTreeMap<String, PeerSession>,
    getaddr_last_response_unix: BTreeMap<String, u64>,
}

impl ConnectionManager {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            address_manager: AddressManager::new(network),
            banlist: BanList::new(network),
            sessions: BTreeMap::new(),
            getaddr_last_response_unix: BTreeMap::new(),
        }
    }

    pub fn add_manual_peer(&mut self, remote_addr: impl Into<String>) {
        self.address_manager.add_manual_peer(remote_addr);
    }

    pub fn note_gossip_addresses(
        &mut self,
        addresses: &[PeerAddress],
        public_source: bool,
    ) -> Result<Vec<PeerAddress>, ConnectionError> {
        self.address_manager
            .note_gossip_addresses(addresses, public_source)
            .map_err(ConnectionError::Protocol)
    }

    pub fn note_gossip_addresses_from_source(
        &mut self,
        source_peer: &str,
        addresses: &[PeerAddress],
        public_source: bool,
    ) -> Result<Vec<PeerAddress>, ConnectionError> {
        self.address_manager
            .note_gossip_addresses_from_source(Some(source_peer), addresses, public_source)
            .map_err(ConnectionError::Protocol)
    }

    pub fn accept_inbound(
        &mut self,
        remote_addr: impl Into<String>,
    ) -> Result<(), ConnectionError> {
        let remote_addr = remote_addr.into();
        self.preflight_inbound(&remote_addr)?;
        self.sessions.insert(
            remote_addr,
            PeerSession {
                direction: ConnectionDirection::Inbound,
                feeler: false,
                handshake: HandshakeState::inbound(self.network),
            },
        );
        Ok(())
    }

    pub fn preflight_inbound(&self, remote_addr: &str) -> Result<(), ConnectionError> {
        if self.sessions.contains_key(remote_addr) {
            return Err(ConnectionError::PeerAlreadyConnected);
        }
        if self.banlist.is_banned(remote_addr, now_unix()) {
            return Err(ConnectionError::BannedPeer);
        }
        let limits = network_params(self.network).limits;
        if self.inbound_count() >= limits.max_inbound_peers {
            return Err(ConnectionError::InboundLimitReached);
        }
        let host = normalized_peer_host(remote_addr);
        let from_host = self.sessions.iter().filter(|(peer, session)| {
            session.direction == ConnectionDirection::Inbound && normalized_peer_host(peer) == host
        });
        if from_host.count() >= limits.max_peers_per_ip {
            return Err(ConnectionError::InboundLimitReached);
        }
        Ok(())
    }

    pub fn is_banned(&self, remote_addr: &str) -> bool {
        self.banlist.is_banned(remote_addr, now_unix())
    }

    pub fn remaining_ban_secs(&self, remote_addr: &str) -> Option<u64> {
        self.banlist.remaining_ban_secs(remote_addr, now_unix())
    }

    pub fn open_outbound(
        &mut self,
        remote_addr: impl Into<String>,
        local_version: NetworkMessage,
    ) -> Result<Vec<ConnectionEvent>, ConnectionError> {
        self.open_outbound_inner(remote_addr.into(), local_version, false)
    }

    pub fn open_feeler_outbound(
        &mut self,
        remote_addr: impl Into<String>,
        local_version: NetworkMessage,
    ) -> Result<Vec<ConnectionEvent>, ConnectionError> {
        self.open_outbound_inner(remote_addr.into(), local_version, true)
    }

    fn open_outbound_inner(
        &mut self,
        remote_addr: String,
        local_version: NetworkMessage,
        feeler: bool,
    ) -> Result<Vec<ConnectionEvent>, ConnectionError> {
        if self.sessions.contains_key(&remote_addr) {
            return Err(ConnectionError::PeerAlreadyConnected);
        }
        if self.banlist.is_banned(&remote_addr, now_unix()) {
            return Err(ConnectionError::BannedPeer);
        }
        if (!feeler
            && self.regular_outbound_count()
                >= network_params(self.network).limits.max_outbound_peers)
            || (feeler && self.feeler_count() >= 1)
        {
            return Err(ConnectionError::OutboundLimitReached);
        }
        let (handshake, actions) = HandshakeState::outbound(self.network, local_version)
            .map_err(ConnectionError::Protocol)?;
        self.sessions.insert(
            remote_addr.clone(),
            PeerSession {
                direction: ConnectionDirection::Outbound,
                feeler,
                handshake,
            },
        );
        Ok(actions
            .into_iter()
            .map(|action| match action {
                HandshakeAction::Send(message) => ConnectionEvent::Send {
                    peer: remote_addr.clone(),
                    message: *message,
                },
                HandshakeAction::Ready { best_height } => ConnectionEvent::Ready {
                    peer: remote_addr.clone(),
                    best_height,
                },
            })
            .collect())
    }

    pub fn receive(
        &mut self,
        remote_addr: &str,
        message: NetworkMessage,
        local_version: &NetworkMessage,
    ) -> Result<Vec<ConnectionEvent>, ConnectionError> {
        if self.banlist.is_banned(remote_addr, now_unix()) {
            return Err(ConnectionError::BannedPeer);
        }
        let Some(session) = self.sessions.get_mut(remote_addr) else {
            return Err(ConnectionError::UnknownPeer);
        };

        if !session.handshake.is_ready() {
            match session.handshake.receive(&message, local_version) {
                Ok(actions) => {
                    if let Some(version) = session.handshake.remote_version() {
                        // An inbound TCP peer's socket address contains its ephemeral source
                        // port, not necessarily its public listening P2P port. Learning that
                        // address poisons gossip/outbound rotation with dead ports such as
                        // x.x.x.x:37156. Outbound peers were explicitly selected by this node,
                        // so those addresses are safe to keep in the peer table.
                        if session.direction == ConnectionDirection::Outbound {
                            self.address_manager
                                .accept_version(remote_addr.to_string(), version)
                                .map_err(ConnectionError::Protocol)?;
                        }
                    }
                    return Ok(actions
                        .into_iter()
                        .map(|action| match action {
                            HandshakeAction::Send(message) => ConnectionEvent::Send {
                                peer: remote_addr.to_string(),
                                message: *message,
                            },
                            HandshakeAction::Ready { best_height } => ConnectionEvent::Ready {
                                peer: remote_addr.to_string(),
                                best_height,
                            },
                        })
                        .collect());
                }
                Err(err) => {
                    let banned = self.banlist.record(remote_addr.to_string(), 50);
                    let reason = err.to_string();
                    let _ = self.sessions.remove(remote_addr);
                    if banned {
                        return Ok(vec![ConnectionEvent::Disconnect {
                            peer: remote_addr.to_string(),
                            reason,
                        }]);
                    }
                    return Err(ConnectionError::Protocol(err));
                }
            }
        }

        match &message.payload {
            MessagePayload::Ping { nonce } => Ok(vec![ConnectionEvent::Send {
                peer: remote_addr.to_string(),
                message: NetworkMessage::new(self.network, MessagePayload::Pong { nonce: *nonce }),
            }]),
            MessagePayload::GetAddr => {
                let now = now_unix();
                let limits = network_params(self.network).limits;
                let cooldown = limits.getaddr_response_cooldown_secs;
                self.getaddr_last_response_unix
                    .retain(|_, last| now.saturating_sub(*last) < cooldown);
                let rate_key = normalized_peer_host(remote_addr);
                if self
                    .getaddr_last_response_unix
                    .get(&rate_key)
                    .is_some_and(|last| now.saturating_sub(*last) < cooldown)
                {
                    return Ok(Vec::new());
                }
                if self.getaddr_last_response_unix.len() >= limits.max_known_peers.max(1) {
                    let oldest = self
                        .getaddr_last_response_unix
                        .iter()
                        .min_by_key(|(_, last)| *last)
                        .map(|(key, _)| key.clone());
                    if let Some(oldest) = oldest {
                        self.getaddr_last_response_unix.remove(&oldest);
                    }
                }
                self.getaddr_last_response_unix.insert(rate_key, now);
                Ok(vec![ConnectionEvent::Send {
                    peer: remote_addr.to_string(),
                    message: NetworkMessage::new(
                        self.network,
                        MessagePayload::Addr {
                            addresses: self.relay_addresses_for_peer(remote_addr),
                        },
                    ),
                }])
            }
            _ => Ok(vec![ConnectionEvent::Message {
                peer: remote_addr.to_string(),
                message,
            }]),
        }
    }

    pub fn remote_best_height(&self, remote_addr: &str) -> Option<u64> {
        self.sessions.get(remote_addr).and_then(|session| {
            session
                .handshake
                .remote_version()
                .map(|version| version.best_height)
        })
    }

    pub fn remote_tip_hash(&self, remote_addr: &str) -> Option<Hash48> {
        self.sessions
            .get(remote_addr)
            .and_then(|session| session.handshake.remote_version())
            .map(|version| version.tip_hash)
    }

    pub fn remote_chainwork(&self, remote_addr: &str) -> Option<Hash48> {
        self.sessions
            .get(remote_addr)
            .and_then(|session| session.handshake.remote_version())
            .map(|version| version.chainwork)
    }

    pub fn note_peer_tip(&mut self, remote_addr: &str, height: u64, tip_hash: Hash48) {
        if let Some(session) = self.sessions.get_mut(remote_addr) {
            session.handshake.note_remote_tip(height, tip_hash);
        }
    }

    pub fn replace_peer_tip(&mut self, remote_addr: &str, height: u64, tip_hash: Hash48) {
        if let Some(session) = self.sessions.get_mut(remote_addr) {
            session.handshake.replace_remote_tip(height, tip_hash);
        }
    }

    pub fn direction(&self, remote_addr: &str) -> Option<ConnectionDirection> {
        self.sessions
            .get(remote_addr)
            .map(|session| session.direction)
    }

    pub fn remote_version(&self, remote_addr: &str) -> Option<&VersionMessage> {
        self.sessions
            .get(remote_addr)
            .and_then(|session| session.handshake.remote_version())
    }

    pub fn has_peer(&self, remote_addr: &str) -> bool {
        self.sessions.contains_key(remote_addr)
    }

    pub fn record_misbehavior(&mut self, remote_addr: impl Into<String>, points: u32) -> bool {
        self.banlist.record(remote_addr, points)
    }

    pub fn ban_score(&self, remote_addr: &str) -> u32 {
        self.banlist.score(remote_addr)
    }

    pub fn banned_count(&self) -> usize {
        self.banlist.banned_count(now_unix())
    }

    pub fn known_peer_count(&self) -> usize {
        self.address_manager.peer_count()
    }

    pub fn fresh_peer_count(&self) -> usize {
        self.address_manager.fresh_peer_count()
    }

    pub fn stale_peer_count(&self) -> usize {
        self.address_manager.stale_peer_count()
    }

    pub fn last_getaddr_time_unix(&self) -> Option<u64> {
        self.getaddr_last_response_unix.values().copied().max()
    }

    pub fn disconnect(&mut self, remote_addr: &str) -> bool {
        let removed = self.sessions.remove(remote_addr).is_some();
        if removed {
            self.address_manager.disconnect(remote_addr);
        }
        removed
    }

    pub fn address_manager(&self) -> &AddressManager {
        &self.address_manager
    }

    pub fn remove_address(&mut self, remote_addr: &str) -> bool {
        self.address_manager.remove_address(remote_addr)
    }

    pub fn relay_addresses_for_peer(&self, remote_addr: &str) -> Vec<PeerAddress> {
        let now = now_unix();
        let limits = network_params(self.network).limits;
        let share_limit = limits
            .max_outbound_peers
            .saturating_mul(8)
            .max(8)
            .min(limits.max_addr_per_message);
        self.address_manager
            .relay_addresses(share_limit)
            .into_iter()
            .filter(|address| {
                let remote = format_remote_addr(address);
                remote != remote_addr && !self.banlist.is_banned(&remote, now)
            })
            .collect()
    }

    pub fn peer_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn inbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| session.direction == ConnectionDirection::Inbound)
            .count()
    }

    pub fn outbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| session.direction == ConnectionDirection::Outbound)
            .count()
    }

    pub fn regular_outbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| session.direction == ConnectionDirection::Outbound && !session.feeler)
            .count()
    }

    pub fn feeler_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| session.feeler)
            .count()
    }

    pub fn peer_snapshots(&self) -> Vec<PeerSessionSnapshot> {
        self.sessions
            .iter()
            .map(|(remote_addr, session)| {
                let remote_version = session.handshake.remote_version();
                PeerSessionSnapshot {
                    remote_addr: remote_addr.clone(),
                    direction: session.direction,
                    feeler: session.feeler,
                    handshake_ready: session.handshake.is_ready(),
                    best_height: remote_version.map(|version| version.best_height),
                    tip_hash: remote_version.map(|version| version.tip_hash),
                    chainwork: remote_version.map(|version| version.chainwork),
                    protocol_version: remote_version.map(|version| version.protocol_version),
                    services: remote_version.map(|version| version.services),
                    user_agent: remote_version.map(|version| version.user_agent.clone()),
                    ruleset_version: remote_version.map(|version| version.ruleset_version),
                    relay: remote_version.map(|version| version.relay),
                }
            })
            .collect()
    }

    pub fn selected_for_relay(
        &self,
        remote_addr: &str,
        target: usize,
        transaction_relay: bool,
    ) -> bool {
        let mut eligible = self
            .peer_snapshots()
            .into_iter()
            .filter(|peer| {
                peer.handshake_ready
                    && !peer.feeler
                    && (!transaction_relay || peer.relay == Some(true))
            })
            .map(|peer| peer.remote_addr)
            .collect::<Vec<_>>();
        let relay_epoch = now_unix() / 30;
        eligible.sort_by(|left, right| {
            relay_rank(left, relay_epoch, transaction_relay)
                .cmp(&relay_rank(right, relay_epoch, transaction_relay))
                .then(left.cmp(right))
        });
        eligible.truncate(target);
        eligible.iter().any(|peer| peer == remote_addr)
    }
}

fn relay_rank(peer: &str, epoch: u64, transaction_relay: bool) -> u64 {
    let mut rank = 0xcbf2_9ce4_8422_2325u64 ^ epoch.rotate_left(17);
    rank ^= u64::from(transaction_relay);
    for byte in peer.bytes() {
        rank ^= u64::from(byte);
        rank = rank.wrapping_mul(0x0000_0100_0000_01b3);
    }
    rank
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MIN_SUPPORTED_PROTOCOL_VERSION;
    use crate::protocol::{Hash48, LOCAL_NODE_SERVICES};
    use atho_core::consensus::rules;
    use atho_core::genesis;

    fn version_message_with_relay(network: Network, height: u64, relay: bool) -> NetworkMessage {
        NetworkMessage::new(
            network,
            MessagePayload::Version(VersionMessage {
                protocol_version: rules::PROTOCOL_VERSION,
                min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                services: LOCAL_NODE_SERVICES,
                timestamp_unix: 1_700_000_000,
                network,
                user_agent: atho_core::version::user_agent("Atho"),
                best_height: height,
                ruleset_version: rules::RULESET_VERSION_V1,
                relay,
                genesis_hash: Hash48::from(genesis::genesis_hash(network)),
                tip_hash: Hash48::ZERO,
                chainwork: Hash48::ZERO,
            }),
        )
    }

    fn version_message(network: Network, height: u64) -> NetworkMessage {
        version_message_with_relay(network, height, true)
    }

    fn ready_outbound(manager: &mut ConnectionManager, peer: &str, relay: bool) {
        let local_version = version_message(Network::Regnet, 1);
        manager
            .open_outbound(peer, local_version.clone())
            .expect("open outbound");
        manager
            .receive(
                peer,
                version_message_with_relay(Network::Regnet, 1, relay),
                &local_version,
            )
            .expect("receive version");
        manager
            .receive(
                peer,
                NetworkMessage::new(Network::Regnet, MessagePayload::Verack),
                &local_version,
            )
            .expect("receive verack");
    }

    #[test]
    fn managers_complete_a_two_way_handshake() {
        let mut left = ConnectionManager::new(Network::Mainnet);
        let mut right = ConnectionManager::new(Network::Mainnet);
        right.accept_inbound("left").expect("inbound");
        let mut outbound = left
            .open_outbound("right", version_message(Network::Mainnet, 5))
            .expect("outbound");
        assert_eq!(outbound.len(), 1);

        let first = match outbound.remove(0) {
            ConnectionEvent::Send { message, .. } => message,
            other => panic!("unexpected action: {other:?}"),
        };
        let inbound_actions = right
            .receive("left", first, &version_message(Network::Mainnet, 8))
            .expect("receive version");
        assert!(inbound_actions
            .iter()
            .any(|event| matches!(event, ConnectionEvent::Send { message, .. } if matches!(message.payload, MessagePayload::Verack))));
    }

    #[test]
    fn one_feeler_slot_is_available_beyond_regular_outbound_capacity() {
        let mut manager = ConnectionManager::new(Network::Regnet);
        let limit = network_params(Network::Regnet).limits.max_outbound_peers;
        for index in 0..limit {
            manager
                .open_outbound(
                    format!("regular-{index}"),
                    version_message(Network::Regnet, 1),
                )
                .expect("regular outbound");
        }
        assert_eq!(manager.regular_outbound_count(), limit);
        assert_eq!(
            manager.open_outbound("overflow", version_message(Network::Regnet, 1)),
            Err(ConnectionError::OutboundLimitReached)
        );

        manager
            .open_feeler_outbound("feeler", version_message(Network::Regnet, 1))
            .expect("feeler beyond regular capacity");
        assert_eq!(manager.feeler_count(), 1);
        assert!(manager
            .peer_snapshots()
            .iter()
            .any(|peer| peer.remote_addr == "feeler" && peer.feeler));
        assert_eq!(
            manager.open_feeler_outbound("second-feeler", version_message(Network::Regnet, 1)),
            Err(ConnectionError::OutboundLimitReached)
        );
    }

    #[test]
    fn inbound_limit_follows_ip_across_source_ports() {
        let mut manager = ConnectionManager::new(Network::Regnet);
        let limit = network_params(Network::Regnet).limits.max_peers_per_ip;
        for port in 10_000..10_000 + limit {
            manager
                .accept_inbound(format!("127.0.0.1:{port}"))
                .expect("inbound from host");
        }
        assert_eq!(
            manager.accept_inbound("127.0.0.1:20000"),
            Err(ConnectionError::InboundLimitReached)
        );
    }

    #[test]
    fn relay_selection_enforces_fanout_and_remote_transaction_preference() {
        let mut manager = ConnectionManager::new(Network::Regnet);
        ready_outbound(&mut manager, "peer-a", true);
        ready_outbound(&mut manager, "peer-b", false);
        ready_outbound(&mut manager, "peer-c", true);
        ready_outbound(&mut manager, "peer-d", true);

        let selected_blocks = ["peer-a", "peer-b", "peer-c", "peer-d"]
            .into_iter()
            .filter(|peer| manager.selected_for_relay(peer, 2, false))
            .collect::<Vec<_>>();
        assert_eq!(selected_blocks.len(), 2);

        let selected_transactions = ["peer-a", "peer-b", "peer-c", "peer-d"]
            .into_iter()
            .filter(|peer| manager.selected_for_relay(peer, 2, true))
            .collect::<Vec<_>>();
        assert_eq!(selected_transactions.len(), 2);
        assert!(!manager.selected_for_relay("peer-b", 4, true));
    }

    #[test]
    fn getaddr_returns_known_addresses_after_handshake() {
        let mut manager = ConnectionManager::new(Network::Mainnet);
        manager.accept_inbound("left").expect("inbound");
        manager
            .address_manager
            .note_gossip_addresses(
                &[crate::protocol::PeerAddress {
                    host: String::from("8.8.8.8"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: 0,
                }],
                false,
            )
            .expect("note");
        let _ = manager
            .receive(
                "left",
                version_message(Network::Mainnet, 1),
                &version_message(Network::Mainnet, 1),
            )
            .expect("version");
        let _ = manager
            .receive(
                "left",
                NetworkMessage::new(Network::Mainnet, MessagePayload::Verack),
                &version_message(Network::Mainnet, 1),
            )
            .expect("verack");
        let actions = manager
            .receive(
                "left",
                NetworkMessage::new(Network::Mainnet, MessagePayload::GetAddr),
                &version_message(Network::Mainnet, 1),
            )
            .expect("getaddr");
        assert!(actions.iter().any(|event| matches!(
            event,
            ConnectionEvent::Send {
                message: NetworkMessage {
                    payload: MessagePayload::Addr { .. },
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn inbound_ephemeral_socket_port_is_not_added_to_address_book() {
        let mut manager = ConnectionManager::new(Network::Testnet);
        manager
            .accept_inbound("198.51.100.42:33284")
            .expect("inbound");

        let _ = manager
            .receive(
                "198.51.100.42:33284",
                version_message(Network::Testnet, 10),
                &version_message(Network::Testnet, 1),
            )
            .expect("version");

        assert!(manager.address_manager.advertisable_addresses(8).is_empty());
    }

    #[test]
    fn getaddr_responses_are_rate_limited_by_ip_across_reconnects() {
        let mut manager = ConnectionManager::new(Network::Mainnet);
        let first_peer = "192.0.2.10:10000";
        let second_peer = "192.0.2.10:20000";
        manager.accept_inbound(first_peer).expect("first inbound");
        manager
            .address_manager
            .note_gossip_addresses(
                &[crate::protocol::PeerAddress {
                    host: String::from("8.8.8.8"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: 0,
                }],
                false,
            )
            .expect("note");
        let _ = manager
            .receive(
                first_peer,
                version_message(Network::Mainnet, 1),
                &version_message(Network::Mainnet, 1),
            )
            .expect("version");
        let _ = manager
            .receive(
                first_peer,
                NetworkMessage::new(Network::Mainnet, MessagePayload::Verack),
                &version_message(Network::Mainnet, 1),
            )
            .expect("verack");

        let first = manager
            .receive(
                first_peer,
                NetworkMessage::new(Network::Mainnet, MessagePayload::GetAddr),
                &version_message(Network::Mainnet, 1),
            )
            .expect("first getaddr");
        assert_eq!(first.len(), 1);

        assert!(manager.disconnect(first_peer));
        manager
            .accept_inbound(second_peer)
            .expect("reconnected inbound");
        let _ = manager
            .receive(
                second_peer,
                version_message(Network::Mainnet, 1),
                &version_message(Network::Mainnet, 1),
            )
            .expect("reconnected version");
        let _ = manager
            .receive(
                second_peer,
                NetworkMessage::new(Network::Mainnet, MessagePayload::Verack),
                &version_message(Network::Mainnet, 1),
            )
            .expect("reconnected verack");
        let second = manager
            .receive(
                second_peer,
                NetworkMessage::new(Network::Mainnet, MessagePayload::GetAddr),
                &version_message(Network::Mainnet, 1),
            )
            .expect("second getaddr");
        assert!(second.is_empty());
        assert_eq!(manager.getaddr_last_response_unix.len(), 1);
        assert!(manager
            .getaddr_last_response_unix
            .contains_key("192.0.2.10"));
    }

    #[test]
    fn getaddr_does_not_share_banned_peers() {
        let mut manager = ConnectionManager::new(Network::Mainnet);
        manager.accept_inbound("left").expect("inbound");
        manager
            .address_manager
            .note_gossip_addresses(
                &[crate::protocol::PeerAddress {
                    host: String::from("8.8.8.8"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: 0,
                }],
                false,
            )
            .expect("note");
        assert!(manager.record_misbehavior("8.8.8.8:56000", 100));
        let _ = manager
            .receive(
                "left",
                version_message(Network::Mainnet, 1),
                &version_message(Network::Mainnet, 1),
            )
            .expect("version");
        let _ = manager
            .receive(
                "left",
                NetworkMessage::new(Network::Mainnet, MessagePayload::Verack),
                &version_message(Network::Mainnet, 1),
            )
            .expect("verack");

        let actions = manager
            .receive(
                "left",
                NetworkMessage::new(Network::Mainnet, MessagePayload::GetAddr),
                &version_message(Network::Mainnet, 1),
            )
            .expect("getaddr");
        let addresses = actions
            .into_iter()
            .find_map(|event| match event {
                ConnectionEvent::Send {
                    message:
                        NetworkMessage {
                            payload: MessagePayload::Addr { addresses },
                            ..
                        },
                    ..
                } => Some(addresses),
                _ => None,
            })
            .expect("addr response");
        assert!(addresses.is_empty());
    }

    #[test]
    fn repeated_post_handshake_misbehavior_bans_peer() {
        let mut manager = ConnectionManager::new(Network::Mainnet);

        assert!(!manager.record_misbehavior("left", 50));
        assert_eq!(manager.ban_score("left"), 50);
        assert!(manager.record_misbehavior("left", 50));

        assert_eq!(
            manager.accept_inbound("left"),
            Err(ConnectionError::BannedPeer)
        );
    }
}

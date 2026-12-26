// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use crate::database::{is_publishable_ip, now_unix, ProbeFailure, ProbeResult};
use atho_core::consensus::rules;
use atho_core::genesis;
use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconKeypair};
use atho_p2p::codec::WireCodec;
use atho_p2p::config::{network_params, MIN_SUPPORTED_PROTOCOL_VERSION};
use atho_p2p::encrypted_transport::{
    EncryptedTransport, ENCRYPTED_RECORD_HEADER_BYTES, SERVER_HELLO_BYTES,
};
use atho_p2p::node_identity::{
    default_transport_features, node_identity_id_hex, sign_peer_auth, verify_peer_auth,
    TransportAuthRole,
};
use atho_p2p::protocol::{
    validate_version_message, Hash48, MessagePayload, NetworkMessage, PeerAddress, VersionMessage,
    NODE_NETWORK_LIMITED, NODE_PQC_TRANSPORT, NODE_WITNESS,
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const WIRE_FRAME_HEADER_BYTES: usize = 24;
/// A whole probe (handshake, version exchange and `getaddr`) must finish
/// within this many per-operation timeouts. Without it a peer that keeps
/// answering pings, or trickles one byte at a time, holds the crawler.
const PROBE_DEADLINE_TIMEOUTS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeConfig {
    pub timeout: Duration,
    pub max_discovered: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            max_discovered: 1_000,
        }
    }
}

#[derive(Debug)]
pub struct ProbeError {
    pub kind: ProbeFailure,
    pub detail: String,
}

impl ProbeError {
    fn new(kind: ProbeFailure, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.detail)
    }
}

impl std::error::Error for ProbeError {}

pub struct EndpointProbe {
    network: Network,
    config: ProbeConfig,
    identity: FalconKeypair,
}

impl EndpointProbe {
    pub fn new(network: Network, config: ProbeConfig) -> Result<Self, String> {
        if config.timeout.is_zero() || config.max_discovered == 0 {
            return Err(String::from(
                "probe timeout and discovery limit must be non-zero",
            ));
        }
        let identity = falcon::generate().map_err(|err| err.to_string())?;
        Ok(Self {
            network,
            config,
            identity,
        })
    }

    pub fn probe(&self, endpoint: SocketAddr) -> Result<ProbeResult, ProbeError> {
        let attempted_at_unix = now_unix();
        let started = Instant::now();
        let mut stream =
            TcpStream::connect_timeout(&endpoint, self.config.timeout).map_err(|err| {
                ProbeError::new(ProbeFailure::Connect, format!("TCP connect failed: {err}"))
            })?;
        let deadline = Deadline {
            at: started + self.config.timeout.saturating_mul(PROBE_DEADLINE_TIMEOUTS),
            per_op: self.config.timeout,
        };
        stream
            .set_nodelay(true)
            .map_err(|err| ProbeError::new(ProbeFailure::Connect, err.to_string()))?;

        let max_plaintext = WIRE_FRAME_HEADER_BYTES
            .saturating_add(network_params(self.network).limits.max_message_size as usize);
        let (state, client_hello) = EncryptedTransport::start_client_handshake()
            .map_err(|err| ProbeError::new(ProbeFailure::Transport, err.to_string()))?;
        write_all_by(
            &mut stream,
            &client_hello,
            &deadline,
            ProbeFailure::Transport,
        )?;
        let mut server_hello = [0u8; SERVER_HELLO_BYTES];
        read_exact_by(
            &mut stream,
            &mut server_hello,
            &deadline,
            ProbeFailure::Transport,
        )?;
        let mut transport = EncryptedTransport::finish_client_handshake(
            self.network,
            state,
            &server_hello,
            max_plaintext,
        )
        .map_err(|err| ProbeError::new(ProbeFailure::Transport, err.to_string()))?;

        let transcript = transport.transcript_hash();
        let local_auth = sign_peer_auth(
            self.network,
            TransportAuthRole::Initiator,
            transcript,
            &self.identity.public_key,
            &self.identity.secret_key,
            default_transport_features(),
        )
        .map_err(|err| ProbeError::new(ProbeFailure::Identity, err.to_string()))?;
        write_message(
            &mut stream,
            &mut transport,
            &deadline,
            &NetworkMessage::new(self.network, MessagePayload::PeerAuth(local_auth)),
        )?;
        let remote_auth = match read_message(&mut stream, &mut transport, &deadline)? {
            NetworkMessage {
                payload: MessagePayload::PeerAuth(auth),
                ..
            } => auth,
            _ => {
                return Err(ProbeError::new(
                    ProbeFailure::Identity,
                    "peer did not answer with peerauth",
                ))
            }
        };
        verify_peer_auth(
            self.network,
            TransportAuthRole::Responder,
            transcript,
            &remote_auth,
        )
        .map_err(|err| ProbeError::new(ProbeFailure::Identity, err.to_string()))?;
        let node_identity = node_identity_id_hex(self.network, &remote_auth.node_public_key);

        write_message(
            &mut stream,
            &mut transport,
            &deadline,
            &local_version(self.network),
        )?;
        let mut remote_version = None;
        let mut remote_verack = false;
        while remote_version.is_none() || !remote_verack {
            let message = read_message(&mut stream, &mut transport, &deadline)?;
            match message.payload {
                MessagePayload::Version(version) if remote_version.is_none() => {
                    validate_version_message(&version, self.network)
                        .map_err(|err| ProbeError::new(ProbeFailure::Version, err.to_string()))?;
                    remote_version = Some(version);
                    write_message(
                        &mut stream,
                        &mut transport,
                        &deadline,
                        &NetworkMessage::new(self.network, MessagePayload::Verack),
                    )?;
                }
                MessagePayload::Verack if remote_version.is_some() => remote_verack = true,
                MessagePayload::Ping { nonce } => write_message(
                    &mut stream,
                    &mut transport,
                    &deadline,
                    &NetworkMessage::new(self.network, MessagePayload::Pong { nonce }),
                )?,
                _ => {
                    return Err(ProbeError::new(
                        ProbeFailure::Protocol,
                        "unexpected message during version handshake",
                    ))
                }
            }
        }
        let remote_version = remote_version.expect("version checked before handshake completion");

        write_message(
            &mut stream,
            &mut transport,
            &deadline,
            &NetworkMessage::new(self.network, MessagePayload::GetAddr),
        )?;
        let discovered = read_addresses(
            &mut stream,
            &mut transport,
            &deadline,
            self.network,
            self.config.max_discovered,
        )?;

        Ok(ProbeResult {
            endpoint,
            attempted_at_unix,
            latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            services: remote_version.services,
            protocol_version: remote_version.protocol_version,
            best_height: remote_version.best_height,
            node_identity,
            discovered,
        })
    }
}

fn local_version(network: Network) -> NetworkMessage {
    // A crawler is outbound-only, but the current V1 version handshake requires
    // a block-serving service bit from every authenticated protocol peer. The
    // limited-history bit is used only to complete this short discovery session;
    // the crawler never advertises an endpoint and disconnects after `getaddr`.
    let services = NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_PQC_TRANSPORT;
    NetworkMessage::new(
        network,
        MessagePayload::Version(VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services,
            timestamp_unix: now_unix() as i64,
            network,
            user_agent: atho_core::version::user_agent("Atho-Seeder"),
            best_height: 0,
            ruleset_version: rules::ruleset_version_at_height(0),
            relay: false,
            genesis_hash: Hash48::from(genesis::genesis_hash(network)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        }),
    )
}

/// Overall probe deadline plus the per-operation socket timeout.
struct Deadline {
    at: Instant,
    per_op: Duration,
}

impl Deadline {
    /// Sets the socket timeouts to whichever is sooner: the per-operation
    /// timeout or the time left before the overall deadline.
    fn arm(&self, stream: &TcpStream) -> Result<(), ProbeError> {
        let remaining = self.at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ProbeError::new(
                ProbeFailure::Timeout,
                "probe exceeded its overall deadline",
            ));
        }
        let timeout = remaining.min(self.per_op);
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
            .map_err(|err| ProbeError::new(ProbeFailure::Connect, err.to_string()))
    }
}

fn read_exact_by(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: &Deadline,
    failure: ProbeFailure,
) -> Result<(), ProbeError> {
    let mut filled = 0;
    while filled < buf.len() {
        deadline.arm(stream)?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ProbeError::new(failure, "peer closed the connection")),
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(classify_io(failure, err)),
        }
    }
    Ok(())
}

fn write_all_by(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: &Deadline,
    failure: ProbeFailure,
) -> Result<(), ProbeError> {
    let mut written = 0;
    while written < bytes.len() {
        deadline.arm(stream)?;
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(ProbeError::new(failure, "peer stopped reading")),
            Ok(count) => written += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(classify_io(failure, err)),
        }
    }
    deadline.arm(stream)?;
    stream.flush().map_err(|err| classify_io(failure, err))
}

fn write_message(
    stream: &mut TcpStream,
    transport: &mut EncryptedTransport,
    deadline: &Deadline,
    message: &NetworkMessage,
) -> Result<(), ProbeError> {
    let frame = WireCodec::encode(message)
        .map_err(|err| ProbeError::new(ProbeFailure::Protocol, err.to_string()))?;
    let encrypted = transport
        .encrypt_frame(&frame)
        .map_err(|err| ProbeError::new(ProbeFailure::Transport, err.to_string()))?;
    write_all_by(stream, &encrypted, deadline, ProbeFailure::Protocol)
}

fn read_message(
    stream: &mut TcpStream,
    transport: &mut EncryptedTransport,
    deadline: &Deadline,
) -> Result<NetworkMessage, ProbeError> {
    let mut header = [0u8; ENCRYPTED_RECORD_HEADER_BYTES];
    read_exact_by(stream, &mut header, deadline, ProbeFailure::Protocol)?;
    let encrypted_len = transport
        .encrypted_record_len_from_header(header)
        .map_err(|err| ProbeError::new(ProbeFailure::Transport, err.to_string()))?;
    let mut ciphertext = vec![0u8; encrypted_len];
    read_exact_by(stream, &mut ciphertext, deadline, ProbeFailure::Protocol)?;
    let frame = transport
        .decrypt_record(&ciphertext)
        .map_err(|err| ProbeError::new(ProbeFailure::Transport, err.to_string()))?;
    WireCodec::decode(&frame)
        .map_err(|err| ProbeError::new(ProbeFailure::Protocol, err.to_string()))
}

fn read_addresses(
    stream: &mut TcpStream,
    transport: &mut EncryptedTransport,
    deadline: &Deadline,
    network: Network,
    max: usize,
) -> Result<Vec<SocketAddr>, ProbeError> {
    loop {
        let message = read_message(stream, transport, deadline)?;
        match message.payload {
            MessagePayload::Addr { addresses } => {
                return Ok(filter_addresses(network, &addresses, max))
            }
            MessagePayload::Ping { nonce } => write_message(
                stream,
                transport,
                deadline,
                &NetworkMessage::new(network, MessagePayload::Pong { nonce }),
            )?,
            _ => continue,
        }
    }
}

fn filter_addresses(network: Network, addresses: &[PeerAddress], max: usize) -> Vec<SocketAddr> {
    let now = now_unix();
    let limits = network_params(network).limits;
    let allow_private = matches!(network, Network::Regnet | Network::Prunetest);
    let mut seen = BTreeSet::new();
    addresses
        .iter()
        .filter_map(|address| {
            let ip = address.host.parse::<IpAddr>().ok()?;
            let endpoint = SocketAddr::new(ip, address.port);
            (address.port == network.p2p_port()
                && is_publishable_ip(ip, allow_private)
                && address.last_seen_unix
                    <= now.saturating_add(limits.max_peer_address_future_secs)
                && now.saturating_sub(address.last_seen_unix) <= limits.max_peer_address_age_secs
                && seen.insert(endpoint))
            .then_some(endpoint)
        })
        .take(max)
        .collect()
}

fn classify_io(default: ProbeFailure, error: io::Error) -> ProbeError {
    let kind = if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ProbeFailure::Timeout
    } else {
        default
    };
    ProbeError::new(kind, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trickling_peer_cannot_hold_a_probe_past_its_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_millis(50))).ok();
            let mut sink = [0u8; 4096];
            let _ = peer.read(&mut sink);
            // One byte every 100 ms: each read succeeds well inside the
            // per-operation timeout, so only an overall deadline ends it.
            for _ in 0..200 {
                if peer.write_all(&[0]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let probe = EndpointProbe::new(
            Network::Regnet,
            ProbeConfig {
                timeout: Duration::from_millis(300),
                max_discovered: 10,
            },
        )
        .unwrap();
        let started = Instant::now();
        let err = probe.probe(endpoint).expect_err("trickling peer must fail");
        let elapsed = started.elapsed();
        assert_eq!(err.kind, ProbeFailure::Timeout, "{err}");
        assert!(elapsed < Duration::from_secs(3), "probe took {elapsed:?}");
        drop(probe);
        server.join().unwrap();
    }

    #[test]
    fn address_filter_rejects_private_and_wrong_port_on_public_network() {
        let now = now_unix();
        let addresses = vec![
            PeerAddress {
                host: String::from("8.8.8.8"),
                port: Network::Testnet.p2p_port(),
                services: 0,
                last_seen_unix: now,
            },
            PeerAddress {
                host: String::from("10.0.0.1"),
                port: Network::Testnet.p2p_port(),
                services: 0,
                last_seen_unix: now,
            },
            PeerAddress {
                host: String::from("9.9.9.9"),
                port: 1,
                services: 0,
                last_seen_unix: now,
            },
        ];
        assert_eq!(
            filter_addresses(Network::Testnet, &addresses, 100),
            vec!["8.8.8.8:9100".parse().unwrap()]
        );
    }
}

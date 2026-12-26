// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
//
//! Black-box P2P attack client for an authorized, owner-run testnet node.
//!
//! FABLE audit tool. Unlike `atho-attack` (in-process consensus checks), this
//! speaks the real wire protocol over the PQC-hybrid encrypted transport,
//! completes the Falcon peer-identity handshake with a freshly generated
//! throwaway identity, and then sends a small, fixed battery of malformed or
//! hostile messages to confirm the remote rejects them, stays up, and does not
//! mis-handle a bad peer. It is deliberately low volume and single-shot: one
//! short-lived connection per case, no floods. Do not point it at a node you
//! are not authorized to test.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atho_core::consensus::rules;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput};
use atho_p2p::codec::WireCodec;
use atho_p2p::config::{network_params, MIN_SUPPORTED_PROTOCOL_VERSION};
use atho_p2p::encrypted_transport::{
    EncryptedTransport, ENCRYPTED_RECORD_HEADER_BYTES, SERVER_HELLO_BYTES,
};
use atho_p2p::node_identity::{default_transport_features, sign_peer_auth, TransportAuthRole};
use atho_p2p::protocol::{
    Hash48, InventoryKind, InventoryVector, MessagePayload, NetworkMessage, VersionMessage,
    NODE_NETWORK, NODE_PQC_TRANSPORT, NODE_WITNESS,
};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One established, authenticated session with the remote node.
struct Session {
    stream: TcpStream,
    transport: EncryptedTransport,
    #[allow(dead_code)]
    max_plaintext: usize,
}

/// Opens a TCP connection and completes the PQC-hybrid encrypted handshake,
/// returning the stream and the established transport.
fn open_encrypted(
    target: &str,
    network: Network,
) -> Result<(TcpStream, EncryptedTransport), String> {
    let max_plaintext = network_params(network).limits.max_message_size as usize + 8192;
    let mut stream = TcpStream::connect_timeout(
        &target.parse().map_err(|e| format!("bad target: {e}"))?,
        Duration::from_secs(8),
    )
    .map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let (state, client_hello) =
        EncryptedTransport::start_client_handshake().map_err(|e| e.to_string())?;
    stream.write_all(&client_hello).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut server_hello = [0u8; SERVER_HELLO_BYTES];
    stream
        .read_exact(&mut server_hello)
        .map_err(|e| format!("server hello: {e}"))?;
    let transport =
        EncryptedTransport::finish_client_handshake(network, state, &server_hello, max_plaintext)
            .map_err(|e| format!("finish handshake: {e}"))?;
    Ok((stream, transport))
}

impl Session {
    fn connect(target: &str, network: Network) -> Result<Self, String> {
        let max_plaintext = network_params(network).limits.max_message_size as usize + 8192;
        let (stream, transport) = open_encrypted(target, network)?;
        let mut session = Self {
            stream,
            transport,
            max_plaintext,
        };
        // Real protocol order: identity auth is bound to the transport
        // transcript and comes before the version handshake.
        session.peer_auth(network)?;
        session.version_handshake(network)?;
        Ok(session)
    }

    fn local_version(network: Network) -> NetworkMessage {
        // Advertise only the mandatory transport services; omit optional
        // compression so every record on the wire stays plaintext.
        let best_height = 0u64;
        NetworkMessage::new(
            network,
            MessagePayload::Version(VersionMessage {
                protocol_version: rules::PROTOCOL_VERSION,
                min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                services: NODE_NETWORK | NODE_WITNESS | NODE_PQC_TRANSPORT,
                timestamp_unix: unix_now() as i64,
                network,
                user_agent: atho_core::version::user_agent("Atho-Audit-NetAttack"),
                best_height,
                ruleset_version: rules::ruleset_version_at_height(best_height),
                relay: true,
                genesis_hash: Hash48::from(genesis::genesis_hash(network)),
                tip_hash: Hash48::ZERO,
                chainwork: Hash48::ZERO,
            }),
        )
    }

    fn version_handshake(&mut self, network: Network) -> Result<(), String> {
        let local_version = Self::local_version(network);
        self.send(&local_version)?;
        let mut sent_verack = false;
        let mut saw_version = false;
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline && !(saw_version && sent_verack) {
            let msg = match self.recv()? {
                Some(m) => m,
                None => continue,
            };
            match msg.payload {
                MessagePayload::Version(_) => {
                    saw_version = true;
                    self.send(&NetworkMessage::new(network, MessagePayload::Verack))?;
                    sent_verack = true;
                }
                MessagePayload::Verack => {}
                _ => {}
            }
        }
        // Drain the remote verack if it has not arrived yet.
        if saw_version && sent_verack {
            let _ = self.recv();
            Ok(())
        } else {
            Err("version handshake did not complete".into())
        }
    }

    fn peer_auth(&mut self, network: Network) -> Result<(), String> {
        let transcript = self.transport.transcript_hash();
        let keypair = atho_crypto::falcon::generate().map_err(|e| e.to_string())?;
        let auth = sign_peer_auth(
            network,
            TransportAuthRole::Initiator,
            transcript,
            &keypair.public_key,
            &keypair.secret_key,
            default_transport_features(),
        )
        .map_err(|e| e.to_string())?;
        self.send(&NetworkMessage::new(
            network,
            MessagePayload::PeerAuth(auth),
        ))?;
        // The remote responds with its own PeerAuth once it accepts ours.
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            match self.recv()? {
                Some(m) => {
                    if let MessagePayload::PeerAuth(_) = m.payload {
                        return Ok(());
                    }
                }
                None => continue,
            }
        }
        Err("no PeerAuth response (remote rejected our identity handshake)".into())
    }

    fn send(&mut self, message: &NetworkMessage) -> Result<(), String> {
        let frame = WireCodec::encode(message).map_err(|e| e.to_string())?;
        self.send_frame(&frame)
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        let record = self
            .transport
            .encrypt_frame(frame)
            .map_err(|e| format!("encrypt: {e}"))?;
        self.stream.write_all(&record).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Reads one message. Ok(None) on a read timeout; Err on a closed
    /// connection or a transport/decode failure.
    fn recv(&mut self) -> Result<Option<NetworkMessage>, String> {
        let mut header = [0u8; ENCRYPTED_RECORD_HEADER_BYTES];
        match self.stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None)
            }
            Err(e) => return Err(format!("closed: {e}")),
        }
        let len = self
            .transport
            .encrypted_record_len_from_header(header)
            .map_err(|e| e.to_string())?;
        let mut body = vec![0u8; len];
        self.stream
            .read_exact(&mut body)
            .map_err(|e| format!("closed mid-record: {e}"))?;
        let frame = self
            .transport
            .decrypt_record(&body)
            .map_err(|e| format!("decrypt: {e}"))?;
        let message = WireCodec::decode(&frame).map_err(|e| e.to_string())?;
        Ok(Some(message))
    }

    /// Reads for up to `window`, returning how the peer behaved.
    fn observe(&mut self, window: Duration) -> PeerOutcome {
        let deadline = Instant::now() + window;
        let mut messages = 0usize;
        while Instant::now() < deadline {
            match self.recv() {
                Ok(Some(_)) => messages += 1,
                Ok(None) => {}
                Err(reason) => return PeerOutcome::Disconnected { messages, reason },
            }
        }
        PeerOutcome::StayedUp { messages }
    }
}

enum PeerOutcome {
    StayedUp { messages: usize },
    Disconnected { messages: usize, reason: String },
}

impl PeerOutcome {
    fn describe(&self) -> String {
        match self {
            PeerOutcome::StayedUp { messages } => {
                format!("connection stayed open (saw {messages} msgs)")
            }
            PeerOutcome::Disconnected { messages, reason } => {
                format!("peer closed the connection after {messages} msgs ({reason})")
            }
        }
    }
}

fn record(case: &str, expectation: &str, detail: String) {
    println!("[case] {case}\n   expect: {expectation}\n   result: {detail}");
}

/// Confirms the node still handshakes and serves after an attack case.
fn liveness(target: &str, network: Network) -> String {
    match Session::connect(target, network) {
        Ok(mut s) => {
            let nonce = unix_now();
            if s.send(&NetworkMessage::new(
                network,
                MessagePayload::Ping { nonce },
            ))
            .is_err()
            {
                return "reconnected but ping failed".into();
            }
            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                if let Ok(Some(m)) = s.recv() {
                    if matches!(m.payload, MessagePayload::Pong { .. }) {
                        return "node healthy (handshake + ping/pong ok)".into();
                    }
                }
            }
            "reconnected, auth ok, no pong within window".into()
        }
        Err(e) => format!("node did NOT accept a fresh connection: {e}"),
    }
}

fn main() {
    let mut target = String::new();
    let mut network = Network::Testnet;
    // Case 5e holds one connection open for about two minutes; off by default.
    let mut stall_case = false;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                target = args.get(i + 1).cloned().unwrap_or_default();
                i += 2;
            }
            "--network" => {
                network = match args.get(i + 1).map(String::as_str) {
                    Some("testnet") => Network::Testnet,
                    Some("regnet") => Network::Regnet,
                    Some(other) => {
                        eprintln!("refusing network {other}: this tool is for testnet/regnet only");
                        std::process::exit(2);
                    }
                    None => Network::Testnet,
                };
                i += 2;
            }
            "--stall-case" => {
                stall_case = true;
                i += 1;
            }
            other => {
                eprintln!("unknown arg {other}");
                std::process::exit(2);
            }
        }
    }
    if target.is_empty() {
        eprintln!(
            "usage: atho-net-attack --target HOST:PORT [--network testnet|regnet] [--stall-case]"
        );
        std::process::exit(2);
    }
    if !matches!(network, Network::Testnet | Network::Regnet) {
        eprintln!("refusing: mainnet is never a valid target");
        std::process::exit(2);
    }

    println!("atho-net-attack against {target} ({})\n", network.id());

    // 0. Baseline: full handshake + auth + ping/pong, and a headers request.
    match Session::connect(&target, network) {
        Ok(mut s) => {
            let nonce = unix_now();
            let _ = s.send(&NetworkMessage::new(
                network,
                MessagePayload::Ping { nonce },
            ));
            let _ = s.send(&NetworkMessage::new(
                network,
                MessagePayload::GetHeaders(atho_p2p::protocol::GetHeadersMessage {
                    locator_hashes: vec![Hash48::from(genesis::genesis_hash(network))],
                    stop_hash: Hash48::ZERO,
                }),
            ));
            let outcome = s.observe(Duration::from_secs(6));
            record(
                "0 baseline (handshake, auth, ping, getheaders)",
                "full handshake + Falcon peer auth succeed; node replies",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "0 baseline",
            "handshake + auth succeed",
            format!("FAILED to establish an authenticated session: {e}"),
        ),
    }
    std::thread::sleep(Duration::from_secs(4));

    // 1. Garbage application frame: valid encryption, non-decodable payload.
    match Session::connect(&target, network) {
        Ok(mut s) => {
            let garbage: Vec<u8> = (0..512u16).map(|n| (n as u8) ^ 0xA5).collect();
            let outcome = match s.send_frame(&garbage) {
                Ok(()) => s.observe(Duration::from_secs(5)),
                Err(e) => PeerOutcome::Disconnected {
                    messages: 0,
                    reason: e,
                },
            };
            record(
                "1 garbage frame (undecodable wire payload)",
                "reject/disconnect, no crash",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "1 garbage frame",
            "reject/disconnect",
            format!("setup failed: {e}"),
        ),
    }
    println!("   liveness after case 1: {}", liveness(&target, network));
    std::thread::sleep(Duration::from_secs(4));

    // 2. Oversized INV: far more entries than the protocol permits.
    match Session::connect(&target, network) {
        Ok(mut s) => {
            let inventory: Vec<InventoryVector> = (0..200_000u32)
                .map(|n| InventoryVector {
                    kind: InventoryKind::Block,
                    hash: {
                        let mut h = [0u8; 48];
                        h[..4].copy_from_slice(&n.to_le_bytes());
                        Hash48::from(h)
                    },
                })
                .collect();
            let msg = NetworkMessage::new(network, MessagePayload::Inv { inventory });
            let outcome = match s.send(&msg) {
                Ok(()) => s.observe(Duration::from_secs(5)),
                Err(e) => PeerOutcome::Disconnected {
                    messages: 0,
                    reason: e,
                },
            };
            record(
                "2 oversized inv (200k entries)",
                "reject at protocol limit / disconnect, no OOM",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "2 oversized inv",
            "reject/disconnect",
            format!("setup failed: {e}"),
        ),
    }
    println!("   liveness after case 2: {}", liveness(&target, network));
    std::thread::sleep(Duration::from_secs(4));

    // 3. Unexpected GetData flood for data we never announced (one message,
    //    many entries) — tests their NotFound/limit handling, not a flood.
    match Session::connect(&target, network) {
        Ok(mut s) => {
            let inventory: Vec<InventoryVector> = (0..5_000u32)
                .map(|n| InventoryVector {
                    kind: InventoryKind::Transaction,
                    hash: {
                        let mut h = [0u8; 48];
                        h[..4].copy_from_slice(&n.to_le_bytes());
                        Hash48::from(h)
                    },
                })
                .collect();
            let msg = NetworkMessage::new(network, MessagePayload::GetData { inventory });
            let outcome = match s.send(&msg) {
                Ok(()) => s.observe(Duration::from_secs(5)),
                Err(e) => PeerOutcome::Disconnected {
                    messages: 0,
                    reason: e,
                },
            };
            record(
                "3 getdata for 5000 unknown txids",
                "bounded NotFound or disconnect, no amplification",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "3 getdata unknown",
            "bounded reply",
            format!("setup failed: {e}"),
        ),
    }
    println!("   liveness after case 3: {}", liveness(&target, network));
    std::thread::sleep(Duration::from_secs(4));

    // 3b. Token creation / infinite spend over the wire: relay a transaction
    //     whose outputs far exceed any possible input value (value from
    //     nothing). Without stolen testnet keys this is rejected at an earlier
    //     gate (unknown input / bad witness), so the point is narrow but real:
    //     the node must not accept or RELAY a value-creating transaction. We
    //     watch for any inv echo of our txid (relay) within the window.
    match Session::connect(&target, network) {
        Ok(mut s) => {
            let bogus = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    // A UTXO that does not exist on the chain.
                    previous_txid: [0x11; 48],
                    output_index: 0,
                    unlocking_script: vec![0u8; 34],
                }],
                outputs: vec![TxOutput {
                    // 1,000,000 ATHO conjured from a single fake input.
                    value_atoms: 100_000_000_000_000,
                    locking_script: vec![0u8; 34],
                }],
                lock_time: 0,
                witness: vec![],
            };
            let outcome = match s.send(&NetworkMessage::new(network, MessagePayload::Tx(bogus))) {
                Ok(()) => s.observe(Duration::from_secs(5)),
                Err(e) => PeerOutcome::Disconnected {
                    messages: 0,
                    reason: e,
                },
            };
            record(
                "3b value-from-nothing tx (token creation / infinite spend)",
                "reject; never accept or relay a value-creating tx",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "3b value-from-nothing tx",
            "reject, no relay",
            format!("setup failed: {e}"),
        ),
    }
    println!("   liveness after case 3b: {}", liveness(&target, network));
    std::thread::sleep(Duration::from_secs(4));

    // Let the node's concurrent-handshake slots drain before the next probe.
    std::thread::sleep(Duration::from_secs(8));
    // 4. Protocol-order violation: open the encrypted channel, then send a
    //    Version before the Falcon PeerAuth. Identity auth is mandatory and
    //    must come first; the node must refuse and drop us.
    match Session::connect_pre_auth(&target, network) {
        Ok(mut s) => {
            let version = Session::local_version(network);
            let outcome = match s.send(&version) {
                Ok(()) => s.observe(Duration::from_secs(5)),
                Err(e) => PeerOutcome::Disconnected {
                    messages: 0,
                    reason: e,
                },
            };
            record(
                "4 version before peer-auth (protocol order violation)",
                "disconnect; identity auth required before anything else",
                outcome.describe(),
            );
        }
        Err(e) => record(
            "4 version before peer-auth",
            "disconnect",
            format!("pre-auth setup failed: {e}"),
        ),
    }
    println!("   liveness after case 4: {}", liveness(&target, network));

    // 5. Malformed encrypted records. Sent straight after the transport
    //    handshake, before peer-auth: the widest surface an anonymous peer
    //    reaches. The 4-byte length header is XOR-masked, so flipping header
    //    bits changes the claimed length by a chosen amount without knowing
    //    the mask key.
    // Safely inside the node's record limit, so the claim itself is valid.
    let max_record = network_params(network).limits.max_message_size as usize;
    let mut record_cases: Vec<(&str, &str, RecordTamper, u64)> = vec![
        (
            "5a encrypted record claims 2 GiB more than it holds",
            "disconnect at once; no large allocation",
            RecordTamper::ClaimLength(LengthClaim::AddTwoGib),
            5,
        ),
        (
            "5b encrypted record claims a 1-byte body",
            "disconnect at once (shorter than an AEAD tag)",
            RecordTamper::ClaimLength(LengthClaim::Exactly(1)),
            5,
        ),
        (
            "5c one ciphertext bit flipped",
            "disconnect (authentication failure)",
            RecordTamper::FlipCiphertextBit,
            5,
        ),
        (
            "5d same record sent twice after peer-auth (replay)",
            "disconnect (record counter mismatch)",
            RecordTamper::Replay,
            5,
        ),
    ];
    if stall_case {
        record_cases.push((
            "5e record claims the largest allowed body, then sends nothing more",
            "disconnect at the peer-auth deadline (30 s), not the 120 s frame stall timeout (FABLE-067)",
            RecordTamper::ClaimLength(LengthClaim::Exactly(max_record)),
            150,
        ));
        record_cases.push((
            "5f encrypted channel opened, then nothing sent (control for 5e)",
            "disconnect at the peer-auth deadline (30 s)",
            RecordTamper::Silence,
            150,
        ));
    }
    for (name, expectation, tamper, window) in record_cases {
        std::thread::sleep(Duration::from_secs(4));
        let detail = match Session::connect_pre_auth(&target, network) {
            Ok(mut s) => {
                // A replayed Version before peer-auth would be dropped for
                // the case 4 reason, so the replay case authenticates first.
                if matches!(tamper, RecordTamper::Replay) {
                    if let Err(e) = s.peer_auth(network) {
                        record(name, expectation, format!("peer-auth failed: {e}"));
                        continue;
                    }
                }
                let started = Instant::now();
                match s.send_tampered(&Session::local_version(network), &tamper) {
                    Ok(()) => format!(
                        "{} [{:.1}s]",
                        s.observe(Duration::from_secs(window)).describe(),
                        started.elapsed().as_secs_f32()
                    ),
                    Err(e) => format!("send failed: {e}"),
                }
            }
            Err(e) => format!("setup failed: {e}"),
        };
        record(name, expectation, detail);
        println!(
            "   liveness after case {}: {}",
            &name[..2],
            liveness(&target, network)
        );
    }

    println!("\nfinal liveness: {}", liveness(&target, network));
}

enum LengthClaim {
    AddTwoGib,
    Exactly(usize),
}

enum RecordTamper {
    ClaimLength(LengthClaim),
    FlipCiphertextBit,
    Replay,
    Silence,
}

impl Session {
    /// Encrypts `message` correctly, then damages the record on the wire.
    fn send_tampered(
        &mut self,
        message: &NetworkMessage,
        tamper: &RecordTamper,
    ) -> Result<(), String> {
        let frame = WireCodec::encode(message).map_err(|e| e.to_string())?;
        let mut record = self
            .transport
            .encrypt_frame(&frame)
            .map_err(|e| format!("encrypt: {e}"))?;
        let body_len = (record.len() - ENCRYPTED_RECORD_HEADER_BYTES) as u32;
        match tamper {
            RecordTamper::ClaimLength(claim) => {
                // header = len ^ mask, so header ^ (len ^ wanted) = wanted ^ mask.
                let delta = match claim {
                    LengthClaim::AddTwoGib => 0x8000_0000u32,
                    LengthClaim::Exactly(wanted) => body_len ^ (*wanted as u32),
                };
                let header = u32::from_le_bytes(record[..4].try_into().expect("header"));
                record[..4].copy_from_slice(&(header ^ delta).to_le_bytes());
            }
            RecordTamper::FlipCiphertextBit => {
                let middle = ENCRYPTED_RECORD_HEADER_BYTES + body_len as usize / 2;
                record[middle] ^= 0x01;
            }
            RecordTamper::Replay => {
                let copy = record.clone();
                record.extend_from_slice(&copy);
            }
            RecordTamper::Silence => return Ok(()),
        }
        self.stream.write_all(&record).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Opens the encrypted channel and stops there: no Version exchange and
    /// no Falcon peer-auth. The caller sends the out-of-order message itself,
    /// so the node's refusal is recorded as the case result. (Doing the
    /// Version exchange here made a correct node's disconnect look like a
    /// setup failure.)
    fn connect_pre_auth(target: &str, network: Network) -> Result<Self, String> {
        let max_plaintext = network_params(network).limits.max_message_size as usize + 8192;
        let (stream, transport) = open_encrypted(target, network)?;
        Ok(Self {
            stream,
            transport,
            max_plaintext,
        })
    }
}

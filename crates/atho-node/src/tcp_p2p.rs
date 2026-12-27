// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! TCP-backed P2P runtime integration for the Atho node.
use crate::config::NodeConfig;
use crate::dev;
use crate::error::NodeError;
use crate::service::{NodeService, PeerSessionPerformance};
use crate::sync::SyncNotice;
use atho_core::network::Network;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, LAUNCH_INVALID_PEER_ADDRESS, LAUNCH_P2P_BIND_FAILED,
    P2P_IO_FAILURE,
};
use atho_p2p::address_manager::{format_remote_addr, parse_remote_addr, subnet_key};
use atho_p2p::codec::{CodecError, WireCodec};
use atho_p2p::config::{
    configured_advertise_addresses_from_env, encrypted_transport_required, network_params,
};
use atho_p2p::connection::ConnectionEvent;
use atho_p2p::encrypted_transport::{
    EncryptedTransport, EncryptedTransportError, CLIENT_HELLO_BYTES, ENCRYPTED_RECORD_HEADER_BYTES,
    SERVER_HELLO_BYTES,
};
use atho_p2p::external_address::{is_public_ip, AdvertiseMode, ENDPOINT_REVERIFY_INTERVAL_SECS};
use atho_p2p::node_identity::{default_transport_features, verify_peer_auth, TransportAuthRole};
use atho_p2p::protocol::{
    EndpointChallengeMessage, EndpointChallengeResultMessage, EndpointObservationMessage, Hash48,
    InventoryKind, InventoryVector, MessagePayload, NetworkMessage, PeerAddress,
    LOCAL_NODE_SERVICES, NODE_ENDPOINT_MIGRATION, NODE_ZSTD_COMPRESSION,
};
use atho_p2p::resource::{
    PeerResourceBudget, PrioritizedOutboundQueue, QueueAdmission, ResourceCharge, ResourceLimit,
};
use atho_storage::db::PeerHealthRecord;
use get_if_addrs::get_if_addrs;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const FRAME_HEADER_BYTES: usize = 24;
const OUTBOUND_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const OUTBOUND_MAX_RETRY_INTERVAL: Duration = Duration::from_secs(32);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
// Route changes and brief Wi-Fi/VPN outages must not churn every healthy peer.
const PEER_INBOUND_STALL_TIMEOUT: Duration = Duration::from_secs(90);
// Simultaneous peer waves can queue Falcon auth work; do not drop good peers on a 5s CPU spike.
const PEER_IDENTITY_AUTH_TIMEOUT_FLOOR: Duration = Duration::from_secs(30);
const OUTBOUND_ENCRYPTED_HANDSHAKE_TIMEOUT_FLOOR: Duration = Duration::from_secs(15);
const PEER_DISCOVERY_INTERVAL: Duration = Duration::from_secs(5);
const PEER_IO_POLL_INTERVAL: Duration = Duration::from_millis(100);
const FRAME_READ_STALL_TIMEOUT: Duration = Duration::from_secs(120);
const FRAME_READ_ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(180);
const OUTBOUND_ATTEMPT_PENDING: usize = 0;
const OUTBOUND_ATTEMPT_REGISTERED: usize = 1;
const OUTBOUND_ATTEMPT_FINISHED: usize = 2;
const OUTBOUND_ATTEMPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_VALIDATION_DISPATCH_WORKERS: usize = 4;
const INBOUND_RESOURCE_GREYLIST_DURATION: Duration = Duration::from_secs(60);
const SHARED_BLOCK_FRAME_CACHE_BYTES: usize = 32 * 1024 * 1024;
const SHARED_BLOCK_FRAME_CACHE_ENTRIES: usize = 16;
#[cfg(test)]
const PEER_QUALITY_MAX_SCORE: u32 = 100;

type ValidationResult = Result<(Vec<ConnectionEvent>, Vec<SyncNotice>), NodeError>;

type SharedBlockFrameKey = (u8, u8, [u8; 48]);
type SharedNodeResourceBudget = Arc<Mutex<PeerResourceBudget>>;

#[derive(Debug, Default)]
struct SharedBlockFrameCache {
    entries: BTreeMap<SharedBlockFrameKey, SharedBlockFrame>,
    insertion_order: VecDeque<SharedBlockFrameKey>,
    bytes: usize,
}

#[derive(Debug, Clone)]
struct SharedBlockFrame {
    encoded: Arc<[u8]>,
    compressed_record: Option<Arc<[u8]>>,
}

impl SharedBlockFrameCache {
    fn get(&self, key: &SharedBlockFrameKey) -> Option<Arc<[u8]>> {
        self.entries
            .get(key)
            .map(|entry| Arc::clone(&entry.encoded))
    }

    fn insert(&mut self, key: SharedBlockFrameKey, frame: Arc<[u8]>) {
        if frame.len() > SHARED_BLOCK_FRAME_CACHE_BYTES {
            return;
        }
        if let Some(previous) = self.entries.insert(
            key,
            SharedBlockFrame {
                encoded: Arc::clone(&frame),
                compressed_record: None,
            },
        ) {
            self.bytes = self.bytes.saturating_sub(previous.encoded.len());
            self.insertion_order.retain(|candidate| candidate != &key);
        }
        self.bytes = self.bytes.saturating_add(frame.len());
        self.insertion_order.push_back(key);
        while self.entries.len() > SHARED_BLOCK_FRAME_CACHE_ENTRIES
            || self.bytes > SHARED_BLOCK_FRAME_CACHE_BYTES
        {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(evicted.encoded.len());
            }
        }
    }

    fn compressed_record(&self, key: &SharedBlockFrameKey) -> Option<Arc<[u8]>> {
        self.entries
            .get(key)
            .and_then(|entry| entry.compressed_record.as_ref().cloned())
    }

    fn set_compressed_record(&mut self, key: SharedBlockFrameKey, record: Arc<[u8]>) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.compressed_record = Some(record);
        }
    }
}

fn shared_block_frame_cache() -> &'static Mutex<SharedBlockFrameCache> {
    static CACHE: OnceLock<Mutex<SharedBlockFrameCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(SharedBlockFrameCache::default()))
}

fn global_resource_limits(mut limits: atho_p2p::config::P2pLimits) -> atho_p2p::config::P2pLimits {
    // Node-wide ceilings deliberately grow much more slowly than the peer
    // count. Per-peer limits stop one connection; these ceilings prevent a
    // coordinated peer set from multiplying decompression, validation and
    // response work until the process runs out of CPU or memory.
    limits.max_inbound_bytes_per_window = limits.max_inbound_bytes_per_window.saturating_mul(2);
    limits.max_messages_per_window = limits.max_messages_per_window.saturating_mul(8);
    limits.max_transaction_units_per_window =
        limits.max_transaction_units_per_window.saturating_mul(4);
    limits.max_header_units_per_window = limits.max_header_units_per_window.saturating_mul(4);
    limits.max_expensive_request_units_per_window = limits
        .max_expensive_request_units_per_window
        .saturating_mul(4);
    limits.max_outbound_response_bytes_per_window = limits
        .max_outbound_response_bytes_per_window
        .saturating_mul(16);
    limits.max_response_work_units_per_window =
        limits.max_response_work_units_per_window.saturating_mul(8);
    limits
}

fn check_global_inbound_budget(
    budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
    message: &NetworkMessage,
    accounted_bytes: usize,
) -> Result<ResourceCharge, ResourceLimit> {
    let limits = global_resource_limits(limits);
    budget
        .lock()
        .expect("global P2P resource budget poisoned")
        .check(limits, message, accounted_bytes)
}

/// FABLE-071: how much of its own per-peer allowance a peer may always use,
/// even when other peers have spent the whole node-wide ceiling.
const NODE_BUDGET_GUARANTEED_SHARE_DIVISOR: u32 = 10;

fn peer_within_guaranteed_share(
    limits: atho_p2p::config::P2pLimits,
    peer_usage: ResourceCharge,
) -> bool {
    let divisor = NODE_BUDGET_GUARANTEED_SHARE_DIVISOR;
    peer_usage.bytes <= limits.max_inbound_bytes_per_window / divisor as usize
        && peer_usage.messages <= limits.max_messages_per_window / divisor
        && peer_usage.transaction_units <= limits.max_transaction_units_per_window / divisor
        && peer_usage.header_units <= limits.max_header_units_per_window / divisor
        && peer_usage.expensive_request_units
            <= limits.max_expensive_request_units_per_window / divisor
}

/// Charges one inbound message to the node-wide budget.
///
/// The node-wide ceiling is shared by every peer, so a few peers that each
/// stay inside their own allowance can spend all of it. Before FABLE-071 the
/// next peer to send anything, however small, was then disconnected, counted
/// as at fault and greylisted. A peer that has used no more than a tenth of
/// its own allowance in the current window is now always admitted. The extra
/// work this can add is bounded: at most a tenth of one peer allowance per
/// connected peer.
fn admit_inbound_under_node_budget(
    budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
    message: &NetworkMessage,
    accounted_bytes: usize,
    peer_usage: ResourceCharge,
) -> Result<(), ResourceLimit> {
    match check_global_inbound_budget(budget, limits, message, accounted_bytes) {
        Ok(_) => Ok(()),
        Err(_) if peer_within_guaranteed_share(limits, peer_usage) => Ok(()),
        Err(limit) => Err(limit),
    }
}

fn check_global_response_budget(
    budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
    message: &NetworkMessage,
    accounted_bytes: usize,
) -> Result<ResourceCharge, ResourceLimit> {
    let limits = global_resource_limits(limits);
    budget
        .lock()
        .expect("global P2P resource budget poisoned")
        .check_response(limits, message, accounted_bytes)
}

fn shared_encoded_frame(message: &NetworkMessage) -> Result<Arc<[u8]>, CodecError> {
    let Some(key) = shared_block_frame_key(message) else {
        return WireCodec::encode(message).map(Arc::from);
    };
    if let Some(frame) = shared_block_frame_cache()
        .lock()
        .expect("shared block frame cache poisoned")
        .get(&key)
    {
        return Ok(frame);
    }
    let frame: Arc<[u8]> = WireCodec::encode(message)?.into();
    shared_block_frame_cache()
        .lock()
        .expect("shared block frame cache poisoned")
        .insert(key, Arc::clone(&frame));
    Ok(frame)
}

fn shared_compressed_block_record(
    message: &NetworkMessage,
    frame: &[u8],
) -> Result<Option<Arc<[u8]>>, TcpP2pError> {
    let Some(key) = shared_block_frame_key(message) else {
        return Ok(None);
    };
    if let Some(record) = shared_block_frame_cache()
        .lock()
        .expect("shared block frame cache poisoned")
        .compressed_record(&key)
    {
        return Ok(Some(record));
    }
    let record: Arc<[u8]> = wrap_compressed_record(frame, true)?.into();
    shared_block_frame_cache()
        .lock()
        .expect("shared block frame cache poisoned")
        .set_compressed_record(key, Arc::clone(&record));
    Ok(Some(record))
}

fn shared_block_frame_key(message: &NetworkMessage) -> Option<SharedBlockFrameKey> {
    let (kind, block_hash) = match &message.payload {
        MessagePayload::Block(block) => (1, block.header.block_hash()),
        MessagePayload::CompactBlock(block) => (2, block.header.block_hash()),
        _ => return None,
    };
    Some((message.network.consensus_id(), kind, block_hash))
}

struct ValidationJob {
    peer_id: String,
    message: NetworkMessage,
    bytes_received: usize,
    response: SyncSender<ValidationResult>,
    _memory_reservation: Option<ValidationMemoryReservation>,
}

#[derive(Debug)]
struct ValidationMemoryReservation {
    pending_bytes: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for ValidationMemoryReservation {
    fn drop(&mut self) {
        self.pending_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
struct ValidationDispatcher {
    sender: SyncSender<ValidationJob>,
    pending_bytes: Arc<AtomicUsize>,
    max_pending_bytes: usize,
    enqueue_timeout: Duration,
    response_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidationDispatchError {
    QueueFull,
    ByteBudgetExceeded,
    WorkerStopped,
    ResponseTimeout,
}

impl ValidationDispatchError {
    fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "validation queue full",
            Self::ByteBudgetExceeded => "validation queue byte budget exceeded",
            Self::WorkerStopped => "validation worker stopped",
            Self::ResponseTimeout => "validation response timeout",
        }
    }
}

impl ValidationDispatcher {
    fn dispatch(
        &self,
        peer_id: &str,
        message: NetworkMessage,
        bytes_received: usize,
    ) -> Result<ValidationResult, ValidationDispatchError> {
        let reserved_bytes = validation_message_memory_bytes(&message, bytes_received);
        let reservation = self.try_reserve_memory(reserved_bytes)?;
        let (response, receiver) = sync_channel(1);
        let mut job = ValidationJob {
            peer_id: peer_id.to_string(),
            message,
            bytes_received,
            response,
            _memory_reservation: Some(reservation),
        };
        let started = Instant::now();
        loop {
            match self.sender.try_send(job) {
                Ok(()) => break,
                Err(TrySendError::Full(returned)) => {
                    if started.elapsed() >= self.enqueue_timeout {
                        return Err(ValidationDispatchError::QueueFull);
                    }
                    job = returned;
                    thread::sleep(Duration::from_millis(2));
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(ValidationDispatchError::WorkerStopped);
                }
            }
        }
        match receiver.recv_timeout(self.response_timeout) {
            Ok(result) => Ok(result),
            Err(RecvTimeoutError::Timeout) => Err(ValidationDispatchError::ResponseTimeout),
            Err(RecvTimeoutError::Disconnected) => Err(ValidationDispatchError::WorkerStopped),
        }
    }

    fn try_reserve_memory(
        &self,
        bytes: usize,
    ) -> Result<ValidationMemoryReservation, ValidationDispatchError> {
        let bytes = bytes.max(1);
        let mut current = self.pending_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return Err(ValidationDispatchError::ByteBudgetExceeded);
            };
            if next > self.max_pending_bytes {
                return Err(ValidationDispatchError::ByteBudgetExceeded);
            }
            match self.pending_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(ValidationMemoryReservation {
                        pending_bytes: Arc::clone(&self.pending_bytes),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

fn validation_message_memory_bytes(message: &NetworkMessage, wire_bytes: usize) -> usize {
    let decoded_bytes = match &message.payload {
        MessagePayload::Block(block) => block.full_size_bytes(),
        MessagePayload::Tx(transaction) => transaction.full_size_bytes(),
        MessagePayload::CompactBlock(compact) => compact
            .short_ids
            .len()
            .saturating_mul(std::mem::size_of::<u64>())
            .saturating_add(
                compact
                    .prefilled_transactions
                    .iter()
                    .map(|entry| entry.transaction.full_size_bytes())
                    .fold(0usize, usize::saturating_add),
            ),
        MessagePayload::BlockTxn(block_transactions) => block_transactions
            .transactions
            .iter()
            .map(|transaction| transaction.full_size_bytes())
            .fold(0usize, usize::saturating_add),
        MessagePayload::Headers { headers } => headers
            .len()
            .saturating_mul(std::mem::size_of::<atho_core::block::BlockHeader>()),
        _ => 0,
    };
    decoded_bytes.max(wire_bytes).max(1)
}

fn spawn_validation_worker(
    worker_index: usize,
    state: Arc<RwLock<NodeService>>,
    receiver: Arc<Mutex<Receiver<ValidationJob>>>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name(format!("atho-p2p-validation-{worker_index}"))
        .spawn(move || loop {
            let job = receiver
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv();
            let Ok(job) = job else {
                break;
            };
            // Expensive context-free cryptography runs before the global state
            // lock. The normal receive path still performs all contextual and
            // consensus validation before accepting anything.
            let prevalidation = prevalidate_message_crypto(&job.message);
            let result = if let Err(error) = prevalidation {
                let mut state = write_runtime_state(&state);
                state.p2p_note_bytes_received(&job.peer_id, job.bytes_received);
                Err(error)
            } else {
                let mut state = write_runtime_state(&state);
                state.p2p_note_bytes_received(&job.peer_id, job.bytes_received);
                state.p2p_receive(&job.peer_id, job.message)
            };
            let _ = job.response.send(result);
        })
        .expect("spawn bounded P2P validation worker")
}

fn validation_dispatch_worker_count() -> usize {
    let available = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    std::env::var("ATHO_P2P_VALIDATION_WORKERS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or_else(|| available.saturating_sub(1).max(1))
        .clamp(1, MAX_VALIDATION_DISPATCH_WORKERS)
}

fn prevalidate_message_crypto(message: &NetworkMessage) -> Result<(), NodeError> {
    match &message.payload {
        MessagePayload::Tx(transaction) => {
            crate::validation::validate_transaction_standard_policy(transaction, message.network)?;
            crate::validation::verify_transaction_signature(transaction, message.network)?;
        }
        MessagePayload::Block(block) => {
            crate::validation::verify_non_coinbase_transaction_signatures_parallel(
                &block.transactions,
                message.network,
            )?;
        }
        MessagePayload::BlockTxn(response) => {
            crate::validation::verify_non_coinbase_transaction_signatures_parallel(
                &response.transactions,
                message.network,
            )?;
        }
        MessagePayload::CompactBlock(compact) => {
            for transaction in compact
                .prefilled_transactions
                .iter()
                .map(|entry| &entry.transaction)
                .filter(|transaction| !transaction.is_coinbase())
            {
                crate::validation::verify_transaction_signature(transaction, message.network)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn read_runtime_state(state: &Arc<RwLock<NodeService>>) -> RwLockReadGuard<'_, NodeService> {
    match state.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let _ = dev::append_log(
                "p2p",
                "recovering poisoned p2p runtime state lock after worker panic",
            );
            poisoned.into_inner()
        }
    }
}

fn write_runtime_state(state: &Arc<RwLock<NodeService>>) -> RwLockWriteGuard<'_, NodeService> {
    match state.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let _ = dev::append_log(
                "p2p",
                "recovering poisoned p2p runtime state lock after worker panic",
            );
            poisoned.into_inner()
        }
    }
}

#[derive(Debug, Error)]
pub enum TcpP2pError {
    #[error("bind failed: {0}")]
    Bind(String),
    #[error("invalid peer address: {0}")]
    InvalidPeerAddress(String),
    #[error("peer address resolution unavailable: {0}")]
    AddressResolution(String),
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Transport(#[from] EncryptedTransportError),
    #[error("local peer identity operation failed: {0}")]
    Identity(String),
    #[error("remote peer identity authentication failed: {0}")]
    PeerIdentity(String),
}

impl AthoErrorMeta for TcpP2pError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::Bind(_) => &LAUNCH_P2P_BIND_FAILED,
            Self::InvalidPeerAddress(_) | Self::AddressResolution(_) => {
                &LAUNCH_INVALID_PEER_ADDRESS
            }
            Self::Node(error) => error.descriptor(),
            Self::Io(_) => &P2P_IO_FAILURE,
            Self::Codec(error) => error.descriptor(),
            Self::Transport(_) => &P2P_IO_FAILURE,
            Self::Identity(_) | Self::PeerIdentity(_) => &P2P_IO_FAILURE,
        }
    }

    fn source_module(&self) -> &'static str {
        match self {
            Self::Node(error) => error.source_module(),
            Self::Codec(error) => error.source_module(),
            Self::Transport(_) => "atho-node::tcp_p2p",
            Self::Identity(_) | Self::PeerIdentity(_) => "atho-node::tcp_p2p",
            _ => "atho-node::tcp_p2p",
        }
    }

    fn safe_details(&self) -> Option<String> {
        match self {
            Self::Bind(value)
            | Self::InvalidPeerAddress(value)
            | Self::AddressResolution(value) => Some(value.clone()),
            Self::Io(error) => Some(error.to_string()),
            Self::Node(error) => error.safe_details(),
            Self::Codec(error) => error.safe_details(),
            Self::Transport(error) => Some(error.to_string()),
            Self::Identity(value) | Self::PeerIdentity(value) => Some(value.clone()),
        }
    }
}

fn tcp_error_is_peer_fault(error: &TcpP2pError) -> bool {
    matches!(
        error,
        TcpP2pError::PeerIdentity(_)
            | TcpP2pError::Codec(_)
            | TcpP2pError::Transport(
                EncryptedTransportError::InvalidHandshakeLength
                    | EncryptedTransportError::UnsupportedVersion
                    | EncryptedTransportError::InvalidKemKey
                    | EncryptedTransportError::RecordTooLarge
                    | EncryptedTransportError::RecordTooShort
                    | EncryptedTransportError::InvalidRecordLength
                    | EncryptedTransportError::AuthenticationFailed
            )
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpP2pSnapshot {
    pub network: Network,
    pub bind_addr: SocketAddr,
    pub height: u64,
    pub tip_hash: [u8; 48],
    pub peer_count: usize,
    pub sync_best_height: u64,
    pub headers_synced: bool,
}

#[derive(Debug)]
pub struct TcpP2pRuntime {
    network: Network,
    bind_addr: SocketAddr,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    #[cfg_attr(not(test), allow(dead_code))]
    active_inbound_threads: Arc<AtomicUsize>,
    handshake_slots: Arc<AtomicUsize>,
    #[cfg_attr(not(test), allow(dead_code))]
    inbound_handshake_slots: Arc<AtomicUsize>,
    outbound_targets: Arc<Mutex<BTreeSet<String>>>,
    listener_thread: Option<JoinHandle<()>>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    maintenance_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    node_resource_budget: SharedNodeResourceBudget,
    validation_dispatcher: Option<ValidationDispatcher>,
    validation_threads: Vec<JoinHandle<()>>,
}

impl TcpP2pRuntime {
    pub fn bind_shared(
        network: Network,
        state: Arc<RwLock<NodeService>>,
        bind_addr: impl AsRef<str>,
    ) -> Result<Self, TcpP2pError> {
        {
            let mut service = write_runtime_state(&state);
            if !service.is_running() {
                service.start();
            } else {
                service.p2p_prime();
            }
            // Keep first-peer encrypted auth from spending handshake timeout on Falcon key setup.
            service
                .p2p_warm_node_identity()
                .map_err(TcpP2pError::Identity)?;
        }
        let listener = TcpListener::bind(bind_addr.as_ref())
            .map_err(|err| TcpP2pError::Bind(err.to_string()))?;
        let local_addr = listener.local_addr().map_err(TcpP2pError::Io)?;
        seed_local_advertised_addresses(network, local_addr, &state)?;
        let stop_requested = Arc::new(AtomicBool::new(false));
        let active_inbound_threads = Arc::new(AtomicUsize::new(0));
        let inbound_admission = Arc::new(Mutex::new(InboundAdmissionState::default()));
        let handshake_slots = Arc::new(AtomicUsize::new(0));
        let outbound_targets = Arc::new(Mutex::new(BTreeSet::new()));
        let peer_threads = Arc::new(Mutex::new(Vec::new()));
        let maintenance_threads = Arc::new(Mutex::new(Vec::new()));
        let limits = network_params(network).limits;
        let node_resource_budget = Arc::new(Mutex::new(PeerResourceBudget::new(
            global_resource_limits(limits),
        )));
        let (validation_sender, validation_receiver) =
            sync_channel(limits.max_validation_queue_messages.max(1));
        let validation_dispatcher = ValidationDispatcher {
            sender: validation_sender,
            pending_bytes: Arc::new(AtomicUsize::new(0)),
            max_pending_bytes: limits.max_validation_queue_bytes.max(1),
            enqueue_timeout: Duration::from_millis(limits.validation_enqueue_timeout_ms.max(1)),
            response_timeout: Duration::from_millis(limits.validation_response_timeout_ms.max(1)),
        };
        let validation_receiver = Arc::new(Mutex::new(validation_receiver));
        let validation_threads = (0..validation_dispatch_worker_count())
            .map(|worker_index| {
                spawn_validation_worker(
                    worker_index,
                    Arc::clone(&state),
                    Arc::clone(&validation_receiver),
                )
            })
            .collect();
        let listener_state = Arc::clone(&state);
        let listener_stop = Arc::clone(&stop_requested);
        let listener_active_inbound = Arc::clone(&active_inbound_threads);
        let listener_inbound_admission = Arc::clone(&inbound_admission);
        // FABLE-075: inbound handshakes get their own slots. With one shared
        // pool, 16 inbound connections that said hello and then went silent
        // stopped this node from dialling out as well.
        let inbound_handshake_slots = Arc::new(AtomicUsize::new(0));
        let listener_handshake_slots = Arc::clone(&inbound_handshake_slots);
        let listener_peers = Arc::clone(&peer_threads);
        let listener_validation = validation_dispatcher.clone();
        let listener_node_budget = Arc::clone(&node_resource_budget);
        let listener_limits = network_params(network).limits;
        let listener_thread = thread::spawn(move || loop {
            if listener_stop.load(Ordering::Acquire) {
                break;
            }
            reap_finished_threads(&listener_peers);
            match listener.accept() {
                Ok((stream, remote_addr)) => {
                    if listener_stop.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }
                    // Bound raw inbound socket handling before protocol handshake. Public internet
                    // noise can otherwise create an unbounded number of worker threads before the
                    // higher-level connection manager has a chance to reject the peer.
                    let preflight_error = {
                        let state = read_runtime_state(&listener_state);
                        state.p2p_preflight_inbound(&remote_addr.to_string()).err()
                    };
                    if let Some(error) = preflight_error {
                        let _ = dev::append_trace_log(
                            "p2p",
                            &format!("inbound preflight rejected peer={remote_addr} error={error}"),
                        );
                        drop(stream);
                        continue;
                    }
                    let Some(inbound_slot) = try_acquire_inbound_slot(
                        &listener_active_inbound,
                        &listener_inbound_admission,
                        remote_addr.ip(),
                        listener_limits.max_inbound_peers,
                        listener_limits.max_peers_per_ip,
                        listener_limits.max_peers_per_subnet,
                    ) else {
                        let _ = dev::append_trace_log(
                            "p2p",
                            &format!("inbound admission limit rejected peer={remote_addr}"),
                        );
                        drop(stream);
                        continue;
                    };
                    let Some(handshake_slot) = try_acquire_counter_slot(
                        &listener_handshake_slots,
                        listener_limits.max_concurrent_handshakes,
                    ) else {
                        let _ = dev::append_trace_log(
                            "p2p",
                            &format!("inbound handshake limit rejected peer={remote_addr}"),
                        );
                        drop(inbound_slot);
                        drop(stream);
                        continue;
                    };
                    let thread = spawn_peer_thread(
                        ConnectionRole::Inbound,
                        stream,
                        PeerThreadRegistration {
                            peer_id: remote_addr.to_string(),
                            outbound_attempt_status: None,
                        },
                        Arc::clone(&listener_state),
                        Arc::clone(&listener_stop),
                        Some(inbound_slot),
                        Some(handshake_slot),
                        listener_validation.clone(),
                        Arc::clone(&listener_node_budget),
                    );
                    listener_peers
                        .lock()
                        .expect("peer thread list poisoned")
                        .push(thread);
                }
                Err(err) => {
                    let _ = dev::append_log("p2p", &format!("listener accept error: {err}"));
                    thread::sleep(Duration::from_millis(50));
                }
            }
        });

        let runtime = Self {
            network,
            bind_addr: local_addr,
            state,
            stop_requested,
            active_inbound_threads,
            handshake_slots,
            inbound_handshake_slots,
            outbound_targets,
            listener_thread: Some(listener_thread),
            peer_threads,
            maintenance_threads,
            node_resource_budget,
            validation_dispatcher: Some(validation_dispatcher),
            validation_threads,
        };
        let discovery_thread = spawn_peer_discovery(
            runtime.network,
            runtime.bind_addr,
            Arc::clone(&runtime.state),
            Arc::clone(&runtime.stop_requested),
            Arc::clone(&runtime.peer_threads),
            Arc::clone(&runtime.outbound_targets),
            Arc::clone(&runtime.handshake_slots),
            runtime
                .validation_dispatcher
                .as_ref()
                .expect("validation dispatcher initialized")
                .clone(),
            Arc::clone(&runtime.node_resource_budget),
        );
        runtime
            .maintenance_threads
            .lock()
            .expect("maintenance thread list poisoned")
            .push(discovery_thread);
        Ok(runtime)
    }

    pub fn bind_service(
        network: Network,
        service: NodeService,
        bind_addr: impl AsRef<str>,
    ) -> Result<Self, TcpP2pError> {
        Self::bind_shared(network, Arc::new(RwLock::new(service)), bind_addr)
    }

    pub fn new_in_memory(
        network: Network,
        bind_addr: impl AsRef<str>,
    ) -> Result<Self, TcpP2pError> {
        Self::bind_service(
            network,
            NodeService::new_ephemeral(NodeConfig::new(network)),
            bind_addr,
        )
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub fn connect_outbound(&self, remote_addr: impl AsRef<str>) -> Result<(), TcpP2pError> {
        connect_outbound_target(
            remote_addr.as_ref(),
            Arc::clone(&self.state),
            Arc::clone(&self.stop_requested),
            Arc::clone(&self.peer_threads),
            Arc::clone(&self.handshake_slots),
            self.validation_dispatcher
                .as_ref()
                .expect("validation dispatcher available")
                .clone(),
            Arc::clone(&self.node_resource_budget),
        )
        .map(|_| ())
    }

    pub fn maintain_outbound(&self, remote_addr: impl Into<String>) {
        let remote_addr = remote_addr.into();
        if is_self_outbound_target(self.bind_addr, &remote_addr) {
            let _ = dev::append_log(
                "p2p",
                &format!("ignoring self outbound bootstrap target peer={remote_addr}"),
            );
            return;
        }
        let Some(target_key) = track_outbound_target(&self.outbound_targets, &remote_addr) else {
            return;
        };
        let thread = spawn_outbound_maintainer(
            remote_addr,
            target_key,
            true,
            Arc::clone(&self.state),
            Arc::clone(&self.stop_requested),
            Arc::clone(&self.peer_threads),
            Arc::clone(&self.outbound_targets),
            Arc::clone(&self.handshake_slots),
            self.validation_dispatcher
                .as_ref()
                .expect("validation dispatcher available")
                .clone(),
            Arc::clone(&self.node_resource_budget),
        );
        self.maintenance_threads
            .lock()
            .expect("maintenance thread list poisoned")
            .push(thread);
    }

    pub fn snapshot(&self) -> TcpP2pSnapshot {
        let state = read_runtime_state(&self.state);
        TcpP2pSnapshot {
            network: self.network,
            bind_addr: self.bind_addr,
            height: state.height(),
            tip_hash: state.tip_hash(),
            peer_count: state.p2p_peer_count(),
            sync_best_height: state.p2p_sync_best_height(),
            headers_synced: state.p2p_headers_synced(),
        }
    }

    #[cfg(test)]
    pub fn mine_local_block(&self) -> Result<[u8; 48], NodeError> {
        let mut state = write_runtime_state(&self.state);
        state.p2p_mine_local_block()
    }

    #[cfg(test)]
    fn active_inbound_threads(&self) -> usize {
        self.active_inbound_threads.load(Ordering::Acquire)
    }
}

impl Drop for TcpP2pRuntime {
    fn drop(&mut self) {
        self.stop_requested.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.bind_addr);
        if let Some(listener) = self.listener_thread.take() {
            let _ = listener.join();
        }
        let mut maintenance_threads = self
            .maintenance_threads
            .lock()
            .expect("maintenance thread list poisoned");
        while let Some(thread) = maintenance_threads.pop() {
            let _ = thread.join();
        }
        drop(maintenance_threads);
        let mut peer_threads = self.peer_threads.lock().expect("peer thread list poisoned");
        while let Some(thread) = peer_threads.pop() {
            let _ = thread.join();
        }
        drop(peer_threads);
        self.validation_dispatcher.take();
        for validation_thread in self.validation_threads.drain(..) {
            let _ = validation_thread.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_outbound_session(
    peer_id: String,
    remote_addr: SocketAddr,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> Result<Arc<AtomicUsize>, TcpP2pError> {
    let network = {
        let state = read_runtime_state(&state);
        state.network()
    };
    let connect_timeout =
        Duration::from_millis(network_params(network).limits.handshake_timeout_ms.max(1));
    let handshake_slot = try_acquire_counter_slot(
        &handshake_slots,
        network_params(network).limits.max_concurrent_handshakes,
    )
    .ok_or_else(handshake_capacity_error)?;
    let stream = TcpStream::connect_timeout(&remote_addr, connect_timeout)?;
    let attempt_status = Arc::new(AtomicUsize::new(OUTBOUND_ATTEMPT_PENDING));
    let thread = spawn_peer_thread(
        ConnectionRole::Outbound,
        stream,
        PeerThreadRegistration {
            peer_id,
            outbound_attempt_status: Some(Arc::clone(&attempt_status)),
        },
        state,
        stop_requested,
        None,
        Some(handshake_slot),
        validation_dispatcher,
        node_resource_budget,
    );
    peer_threads
        .lock()
        .expect("peer thread list poisoned")
        .push(thread);
    Ok(attempt_status)
}

#[allow(clippy::too_many_arguments)]
fn spawn_feeler_session(
    peer_id: String,
    remote_addr: SocketAddr,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> Result<(), TcpP2pError> {
    let network = {
        let state = read_runtime_state(&state);
        state.network()
    };
    let connect_timeout =
        Duration::from_millis(network_params(network).limits.handshake_timeout_ms.max(1));
    let handshake_slot = try_acquire_counter_slot(
        &handshake_slots,
        network_params(network).limits.max_concurrent_handshakes,
    )
    .ok_or_else(handshake_capacity_error)?;
    let stream = TcpStream::connect_timeout(&remote_addr, connect_timeout)?;
    let thread = spawn_peer_thread(
        ConnectionRole::Feeler,
        stream,
        PeerThreadRegistration {
            peer_id,
            outbound_attempt_status: None,
        },
        state,
        stop_requested,
        None,
        Some(handshake_slot),
        validation_dispatcher,
        node_resource_budget,
    );
    peer_threads
        .lock()
        .expect("peer thread list poisoned")
        .push(thread);
    Ok(())
}

/// FABLE-086: a maintainer for an address learned from gossip gives up
/// after this many failed attempts in a row. Configured peers never give up.
const DISCOVERED_MAINTAINER_MAX_FAILURES: u32 = 8;

fn discovered_maintainer_should_exit(sticky: bool, consecutive_failures: u32) -> bool {
    !sticky && consecutive_failures >= DISCOVERED_MAINTAINER_MAX_FAILURES
}

/// FABLE-086: most maintainer threads that may exist at once. Each address
/// selected from the gossip-fed address book used to get a thread that
/// never ended.
fn outbound_maintainer_limit(limits: atho_p2p::config::P2pLimits) -> usize {
    limits.max_outbound_peers.saturating_mul(8).max(16)
}

#[allow(clippy::too_many_arguments)]
fn spawn_outbound_maintainer(
    remote_addr: String,
    target_key: String,
    sticky: bool,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    outbound_targets: Arc<Mutex<BTreeSet<String>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let _target_guard = OutboundTargetGuard::new(Arc::clone(&outbound_targets), target_key);
        let network = {
            let state = read_runtime_state(&state);
            state.network()
        };
        let mut last_failure = None::<String>;
        while !stop_requested.load(Ordering::Acquire) {
            let ban_wait = {
                let state = read_runtime_state(&state);
                state.p2p_peer_ban_remaining_secs(&remote_addr)
            };
            if let Some(remaining_secs) = ban_wait {
                // Do not perform TCP and encrypted-transport handshakes for a peer
                // that the connection manager will reject. Wake exactly when the
                // temporary ban expires (or promptly when shutdown is requested).
                sleep_with_stop(&stop_requested, Duration::from_secs(remaining_secs.max(1)));
                continue;
            }
            let mut health = load_peer_health_snapshot(&state, network, &remote_addr);
            let now_unix = unix_timestamp();
            let connected_peer_count = {
                let state = read_runtime_state(&state);
                state.p2p_peer_count()
            };
            if let Some(remaining) =
                outbound_backoff_wait(connected_peer_count, health.backoff_until_unix, now_unix)
            {
                sleep_with_stop(&stop_requested, Duration::from_secs(remaining));
                continue;
            }

            // Keep configured outbound peers sticky. This closes the common startup-order race
            // where one node launches before another and would otherwise never retry.
            let already_connected = {
                let state = read_runtime_state(&state);
                state.p2p_has_peer(&remote_addr)
            };
            if already_connected {
                last_failure = None;
                sleep_with_stop(&stop_requested, OUTBOUND_RETRY_INTERVAL);
                continue;
            }
            let outbound_full = {
                let state = read_runtime_state(&state);
                state.p2p_outbound_peer_count() >= network_params(network).limits.max_outbound_peers
            };
            if outbound_full {
                sleep_with_stop(&stop_requested, OUTBOUND_RETRY_INTERVAL);
                continue;
            }

            match connect_outbound_target(
                &remote_addr,
                Arc::clone(&state),
                Arc::clone(&stop_requested),
                Arc::clone(&peer_threads),
                Arc::clone(&handshake_slots),
                validation_dispatcher.clone(),
                Arc::clone(&node_resource_budget),
            ) {
                Ok(attempt_status) => {
                    while !stop_requested.load(Ordering::Acquire)
                        && attempt_status.load(Ordering::Acquire) == OUTBOUND_ATTEMPT_PENDING
                    {
                        sleep_with_stop(&stop_requested, OUTBOUND_ATTEMPT_POLL_INTERVAL);
                    }
                    if attempt_status.load(Ordering::Acquire) == OUTBOUND_ATTEMPT_FINISHED {
                        sleep_with_stop(&stop_requested, OUTBOUND_RETRY_INTERVAL);
                    }
                }
                Err(err) if is_handshake_capacity_error(&err) => {
                    // This node ran out of handshake slots. The peer was
                    // never contacted, so its record is left alone.
                    sleep_with_stop(&stop_requested, OUTBOUND_RETRY_INTERVAL);
                }
                Err(err) => {
                    let failure = err.to_string();
                    // A failed dial can consume the complete connect timeout.
                    // Start availability backoff when it finishes, not before
                    // dialing, otherwise slow failures persist expired delays.
                    let now_unix = unix_timestamp();
                    health.consecutive_failures = health.consecutive_failures.saturating_add(1);
                    if discovered_maintainer_should_exit(sticky, health.consecutive_failures) {
                        health.last_failure_unix = Some(now_unix);
                        persist_peer_health(&state, &health);
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "outbound maintainer giving up peer={remote_addr} error={failure} failures={}",
                                health.consecutive_failures
                            ),
                        );
                        return;
                    }
                    let connected_peer_count = {
                        let state = read_runtime_state(&state);
                        state.p2p_peer_count()
                    };
                    let retry_delay = if connected_peer_count == 0 {
                        OUTBOUND_RETRY_INTERVAL
                    } else {
                        jittered_outbound_retry_delay(
                            &remote_addr,
                            health.consecutive_failures,
                            now_unix,
                        )
                    };
                    health.backoff_until_unix =
                        now_unix.saturating_add(retry_delay.as_secs().max(1));
                    health.last_failure_unix = Some(now_unix);
                    persist_peer_health(&state, &health);
                    if last_failure.as_deref() != Some(failure.as_str()) {
                        let _ = dev::append_log(
                            "p2p",
                            &format!(
                                "outbound availability retry peer={remote_addr} error={failure} retry_in_secs={} failures={} quality_preserved={}",
                                retry_delay.as_secs().max(1),
                                health.consecutive_failures,
                                health.quality_score
                            ),
                        );
                        last_failure = Some(failure);
                    }
                    sleep_with_stop(&stop_requested, retry_delay);
                }
            }
        }
    })
}

fn connect_outbound_target(
    remote_addr: &str,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> Result<Arc<AtomicUsize>, TcpP2pError> {
    let peer_id = remote_addr.trim();
    let candidates = resolve_outbound_target(peer_id)?;
    let mut last_error = None;
    for socket_addr in candidates {
        match spawn_outbound_session(
            peer_id.to_string(),
            socket_addr,
            Arc::clone(&state),
            Arc::clone(&stop_requested),
            Arc::clone(&peer_threads),
            Arc::clone(&handshake_slots),
            validation_dispatcher.clone(),
            Arc::clone(&node_resource_budget),
        ) {
            Ok(attempt_status) => return Ok(attempt_status),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| TcpP2pError::InvalidPeerAddress(peer_id.to_string())))
}

fn connect_feeler_target(
    remote_addr: &str,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> Result<(), TcpP2pError> {
    let peer_id = remote_addr.trim();
    let candidates = resolve_outbound_target(peer_id)?;
    let mut last_error = None;
    for socket_addr in candidates {
        match spawn_feeler_session(
            peer_id.to_string(),
            socket_addr,
            Arc::clone(&state),
            Arc::clone(&stop_requested),
            Arc::clone(&peer_threads),
            Arc::clone(&handshake_slots),
            validation_dispatcher.clone(),
            Arc::clone(&node_resource_budget),
        ) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| TcpP2pError::InvalidPeerAddress(peer_id.to_string())))
}

fn resolve_outbound_target(remote_addr: &str) -> Result<Vec<SocketAddr>, TcpP2pError> {
    let remote_addr = remote_addr.trim();
    if remote_addr.is_empty() {
        return Err(TcpP2pError::InvalidPeerAddress(String::new()));
    }
    let unique = remote_addr
        .to_socket_addrs()
        .map_err(|err| TcpP2pError::AddressResolution(format!("{remote_addr}: {err}")))?
        .collect::<BTreeSet<_>>();
    if unique.is_empty() {
        return Err(TcpP2pError::AddressResolution(remote_addr.to_string()));
    }
    Ok(unique.into_iter().collect())
}

fn seed_local_advertised_addresses(
    network: Network,
    bind_addr: SocketAddr,
    state: &Arc<RwLock<NodeService>>,
) -> Result<(), TcpP2pError> {
    let addresses = local_advertised_peer_addresses(network, bind_addr);
    if addresses.is_empty() {
        return Ok(());
    }
    let mode = std::env::var("ATHO_P2P_ADVERTISE_MODE")
        .ok()
        .and_then(|value| value.parse::<AdvertiseMode>().ok())
        .unwrap_or(AdvertiseMode::Off);
    if mode == AdvertiseMode::Auto {
        let mut state = write_runtime_state(state);
        for address in &addresses {
            state.p2p_add_auto_endpoint_candidate(
                format_remote_addr(address),
                atho_p2p::external_address::EndpointSource::PublicInterface,
            );
        }
        let _ = dev::append_log(
            "p2p",
            &format!(
                "automatic endpoint candidates held for peer verification network={} count={}",
                network.id(),
                addresses.len()
            ),
        );
        return Ok(());
    }
    let accepted = {
        let mut state = write_runtime_state(state);
        state.p2p_seed_advertised_addresses(&addresses)?
    };
    let _ = dev::append_log(
        "p2p",
        &format!(
            "local advertised address seed network={} offered={} accepted={}",
            network.id(),
            addresses.len(),
            accepted
        ),
    );
    Ok(())
}

fn local_advertised_peer_addresses(network: Network, bind_addr: SocketAddr) -> Vec<PeerAddress> {
    let mode = std::env::var("ATHO_P2P_ADVERTISE_MODE")
        .ok()
        .and_then(|value| value.parse::<AdvertiseMode>().ok())
        .unwrap_or(AdvertiseMode::Off);
    if mode == AdvertiseMode::Off {
        return Vec::new();
    }
    let configured = configured_advertise_addresses_from_env();
    let has_explicit_addresses = !configured.is_empty();
    let mut addresses = configured
        .into_iter()
        .flat_map(|address| resolve_advertised_peer_address(network, &address))
        .collect::<Vec<_>>();

    if mode == AdvertiseMode::Auto && addresses.is_empty() && !has_explicit_addresses {
        for ip in auto_discovered_public_listener_ips(bind_addr, local_listener_ips(bind_addr)) {
            addresses.push(PeerAddress {
                host: ip.to_string(),
                port: bind_addr.port(),
                services: LOCAL_NODE_SERVICES,
                last_seen_unix: unix_timestamp(),
            });
        }
    }

    let now = unix_timestamp();
    for address in &mut addresses {
        if address.services == 0 {
            address.services = LOCAL_NODE_SERVICES;
        }
        if address.last_seen_unix == 0 {
            address.last_seen_unix = now;
        }
    }
    addresses
}

fn resolve_advertised_peer_address(network: Network, value: &str) -> Vec<PeerAddress> {
    let Some(address) = parse_remote_addr(value, network.p2p_port()) else {
        return Vec::new();
    };
    if address.host.parse::<IpAddr>().is_ok() {
        return vec![address];
    }
    format_remote_addr(&address)
        .to_socket_addrs()
        .map(|resolved| {
            resolved
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|socket| PeerAddress {
                    host: socket.ip().to_string(),
                    port: socket.port(),
                    services: address.services,
                    last_seen_unix: address.last_seen_unix,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn auto_discovered_public_listener_ips(
    bind_addr: SocketAddr,
    interface_ips: BTreeSet<IpAddr>,
) -> Vec<IpAddr> {
    let mut discovered = BTreeSet::new();
    if is_public_listener_ip(bind_addr.ip()) {
        discovered.insert(bind_addr.ip());
    } else if bind_addr.ip().is_unspecified() {
        for ip in interface_ips {
            if is_public_listener_ip(ip) {
                discovered.insert(ip);
            }
        }
    }
    discovered.into_iter().collect()
}

fn is_public_listener_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_documentation()
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_discovery(
    network: Network,
    bind_addr: SocketAddr,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    peer_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    outbound_targets: Arc<Mutex<BTreeSet<String>>>,
    handshake_slots: Arc<AtomicUsize>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let limits = network_params(network).limits;
        let candidate_limit = limits.max_outbound_peers.saturating_mul(4).max(8);
        let feeler_interval = Duration::from_secs(limits.feeler_interval_secs.max(1));
        let mut last_feeler = Instant::now();
        let mut last_external_address_refresh = Instant::now();
        while !stop_requested.load(Ordering::Acquire) {
            if last_external_address_refresh.elapsed() >= Duration::from_secs(10 * 60) {
                if let Err(err) = seed_local_advertised_addresses(network, bind_addr, &state) {
                    let _ =
                        dev::append_log("p2p", &format!("external endpoint refresh failed: {err}"));
                }
                last_external_address_refresh = Instant::now();
            }
            let candidates = {
                let mut state = write_runtime_state(&state);
                state.p2p_bootstrap_peers(candidate_limit)
            };
            for remote_addr in candidates {
                if is_self_outbound_target(bind_addr, &remote_addr) {
                    continue;
                }
                let maintained = outbound_targets
                    .lock()
                    .expect("outbound target registry poisoned")
                    .len();
                if maintained >= outbound_maintainer_limit(limits) {
                    break;
                }
                let Some(target_key) = track_outbound_target(&outbound_targets, &remote_addr)
                else {
                    continue;
                };
                let thread = spawn_outbound_maintainer(
                    remote_addr,
                    target_key,
                    false,
                    Arc::clone(&state),
                    Arc::clone(&stop_requested),
                    Arc::clone(&peer_threads),
                    Arc::clone(&outbound_targets),
                    Arc::clone(&handshake_slots),
                    validation_dispatcher.clone(),
                    Arc::clone(&node_resource_budget),
                );
                peer_threads
                    .lock()
                    .expect("peer thread list poisoned")
                    .push(thread);
            }
            if last_feeler.elapsed() >= feeler_interval {
                let feeler = {
                    let mut state = write_runtime_state(&state);
                    (state.p2p_outbound_peer_count() >= limits.max_outbound_peers)
                        .then(|| state.p2p_feeler_peer())
                        .flatten()
                };
                if let Some(remote_addr) = feeler {
                    let target_key = outbound_target_dedup_key(&remote_addr);
                    let already_maintained = outbound_targets
                        .lock()
                        .expect("outbound target registry poisoned")
                        .contains(&target_key);
                    if !already_maintained && !is_self_outbound_target(bind_addr, &remote_addr) {
                        if let Err(err) = connect_feeler_target(
                            &remote_addr,
                            Arc::clone(&state),
                            Arc::clone(&stop_requested),
                            Arc::clone(&peer_threads),
                            Arc::clone(&handshake_slots),
                            validation_dispatcher.clone(),
                            Arc::clone(&node_resource_budget),
                        ) {
                            let _ = dev::append_log(
                                "p2p",
                                &format!("feeler connection failed peer={remote_addr} error={err}"),
                            );
                        }
                    }
                }
                last_feeler = Instant::now();
            }
            sleep_with_stop(&stop_requested, PEER_DISCOVERY_INTERVAL);
        }
    })
}

pub(crate) fn outbound_target_dedup_key(remote_addr: &str) -> String {
    match resolve_outbound_target(remote_addr) {
        Ok(resolved) => format!("resolved:{}", resolved[0]),
        Err(_) => remote_addr.trim().to_ascii_lowercase(),
    }
}

fn is_self_outbound_target(bind_addr: SocketAddr, remote_addr: &str) -> bool {
    let Ok(candidates) = resolve_outbound_target(remote_addr) else {
        return false;
    };
    let configured_local_addresses = configured_advertise_addresses_from_env()
        .into_iter()
        .filter_map(|address| resolve_outbound_target(&address).ok())
        .flatten()
        .collect::<BTreeSet<_>>();
    if candidates
        .iter()
        .any(|candidate| configured_local_addresses.contains(candidate))
    {
        return true;
    }
    let local_ips = local_listener_ips(bind_addr);
    if local_ips.is_empty() {
        return false;
    }
    candidates.into_iter().any(|candidate| {
        candidate.port() == bind_addr.port() && local_ips.contains(&candidate.ip())
    })
}

fn local_listener_ips(bind_addr: SocketAddr) -> BTreeSet<IpAddr> {
    if !bind_addr.ip().is_unspecified() {
        return BTreeSet::from([bind_addr.ip()]);
    }

    get_if_addrs()
        .map(|interfaces| interfaces.into_iter().map(|iface| iface.ip()).collect())
        .unwrap_or_default()
}

fn track_outbound_target(
    outbound_targets: &Arc<Mutex<BTreeSet<String>>>,
    remote_addr: &str,
) -> Option<String> {
    let target_key = outbound_target_dedup_key(remote_addr);
    let inserted = outbound_targets
        .lock()
        .expect("outbound target registry poisoned")
        .insert(target_key.clone());
    inserted.then_some(target_key)
}

struct OutboundTargetGuard {
    outbound_targets: Arc<Mutex<BTreeSet<String>>>,
    target_key: String,
}

impl OutboundTargetGuard {
    fn new(outbound_targets: Arc<Mutex<BTreeSet<String>>>, target_key: String) -> Self {
        Self {
            outbound_targets,
            target_key,
        }
    }
}

impl Drop for OutboundTargetGuard {
    fn drop(&mut self) {
        let mut targets = self
            .outbound_targets
            .lock()
            .expect("outbound target registry poisoned");
        let _ = targets.remove(&self.target_key);
    }
}

#[derive(Debug, Clone, Copy)]
enum ConnectionRole {
    Inbound,
    Outbound,
    Feeler,
}

struct PeerThreadRegistration {
    peer_id: String,
    outbound_attempt_status: Option<Arc<AtomicUsize>>,
}

#[allow(clippy::large_enum_variant)]
enum PeerTransport {
    Plain(TcpStream),
    Encrypted {
        stream: TcpStream,
        transport: EncryptedTransport,
        compression_enabled: bool,
    },
}

const COMPRESSED_RECORD_MAGIC: [u8; 4] = *b"AZC1";
const COMPRESSED_RECORD_HEADER_BYTES: usize = 9;
const MIN_COMPRESSION_INPUT_BYTES: usize = 1_024;
const MAX_COMPRESSION_RATIO: usize = 128;

impl PeerTransport {
    fn negotiate(
        role: ConnectionRole,
        mut stream: TcpStream,
        network: Network,
    ) -> Result<Self, TcpP2pError> {
        if !encrypted_transport_required(network) {
            return Ok(Self::Plain(stream));
        }
        let max_plaintext_bytes = FRAME_HEADER_BYTES
            .saturating_add(network_params(network).limits.max_message_size as usize)
            .saturating_add(COMPRESSED_RECORD_HEADER_BYTES);
        let handshake_timeout =
            Duration::from_millis(network_params(network).limits.handshake_timeout_ms.max(1));
        // The remote full node may be busy validating or serving a sync batch.
        // Give outbound handshakes time to finish without lengthening the
        // pre-auth read deadline for arbitrary inbound connections.
        let handshake_timeout = if matches!(role, ConnectionRole::Outbound | ConnectionRole::Feeler)
        {
            handshake_timeout.max(OUTBOUND_ENCRYPTED_HANDSHAKE_TIMEOUT_FLOOR)
        } else {
            handshake_timeout
        };
        let transport = match role {
            ConnectionRole::Inbound => {
                let mut client_hello = [0u8; CLIENT_HELLO_BYTES];
                read_exact_with_timeouts(
                    &mut stream,
                    &mut client_hello,
                    false,
                    handshake_timeout,
                    handshake_timeout,
                )?;
                let (transport, server_hello) = EncryptedTransport::accept_client_handshake(
                    network,
                    &client_hello,
                    max_plaintext_bytes,
                )?;
                stream.write_all(&server_hello)?;
                stream.flush()?;
                transport
            }
            ConnectionRole::Outbound | ConnectionRole::Feeler => {
                let (state, client_hello) = EncryptedTransport::start_client_handshake()?;
                stream.write_all(&client_hello)?;
                stream.flush()?;
                let mut server_hello = [0u8; SERVER_HELLO_BYTES];
                read_exact_with_timeouts(
                    &mut stream,
                    &mut server_hello,
                    false,
                    handshake_timeout,
                    handshake_timeout,
                )?;
                EncryptedTransport::finish_client_handshake(
                    network,
                    state,
                    &server_hello,
                    max_plaintext_bytes,
                )?
            }
        };
        Ok(Self::Encrypted {
            stream,
            transport,
            compression_enabled: false,
        })
    }

    fn stream_mut(&mut self) -> &mut TcpStream {
        match self {
            Self::Plain(stream) | Self::Encrypted { stream, .. } => stream,
        }
    }

    fn transcript_hash(&self) -> Option<[u8; 32]> {
        match self {
            Self::Plain(_) => None,
            Self::Encrypted { transport, .. } => Some(transport.transcript_hash()),
        }
    }

    fn set_compression_enabled(&mut self, enabled: bool) {
        if let Self::Encrypted {
            compression_enabled,
            ..
        } = self
        {
            *compression_enabled = enabled;
        }
    }

    fn compression_enabled(&self) -> bool {
        matches!(
            self,
            Self::Encrypted {
                compression_enabled: true,
                ..
            }
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_thread(
    role: ConnectionRole,
    stream: TcpStream,
    registration: PeerThreadRegistration,
    state: Arc<RwLock<NodeService>>,
    stop_requested: Arc<AtomicBool>,
    inbound_slot: Option<InboundThreadGuard>,
    handshake_slot: Option<CounterGuard>,
    validation_dispatcher: ValidationDispatcher,
    node_resource_budget: SharedNodeResourceBudget,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let PeerThreadRegistration {
            peer_id,
            outbound_attempt_status,
        } = registration;
        let mut inbound_slot = inbound_slot;
        let mut handshake_slot = handshake_slot;
        let _outbound_attempt = outbound_attempt_status
            .as_ref()
            .map(|status| OutboundAttemptGuard::new(Arc::clone(status)));
        let peer_network = {
            let state = read_runtime_state(&state);
            state.network()
        };
        let limits = network_params(peer_network).limits;
        let mut resource_budget = PeerResourceBudget::new(limits);
        let mut outbound_queue = PrioritizedOutboundQueue::new(limits);
        let mut performance = PeerSessionPerformance::default();
        let mut owns_peer_session = false;
        let mut pre_ready_peer_fault = false;
        let disconnect_reason = (|| -> String {
            if let Err(err) = configure_stream(&stream, peer_network) {
                return format!("stream configure error: {err}");
            }
            let observed_remote_ip = stream.peer_addr().ok().map(|address| address.ip());
            let mut transport = match PeerTransport::negotiate(role, stream, peer_network) {
                Ok(transport) => transport,
                Err(err) => {
                    if matches!(role, ConnectionRole::Outbound | ConnectionRole::Feeler)
                        && tcp_error_is_peer_fault(&err)
                    {
                        pre_ready_peer_fault = true;
                        let mut state = write_runtime_state(&state);
                        state.p2p_penalize_peer_failure(
                            &peer_id,
                            &format!("encrypted transport handshake failed: {err}"),
                        );
                    }
                    return format!(
                        "encrypted transport handshake failed peer={peer_id} error={err}"
                    );
                }
            };

            if matches!(role, ConnectionRole::Inbound) {
                let mut state = write_runtime_state(&state);
                if let Err(err) = state.p2p_accept_inbound(peer_id.clone()) {
                    return format!("accept inbound rejected peer={peer_id} error={err}");
                }
                owns_peer_session = true;
            }

            if let Err(err) =
                negotiate_peer_identity(role, &mut transport, &peer_id, &state, peer_network)
            {
                if matches!(role, ConnectionRole::Outbound | ConnectionRole::Feeler)
                    && tcp_error_is_peer_fault(&err)
                {
                    pre_ready_peer_fault = true;
                    let mut state = write_runtime_state(&state);
                    state.p2p_penalize_peer_failure(
                        &peer_id,
                        &format!("peer identity authentication failed: {err}"),
                    );
                }
                return format!("peer identity authentication failed peer={peer_id} error={err}");
            }
            drop(handshake_slot.take());

            if matches!(role, ConnectionRole::Outbound | ConnectionRole::Feeler) {
                let events = {
                    let mut state = write_runtime_state(&state);
                    let opened = match role {
                        ConnectionRole::Feeler => state.p2p_open_feeler_outbound(peer_id.clone()),
                        _ => state.p2p_open_outbound(peer_id.clone()),
                    };
                    match opened {
                        Ok(events) => {
                            owns_peer_session = true;
                            if let Some(status) = &outbound_attempt_status {
                                status.store(OUTBOUND_ATTEMPT_REGISTERED, Ordering::Release);
                            }
                            events
                        }
                        Err(err) => {
                            return format!("open outbound failed peer={peer_id} error={err}");
                        }
                    }
                };
                let bytes_sent = match flush_send_events(
                    &mut transport,
                    &peer_id,
                    events,
                    &mut outbound_queue,
                    &mut performance,
                    &mut resource_budget,
                    &node_resource_budget,
                    limits,
                ) {
                    Ok(bytes_sent) => bytes_sent,
                    Err(err) => {
                        return format!(
                            "outbound handshake send failed peer={peer_id} error={err}"
                        );
                    }
                };
                if bytes_sent > 0 {
                    let mut state = write_runtime_state(&state);
                    state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                }
            }

            let mut last_announced_tip = {
                let state = read_runtime_state(&state);
                state.tip_hash()
            };
            let mut mempool_relay_cursor = None;
            let mut pending_mempool_announcement_deadline = None;
            let mempool_relay_jitter = tx_relay_jitter(peer_network);
            let mut last_activity = SystemTime::now();
            let mut last_inbound_activity = last_activity;
            let handshake_timeout =
                Duration::from_millis(network_params(peer_network).limits.handshake_timeout_ms);
            let handshake_started = SystemTime::now();
            let mut handshake_ready = false;
            let mut remote_supports_compression = false;
            let mut remote_supports_endpoint_migration = false;
            let mut last_endpoint_observation_sent: Option<Instant> = None;
            let mut last_endpoint_challenge_requested: Option<Instant> = None;
            let mut pending_endpoint_challenges = BTreeSet::new();
            let mut endpoint_challenges_served = 0u8;
            let mut relayed_endpoint_announcements = BTreeMap::new();
            let mut last_sync_maintenance = SystemTime::now();

            loop {
                if stop_requested.load(Ordering::Acquire) {
                    return String::from("runtime stopping");
                }
                if handshake_ready
                    && last_sync_maintenance.elapsed().unwrap_or_default()
                        >= sync_maintenance_interval(peer_network)
                {
                    let events = {
                        let mut state = write_runtime_state(&state);
                        match state.p2p_maintain_peer_sync(&peer_id) {
                            Ok(events) => events,
                            Err(err) => {
                                return format!(
                                    "sync maintenance failed peer={peer_id} error={err}"
                                );
                            }
                        }
                    };
                    if let Some(reason) = disconnect_event_for_peer(&events, &peer_id) {
                        return format!(
                            "sync maintenance disconnect peer={peer_id} reason={reason}"
                        );
                    }
                    let bytes_sent = match flush_send_events(
                        &mut transport,
                        &peer_id,
                        events,
                        &mut outbound_queue,
                        &mut performance,
                        &mut resource_budget,
                        &node_resource_budget,
                        limits,
                    ) {
                        Ok(bytes_sent) => bytes_sent,
                        Err(err) => {
                            return format!(
                                "sync maintenance send failed peer={peer_id} error={err}"
                            );
                        }
                    };
                    if bytes_sent > 0 {
                        let mut state = write_runtime_state(&state);
                        state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                        last_activity = SystemTime::now();
                    }
                    last_sync_maintenance = SystemTime::now();
                }
                if handshake_ready {
                    let bytes_sent = match flush_pending_peer_announcements(
                        &state,
                        &mut transport,
                        &peer_id,
                        &mut last_announced_tip,
                        &mut mempool_relay_cursor,
                        &mut pending_mempool_announcement_deadline,
                        mempool_relay_jitter,
                        &mut outbound_queue,
                        &mut performance,
                        &mut resource_budget,
                        &node_resource_budget,
                        limits,
                    ) {
                        Ok(bytes_sent) => bytes_sent,
                        Err(err) => {
                            return format!(
                                "pending relay announcement failed peer={peer_id} error={err}"
                            );
                        }
                    };
                    if bytes_sent > 0 {
                        let mut state = write_runtime_state(&state);
                        state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                        last_activity = SystemTime::now();
                    }
                }
                if handshake_ready
                    && remote_supports_endpoint_migration
                    && !matches!(role, ConnectionRole::Feeler)
                    && last_endpoint_observation_sent.is_none_or(|last| {
                        last.elapsed() >= Duration::from_secs(ENDPOINT_REVERIFY_INTERVAL_SECS)
                    })
                {
                    if let Some(ip) = observed_remote_ip {
                        let observation = NetworkMessage::new(
                            peer_network,
                            MessagePayload::EndpointObservation(EndpointObservationMessage {
                                observed_ip: ip.to_string(),
                            }),
                        );
                        match write_message(&mut transport, &observation) {
                            Ok(sent) => {
                                write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                                last_endpoint_observation_sent = Some(Instant::now());
                            }
                            Err(err) => return format!("endpoint observation send failed: {err}"),
                        }
                    }
                }
                if handshake_ready
                    && remote_supports_endpoint_migration
                    && !matches!(role, ConnectionRole::Feeler)
                    && last_endpoint_challenge_requested.is_none_or(|last| {
                        last.elapsed() >= Duration::from_secs(ENDPOINT_REVERIFY_INTERVAL_SECS)
                    })
                {
                    let endpoint = read_runtime_state(&state).p2p_endpoint_challenge_target();
                    if let Some(endpoint) = endpoint {
                        let nonce = unix_timestamp()
                            ^ u64::try_from(endpoint.len()).unwrap_or_default()
                            ^ u64::try_from(peer_id.len()).unwrap_or_default();
                        pending_endpoint_challenges.insert((endpoint.clone(), nonce));
                        let request = NetworkMessage::new(
                            peer_network,
                            MessagePayload::EndpointChallenge(EndpointChallengeMessage {
                                endpoint,
                                nonce,
                            }),
                        );
                        match write_message(&mut transport, &request) {
                            Ok(sent) => {
                                write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                                last_endpoint_challenge_requested = Some(Instant::now());
                            }
                            Err(err) => {
                                return format!("endpoint challenge send failed: {err}");
                            }
                        }
                    }
                }
                if handshake_ready && remote_supports_endpoint_migration {
                    let announcements = read_runtime_state(&state).p2p_endpoint_announcements();
                    let pending_announcements = announcements
                        .into_iter()
                        .filter(|announcement| {
                            relayed_endpoint_announcements
                                .get(&announcement.node_id)
                                .is_none_or(|sequence| *sequence < announcement.sequence_number)
                        })
                        .take(8)
                        .collect::<Vec<_>>();
                    for announcement in pending_announcements {
                        let node_id = announcement.node_id;
                        let sequence = announcement.sequence_number;
                        let message = NetworkMessage::new(
                            peer_network,
                            MessagePayload::EndpointAnnouncement(announcement),
                        );
                        match write_message(&mut transport, &message) {
                            Ok(sent) => {
                                write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                                relayed_endpoint_announcements.insert(node_id, sequence);
                            }
                            Err(err) => {
                                return format!("endpoint announcement relay failed: {err}")
                            }
                        }
                    }
                }
                let (message, bytes_received) = match read_message(&mut transport, peer_network) {
                    Ok(Some((message, bytes_received))) => {
                        if let Err(limit) = resource_budget.check(limits, &message, bytes_received)
                        {
                            if bytes_received > 0 {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                            }
                            performance.resource_limit_hits =
                                performance.resource_limit_hits.saturating_add(1);
                            return format!(
                                "peer resource limit exceeded peer={peer_id} limit={}",
                                limit.as_str()
                            );
                        }
                        let global_bytes =
                            validation_message_memory_bytes(&message, bytes_received)
                                .max(bytes_received);
                        if let Err(limit) = admit_inbound_under_node_budget(
                            &node_resource_budget,
                            limits,
                            &message,
                            global_bytes,
                            resource_budget.usage(),
                        ) {
                            performance.resource_limit_hits =
                                performance.resource_limit_hits.saturating_add(1);
                            return format!(
                                "node-wide resource limit exceeded peer={peer_id} limit={}",
                                limit.as_str()
                            );
                        }
                        if bytes_received > 0 {
                            last_activity = SystemTime::now();
                            last_inbound_activity = last_activity;
                        }
                        log_peer_message("rx", &peer_id, &message, bytes_received);
                        (message, bytes_received)
                    }
                    Ok(None) => {
                        if !handshake_ready {
                            if handshake_started.elapsed().unwrap_or_default() >= handshake_timeout
                            {
                                return format!("handshake timeout peer={peer_id}");
                            }
                            continue;
                        }
                        if handshake_ready
                            && peer_inbound_stalled(
                                last_inbound_activity,
                                SystemTime::now(),
                                PEER_INBOUND_STALL_TIMEOUT,
                            )
                        {
                            let idle = last_inbound_activity
                                .elapsed()
                                .unwrap_or_default()
                                .as_secs();
                            return format!("peer inbound stalled peer={peer_id} idle_secs={idle}");
                        }
                        if handshake_ready
                            && last_activity.elapsed().unwrap_or_default() >= KEEPALIVE_INTERVAL
                        {
                            let keepalive = NetworkMessage::new(
                                peer_network,
                                MessagePayload::Ping {
                                    nonce: unix_timestamp(),
                                },
                            );
                            let bytes_sent = match flush_outbound_messages(
                                &mut transport,
                                &peer_id,
                                [keepalive],
                                &mut outbound_queue,
                                &mut performance,
                                &mut resource_budget,
                                &node_resource_budget,
                                limits,
                            ) {
                                Ok(bytes_sent) => bytes_sent,
                                Err(err) => {
                                    return format!(
                                        "keepalive ping failed peer={peer_id} error={err}"
                                    );
                                }
                            };
                            if bytes_sent > 0 {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                                last_activity = SystemTime::now();
                                if std::env::var_os("ATHO_P2P_TRACE_MESSAGES").is_some() {
                                    let _ = dev::append_log(
                                        "p2p",
                                        &format!("keepalive ping sent peer={peer_id}"),
                                    );
                                }
                            }
                        }
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(err) => {
                        return format!("peer read failed peer={peer_id} error={err}");
                    }
                };
                if let MessagePayload::Version(version) = &message.payload {
                    remote_supports_compression = version.services & NODE_ZSTD_COMPRESSION != 0;
                    remote_supports_endpoint_migration =
                        version.services & NODE_ENDPOINT_MIGRATION != 0;
                }
                if handshake_ready {
                    match &message.payload {
                        MessagePayload::Ping { nonce } => {
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                            }
                            let pong = NetworkMessage::new(
                                peer_network,
                                MessagePayload::Pong { nonce: *nonce },
                            );
                            let bytes_sent = match flush_outbound_messages(
                                &mut transport,
                                &peer_id,
                                [pong],
                                &mut outbound_queue,
                                &mut performance,
                                &mut resource_budget,
                                &node_resource_budget,
                                limits,
                            ) {
                                Ok(bytes_sent) => bytes_sent,
                                Err(err) => {
                                    return format!(
                                        "keepalive pong failed peer={peer_id} error={err}"
                                    );
                                }
                            };
                            if bytes_sent > 0 {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                                last_activity = SystemTime::now();
                            }
                            continue;
                        }
                        MessagePayload::Pong { .. } => {
                            let mut state = write_runtime_state(&state);
                            state.p2p_note_bytes_received(&peer_id, bytes_received);
                            continue;
                        }
                        MessagePayload::EndpointObservation(observation) => {
                            let observed_ip = observation.observed_ip.parse::<IpAddr>().ok();
                            let challenge = observed_remote_ip.zip(observed_ip).and_then(
                                |(observer_ip, observed_ip)| {
                                    write_runtime_state(&state).p2p_observe_external_ip(
                                        &peer_id,
                                        observer_ip,
                                        observed_ip,
                                    )
                                },
                            );
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                            }
                            if let Some(endpoint) = challenge {
                                let nonce = unix_timestamp()
                                    ^ u64::try_from(endpoint.len()).unwrap_or_default();
                                pending_endpoint_challenges.insert((endpoint.clone(), nonce));
                                last_endpoint_challenge_requested = Some(Instant::now());
                                let request = NetworkMessage::new(
                                    peer_network,
                                    MessagePayload::EndpointChallenge(EndpointChallengeMessage {
                                        endpoint,
                                        nonce,
                                    }),
                                );
                                let sent = match write_message(&mut transport, &request) {
                                    Ok(sent) => sent,
                                    Err(err) => {
                                        return format!("endpoint challenge send failed: {err}")
                                    }
                                };
                                write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                            }
                            continue;
                        }
                        MessagePayload::EndpointChallenge(challenge) => {
                            let reachable = challenge
                                .endpoint
                                .parse::<SocketAddr>()
                                .ok()
                                .filter(|address| {
                                    address.port() != 0
                                        && is_public_ip(address.ip())
                                        && observed_remote_ip == Some(address.ip())
                                        && endpoint_challenges_served < 4
                                })
                                .is_some_and(|address| {
                                    TcpStream::connect_timeout(&address, Duration::from_secs(3))
                                        .is_ok()
                                });
                            endpoint_challenges_served =
                                endpoint_challenges_served.saturating_add(1);
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                            }
                            let response = NetworkMessage::new(
                                peer_network,
                                MessagePayload::EndpointChallengeResult(
                                    EndpointChallengeResultMessage {
                                        endpoint: challenge.endpoint.clone(),
                                        nonce: challenge.nonce,
                                        reachable,
                                    },
                                ),
                            );
                            let sent = match write_message(&mut transport, &response) {
                                Ok(sent) => sent,
                                Err(err) => {
                                    return format!("endpoint challenge response failed: {err}")
                                }
                            };
                            write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                            continue;
                        }
                        MessagePayload::EndpointChallengeResult(result) => {
                            let expected = pending_endpoint_challenges
                                .remove(&(result.endpoint.clone(), result.nonce));
                            let announcement = if expected && result.reachable {
                                observed_remote_ip.and_then(|verifier_ip| {
                                    write_runtime_state(&state)
                                        .p2p_confirm_external_endpoint(
                                            &peer_id,
                                            verifier_ip,
                                            &result.endpoint,
                                        )
                                        .ok()
                                        .flatten()
                                })
                            } else {
                                None
                            };
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                            }
                            if let Some(announcement) = announcement {
                                let node_id = announcement.node_id;
                                let sequence = announcement.sequence_number;
                                let message = NetworkMessage::new(
                                    peer_network,
                                    MessagePayload::EndpointAnnouncement(announcement),
                                );
                                let sent = match write_message(&mut transport, &message) {
                                    Ok(sent) => sent,
                                    Err(err) => {
                                        return format!("endpoint announcement send failed: {err}")
                                    }
                                };
                                write_runtime_state(&state).p2p_note_bytes_sent(&peer_id, sent);
                                relayed_endpoint_announcements.insert(node_id, sequence);
                            }
                            continue;
                        }
                        MessagePayload::EndpointAnnouncement(announcement) => {
                            relayed_endpoint_announcements
                                .insert(announcement.node_id, announcement.sequence_number);
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_bytes_received(&peer_id, bytes_received);
                                state.p2p_accept_endpoint_announcement(announcement.clone());
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                let useful = useful_message_units(&message.payload);
                let validation_started = Instant::now();
                let (events, notices) =
                    match validation_dispatcher.dispatch(&peer_id, message, bytes_received) {
                        Ok(Ok(result)) => {
                            if result
                                .1
                                .iter()
                                .any(|notice| matches!(notice, SyncNotice::Disconnected { .. }))
                            {
                                performance.invalid_responses =
                                    performance.invalid_responses.saturating_add(1);
                            } else {
                                performance.useful_blocks =
                                    performance.useful_blocks.saturating_add(useful.0);
                                performance.useful_headers =
                                    performance.useful_headers.saturating_add(useful.1);
                                performance.useful_transactions =
                                    performance.useful_transactions.saturating_add(useful.2);
                            }
                            result
                        }
                        Ok(Err(err)) => {
                            if matches!(
                                &err,
                                NodeError::Validation(_)
                                    | NodeError::P2pConnection(_)
                                    | NodeError::P2pProtocol(_)
                            ) {
                                performance.invalid_responses =
                                    performance.invalid_responses.saturating_add(1);
                                return format!("peer receive failed peer={peer_id} error={err}");
                            }
                            return format!("local validation failed peer={peer_id} error={err}");
                        }
                        Err(err) => {
                            return format!(
                                "local validation dispatch failed peer={peer_id} error={}",
                                err.as_str()
                            );
                        }
                    };
                performance.validation_latency_ms_total =
                    performance.validation_latency_ms_total.saturating_add(
                        u64::try_from(validation_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                performance.validation_samples = performance.validation_samples.saturating_add(1);
                let mut feeler_ready = false;
                for notice in notices {
                    match notice {
                        SyncNotice::Ready { best_height, .. } => {
                            handshake_ready = true;
                            transport.set_compression_enabled(remote_supports_compression);
                            let handshake_latency_ms = u64::try_from(
                                handshake_started.elapsed().unwrap_or_default().as_millis(),
                            )
                            .unwrap_or(u64::MAX);
                            {
                                let mut state = write_runtime_state(&state);
                                state.p2p_note_peer_ready(
                                    &peer_id,
                                    !matches!(role, ConnectionRole::Inbound),
                                    handshake_latency_ms,
                                );
                            }
                            feeler_ready = matches!(role, ConnectionRole::Feeler);
                            let _ = dev::append_log(
                                "p2p",
                                &format!("peer ready peer={peer_id} best_height={best_height}"),
                            );
                        }
                        SyncNotice::Disconnected { reason, .. } => {
                            return format!("protocol disconnect peer={peer_id} reason={reason}");
                        }
                    }
                }
                let bytes_sent = match flush_send_events(
                    &mut transport,
                    &peer_id,
                    events,
                    &mut outbound_queue,
                    &mut performance,
                    &mut resource_budget,
                    &node_resource_budget,
                    limits,
                ) {
                    Ok(bytes_sent) => bytes_sent,
                    Err(err) => {
                        return format!("peer send failed peer={peer_id} error={err}");
                    }
                };
                if bytes_sent > 0 {
                    let mut state = write_runtime_state(&state);
                    state.p2p_note_bytes_sent(&peer_id, bytes_sent);
                    last_activity = SystemTime::now();
                }
                if feeler_ready {
                    return String::from("feeler complete");
                }
            }
        })();

        if matches!(role, ConnectionRole::Outbound)
            && !owns_peer_session
            && !pre_ready_peer_fault
            && disconnect_reason != "runtime stopping"
        {
            write_runtime_state(&state).p2p_note_peer_unavailable(&peer_id);
        }

        // A node-wide limit is spent by all peers together, so the peer that
        // happens to hit it is not greylisted (FABLE-071).
        if disconnect_reason.starts_with("peer resource limit exceeded")
            || disconnect_reason.contains("validation queue")
            || disconnect_reason.contains("unsafe compression ratio")
        {
            if let Some(slot) = inbound_slot.as_mut() {
                slot.greylist();
            }
        }

        if disconnect_reason != "runtime stopping"
            && should_log_disconnect_reason(&disconnect_reason)
        {
            let _ = dev::append_log("p2p", &disconnect_reason);
        }
        let disconnect_notice = if owns_peer_session {
            let mut state = write_runtime_state(&state);
            state.p2p_record_session_performance(&peer_id, performance);
            if disconnect_is_sync_availability_stall(&disconnect_reason) {
                // Do not ban a peer for slow/missing data. A short availability
                // backoff lets discovery try another source before reconnecting.
                state.p2p_note_peer_sync_stalled(&peer_id);
            }
            state.p2p_disconnect_peer(&peer_id, disconnect_reason)
        } else {
            None
        };
        if let Some(SyncNotice::Disconnected { peer, reason }) = disconnect_notice {
            if should_log_disconnect_reason(&reason) {
                let _ = dev::append_log(
                    "p2p",
                    &format!("peer disconnected peer={peer} reason={reason}"),
                );
            }
        }
    })
}

fn negotiate_peer_identity(
    role: ConnectionRole,
    transport: &mut PeerTransport,
    peer_id: &str,
    state: &Arc<RwLock<NodeService>>,
    network: Network,
) -> Result<(), TcpP2pError> {
    let Some(transcript_hash) = transport.transcript_hash() else {
        return Ok(());
    };
    let (local_role, remote_role) = match role {
        ConnectionRole::Inbound => (TransportAuthRole::Responder, TransportAuthRole::Initiator),
        ConnectionRole::Outbound | ConnectionRole::Feeler => {
            (TransportAuthRole::Initiator, TransportAuthRole::Responder)
        }
    };
    let handshake_timeout = peer_identity_auth_timeout(network);

    match role {
        ConnectionRole::Outbound | ConnectionRole::Feeler => {
            let local_auth = {
                let state = read_runtime_state(state);
                state
                    .p2p_build_peer_auth(local_role, transcript_hash)
                    .map_err(TcpP2pError::Identity)?
            };
            let sent = write_message(
                transport,
                &NetworkMessage::new(network, MessagePayload::PeerAuth(local_auth)),
            )?;
            if sent > 0 {
                let mut state = write_runtime_state(state);
                state.p2p_note_bytes_sent(peer_id, sent);
            }

            let (remote_auth, received) =
                read_peer_auth_message(transport, network, handshake_timeout)?;
            verify_peer_auth(network, remote_role, transcript_hash, &remote_auth)
                .map_err(|err| TcpP2pError::PeerIdentity(err.to_string()))?;
            {
                let mut state = write_runtime_state(state);
                if received > 0 {
                    state.p2p_note_bytes_received(peer_id, received);
                }
                if state
                    .p2p_peer_auth_is_local(&remote_auth)
                    .map_err(TcpP2pError::Identity)?
                {
                    return Err(TcpP2pError::PeerIdentity(String::from(
                        "remote peer presented the local node identity",
                    )));
                }
                state.p2p_note_verified_peer_auth(peer_id, &remote_auth, true);
            }
        }
        ConnectionRole::Inbound => {
            let (remote_auth, received) =
                read_peer_auth_message(transport, network, handshake_timeout)?;
            verify_peer_auth(network, remote_role, transcript_hash, &remote_auth)
                .map_err(|err| TcpP2pError::PeerIdentity(err.to_string()))?;
            {
                let mut state = write_runtime_state(state);
                if received > 0 {
                    state.p2p_note_bytes_received(peer_id, received);
                }
                if state
                    .p2p_peer_auth_is_local(&remote_auth)
                    .map_err(TcpP2pError::Identity)?
                {
                    return Err(TcpP2pError::PeerIdentity(String::from(
                        "remote peer presented the local node identity",
                    )));
                }
                state.p2p_note_verified_peer_auth(peer_id, &remote_auth, false);
            }

            let local_auth = {
                let state = read_runtime_state(state);
                state
                    .p2p_build_peer_auth(local_role, transcript_hash)
                    .map_err(TcpP2pError::Identity)?
            };
            let sent = write_message(
                transport,
                &NetworkMessage::new(network, MessagePayload::PeerAuth(local_auth)),
            )?;
            if sent > 0 {
                let mut state = write_runtime_state(state);
                state.p2p_note_bytes_sent(peer_id, sent);
            }
        }
    }

    Ok(())
}

fn read_peer_auth_message(
    transport: &mut PeerTransport,
    network: Network,
    timeout: Duration,
) -> Result<(atho_p2p::protocol::PeerAuthMessage, usize), TcpP2pError> {
    let started = SystemTime::now();
    loop {
        // A frame that has begun arriving must also finish inside the
        // peer-auth deadline, not inside the much longer general frame
        // timeouts.
        let remaining = timeout
            .saturating_sub(started.elapsed().unwrap_or_default())
            .max(Duration::from_millis(1));
        match read_message_within(
            transport,
            network,
            remaining,
            remaining,
            Some(MAX_PEER_AUTH_RECORD_BYTES),
        )? {
            Some((message, bytes)) => match message.payload {
                MessagePayload::PeerAuth(auth) => return Ok((auth, bytes)),
                other => {
                    return Err(TcpP2pError::PeerIdentity(format!(
                        "expected peerauth before version, received {}",
                        other.command().as_str()
                    )));
                }
            },
            None if started.elapsed().unwrap_or_default() < timeout => {
                thread::sleep(Duration::from_millis(5));
            }
            None => {
                return Err(TcpP2pError::Identity(String::from(
                    "timed out waiting for peerauth",
                )));
            }
        }
    }
}

fn peer_identity_auth_timeout(network: Network) -> Duration {
    Duration::from_millis(network_params(network).limits.handshake_timeout_ms.max(1))
        .max(PEER_IDENTITY_AUTH_TIMEOUT_FLOOR)
}

struct PendingTipAnnouncements {
    tip_hash: [u8; 48],
    messages: Vec<NetworkMessage>,
}

fn poll_tip_announcements(
    state: &Arc<RwLock<NodeService>>,
    last_announced_tip: [u8; 48],
    compact: bool,
) -> Option<PendingTipAnnouncements> {
    let state = read_runtime_state(state);
    let tip_hash = state.tip_hash();
    if tip_hash == last_announced_tip {
        return None;
    }
    if !state.p2p_block_relay_ready() {
        return None;
    }
    let messages = if compact {
        state.p2p_relay_compact_tip_messages_since(last_announced_tip)
    } else {
        state.p2p_relay_tip_inventory_messages_since(last_announced_tip)
    };
    Some(PendingTipAnnouncements { tip_hash, messages })
}

struct PendingMempoolAnnouncements {
    next_cursor: u64,
    messages: Vec<NetworkMessage>,
}

#[allow(clippy::too_many_arguments)]
fn flush_pending_peer_announcements(
    state: &Arc<RwLock<NodeService>>,
    transport: &mut PeerTransport,
    peer_id: &str,
    last_announced_tip: &mut [u8; 48],
    mempool_relay_cursor: &mut Option<u64>,
    pending_mempool_announcement_deadline: &mut Option<SystemTime>,
    mempool_relay_jitter: Duration,
    outbound_queue: &mut PrioritizedOutboundQueue,
    performance: &mut PeerSessionPerformance,
    resource_budget: &mut PeerResourceBudget,
    node_resource_budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
) -> Result<usize, TcpP2pError> {
    let (block_relay_selected, transaction_relay_selected) = {
        let state = read_runtime_state(state);
        (
            state.p2p_peer_selected_for_block_relay(peer_id),
            state.p2p_peer_selected_for_transaction_relay(peer_id),
        )
    };
    let mut bytes_sent = 0usize;
    if let Some(pending) = poll_tip_announcements(state, *last_announced_tip, block_relay_selected)
    {
        let result = flush_outbound_messages_report(
            transport,
            peer_id,
            pending.messages,
            outbound_queue,
            performance,
            resource_budget,
            node_resource_budget,
            limits,
        )?;
        bytes_sent = bytes_sent.saturating_add(result.bytes_sent);
        if result.dropped == 0 {
            *last_announced_tip = pending.tip_hash;
        }
    }
    if transaction_relay_selected {
        if let Some(pending) = poll_mempool_announcements_with_privacy(
            state,
            mempool_relay_cursor,
            pending_mempool_announcement_deadline,
            mempool_relay_jitter,
        ) {
            let result = flush_outbound_messages_report(
                transport,
                peer_id,
                pending.messages,
                outbound_queue,
                performance,
                resource_budget,
                node_resource_budget,
                limits,
            )?;
            bytes_sent = bytes_sent.saturating_add(result.bytes_sent);
            if result.dropped == 0 {
                *mempool_relay_cursor = Some(pending.next_cursor);
            }
        }
    }
    Ok(bytes_sent)
}

#[cfg(test)]
fn poll_mempool_announcements(
    state: &Arc<RwLock<NodeService>>,
    relay_cursor: &mut Option<u64>,
) -> Option<PendingMempoolAnnouncements> {
    let mut pending_deadline = None;
    poll_mempool_announcements_with_privacy(
        state,
        relay_cursor,
        &mut pending_deadline,
        Duration::ZERO,
    )
}

fn poll_mempool_announcements_with_privacy(
    state: &Arc<RwLock<NodeService>>,
    relay_cursor: &mut Option<u64>,
    pending_deadline: &mut Option<SystemTime>,
    relay_jitter: Duration,
) -> Option<PendingMempoolAnnouncements> {
    let (network, snapshot) = {
        let state = read_runtime_state(state);
        if !state.p2p_transaction_relay_ready() {
            *relay_cursor = None;
            *pending_deadline = None;
            return None;
        }
        (
            state.network(),
            state.p2p_mempool_relay_snapshot_since(*relay_cursor),
        )
    };
    if snapshot.full && relay_cursor.is_some() && dev::trace_logs_enabled() {
        let _ = dev::append_trace_log(
            "p2p",
            "transaction relay cursor fell behind; using bounded full mempool inventory",
        );
    }
    if snapshot.txids.is_empty() {
        *relay_cursor = Some(snapshot.generation);
        *pending_deadline = None;
        return None;
    }
    if !relay_jitter.is_zero() {
        let now = SystemTime::now();
        match *pending_deadline {
            Some(deadline) if now < deadline => return None,
            Some(_) => {}
            None => {
                *pending_deadline = Some(now.checked_add(relay_jitter).unwrap_or(now));
                return None;
            }
        }
    }

    *pending_deadline = None;

    let max_inventory = network_params(network).limits.max_inv_per_message.max(1);
    let messages = snapshot
        .txids
        .chunks(max_inventory)
        .map(|chunk| {
            NetworkMessage::new(
                network,
                MessagePayload::Inv {
                    inventory: chunk
                        .iter()
                        .copied()
                        .map(|txid| InventoryVector {
                            kind: InventoryKind::Transaction,
                            hash: Hash48::from(txid),
                        })
                        .collect(),
                },
            )
        })
        .collect::<Vec<_>>();
    Some(PendingMempoolAnnouncements {
        next_cursor: snapshot.generation,
        messages,
    })
}

fn tx_relay_jitter(network: Network) -> Duration {
    if matches!(network, Network::Regnet | Network::Prunetest) {
        return Duration::ZERO;
    }
    Duration::from_millis(default_transport_features().tx_relay_jitter_ms)
}

fn configure_stream(stream: &TcpStream, network: Network) -> io::Result<()> {
    let limits = network_params(network).limits;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PEER_IO_POLL_INTERVAL))?;
    stream.set_write_timeout(Some(Duration::from_millis(limits.write_timeout_ms.max(1))))?;
    Ok(())
}

fn sync_maintenance_interval(network: Network) -> Duration {
    Duration::from_millis(network_params(network).limits.sync_maintenance_interval_ms)
}

#[allow(clippy::too_many_arguments)]
fn flush_send_events(
    stream: &mut PeerTransport,
    peer_id: &str,
    events: Vec<ConnectionEvent>,
    queue: &mut PrioritizedOutboundQueue,
    performance: &mut PeerSessionPerformance,
    resource_budget: &mut PeerResourceBudget,
    node_resource_budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
) -> Result<usize, TcpP2pError> {
    let messages = events
        .into_iter()
        .filter_map(|event| match event {
            ConnectionEvent::Send { peer, message } if peer == peer_id => Some(message),
            _ => None,
        })
        .collect::<Vec<_>>();
    flush_outbound_messages(
        stream,
        peer_id,
        messages,
        queue,
        performance,
        resource_budget,
        node_resource_budget,
        limits,
    )
}

#[allow(clippy::too_many_arguments)]
fn flush_outbound_messages(
    stream: &mut PeerTransport,
    peer_id: &str,
    messages: impl IntoIterator<Item = NetworkMessage>,
    queue: &mut PrioritizedOutboundQueue,
    performance: &mut PeerSessionPerformance,
    resource_budget: &mut PeerResourceBudget,
    node_resource_budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
) -> Result<usize, TcpP2pError> {
    flush_outbound_messages_report(
        stream,
        peer_id,
        messages,
        queue,
        performance,
        resource_budget,
        node_resource_budget,
        limits,
    )
    .map(|result| result.bytes_sent)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct OutboundFlushResult {
    bytes_sent: usize,
    dropped: usize,
}

#[allow(clippy::too_many_arguments)]
fn flush_outbound_messages_report(
    stream: &mut PeerTransport,
    peer_id: &str,
    messages: impl IntoIterator<Item = NetworkMessage>,
    queue: &mut PrioritizedOutboundQueue,
    performance: &mut PeerSessionPerformance,
    resource_budget: &mut PeerResourceBudget,
    node_resource_budget: &SharedNodeResourceBudget,
    limits: atho_p2p::config::P2pLimits,
) -> Result<OutboundFlushResult, TcpP2pError> {
    let mut dropped = 0usize;
    for message in messages {
        let frame = shared_encoded_frame(&message)?;
        let accounted_bytes = frame.len().saturating_add(ENCRYPTED_RECORD_HEADER_BYTES);
        resource_budget
            .check_response(limits, &message, accounted_bytes)
            .map_err(|limit| {
                TcpP2pError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("peer response budget exceeded: {}", limit.as_str()),
                ))
            })?;
        check_global_response_budget(node_resource_budget, limits, &message, accounted_bytes)
            .map_err(|limit| {
                TcpP2pError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("node-wide response budget exceeded: {}", limit.as_str()),
                ))
            })?;
        match queue.enqueue_encoded(message, frame) {
            QueueAdmission::Queued { evicted } => {
                dropped = dropped.saturating_add(evicted);
                performance.dropped_outbound_messages = performance
                    .dropped_outbound_messages
                    .saturating_add(evicted as u64);
            }
            QueueAdmission::Dropped => {
                dropped = dropped.saturating_add(1);
                performance.dropped_outbound_messages =
                    performance.dropped_outbound_messages.saturating_add(1);
            }
        }
    }

    let mut bytes_sent = 0usize;
    while let Some((message, frame)) = queue.pop() {
        let compressed_record = if stream.compression_enabled() {
            shared_compressed_block_record(&message, &frame)?
        } else {
            None
        };
        let sent = write_encoded_message_with_record(
            stream,
            &frame,
            payload_is_compressible(&message.payload),
            compressed_record.as_deref(),
        )?;
        log_peer_message("tx", peer_id, &message, sent);
        bytes_sent = bytes_sent.saturating_add(sent);
    }
    Ok(OutboundFlushResult {
        bytes_sent,
        dropped,
    })
}

fn useful_message_units(payload: &MessagePayload) -> (u64, u64, u64) {
    match payload {
        MessagePayload::Block(_)
        | MessagePayload::CompactBlock(_)
        | MessagePayload::BlockTxn(_) => (1, 0, 0),
        MessagePayload::Headers { headers } => (0, headers.len() as u64, 0),
        MessagePayload::Tx(_) => (0, 0, 1),
        _ => (0, 0, 0),
    }
}

fn disconnect_event_for_peer(events: &[ConnectionEvent], peer_id: &str) -> Option<String> {
    events.iter().find_map(|event| match event {
        ConnectionEvent::Disconnect { peer, reason } if peer == peer_id => Some(reason.clone()),
        _ => None,
    })
}

fn log_peer_message(direction: &str, peer_id: &str, message: &NetworkMessage, bytes: usize) {
    if !should_log_peer_message(message) {
        return;
    }
    let _ = dev::append_log(
        "p2p",
        &format!(
            "peer {direction} peer={} command={} bytes={} {}",
            peer_id,
            message.command().as_str(),
            bytes,
            message_payload_summary(&message.payload)
        ),
    );
}

fn should_log_peer_message(_message: &NetworkMessage) -> bool {
    dev::trace_logs_enabled() || std::env::var_os("ATHO_P2P_TRACE_MESSAGES").is_some()
}

fn message_payload_summary(payload: &MessagePayload) -> String {
    match payload {
        MessagePayload::PeerAuth(auth) => {
            format!(
                "features={} node_id={}",
                auth.features.feature_flags,
                hex::encode(auth.node_fingerprint)
            )
        }
        MessagePayload::Version(version) => {
            format!(
                "height={} protocol={} user_agent={}",
                version.best_height, version.protocol_version, version.user_agent
            )
        }
        MessagePayload::Verack => String::from("handshake=verack"),
        MessagePayload::Ping { nonce } | MessagePayload::Pong { nonce } => {
            format!("nonce={nonce}")
        }
        MessagePayload::GetAddr => String::from("request=addresses"),
        MessagePayload::Addr { addresses } => format!("count={}", addresses.len()),
        MessagePayload::Inv { inventory }
        | MessagePayload::GetData { inventory }
        | MessagePayload::NotFound { inventory } => format!("count={}", inventory.len()),
        MessagePayload::GetHeaders(message) => {
            format!("locator_len={}", message.locator_hashes.len())
        }
        MessagePayload::Headers { headers } => {
            let first_height = headers.first().map(|header| header.height);
            let last_height = headers.last().map(|header| header.height);
            format!(
                "count={} first_height={first_height:?} last_height={last_height:?}",
                headers.len()
            )
        }
        MessagePayload::Block(block) => format!("height={}", block.header.height),
        MessagePayload::Tx(transaction) => {
            format!(
                "inputs={} outputs={}",
                transaction.inputs.len(),
                transaction.outputs.len()
            )
        }
        MessagePayload::MemPool => String::from("request=mempool"),
        MessagePayload::MempoolReconcile(message) => {
            format!("short_ids={}", message.short_ids.len())
        }
        MessagePayload::CompactBlock(message) => {
            format!(
                "height={} tx_count={}",
                message.header.height, message.tx_count
            )
        }
        MessagePayload::GetBlockTxn(message) => format!("indexes={}", message.indexes.len()),
        MessagePayload::BlockTxn(message) => {
            format!(
                "indexes={} txs={}",
                message.indexes.len(),
                message.transactions.len()
            )
        }
        MessagePayload::EndpointObservation(message) => {
            format!("observed_ip={}", message.observed_ip)
        }
        MessagePayload::EndpointChallenge(message) => {
            format!("endpoint={} nonce={}", message.endpoint, message.nonce)
        }
        MessagePayload::EndpointChallengeResult(message) => format!(
            "endpoint={} nonce={} reachable={}",
            message.endpoint, message.nonce, message.reachable
        ),
        MessagePayload::EndpointAnnouncement(message) => format!(
            "endpoint={} sequence={} expires_at={}",
            message.endpoint, message.sequence_number, message.expires_at
        ),
    }
}

fn payload_is_compressible(payload: &MessagePayload) -> bool {
    matches!(
        payload,
        MessagePayload::Addr { .. }
            | MessagePayload::Inv { .. }
            | MessagePayload::Headers { .. }
            | MessagePayload::MempoolReconcile(_)
            | MessagePayload::Block(_)
            | MessagePayload::CompactBlock(_)
            | MessagePayload::BlockTxn(_)
    )
}

fn wrap_compressed_record(bytes: &[u8], compressible: bool) -> Result<Vec<u8>, TcpP2pError> {
    let compressed = if compressible && bytes.len() >= MIN_COMPRESSION_INPUT_BYTES {
        Some(zstd::bulk::compress(bytes, 1)?)
    } else {
        None
    };
    let use_compressed = compressed.as_ref().is_some_and(|candidate| {
        candidate
            .len()
            .saturating_add(COMPRESSED_RECORD_HEADER_BYTES)
            < bytes.len()
            && bytes.len() <= candidate.len().saturating_mul(MAX_COMPRESSION_RATIO)
    });
    let payload = compressed
        .as_deref()
        .filter(|_| use_compressed)
        .unwrap_or(bytes);
    let mut wrapped = Vec::with_capacity(COMPRESSED_RECORD_HEADER_BYTES + payload.len());
    wrapped.extend_from_slice(&COMPRESSED_RECORD_MAGIC);
    wrapped.push(u8::from(use_compressed));
    wrapped.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?
            .to_le_bytes(),
    );
    wrapped.extend_from_slice(payload);
    Ok(wrapped)
}

fn unwrap_compressed_record(bytes: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, TcpP2pError> {
    if bytes.len() < COMPRESSED_RECORD_HEADER_BYTES
        || bytes[..4] != COMPRESSED_RECORD_MAGIC
        || bytes[4] > 1
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid compressed record").into());
    }
    let output_len = u32::from_le_bytes(bytes[5..9].try_into().expect("length bytes")) as usize;
    if output_len > max_output_bytes {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "compressed record too large").into(),
        );
    }
    let payload = &bytes[COMPRESSED_RECORD_HEADER_BYTES..];
    if bytes[4] == 0 {
        if payload.len() != output_len {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "record length mismatch").into(),
            );
        }
        return Ok(payload.to_vec());
    }
    if payload.is_empty() || output_len > payload.len().saturating_mul(MAX_COMPRESSION_RATIO) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsafe compression ratio").into());
    }
    let decompressed = zstd::bulk::decompress(payload, output_len)?;
    if decompressed.len() != output_len {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "decompressed length mismatch").into(),
        );
    }
    Ok(decompressed)
}

fn write_message(
    stream: &mut PeerTransport,
    message: &NetworkMessage,
) -> Result<usize, TcpP2pError> {
    let bytes = WireCodec::encode(message)?;
    write_encoded_message(stream, &bytes, payload_is_compressible(&message.payload))
}

fn write_encoded_message(
    stream: &mut PeerTransport,
    bytes: &[u8],
    compressible: bool,
) -> Result<usize, TcpP2pError> {
    write_encoded_message_with_record(stream, bytes, compressible, None)
}

fn write_encoded_message_with_record(
    stream: &mut PeerTransport,
    bytes: &[u8],
    compressible: bool,
    compressed_record: Option<&[u8]>,
) -> Result<usize, TcpP2pError> {
    match stream {
        PeerTransport::Plain(raw) => {
            let budget = raw.write_timeout()?.unwrap_or(Duration::from_secs(30));
            atho_net_io::write_all(raw, bytes, &atho_net_io::IoControl::new(budget))?;
            raw.flush()?;
            Ok(bytes.len())
        }
        PeerTransport::Encrypted {
            stream,
            transport,
            compression_enabled,
        } => {
            let wrapped: Cow<'_, [u8]> = if !*compression_enabled {
                Cow::Borrowed(bytes)
            } else if let Some(cached) = compressed_record {
                Cow::Borrowed(cached)
            } else {
                Cow::Owned(wrap_compressed_record(bytes, compressible)?)
            };
            let encrypted = transport.encrypt_frame(&wrapped)?;
            let budget = stream.write_timeout()?.unwrap_or(Duration::from_secs(30));
            atho_net_io::write_all(stream, &encrypted, &atho_net_io::IoControl::new(budget))?;
            stream.flush()?;
            Ok(encrypted.len())
        }
    }
}

fn read_message(
    stream: &mut PeerTransport,
    expected_network: Network,
) -> Result<Option<(NetworkMessage, usize)>, TcpP2pError> {
    read_message_within(
        stream,
        expected_network,
        FRAME_READ_STALL_TIMEOUT,
        FRAME_READ_ABSOLUTE_TIMEOUT,
        None,
    )
}

/// FABLE-083: the largest record accepted while waiting for peer-auth. A
/// peer-auth payload is at most 2,048 bytes; the rest is framing, record
/// encryption and the compression wrapper. Before this bound a peer that
/// had not yet proved an identity could send a 13 MB block frame and have
/// it decrypted and decoded into several hundred MB of heap.
const MAX_PEER_AUTH_RECORD_BYTES: usize =
    atho_p2p::protocol::MAX_PEER_AUTH_PAYLOAD_BYTES + FRAME_HEADER_BYTES + 1_024;

fn frame_too_large_for_step(len: usize, limit: usize) -> TcpP2pError {
    TcpP2pError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("frame of {len} bytes exceeds the {limit} byte limit for this handshake step"),
    ))
}

/// Reads one message with caller-chosen limits on how long a started frame
/// may stall and how long it may take in total. The peer-auth step passes
/// what is left of its own deadline, so a peer cannot stretch that deadline
/// by sending a record header and then withholding the body.
fn read_message_within(
    stream: &mut PeerTransport,
    expected_network: Network,
    stall_timeout: Duration,
    absolute_timeout: Duration,
    max_record_bytes: Option<usize>,
) -> Result<Option<(NetworkMessage, usize)>, TcpP2pError> {
    if let PeerTransport::Encrypted {
        stream,
        transport,
        compression_enabled,
    } = stream
    {
        let frame_started_at = Instant::now();
        let mut header = [0u8; ENCRYPTED_RECORD_HEADER_BYTES];
        if !read_exact_with_timeouts(stream, &mut header, true, stall_timeout, absolute_timeout)? {
            return Ok(None);
        }
        let encrypted_len = transport.encrypted_record_len_from_header(header)?;
        if let Some(limit) = max_record_bytes.filter(|limit| encrypted_len > *limit) {
            return Err(frame_too_large_for_step(encrypted_len, limit));
        }
        let mut encrypted = vec![0u8; encrypted_len];
        let remaining_frame_time = absolute_timeout.saturating_sub(frame_started_at.elapsed());
        if !read_exact_with_timeouts(
            stream,
            &mut encrypted,
            false,
            stall_timeout,
            remaining_frame_time,
        )? {
            return Err(TcpP2pError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer stalled before encrypted record payload",
            )));
        }
        let decrypted = transport.decrypt_record(&encrypted)?;
        let frame = if *compression_enabled {
            unwrap_compressed_record(
                &decrypted,
                FRAME_HEADER_BYTES
                    .saturating_add(
                        network_params(expected_network).limits.max_message_size as usize,
                    )
                    .min(max_record_bytes.unwrap_or(usize::MAX)),
            )?
        } else {
            decrypted
        };
        let frame_len = ENCRYPTED_RECORD_HEADER_BYTES + encrypted_len;
        return Ok(Some((WireCodec::decode(&frame)?, frame_len)));
    }

    let stream = stream.stream_mut();
    let frame_started_at = Instant::now();
    let mut header = [0u8; FRAME_HEADER_BYTES];
    if !read_exact_with_timeouts(stream, &mut header, true, stall_timeout, absolute_timeout)? {
        return Ok(None);
    }

    let payload_len = validated_payload_len(&header, expected_network)?;
    if let Some(limit) = max_record_bytes.filter(|limit| payload_len > *limit) {
        return Err(frame_too_large_for_step(payload_len, limit));
    }
    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload_len);
    frame.extend_from_slice(&header);
    frame.resize(FRAME_HEADER_BYTES + payload_len, 0);
    let remaining_frame_time = absolute_timeout.saturating_sub(frame_started_at.elapsed());
    if !read_exact_with_timeouts(
        stream,
        &mut frame[FRAME_HEADER_BYTES..],
        false,
        stall_timeout,
        remaining_frame_time,
    )? {
        return Err(TcpP2pError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "peer stalled before frame payload",
        )));
    }
    let frame_len = frame.len();
    Ok(Some((WireCodec::decode(&frame)?, frame_len)))
}

fn validated_payload_len(
    header: &[u8; FRAME_HEADER_BYTES],
    expected_network: Network,
) -> Result<usize, TcpP2pError> {
    let magic: [u8; 4] = header[..4].try_into().expect("header magic slice");
    if magic != network_params(expected_network).magic {
        return Err(TcpP2pError::Codec(CodecError::InvalidMagic));
    }
    let payload_len =
        u32::from_le_bytes(header[16..20].try_into().expect("payload length slice")) as usize;
    if payload_len > network_params(expected_network).limits.max_message_size as usize {
        return Err(TcpP2pError::Codec(CodecError::PayloadTooLarge));
    }
    Ok(payload_len)
}

fn read_exact_with_timeouts(
    stream: &mut TcpStream,
    buf: &mut [u8],
    idle_means_no_message: bool,
    stall_timeout: Duration,
    absolute_timeout: Duration,
) -> Result<bool, TcpP2pError> {
    let control = atho_net_io::IoControl::new(absolute_timeout);
    atho_net_io::read_exact(stream, buf, idle_means_no_message, stall_timeout, &control)
        .map_err(TcpP2pError::Io)
}

fn load_peer_health_snapshot(
    state: &Arc<RwLock<NodeService>>,
    network: Network,
    remote_addr: &str,
) -> PeerHealthRecord {
    let mut state = write_runtime_state(state);
    state
        .p2p_peer_health(remote_addr)
        .unwrap_or_else(|| PeerHealthRecord::new(network, remote_addr))
}

fn persist_peer_health(state: &Arc<RwLock<NodeService>>, health: &PeerHealthRecord) {
    let mut state = write_runtime_state(state);
    state.p2p_save_peer_health(health);
}

fn reap_finished_threads(peer_threads: &Arc<Mutex<Vec<JoinHandle<()>>>>) {
    let mut peer_threads = peer_threads.lock().expect("peer thread list poisoned");
    let mut index = 0usize;
    while index < peer_threads.len() {
        if peer_threads[index].is_finished() {
            let thread = peer_threads.swap_remove(index);
            let _ = thread.join();
        } else {
            index += 1;
        }
    }
}

fn try_acquire_inbound_slot(
    active_inbound_threads: &Arc<AtomicUsize>,
    admission: &Arc<Mutex<InboundAdmissionState>>,
    ip: IpAddr,
    total_limit: usize,
    per_ip_limit: usize,
    per_subnet_limit: usize,
) -> Option<InboundThreadGuard> {
    let subnet = subnet_key(ip);
    let mut state = admission.lock().expect("inbound admission state poisoned");
    let now = Instant::now();
    state.greylisted_ips.retain(|_, until| *until > now);
    state.greylisted_subnets.retain(|_, until| *until > now);
    if state.total >= total_limit
        || state.per_ip.get(&ip).copied().unwrap_or_default() >= per_ip_limit
        || state.per_subnet.get(&subnet).copied().unwrap_or_default() >= per_subnet_limit
        || state.greylisted_ips.contains_key(&ip)
        || state.greylisted_subnets.contains_key(&subnet)
    {
        return None;
    }
    state.total = state.total.saturating_add(1);
    *state.per_ip.entry(ip).or_default() += 1;
    *state.per_subnet.entry(subnet.clone()).or_default() += 1;
    active_inbound_threads.fetch_add(1, Ordering::AcqRel);
    drop(state);
    Some(InboundThreadGuard {
        active_inbound_threads: Arc::clone(active_inbound_threads),
        admission: Arc::clone(admission),
        ip,
        subnet,
        greylist_on_drop: false,
    })
}

fn try_acquire_counter_slot(counter: &Arc<AtomicUsize>, limit: usize) -> Option<CounterGuard> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(CounterGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(next) => current = next,
        }
    }
}

fn handshake_capacity_error() -> TcpP2pError {
    TcpP2pError::Io(io::Error::new(
        io::ErrorKind::WouldBlock,
        "concurrent peer handshake limit reached",
    ))
}

fn is_handshake_capacity_error(error: &TcpP2pError) -> bool {
    matches!(
        error,
        TcpP2pError::Io(io) if io.kind() == io::ErrorKind::WouldBlock
            && io.to_string() == "concurrent peer handshake limit reached"
    )
}

fn should_log_disconnect_reason(reason: &str) -> bool {
    reason != "feeler complete"
        && !reason.contains("invalid network magic")
        && !reason.starts_with("handshake timeout peer=")
}

fn disconnect_is_sync_availability_stall(reason: &str) -> bool {
    // Sync maintenance wraps the original disconnect reason, so checking only
    // the start of the string silently skipped the intended rotation backoff.
    reason.starts_with("sync body stalled for ")
        || reason.starts_with("sync parent gap stalled ")
        || reason.contains(" reason=sync body stalled for ")
        || reason.contains(" reason=sync parent gap stalled ")
}

struct OutboundAttemptGuard {
    status: Arc<AtomicUsize>,
}

impl OutboundAttemptGuard {
    fn new(status: Arc<AtomicUsize>) -> Self {
        Self { status }
    }
}

impl Drop for OutboundAttemptGuard {
    fn drop(&mut self) {
        self.status
            .store(OUTBOUND_ATTEMPT_FINISHED, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct InboundAdmissionState {
    total: usize,
    per_ip: BTreeMap<IpAddr, usize>,
    per_subnet: BTreeMap<String, usize>,
    greylisted_ips: BTreeMap<IpAddr, Instant>,
    greylisted_subnets: BTreeMap<String, Instant>,
}

struct CounterGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InboundThreadGuard {
    active_inbound_threads: Arc<AtomicUsize>,
    admission: Arc<Mutex<InboundAdmissionState>>,
    ip: IpAddr,
    subnet: String,
    greylist_on_drop: bool,
}

impl InboundThreadGuard {
    fn greylist(&mut self) {
        self.greylist_on_drop = true;
    }
}

impl Drop for InboundThreadGuard {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .lock()
            .expect("inbound admission state poisoned");
        state.total = state.total.saturating_sub(1);
        decrement_map_count(&mut state.per_ip, &self.ip);
        decrement_map_count(&mut state.per_subnet, &self.subnet);
        if self.greylist_on_drop {
            let until = Instant::now() + INBOUND_RESOURCE_GREYLIST_DURATION;
            state.greylisted_ips.insert(self.ip, until);
            state.greylisted_subnets.insert(self.subnet.clone(), until);
        }
        drop(state);
        self.active_inbound_threads.fetch_sub(1, Ordering::AcqRel);
    }
}

fn decrement_map_count<K: Ord>(counts: &mut BTreeMap<K, usize>, key: &K) {
    let remove = if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        *count == 0
    } else {
        false
    };
    if remove {
        counts.remove(key);
    }
}

pub(crate) fn next_outbound_retry_delay(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let factor = 1u64 << shift;
    OUTBOUND_RETRY_INTERVAL
        .checked_mul(factor as u32)
        .unwrap_or(OUTBOUND_MAX_RETRY_INTERVAL)
        .min(OUTBOUND_MAX_RETRY_INTERVAL)
}

/// Spread repeated outbound attempts across each peer's exponential window.
/// Without this, nodes restarted together reconnect on the same 1/2/4/8/16/32
/// second boundaries and can create avoidable handshake and validation spikes.
fn jittered_outbound_retry_delay(
    remote_addr: &str,
    consecutive_failures: u32,
    now_unix: u64,
) -> Duration {
    let ceiling_secs = next_outbound_retry_delay(consecutive_failures)
        .as_secs()
        .max(1);
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in remote_addr
        .as_bytes()
        .iter()
        .copied()
        .chain(consecutive_failures.to_le_bytes())
        .chain(now_unix.to_le_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Duration::from_secs(1 + hash % ceiling_secs)
}

fn outbound_backoff_wait(
    connected_peer_count: usize,
    backoff_until_unix: u64,
    now_unix: u64,
) -> Option<u64> {
    if connected_peer_count == 0 || backoff_until_unix <= now_unix {
        return None;
    }
    Some(backoff_until_unix.saturating_sub(now_unix).max(1))
}

fn peer_inbound_stalled(
    last_inbound_activity: SystemTime,
    now: SystemTime,
    timeout: Duration,
) -> bool {
    now.duration_since(last_inbound_activity)
        .unwrap_or_default()
        >= timeout
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sleep_with_stop(stop_requested: &Arc<AtomicBool>, duration: Duration) {
    let started = SystemTime::now();
    while !stop_requested.load(Ordering::Acquire) {
        let elapsed = started.elapsed().unwrap_or_default();
        if elapsed >= duration {
            break;
        }
        let remaining = duration.saturating_sub(elapsed);
        thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_that_spent_the_node_wide_budget_do_not_lock_out_a_quiet_peer() {
        // FABLE-071: busy peers, each inside its own allowance, spend the
        // whole node-wide message budget.
        let network = Network::Regnet;
        let limits = atho_p2p::config::network_params(network).limits;
        let node_budget: SharedNodeResourceBudget = Arc::new(Mutex::new(PeerResourceBudget::new(
            global_resource_limits(limits),
        )));
        let ping = NetworkMessage::new(network, MessagePayload::Ping { nonce: 7 });
        let busy = ResourceCharge {
            messages: limits.max_messages_per_window,
            ..ResourceCharge::default()
        };
        let node_wide_messages = global_resource_limits(limits).max_messages_per_window;
        for _ in 0..node_wide_messages {
            admit_inbound_under_node_budget(&node_budget, limits, &ping, 64, busy)
                .expect("the node-wide budget is not spent yet");
        }

        // A peer that is itself over the guaranteed share is still refused.
        assert_eq!(
            admit_inbound_under_node_budget(&node_budget, limits, &ping, 64, busy),
            Err(ResourceLimit::Messages)
        );

        // A peer that has sent one small message is not.
        let quiet = ResourceCharge {
            bytes: 64,
            messages: 1,
            ..ResourceCharge::default()
        };
        assert_eq!(
            admit_inbound_under_node_budget(&node_budget, limits, &ping, 64, quiet),
            Ok(())
        );
    }

    #[test]
    fn bounded_transport_compression_round_trips_and_rejects_bombs() {
        let input = (0..16 * 1024)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let wrapped = wrap_compressed_record(&input, true).expect("compress frame");
        assert_eq!(wrapped[4], 1);
        assert_eq!(
            unwrap_compressed_record(&wrapped, input.len()).expect("decompress frame"),
            input
        );

        let mut bomb = wrapped;
        bomb[5..9].copy_from_slice(&(2_000_000u32).to_le_bytes());
        assert!(unwrap_compressed_record(&bomb, 2_000_000).is_err());
    }
    use crate::test_support::acquire_global_test_lock;
    use atho_core::consensus::rules;
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::genesis;
    use atho_p2p::config::{ATHO_P2P_ADVERTISE_ADDR_ENV, MIN_SUPPORTED_PROTOCOL_VERSION};
    use atho_p2p::protocol::{VersionMessage, LOCAL_NODE_SERVICES};
    use atho_rpc::request::RpcRequest;
    use atho_rpc::response::RpcResponse;
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_storage::utxo::UtxoEntry;
    use std::ffi::OsString;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
        _lock: crate::test_support::TestLockGuard,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &std::path::Path) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self {
                key,
                previous,
                _lock: lock,
            }
        }

        fn set_value(key: &'static str, value: impl AsRef<str>) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::set_var(key, value.as_ref());
            Self {
                key,
                previous,
                _lock: lock,
            }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(previous) = self.previous.take() {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[test]
    fn validation_dispatch_workers_scale_but_remain_bounded() {
        {
            let _workers = EnvVarGuard::set_value("ATHO_P2P_VALIDATION_WORKERS", "0");
            assert_eq!(validation_dispatch_worker_count(), 1);
        }
        {
            let _workers = EnvVarGuard::set_value("ATHO_P2P_VALIDATION_WORKERS", "100");
            assert_eq!(
                validation_dispatch_worker_count(),
                MAX_VALIDATION_DISPATCH_WORKERS
            );
        }
    }

    #[test]
    fn abusive_inbound_peer_temporarily_greylists_its_network_group() {
        let active = Arc::new(AtomicUsize::new(0));
        let admission = Arc::new(Mutex::new(InboundAdmissionState::default()));
        let ip: IpAddr = "203.0.113.10".parse().expect("test IP");
        let mut slot = try_acquire_inbound_slot(&active, &admission, ip, 8, 2, 4)
            .expect("initial inbound slot");
        slot.greylist();
        drop(slot);

        assert!(try_acquire_inbound_slot(&active, &admission, ip, 8, 2, 4).is_none());
        let same_subnet: IpAddr = "203.0.113.11".parse().expect("test IP");
        assert!(try_acquire_inbound_slot(&active, &admission, same_subnet, 8, 2, 4).is_none());
        let other_subnet: IpAddr = "198.51.100.10".parse().expect("test IP");
        assert!(try_acquire_inbound_slot(&active, &admission, other_subnet, 8, 2, 4).is_some());
    }

    #[test]
    fn block_sync_payloads_are_transport_compressible() {
        assert!(payload_is_compressible(&MessagePayload::Block(
            genesis::genesis_block(Network::Regnet)
        )));
    }

    #[test]
    fn block_fanout_reuses_encoded_and_compressed_buffers() {
        let block = genesis::genesis_block(Network::Regnet);
        let message = NetworkMessage::new(Network::Regnet, MessagePayload::Block(block));
        let first = shared_encoded_frame(&message).expect("encode block");
        let second = shared_encoded_frame(&message).expect("reuse encoded block");
        assert!(Arc::ptr_eq(&first, &second));

        let compressed_first = shared_compressed_block_record(&message, &first)
            .expect("compress block")
            .expect("cacheable block");
        let compressed_second = shared_compressed_block_record(&message, &second)
            .expect("reuse compressed block")
            .expect("cacheable block");
        assert!(Arc::ptr_eq(&compressed_first, &compressed_second));
    }

    #[test]
    fn relay_crypto_prevalidation_rejects_a_tampered_signature() {
        let seed = crate::dev::seed_utxo(Network::Regnet);
        let mut transaction =
            crate::dev::signed_spend_transaction(Network::Regnet, seed.0, seed.1, seed.2)
                .expect("signed transaction");
        let mut witness = transaction
            .witness_payload()
            .expect("signed transaction witness");
        witness.signature[0] ^= 0x01;
        transaction.witness = witness.canonical_bytes();

        assert!(prevalidate_message_crypto(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Tx(transaction),
        ))
        .is_err());
    }

    #[test]
    fn poisoned_runtime_state_lock_is_recovered() {
        let _lock = acquire_global_test_lock();
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Regnet,
        ))));
        let poisoned_service = Arc::clone(&service);
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = thread::spawn(move || {
            let _guard = poisoned_service.write().expect("initial lock");
            panic!("poison runtime state for recovery test");
        })
        .join();
        std::panic::set_hook(previous_hook);
        assert!(result.is_err());

        let state = read_runtime_state(&service);

        assert_eq!(state.network(), Network::Regnet);
    }

    #[test]
    fn validation_dispatcher_rejects_work_when_its_bounded_queue_is_full() {
        let (sender, receiver) = sync_channel(1);
        let (held_response, _held_receiver) = sync_channel(1);
        sender
            .send(ValidationJob {
                peer_id: String::from("held"),
                message: NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 1 }),
                bytes_received: 0,
                response: held_response,
                _memory_reservation: None,
            })
            .expect("fill queue");
        let dispatcher = ValidationDispatcher {
            sender,
            pending_bytes: Arc::new(AtomicUsize::new(0)),
            max_pending_bytes: 1024,
            enqueue_timeout: Duration::from_millis(5),
            response_timeout: Duration::from_millis(5),
        };

        assert!(matches!(
            dispatcher.dispatch(
                "next",
                NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 2 }),
                0
            ),
            Err(ValidationDispatchError::QueueFull)
        ));
        drop(receiver);
    }

    #[test]
    fn validation_dispatcher_times_out_if_a_worker_stalls() {
        let (sender, _receiver) = sync_channel(1);
        let dispatcher = ValidationDispatcher {
            sender,
            pending_bytes: Arc::new(AtomicUsize::new(0)),
            max_pending_bytes: 1024,
            enqueue_timeout: Duration::from_millis(5),
            response_timeout: Duration::from_millis(5),
        };

        assert!(matches!(
            dispatcher.dispatch(
                "peer",
                NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 1 }),
                0
            ),
            Err(ValidationDispatchError::ResponseTimeout)
        ));
    }

    #[test]
    fn validation_dispatcher_rejects_messages_over_its_byte_budget() {
        let (sender, _receiver) = sync_channel(1);
        let pending_bytes = Arc::new(AtomicUsize::new(0));
        let dispatcher = ValidationDispatcher {
            sender,
            pending_bytes: Arc::clone(&pending_bytes),
            max_pending_bytes: 8,
            enqueue_timeout: Duration::from_millis(5),
            response_timeout: Duration::from_millis(5),
        };

        assert!(matches!(
            dispatcher.dispatch(
                "peer",
                NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 1 }),
                9
            ),
            Err(ValidationDispatchError::ByteBudgetExceeded)
        ));
        assert_eq!(pending_bytes.load(Ordering::Acquire), 0);
    }

    fn condition_met_within(timeout: Duration, predicate: impl Fn() -> bool) -> bool {
        let started = Instant::now();
        while started.elapsed() < timeout {
            if predicate() {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn wait_until(label: &str, timeout: Duration, predicate: impl Fn() -> bool) {
        assert!(
            condition_met_within(timeout, predicate),
            "timed out waiting for tcp p2p condition: {label}"
        );
    }

    fn ready_peer_counts(runtime: &TcpP2pRuntime) -> (usize, usize) {
        let state = read_runtime_state(&runtime.state);
        let diagnostics = state.network_diagnostics();
        (
            diagnostics.inbound_peer_count,
            diagnostics.outbound_peer_count,
        )
    }

    fn has_ready_peer(runtime: &TcpP2pRuntime, remote_addr: &str) -> bool {
        let state = read_runtime_state(&runtime.state);
        state
            .network_diagnostics()
            .peers
            .iter()
            .any(|peer| peer.remote_addr == remote_addr)
    }

    fn test_version_message(network: Network, best_height: u64) -> NetworkMessage {
        NetworkMessage::new(
            network,
            MessagePayload::Version(VersionMessage {
                protocol_version: rules::PROTOCOL_VERSION,
                min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                services: LOCAL_NODE_SERVICES,
                timestamp_unix: unix_timestamp() as i64,
                network,
                user_agent: atho_core::version::user_agent("Atho-Test"),
                best_height,
                ruleset_version: rules::RULESET_VERSION_V1,
                relay: true,
                genesis_hash: Hash48::from(genesis::genesis_hash(network)),
                tip_hash: Hash48::ZERO,
                chainwork: Hash48::ZERO,
            }),
        )
    }

    fn spawn_ready_then_drop_peer(
        network: Network,
        best_height: u64,
        drop_ready: std::sync::mpsc::Receiver<()>,
    ) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ready-drop listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("ready-drop addr");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let fake_state = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            network,
        ))));
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, remote_addr)) => {
                        let _ = configure_stream(&stream, network);
                        let mut transport = match PeerTransport::negotiate(
                            ConnectionRole::Inbound,
                            stream,
                            network,
                        ) {
                            Ok(transport) => transport,
                            Err(_) => continue,
                        };
                        if negotiate_peer_identity(
                            ConnectionRole::Inbound,
                            &mut transport,
                            &remote_addr.to_string(),
                            &fake_state,
                            network,
                        )
                        .is_err()
                        {
                            continue;
                        }
                        let version_deadline = Instant::now() + Duration::from_secs(10);
                        let mut received_version = false;
                        while Instant::now() < version_deadline {
                            let remaining =
                                version_deadline.saturating_duration_since(Instant::now());
                            match read_message_within(
                                &mut transport,
                                network,
                                remaining,
                                remaining,
                                None,
                            ) {
                                Ok(Some((message, _)))
                                    if matches!(message.payload, MessagePayload::Version(_)) =>
                                {
                                    received_version = true;
                                    break;
                                }
                                Ok(None) => continue,
                                other => {
                                    eprintln!("ready-reset fixture waiting for Version: {other:?}");
                                    break;
                                }
                            }
                        }
                        if received_version {
                            let mut version = test_version_message(network, best_height);
                            if let MessagePayload::Version(version) = &mut version.payload {
                                // This deliberately minimal peer does not switch
                                // to compressed-record framing after Verack.
                                // Do not advertise a capability it cannot honor.
                                version.services &= !NODE_ZSTD_COMPRESSION;
                            }
                            write_message(&mut transport, &version).expect("fixture Version");
                            write_message(
                                &mut transport,
                                &NetworkMessage::new(network, MessagePayload::Verack),
                            )
                            .expect("fixture Verack");
                            // Observe a reply after Verack before closing. Closing
                            // with unread handshake bytes can reset the socket on
                            // macOS before the runtime ever reaches Ready.
                            if write_message(
                                &mut transport,
                                &NetworkMessage::new(network, MessagePayload::Ping { nonce: 42 }),
                            )
                            .is_ok()
                            {
                                let pong_deadline = Instant::now() + Duration::from_secs(10);
                                while Instant::now() < pong_deadline {
                                    let remaining =
                                        pong_deadline.saturating_duration_since(Instant::now());
                                    match read_message_within(
                                        &mut transport,
                                        network,
                                        remaining,
                                        remaining,
                                        None,
                                    ) {
                                        Ok(Some((message, _))) => {
                                            if matches!(
                                                message.payload,
                                                MessagePayload::Pong { nonce: 42 }
                                            ) {
                                                // Hold Ready until the test has
                                                // observed health, then reset.
                                                // Polling must not have to catch
                                                // a sub-millisecond connection.
                                                let _ = drop_ready
                                                    .recv_timeout(Duration::from_secs(10));
                                                break;
                                            }
                                        }
                                        Ok(None) => continue,
                                        other => {
                                            eprintln!(
                                                "ready-reset fixture waiting for Pong: {other:?}"
                                            );
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });
        (address, stop, handle)
    }

    #[test]
    fn tcp_runtime_syncs_two_nodes_from_genesis_over_real_sockets() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");

        left.mine_local_block().expect("mine left block");
        right
            .connect_outbound(left.bind_addr().to_string())
            .expect("connect outbound");

        wait_until("right sync height", Duration::from_secs(30), || {
            let left_snapshot = left.snapshot();
            let right_snapshot = right.snapshot();
            right_snapshot.height == left_snapshot.height
                && right_snapshot.tip_hash == left_snapshot.tip_hash
                && left_snapshot.headers_synced
                && right_snapshot.headers_synced
        });
    }

    #[test]
    fn tcp_runtime_connect_outbound_accepts_hostname_targets() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_target = format!("localhost:{}", left.bind_addr().port());

        right
            .connect_outbound(&left_target)
            .expect("connect outbound via hostname");

        wait_until("hostname peer handshake", Duration::from_secs(10), || {
            ready_peer_counts(&left).0 >= 1 && has_ready_peer(&right, &left_target)
        });
    }

    #[test]
    fn tcp_runtime_authenticates_peer_identities_over_real_sockets() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();

        right
            .connect_outbound(&left_addr)
            .expect("connect outbound");

        wait_until("peer identity auth", Duration::from_secs(10), || {
            let left_status = left.state.read().expect("left state").node_status();
            let right_status = right.state.read().expect("right state").node_status();
            left_status.network_privacy.authenticated_peer_count >= 1
                && right_status.network_privacy.authenticated_peer_count >= 1
                && left_status
                    .network_diagnostics
                    .peers
                    .iter()
                    .all(|peer| peer.node_id_hex.is_some())
                && right_status
                    .network_diagnostics
                    .peers
                    .iter()
                    .all(|peer| peer.node_identity_status.is_some())
                && has_ready_peer(&right, &left_addr)
        });
    }

    #[test]
    fn outbound_target_dedup_key_collapses_hostname_and_ip_aliases() {
        let hostname = outbound_target_dedup_key("localhost:9100");
        let loopback = outbound_target_dedup_key("127.0.0.1:9100");
        let other = outbound_target_dedup_key("127.0.0.1:9101");

        assert_eq!(hostname, loopback);
        assert_ne!(hostname, other);
    }

    #[test]
    fn maintenance_sync_stalls_trigger_availability_rotation() {
        assert!(disconnect_is_sync_availability_stall(
            "sync maintenance disconnect peer=9.9.9.9:9100 reason=sync parent gap stalled 30s at height 12324 hash 0000"
        ));
        assert!(disconnect_is_sync_availability_stall(
            "sync maintenance disconnect peer=9.9.9.9:9100 reason=sync body stalled for 30s peer=9.9.9.9:9100 first_hash=0000"
        ));
        assert!(!disconnect_is_sync_availability_stall(
            "peer send failed peer=9.9.9.9:9100 error=Resource temporarily unavailable"
        ));
    }

    #[test]
    fn self_outbound_detection_matches_local_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let bind_addr = listener.local_addr().expect("local addr");

        assert!(is_self_outbound_target(
            bind_addr,
            &format!("localhost:{}", bind_addr.port())
        ));
        assert!(!is_self_outbound_target(
            bind_addr,
            &format!("127.0.0.1:{}", bind_addr.port() + 1)
        ));
    }

    #[test]
    fn self_outbound_detection_matches_explicit_advertised_address() {
        let _advertise = EnvVarGuard::set_value(ATHO_P2P_ADVERTISE_ADDR_ENV, "198.51.100.25:9100");
        let bind_addr: SocketAddr = "0.0.0.0:9100".parse().expect("wildcard bind");

        assert!(is_self_outbound_target(bind_addr, "198.51.100.25:9100"));
        assert!(!is_self_outbound_target(bind_addr, "198.51.100.26:9100"));
    }

    #[test]
    fn authenticated_self_connection_is_rejected_before_peer_registration() {
        let runtime =
            TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("runtime");
        let received_before = runtime
            .state
            .read()
            .expect("runtime state")
            .node_status()
            .network_diagnostics
            .bytes_received;

        runtime
            .connect_outbound(runtime.bind_addr().to_string())
            .expect("start self-connection attempt");

        wait_until(
            "authenticated self-connection rejected",
            Duration::from_secs(10),
            || {
                let status = runtime.state.read().expect("runtime state").node_status();
                status.network_diagnostics.bytes_received > received_before
                    && status.network_diagnostics.peer_count == 0
                    && status.network_privacy.authenticated_peer_count == 0
                    && status.network_privacy.known_peer_identity_count == 0
            },
        );
    }

    #[test]
    fn auto_discovered_public_listener_ips_use_public_interfaces_for_wildcard_bind() {
        let bind_addr: SocketAddr = "0.0.0.0:56000".parse().expect("bind addr");
        let discovered = auto_discovered_public_listener_ips(
            bind_addr,
            BTreeSet::from([
                "10.0.0.8".parse().expect("private ip"),
                "8.8.8.8".parse().expect("public ip"),
                "1.1.1.1".parse().expect("public ip"),
            ]),
        );

        assert_eq!(
            discovered,
            vec![
                "1.1.1.1".parse::<IpAddr>().expect("public ip"),
                "8.8.8.8".parse::<IpAddr>().expect("public ip"),
            ]
        );
    }

    #[test]
    fn auto_discovered_public_listener_ips_preserve_explicit_public_bind() {
        let bind_addr: SocketAddr = "8.8.8.8:56000".parse().expect("bind addr");
        let discovered = auto_discovered_public_listener_ips(
            bind_addr,
            BTreeSet::from(["1.1.1.1".parse().expect("public ip")]),
        );

        assert_eq!(
            discovered,
            vec!["8.8.8.8".parse::<IpAddr>().expect("public ip")]
        );
    }

    #[test]
    fn explicitly_advertised_dns_name_is_resolved_before_accounting() {
        let addresses = resolve_advertised_peer_address(Network::Regnet, "localhost:18444");

        assert!(!addresses.is_empty());
        assert!(addresses
            .iter()
            .all(|address| { address.host.parse::<IpAddr>().is_ok() && address.port == 18444 }));
    }

    #[test]
    fn tcp_runtime_shared_service_keeps_status_and_tip_in_lockstep() {
        let root = std::env::temp_dir().join(format!(
            "atho-tcp-shared-service-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let service = Arc::new(RwLock::new(NodeService::new(NodeConfig::new(
            Network::Regnet,
        ))));
        let runtime =
            TcpP2pRuntime::bind_shared(Network::Regnet, Arc::clone(&service), "127.0.0.1:0")
                .expect("bind shared runtime");

        runtime.mine_local_block().expect("mine shared block");

        let snapshot = runtime.snapshot();
        let status = service.read().expect("service lock").status();
        assert!(snapshot.height >= 1);
        assert_eq!(snapshot.height, status.block_count);
        assert_eq!(
            snapshot.tip_hash,
            service.read().expect("service lock").tip_hash()
        );
    }

    #[test]
    fn tcp_runtime_announces_new_tip_to_connected_peers() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();

        right
            .connect_outbound(&left_addr)
            .expect("connect outbound");

        wait_until("peer handshake", Duration::from_secs(10), || {
            let left_snapshot = left.snapshot();
            let right_snapshot = right.snapshot();
            ready_peer_counts(&left).0 >= 1
                && has_ready_peer(&right, &left_addr)
                && left_snapshot.headers_synced
                && right_snapshot.headers_synced
                && left_snapshot.height >= left_snapshot.sync_best_height
                && right_snapshot.height >= right_snapshot.sync_best_height
        });

        let announced_at = Instant::now();
        let mined_hash = left.mine_local_block().expect("mine after connect");

        wait_until("tip announcement", Duration::from_secs(30), || {
            let right_snapshot = right.snapshot();
            right_snapshot.tip_hash == mined_hash
                && right_snapshot.height == 1
                && right_snapshot.headers_synced
        });
        eprintln!(
            "tcp_tip_announcement_ms={}",
            announced_at.elapsed().as_millis()
        );
    }

    #[test]
    fn tcp_runtime_reports_peer_directions_and_traffic_in_network_diagnostics() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();

        right
            .connect_outbound(&left_addr)
            .expect("connect outbound");

        wait_until("peer handshake", Duration::from_secs(10), || {
            let left_snapshot = left.snapshot();
            let right_snapshot = right.snapshot();
            ready_peer_counts(&left).0 >= 1
                && has_ready_peer(&right, &left_addr)
                && left_snapshot.headers_synced
                && right_snapshot.headers_synced
                && left_snapshot.height >= left_snapshot.sync_best_height
                && right_snapshot.height >= right_snapshot.sync_best_height
        });

        let left_diagnostics = {
            let state = left.state.read().expect("left state");
            state.network_diagnostics()
        };
        let right_diagnostics = {
            let state = right.state.read().expect("right state");
            state.network_diagnostics()
        };

        assert!(left_diagnostics.inbound_peer_count >= 1);
        assert!(
            !left
                .state
                .read()
                .expect("left state")
                .network_privacy_status()
                .inbound_connectivity
                .observed_public_inbound,
            "a loopback inbound session is not public reachability proof"
        );
        let left_peer = left_diagnostics
            .peers
            .iter()
            .find(|peer| {
                peer.direction == atho_rpc::response::NetworkPeerDirection::Inbound
                    && peer.bytes_received > 0
            })
            .expect("ready inbound peer with traffic");
        assert_eq!(
            left_peer.direction,
            atho_rpc::response::NetworkPeerDirection::Inbound
        );
        assert!(left_diagnostics.bytes_received > 0);
        assert!(left_peer.bytes_received > 0);

        assert!(right_diagnostics.outbound_peer_count >= 1);
        let right_peer = right_diagnostics
            .peers
            .iter()
            .find(|peer| peer.remote_addr == left_addr)
            .expect("ready outbound peer");
        assert_eq!(
            right_peer.direction,
            atho_rpc::response::NetworkPeerDirection::Outbound
        );
        assert!(right_diagnostics.bytes_sent > 0);
        assert!(right_peer.bytes_sent > 0);
    }

    #[test]
    fn tcp_runtime_retries_outbound_until_peer_comes_online() {
        let reserved = TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let delayed_addr = reserved.local_addr().expect("reserved addr");
        drop(reserved);

        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        right.maintain_outbound(delayed_addr.to_string());

        // Allow at least one failed dial before the peer becomes available.
        thread::sleep(Duration::from_millis(1200));

        let left =
            TcpP2pRuntime::new_in_memory(Network::Regnet, delayed_addr.to_string()).expect("left");
        left.mine_local_block().expect("mine delayed peer block");
        let recovery_started = Instant::now();
        let delayed_target = delayed_addr.to_string();

        let recovered = condition_met_within(Duration::from_secs(60), || {
            let left_snapshot = left.snapshot();
            let right_snapshot = right.snapshot();
            ready_peer_counts(&left).0 >= 1
                && has_ready_peer(&right, &delayed_target)
                && right_snapshot.height == left_snapshot.height
                && right_snapshot.tip_hash == left_snapshot.tip_hash
                && right_snapshot.headers_synced
        });
        if !recovered {
            let left_snapshot = left.snapshot();
            let right_snapshot = right.snapshot();
            let right_peers = {
                let state = read_runtime_state(&right.state);
                state
                    .network_diagnostics()
                    .peers
                    .into_iter()
                    .map(|peer| peer.remote_addr)
                    .collect::<Vec<_>>()
            };
            panic!(
                "delayed outbound reconnect timed out: target={delayed_target} left={left_snapshot:?} left_ready={:?} right={right_snapshot:?} right_ready={:?} target_ready={} right_peers={right_peers:?}",
                ready_peer_counts(&left),
                ready_peer_counts(&right),
                has_ready_peer(&right, &delayed_target)
            );
        }
        eprintln!(
            "tcp_outbound_reconnect_ms={}",
            recovery_started.elapsed().as_millis()
        );
    }

    #[test]
    fn duplicate_outbound_attempts_do_not_remove_the_registered_session() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();

        for _ in 0..4 {
            right
                .connect_outbound(&left_addr)
                .expect("spawn duplicate outbound attempt");
        }

        wait_until(
            "one duplicate outbound attempt remains registered",
            Duration::from_secs(30),
            || {
                ready_peer_counts(&left).0 == 1
                    && ready_peer_counts(&right).1 == 1
                    && has_ready_peer(&right, &left_addr)
            },
        );
        thread::sleep(Duration::from_secs(1));
        assert!(has_ready_peer(&right, &left_addr));
        assert_eq!(ready_peer_counts(&left).0, 1);
        assert_eq!(ready_peer_counts(&right).1, 1);
    }

    #[test]
    fn tcp_runtime_penalizes_peer_health_after_disconnect() {
        let root = std::env::temp_dir().join(format!(
            "atho-p2p-disconnect-health-{}-{}",
            std::process::id(),
            unix_timestamp()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::bind_service(
            Network::Regnet,
            NodeService::try_new(NodeConfig::new(Network::Regnet)).expect("service"),
            "127.0.0.1:0",
        )
        .expect("right");
        let peer_addr = left.bind_addr().to_string();

        right
            .connect_outbound(&peer_addr)
            .expect("connect outbound");

        wait_until("peer handshake", Duration::from_secs(10), || {
            ready_peer_counts(&left).0 >= 1 && has_ready_peer(&right, &peer_addr)
        });

        {
            let mut state = right.state.write().expect("right state");
            let notice = state.p2p_disconnect_peer(
                &peer_addr,
                String::from("peer receive failed: connection reset"),
            );
            assert!(notice.is_some(), "disconnect should return a notice");
        }

        wait_until(
            "peer health updated after disconnect",
            Duration::from_secs(5),
            || {
                let mut state = right.state.write().expect("right state");
                state.p2p_peer_health(&peer_addr).is_some_and(|record| {
                    record.consecutive_failures >= 1
                        && record.quality_score < PEER_QUALITY_MAX_SCORE
                        && record.backoff_until_unix >= unix_timestamp()
                })
            },
        );
    }

    #[test]
    fn outbound_retry_delay_grows_exponentially_and_caps() {
        assert_eq!(next_outbound_retry_delay(1), Duration::from_secs(1));
        assert_eq!(next_outbound_retry_delay(2), Duration::from_secs(2));
        assert_eq!(next_outbound_retry_delay(3), Duration::from_secs(4));
        assert_eq!(next_outbound_retry_delay(4), Duration::from_secs(8));
        assert_eq!(next_outbound_retry_delay(8), Duration::from_secs(32));
    }

    #[test]
    fn outbound_retry_jitter_stays_inside_exponential_window() {
        for failures in 1..=10 {
            let ceiling = next_outbound_retry_delay(failures);
            let delay = jittered_outbound_retry_delay("203.0.113.8:8333", failures, 123_456);
            assert!(delay >= Duration::from_secs(1));
            assert!(delay <= ceiling);
        }

        let delays = (0..16)
            .map(|peer| {
                jittered_outbound_retry_delay(&format!("203.0.113.{peer}:8333"), 8, 123_456)
            })
            .collect::<BTreeSet<_>>();
        assert!(
            delays.len() > 1,
            "different peers should not retry in lockstep"
        );
    }

    #[test]
    fn outbound_backoff_is_ignored_when_node_has_no_live_peers() {
        let now = unix_timestamp();
        assert_eq!(
            outbound_backoff_wait(0, now.saturating_add(3_600), now),
            None,
            "a disconnected node must keep probing instead of sleeping through stale backoff"
        );
        assert_eq!(
            outbound_backoff_wait(1, now.saturating_add(3_600), now),
            Some(3_600)
        );
        assert_eq!(outbound_backoff_wait(1, now, now), None);
    }

    #[test]
    fn peer_inbound_stall_detection_uses_received_activity_only() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let timeout = Duration::from_secs(30);
        assert!(!peer_inbound_stalled(
            now - Duration::from_secs(29),
            now,
            timeout
        ));
        assert!(peer_inbound_stalled(
            now - Duration::from_secs(30),
            now,
            timeout
        ));
    }

    #[test]
    fn transport_availability_errors_are_not_peer_faults() {
        assert!(!tcp_error_is_peer_fault(&TcpP2pError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "route interrupted",
        ))));
        assert!(!tcp_error_is_peer_fault(&TcpP2pError::AddressResolution(
            String::from("seed.example")
        )));
        assert!(tcp_error_is_peer_fault(&TcpP2pError::Transport(
            EncryptedTransportError::UnsupportedVersion,
        )));
        assert!(!tcp_error_is_peer_fault(&TcpP2pError::Transport(
            EncryptedTransportError::RandomnessFailed,
        )));
        assert!(!tcp_error_is_peer_fault(&TcpP2pError::Identity(
            String::from("local identity key unavailable"),
        )));
        assert!(tcp_error_is_peer_fault(&TcpP2pError::PeerIdentity(
            String::from("signature verification failed"),
        )));
    }

    #[test]
    fn tcp_runtime_persists_availability_backoff_without_quality_penalty() {
        let root = std::env::temp_dir().join(format!(
            "atho-p2p-health-{}-{}",
            std::process::id(),
            unix_timestamp()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let reserved = TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let delayed_addr = reserved.local_addr().expect("reserved addr");
        drop(reserved);

        let right = TcpP2pRuntime::bind_service(
            Network::Regnet,
            NodeService::try_new(NodeConfig::new(Network::Regnet)).expect("service"),
            "127.0.0.1:0",
        )
        .expect("runtime");
        right.maintain_outbound(delayed_addr.to_string());

        wait_until(
            "peer health persisted after failures",
            Duration::from_secs(5),
            || {
                let mut state = right.state.write().expect("state");
                state
                    .p2p_peer_health(&delayed_addr.to_string())
                    .is_some_and(|record| {
                        record.consecutive_failures >= 1
                            && record.quality_score == PEER_QUALITY_MAX_SCORE
                            && record.backoff_until_unix >= unix_timestamp()
                    })
            },
        );
    }

    #[test]
    fn tcp_runtime_handshake_io_backoff_preserves_peer_quality() {
        let root = std::env::temp_dir().join(format!(
            "atho-p2p-drop-health-{}-{}",
            std::process::id(),
            unix_timestamp()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let listener = TcpListener::bind("127.0.0.1:0").expect("dropping listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let dropping_addr = listener.local_addr().expect("dropping addr");
        let stop_dropping_peer = Arc::new(AtomicBool::new(false));
        let dropping_peer_stop = Arc::clone(&stop_dropping_peer);
        let dropping_peer = thread::spawn(move || {
            while !dropping_peer_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        drop(stream);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });

        let runtime = TcpP2pRuntime::bind_service(
            Network::Regnet,
            NodeService::try_new(NodeConfig::new(Network::Regnet)).expect("service"),
            "127.0.0.1:0",
        )
        .expect("runtime");
        runtime.maintain_outbound(dropping_addr.to_string());

        wait_until(
            "transport retry backoff grows without quality penalty",
            Duration::from_secs(10),
            || {
                let mut state = runtime.state.write().expect("state");
                state
                    .p2p_peer_health(&dropping_addr.to_string())
                    .is_some_and(|record| {
                        record.consecutive_failures >= 2
                            && record.quality_score == PEER_QUALITY_MAX_SCORE
                            && record.backoff_until_unix >= unix_timestamp()
                    })
            },
        );

        drop(runtime);
        stop_dropping_peer.store(true, Ordering::Release);
        let _ = TcpStream::connect(dropping_addr);
        dropping_peer.join().expect("dropping peer join");
    }

    #[test]
    fn ready_peer_transport_resets_do_not_reduce_quality() {
        let root = std::env::temp_dir().join(format!(
            "atho-p2p-ready-reset-health-{}-{}",
            std::process::id(),
            unix_timestamp()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let _guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let (drop_ready_tx, drop_ready_rx) = std::sync::mpsc::sync_channel(1);
        let (peer_addr, stop_peer, peer_thread) =
            spawn_ready_then_drop_peer(Network::Regnet, 42, drop_ready_rx);
        let runtime = TcpP2pRuntime::bind_service(
            Network::Regnet,
            NodeService::try_new(NodeConfig::new(Network::Regnet)).expect("service"),
            "127.0.0.1:0",
        )
        .expect("runtime");
        runtime.maintain_outbound(peer_addr.to_string());

        for expected_sessions in 1..=2 {
            wait_until(
                "authenticated reconnects preserve peer quality",
                Duration::from_secs(10),
                || {
                    let mut state = runtime.state.write().expect("state");
                    state
                        .p2p_peer_health(&peer_addr.to_string())
                        .is_some_and(|record| {
                            record.successful_sessions >= expected_sessions
                                && record.consecutive_failures == 0
                                && record.quality_score == PEER_QUALITY_MAX_SCORE
                        })
                },
            );
            drop_ready_tx.send(()).expect("release ready test peer");
        }

        drop(runtime);
        stop_peer.store(true, Ordering::Release);
        let _ = TcpStream::connect(peer_addr);
        peer_thread.join().expect("ready-drop peer join");
    }

    #[test]
    fn tcp_runtime_three_nodes_follow_same_tip_after_burst_mining() {
        let leader = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("leader");
        let follower_a =
            TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("follower a");
        let follower_b =
            TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("follower b");
        let leader_addr = leader.bind_addr().to_string();

        follower_a.maintain_outbound(leader_addr.clone());
        follower_b.maintain_outbound(leader_addr.clone());

        wait_until("followers connected", Duration::from_secs(20), || {
            ready_peer_counts(&leader).0 >= 2
                && has_ready_peer(&follower_a, &leader_addr)
                && has_ready_peer(&follower_b, &leader_addr)
        });

        for _ in 0..3 {
            leader.mine_local_block().expect("mine burst block");
        }

        wait_until("followers catch burst tip", Duration::from_secs(30), || {
            let leader_snapshot = leader.snapshot();
            let a_snapshot = follower_a.snapshot();
            let b_snapshot = follower_b.snapshot();
            a_snapshot.height == leader_snapshot.height
                && b_snapshot.height == leader_snapshot.height
                && a_snapshot.tip_hash == leader_snapshot.tip_hash
                && b_snapshot.tip_hash == leader_snapshot.tip_hash
                && a_snapshot.headers_synced
                && b_snapshot.headers_synced
        });
    }

    #[test]
    fn tcp_runtime_discovers_relayed_peer_address_beyond_bootstrap() {
        let bootstrap =
            TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("bootstrap");
        let advertised_listener = TcpListener::bind("127.0.0.1:0").expect("reserve peer a addr");
        let peer_a_addr = advertised_listener
            .local_addr()
            .expect("reserved peer a addr")
            .to_string();
        drop(advertised_listener);

        let peer_a = {
            let _mode = EnvVarGuard::set_value("ATHO_P2P_ADVERTISE_MODE", "explicit");
            let _advertise = EnvVarGuard::set_value(ATHO_P2P_ADVERTISE_ADDR_ENV, &peer_a_addr);
            TcpP2pRuntime::new_in_memory(Network::Regnet, &peer_a_addr).expect("peer a")
        };
        let peer_b = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("peer b");

        peer_a.maintain_outbound(bootstrap.bind_addr().to_string());
        wait_until(
            "peer a connected to bootstrap",
            Duration::from_secs(20),
            || bootstrap.snapshot().peer_count >= 1 && peer_a.snapshot().peer_count >= 1,
        );

        peer_b.maintain_outbound(bootstrap.bind_addr().to_string());
        wait_until(
            "peer b discovered peer a beyond bootstrap",
            Duration::from_secs(40),
            || peer_b.snapshot().peer_count >= 2 && peer_a.snapshot().peer_count >= 2,
        );
    }

    #[test]
    fn payload_length_is_bounded_before_frame_allocation() {
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(&network_params(Network::Mainnet).magic);
        let oversized = network_params(Network::Mainnet)
            .limits
            .max_message_size
            .saturating_add(1);
        header[16..20].copy_from_slice(&oversized.to_le_bytes());
        assert!(matches!(
            validated_payload_len(&header, Network::Mainnet),
            Err(TcpP2pError::Codec(CodecError::PayloadTooLarge))
        ));
    }

    #[test]
    fn read_message_waits_for_slow_payload_after_header() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("listener addr");
        let message = NetworkMessage::new(Network::Regnet, MessagePayload::Ping { nonce: 42 });
        let frame = WireCodec::encode(&message).expect("encode ping");
        let expected_len = frame.len();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect");
            configure_stream(&stream, Network::Regnet).expect("configure sender");
            stream
                .write_all(&frame[..FRAME_HEADER_BYTES])
                .expect("write header");
            stream.flush().expect("flush header");
            thread::sleep(PEER_IO_POLL_INTERVAL + Duration::from_millis(50));
            stream
                .write_all(&frame[FRAME_HEADER_BYTES..])
                .expect("write payload");
            stream.flush().expect("flush payload");
        });
        let (stream, _) = listener.accept().expect("accept");
        configure_stream(&stream, Network::Regnet).expect("configure receiver");
        let mut transport = PeerTransport::Plain(stream);

        let (received, bytes) = read_message(&mut transport, Network::Regnet)
            .expect("read message")
            .expect("message");

        sender.join().expect("sender join");
        assert_eq!(bytes, expected_len);
        assert!(matches!(
            received.payload,
            MessagePayload::Ping { nonce: 42 }
        ));
    }

    #[test]
    fn established_idle_peer_does_not_hold_state_mutex() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();

        right
            .connect_outbound(&left_addr)
            .expect("connect outbound");

        wait_until("peer handshake", Duration::from_secs(10), || {
            ready_peer_counts(&left).0 >= 1 && has_ready_peer(&right, &left_addr)
        });

        // Allow the idle read path to cycle after handshake. This used to deadlock the peer
        // thread by holding the shared state mutex across the `read_message(...).network()`
        // temporary and then re-locking inside `poll_tip_announcement`.
        thread::sleep(Duration::from_millis(600));

        wait_until("state lock released", Duration::from_secs(5), || {
            right.state.try_read().is_ok()
        });
        assert!(right.snapshot().headers_synced);
    }

    #[test]
    fn silent_inbound_peer_times_out_before_handshake() {
        let runtime = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("node");
        let _silent_peer = TcpStream::connect(runtime.bind_addr()).expect("connect silent peer");

        wait_until("silent inbound accepted", Duration::from_secs(2), || {
            runtime.active_inbound_threads() == 1 && runtime.snapshot().peer_count == 0
        });

        wait_until(
            "silent inbound disconnected after handshake timeout",
            Duration::from_secs(8),
            || runtime.active_inbound_threads() == 0 && runtime.snapshot().peer_count == 0,
        );
    }

    #[test]
    fn raw_inbound_threads_are_capped_before_protocol_handshake() {
        let runtime = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("node");
        let limits = network_params(Network::Regnet).limits;
        let limit = limits.max_inbound_peers.min(limits.max_peers_per_ip);
        let mut peers = Vec::new();
        for _ in 0..(limit + 16) {
            peers.push(TcpStream::connect(runtime.bind_addr()).expect("connect raw inbound"));
        }

        wait_until("inbound slots filled", Duration::from_secs(2), || {
            runtime.active_inbound_threads() > 0
        });

        assert!(runtime.active_inbound_threads() <= limit);
        assert!(runtime.snapshot().peer_count <= limit);

        drop(peers);
        wait_until("raw inbound peers drained", Duration::from_secs(8), || {
            runtime.active_inbound_threads() == 0 && runtime.snapshot().peer_count == 0
        });
    }

    #[test]
    fn absolute_frame_deadline_rejects_continuous_slow_send() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect sender");
            for byte in 0u8..20 {
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut stream, _) = listener.accept().expect("accept sender");
        stream
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("read timeout");
        let mut frame = [0u8; 20];
        let error = read_exact_with_timeouts(
            &mut stream,
            &mut frame,
            false,
            Duration::from_millis(80),
            Duration::from_millis(70),
        )
        .expect_err("absolute deadline");
        assert!(matches!(
            error,
            TcpP2pError::Io(ref io_error) if io_error.kind() == io::ErrorKind::TimedOut
        ));
        sender.join().expect("sender join");
    }

    #[test]
    fn concurrent_handshake_slots_are_bounded_and_released() {
        let counter = Arc::new(AtomicUsize::new(0));
        let first = try_acquire_counter_slot(&counter, 2).expect("first slot");
        let second = try_acquire_counter_slot(&counter, 2).expect("second slot");
        assert!(try_acquire_counter_slot(&counter, 2).is_none());
        drop(first);
        let replacement = try_acquire_counter_slot(&counter, 2).expect("released slot");
        assert_eq!(counter.load(Ordering::Acquire), 2);
        drop((second, replacement));
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn maintainers_for_gossiped_addresses_are_finite_and_capped() {
        // FABLE-086
        assert!(!discovered_maintainer_should_exit(
            false,
            DISCOVERED_MAINTAINER_MAX_FAILURES - 1
        ));
        assert!(discovered_maintainer_should_exit(
            false,
            DISCOVERED_MAINTAINER_MAX_FAILURES
        ));
        // A peer the operator configured is retried for ever.
        assert!(!discovered_maintainer_should_exit(true, u32::MAX));

        let limits = network_params(Network::Regnet).limits;
        let cap = outbound_maintainer_limit(limits);
        assert!(cap >= limits.max_outbound_peers);
        assert!(cap <= limits.max_outbound_peers.saturating_mul(8).max(16));
    }

    #[test]
    fn stalled_inbound_handshakes_do_not_stop_outbound_connections() {
        // FABLE-075
        let network = Network::Regnet;
        let node = TcpP2pRuntime::new_in_memory(network, "127.0.0.1:0").expect("node");
        let other = TcpP2pRuntime::new_in_memory(network, "127.0.0.1:0").expect("other");
        let limit = network_params(network).limits.max_concurrent_handshakes;

        // Every inbound handshake slot is held, as it is while 16 clients
        // have said hello and then gone silent.
        let held = (0..limit)
            .map(|_| {
                try_acquire_counter_slot(&node.inbound_handshake_slots, limit)
                    .expect("inbound handshake slot")
            })
            .collect::<Vec<_>>();
        assert!(try_acquire_counter_slot(&node.inbound_handshake_slots, limit).is_none());

        node.connect_outbound(other.bind_addr().to_string())
            .expect("outbound connections have their own handshake slots");
        drop(held);
    }

    #[test]
    fn tcp_runtime_reorgs_to_longer_branch_after_reconnect() {
        let canonical =
            TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("canonical");
        let fork = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("fork");

        canonical.mine_local_block().expect("canonical block 1");
        canonical.mine_local_block().expect("canonical block 2");
        fork.mine_local_block().expect("fork block 1");
        fork.mine_local_block().expect("fork block 2");
        fork.mine_local_block().expect("fork block 3");

        fork.connect_outbound(canonical.bind_addr().to_string())
            .expect("connect outbound");

        wait_until("fork reorg", Duration::from_secs(30), || {
            let canonical_snapshot = canonical.snapshot();
            let fork_snapshot = fork.snapshot();
            canonical_snapshot.height == fork_snapshot.height
                && canonical_snapshot.tip_hash == fork_snapshot.tip_hash
                && canonical_snapshot.headers_synced
                && fork_snapshot.headers_synced
        });
    }

    #[test]
    fn tcp_runtime_relays_transactions_over_real_sockets() {
        let left = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("left");
        let right = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("right");
        let left_addr = left.bind_addr().to_string();
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Regnet);

        for runtime in [&left, &right] {
            let mut state = runtime.state.write().expect("runtime state");
            state.sandbox_with_node_mut(|node| {
                node.dev_seed_chainstate(
                    6,
                    node.tip_hash(),
                    [UtxoEntry::new(
                        Network::Regnet,
                        seed_txid,
                        0,
                        seed_value,
                        seed_script.clone(),
                        0,
                        false,
                    )],
                )
                .expect("seed chainstate");
            });
        }

        right
            .connect_outbound(&left_addr)
            .expect("connect outbound");

        wait_until("peer handshake", Duration::from_secs(10), || {
            ready_peer_counts(&left).0 >= 1 && has_ready_peer(&right, &left_addr)
        });

        let relayed_at = Instant::now();
        let transaction = crate::dev::signed_spend_transaction(
            Network::Regnet,
            seed_txid,
            seed_value,
            seed_script,
        )
        .expect("signed transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        let response = {
            let mut state = left.state.write().expect("left state");
            state.handle_mut(RpcRequest::SubmitTransaction {
                transaction: transaction.clone(),
                fee_atoms,
            })
        };
        assert!(
            matches!(response, RpcResponse::TransactionSubmitted(submitted) if submitted == txid),
            "unexpected submit response: {response:?}"
        );

        wait_until("relayed transaction", Duration::from_secs(10), || {
            let left_has_tx = {
                let state = left.state.read().expect("left state");
                state.p2p_mempool_txids().contains(&txid)
            };
            let right_has_tx = {
                let state = right.state.read().expect("right state");
                state.p2p_mempool_txids().contains(&txid)
            };
            left_has_tx && right_has_tx
        });
        eprintln!(
            "tcp_transaction_relay_ms={}",
            relayed_at.elapsed().as_millis()
        );
    }

    #[test]
    fn mempool_announcements_wait_until_public_node_has_ready_peer() {
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Testnet,
        ))));
        let (seed_txid, seed_value, seed_script) = crate::dev::seed_utxo(Network::Testnet);
        let transaction = crate::dev::signed_spend_transaction(
            Network::Testnet,
            seed_txid,
            seed_value,
            seed_script.clone(),
        )
        .expect("signed transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Testnet, &transaction);
        {
            let mut state = service.write().expect("service lock");
            state.start();
            state.sandbox_with_node_mut(|node| {
                node.dev_seed_chainstate(
                    6,
                    node.tip_hash(),
                    [UtxoEntry::new(
                        Network::Testnet,
                        seed_txid,
                        0,
                        seed_value,
                        seed_script.clone(),
                        0,
                        false,
                    )],
                )
                .expect("seed chainstate");
                node.submit_transaction(crate::mempool::MempoolEntry::new(transaction, fee_atoms))
                    .expect("submit tx");
            });
            assert!(state.p2p_mempool_txids().contains(&txid));
            assert!(!state.p2p_transaction_relay_ready());
        }

        let mut relay_cursor = Some(1);
        assert!(poll_mempool_announcements(&service, &mut relay_cursor).is_none());
        assert!(
            relay_cursor.is_none(),
            "stale relay cursor must clear so txids rebroadcast after sync catches up"
        );
    }

    #[test]
    fn mempool_announcements_send_only_new_txids_after_first_inventory() {
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Regnet,
        ))));
        let first_seed = crate::dev::seed_utxo(Network::Regnet);
        let second_seed = (
            [0x34; 48],
            first_seed.1,
            crate::dev::locking_script_for_seed(Network::Regnet, [0x34; 48]),
        );
        let first_tx = crate::dev::signed_spend_transaction(
            Network::Regnet,
            first_seed.0,
            first_seed.1,
            first_seed.2.clone(),
        )
        .expect("first signed transaction");
        let second_tx = crate::dev::signed_spend_transaction(
            Network::Regnet,
            second_seed.0,
            second_seed.1,
            second_seed.2.clone(),
        )
        .expect("second signed transaction");
        let first_txid = first_tx.txid();
        let second_txid = second_tx.txid();
        let first_fee = minimum_required_fee_atoms(Network::Regnet, &first_tx);
        let second_fee = minimum_required_fee_atoms(Network::Regnet, &second_tx);
        {
            let mut state = service.write().expect("service lock");
            state.start();
            state.sandbox_with_node_mut(|node| {
                node.dev_seed_chainstate(
                    6,
                    node.tip_hash(),
                    [
                        UtxoEntry::new(
                            Network::Regnet,
                            first_seed.0,
                            0,
                            first_seed.1,
                            first_seed.2.clone(),
                            0,
                            false,
                        ),
                        UtxoEntry::new(
                            Network::Regnet,
                            second_seed.0,
                            0,
                            second_seed.1,
                            second_seed.2.clone(),
                            0,
                            false,
                        ),
                    ],
                )
                .expect("seed chainstate");
                node.submit_transaction(crate::mempool::MempoolEntry::new(first_tx, first_fee))
                    .expect("submit first tx");
            });
        }

        let mut relay_cursor = None;
        let first =
            poll_mempool_announcements(&service, &mut relay_cursor).expect("first inventory");
        assert_eq!(inventory_txids(&first.messages), vec![first_txid]);
        relay_cursor = Some(first.next_cursor);

        {
            let mut state = service.write().expect("service lock");
            state.sandbox_with_node_mut(|node| {
                node.submit_transaction(crate::mempool::MempoolEntry::new(second_tx, second_fee))
                    .expect("submit second tx");
            });
        }

        let second =
            poll_mempool_announcements(&service, &mut relay_cursor).expect("second inventory");
        assert_eq!(inventory_txids(&second.messages), vec![second_txid]);
        relay_cursor = Some(second.next_cursor);
        assert!(poll_mempool_announcements(&service, &mut relay_cursor).is_none());
    }

    #[test]
    fn pending_peer_announcements_flush_without_an_idle_socket_timeout() {
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Regnet,
        ))));
        let peer_id = "127.0.0.1:31999";
        let seed = crate::dev::seed_utxo(Network::Regnet);
        let transaction =
            crate::dev::signed_spend_transaction(Network::Regnet, seed.0, seed.1, seed.2.clone())
                .expect("signed transaction");
        let txid = transaction.txid();
        let fee = minimum_required_fee_atoms(Network::Regnet, &transaction);
        {
            let mut state = service.write().expect("service lock");
            state.start();
            state.sandbox_with_node_mut(|node| {
                node.dev_seed_chainstate(
                    6,
                    node.tip_hash(),
                    [UtxoEntry::new(
                        Network::Regnet,
                        seed.0,
                        0,
                        seed.1,
                        seed.2.clone(),
                        0,
                        false,
                    )],
                )
                .expect("seed chainstate");
                node.submit_transaction(crate::mempool::MempoolEntry::new(transaction, fee))
                    .expect("submit tx");
            });
            state
                .p2p_open_outbound(peer_id)
                .expect("open outbound peer");
            state
                .p2p_receive(peer_id, test_version_message(Network::Regnet, 0))
                .expect("receive peer version");
            state
                .p2p_receive(
                    peer_id,
                    NetworkMessage::new(Network::Regnet, MessagePayload::Verack),
                )
                .expect("receive peer verack");
            assert!(state.p2p_transaction_relay_ready());
            assert!(state.p2p_peer_selected_for_transaction_relay(peer_id));
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("relay listener");
        let receiver_stream =
            TcpStream::connect(listener.local_addr().unwrap()).expect("connect relay receiver");
        let (sender_stream, _) = listener.accept().expect("accept relay sender");
        configure_stream(&receiver_stream, Network::Regnet).expect("configure receiver");
        configure_stream(&sender_stream, Network::Regnet).expect("configure sender");
        let mut receiver = PeerTransport::Plain(receiver_stream);
        let mut sender = PeerTransport::Plain(sender_stream);
        let limits = network_params(Network::Regnet).limits;
        let mut outbound_queue = PrioritizedOutboundQueue::new(limits);
        let mut performance = PeerSessionPerformance::default();
        let mut resource_budget = PeerResourceBudget::new(limits);
        let node_resource_budget = Arc::new(Mutex::new(PeerResourceBudget::new(
            global_resource_limits(limits),
        )));
        let mut last_announced_tip = read_runtime_state(&service).tip_hash();
        let mut mempool_relay_cursor = None;
        let mut pending_deadline = None;

        let bytes_sent = flush_pending_peer_announcements(
            &service,
            &mut sender,
            peer_id,
            &mut last_announced_tip,
            &mut mempool_relay_cursor,
            &mut pending_deadline,
            Duration::ZERO,
            &mut outbound_queue,
            &mut performance,
            &mut resource_budget,
            &node_resource_budget,
            limits,
        )
        .expect("flush pending announcements");

        assert!(bytes_sent > 0);
        let message = read_message(&mut receiver, Network::Regnet)
            .expect("read relayed inventory")
            .expect("inventory message")
            .0;
        assert_eq!(inventory_txids(&[message]), vec![txid]);
    }

    #[test]
    fn mempool_announcements_batch_until_privacy_deadline() {
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Regnet,
        ))));
        let seed = crate::dev::seed_utxo(Network::Regnet);
        let transaction =
            crate::dev::signed_spend_transaction(Network::Regnet, seed.0, seed.1, seed.2.clone())
                .expect("signed transaction");
        let txid = transaction.txid();
        let fee = minimum_required_fee_atoms(Network::Regnet, &transaction);
        {
            let mut state = service.write().expect("service lock");
            state.start();
            state.sandbox_with_node_mut(|node| {
                node.dev_seed_chainstate(
                    6,
                    node.tip_hash(),
                    [UtxoEntry::new(
                        Network::Regnet,
                        seed.0,
                        0,
                        seed.1,
                        seed.2.clone(),
                        0,
                        false,
                    )],
                )
                .expect("seed chainstate");
                node.submit_transaction(crate::mempool::MempoolEntry::new(transaction, fee))
                    .expect("submit tx");
            });
        }

        let mut relay_cursor = None;
        let mut pending_deadline = None;
        assert!(poll_mempool_announcements_with_privacy(
            &service,
            &mut relay_cursor,
            &mut pending_deadline,
            Duration::from_millis(30),
        )
        .is_none());
        assert!(pending_deadline.is_some());
        assert!(relay_cursor.is_none());

        thread::sleep(Duration::from_millis(40));
        let pending = poll_mempool_announcements_with_privacy(
            &service,
            &mut relay_cursor,
            &mut pending_deadline,
            Duration::from_millis(30),
        )
        .expect("batched inventory");
        assert_eq!(inventory_txids(&pending.messages), vec![txid]);
        assert!(pending_deadline.is_none());
        assert!(relay_cursor.is_none());
        relay_cursor = Some(pending.next_cursor);
        assert!(poll_mempool_announcements(&service, &mut relay_cursor).is_none());
    }

    fn inventory_txids(messages: &[NetworkMessage]) -> Vec<[u8; 48]> {
        messages
            .iter()
            .flat_map(|message| match &message.payload {
                MessagePayload::Inv { inventory } => inventory
                    .iter()
                    .filter(|item| item.kind == InventoryKind::Transaction)
                    .map(|item| item.hash.0)
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }

    #[test]
    fn tip_announcements_do_not_forget_tip_while_relay_gated() {
        let service = Arc::new(RwLock::new(NodeService::new_ephemeral(NodeConfig::new(
            Network::Regnet,
        ))));
        let initial_tip = {
            let state = service.read().expect("service lock");
            state.tip_hash()
        };
        let mut last_announced_tip = [0x99; 48];

        assert!(poll_tip_announcements(&service, last_announced_tip, true).is_none());
        assert_eq!(
            last_announced_tip, [0x99; 48],
            "relay-gated peers must not mark a tip announced before any message is sent"
        );

        let mined_tip = {
            let mut state = service.write().expect("service lock");
            state.start();
            state.p2p_mine_local_block().expect("mine local block")
        };

        let pending = poll_tip_announcements(&service, last_announced_tip, true)
            .expect("tip announcement after relay becomes ready");
        assert!(!pending.messages.is_empty());
        assert!(pending
            .messages
            .iter()
            .all(|message| matches!(message.payload, MessagePayload::CompactBlock(_))));
        last_announced_tip = pending.tip_hash;
        let inventory = poll_tip_announcements(&service, initial_tip, false)
            .expect("inventory fallback for a non-compact relay peer");
        assert!(inventory
            .messages
            .iter()
            .all(|message| matches!(message.payload, MessagePayload::Inv { .. })));
        assert_ne!(initial_tip, mined_tip);
        assert_eq!(last_announced_tip, mined_tip);
    }

    #[test]
    fn tcp_runtime_25_node_cluster_converges_restarts_and_recovers() {
        let started = Instant::now();
        let leader = TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("leader");
        let leader_addr = leader.bind_addr().to_string();
        let mut followers = Vec::new();

        for _ in 0..24 {
            let follower =
                TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("follower");
            follower.maintain_outbound(leader_addr.clone());
            followers.push(follower);
        }

        let connected = condition_met_within(Duration::from_secs(120), || {
            ready_peer_counts(&leader).0 >= followers.len()
                && followers
                    .iter()
                    .all(|follower| has_ready_peer(follower, &leader_addr))
        });
        if !connected {
            let follower_statuses = followers
                .iter()
                .map(|follower| {
                    let health = write_runtime_state(&follower.state)
                        .p2p_peer_health(&leader_addr)
                        .map(|health| {
                            (
                                health.consecutive_failures,
                                health.last_failure_unix,
                                health.backoff_until_unix,
                            )
                        });
                    (
                        ready_peer_counts(follower),
                        has_ready_peer(follower, &leader_addr),
                        follower.handshake_slots.load(Ordering::Acquire),
                        health,
                    )
                })
                .collect::<Vec<_>>();
            panic!(
                "timed out waiting for encrypted cluster: leader_ready={:?} leader_handshakes={} leader_inbound={} follower_statuses={follower_statuses:?}",
                ready_peer_counts(&leader),
                leader.handshake_slots.load(Ordering::Acquire),
                leader.active_inbound_threads(),
            );
        }

        for _ in 0..3 {
            leader.mine_local_block().expect("mine cluster block");
        }

        wait_until(
            "encrypted cluster synchronized",
            Duration::from_secs(90),
            || {
                let leader_snapshot = leader.snapshot();
                followers.iter().all(|follower| {
                    let snapshot = follower.snapshot();
                    snapshot.height == leader_snapshot.height
                        && snapshot.tip_hash == leader_snapshot.tip_hash
                        && snapshot.headers_synced
                })
            },
        );

        let restart_targets: Vec<_> = followers.drain(0..5).collect();
        drop(restart_targets);

        wait_until("cluster shrink", Duration::from_secs(30), || {
            ready_peer_counts(&leader).0 == followers.len()
        });

        let mut restarted_followers = Vec::new();
        for _ in 0..5 {
            let follower =
                TcpP2pRuntime::new_in_memory(Network::Regnet, "127.0.0.1:0").expect("restart");
            follower.maintain_outbound(leader_addr.clone());
            restarted_followers.push(follower);
        }

        wait_until(
            "encrypted cluster restored",
            Duration::from_secs(90),
            || {
                let leader_snapshot = leader.snapshot();
                ready_peer_counts(&leader).0 >= followers.len() + restarted_followers.len()
                    && followers
                        .iter()
                        .chain(restarted_followers.iter())
                        .all(|follower| {
                            let snapshot = follower.snapshot();
                            has_ready_peer(follower, &leader_addr)
                                && snapshot.height == leader_snapshot.height
                                && snapshot.tip_hash == leader_snapshot.tip_hash
                                && snapshot.headers_synced
                        })
            },
        );

        eprintln!(
            "tcp_cluster_25_nodes startup_ms={} height={} peer_count={}",
            started.elapsed().as_millis(),
            leader.snapshot().height,
            leader.snapshot().peer_count
        );
    }

    #[test]
    fn peer_auth_deadline_also_bounds_a_frame_whose_body_never_arrives() {
        // FABLE-067: a peer that sends a frame header claiming a body and
        // then goes quiet used to be held under the 120 s frame stall
        // timeout instead of the peer-auth deadline.
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let receiver_stream =
            TcpStream::connect(listener.local_addr().unwrap()).expect("connect receiver");
        let (mut sender_stream, _) = listener.accept().expect("accept sender");
        configure_stream(&receiver_stream, Network::Regnet).expect("configure receiver");
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(&network_params(Network::Regnet).magic);
        header[16..20].copy_from_slice(&1_000u32.to_le_bytes());
        sender_stream.write_all(&header).expect("write header");
        sender_stream.flush().expect("flush header");

        let mut receiver = PeerTransport::Plain(receiver_stream);
        let started = Instant::now();
        let result =
            read_peer_auth_message(&mut receiver, Network::Regnet, Duration::from_millis(400));
        let waited = started.elapsed();
        assert!(result.is_err(), "a withheld frame body must fail peer-auth");
        assert!(
            waited < Duration::from_secs(5),
            "peer-auth waited {waited:?} for a withheld frame body; deadline was 400 ms"
        );
        drop(sender_stream);
    }
    #[test]
    fn peer_auth_step_refuses_a_block_sized_frame_without_reading_it() {
        // FABLE-083
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let receiver_stream =
            TcpStream::connect(listener.local_addr().unwrap()).expect("connect receiver");
        let (mut sender_stream, _) = listener.accept().expect("accept sender");
        configure_stream(&receiver_stream, Network::Regnet).expect("configure receiver");
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(&network_params(Network::Regnet).magic);
        header[16..20].copy_from_slice(&12_000_000u32.to_le_bytes());
        sender_stream.write_all(&header).expect("write header");
        sender_stream.flush().expect("flush header");

        let mut receiver = PeerTransport::Plain(receiver_stream);
        let started = Instant::now();
        let error = read_peer_auth_message(&mut receiver, Network::Regnet, Duration::from_secs(20))
            .expect_err("a 12 MB frame is not a peer-auth message");
        assert!(
            error.to_string().contains("limit for this handshake step"),
            "unexpected error: {error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the frame must be refused from its header, not waited for"
        );
        drop(sender_stream);
    }
}

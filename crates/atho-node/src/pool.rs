// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Encrypted, authenticated mining-pool wire protocol and share accounting.

use crate::node_identity::NodeIdentity;
use atho_core::block::Block;
use atho_core::consensus::pow;
use atho_core::network::Network;
use atho_p2p::encrypted_transport::{
    EncryptedTransport, CLIENT_HELLO_BYTES, ENCRYPTED_RECORD_HEADER_BYTES, SERVER_HELLO_BYTES,
};
use atho_p2p::node_identity::{node_identity_id_hex, verify_peer_auth, TransportAuthRole};
use atho_p2p::protocol::PeerAuthMessage;
use atho_rpc::command::CommandInvocation;
use atho_rpc::request::RpcRequest;
use atho_rpc::response::{BlockTemplate, RpcResponse};
use atho_rpc::transport::RpcClient;
use atho_storage::settlement::PartialWorkReceipt;
use bincode::Options;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::{Digest, Sha3_384};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ATHO_POOL_PROTOCOL_VERSION: u16 = 1;
const MAX_POOL_MESSAGE_BYTES: usize = atho_core::constants::MAX_BLOCK_SERIALIZED_BYTES + (1 << 20);
const MAX_WORKER_NAME_BYTES: usize = 96;
const MAX_TOKEN_BYTES: usize = 256;
const PARTIAL_WORK_RECEIPT_MIN_INTERVAL_SECS: u64 = 10;
const MAX_POOL_CONNECTIONS: usize = 128;
const MAX_POOL_CONNECTIONS_PER_IP: usize = 8;
const MAX_POOL_HANDSHAKES: usize = 16;
const MAX_POOL_DUPLICATE_SHARES: usize = 100_000;
const MAX_POOL_LEDGER_WORKERS: usize = 10_000;
const POOL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const POOL_MESSAGE_TIMEOUT: Duration = Duration::from_secs(120);
/// An unauthenticated worker must send `Authorize` this quickly.
const POOL_AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(10);
/// Encrypted record cap for the first (`Authorize`) message: a 96-byte
/// worker name and 256-byte token fit with ample room for framing.
const MAX_POOL_AUTHORIZE_RECORD_BYTES: usize = 2 * 1024;
const POOL_IO_POLL_INTERVAL: Duration = Duration::from_millis(100);
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PoolRequest {
    Authorize {
        version: u16,
        worker: String,
        token: String,
    },
    GetJob,
    SubmitShare {
        job_id: String,
        nonce: u64,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum PoolResponse {
    Authorized {
        version: u16,
        worker: String,
    },
    Job(PoolJob),
    JobCancelled {
        job_id: String,
        reason: String,
    },
    ShareAccepted {
        job_id: String,
        block_candidate: bool,
        credited_shares: u64,
    },
    Rejected {
        code: String,
        message: String,
    },
    Pong,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PoolServerAuth {
    version: u16,
    auth: PeerAuthMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolJob {
    pub version: u16,
    pub job_id: String,
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub network_target: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub share_target: [u8; 48],
    pub nonce_start: u64,
    pub nonce_end: u64,
    pub block: Block,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerAccount {
    pub accepted_shares: u64,
    pub block_candidates: u64,
    pub last_share_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PoolLedger {
    pub workers: BTreeMap<String, WorkerAccount>,
}

#[derive(Debug, Clone)]
pub struct PoolServerConfig {
    pub network: Network,
    pub pool_id: String,
    pub listen_addr: String,
    pub authentication_token: String,
    pub share_target: [u8; 48],
    pub ledger_path: PathBuf,
    pub rpc_client: RpcClient,
}

#[derive(Debug)]
struct PoolState {
    ledger: PoolLedger,
    duplicate_shares: HashSet<(String, String, u64)>,
    duplicate_share_order: VecDeque<(String, String, u64)>,
    active_jobs: HashSet<String>,
    next_nonce_partition: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShareAdmission {
    Unique,
    Duplicate,
    Capacity,
}

#[derive(Debug, Default)]
struct PoolAdmissionState {
    total: usize,
    per_ip: BTreeMap<IpAddr, usize>,
}

pub fn share_target_from_leading_zero_bits(bits: u16) -> Result<[u8; 48], String> {
    if bits > 383 {
        return Err("share difficulty must be between 0 and 383 leading zero bits".to_string());
    }
    let mut target = [0xff; 48];
    let full = usize::from(bits / 8);
    let partial = (bits % 8) as u8;
    target[..full].fill(0);
    if partial != 0 {
        target[full] = 0xff >> partial;
    }
    Ok(target)
}

pub fn pool_server_identity_id(network: Network) -> Result<String, String> {
    NodeIdentity::load_or_create(network).map(|identity| identity.id_hex())
}

pub fn derive_worker_credential(master_secret: &str, worker: &str) -> Result<String, String> {
    if !(16..=MAX_TOKEN_BYTES).contains(&master_secret.len()) {
        return Err("pool master secret must contain 16-256 bytes".to_string());
    }
    if !valid_worker_name(worker) {
        return Err("invalid pool worker name".to_string());
    }
    let mut mac = HmacSha256::new_from_slice(master_secret.as_bytes())
        .map_err(|_| "invalid pool master secret".to_string())?;
    mac.update(b"ATHO_POOL_WORKER_CREDENTIAL_V1");
    mac.update(&(worker.len() as u32).to_le_bytes());
    mac.update(worker.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn run_pool_server(config: PoolServerConfig) -> Result<(), String> {
    validate_server_config(&config)?;
    let identity = Arc::new(NodeIdentity::load_or_create(config.network)?);
    let listener = TcpListener::bind(&config.listen_addr)
        .map_err(|err| format!("cannot bind pool listener {}: {err}", config.listen_addr))?;
    let mut partition_bytes = [0u8; 4];
    getrandom::getrandom(&mut partition_bytes)
        .map_err(|err| format!("cannot initialize pool nonce allocator: {err}"))?;
    let state = Arc::new(Mutex::new(PoolState {
        ledger: load_ledger(&config.ledger_path)?,
        duplicate_shares: HashSet::new(),
        duplicate_share_order: VecDeque::new(),
        active_jobs: HashSet::new(),
        next_nonce_partition: u32::from_le_bytes(partition_bytes),
    }));
    let admission = Arc::new(Mutex::new(PoolAdmissionState::default()));
    let handshake_slots = Arc::new(AtomicUsize::new(0));
    let _ = crate::dev::append_log(
        "pool",
        &format!("pool Falcon server identity={}", identity.id_hex()),
    );
    let config = Arc::new(config);
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(err) => {
                let _ = crate::dev::append_log("pool", &format!("accept failed error={err}"));
                continue;
            }
        };
        // FABLE-085: a socket that was reset between accept and this call
        // has no peer address. That is one bad connection, not a reason to
        // stop serving every worker.
        let remote_ip = match stream.peer_addr() {
            Ok(address) => address.ip(),
            Err(err) => {
                let _ = crate::dev::append_log(
                    "pool",
                    &format!("cannot identify pool peer, dropping connection error={err}"),
                );
                continue;
            }
        };
        let Some(connection_slot) = acquire_pool_connection(&admission, remote_ip) else {
            drop(stream);
            continue;
        };
        let Some(handshake_slot) = acquire_pool_counter(&handshake_slots, MAX_POOL_HANDSHAKES)
        else {
            drop(connection_slot);
            drop(stream);
            continue;
        };
        let config = Arc::clone(&config);
        let state = Arc::clone(&state);
        let identity = Arc::clone(&identity);
        // A failed spawn drops the closure, which closes the socket and
        // releases both slots. The listener keeps running.
        if let Err(err) = thread::Builder::new()
            .name("atho-pool-worker".to_string())
            .spawn(move || {
                let _connection_slot = connection_slot;
                if let Err(err) = serve_worker(stream, &config, &state, &identity, handshake_slot) {
                    let _ =
                        crate::dev::append_log("pool", &format!("worker disconnected error={err}"));
                }
            })
        {
            let _ = crate::dev::append_log("pool", &format!("cannot spawn pool worker: {err}"));
        }
    }
    Ok(())
}

fn validate_server_config(config: &PoolServerConfig) -> Result<(), String> {
    if config.authentication_token.len() < 16 || config.authentication_token.len() > MAX_TOKEN_BYTES
    {
        return Err("pool token must contain 16-256 bytes".to_string());
    }
    if config.pool_id.is_empty()
        || config.pool_id.len() > atho_storage::settlement::MAX_WORK_ID_BYTES
        || !config
            .pool_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-/".contains(&byte))
    {
        return Err("pool id must contain only safe identifier characters".to_string());
    }
    if config.share_target < atho_core::consensus::pow::initial_target_for_network(config.network) {
        return Err("share target cannot be harder than the initial network target".to_string());
    }
    Ok(())
}

fn serve_worker(
    stream: TcpStream,
    config: &PoolServerConfig,
    state: &Arc<Mutex<PoolState>>,
    identity: &NodeIdentity,
    handshake_slot: PoolCounterGuard,
) -> Result<(), String> {
    let mut channel = EncryptedPoolChannel::accept(stream, config.network, identity)?;
    drop(handshake_slot);
    // An unauthenticated worker gets a short deadline and a small budget for
    // its first message, so it cannot hold a connection slot for the full
    // message timeout or push a block-sized record before authenticating.
    let first = channel.receive_bounded(POOL_AUTHORIZE_TIMEOUT, MAX_POOL_AUTHORIZE_RECORD_BYTES)?;
    let worker = match first {
        PoolRequest::Authorize {
            version,
            worker,
            token,
        } if version == ATHO_POOL_PROTOCOL_VERSION
            && valid_worker_name(&worker)
            && authenticate_worker_token(&config.authentication_token, &worker, &token) =>
        {
            worker
        }
        PoolRequest::Authorize { .. } => {
            channel.send(&PoolResponse::Rejected {
                code: "AUTH_FAILED".to_string(),
                message: "worker authentication failed".to_string(),
            })?;
            return Err("worker authentication failed".to_string());
        }
        _ => return Err("authorization must be the first pool message".to_string()),
    };
    channel.send(&PoolResponse::Authorized {
        version: ATHO_POOL_PROTOCOL_VERSION,
        worker: worker.clone(),
    })?;
    let mut current_job: Option<PoolJob> = None;
    let mut active_job = PoolJobLease::new(Arc::clone(state));
    let mut last_receipt_unix = 0u64;
    loop {
        match channel.receive()? {
            PoolRequest::GetJob => {
                let partition = {
                    let mut guard = state
                        .lock()
                        .map_err(|_| "pool state lock poisoned".to_string())?;
                    let partition = guard.next_nonce_partition;
                    guard.next_nonce_partition = guard.next_nonce_partition.wrapping_add(1);
                    partition
                };
                let next = personalize_job(
                    pool_job(&config.rpc_client, config.share_target)?,
                    &worker,
                    partition,
                );
                active_job.replace(next.job_id.clone())?;
                if let Some(previous) = current_job.replace(next.clone()) {
                    if previous.job_id != next.job_id {
                        channel.send(&PoolResponse::JobCancelled {
                            job_id: previous.job_id,
                            reason: "fresh nonce range or updated chain template".to_string(),
                        })?;
                    }
                }
                channel.send(&PoolResponse::Job(next))?;
            }
            PoolRequest::SubmitShare { job_id, nonce } => {
                let Some(job) = current_job.as_ref() else {
                    channel.send(&rejection(
                        "NO_JOB",
                        "request a job before submitting a share",
                    ))?;
                    continue;
                };
                if job.job_id != job_id {
                    channel.send(&rejection("STALE_JOB", "job was cancelled or replaced"))?;
                    continue;
                }
                if nonce < job.nonce_start || nonce > job.nonce_end {
                    channel.send(&rejection(
                        "NONCE_RANGE",
                        "share nonce is outside this worker's assigned range",
                    ))?;
                    continue;
                }
                let mut candidate = job.block.clone();
                candidate.header.nonce = nonce;
                let hash = candidate.header.block_hash();
                if !pow::meets_target(&hash, &job.share_target) {
                    channel.send(&rejection(
                        "LOW_DIFFICULTY",
                        "share does not meet its target",
                    ))?;
                    continue;
                }
                if !job_is_current(&config.rpc_client, job)? {
                    let stale_job_id = job.job_id.clone();
                    current_job = None;
                    active_job.clear()?;
                    channel.send(&rejection(
                        "STALE_JOB",
                        "job parent is no longer the active chain tip",
                    ))?;
                    let _ = crate::dev::append_log(
                        "pool",
                        &format!("rejected stale share worker={worker} job={stale_job_id}"),
                    );
                    continue;
                }
                let accepted_at_unix = unix_time();
                let share_key = (worker.clone(), job_id.clone(), nonce);
                let share_admission = {
                    let mut guard = state
                        .lock()
                        .map_err(|_| "pool state lock poisoned".to_string())?;
                    record_unique_share(&mut guard, share_key)
                };
                match share_admission {
                    ShareAdmission::Unique => {}
                    ShareAdmission::Duplicate => {
                        channel
                            .send(&rejection("DUPLICATE_SHARE", "share was already submitted"))?;
                        continue;
                    }
                    ShareAdmission::Capacity => {
                        current_job = None;
                        active_job.clear()?;
                        channel.send(&rejection(
                            "SHARE_LIMIT",
                            "job share-history limit reached; request a fresh job",
                        ))?;
                        continue;
                    }
                }
                let block_candidate = pow::meets_target(&hash, &job.network_target);
                if block_candidate {
                    match config
                        .rpc_client
                        .call(&RpcRequest::SubmitBlock(candidate.clone()))
                    {
                        Ok(RpcResponse::BlockSubmitted { accepted: true, .. }) => {}
                        Ok(RpcResponse::BlockSubmitted {
                            accepted: false, ..
                        }) => {
                            channel.send(&rejection(
                                "STALE_JOB",
                                "node rejected the block candidate",
                            ))?;
                            current_job = None;
                            active_job.clear()?;
                            continue;
                        }
                        Ok(RpcResponse::Error(err)) => {
                            return Err(format!("node rejected candidate: {err}"))
                        }
                        Ok(_) => {
                            return Err(
                                "node returned an unexpected submitblock response".to_string()
                            )
                        }
                        Err(err) => return Err(format!("node submitblock failed: {err}")),
                    }
                }
                let Some(credited_shares) = credit_validated_share(
                    state,
                    &config.ledger_path,
                    &worker,
                    accepted_at_unix,
                    block_candidate,
                )?
                else {
                    channel.send(&rejection(
                        "WORKER_LIMIT",
                        "pool worker ledger capacity reached",
                    ))?;
                    continue;
                };
                if should_submit_partial_work_receipt(
                    accepted_at_unix,
                    last_receipt_unix,
                    block_candidate,
                ) {
                    submit_partial_work_receipt(
                        config,
                        &worker,
                        &candidate,
                        job.share_target,
                        hash,
                    );
                    last_receipt_unix = accepted_at_unix;
                }
                channel.send(&PoolResponse::ShareAccepted {
                    job_id,
                    block_candidate,
                    credited_shares,
                })?;
            }
            PoolRequest::Ping => channel.send(&PoolResponse::Pong)?,
            PoolRequest::Authorize { .. } => channel.send(&rejection(
                "ALREADY_AUTHORIZED",
                "connection is already authorized",
            ))?,
        }
    }
}

fn should_submit_partial_work_receipt(
    now_unix: u64,
    last_receipt_unix: u64,
    block_candidate: bool,
) -> bool {
    block_candidate
        || last_receipt_unix == 0
        || now_unix.saturating_sub(last_receipt_unix) >= PARTIAL_WORK_RECEIPT_MIN_INTERVAL_SECS
}

fn submit_partial_work_receipt(
    config: &PoolServerConfig,
    worker: &str,
    candidate: &Block,
    share_target: [u8; 48],
    share_hash: [u8; 48],
) {
    let observed_at_unix = unix_time();
    let mut worker_digest = Sha3_384::new();
    worker_digest.update(b"ATHO_POOL_WORKER_FINGERPRINT_V1");
    worker_digest.update(worker.as_bytes());
    let worker_digest = worker_digest.finalize();
    let receipt = PartialWorkReceipt {
        sequence: 0,
        receipt_version: 1,
        observed_at_unix,
        expires_at_unix: observed_at_unix
            .saturating_add(crate::settlement::PARTIAL_WORK_RECEIPT_TTL_SECS),
        network: config.network,
        pool_id: config.pool_id.clone(),
        worker_fingerprint: hex::encode(&worker_digest[..12]),
        header: candidate.header.clone(),
        share_target,
        share_hash,
    };
    let Ok(receipt_json) = serde_json::to_string(&receipt) else {
        return;
    };
    let response = config
        .rpc_client
        .call(&RpcRequest::ExecuteCommand(CommandInvocation::new(
            "submitworkreceipt",
            vec![receipt_json],
        )));
    if !matches!(response, Ok(RpcResponse::Command(_))) {
        let _ = crate::dev::append_log("pool", "node did not accept advisory partial-work receipt");
    }
}

fn pool_job(client: &RpcClient, share_target: [u8; 48]) -> Result<PoolJob, String> {
    let template = match client.call(&RpcRequest::GetBlockTemplate) {
        Ok(RpcResponse::BlockTemplate(template)) => template,
        Ok(RpcResponse::Error(err)) => return Err(err.to_string()),
        Ok(_) => return Err("node returned an unexpected template response".to_string()),
        Err(err) => return Err(err.to_string()),
    };
    Ok(job_from_template(template, share_target))
}

pub fn job_from_template(template: BlockTemplate, share_target: [u8; 48]) -> PoolJob {
    let mut digest = Sha3_384::new();
    digest.update(template.block.header.canonical_bytes_without_nonce());
    digest.update(template.block.header.merkle_root);
    digest.update(template.block.header.witness_root);
    let job_id = hex::encode(digest.finalize());
    PoolJob {
        version: ATHO_POOL_PROTOCOL_VERSION,
        job_id,
        height: template.height,
        previous_block_hash: template.previous_block_hash,
        network_target: template.target,
        share_target,
        nonce_start: 0,
        nonce_end: u64::MAX,
        block: template.block,
    }
}

fn personalize_job(mut job: PoolJob, worker: &str, nonce_partition: u32) -> PoolJob {
    let mut digest = Sha3_384::new();
    digest.update(b"ATHO_POOL_WORKER_JOB_V1");
    digest.update(job.job_id.as_bytes());
    digest.update(worker.as_bytes());
    digest.update(nonce_partition.to_le_bytes());
    let identity = digest.finalize();
    let prefix = u64::from(nonce_partition) << 32;
    job.nonce_start = prefix;
    job.nonce_end = prefix | u32::MAX as u64;
    job.job_id = hex::encode(identity);
    job
}

fn authenticate_token(expected: &str, supplied: &str) -> bool {
    let Ok(mut expected_mac) = HmacSha256::new_from_slice(b"ATHO_POOL_AUTH_V1") else {
        return false;
    };
    expected_mac.update(expected.as_bytes());
    let expected_tag = expected_mac.finalize().into_bytes();
    let Ok(mut supplied_mac) = HmacSha256::new_from_slice(b"ATHO_POOL_AUTH_V1") else {
        return false;
    };
    supplied_mac.update(supplied.as_bytes());
    supplied_mac.verify_slice(&expected_tag).is_ok()
}

fn authenticate_worker_token(master_secret: &str, worker: &str, supplied: &str) -> bool {
    if supplied.len() > MAX_TOKEN_BYTES {
        return false;
    }
    derive_worker_credential(master_secret, worker)
        .is_ok_and(|expected| authenticate_token(&expected, supplied))
}

fn job_is_current(client: &RpcClient, job: &PoolJob) -> Result<bool, String> {
    let current = pool_job(client, job.share_target)?;
    Ok(current.height == job.height && current.previous_block_hash == job.previous_block_hash)
}

fn record_unique_share(state: &mut PoolState, key: (String, String, u64)) -> ShareAdmission {
    record_unique_share_with_limit(state, key, MAX_POOL_DUPLICATE_SHARES)
}

fn record_unique_share_with_limit(
    state: &mut PoolState,
    key: (String, String, u64),
    limit: usize,
) -> ShareAdmission {
    if state.duplicate_shares.contains(&key) {
        return ShareAdmission::Duplicate;
    }
    let limit = limit.max(1);
    while state.duplicate_share_order.len() >= limit {
        let Some(position) = state
            .duplicate_share_order
            .iter()
            .position(|(_, job_id, _)| !state.active_jobs.contains(job_id))
        else {
            return ShareAdmission::Capacity;
        };
        if let Some(expired) = state.duplicate_share_order.remove(position) {
            state.duplicate_shares.remove(&expired);
        }
    }
    state.duplicate_shares.insert(key.clone());
    state.duplicate_share_order.push_back(key);
    ShareAdmission::Unique
}

fn remove_job_share_history(state: &mut PoolState, job_id: &str) {
    state
        .duplicate_share_order
        .retain(|key| key.1.as_str() != job_id);
    state
        .duplicate_shares
        .retain(|key| key.1.as_str() != job_id);
}

fn credit_validated_share(
    state: &Arc<Mutex<PoolState>>,
    ledger_path: &Path,
    worker: &str,
    accepted_at_unix: u64,
    block_candidate: bool,
) -> Result<Option<u64>, String> {
    let mut guard = state
        .lock()
        .map_err(|_| "pool state lock poisoned".to_string())?;
    let previous = guard.ledger.workers.get(worker).cloned();
    if previous.is_none() && guard.ledger.workers.len() >= MAX_POOL_LEDGER_WORKERS {
        return Ok(None);
    }
    let account = guard.ledger.workers.entry(worker.to_string()).or_default();
    account.accepted_shares = account.accepted_shares.saturating_add(1);
    account.block_candidates = account
        .block_candidates
        .saturating_add(u64::from(block_candidate));
    account.last_share_unix = accepted_at_unix;
    let credited_shares = account.accepted_shares;
    if let Err(error) = persist_ledger(ledger_path, &guard.ledger) {
        match previous {
            Some(previous) => {
                guard.ledger.workers.insert(worker.to_string(), previous);
            }
            None => {
                guard.ledger.workers.remove(worker);
            }
        }
        return Err(error);
    }
    Ok(Some(credited_shares))
}

fn valid_worker_name(worker: &str) -> bool {
    !worker.is_empty()
        && worker.len() <= MAX_WORKER_NAME_BYTES
        && worker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn rejection(code: &str, message: &str) -> PoolResponse {
    PoolResponse::Rejected {
        code: code.to_string(),
        message: message.to_string(),
    }
}

fn load_ledger(path: &Path) -> Result<PoolLedger, String> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|err| format!("invalid pool ledger: {err}"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PoolLedger::default()),
        Err(err) => Err(format!("cannot read pool ledger: {err}")),
    }
}

fn persist_ledger(path: &Path, ledger: &PoolLedger) -> Result<(), String> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(ledger).map_err(|err| err.to_string())?;
    let temporary = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).map_err(|err| err.to_string())?;
    file.write_all(&bytes).map_err(|err| err.to_string())?;
    file.sync_all().map_err(|err| err.to_string())?;
    fs::rename(&temporary, path).map_err(|err| err.to_string())
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn acquire_pool_connection(
    admission: &Arc<Mutex<PoolAdmissionState>>,
    ip: IpAddr,
) -> Option<PoolConnectionGuard> {
    let mut state = admission.lock().expect("pool admission state poisoned");
    if state.total >= MAX_POOL_CONNECTIONS
        || state.per_ip.get(&ip).copied().unwrap_or_default() >= MAX_POOL_CONNECTIONS_PER_IP
    {
        return None;
    }
    state.total = state.total.saturating_add(1);
    *state.per_ip.entry(ip).or_default() += 1;
    drop(state);
    Some(PoolConnectionGuard {
        admission: Arc::clone(admission),
        ip,
    })
}

fn acquire_pool_counter(counter: &Arc<AtomicUsize>, limit: usize) -> Option<PoolCounterGuard> {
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
                return Some(PoolCounterGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(next) => current = next,
        }
    }
}

struct PoolConnectionGuard {
    admission: Arc<Mutex<PoolAdmissionState>>,
    ip: IpAddr,
}

impl Drop for PoolConnectionGuard {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .lock()
            .expect("pool admission state poisoned");
        state.total = state.total.saturating_sub(1);
        let remove = if let Some(count) = state.per_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            state.per_ip.remove(&self.ip);
        }
    }
}

struct PoolCounterGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for PoolCounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PoolJobLease {
    state: Arc<Mutex<PoolState>>,
    job_id: Option<String>,
}

impl PoolJobLease {
    fn new(state: Arc<Mutex<PoolState>>) -> Self {
        Self {
            state,
            job_id: None,
        }
    }

    fn replace(&mut self, job_id: String) -> Result<(), String> {
        self.clear()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "pool state lock poisoned".to_string())?;
        state.active_jobs.insert(job_id.clone());
        self.job_id = Some(job_id);
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        let Some(job_id) = self.job_id.take() else {
            return Ok(());
        };
        let mut state = self
            .state
            .lock()
            .map_err(|_| "pool state lock poisoned".to_string())?;
        state.active_jobs.remove(&job_id);
        remove_job_share_history(&mut state, &job_id);
        Ok(())
    }
}

impl Drop for PoolJobLease {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

pub struct EncryptedPoolChannel {
    stream: TcpStream,
    transport: EncryptedTransport,
}

impl EncryptedPoolChannel {
    pub fn connect(
        address: &str,
        network: Network,
        expected_server_identity: &str,
    ) -> Result<Self, String> {
        let expected_identity = hex::decode(expected_server_identity)
            .map_err(|_| "pool server identity must be 64 hexadecimal characters".to_string())?;
        if expected_identity.len() != 32 {
            return Err("pool server identity must be 64 hexadecimal characters".to_string());
        }
        let expected_server_identity = hex::encode(expected_identity);
        let mut stream = connect_pool_socket(address)?;
        configure_pool_stream(&stream)?;
        let deadline = Instant::now() + POOL_HANDSHAKE_TIMEOUT;
        let (state, hello) =
            EncryptedTransport::start_client_handshake().map_err(|err| err.to_string())?;
        write_all_until(&mut stream, &hello, deadline, "pool client hello")?;
        let mut response = vec![0u8; SERVER_HELLO_BYTES];
        read_exact_until(&mut stream, &mut response, deadline, "pool server hello")?;
        let transport = EncryptedTransport::finish_client_handshake(
            network,
            state,
            &response,
            MAX_POOL_MESSAGE_BYTES,
        )
        .map_err(|err| err.to_string())?;
        let transcript = transport.transcript_hash();
        let mut channel = Self { stream, transport };
        let server_auth = channel.receive_with_timeout::<PoolServerAuth>(POOL_HANDSHAKE_TIMEOUT)?;
        if server_auth.version != ATHO_POOL_PROTOCOL_VERSION {
            return Err("unsupported pool server protocol version".to_string());
        }
        verify_peer_auth(
            network,
            TransportAuthRole::Responder,
            transcript,
            &server_auth.auth,
        )
        .map_err(|err| format!("pool server Falcon authentication failed: {err}"))?;
        let actual_identity = node_identity_id_hex(network, &server_auth.auth.node_public_key);
        if !authenticate_token(&expected_server_identity, &actual_identity) {
            return Err("pool server identity pin mismatch".to_string());
        }
        Ok(channel)
    }

    fn accept(
        mut stream: TcpStream,
        network: Network,
        identity: &NodeIdentity,
    ) -> Result<Self, String> {
        configure_pool_stream(&stream)?;
        let deadline = Instant::now() + POOL_HANDSHAKE_TIMEOUT;
        let mut hello = vec![0u8; CLIENT_HELLO_BYTES];
        read_exact_until(&mut stream, &mut hello, deadline, "pool client hello")?;
        let (transport, response) =
            EncryptedTransport::accept_client_handshake(network, &hello, MAX_POOL_MESSAGE_BYTES)
                .map_err(|err| err.to_string())?;
        write_all_until(&mut stream, &response, deadline, "pool server hello")?;
        let transcript = transport.transcript_hash();
        let auth = identity.sign_peer_auth(TransportAuthRole::Responder, transcript)?;
        let mut channel = Self { stream, transport };
        channel.send_with_timeout(
            &PoolServerAuth {
                version: ATHO_POOL_PROTOCOL_VERSION,
                auth,
            },
            POOL_HANDSHAKE_TIMEOUT,
        )?;
        Ok(channel)
    }

    pub fn send<T: Serialize>(&mut self, value: &T) -> Result<(), String> {
        self.send_with_timeout(value, POOL_MESSAGE_TIMEOUT)
    }

    fn send_with_timeout<T: Serialize>(
        &mut self,
        value: &T,
        timeout: Duration,
    ) -> Result<(), String> {
        let bytes = bincode::DefaultOptions::new()
            .serialize(value)
            .map_err(|err| err.to_string())?;
        if bytes.len() > MAX_POOL_MESSAGE_BYTES {
            return Err("pool message too large".to_string());
        }
        let record = self
            .transport
            .encrypt_frame(&bytes)
            .map_err(|err| err.to_string())?;
        write_all_until(
            &mut self.stream,
            &record,
            Instant::now() + timeout,
            "pool message",
        )?;
        self.stream.flush().map_err(|err| err.to_string())
    }

    pub fn receive<T: for<'de> Deserialize<'de>>(&mut self) -> Result<T, String> {
        self.receive_with_timeout(POOL_MESSAGE_TIMEOUT)
    }

    fn receive_with_timeout<T: for<'de> Deserialize<'de>>(
        &mut self,
        timeout: Duration,
    ) -> Result<T, String> {
        self.receive_bounded(timeout, usize::MAX)
    }

    /// Receives one message within `timeout`, refusing any encrypted record
    /// longer than `max_record_bytes` before reading or allocating its body.
    fn receive_bounded<T: for<'de> Deserialize<'de>>(
        &mut self,
        timeout: Duration,
        max_record_bytes: usize,
    ) -> Result<T, String> {
        let deadline = Instant::now() + timeout;
        let mut header = [0u8; ENCRYPTED_RECORD_HEADER_BYTES];
        read_exact_until(
            &mut self.stream,
            &mut header,
            deadline,
            "pool message header",
        )?;
        let len = self
            .transport
            .encrypted_record_len_from_header(header)
            .map_err(|err| err.to_string())?;
        if len > max_record_bytes {
            return Err(format!(
                "pool message of {len} bytes exceeds the {max_record_bytes}-byte limit"
            ));
        }
        let mut ciphertext = vec![0u8; len];
        read_exact_until(
            &mut self.stream,
            &mut ciphertext,
            deadline,
            "pool message body",
        )?;
        let plaintext = self
            .transport
            .decrypt_record(&ciphertext)
            .map_err(|err| err.to_string())?;
        bincode::DefaultOptions::new()
            .with_limit(MAX_POOL_MESSAGE_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(&plaintext)
            .map_err(|err| err.to_string())
    }
}

fn connect_pool_socket(address: &str) -> Result<TcpStream, String> {
    let candidates = address
        .to_socket_addrs()
        .map_err(|err| format!("cannot resolve pool address: {err}"))?
        .collect::<Vec<SocketAddr>>();
    let mut last_error = None;
    for candidate in candidates {
        match TcpStream::connect_timeout(&candidate, POOL_HANDSHAKE_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "pool address resolved to no endpoints".to_string()))
}

fn configure_pool_stream(stream: &TcpStream) -> Result<(), String> {
    stream.set_nodelay(true).map_err(|err| err.to_string())?;
    stream
        .set_read_timeout(Some(POOL_IO_POLL_INTERVAL))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(POOL_IO_POLL_INTERVAL))
        .map_err(|err| err.to_string())
}

fn read_exact_until(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if Instant::now() >= deadline {
            return Err(format!("{context} exceeded absolute deadline"));
        }
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => return Err(format!("peer closed during {context}")),
            Ok(read) => offset = offset.saturating_add(read),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(format!("{context} failed: {error}")),
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut TcpStream,
    buffer: &[u8],
    deadline: Instant,
    context: &str,
) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if Instant::now() >= deadline {
            return Err(format!("{context} exceeded absolute deadline"));
        }
        match stream.write(&buffer[offset..]) {
            Ok(0) => return Err(format!("peer closed during {context}")),
            Ok(written) => offset = offset.saturating_add(written),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(format!("{context} failed: {error}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_targets_have_the_requested_prefix() {
        assert_eq!(share_target_from_leading_zero_bits(0).unwrap(), [0xff; 48]);
        let target = share_target_from_leading_zero_bits(12).unwrap();
        assert_eq!(&target[..2], &[0, 0x0f]);
        assert!(share_target_from_leading_zero_bits(384).is_err());
    }

    #[test]
    fn authentication_is_exact_and_worker_names_are_bounded() {
        assert!(authenticate_token("0123456789abcdef", "0123456789abcdef"));
        assert!(!authenticate_token("0123456789abcdef", "0123456789abcdeg"));
        assert!(valid_worker_name("company.rig-01"));
        assert!(!valid_worker_name("bad worker"));
        let credential = derive_worker_credential("0123456789abcdef", "company.rig-01")
            .expect("worker credential");
        assert!(authenticate_worker_token(
            "0123456789abcdef",
            "company.rig-01",
            &credential,
        ));
        assert!(!authenticate_worker_token(
            "0123456789abcdef",
            "company.rig-02",
            &credential,
        ));
    }

    #[test]
    fn partial_work_receipts_are_rate_limited_except_for_blocks() {
        assert!(should_submit_partial_work_receipt(100, 0, false));
        assert!(!should_submit_partial_work_receipt(105, 100, false));
        assert!(should_submit_partial_work_receipt(110, 100, false));
        assert!(should_submit_partial_work_receipt(101, 100, true));
    }

    #[test]
    fn encrypted_pool_channel_round_trips_a_message() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let identity = NodeIdentity::generate_ephemeral(Network::Regnet).expect("identity");
        let server_id = identity.id_hex().to_ascii_uppercase();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut channel = EncryptedPoolChannel::accept(stream, Network::Regnet, &identity)
                .expect("server channel");
            assert!(matches!(
                channel.receive::<PoolRequest>().expect("request"),
                PoolRequest::Ping
            ));
            channel.send(&PoolResponse::Pong).expect("response");
        });
        let mut client =
            EncryptedPoolChannel::connect(&address.to_string(), Network::Regnet, &server_id)
                .expect("client channel");
        client.send(&PoolRequest::Ping).expect("send ping");
        assert!(matches!(
            client.receive::<PoolResponse>().expect("receive pong"),
            PoolResponse::Pong
        ));
        server.join().expect("server thread");
    }

    #[test]
    fn first_pool_message_is_size_capped_before_its_body_is_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let identity = NodeIdentity::generate_ephemeral(Network::Regnet).expect("identity");
        let server_id = identity.id_hex();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut channel = EncryptedPoolChannel::accept(stream, Network::Regnet, &identity)
                .expect("server channel");
            let started = Instant::now();
            let result = channel.receive_bounded::<PoolRequest>(
                POOL_AUTHORIZE_TIMEOUT,
                MAX_POOL_AUTHORIZE_RECORD_BYTES,
            );
            (result.map(|_| ()), started.elapsed())
        });
        let mut client =
            EncryptedPoolChannel::connect(&address.to_string(), Network::Regnet, &server_id)
                .expect("client channel");
        let oversized = PoolRequest::Authorize {
            version: ATHO_POOL_PROTOCOL_VERSION,
            worker: "rig".to_string(),
            token: "x".repeat(64 * 1024),
        };
        let _ = client.send(&oversized);
        let (result, elapsed) = server.join().expect("server thread");
        let error = result.expect_err("oversized first message must be refused");
        assert!(error.contains("exceeds"), "{error}");
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");

        // A normal Authorize fits comfortably under the cap.
        let normal = PoolRequest::Authorize {
            version: ATHO_POOL_PROTOCOL_VERSION,
            worker: "w".repeat(MAX_WORKER_NAME_BYTES),
            token: "t".repeat(MAX_TOKEN_BYTES),
        };
        let encoded = bincode::DefaultOptions::new().serialize(&normal).unwrap();
        assert!(encoded.len() + 64 < MAX_POOL_AUTHORIZE_RECORD_BYTES);
    }

    #[test]
    fn encrypted_pool_channel_rejects_the_wrong_server_identity_pin() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let identity = NodeIdentity::generate_ephemeral(Network::Regnet).expect("identity");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _channel = EncryptedPoolChannel::accept(stream, Network::Regnet, &identity)
                .expect("server channel");
        });

        let error = EncryptedPoolChannel::connect(
            &address.to_string(),
            Network::Regnet,
            &hex::encode([0u8; 32]),
        )
        .err()
        .expect("wrong identity must fail");
        assert!(error.contains("identity pin mismatch"));
        server.join().expect("server thread");
    }

    #[test]
    fn pool_connection_and_handshake_guards_are_bounded_and_released() {
        let admission = Arc::new(Mutex::new(PoolAdmissionState::default()));
        let ip: IpAddr = "127.0.0.1".parse().expect("ip");
        let guards = (0..MAX_POOL_CONNECTIONS_PER_IP)
            .map(|_| acquire_pool_connection(&admission, ip).expect("connection slot"))
            .collect::<Vec<_>>();
        assert!(acquire_pool_connection(&admission, ip).is_none());
        drop(guards);
        assert!(acquire_pool_connection(&admission, ip).is_some());

        let counter = Arc::new(AtomicUsize::new(0));
        let handshakes = (0..MAX_POOL_HANDSHAKES)
            .map(|_| acquire_pool_counter(&counter, MAX_POOL_HANDSHAKES).expect("handshake slot"))
            .collect::<Vec<_>>();
        assert!(acquire_pool_counter(&counter, MAX_POOL_HANDSHAKES).is_none());
        drop(handshakes);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn duplicate_share_history_is_memory_bounded() {
        let mut state = PoolState {
            ledger: PoolLedger::default(),
            duplicate_shares: HashSet::new(),
            duplicate_share_order: VecDeque::new(),
            active_jobs: HashSet::from(["job".to_string()]),
            next_nonce_partition: 0,
        };
        for nonce in 0..3 {
            assert_eq!(
                record_unique_share_with_limit(
                    &mut state,
                    ("worker".to_string(), "job".to_string(), nonce),
                    3,
                ),
                ShareAdmission::Unique
            );
        }
        assert_eq!(
            record_unique_share_with_limit(
                &mut state,
                ("worker".to_string(), "job".to_string(), 3),
                3,
            ),
            ShareAdmission::Capacity
        );
        assert_eq!(state.duplicate_shares.len(), 3);
        assert_eq!(state.duplicate_share_order.len(), 3);
        assert_eq!(
            record_unique_share_with_limit(
                &mut state,
                ("worker".to_string(), "job".to_string(), 0),
                3,
            ),
            ShareAdmission::Duplicate
        );

        state.active_jobs.clear();
        assert_eq!(
            record_unique_share_with_limit(
                &mut state,
                ("worker".to_string(), "fresh-job".to_string(), 4),
                3,
            ),
            ShareAdmission::Unique
        );
        assert_eq!(state.duplicate_shares.len(), 3);
    }

    #[test]
    fn concurrent_share_credits_persist_and_survive_reload() {
        let ledger_path = std::env::temp_dir().join(format!(
            "atho-pool-ledger-concurrent-{}-{}.json",
            std::process::id(),
            unix_time()
        ));
        let state = Arc::new(Mutex::new(PoolState {
            ledger: PoolLedger::default(),
            duplicate_shares: HashSet::new(),
            duplicate_share_order: VecDeque::new(),
            active_jobs: HashSet::new(),
            next_nonce_partition: 0,
        }));
        let workers = (0..8)
            .map(|index| {
                let state = Arc::clone(&state);
                let ledger_path = ledger_path.clone();
                thread::spawn(move || {
                    credit_validated_share(&state, &ledger_path, "worker", 100 + index, false)
                        .expect("persist credit")
                        .expect("worker capacity")
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().expect("credit worker");
        }

        let reloaded = load_ledger(&ledger_path).expect("reload ledger");
        assert_eq!(reloaded.workers["worker"].accepted_shares, 8);
        let _ = fs::remove_file(ledger_path);
    }

    #[test]
    fn failed_ledger_persistence_rolls_back_credit() {
        let root = std::env::temp_dir().join(format!(
            "atho-pool-ledger-failure-{}-{}",
            std::process::id(),
            unix_time()
        ));
        fs::create_dir_all(&root).expect("test directory");
        let non_directory = root.join("not-a-directory");
        fs::write(&non_directory, b"block parent creation").expect("blocking file");
        let ledger_path = non_directory.join("ledger.json");
        let state = Arc::new(Mutex::new(PoolState {
            ledger: PoolLedger::default(),
            duplicate_shares: HashSet::new(),
            duplicate_share_order: VecDeque::new(),
            active_jobs: HashSet::new(),
            next_nonce_partition: 0,
        }));

        assert!(credit_validated_share(&state, &ledger_path, "worker", 100, false).is_err());
        assert!(state.lock().expect("state").ledger.workers.is_empty());
        let _ = fs::remove_file(non_directory);
        let _ = fs::remove_dir(root);
    }

    #[test]
    fn pool_read_deadline_stops_byte_drip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect");
            for byte in 0u8..20 {
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("timeout");
        let mut buffer = [0u8; 20];
        let error = read_exact_until(
            &mut stream,
            &mut buffer,
            Instant::now() + Duration::from_millis(70),
            "test frame",
        )
        .expect_err("absolute deadline");
        assert!(error.contains("absolute deadline"));
        sender.join().expect("sender");
    }
}

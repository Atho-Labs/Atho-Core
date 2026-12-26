// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Process-level node runtime and RPC/P2P bind orchestration.
//!
//! The runtime owns the running `Node`, binds loopback RPC and public P2P
//! listeners, and forwards incoming RPC requests into the validated node path.
//!
//! SECURITY: RPC and the in-process HTTP API remain loopback-only because their
//! local control transports are not encrypted on the wire.
use crate::config::{ApiConfig, NodeConfig, RpcAuthConfig, ATHO_RPC_COOKIE_USER};
use crate::dev;
use crate::error::NodeError;
use crate::node::Node;
use crate::notifications::{
    DesktopNotifier, NodeNotificationSnapshot, NodeNotificationTracker,
    OPERATOR_EVENT_REFRESH_INTERVAL,
};
use crate::system::AthoSystem;
use crate::tcp_p2p::{outbound_target_dedup_key, TcpP2pRuntime};
use atho_core::network::Network;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, LAUNCH_P2P_BIND_FAILED, LAUNCH_PUBLIC_RPC_DENIED,
    LAUNCH_RPC_BIND_FAILED, NET_INVALID_NETWORK_SELECTION,
};
use atho_p2p::config::{configured_bootstrap_peers, network_params};
use atho_rpc::command::command_definition;
use atho_rpc::error::RpcError;
use atho_rpc::request::RpcRequest;
use atho_rpc::response::{MempoolInfo, NodeStatus, RpcResponse};
use atho_rpc::transport::{read_message_with_timeout, write_message_with_timeout};
use getrandom::getrandom;
use portmapper::{Client as PortMappingClient, Config as PortMappingConfig, Protocol};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs};
use std::num::NonZeroU16;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const RPC_IO_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_SNAPSHOT_REFRESH_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
struct RpcReadSnapshot {
    refreshed_at: Instant,
    network: String,
    block_count: u64,
    status: NodeStatus,
    mempool: MempoolInfo,
}

impl RpcReadSnapshot {
    fn from_status(status: NodeStatus) -> Self {
        Self {
            refreshed_at: Instant::now(),
            network: status.network.id().to_string(),
            block_count: status.block_count,
            mempool: MempoolInfo {
                transaction_count: status.mempool_count,
                total_fee_atoms: status.mempool_total_fee_atoms,
            },
            status,
        }
    }

    fn response(&self, request: &RpcRequest) -> Option<RpcResponse> {
        match request {
            RpcRequest::GetNetwork => Some(RpcResponse::Network(self.network.clone())),
            RpcRequest::GetBlockCount => Some(RpcResponse::BlockCount(self.block_count)),
            RpcRequest::GetNodeStatus => Some(RpcResponse::NodeStatus(self.status.clone())),
            RpcRequest::GetMempoolInfo => Some(RpcResponse::MempoolInfo(self.mempool.clone())),
            _ => None,
        }
    }
}

type SharedRpcReadSnapshot = Arc<RwLock<Arc<RpcReadSnapshot>>>;

fn read_node_system(system: &Arc<RwLock<AthoSystem>>) -> RwLockReadGuard<'_, AthoSystem> {
    match system.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let _ = dev::append_log(
                "athod",
                "recovering poisoned node runtime state lock after worker panic",
            );
            poisoned.into_inner()
        }
    }
}

fn write_node_system(system: &Arc<RwLock<AthoSystem>>) -> RwLockWriteGuard<'_, AthoSystem> {
    match system.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let _ = dev::append_log(
                "athod",
                "recovering poisoned node runtime state lock after worker panic",
            );
            poisoned.into_inner()
        }
    }
}

/// Runtime-level launch failures before the node can serve traffic.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("invalid network")]
    InvalidNetwork,
    #[error("refusing to bind RPC on a non-loopback address because Atho RPC is not transport-encrypted: {0}")]
    PublicRpcDenied(String),
    #[error("refusing to bind HTTP API on a non-loopback address because the in-process API is not TLS-encrypted: {0}")]
    PublicApiDenied(String),
    #[error("rpc bind failed: {0}")]
    RpcBindFailed(String),
    #[error("api bind failed: {0}")]
    ApiBindFailed(String),
    #[error("p2p bind failed: {0}")]
    P2pBindFailed(String),
}

impl AthoErrorMeta for RuntimeError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::InvalidNetwork => &NET_INVALID_NETWORK_SELECTION,
            Self::PublicRpcDenied(_) | Self::PublicApiDenied(_) => &LAUNCH_PUBLIC_RPC_DENIED,
            Self::RpcBindFailed(_) => &LAUNCH_RPC_BIND_FAILED,
            Self::ApiBindFailed(_) => &LAUNCH_RPC_BIND_FAILED,
            Self::P2pBindFailed(_) => &LAUNCH_P2P_BIND_FAILED,
        }
    }

    fn source_module(&self) -> &'static str {
        "atho-node::runtime"
    }

    fn safe_details(&self) -> Option<String> {
        match self {
            Self::PublicRpcDenied(address)
            | Self::PublicApiDenied(address)
            | Self::RpcBindFailed(address)
            | Self::ApiBindFailed(address)
            | Self::P2pBindFailed(address) => Some(address.clone()),
            Self::InvalidNetwork => None,
        }
    }
}

/// Running node process state.
#[derive(Debug)]
pub struct NodeRuntime {
    pub node: Node,
    pub running: bool,
    pub started_at_unix: Option<u64>,
}

impl NodeRuntime {
    /// Creates a new runtime around a fresh node instance.
    pub fn new(config: NodeConfig) -> Self {
        Self {
            node: Node::new(config),
            running: false,
            started_at_unix: None,
        }
    }

    /// Loads persisted state when available and otherwise creates a fresh node.
    pub fn load_or_new(config: NodeConfig) -> Self {
        Self {
            node: Node::load_or_new(config),
            running: false,
            started_at_unix: None,
        }
    }

    pub fn try_load_or_new(config: NodeConfig) -> Result<Self, NodeError> {
        Ok(Self {
            node: Node::try_load_or_new(config)?,
            running: false,
            started_at_unix: None,
        })
    }

    pub fn try_load_or_recover(config: NodeConfig) -> Result<Self, NodeError> {
        Ok(Self {
            node: Node::try_load_or_recover(config)?,
            running: false,
            started_at_unix: None,
        })
    }

    /// Starts the runtime and records the process start time.
    pub fn start(&mut self) {
        if let Err(err) = self.node.mark_runtime_started() {
            let _ = dev::append_log(
                "athod",
                &format!(
                    "runtime startup marker failed network={} error={err}",
                    self.node.network().id()
                ),
            );
        }
        if let Err(err) = refresh_rpc_cookie(&mut self.node.config) {
            let _ = dev::append_log(
                "athod",
                &format!(
                    "rpc cookie refresh failed network={} error={err}",
                    self.node.network().id()
                ),
            );
        }
        self.running = true;
        self.started_at_unix = Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        let _ = dev::append_log(
            "athod",
            &format!(
                "runtime running network={} height={}",
                self.node.config.network.id(),
                self.node.height()
            ),
        );
    }

    /// Stops the runtime and records a clean shutdown marker for the next start.
    pub fn stop(&mut self) {
        if let Err(err) = self.node.mark_clean_shutdown() {
            let _ = dev::append_log(
                "athod",
                &format!(
                    "runtime clean shutdown marker failed network={} error={err}",
                    self.node.network().id()
                ),
            );
        }
        let _ = remove_rpc_cookie(&mut self.node.config);
        self.running = false;
        let _ = dev::append_log(
            "athod",
            &format!(
                "runtime stopped network={} height={}",
                self.node.config.network.id(),
                self.node.height()
            ),
        );
    }
}

/// Loads the node configuration from environment variables.
pub fn load_config_from_env() -> Result<NodeConfig, RuntimeError> {
    let network = NodeConfig::network_from_sources(Network::operator_default())
        .map_err(|_| RuntimeError::InvalidNetwork)?;

    Ok(NodeConfig::from_env(network))
}

/// Runs the full Atho node with live RPC and P2P listeners.
pub fn run_with_config(config: NodeConfig) -> Result<(), NodeError> {
    if let Err(err) = config.ensure_operator_config_file() {
        let _ = dev::append_log(
            "athod",
            &format!(
                "operator config ensure failed network={} path={} error={err}",
                config.network.id(),
                NodeConfig::config_file_path().display()
            ),
        );
    }
    config.apply_process_overrides();
    let _ = dev::append_log("athod", &format!("starting on {}", config.network.id()));
    let _ = dev::append_log("p2p", &format!("runtime network={}", config.network.id()));
    let network = config.network;
    let notification_config = config.notifications;
    let auto_port_mapping = config.peers.auto_port_mapping;
    let rpc_address = config.rpc_bind_address();
    let api_config = config.api.clone();
    let system = Arc::new(RwLock::new(AthoSystem::try_new(config)?));
    {
        let mut guard = write_node_system(&system);
        guard.start();
    }
    let rpc_auth = {
        let guard = read_node_system(&system);
        guard.node_ref().config.rpc_auth.clone()
    };
    let p2p_address = p2p_bind_address(network);
    let p2p_runtime = TcpP2pRuntime::bind_shared(network, Arc::clone(&system), &p2p_address)
        .map_err(|err| NodeError::Runtime(RuntimeError::P2pBindFailed(err.to_string())))?;
    {
        let mut guard = write_node_system(&system);
        guard.set_p2p_listen_address(p2p_runtime.bind_addr().to_string());
    }
    let bootstrap_limit = network_params(network)
        .limits
        .max_outbound_peers
        .saturating_mul(4)
        .max(8);
    let bootstrap_peers = {
        let mut guard = write_node_system(&system);
        guard.p2p_bootstrap_peers(bootstrap_limit)
    };
    for peer in initial_outbound_peers(network, bootstrap_peers) {
        p2p_runtime.maintain_outbound(peer);
    }
    validate_rpc_bind_address(&rpc_address, &rpc_auth).inspect_err(|_| {
        let mut guard = write_node_system(&system);
        guard.stop();
    })?;
    let listener = TcpListener::bind(&rpc_address).map_err(|err| {
        let mut guard = write_node_system(&system);
        guard.stop();
        crate::error::NodeError::Runtime(RuntimeError::RpcBindFailed(err.to_string()))
    })?;
    listener.set_nonblocking(true).map_err(|err| {
        let mut guard = write_node_system(&system);
        guard.stop();
        crate::error::NodeError::Runtime(RuntimeError::RpcBindFailed(err.to_string()))
    })?;
    println!("athod running on {} rpc={rpc_address}", network.id());
    let status = {
        let guard = read_node_system(&system);
        guard.node_status()
    };
    let chain_synced = status.headers_synced && status.network_diagnostics.safe_to_serve;
    println!(
        "node status height={} target={} mempool={} headers_synced={} chain_synced={}",
        status.block_count,
        status.sync_best_height,
        status.mempool_count,
        status.headers_synced,
        chain_synced
    );
    let _ = dev::append_log(
        "athod",
        &format!("runtime started rpc={rpc_address} p2p={p2p_address}"),
    );
    let rpc_read_snapshot: SharedRpcReadSnapshot = Arc::new(RwLock::new(Arc::new(
        RpcReadSnapshot::from_status(status.clone()),
    )));
    let notifier = DesktopNotifier::new(network, notification_config);
    let rpc_shutdown = Arc::new(AtomicBool::new(false));
    let mut api_thread = None;
    if api_config.enabled {
        validate_api_bind_address(&api_config).inspect_err(|_| {
            let mut guard = write_node_system(&system);
            guard.stop();
        })?;
        let shared = Arc::clone(&system);
        let bind = api_config.bind_address();
        let server = crate::api::bind_http_server(&api_config).map_err(|err| {
            let mut guard = write_node_system(&system);
            guard.stop();
            NodeError::Runtime(RuntimeError::ApiBindFailed(err))
        })?;
        let api_shutdown = Arc::clone(&rpc_shutdown);
        api_thread = Some(
            std::thread::Builder::new()
                .name(format!("atho-api-{}", network.domain_tag()))
                .spawn(move || {
                    if let Err(err) =
                        crate::api::run_http_server(server, shared, api_config, api_shutdown)
                    {
                        let _ = dev::append_log(
                            "api",
                            &format!("http api stopped bind={} error={err}", bind),
                        );
                    }
                })
                .map_err(|err| {
                    let mut guard = write_node_system(&system);
                    guard.stop();
                    NodeError::Runtime(RuntimeError::ApiBindFailed(err.to_string()))
                })?,
        );
    }
    notifier.node_started(status.block_count);
    let notification_monitor = spawn_node_notification_monitor(
        network,
        Arc::clone(&system),
        Arc::clone(&rpc_shutdown),
        notifier.clone(),
    );
    let rpc_auth = Arc::new(rpc_auth);
    let worker_count = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(2)
        .clamp(2, 16);
    let (stream_tx, stream_rx) = mpsc::sync_channel(worker_count * 8);
    let stream_rx = Arc::new(Mutex::new(stream_rx));
    let mut rpc_workers: Vec<thread::JoinHandle<()>> = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let stream_rx = Arc::clone(&stream_rx);
        let worker_system = Arc::clone(&system);
        let rpc_auth = Arc::clone(&rpc_auth);
        let worker_shutdown = Arc::clone(&rpc_shutdown);
        let worker_snapshot = Arc::clone(&rpc_read_snapshot);
        let worker = match thread::Builder::new()
            .name(format!("atho-rpc-worker-{index}"))
            .spawn(move || loop {
                let stream = stream_rx.lock().expect("rpc request queue poisoned").recv();
                match stream {
                    Ok(stream) => serve_rpc_stream(
                        stream,
                        &rpc_auth,
                        &worker_system,
                        &worker_snapshot,
                        &worker_shutdown,
                        network,
                    ),
                    Err(_) => break,
                }
            }) {
            Ok(worker) => worker,
            Err(err) => {
                rpc_shutdown.store(true, Ordering::Release);
                drop(stream_tx);
                for worker in rpc_workers {
                    let _ = worker.join();
                }
                if let Some(monitor) = notification_monitor {
                    let _ = monitor.join();
                }
                if let Some(api_thread) = api_thread {
                    let _ = api_thread.join();
                }
                write_node_system(&system).stop();
                return Err(NodeError::Runtime(RuntimeError::RpcBindFailed(
                    err.to_string(),
                )));
            }
        };
        rpc_workers.push(worker);
    }
    let port_mapping_thread = if auto_port_mapping {
        spawn_port_mapping_worker(
            network,
            p2p_runtime.bind_addr(),
            Arc::clone(&system),
            Arc::clone(&rpc_shutdown),
        )
    } else {
        None
    };
    while !rpc_shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => match stream_tx.try_send(stream) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(stream)) => drop(stream),
                Err(mpsc::TrySendError::Disconnected(_)) => break,
            },
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = dev::append_log("athod", &format!("rpc accept error: {err}"));
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    rpc_shutdown.store(true, Ordering::Release);
    drop(stream_tx);
    for worker in rpc_workers {
        let _ = worker.join();
    }
    if let Some(monitor) = notification_monitor {
        let _ = monitor.join();
    }
    if let Some(api_thread) = api_thread {
        let _ = api_thread.join();
    }
    if let Some(port_mapping_thread) = port_mapping_thread {
        let _ = port_mapping_thread.join();
    }
    let stopped_height = {
        let guard = read_node_system(&system);
        guard.node_status().block_count
    };
    {
        let mut guard = write_node_system(&system);
        guard.stop();
    }
    notifier.node_stopped(stopped_height);
    notifier.flush(Duration::from_secs(2));
    let _ = dev::append_log("athod", "runtime stopped");
    Ok(())
}

fn spawn_port_mapping_worker(
    network: Network,
    listen_address: SocketAddr,
    system: Arc<RwLock<AthoSystem>>,
    shutdown: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    let Some(port) = mappable_p2p_port(listen_address) else {
        write_node_system(&system).set_port_mapping_result("not_applicable", None);
        return None;
    };

    thread::Builder::new()
        .name(format!("atho-port-map-{}", network.domain_tag()))
        .spawn({
            let system = Arc::clone(&system);
            move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        write_node_system(&system).set_port_mapping_result("unavailable", None);
                        let _ =
                            dev::append_log("p2p", &format!("port mapping runtime failed: {err}"));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let client = PortMappingClient::new(PortMappingConfig {
                        enable_upnp: false,
                        enable_pcp: true,
                        enable_nat_pmp: true,
                        protocol: Protocol::Tcp,
                    });
                    let mut external = client.watch_external_address();
                    client.update_local_port(port);
                    client.procure_mapping();
                    let mut last_reported = None;
                    let started = Instant::now();
                    let mut last_retry = Instant::now();
                    loop {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let mapped = *external.borrow();
                        let state = if mapped.is_some() {
                            "mapped"
                        } else if started.elapsed() >= Duration::from_secs(20) {
                            "unavailable"
                        } else {
                            "pending"
                        };
                        let current = (state, mapped.map(|address| address.to_string()));
                        if last_reported.as_ref() != Some(&current) {
                            let mut guard = write_node_system(&system);
                            guard.set_port_mapping_result(current.0, current.1.clone());
                            last_reported = Some(current);
                        }
                        if mapped.is_none() && last_retry.elapsed() >= Duration::from_secs(60) {
                            client.procure_mapping();
                            last_retry = Instant::now();
                        }
                        tokio::select! {
                            changed = external.changed() => {
                                if changed.is_err() { break; }
                            }
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    client.deactivate();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
            }
        })
        .map_err(|err| {
            write_node_system(&system).set_port_mapping_result("unavailable", None);
            let _ = dev::append_log("p2p", &format!("port mapping worker unavailable: {err}"));
        })
        .ok()
}

fn mappable_p2p_port(listen_address: SocketAddr) -> Option<NonZeroU16> {
    if listen_address.ip().is_loopback() || listen_address.is_ipv6() {
        return None;
    }
    NonZeroU16::new(listen_address.port())
}

fn spawn_node_notification_monitor(
    network: Network,
    system: Arc<RwLock<AthoSystem>>,
    shutdown: Arc<AtomicBool>,
    notifier: DesktopNotifier,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name(format!("atho-notify-monitor-{}", network.domain_tag()))
        .spawn(move || {
            let mut tracker = NodeNotificationTracker::default();
            while !shutdown.load(Ordering::Acquire) {
                let snapshot = {
                    let guard = read_node_system(&system);
                    let status = guard.node_status();
                    NodeNotificationSnapshot {
                        height: status.block_count,
                        synced: status.running
                            && status.headers_synced
                            && status.network_diagnostics.safe_to_serve,
                        peer_count: status.network_diagnostics.peer_count,
                    }
                };
                tracker.observe(snapshot, &notifier);
                let slices = (OPERATOR_EVENT_REFRESH_INTERVAL.as_millis() / 100).max(1) as usize;
                for _ in 0..slices {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        })
        .map_err(|err| {
            let _ = dev::append_log(
                "notify",
                &format!(
                    "status monitor unavailable network={} error={err}",
                    network.id()
                ),
            );
        })
        .ok()
}

fn rpc_request_requires_write(request: &RpcRequest) -> bool {
    match request {
        RpcRequest::Authenticated { request, .. } => rpc_request_requires_write(request),
        RpcRequest::SubmitBlock(_) | RpcRequest::SubmitTransaction { .. } => true,
        RpcRequest::ExecuteCommand(invocation) => command_definition(invocation.name.trim())
            .is_some_and(|definition| definition.permission.requires_mutable_access()),
        _ => false,
    }
}

fn refresh_rpc_snapshot(system: &Arc<RwLock<AthoSystem>>, snapshot: &SharedRpcReadSnapshot) {
    let status = read_node_system(system).node_status();
    *snapshot
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        Arc::new(RpcReadSnapshot::from_status(status));
}

fn cached_rpc_response(
    system: &Arc<RwLock<AthoSystem>>,
    snapshot: &SharedRpcReadSnapshot,
    request: &RpcRequest,
) -> Option<RpcResponse> {
    if !matches!(
        request,
        RpcRequest::GetNetwork
            | RpcRequest::GetBlockCount
            | RpcRequest::GetNodeStatus
            | RpcRequest::GetMempoolInfo
    ) {
        return None;
    }
    let cached = snapshot
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if cached.refreshed_at.elapsed() >= RPC_SNAPSHOT_REFRESH_INTERVAL {
        refresh_rpc_snapshot(system, snapshot);
        return snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .response(request);
    }
    cached.response(request)
}

fn serve_rpc_stream(
    mut stream: std::net::TcpStream,
    rpc_auth: &RpcAuthConfig,
    system: &Arc<RwLock<AthoSystem>>,
    snapshot: &SharedRpcReadSnapshot,
    shutdown: &AtomicBool,
    network: Network,
) {
    // The listener is already restricted to loopback. Check the accepted peer
    // as well so a future listener refactor cannot silently turn local node
    // control into a remotely reachable surface.
    if !stream.peer_addr().map(is_loopback_addr).unwrap_or(false) {
        let _ = dev::append_log("athod", "rejected non-loopback rpc peer");
        return;
    }
    if let Err(err) = stream.set_nodelay(true) {
        let _ = dev::append_log("athod", &format!("rpc nodelay error: {err}"));
        return;
    }
    if let Err(err) = stream.set_read_timeout(Some(RPC_IO_TIMEOUT)) {
        let _ = dev::append_log("athod", &format!("rpc read timeout error: {err}"));
        return;
    }
    if let Err(err) = stream.set_write_timeout(Some(RPC_IO_TIMEOUT)) {
        let _ = dev::append_log("athod", &format!("rpc write timeout error: {err}"));
        return;
    }
    let request = match read_message_with_timeout::<RpcRequest>(&mut stream, RPC_IO_TIMEOUT) {
        Ok(request) => request,
        Err(err) => {
            let _ = dev::append_log("athod", &format!("rpc read error: {err}"));
            return;
        }
    };
    let request = match authenticate_rpc_request(request, rpc_auth) {
        Ok(request) => request,
        Err(response) => {
            let _ = write_message_with_timeout(&mut stream, &response, RPC_IO_TIMEOUT);
            return;
        }
    };
    let requires_write = rpc_request_requires_write(&request);
    let response: RpcResponse = if requires_write {
        let response = write_node_system(system).handle_mut(request);
        refresh_rpc_snapshot(system, snapshot);
        response
    } else if let Some(response) = cached_rpc_response(system, snapshot, &request) {
        response
    } else {
        read_node_system(system).handle(request)
    };
    let shutdown_requested = response_requests_runtime_shutdown(&response);
    if let Err(err) = write_message_with_timeout(&mut stream, &response, RPC_IO_TIMEOUT) {
        if err.is_peer_disconnect() {
            let _ = dev::append_trace_log(
                "athod",
                &format!("rpc client disconnected before response was written: {err}"),
            );
        } else {
            let _ = dev::append_log("athod", &format!("rpc write error: {err}"));
        }
    }
    if shutdown_requested {
        let _ = dev::append_log(
            "athod",
            &format!(
                "runtime shutdown requested over rpc network={}",
                network.id()
            ),
        );
        shutdown.store(true, Ordering::Release);
    }
}

fn response_requests_runtime_shutdown(response: &RpcResponse) -> bool {
    match response {
        RpcResponse::Command(command) if command.command == "stop" => command
            .data
            .get("stopping")
            .and_then(|value| value.as_bool())
            .unwrap_or(false),
        _ => false,
    }
}

/// Returns the effective RPC bind address for the selected network.
pub fn rpc_bind_address(network: Network) -> String {
    if let Ok(address) = std::env::var("ATHO_RPC_ADDR") {
        return address;
    }
    NodeConfig::from_env(network).rpc_bind_address()
}

pub fn default_rpc_bind_address(network: Network) -> String {
    format!("127.0.0.1:{}", network.rpc_port())
}

fn validate_rpc_bind_address(address: &str, _auth: &RpcAuthConfig) -> Result<(), NodeError> {
    if !rpc_address_is_loopback(address)? {
        return Err(NodeError::Runtime(RuntimeError::PublicRpcDenied(format!(
            "{address}; keep ATHO_RPC_ADDR on 127.0.0.1/::1"
        ))));
    }
    Ok(())
}

fn validate_api_bind_address(config: &ApiConfig) -> Result<(), NodeError> {
    let address = config.bind_address();
    if !api_address_is_loopback(&address)? {
        return Err(NodeError::Runtime(RuntimeError::PublicApiDenied(format!(
            "{address}; keep ATHO_API_BIND on 127.0.0.1/::1 and expose only a TLS front end"
        ))));
    }
    Ok(())
}

fn rpc_address_is_loopback(address: &str) -> Result<bool, NodeError> {
    let resolved = address.to_socket_addrs().map_err(|err| {
        NodeError::Runtime(RuntimeError::RpcBindFailed(format!(
            "invalid rpc bind address {address}: {err}"
        )))
    })?;
    for socket_addr in resolved {
        if !is_loopback_addr(socket_addr) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn api_address_is_loopback(address: &str) -> Result<bool, NodeError> {
    let resolved = address.to_socket_addrs().map_err(|err| {
        NodeError::Runtime(RuntimeError::ApiBindFailed(format!(
            "invalid api bind address {address}: {err}"
        )))
    })?;
    for socket_addr in resolved {
        if !is_loopback_addr(socket_addr) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_loopback_addr(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

#[allow(clippy::result_large_err)]
fn authenticate_rpc_request(
    request: RpcRequest,
    auth: &RpcAuthConfig,
) -> Result<RpcRequest, RpcResponse> {
    if !auth.enabled {
        return match request {
            RpcRequest::Authenticated { request, .. } => Ok(*request),
            other => Ok(other),
        };
    }

    match request {
        RpcRequest::Authenticated {
            username,
            password,
            request,
        } if auth.verify_username_password(&username, &password) => Ok(*request),
        RpcRequest::Authenticated { .. } => Err(RpcResponse::Error(RpcError::invalid_request(
            "rpc authentication failed",
        ))),
        _ => Err(RpcResponse::Error(RpcError::invalid_request(
            "rpc authentication required",
        ))),
    }
}

fn refresh_rpc_cookie(config: &mut NodeConfig) -> io::Result<()> {
    if !config.rpc_auth.enabled || !config.rpc_auth.cookie_auth {
        config.rpc_auth.cookie_secret = None;
        let _ = remove_rpc_cookie(config);
        return Ok(());
    }

    let mut secret = atho_crypto::secret::SecretBytes(vec![0u8; 32]);
    getrandom(secret.0.as_mut_slice())
        .map_err(|_| io::Error::other("failed to gather rpc cookie entropy"))?;
    let cookie_secret = hex::encode(secret.0.as_slice());
    let cookie_path = config.rpc_cookie_path();
    atomic_write_owner_only(&cookie_path, cookie_secret.as_bytes())?;
    config.rpc_auth.cookie_secret = Some(cookie_secret);
    if config.rpc_auth.username.trim().is_empty() {
        config.rpc_auth.username = String::from(ATHO_RPC_COOKIE_USER);
    }
    Ok(())
}

fn remove_rpc_cookie(config: &mut NodeConfig) -> io::Result<()> {
    config.rpc_auth.cookie_secret = None;
    match fs::remove_file(config.rpc_cookie_path()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(crate) fn atomic_write_owner_only(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(".cookie");
    let mut suffix = [0u8; 16];
    getrandom(&mut suffix)
        .map_err(|_| io::Error::other("failed to gather temporary-file entropy"))?;
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", hex::encode(suffix)));
    let result = (|| {
        // Never follow a pre-created fixed-name temporary symlink, and never
        // expose a newly created RPC credential with default file permissions.
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

pub fn p2p_bind_address(network: Network) -> String {
    if let Ok(address) = std::env::var("ATHO_P2P_ADDR") {
        return address;
    }
    default_p2p_bind_address(network)
}

pub fn default_p2p_bind_address(network: Network) -> String {
    // P2P is the public node interface. Defaulting it to a routable bind makes a freshly
    // deployed VPS node actually reachable without extra operator discovery.
    format!("0.0.0.0:{}", network.p2p_port())
}

fn initial_outbound_peers(
    network: Network,
    discovered_bootstrap_peers: Vec<String>,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    discovered_bootstrap_peers
        .into_iter()
        .chain(configured_bootstrap_peers(network))
        .filter(|peer| seen.insert(outbound_target_dedup_key(peer)))
        .collect()
}

pub fn run() -> Result<(), NodeError> {
    let config = load_config_from_env()?;
    run_with_config(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::acquire_global_test_lock;
    use std::ffi::OsString;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    #[test]
    fn rpc_cookie_atomic_write_does_not_follow_fixed_temporary_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "atho-cookie-alias-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let victim = dir.join("unrelated");
        fs::write(&victim, b"unchanged").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let path = dir.join(".cookie");
        let old_tmp = dir.join(".cookie.tmp");
        symlink(&victim, &old_tmp).unwrap();
        atomic_write_owner_only(&path, b"first-test-credential").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        atomic_write_owner_only(&path, b"replacement-test-credential").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement-test-credential");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_file(path).unwrap();
        fs::remove_file(old_tmp).unwrap();
        fs::remove_file(victim).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn mapping_uses_only_non_loopback_ipv4_listener_port() {
        assert_eq!(
            mappable_p2p_port("0.0.0.0:9100".parse().expect("ipv4")),
            NonZeroU16::new(9100)
        );
        assert!(mappable_p2p_port("127.0.0.1:9100".parse().expect("loopback")).is_none());
        assert!(mappable_p2p_port("0.0.0.0:0".parse().expect("ephemeral")).is_none());
        assert!(mappable_p2p_port("[::]:9100".parse().expect("ipv6")).is_none());
    }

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

        fn set_value(key: &'static str, value: &str) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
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

    fn isolated_conf_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "atho-runtime-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    #[test]
    fn runtime_starts_and_stops() {
        let mut runtime = NodeRuntime::new(NodeConfig::new(Network::Mainnet));
        runtime.start();
        assert!(runtime.running);
        runtime.stop();
        assert!(!runtime.running);
    }

    #[test]
    fn rpc_lock_classification_keeps_mutations_exclusive() {
        assert!(!rpc_request_requires_write(&RpcRequest::GetBlockCount));
        assert!(!rpc_request_requires_write(&RpcRequest::ExecuteCommand(
            atho_rpc::command::CommandInvocation::new("getstatus", Vec::new())
        )));
        assert!(rpc_request_requires_write(&RpcRequest::ExecuteCommand(
            atho_rpc::command::CommandInvocation::new(
                "addnode",
                vec![String::from("127.0.0.1:56000")]
            )
        )));
        assert!(rpc_request_requires_write(&RpcRequest::ExecuteCommand(
            atho_rpc::command::CommandInvocation::new("stop", Vec::new())
        )));
        assert!(rpc_request_requires_write(&RpcRequest::Authenticated {
            username: String::from("operator"),
            password: String::from("secret"),
            request: Box::new(RpcRequest::SubmitTransaction {
                transaction: atho_core::transaction::Transaction {
                    version: 1,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    lock_time: 0,
                    witness: Vec::new(),
                },
                fee_atoms: 0,
            }),
        }));
    }

    #[test]
    fn rpc_snapshot_serves_common_reads_without_live_chain_access() {
        let mut system = AthoSystem::new_ephemeral(NodeConfig::new(Network::Regnet));
        system.start();
        let status = system.node_status();
        let snapshot = RpcReadSnapshot::from_status(status.clone());

        assert_eq!(
            snapshot.response(&RpcRequest::GetBlockCount),
            Some(RpcResponse::BlockCount(status.block_count))
        );
        assert_eq!(
            snapshot.response(&RpcRequest::GetMempoolInfo),
            Some(RpcResponse::MempoolInfo(MempoolInfo {
                transaction_count: status.mempool_count,
                total_fee_atoms: status.mempool_total_fee_atoms,
            }))
        );
        assert!(snapshot.response(&RpcRequest::GetBlockTemplate).is_none());
        system.stop();
    }

    #[test]
    fn rpc_bind_validation_rejects_public_addresses_by_default() {
        let err = validate_rpc_bind_address("0.0.0.0:9010", &RpcAuthConfig::default()).unwrap_err();
        assert!(matches!(
            err,
            NodeError::Runtime(RuntimeError::PublicRpcDenied(_))
        ));
    }

    #[test]
    fn rpc_bind_validation_rejects_public_addresses_even_when_auth_is_configured() {
        let _public = EnvVarGuard::set_value("ATHO_RPC_ALLOW_PUBLIC", "1");
        let auth = RpcAuthConfig {
            enabled: true,
            bind: String::from("127.0.0.1"),
            port: 9010,
            username: String::from("operator"),
            password: String::from("not-the-default-password"),
            ..RpcAuthConfig::default()
        };
        let err = validate_rpc_bind_address("0.0.0.0:9010", &auth)
            .expect_err("public rpc must fail without transport encryption");
        assert!(matches!(
            err,
            NodeError::Runtime(RuntimeError::PublicRpcDenied(_))
        ));
    }

    #[test]
    fn rpc_control_requests_require_authentication_before_dispatch() {
        let auth = RpcAuthConfig {
            enabled: true,
            cookie_auth: true,
            cookie_secret: Some("test-control-cookie".into()),
            ..RpcAuthConfig::default()
        };
        for name in [
            "stop",
            "addnode",
            "disconnectnode",
            "setminingrewardaddress",
            "submitblock",
            "sendrawtransaction",
        ] {
            let request =
                RpcRequest::ExecuteCommand(atho_rpc::command::CommandInvocation::new(name, vec![]));
            assert!(
                authenticate_rpc_request(request.clone(), &auth).is_err(),
                "{name}"
            );
            assert!(
                authenticate_rpc_request(
                    RpcRequest::authenticated(ATHO_RPC_COOKIE_USER, "wrong", request.clone()),
                    &auth
                )
                .is_err(),
                "{name}"
            );
            assert_eq!(
                authenticate_rpc_request(
                    RpcRequest::authenticated(
                        ATHO_RPC_COOKIE_USER,
                        "test-control-cookie",
                        request.clone()
                    ),
                    &auth
                )
                .unwrap(),
                request
            );
        }
    }

    #[test]
    fn rpc_authentication_accepts_cookie_secret_when_enabled() {
        let auth = RpcAuthConfig {
            enabled: true,
            cookie_auth: true,
            cookie_secret: Some(String::from("cookie-secret")),
            ..RpcAuthConfig::default()
        };

        let request = RpcRequest::authenticated(
            ATHO_RPC_COOKIE_USER,
            "cookie-secret",
            RpcRequest::GetNetwork,
        );

        assert_eq!(
            authenticate_rpc_request(request, &auth).expect("cookie auth"),
            RpcRequest::GetNetwork
        );
    }

    #[test]
    fn rpc_bind_validation_accepts_loopback_addresses() {
        assert!(validate_rpc_bind_address("127.0.0.1:9010", &RpcAuthConfig::default()).is_ok());
        assert!(is_loopback_addr("127.0.0.1:9010".parse().unwrap()));
        assert!(is_loopback_addr("[::1]:9010".parse().unwrap()));
        assert!(!is_loopback_addr("0.0.0.0:9010".parse().unwrap()));
    }

    #[test]
    fn api_bind_validation_rejects_public_addresses() {
        let mut config = NodeConfig::new(Network::Testnet).api;
        config.bind = String::from("0.0.0.0");
        let err = validate_api_bind_address(&config).unwrap_err();
        assert!(matches!(
            err,
            NodeError::Runtime(RuntimeError::PublicApiDenied(_))
        ));
    }

    #[test]
    fn api_bind_validation_accepts_loopback_addresses() {
        let config = NodeConfig::new(Network::Testnet).api;
        assert!(validate_api_bind_address(&config).is_ok());
    }

    #[test]
    fn default_p2p_bind_is_public_for_vps_nodes() {
        std::env::remove_var("ATHO_P2P_ADDR");
        assert_eq!(p2p_bind_address(Network::Mainnet), "0.0.0.0:56000");
    }

    #[test]
    fn config_loader_defaults_to_testnet() {
        let conf_path = isolated_conf_path("default-network");
        let _guard = EnvVarGuard::set_path(crate::config::ATHO_CONF_FILE_ENV, &conf_path);
        let previous_network = std::env::var_os("ATHO_NETWORK");
        std::env::remove_var("ATHO_NETWORK");
        let config = load_config_from_env().expect("config");
        if let Some(previous) = previous_network {
            std::env::set_var("ATHO_NETWORK", previous);
        } else {
            std::env::remove_var("ATHO_NETWORK");
        }
        assert_eq!(config.network, Network::Testnet);
    }

    #[test]
    fn config_loader_accepts_prunetest_network_from_env() {
        let conf_path = isolated_conf_path("prunetest-network");
        let _guard = EnvVarGuard::set_path(crate::config::ATHO_CONF_FILE_ENV, &conf_path);
        let previous_network = std::env::var_os("ATHO_NETWORK");
        std::env::set_var("ATHO_NETWORK", "prune-test");
        let config = load_config_from_env().expect("config");
        if let Some(previous) = previous_network {
            std::env::set_var("ATHO_NETWORK", previous);
        } else {
            std::env::remove_var("ATHO_NETWORK");
        }
        assert_eq!(config.network, Network::Prunetest);
        assert_eq!(
            default_rpc_bind_address(Network::Prunetest),
            "127.0.0.1:9310"
        );
        assert_eq!(default_p2p_bind_address(Network::Prunetest), "0.0.0.0:9300");
    }

    #[test]
    fn initial_outbound_peers_deduplicate_targets_that_resolve_to_the_same_socket() {
        std::env::remove_var("ATHO_P2P_PEERS");

        let peers = initial_outbound_peers(
            Network::Regnet,
            vec![
                String::from("localhost:9200"),
                String::from("127.0.0.1:9200"),
                String::from("127.0.0.1:9201"),
            ],
        );

        assert_eq!(peers.len(), 2);
        assert!(peers.iter().any(|peer| peer == "localhost:9200"));
        assert!(peers.iter().any(|peer| peer == "127.0.0.1:9201"));
    }

    #[test]
    fn initial_outbound_peers_try_discovered_anchors_before_static_bootstrap() {
        std::env::remove_var("ATHO_P2P_PEERS");

        let peers = initial_outbound_peers(Network::Mainnet, vec![String::from("8.8.8.8:56000")]);

        assert_eq!(peers.first().map(String::as_str), Some("8.8.8.8:56000"));
        assert!(peers.iter().any(|peer| peer == "74.208.219.116:56000"));
    }

    #[test]
    fn stop_command_response_requests_runtime_shutdown() {
        let response = RpcResponse::Command(atho_rpc::command::CommandResponse {
            command: String::from("stop"),
            group: atho_rpc::command::CommandGroup::Control,
            permission: atho_rpc::command::CommandPermission::NodeAdmin,
            dangerous: true,
            network: String::from("atho-testnet"),
            data: serde_json::json!({
                "stopping": true,
                "network": "atho-testnet",
                "height": 0,
            }),
        });

        assert!(response_requests_runtime_shutdown(&response));
        assert!(!response_requests_runtime_shutdown(&RpcResponse::Network(
            String::from("atho-testnet")
        )));
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
#![cfg_attr(test, allow(clippy::unnecessary_mut_passed))]

//! HTTP API layer for explorer, node-status, and optional transaction broadcast use cases.
//!
//! The public surface here stays narrow by default: local bind, explicit CORS
//! allowlist, rate limits, and read-only routes unless wallet write support is
//! explicitly enabled. HTTP callers read through the existing node service
//! boundary rather than touching LMDB state directly.
use crate::config::ApiConfig;
use crate::dev;
use crate::mempool::MempoolEntry;
use crate::service::{annualized_inflation_strings, next_reward_reference_height, NodeService};
use atho_core::address::{
    address_typo_check, address_typo_check_display, address_typo_check_machine,
    decode_payment_address, decode_payment_address_auto, encode_base56_address, encode_slh_address,
    slh_commitment_from_locking_script,
};
use atho_core::consensus::{
    params::consensus_params_for_network, subsidy,
    tx_policy::minimum_required_fee_atoms_for_serialized_size,
};
use atho_core::constants::{
    ATOMS_PER_ATHO, BOOTSTRAP_SUPPLY_ATOMS, BPS_DENOMINATOR, DECIMALS,
    DEFAULT_WALLET_MIN_CONFIRMATIONS, FIFTH_ERA_BLOCK_REWARD_ATOMS, FOURTH_ERA_BLOCK_REWARD_ATOMS,
    HALVING_INTERVAL_BLOCKS, MAX_BLOCK_LIMIT_VBYTES, MAX_BLOCK_RAW_BYTES, MAX_BLOCK_VBYTES,
    MAX_BLOCK_WEIGHT, MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK, MAX_STANDARD_INPUTS,
    MAX_STANDARD_OUTPUTS, MAX_TRANSACTION_RAW_BYTES, MIN_BLOCK_LIMIT_VBYTES,
    MIN_OUTPUT_AMOUNT_ATOMS, MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE, MIN_TX_FEE_ATOMS,
    MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS, SECOND_ERA_BLOCK_REWARD_ATOMS,
    SEVENTH_ERA_BLOCK_REWARD_ATOMS, SIXTH_ERA_BLOCK_REWARD_ATOMS, TAIL_REWARD_ATOMS,
    TAIL_START_HEIGHT, THIRD_ERA_BLOCK_REWARD_ATOMS,
};
use atho_core::network::Network;
use atho_core::transaction::Transaction;
use atho_rpc::command::CommandInvocation;
use atho_rpc::error::RpcError;
use atho_rpc::request::{RpcRequest, WalletHistoryAddress};
use atho_rpc::response::{RpcResponse, WalletActivityKind, WalletScanSnapshot};
use atho_wallet::payment_uri::{PaymentUri, MAX_PAYMENT_URI_BYTES};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::TrySendError;
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use tungstenite::{protocol::Role, Message, WebSocket};

type SharedSystem = Arc<RwLock<crate::system::AthoSystem>>;
type ExplorerTransaction = (Arc<Transaction>, Option<String>, Option<u64>, Option<u64>);
const DIFFICULTY_DISPLAY_SCALE: u64 = 100_000_000;
const MAX_QUERY_PARAMS: usize = 16;
const MAX_QUERY_KEY_BYTES: usize = 64;
const MAX_QUERY_VALUE_BYTES: usize = 256;
const MAX_TX_BROADCAST_BODY_BYTES: usize = MAX_TRANSACTION_RAW_BYTES * 2 + 4096;
const MAX_BLOCK_SUBMIT_BODY_BYTES: usize = MAX_BLOCK_RAW_BYTES * 2 + 4096;
const MAX_HEADER_SUBMIT_BODY_BYTES: usize = 4096;
const MAX_RATE_LIMIT_IDENTITIES: usize = 4_096;
const MAX_EXPLORER_PAGE_ITEMS: usize = 50;
const MAX_BLOCK_RAW_CHUNK_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_HEAVY_REQUESTS: usize = 2;
const MAX_HEADER_BATCH_ITEMS: usize = 512;
const MAX_PROOF_BATCH_ITEMS: usize = 64;
const MAX_STATUS_BATCH_ITEMS: usize = 64;
const MAX_OUTPOINT_BATCH_ITEMS: usize = 64;
const MAX_RAW_BLOCK_BATCH_ITEMS: usize = 16;
const MAX_RAW_BLOCK_BATCH_BYTES: usize = 256 * 1024;
// Bounded by request/response bytes and heavy-read admission. Larger public
// address sets let mobile wallets finish a consistent scan before a new tip.
const MAX_WALLET_QUERY_ADDRESSES: usize = 256;
const MAX_LIGHT_QUERY_BODY_BYTES: usize = 128 * 1024;
const MAX_EVENT_STREAMS: usize = 64;

fn valid_event_upgrade(upgrade: &str, connection: &str, version: &str, key: &str) -> bool {
    upgrade.eq_ignore_ascii_case("websocket")
        && connection
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        && version == "13"
        && key.len() == 24
        && BASE64_STANDARD
            .decode(key)
            .is_ok_and(|bytes| bytes.len() == 16)
}

pub fn bind_http_server(config: &ApiConfig) -> Result<Server, String> {
    // Resolve once, validate the actual endpoints, and bind that same set.
    // Library callers must not bypass the runtime's loopback-only safeguard,
    // and validation/binding must not perform separate DNS resolutions.
    let addresses = config
        .bind_address()
        .to_socket_addrs()
        .map_err(|err| err.to_string())?
        .collect::<Vec<_>>();
    if addresses.is_empty() || addresses.iter().any(|address| !address.ip().is_loopback()) {
        return Err("HTTP API must bind to loopback; expose a TLS reverse proxy instead".into());
    }
    Server::http(addresses.as_slice()).map_err(|err| err.to_string())
}

pub fn run_http_server(
    server: Server,
    shared: SharedSystem,
    config: ApiConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    let bind = config.bind_address();
    let state = Arc::new(HttpApiState {
        shared,
        config,
        rate_limiter: Mutex::new(RateLimiter::default()),
        heavy_inflight: AtomicUsize::new(0),
        stream_inflight: Arc::new(AtomicUsize::new(0)),
    });
    let _ = dev::append_log("api", &format!("http api listening on {bind}"));

    let worker_count = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(2)
        .clamp(2, 16);
    let (request_tx, request_rx) = mpsc::sync_channel::<Request>(worker_count * 16);
    let request_rx = Arc::new(Mutex::new(request_rx));
    let mut workers = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let state = Arc::clone(&state);
        let request_rx = Arc::clone(&request_rx);
        let worker = thread::Builder::new()
            .name(format!("atho-api-worker-{index}"))
            .spawn(move || loop {
                let request = request_rx
                    .lock()
                    .expect("http api request queue poisoned")
                    .recv();
                match request {
                    Ok(request) => state.handle_request(request),
                    Err(_) => break,
                }
            })
            .map_err(|err| err.to_string())?;
        workers.push(worker);
    }
    while !shutdown.load(Ordering::Acquire) {
        let request = match server.recv_timeout(Duration::from_millis(100)) {
            Ok(Some(request)) => request,
            Ok(None) => continue,
            Err(error) => return Err(error.to_string()),
        };
        match request_tx.try_send(request) {
            Ok(()) => {}
            Err(TrySendError::Full(request)) => {
                let method = request.method().clone();
                let (path, _) = split_url(request.url());
                let remote_ip = request_client_ip(&request, &state.config);
                state.respond(
                    request,
                    ApiReply {
                        status: 503,
                        body: api_error_body(state.config.explorer.network, "server_busy"),
                        allow_origin: None,
                    },
                    &remote_ip,
                    &method,
                    &path,
                );
            }
            Err(TrySendError::Disconnected(_)) => break,
        }
    }
    drop(request_tx);
    let worker_deadline = Instant::now() + Duration::from_secs(1);
    while workers.iter().any(|worker| !worker.is_finished()) && Instant::now() < worker_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    for worker in workers.into_iter().filter(|worker| worker.is_finished()) {
        let _ = worker.join();
    }
    Ok(())
}

struct HttpApiState {
    shared: SharedSystem,
    config: ApiConfig,
    rate_limiter: Mutex<RateLimiter>,
    heavy_inflight: AtomicUsize,
    stream_inflight: Arc<AtomicUsize>,
}

struct HeavyRequestGuard<'a>(&'a AtomicUsize);

impl Drop for HeavyRequestGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct RateLimiter {
    global: BTreeMap<String, VecDeque<u64>>,
    heavy: BTreeMap<String, VecDeque<u64>>,
}

#[derive(Debug, Clone)]
struct ApiReply {
    status: u16,
    body: Value,
    allow_origin: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointClass {
    Standard,
    Heavy,
}

#[derive(Debug, Clone)]
struct ApiError {
    status: u16,
    code: &'static str,
}

#[derive(Debug, Clone)]
struct SupplySnapshot {
    height: u64,
    total_mined_supply_atoms: u128,
    circulating_supply_atoms: u128,
    burned_supply_atoms: u128,
    bootstrap_supply_atoms: u128,
    remaining_bootstrap_supply_atoms: u128,
    estimated_blocks_to_tail_activation: u64,
    tail_active: bool,
    current_block_reward_atoms: u64,
    current_annualized_issuance_atoms: u128,
    coinbase_maturity_blocks: u64,
    active_block_limit_vbytes: u64,
    previous_epoch_usage_bps: u64,
    current_epoch_usage_bps: u64,
}

#[derive(Debug, Clone)]
struct EmissionEraView {
    name: String,
    start_height: u64,
    end_height: Option<u64>,
    blocks_remaining_in_current_era: u64,
    blocks_until_next_era: u64,
    next_era_reward_atoms: u64,
}

impl HttpApiState {
    fn handle_request(&self, mut request: Request) {
        let method = request.method().clone();
        let url = request.url().to_string();
        let remote_ip = request_client_ip(&request, &self.config);
        let origin = header_value(&request, "Origin");
        let allow_origin = origin
            .as_deref()
            .and_then(|origin| self.resolve_allowed_origin(origin));

        let (path, query) = split_url(&url);
        if method == Method::Get && path == "/api/v1/events" {
            return self.handle_websocket_events(request, query, &remote_ip, origin, allow_origin);
        }
        if method != Method::Options {
            if let Err(error) = self.enforce_rate_limit(&remote_ip, classify_endpoint(&path)) {
                let reply = self.error_reply(self.config.explorer.network, error, allow_origin);
                return self.respond(request, reply, &remote_ip, &method, &path);
            }
        }
        let body = if method == Method::Post {
            // Reject forbidden operations/origins before touching a body reader
            // that may block (or send Expect: 100-continue). Keep declared-size
            // rejection first, matching the bounded-reader contract.
            let preflight = if request
                .body_length()
                .is_some_and(|length| length > max_request_body_bytes(&path))
            {
                Err(ApiError {
                    status: 413,
                    code: "request_too_large",
                })
            } else {
                preflight_post_request(
                    &self.config,
                    &path,
                    &query,
                    origin.is_some(),
                    allow_origin.is_some(),
                )
            };
            if let Err(error) = preflight {
                let reply = self.error_reply(self.config.explorer.network, error, allow_origin);
                return self.respond(request, reply, &remote_ip, &method, &path);
            }
            match read_limited_body(&mut request, max_request_body_bytes(&path)) {
                Ok(body) => Some(body),
                Err(error) => {
                    let reply = self.error_reply(self.config.explorer.network, error, allow_origin);
                    return self.respond(request, reply, &remote_ip, &method, &path);
                }
            }
        } else {
            None
        };
        let reply = match self.dispatch_with_body(
            &method,
            &path,
            &query,
            body.as_deref(),
            &remote_ip,
            origin.is_some(),
            allow_origin.clone(),
            true,
        ) {
            Ok(reply) => reply,
            Err(error) => self.error_reply(self.config.explorer.network, error, allow_origin),
        };

        self.respond(request, reply, &remote_ip, &method, &path);
    }

    fn handle_websocket_events(
        &self,
        request: Request,
        mut query: BTreeMap<String, String>,
        remote_ip: &str,
        origin: Option<String>,
        allow_origin: Option<String>,
    ) {
        let reject = |request: Request, status: u16, code: &str| {
            self.respond(
                request,
                ApiReply {
                    status,
                    body: api_error_body(self.config.explorer.network, code),
                    allow_origin: allow_origin.clone(),
                },
                remote_ip,
                &Method::Get,
                "/api/v1/events",
            );
        };
        if origin.is_some() && allow_origin.is_none() {
            return reject(request, 403, "origin_not_allowed");
        }
        if !self.config.public_read_only {
            return reject(request, 403, "public_read_only_required");
        }
        if validate_query(&query).is_err() {
            return reject(request, 400, "invalid_input");
        }
        if self
            .enforce_rate_limit(remote_ip, EndpointClass::Heavy)
            .is_err()
        {
            return reject(request, 429, "rate_limited");
        }
        let upgrade = header_value(&request, "Upgrade").unwrap_or_default();
        let version = header_value(&request, "Sec-WebSocket-Version").unwrap_or_default();
        let connection = header_value(&request, "Connection").unwrap_or_default();
        let Some(key) = header_value(&request, "Sec-WebSocket-Key") else {
            return reject(request, 400, "websocket_upgrade_required");
        };
        if !valid_event_upgrade(&upgrade, &connection, &version, &key) {
            return reject(request, 400, "websocket_upgrade_required");
        }
        if self
            .stream_inflight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_EVENT_STREAMS).then_some(current + 1)
            })
            .is_err()
        {
            return reject(request, 503, "server_busy");
        }

        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = BASE64_STANDARD.encode(hasher.finalize());
        let mut response = Response::empty(StatusCode(101));
        if let Ok(header) = Header::from_bytes("Sec-WebSocket-Accept", accept) {
            response = response.with_header(header);
        }
        let stream = request.upgrade("websocket", response);
        let shared = Arc::clone(&self.shared);
        let stream_inflight = Arc::clone(&self.stream_inflight);
        let spawn_result = thread::Builder::new()
            .name(String::from("atho-api-events"))
            .spawn(move || {
                let mut websocket = WebSocket::from_raw_socket(stream, Role::Server, None);
                loop {
                    let payload = {
                        let service = shared.read().expect("http api node service lock poisoned");
                        network_changes_value(&service, &query)
                    };
                    let value = match payload {
                        Ok(value) => value,
                        Err(error) => api_error_body(
                            shared
                                .read()
                                .expect("http api node service lock poisoned")
                                .network(),
                            error.code,
                        ),
                    };
                    if websocket.send(Message::Text(value.to_string())).is_err() {
                        break;
                    }
                    if let Some(sequence) = value.get("next_after_sequence").and_then(Value::as_u64)
                    {
                        query.insert(String::from("after_sequence"), sequence.to_string());
                    }
                    if let Some(hash) = value
                        .get("applied_tip")
                        .and_then(|tip| tip.get("hash"))
                        .and_then(Value::as_str)
                    {
                        query.insert(String::from("known_tip_hash"), hash.to_string());
                    }
                    thread::sleep(Duration::from_secs(2));
                }
                stream_inflight.fetch_sub(1, Ordering::Release);
            });
        if spawn_result.is_err() {
            self.stream_inflight.fetch_sub(1, Ordering::Release);
        }
    }

    fn respond(
        &self,
        request: Request,
        reply: ApiReply,
        remote_ip: &str,
        method: &Method,
        path: &str,
    ) {
        let body = match serde_json::to_vec(&reply.body) {
            Ok(body) => body,
            Err(_) => serde_json::to_vec(&api_error_body(
                self.config.explorer.network,
                "internal_error",
            ))
            .unwrap_or_else(|_| b"{\"success\":false,\"error\":\"internal_error\"}".to_vec()),
        };

        let mut response = Response::from_data(body).with_status_code(StatusCode(reply.status));
        if let Ok(header) = Header::from_bytes("Content-Type", "application/json; charset=utf-8") {
            response = response.with_header(header);
        }
        if let Ok(header) = Header::from_bytes("Cache-Control", "no-store") {
            response = response.with_header(header);
        }
        if let Some(origin) = reply.allow_origin {
            if let Ok(header) = Header::from_bytes("Access-Control-Allow-Origin", origin) {
                response = response.with_header(header);
            }
            if let Ok(header) = Header::from_bytes("Vary", "Origin") {
                response = response.with_header(header);
            }
            let methods = cors_allowed_methods(&self.config);
            if let Ok(header) = Header::from_bytes("Access-Control-Allow-Methods", methods) {
                response = response.with_header(header);
            }
            if let Ok(header) = Header::from_bytes("Access-Control-Allow-Headers", "Content-Type") {
                response = response.with_header(header);
            }
        }

        let _ = request.respond(response);
        if dev::trace_logs_enabled() {
            let _ = dev::append_log(
                "api",
                &format!("{remote_ip} {method:?} {} {}", path, reply.status),
            );
        }
    }

    #[cfg(test)]
    fn dispatch(
        &self,
        method: &Method,
        path: &str,
        query: &BTreeMap<String, String>,
        remote_ip: &str,
        origin_present: bool,
        allow_origin: Option<String>,
    ) -> Result<ApiReply, ApiError> {
        self.dispatch_with_body(
            method,
            path,
            query,
            None,
            remote_ip,
            origin_present,
            allow_origin,
            false,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "HTTP dispatch keeps request context explicit instead of packing transient routing state"
    )]
    fn dispatch_with_body(
        &self,
        method: &Method,
        path: &str,
        query: &BTreeMap<String, String>,
        body: Option<&str>,
        remote_ip: &str,
        origin_present: bool,
        allow_origin: Option<String>,
        rate_limit_checked: bool,
    ) -> Result<ApiReply, ApiError> {
        if origin_present && allow_origin.is_none() {
            return Err(ApiError {
                status: 403,
                code: "origin_not_allowed",
            });
        }

        if method == &Method::Options {
            return allow_origin
                .map(|origin| ApiReply {
                    status: 204,
                    body: api_identity_body(self.config.explorer.network),
                    allow_origin: Some(origin),
                })
                .ok_or(ApiError {
                    status: 403,
                    code: "origin_not_allowed",
                });
        }

        if method != &Method::Get && method != &Method::Post {
            return Err(ApiError {
                status: 405,
                code: "method_not_allowed",
            });
        }
        if method == &Method::Post && !is_write_api_path(path) && !is_read_query_api_path(path) {
            return Err(ApiError {
                status: 405,
                code: "method_not_allowed",
            });
        }

        validate_path(path)?;
        validate_query(query)?;

        if !rate_limit_checked {
            let endpoint_class = classify_endpoint(path);
            self.enforce_rate_limit(remote_ip, endpoint_class)?;
        }

        let network = self
            .shared
            .read()
            .expect("http api node service lock poisoned")
            .network();
        if (method == &Method::Get || is_read_query_api_path(path)) && !self.config.public_read_only
        {
            return Err(ApiError {
                status: 403,
                code: "public_read_only_required",
            });
        }

        let _heavy_guard = if (method == &Method::Get || is_read_query_api_path(path))
            && classify_endpoint(path) == EndpointClass::Heavy
        {
            self.heavy_inflight
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    (current < MAX_CONCURRENT_HEAVY_REQUESTS).then_some(current + 1)
                })
                .map_err(|_| ApiError {
                    status: 503,
                    code: "server_busy",
                })?;
            Some(HeavyRequestGuard(&self.heavy_inflight))
        } else {
            None
        };

        let data = if method == &Method::Post && is_read_query_api_path(path) {
            let service = self
                .shared
                .read()
                .expect("http api node service lock poisoned");
            route_read_post_request(
                &self.config,
                &service,
                network,
                path,
                query,
                body.unwrap_or_default(),
            )?
        } else if method == &Method::Post {
            let mut service = self
                .shared
                .write()
                .expect("http api node service lock poisoned");
            match route_post_request(
                &self.config,
                &mut service,
                network,
                path,
                query,
                body.unwrap_or_default(),
            ) {
                Ok(data) => data,
                Err(error) => {
                    let _ = dev::append_log(
                        "api",
                        &format!(
                            "request failed network={} path={} error={}",
                            network.domain_tag(),
                            path,
                            error.code
                        ),
                    );
                    return Err(error);
                }
            }
        } else {
            let service = self
                .shared
                .read()
                .expect("http api node service lock poisoned");
            match route_request(&self.config, &service, network, path, query) {
                Ok(data) => data,
                Err(error) => {
                    let _ = dev::append_log(
                        "api",
                        &format!(
                            "request failed network={} path={} error={}",
                            network.domain_tag(),
                            path,
                            error.code
                        ),
                    );
                    return Err(error);
                }
            }
        };

        let body = json!({
            "success": true,
            "network": network.domain_tag(),
            "network_id": network.id(),
            "network_name": network.domain_tag(),
            "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
            "api_version": "v1",
            "node_version": atho_core::version::VERSION,
            "data": data,
        });
        let bytes = serde_json::to_vec(&body).map_err(|_| ApiError {
            status: 500,
            code: "internal_error",
        })?;
        if bytes.len() > self.config.max_response_bytes {
            return Err(ApiError {
                status: 413,
                code: "response_too_large",
            });
        }

        Ok(ApiReply {
            status: 200,
            body,
            allow_origin,
        })
    }

    fn resolve_allowed_origin(&self, origin: &str) -> Option<String> {
        self.config
            .cors
            .allowed_origins
            .iter()
            .find(|allowed| allowed.as_str() == origin)
            .cloned()
    }

    fn enforce_rate_limit(
        &self,
        remote_ip: &str,
        endpoint_class: EndpointClass,
    ) -> Result<(), ApiError> {
        if !self.config.rate_limit.enabled {
            return Ok(());
        }
        let now = unix_timestamp();
        let mut limiter = self
            .rate_limiter
            .lock()
            .expect("http api rate limiter mutex poisoned");
        prune_rate_limit_identities(&mut limiter.global, now);
        prune_rate_limit_identities(&mut limiter.heavy, now);
        if !allow_rate_limit(
            limiter.global.entry(remote_ip.to_string()).or_default(),
            self.config.rate_limit.requests_per_minute as usize,
            now,
        ) {
            return Err(ApiError {
                status: 429,
                code: "rate_limited",
            });
        }
        if endpoint_class == EndpointClass::Heavy
            && !allow_rate_limit(
                limiter.heavy.entry(remote_ip.to_string()).or_default(),
                self.config.rate_limit.heavy_requests_per_minute as usize,
                now,
            )
        {
            return Err(ApiError {
                status: 429,
                code: "rate_limited",
            });
        }
        Ok(())
    }

    fn error_reply(
        &self,
        network: Network,
        error: ApiError,
        allow_origin: Option<String>,
    ) -> ApiReply {
        ApiReply {
            status: error.status,
            body: api_error_body(network, error.code),
            allow_origin,
        }
    }
}

fn cors_allowed_methods(_config: &ApiConfig) -> &'static str {
    // POST is also used by bounded, read-only batch queries. Transaction and
    // mining writes still require their explicit operator feature flags.
    "GET, POST, OPTIONS"
}

fn api_identity_body(network: Network) -> Value {
    json!({
        "success": true,
        "network": network.domain_tag(),
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
    })
}

fn api_error_body(network: Network, error: &str) -> Value {
    let mut body = api_identity_body(network);
    if let Value::Object(ref mut object) = body {
        object.insert(String::from("success"), Value::Bool(false));
        object.insert(String::from("error"), Value::String(error.to_string()));
    }
    body
}

fn route_request(
    config: &ApiConfig,
    service: &NodeService,
    network: Network,
    path: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let parts = path
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() < 2 || parts[0] != "api" || parts[1] != "v1" {
        return Err(ApiError {
            status: 404,
            code: "not_found",
        });
    }

    match parts.get(2).copied() {
        Some("health") if parts.len() == 3 => health_value(service),
        Some("status") if parts.len() == 3 => status_value(config, service),
        Some("tip") if parts.len() == 3 => tip_value(service),
        Some("chain") if parts.get(3) == Some(&"tip") && parts.len() == 4 => {
            chain_tip_value(service)
        }
        Some("chain") if parts.get(3) == Some(&"checkpoints") && parts.len() == 4 => {
            chain_checkpoints_value(service)
        }
        Some("headers") if parts.len() == 3 => headers_value(service, query),
        Some("headers") if parts.len() == 4 => header_by_height_value(service, parts[3]),
        Some("block-filters") if parts.len() == 3 => compact_filters_value(service, query),
        Some("block-filter") if parts.len() == 5 => {
            compact_filter_value(service, parts[3], parts[4])
        }
        Some("capabilities") if parts.len() == 3 => capabilities_value(config, service),
        Some("limits") if parts.len() == 3 => limits_value(config),
        Some("blocks") if parts.get(3) == Some(&"latest") && parts.len() == 4 => {
            latest_blocks_value(service, query)
        }
        Some("block")
            if parts.get(3) == Some(&"height") && parts.len() == 6 && parts[5] == "summary" =>
        {
            block_summary_value(service, "height", parts[4])
        }
        Some("block")
            if parts.get(3) == Some(&"hash") && parts.len() == 6 && parts[5] == "summary" =>
        {
            block_summary_value(service, "hash", parts[4])
        }
        Some("block")
            if parts.get(3) == Some(&"height")
                && parts.len() == 6
                && parts[5] == "transactions" =>
        {
            block_transactions_value(service, "height", parts[4], query)
        }
        Some("block")
            if parts.get(3) == Some(&"hash") && parts.len() == 6 && parts[5] == "transactions" =>
        {
            block_transactions_value(service, "hash", parts[4], query)
        }
        Some("block")
            if parts.get(3) == Some(&"height") && parts.len() == 6 && parts[5] == "raw" =>
        {
            block_raw_chunk_value(config, service, "height", parts[4], query)
        }
        Some("block") if parts.get(3) == Some(&"hash") && parts.len() == 6 && parts[5] == "raw" => {
            block_raw_chunk_value(config, service, "hash", parts[4], query)
        }
        Some("block") if parts.len() == 6 && parts[5] == "header" => {
            block_header_value(service, parts[3], parts[4])
        }
        Some("blocks") if parts.len() == 5 && parts[4] == "header" => {
            block_header_value(service, "hash", parts[3])
        }
        Some("block") if parts.get(3) == Some(&"height") && parts.len() == 5 => {
            block_detail_value(config, service, "height", parts[4], query)
        }
        Some("block") if parts.get(3) == Some(&"hash") && parts.len() == 5 => {
            block_detail_value(config, service, "hash", parts[4], query)
        }
        Some("tx") if parts.len() == 5 && parts[4] == "summary" => {
            transaction_summary_value(service, parts[3])
        }
        Some("tx") if parts.len() == 5 && parts[4] == "inputs" => {
            transaction_parts_value(service, parts[3], "inputs", query)
        }
        Some("tx") if parts.len() == 5 && parts[4] == "outputs" => {
            transaction_parts_value(service, parts[3], "outputs", query)
        }
        Some("tx") if parts.len() == 5 && parts[4] == "assurance" => {
            let mut args = vec![parts[3].to_string()];
            if let Some(exposure_atoms) = query.get("exposure_atoms") {
                args.push(exposure_atoms.clone());
            }
            command_value(service, "getsettlementassurance", args)
        }
        Some("tx") if parts.len() == 5 && parts[4] == "proof" => {
            transaction_merkle_proof_value(service, parts[3])
        }
        Some("tx") if parts.len() == 5 && parts[4] == "status" => {
            transaction_status_value(service, parts[3])
        }
        Some("tx") if parts.len() == 4 => {
            command_value(service, "getrawtransaction", vec![parts[3].to_string()])
        }
        Some("tx") if parts.len() == 6 && parts[4] == "spending" => command_value(
            service,
            "gettxspendingprevout",
            vec![parts[3].to_string(), parts[5].to_string()],
        ),
        Some("address-check") if parts.len() == 3 => address_check_value(network, query),
        Some("address") if parts.len() == 4 => {
            address_summary_value(service, network, parts[3], query)
        }
        Some("address") if parts.len() == 5 && parts[4] == "utxos" => {
            address_utxos_value(service, network, parts[3], query)
        }
        Some("outpoint") if parts.len() == 5 => outpoint_value(service, parts[3], parts[4]),
        Some("mempool") if parts.len() == 5 && parts[3] == "tx" => {
            mempool_tx_value(service, network, parts[4])
        }
        Some("mempool") if parts.len() == 4 && parts[3] == "fee-estimate" => {
            mempool_fee_estimate_value(service, query)
        }
        Some("mempool") if parts.len() == 4 && parts[3] == "summary" => {
            mempool_summary_value(service)
        }
        Some("mempool") if parts.len() == 3 => mempool_value(service, query),
        Some("metrics") if parts.len() == 3 => metrics_value(service),
        Some("fees") if parts.len() == 3 => fees_value(service, network),
        Some("inflation") if parts.len() == 3 => inflation_value(service, network),
        Some("supply") if parts.len() == 3 => supply_value(service, network),
        Some("mining") if parts.len() == 4 && parts[3] == "info" => {
            mining_info_value(config, service)
        }
        Some("mining") if parts.len() == 4 && parts[3] == "template" => {
            mining_template_value(config, service)
        }
        Some("mining") if parts.len() == 5 && parts[3] == "template" && parts[4] == "summary" => {
            mining_template_summary_value(config, service)
        }
        Some("peers") if parts.len() == 4 && parts[3] == "summary" => peers_summary_value(service),
        Some("network") if parts.len() == 4 && parts[3] == "stats" => network_stats_value(service),
        Some("network") if parts.len() == 4 && parts[3] == "reorgs" => {
            network_reorgs_value(service, query)
        }
        Some("network") if parts.len() == 4 && parts[3] == "settlement-evidence" => {
            let args = query
                .get("limit")
                .map(|limit| vec![limit.clone()])
                .unwrap_or_default();
            command_value(service, "getsettlementevidence", args)
        }
        Some("network") if parts.len() == 4 && parts[3] == "changes" => {
            network_changes_value(service, query)
        }
        Some("network") if parts.len() == 4 && parts[3] == "hashrate" => {
            network_hashrate_value(service)
        }
        Some("network") if parts.len() == 4 && parts[3] == "uptime" => {
            network_uptime_value(service)
        }
        Some("network") if parts.len() == 4 && parts[3] == "peers" => network_peers_value(service),
        Some("network") if parts.len() == 4 && parts[3] == "inflation" => {
            inflation_value(service, network)
        }
        Some("network") if parts.len() == 4 && parts[3] == "supply" => {
            supply_value(service, network)
        }
        Some("network") if parts.len() == 4 && parts[3] == "difficulty" => {
            network_difficulty_value(service)
        }
        Some("network") if parts.len() == 4 && parts[3] == "blocktime" => {
            network_blocktime_value(service)
        }
        Some("network") if parts.len() == 4 && parts[3] == "fees" => fees_value(service, network),
        Some("network") if parts.len() == 3 => network_value(config, service),
        _ => Err(ApiError {
            status: 404,
            code: "not_found",
        }),
    }
}

fn route_post_request(
    config: &ApiConfig,
    service: &mut NodeService,
    _network: Network,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &str,
) -> Result<Value, ApiError> {
    if !query.is_empty() {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }

    match path {
        "/api/v1/tx/broadcast" | "/api/v1/tx/sendraw" | "/api/v1/sendrawtransaction" => {
            if !config.wallet_enabled {
                return Err(ApiError {
                    status: 403,
                    code: "wallet_api_disabled",
                });
            }
            let raw_tx_hex = parse_raw_transaction_request_body(body)?;
            service
                .broadcast_raw_transaction_hex_value(&raw_tx_hex)
                .map_err(map_broadcast_rpc_error)
        }
        "/api/v1/mining/submitblock" | "/api/v1/submitblock" => {
            if !config.mining_enabled {
                return Err(ApiError {
                    status: 403,
                    code: "mining_api_disabled",
                });
            }
            let raw_block_hex = parse_raw_block_request_body(body)?;
            service
                .submit_raw_block_hex_value(&raw_block_hex)
                .map_err(map_submitblock_rpc_error)
        }
        "/api/v1/mining/submitheader" | "/api/v1/submitheader" => {
            if !config.mining_enabled {
                return Err(ApiError {
                    status: 403,
                    code: "mining_api_disabled",
                });
            }
            let raw_header_hex = parse_raw_header_request_body(body)?;
            service
                .submit_raw_header_hex_value(&raw_header_hex)
                .map_err(map_submitheader_rpc_error)
        }
        _ => Err(ApiError {
            status: 405,
            code: "method_not_allowed",
        }),
    }
}

fn route_read_post_request(
    config: &ApiConfig,
    service: &NodeService,
    network: Network,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &str,
) -> Result<Value, ApiError> {
    if !query.is_empty() {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    match path {
        "/api/v1/tx/test-accept" => {
            let raw_tx_hex = parse_raw_transaction_request_body(body)?;
            service
                .test_raw_transaction_acceptance_value(&raw_tx_hex)
                .map_err(map_broadcast_rpc_error)
        }
        "/api/v1/tx/status/batch" => transaction_status_batch_value(service, body),
        "/api/v1/tx/proofs/batch" => transaction_merkle_proof_batch_value(service, body),
        "/api/v1/outpoints/status/batch" => outpoint_status_batch_value(service, body),
        "/api/v1/mempool/conflicts/query" => mempool_conflicts_query_value(service, body),
        "/api/v1/blocks/raw/batch" => block_raw_batch_value(config, service, body),
        "/api/v1/wallet/sync" => wallet_scan_query_value(service, network, body, "sync"),
        "/api/v1/wallet/utxos/query" => wallet_scan_query_value(service, network, body, "utxos"),
        "/api/v1/wallet/history/query" => {
            wallet_scan_query_value(service, network, body, "history")
        }
        "/api/v1/wallet/balance/query" => {
            wallet_scan_query_value(service, network, body, "balance")
        }
        "/api/v1/wallet/txs/query" => {
            wallet_scan_query_value(service, network, body, "transactions")
        }
        _ => Err(ApiError {
            status: 405,
            code: "method_not_allowed",
        }),
    }
}

fn is_transaction_broadcast_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/tx/broadcast" | "/api/v1/tx/sendraw" | "/api/v1/sendrawtransaction"
    )
}

fn preflight_post_request(
    config: &ApiConfig,
    path: &str,
    query: &BTreeMap<String, String>,
    origin_present: bool,
    origin_allowed: bool,
) -> Result<(), ApiError> {
    if origin_present && !origin_allowed {
        return Err(ApiError {
            status: 403,
            code: "origin_not_allowed",
        });
    }
    validate_path(path)?;
    validate_query(query)?;
    if !is_write_api_path(path) && !is_read_query_api_path(path) {
        return Err(ApiError {
            status: 405,
            code: "method_not_allowed",
        });
    }
    if is_transaction_broadcast_path(path) && !config.wallet_enabled {
        return Err(ApiError {
            status: 403,
            code: "wallet_api_disabled",
        });
    }
    if is_mining_submit_path(path) && !config.mining_enabled {
        return Err(ApiError {
            status: 403,
            code: "mining_api_disabled",
        });
    }
    if is_read_query_api_path(path) && !config.public_read_only {
        return Err(ApiError {
            status: 403,
            code: "public_read_only_required",
        });
    }
    Ok(())
}

fn is_mining_submit_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/mining/submitblock"
            | "/api/v1/submitblock"
            | "/api/v1/mining/submitheader"
            | "/api/v1/submitheader"
    )
}

fn is_write_api_path(path: &str) -> bool {
    is_transaction_broadcast_path(path) || is_mining_submit_path(path)
}

fn is_read_query_api_path(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/tx/test-accept"
            | "/api/v1/tx/status/batch"
            | "/api/v1/tx/proofs/batch"
            | "/api/v1/outpoints/status/batch"
            | "/api/v1/mempool/conflicts/query"
            | "/api/v1/blocks/raw/batch"
            | "/api/v1/wallet/sync"
            | "/api/v1/wallet/utxos/query"
            | "/api/v1/wallet/history/query"
            | "/api/v1/wallet/balance/query"
            | "/api/v1/wallet/txs/query"
    )
}

fn max_request_body_bytes(path: &str) -> usize {
    match path {
        "/api/v1/mining/submitblock" | "/api/v1/submitblock" => MAX_BLOCK_SUBMIT_BODY_BYTES,
        "/api/v1/mining/submitheader" | "/api/v1/submitheader" => MAX_HEADER_SUBMIT_BODY_BYTES,
        path if is_read_query_api_path(path) => MAX_LIGHT_QUERY_BODY_BYTES,
        _ => MAX_TX_BROADCAST_BODY_BYTES,
    }
}

fn parse_raw_transaction_request_body(body: &str) -> Result<String, ApiError> {
    parse_hex_payload_body(
        body,
        &[
            "raw_tx_hex",
            "transaction_hex",
            "tx_hex",
            "raw_transaction_hex",
        ],
    )
}

fn parse_raw_block_request_body(body: &str) -> Result<String, ApiError> {
    parse_hex_payload_body(body, &["raw_block_hex", "block_hex", "raw_hex", "hex"])
}

fn parse_raw_header_request_body(body: &str) -> Result<String, ApiError> {
    parse_hex_payload_body(body, &["raw_header_hex", "header_hex", "raw_hex", "hex"])
}

fn parse_hex_payload_body(body: &str, accepted_keys: &[&str]) -> Result<String, ApiError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    if trimmed.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed).map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        for key in accepted_keys {
            if let Some(raw) = value.get(key).and_then(Value::as_str) {
                if raw.trim().is_empty() {
                    break;
                }
                return Ok(raw.to_string());
            }
        }
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    Ok(trimmed.to_string())
}

fn map_broadcast_rpc_error(error: RpcError) -> ApiError {
    let lowered = error
        .details
        .as_deref()
        .unwrap_or(error.message.as_str())
        .to_ascii_lowercase();
    if lowered.contains("transaction submission is paused") {
        return ApiError {
            status: 503,
            code: "node_not_synced",
        };
    }
    ApiError {
        status: 400,
        code: "rejected_transaction",
    }
}

fn map_submitblock_rpc_error(error: RpcError) -> ApiError {
    let lowered = error
        .details
        .as_deref()
        .unwrap_or(error.message.as_str())
        .to_ascii_lowercase();
    if lowered.contains("stale mining template") {
        return ApiError {
            status: 409,
            code: "stale_block",
        };
    }
    if lowered.contains("block template generation is paused")
        || lowered.contains("node is not running")
        || lowered.contains("headers are still synchronizing")
    {
        return ApiError {
            status: 503,
            code: "node_not_synced",
        };
    }
    ApiError {
        status: 400,
        code: "rejected_block",
    }
}

fn map_submitheader_rpc_error(error: RpcError) -> ApiError {
    let lowered = error
        .details
        .as_deref()
        .unwrap_or(error.message.as_str())
        .to_ascii_lowercase();
    if lowered.contains("header") || lowered.contains("sequence") || lowered.contains("target") {
        return ApiError {
            status: 400,
            code: "rejected_header",
        };
    }
    ApiError {
        status: 400,
        code: "rejected_header",
    }
}

fn status_value(config: &ApiConfig, service: &NodeService) -> Result<Value, ApiError> {
    let status = service.node_status();
    let reorg = command_value(service, "getreorginfo", Vec::new())?;
    let validation_safe = status
        .network_diagnostics
        .chain_validation_status
        .is_empty()
        || status.network_diagnostics.safe_to_serve;
    let peers_ok = status.network_diagnostics.peer_count > 0
        || matches!(status.network, Network::Regnet | Network::Prunetest);
    let chain_synced = status.running
        && status.headers_synced
        && status.network_diagnostics.safe_to_serve
        && peers_ok
        && validation_safe;
    let index_tip_hash = service.explorer_index().tip_hash();
    Ok(json!({
        "api_online": true,
        "api_version": "v1",
        "network_id": status.network.id(),
        "network_name": status.network.domain_tag(),
        "node_version": atho_core::version::VERSION,
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(status.network)),
        "running": status.running,
        "headers_synced": status.headers_synced,
        "chain_synced": chain_synced,
        "height": status.block_count,
        "chain_height": status.block_count,
        "blockchain_size_bytes": status.blockchain_size_bytes,
        "tip_hash": hex::encode(status.tip_hash),
        "tip_timestamp": status.tip_timestamp,
        "mempool_count": status.mempool_count,
        "peer_count": status.network_diagnostics.peer_count,
        "sync_best_height": status.sync_best_height,
        "sync_mode": status.network_diagnostics.sync_mode.clone(),
        "chain_validation_status": status.network_diagnostics.chain_validation_status.clone(),
        "safe_to_mine": status.network_diagnostics.safe_to_mine,
        "safe_to_serve": status.network_diagnostics.safe_to_serve,
        "validation_lag_blocks": status.network_diagnostics.validation_lag_blocks,
        "pending_validation_blocks": status.network_diagnostics.pending_validation_blocks,
        "untrusted_downloaded_blocks": status.network_diagnostics.untrusted_downloaded_blocks,
        "reorg": reorg,
        "pruning": pruning_value(service),
        "index": {
            "enabled": service.explorer_index_enabled(),
            "ready": service.explorer_index_ready(),
            "height": service.explorer_index().tip_height(),
            "tip_hash": hex::encode(index_tip_hash),
            "source": service.explorer_index_source(),
            "snapshot_enabled": service.explorer_snapshot_enabled(),
            "snapshot_persisted_at": service.explorer_snapshot_persisted_unix(),
        },
        "api": {
            "public_read_only": config.public_read_only,
            "wallet_enabled": config.wallet_enabled,
            "mining_enabled": config.mining_enabled,
            "admin_enabled": config.admin_enabled,
            "max_response_bytes": config.max_response_bytes,
        }
    }))
}

fn health_value(service: &NodeService) -> Result<Value, ApiError> {
    let status = service.node_status();
    let validation_safe = status
        .network_diagnostics
        .chain_validation_status
        .is_empty()
        || status.network_diagnostics.safe_to_serve;
    let peers_ok = status.network_diagnostics.peer_count > 0
        || matches!(status.network, Network::Regnet | Network::Prunetest);
    let chain_synced = status.running
        && status.headers_synced
        && status.network_diagnostics.safe_to_serve
        && peers_ok
        && validation_safe;
    let health = network_health_label(&status);
    Ok(json!({
        "api_online": true,
        "network_id": status.network.id(),
        "network_name": status.network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(status.network)),
        "node_version": atho_core::version::VERSION,
        "running": status.running,
        "headers_synced": status.headers_synced,
        "chain_synced": chain_synced,
        "syncing": !chain_synced,
        "chain_height": status.block_count,
        "sync_best_height": status.sync_best_height,
        "peer_count": status.network_diagnostics.peer_count,
        "mempool_count": status.mempool_count,
        "sync_mode": status.network_diagnostics.sync_mode.clone(),
        "chain_validation_status": status.network_diagnostics.chain_validation_status.clone(),
        "safe_to_mine": status.network_diagnostics.safe_to_mine,
        "validation_lag_blocks": status.network_diagnostics.validation_lag_blocks,
        "index_ready": service.explorer_index_ready(),
        "index_source": service.explorer_index_source(),
        "prune_healthy": service.node_ref().prune_state().healthy(),
        "status": health,
    }))
}

fn pruning_value(service: &NodeService) -> Value {
    let prune = service.node_ref().prune_state();
    json!({
        "healthy": prune.healthy(),
        "prune_depth_blocks": service.node_ref().prune_depth(),
        "eligible_height": prune.eligible_height,
        "highest_pruned_height": prune.highest_pruned_height,
        "retained_raw_bytes": prune.retained_raw_bytes,
        "pruned_blocks_total": prune.pruned_blocks_total,
        "reclaimed_bytes_total": prune.reclaimed_bytes_total,
        "pending_delete_files": &prune.pending_delete_files,
        "last_attempt_tip_height": prune.last_attempt_tip_height,
        "last_success_tip_height": prune.last_success_tip_height,
        "last_attempt_unix": prune.last_attempt_unix,
        "last_success_unix": prune.last_success_unix,
        "last_error": prune.last_error.as_deref(),
    })
}

fn tip_value(service: &NodeService) -> Result<Value, ApiError> {
    let status = service.node_status();
    Ok(json!({
        "network_id": status.network.id(),
        "network_name": status.network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(status.network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "height": status.block_count,
        "hash": hex::encode(status.tip_hash),
        "timestamp": status.tip_timestamp,
    }))
}

fn chain_tip_value(service: &NodeService) -> Result<Value, ApiError> {
    let status = service.node_status();
    let record = service
        .node_ref()
        .block_record_by_height(status.block_count)
        .ok_or(ApiError {
            status: 500,
            code: "archive_read_failed",
        })?;
    Ok(json!({
        "height": record.height,
        "hash": hex::encode(record.block_hash),
        "previous_block_hash": hex::encode(record.previous_block_hash),
        "timestamp": record.timestamp,
        "chainwork_hex": hex::encode(&record.chainwork),
        "chainwork_encoding": "unsigned_big_endian_hex",
        "raw_header_hex": hex::encode(record.header().canonical_bytes()),
        "header_size_bytes": record.header().canonical_size_bytes(),
        "sync_target_height": status.sync_best_height,
        "headers_synced": status.headers_synced,
    }))
}

fn chain_checkpoints_value(service: &NodeService) -> Result<Value, ApiError> {
    let checkpoint = service
        .node_ref()
        .finalized_checkpoint()
        .map_err(|_| ApiError {
            status: 500,
            code: "archive_read_failed",
        })?;
    let checkpoints = checkpoint
        .map(|checkpoint| {
            json!({
                "height": checkpoint.height,
                "block_hash": hex::encode(checkpoint.block_hash),
                "chainwork_hex": hex::encode(checkpoint.chainwork),
                "timestamp": checkpoint.timestamp,
                "ruleset_version": checkpoint.ruleset_version,
                "network": checkpoint.network.domain_tag(),
                "wallet_trust": "informational_unpinned",
            })
        })
        .into_iter()
        .collect::<Vec<_>>();
    Ok(json!({
        "observed_tip_height": service.node_ref().height(),
        "observed_tip_hash": hex::encode(service.node_ref().tip_hash()),
        "max_reorg_depth_blocks": service.node_ref().max_reorg_depth(),
        "authentication": "none_node_asserted",
        "authenticated": false,
        "checkpoints": checkpoints,
        "warning": "A wallet must authenticate or compile approved checkpoints; a node response alone is not trusted.",
    }))
}

fn render_light_header(record: &atho_storage::db::BlockArchiveRecord) -> Value {
    let header = record.header();
    json!({
        "height": record.height,
        "hash": hex::encode(record.block_hash),
        "previous_block_hash": hex::encode(record.previous_block_hash),
        "merkle_root": hex::encode(record.merkle_root),
        "witness_root": hex::encode(record.witness_root),
        "timestamp": record.timestamp,
        "difficulty_target": hex::encode(record.difficulty_target_or_bits),
        "nonce": record.nonce,
        "chainwork_hex": hex::encode(&record.chainwork),
        "chainwork_encoding": "unsigned_big_endian_hex",
        "main_chain": record.main_chain,
        "fully_validated": record.fully_validated,
        "raw_header_hex": hex::encode(header.canonical_bytes()),
        "header_size_bytes": header.canonical_size_bytes(),
    })
}

fn headers_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let from = parse_optional_u64(query.get("from"), 0)?;
    let count = query
        .get("count")
        .map(|value| {
            value.parse::<usize>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?
        .unwrap_or(128)
        .clamp(1, MAX_HEADER_BATCH_ITEMS);
    let tip_height = service.node_ref().height();
    let mut headers = Vec::with_capacity(count);
    if from <= tip_height {
        let last = from
            .saturating_add(count.saturating_sub(1) as u64)
            .min(tip_height);
        for height in from..=last {
            let record = service
                .node_ref()
                .block_record_by_height(height)
                .ok_or(ApiError {
                    status: 500,
                    code: "archive_read_failed",
                })?;
            headers.push(render_light_header(&record));
        }
    }
    let returned = headers.len();
    let next_height = from.saturating_add(returned as u64);
    Ok(json!({
        "from_height": from,
        "requested_count": count,
        "returned_count": returned,
        "tip_height": tip_height,
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "next_height": next_height,
        "has_more": returned > 0 && next_height <= tip_height,
        "headers": headers,
    }))
}

fn header_by_height_value(service: &NodeService, height: &str) -> Result<Value, ApiError> {
    let height = height.parse::<u64>().map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let record = service
        .node_ref()
        .block_record_by_height(height)
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })?;
    Ok(render_light_header(&record))
}

fn render_compact_filter(record: &atho_storage::db::BlockArchiveRecord) -> Value {
    json!({
        "filter_type": atho_storage::compact_filter::BASIC_FILTER_TYPE,
        "golomb_rice_p": atho_storage::compact_filter::BASIC_FILTER_P,
        "hash_range_m": atho_storage::compact_filter::BASIC_FILTER_M,
        "height": record.height,
        "block_hash": hex::encode(record.block_hash),
        "previous_block_hash": hex::encode(record.previous_block_hash),
        "main_chain": record.main_chain,
        "element_count": record.compact_filter_element_count,
        "filter_hex": hex::encode(&record.compact_filter),
        "filter_hash": hex::encode(record.compact_filter_hash),
        "filter_header": hex::encode(record.compact_filter_header),
    })
}

fn compact_filter_value(
    service: &NodeService,
    kind: &str,
    reference: &str,
) -> Result<Value, ApiError> {
    if !matches!(kind, "height" | "hash") {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    Ok(render_compact_filter(&block_record_for_ref(
        service, kind, reference,
    )?))
}

fn compact_filters_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let from = parse_optional_u64(query.get("from"), 0)?;
    let count = query
        .get("count")
        .map(|value| {
            value.parse::<usize>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?
        .unwrap_or(128)
        .clamp(1, MAX_HEADER_BATCH_ITEMS);
    let tip_height = service.node_ref().height();
    let mut filters = Vec::with_capacity(count);
    if from <= tip_height {
        let last = from
            .saturating_add(count.saturating_sub(1) as u64)
            .min(tip_height);
        for height in from..=last {
            let record = service
                .node_ref()
                .block_record_by_height(height)
                .ok_or(ApiError {
                    status: 500,
                    code: "archive_read_failed",
                })?;
            filters.push(render_compact_filter(&record));
        }
    }
    let returned = filters.len();
    let next_height = from.saturating_add(returned as u64);
    Ok(json!({
        "filter_type": atho_storage::compact_filter::BASIC_FILTER_TYPE,
        "from_height": from,
        "requested_count": count,
        "returned_count": returned,
        "tip_height": tip_height,
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "next_height": next_height,
        "has_more": returned > 0 && next_height <= tip_height,
        "filters": filters,
    }))
}

fn block_header_value(
    service: &NodeService,
    kind: &str,
    reference: &str,
) -> Result<Value, ApiError> {
    if !matches!(kind, "height" | "hash") {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    let record = block_record_for_ref(service, kind, reference)?;
    Ok(render_light_header(&record))
}

fn signature_profiles_value() -> Value {
    use atho_core::address::AuthorizationProfile;
    Value::Array([AuthorizationProfile::StandardFalcon512, AuthorizationProfile::HashSlhDsaShake128s]
        .into_iter().map(|profile| {
            let hash = profile == AuthorizationProfile::HashSlhDsaShake128s;
            json!({
                "id": profile.id(), "name": if hash { "Hash" } else { "Lattice" },
                "algorithm": if hash { "SLH-DSA-SHAKE-128s" } else { "Atho-Falcon-512-V1" },
                "public_key_bytes": profile.public_key_bytes(),
                "signature_bytes": profile.signature_bytes(),
                "secret_key_bytes": if hash { 64 } else { 1281 },
                "stateless_signing": true,
                "persistent_signing_counter": false,
                "typo_check_display_characters": atho_core::address::TYPO_CHECK_DISPLAY_CHARS,
                "typo_check_uri_characters": atho_core::address::TYPO_CHECK_MACHINE_CHARS,
                "profile_hidden_from_address_decoding": false,
                "locking_script_bytes": atho_core::constants::PAYMENT_LOCK_BYTES,
                "address_characters": atho_core::address::ADDRESS_MAX_BASE56_CHARS,
                "fee_basis": if hash { "virtual_byte" } else { "serialized_byte" },
                "verification_units": if hash { atho_core::constants::SLH_SIGNATURE_VERIFICATION_UNITS } else { 1 },
            })
        }).collect())
}

fn capabilities_value(config: &ApiConfig, service: &NodeService) -> Result<Value, ApiError> {
    Ok(json!({
        "light_client_api": "1",
        "canonical_header_batches": true,
        "header_by_height": true,
        "header_by_hash": true,
        "checkpoint_metadata": true,
        "authenticated_checkpoints": false,
        "transaction_merkle_proofs": true,
        "batch_transaction_merkle_proofs": true,
        "transaction_status": true,
        "batch_transaction_status": true,
        "transaction_test_accept": true,
        "outpoint_status": true,
        "batch_outpoint_status": true,
        "mempool_conflict_query": true,
        "batch_raw_block_chunks": true,
        "wallet_sync_snapshot": true,
        "wallet_sync_stable_pagination": true,
        "wallet_sync_mempool_spend_filter": true,
        "wallet_sync_reorg_activity": true,
        "batch_wallet_utxos": true,
        "batch_wallet_history": true,
        "batch_wallet_balance": true,
        "batch_wallet_transactions": true,
        "compact_filters": true,
        "compact_filter_type": atho_storage::compact_filter::BASIC_FILTER_TYPE,
        "compact_filter_pruning_safe": true,
        "streaming": true,
        "websocket_events": true,
        "websocket_events_path": "/api/v1/events",
        "websocket_resume_cursor": true,
        "archive_mode": service.node_ref().archive_mode(),
        "pruned": service.node_ref().checked_has_pruned_history().unwrap_or(false),
        "proof_body_requirement": "retained_full_block",
        "transaction_broadcast": config.wallet_enabled,
        "mining_submit": config.mining_enabled,
    }))
}

fn limits_value(config: &ApiConfig) -> Result<Value, ApiError> {
    Ok(json!({
        "max_header_batch_items": MAX_HEADER_BATCH_ITEMS,
        "max_compact_filter_batch_items": MAX_HEADER_BATCH_ITEMS,
        "max_transaction_proof_batch_items": MAX_PROOF_BATCH_ITEMS,
        "max_raw_transaction_proof_batch_items": MAX_PROOF_BATCH_ITEMS,
        "max_transaction_proof_batch_response_bytes": 2 * 1024 * 1024,
        "max_transaction_status_batch_items": MAX_STATUS_BATCH_ITEMS,
        "max_outpoint_batch_items": MAX_OUTPOINT_BATCH_ITEMS,
        "max_raw_block_batch_items": MAX_RAW_BLOCK_BATCH_ITEMS,
        "max_raw_block_batch_bytes": MAX_RAW_BLOCK_BATCH_BYTES,
        "max_wallet_query_addresses": MAX_WALLET_QUERY_ADDRESSES,
        "max_wallet_results_per_page": 1024,
        "signature_profiles": signature_profiles_value(),
        "max_light_query_body_bytes": MAX_LIGHT_QUERY_BODY_BYTES,
        "max_response_bytes": config.max_response_bytes,
        "max_block_raw_chunk_bytes": MAX_BLOCK_RAW_CHUNK_BYTES,
    }))
}

fn latest_blocks_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let limit = parse_limit(query, 10, 50)?;
    let offset = parse_offset(query)?;
    let status = service.node_status();
    let mut blocks = Vec::new();
    if let Some(offset_height) = u64::try_from(offset)
        .ok()
        .filter(|offset| *offset <= status.block_count)
    {
        let mut next_height = status.block_count - offset_height;
        while blocks.len() < limit {
            let Some(record) = service.node_ref().block_record_by_height(next_height) else {
                break;
            };
            blocks.push(render_block_summary(&record));
            if next_height == 0 {
                break;
            }
            next_height -= 1;
        }
    }
    Ok(json!({
        "network_id": status.network.id(),
        "network_name": status.network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(status.network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "offset": offset,
        "count": blocks.len(),
        "blocks": blocks,
    }))
}

fn block_record_for_ref(
    service: &NodeService,
    kind: &str,
    reference: &str,
) -> Result<atho_storage::db::BlockArchiveRecord, ApiError> {
    let record = if kind == "height" {
        let height = reference.parse::<u64>().map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        service.node_ref().block_record_by_height(height)
    } else {
        service
            .node_ref()
            .block_record_by_hash(parse_hash48_value(reference)?)
    };
    record.ok_or(ApiError {
        status: 404,
        code: "not_found",
    })
}

fn block_summary_value(
    service: &NodeService,
    kind: &str,
    reference: &str,
) -> Result<Value, ApiError> {
    let record = block_record_for_ref(service, kind, reference)?;
    let mut summary = render_block_summary(&record);
    summary["header"] = json!({
        "hash": hex::encode(record.block_hash),
        "version": record.version,
        "network": record.network.id(),
        "height": record.height,
        "previous_block_hash": hex::encode(record.previous_block_hash),
        "merkle_root": hex::encode(record.merkle_root),
        "witness_root": hex::encode(record.witness_root),
        "timestamp": record.timestamp,
        "difficulty_target": hex::encode(record.difficulty_target_or_bits),
        "nonce": record.nonce,
    });
    Ok(summary)
}

fn block_detail_value(
    config: &ApiConfig,
    service: &NodeService,
    kind: &str,
    reference: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let record = block_record_for_ref(service, kind, reference)?;
    let force_page = query.contains_key("offset") || query.contains_key("limit");
    if !force_page && (record.raw_block_size as usize) <= config.max_response_bytes / 8 {
        let full = command_value(service, "getblock", vec![reference.to_string()])?;
        if serde_json::to_vec(&full)
            .map(|bytes| bytes.len() < config.max_response_bytes.saturating_sub(1024))
            .unwrap_or(false)
        {
            return Ok(full);
        }
    }

    let mut summary = block_summary_value(service, kind, reference)?;
    let page = block_transactions_value(service, kind, reference, query)?;
    let coinbase_txid = if page["offset"].as_u64() == Some(0) {
        page["transactions"][0]["txid"].clone()
    } else {
        service
            .node_ref()
            .block_transaction_page(record.block_hash, 0, 1)
            .map_err(|_| ApiError {
                status: 500,
                code: "archive_read_failed",
            })?
            .and_then(|(_, transactions)| transactions.first().map(|tx| hex::encode(tx.txid())))
            .map(Value::String)
            .unwrap_or(Value::Null)
    };
    summary["coinbase_txid"] = coinbase_txid;
    summary["transactions"] = page["transactions"].clone();
    summary["transactions_page"] = json!({
        "offset": page["offset"],
        "limit": page["limit"],
        "total": page["total"],
        "has_more": page["has_more"],
    });
    summary["detail_mode"] = json!("paged");
    summary["raw_chunks_path"] = json!(format!(
        "/api/v1/block/{kind}/{reference}/raw?offset=0&limit={MAX_BLOCK_RAW_CHUNK_BYTES}"
    ));
    Ok(summary)
}

fn block_raw_chunk_value(
    config: &ApiConfig,
    service: &NodeService,
    kind: &str,
    reference: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let record = block_record_for_ref(service, kind, reference)?;
    let max_chunk = MAX_BLOCK_RAW_CHUNK_BYTES
        .min(config.max_response_bytes.saturating_sub(2048) / 2)
        .max(1);
    let limit = parse_limit(query, max_chunk, max_chunk)?;
    let offset = parse_offset(query)?;
    let (total, chunk) = service
        .node_ref()
        .block_raw_chunk(record.block_hash, offset, limit)
        .map_err(|_| ApiError {
            status: 500,
            code: "archive_read_failed",
        })?
        .ok_or(ApiError {
            status: 410,
            code: "block_body_unavailable",
        })?;
    Ok(json!({
        "block_hash": hex::encode(record.block_hash),
        "height": record.height,
        "encoding": "hex",
        "offset": offset,
        "limit": limit,
        "total_bytes": total,
        "returned_bytes": chunk.len(),
        "has_more": offset.saturating_add(chunk.len()) < total,
        "next_offset": offset.saturating_add(chunk.len()).min(total),
        "chunk_sha3_384": hex::encode(atho_core::crypto::hash::sha3_384(&chunk)),
        "data_hex": hex::encode(chunk),
    }))
}

/// Returns bounded chunks for block hashes already selected by a wallet (for
/// example, by a future compact-filter client). This endpoint intentionally
/// does not claim that Atho currently serves compact filters.
fn block_raw_batch_value(
    config: &ApiConfig,
    service: &NodeService,
    body: &str,
) -> Result<Value, ApiError> {
    let request: Value = serde_json::from_str(body).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    if let Some(expected_tip) = request.get("expected_tip_hash") {
        let expected_tip = expected_tip.as_str().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        if parse_hash48_value(expected_tip)? != service.node_ref().tip_hash() {
            return Err(ApiError {
                status: 409,
                code: "stale_tip",
            });
        }
    }
    let blocks = request
        .get("blocks")
        .and_then(Value::as_array)
        .ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if blocks.is_empty() || blocks.len() > MAX_RAW_BLOCK_BATCH_ITEMS {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }
    let response_overhead = 4096usize.saturating_add(blocks.len().saturating_mul(1024));
    let response_raw_budget = config.max_response_bytes.saturating_sub(response_overhead) / 2;
    let raw_budget = MAX_RAW_BLOCK_BATCH_BYTES.min(response_raw_budget);
    if raw_budget == 0 {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }

    let mut seen = std::collections::BTreeSet::new();
    let mut parsed = Vec::with_capacity(blocks.len());
    let mut requested_bytes = 0usize;
    for item in blocks {
        let object = item.as_object().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let hash_text = object.get("hash").and_then(Value::as_str).ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let hash = parse_hash48_value(hash_text)?;
        let offset = match object.get("offset") {
            Some(value) => value.as_u64().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })?,
            None => 0,
        };
        let limit = match object.get("limit") {
            Some(value) => value.as_u64().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })?,
            None => MAX_BLOCK_RAW_CHUNK_BYTES as u64,
        };
        let offset = usize::try_from(offset).map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let limit = usize::try_from(limit).map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        if limit == 0 || limit > MAX_BLOCK_RAW_CHUNK_BYTES || !seen.insert((hash, offset)) {
            return Err(ApiError {
                status: 400,
                code: if limit == 0 || limit > MAX_BLOCK_RAW_CHUNK_BYTES {
                    "batch_limit_exceeded"
                } else {
                    "duplicate_input"
                },
            });
        }
        requested_bytes = requested_bytes.checked_add(limit).ok_or(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        })?;
        if requested_bytes > raw_budget {
            return Err(ApiError {
                status: 400,
                code: "batch_limit_exceeded",
            });
        }
        parsed.push((hex::encode(hash), offset, limit));
    }

    let mut results = Vec::with_capacity(parsed.len());
    let mut returned_bytes = 0usize;
    for (hash, offset, limit) in parsed {
        let query = BTreeMap::from([
            (String::from("offset"), offset.to_string()),
            (String::from("limit"), limit.to_string()),
        ]);
        match block_raw_chunk_value(config, service, "hash", &hash, &query) {
            Ok(chunk) => {
                returned_bytes = returned_bytes
                    .saturating_add(chunk["returned_bytes"].as_u64().unwrap_or(0) as usize);
                results.push(json!({
                    "block_hash": hash,
                    "offset": offset,
                    "chunk": chunk,
                    "error": null,
                }));
            }
            Err(error) => results.push(json!({
                "block_hash": hash,
                "offset": offset,
                "chunk": null,
                "error": error.code,
                "status": error.status,
            })),
        }
    }
    Ok(json!({
        "tip_height": service.node_ref().height(),
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "requested_count": blocks.len(),
        "requested_max_bytes": requested_bytes,
        "returned_bytes": returned_bytes,
        "results": results,
    }))
}

fn block_transactions_value(
    service: &NodeService,
    kind: &str,
    reference: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let record = block_record_for_ref(service, kind, reference)?;
    let limit = parse_limit(query, 25, MAX_EXPLORER_PAGE_ITEMS)?;
    let offset = parse_offset(query)?;
    let (total, transactions) = service
        .node_ref()
        .block_transaction_page(record.block_hash, offset, limit)
        .map_err(|_| ApiError {
            status: 500,
            code: "archive_read_failed",
        })?
        .ok_or(ApiError {
            status: 410,
            code: "block_body_unavailable",
        })?;
    let transactions = transactions
        .iter()
        .map(|tx| render_transaction_summary(service.network(), tx))
        .collect::<Vec<_>>();
    Ok(json!({
        "block_hash": hex::encode(record.block_hash),
        "height": record.height,
        "offset": offset,
        "limit": limit,
        "total": total,
        "has_more": offset.saturating_add(transactions.len()) < total,
        "transactions": transactions,
    }))
}

fn render_transaction_summary(network: Network, tx: &Transaction) -> Value {
    let first_address = tx.outputs.first().and_then(|output| {
        atho_core::address::encode_payment_lock(network, &output.locking_script)
    });
    json!({
        "txid": hex::encode(tx.txid()),
        "wtxid": hex::encode(tx.wtxid()),
        "version": tx.version,
        "is_coinbase": tx.is_coinbase(),
        "lock_time": tx.lock_time,
        "size_bytes": tx.full_size_bytes(),
        "weight_bytes": tx.weight_bytes(),
        "vsize_bytes": tx.vsize_bytes(),
        "input_count": tx.inputs.len(),
        "output_count": tx.outputs.len(),
        "first_address": first_address,
    })
}

fn explorer_transaction(
    service: &NodeService,
    txid: &str,
) -> Result<ExplorerTransaction, ApiError> {
    let hash = parse_hash48_value(txid)?;
    if let Some(entry) = service.node_ref().mempool_entry(&hash) {
        return Ok((
            Arc::clone(&entry.transaction),
            None,
            None,
            Some(entry.fee_atoms),
        ));
    }
    let record = service
        .node_ref()
        .transaction_record_by_txid(hash)
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })?;
    // A record from a block that a reorg disconnected is not a confirmed
    // transaction; do not hand its block hash and height to the explorer
    // (FABLE-064).
    if !service.node_ref().is_canonical_block(&record.block_hash) {
        return Err(ApiError {
            status: 409,
            code: "transaction_not_canonical",
        });
    }
    Ok((
        Arc::new(record.transaction),
        Some(hex::encode(record.block_hash)),
        Some(record.height),
        None,
    ))
}

fn transaction_summary_value(service: &NodeService, txid: &str) -> Result<Value, ApiError> {
    let (transaction, block_hash, height, fee_atoms) = explorer_transaction(service, txid)?;
    Ok(json!({
        "source": if height.is_some() { "chain" } else { "mempool" },
        "block_hash": block_hash,
        "height": height,
        "fee_atoms": fee_atoms,
        "fee_atho": fee_atoms.map(format_atoms_decimal),
        "transaction": render_transaction_summary(service.network(), &transaction),
    }))
}

fn transaction_status_value(service: &NodeService, txid: &str) -> Result<Value, ApiError> {
    let (transaction, block_hash, height, fee_atoms) = explorer_transaction(service, txid)?;
    let canonical = block_hash
        .as_deref()
        .and_then(|hash| parse_hash48_value(hash).ok())
        .map(|hash| service.node_ref().is_canonical_block(&hash));
    let confirmations = height.and_then(|height| {
        canonical.unwrap_or(false).then(|| {
            service
                .node_ref()
                .height()
                .saturating_sub(height)
                .saturating_add(1)
        })
    });
    let status = match (height, canonical) {
        (None, _) => "unconfirmed",
        (Some(_), Some(true)) => "confirmed",
        (Some(_), _) => "conflicted_or_reorged",
    };
    Ok(json!({
        "txid": hex::encode(transaction.txid()),
        "status": status,
        "block_hash": block_hash,
        "height": height,
        "confirmations": confirmations,
        "canonical": canonical,
        "fee_atoms": fee_atoms,
        "observed_tip_height": service.node_ref().height(),
        "observed_tip_hash": hex::encode(service.node_ref().tip_hash()),
        "proof_path": (status == "confirmed").then(|| format!("/api/v1/tx/{txid}/proof")),
    }))
}

fn transaction_status_batch_value(service: &NodeService, body: &str) -> Result<Value, ApiError> {
    let request: Value = serde_json::from_str(body).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let txids = request
        .get("txids")
        .and_then(Value::as_array)
        .ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if txids.is_empty() || txids.len() > MAX_STATUS_BATCH_ITEMS {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut results = Vec::with_capacity(txids.len());
    for value in txids {
        let txid = value.as_str().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let parsed = parse_hash48_value(txid)?;
        if !seen.insert(parsed) {
            return Err(ApiError {
                status: 400,
                code: "duplicate_input",
            });
        }
        match transaction_status_value(service, txid) {
            Ok(status) => results.push(json!({
                "txid": hex::encode(parsed),
                "transaction_status": status,
                "error": null,
            })),
            Err(error) => results.push(json!({
                "txid": hex::encode(parsed),
                "transaction_status": null,
                "error": error.code,
                "status": error.status,
            })),
        }
    }
    Ok(json!({
        "tip_height": service.node_ref().height(),
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "mempool_fingerprint": hex::encode(service.node_ref().mempool_fingerprint()),
        "requested_count": txids.len(),
        "results": results,
    }))
}

fn merkle_branch(leaves: &[[u8; 48]], leaf_index: usize) -> Option<Vec<([u8; 48], &'static str)>> {
    if leaves.is_empty() || leaf_index >= leaves.len() {
        return None;
    }
    let mut layer = leaves.to_vec();
    let mut index = leaf_index;
    let mut branch = Vec::new();
    while layer.len() > 1 {
        let sibling_index = if index.is_multiple_of(2) {
            index.saturating_add(1).min(layer.len() - 1)
        } else {
            index - 1
        };
        branch.push((
            layer[sibling_index],
            if index.is_multiple_of(2) {
                "right"
            } else {
                "left"
            },
        ));
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let mut bytes = [0u8; 96];
            bytes[..48].copy_from_slice(&pair[0]);
            bytes[48..].copy_from_slice(pair.get(1).unwrap_or(&pair[0]));
            next.push(atho_core::crypto::hash::sha3_384(&bytes));
        }
        layer = next;
        index /= 2;
    }
    Some(branch)
}

fn root_from_merkle_branch(leaf: [u8; 48], branch: &[([u8; 48], &'static str)]) -> [u8; 48] {
    branch.iter().fold(leaf, |current, (sibling, position)| {
        let mut bytes = [0u8; 96];
        if *position == "left" {
            bytes[..48].copy_from_slice(sibling);
            bytes[48..].copy_from_slice(&current);
        } else {
            bytes[..48].copy_from_slice(&current);
            bytes[48..].copy_from_slice(sibling);
        }
        atho_core::crypto::hash::sha3_384(&bytes)
    })
}

fn transaction_merkle_proof_value(service: &NodeService, txid: &str) -> Result<Value, ApiError> {
    transaction_merkle_proof_value_inner(service, txid, true)
}

fn transaction_merkle_proof_value_inner(
    service: &NodeService,
    txid: &str,
    include_transaction: bool,
) -> Result<Value, ApiError> {
    let txid_bytes = parse_hash48_value(txid)?;
    let record = service
        .node_ref()
        .transaction_record_by_txid(txid_bytes)
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })?;
    if !service.node_ref().is_canonical_block(&record.block_hash) {
        return Err(ApiError {
            status: 409,
            code: "transaction_not_canonical",
        });
    }
    let block = service
        .node_ref()
        .block_by_hash(record.block_hash)
        .ok_or(ApiError {
            status: 410,
            code: "block_body_unavailable",
        })?;
    let tx_index = record.tx_index as usize;
    if block
        .transactions
        .get(tx_index)
        .is_none_or(|transaction| transaction.txid() != txid_bytes)
    {
        return Err(ApiError {
            status: 500,
            code: "archive_read_failed",
        });
    }
    let leaves = block
        .transactions
        .iter()
        .map(Transaction::txid)
        .collect::<Vec<_>>();
    let branch = merkle_branch(&leaves, tx_index).ok_or(ApiError {
        status: 500,
        code: "archive_read_failed",
    })?;
    if root_from_merkle_branch(txid_bytes, &branch) != block.header.merkle_root {
        return Err(ApiError {
            status: 500,
            code: "archive_read_failed",
        });
    }
    let witness_leaves = block
        .transactions
        .iter()
        .map(Transaction::witness_commitment_hash)
        .collect::<Vec<_>>();
    let witness_branch = merkle_branch(&witness_leaves, tx_index).ok_or(ApiError {
        status: 500,
        code: "archive_read_failed",
    })?;
    let witness_commitment_hash = record.transaction.witness_commitment_hash();
    if root_from_merkle_branch(witness_commitment_hash, &witness_branch)
        != block.header.witness_root
    {
        return Err(ApiError {
            status: 500,
            code: "archive_read_failed",
        });
    }
    let tip_height = service.node_ref().height();
    let confirmations = tip_height.saturating_sub(record.height).saturating_add(1);
    let mut value = json!({
        "txid": hex::encode(txid_bytes),
        "block_hash": hex::encode(record.block_hash),
        "block_height": record.height,
        "transaction_index": record.tx_index,
        "transaction_count": leaves.len(),
        "confirmations": confirmations,
        "merkle_root": hex::encode(block.header.merkle_root),
        "hash_algorithm": "SHA3-384",
        "odd_node_rule": "duplicate_last",
        "branch": branch.iter().map(|(hash, position)| json!({
            "hash": hex::encode(hash),
            "sibling_position": position,
        })).collect::<Vec<_>>(),
        "witness_commitment_hash": hex::encode(witness_commitment_hash),
        "witness_root": hex::encode(block.header.witness_root),
        "witness_branch": witness_branch.iter().map(|(hash, position)| json!({
            "hash": hex::encode(hash),
            "sibling_position": position,
        })).collect::<Vec<_>>(),
        "raw_header_hex": hex::encode(block.header.canonical_bytes()),
        "tip_height": tip_height,
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "node_archive_consistency_check": "passed_untrusted",
    });
    if include_transaction {
        value["raw_transaction_hex"] = json!(hex::encode(record.transaction.full_bytes()));
    }
    Ok(value)
}

fn transaction_merkle_proof_batch_value(
    service: &NodeService,
    body: &str,
) -> Result<Value, ApiError> {
    let request: Value = serde_json::from_str(body).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let include_transaction = request
        .get("include_transaction")
        .map(|value| {
            value.as_bool().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?
        .unwrap_or(false);
    let txids = request
        .get("txids")
        .and_then(Value::as_array)
        .ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if txids.is_empty() || txids.len() > MAX_PROOF_BATCH_ITEMS {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut results = Vec::with_capacity(txids.len());
    let mut response_bytes = 0usize;
    for value in txids {
        let txid = value.as_str().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let parsed = parse_hash48_value(txid)?;
        if !seen.insert(parsed) {
            return Err(ApiError {
                status: 400,
                code: "duplicate_input",
            });
        }
        match transaction_merkle_proof_value_inner(service, txid, include_transaction) {
            Ok(proof) => {
                // Raw transactions are opt-in. Bound amplification without
                // weakening per-client admission or omitting requested rows.
                response_bytes = response_bytes.saturating_add(proof.to_string().len() + 256);
                if response_bytes > 2 * 1024 * 1024 - 4096 {
                    return Err(ApiError {
                        status: 413,
                        code: "proof_batch_too_large",
                    });
                }
                results.push(json!({"txid": txid, "proof": proof, "error": null}));
            }
            Err(error) => results.push(json!({
                "txid": txid,
                "proof": null,
                "error": error.code,
                "status": error.status,
            })),
        }
    }
    Ok(json!({
        "tip_height": service.node_ref().height(),
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "requested_count": txids.len(),
        "results": results,
    }))
}

fn outpoint_value(
    service: &NodeService,
    txid: &str,
    output_index: &str,
) -> Result<Value, ApiError> {
    let txid_bytes = parse_hash48_value(txid)?;
    let output_index = output_index.parse::<u32>().map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let (transaction, block_hash, height, _) = explorer_transaction(service, txid)?;
    if let Some(block_hash_bytes) = block_hash
        .as_deref()
        .and_then(|hash| parse_hash48_value(hash).ok())
    {
        if !service.node_ref().is_canonical_block(&block_hash_bytes) {
            return Err(ApiError {
                status: 409,
                code: "transaction_not_canonical",
            });
        }
    }
    let output = transaction
        .outputs
        .get(output_index as usize)
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })?;
    let address =
        atho_core::address::encode_payment_lock(service.network(), &output.locking_script);
    let status = command_value(
        service,
        "gettxspendingprevout",
        vec![txid.to_string(), output_index.to_string()],
    )?;
    Ok(json!({
        "txid": hex::encode(txid_bytes),
        "output_index": output_index,
        "value_atoms": output.value_atoms,
        "value_atho": format_atoms_decimal(output.value_atoms),
        "locking_script_hex": hex::encode(&output.locking_script),
        "address": address,
        "source": if height.is_some() { "chain" } else { "mempool" },
        "block_hash": block_hash,
        "height": height,
        "confirmations": height.map(|height| service.node_ref().height().saturating_sub(height).saturating_add(1)),
        "status": status,
        "observed_tip_height": service.node_ref().height(),
        "observed_tip_hash": hex::encode(service.node_ref().tip_hash()),
    }))
}

fn parse_outpoint_batch(body: &str) -> Result<Vec<([u8; 48], u32)>, ApiError> {
    let request: Value = serde_json::from_str(body).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let outpoints = request
        .get("outpoints")
        .and_then(Value::as_array)
        .ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if outpoints.is_empty() || outpoints.len() > MAX_OUTPOINT_BATCH_ITEMS {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut parsed = Vec::with_capacity(outpoints.len());
    for value in outpoints {
        let object = value.as_object().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let txid = object.get("txid").and_then(Value::as_str).ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        let txid = parse_hash48_value(txid)?;
        let output_index = object
            .get("output_index")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })?;
        if !seen.insert((txid, output_index)) {
            return Err(ApiError {
                status: 400,
                code: "duplicate_input",
            });
        }
        parsed.push((txid, output_index));
    }
    Ok(parsed)
}

fn outpoint_status_batch_value(service: &NodeService, body: &str) -> Result<Value, ApiError> {
    let outpoints = parse_outpoint_batch(body)?;
    let mut results = Vec::with_capacity(outpoints.len());
    for (txid, output_index) in &outpoints {
        let txid_text = hex::encode(txid);
        match outpoint_value(service, &txid_text, &output_index.to_string()) {
            Ok(status) => results.push(json!({
                "txid": txid_text,
                "output_index": output_index,
                "outpoint_status": status,
                "error": null,
            })),
            Err(error) => results.push(json!({
                "txid": txid_text,
                "output_index": output_index,
                "outpoint_status": null,
                "error": error.code,
                "status": error.status,
            })),
        }
    }
    Ok(json!({
        "tip_height": service.node_ref().height(),
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "mempool_fingerprint": hex::encode(service.node_ref().mempool_fingerprint()),
        "requested_count": outpoints.len(),
        "results": results,
    }))
}

fn mempool_conflicts_query_value(service: &NodeService, body: &str) -> Result<Value, ApiError> {
    let outpoints = parse_outpoint_batch(body)?;
    let results = outpoints
        .iter()
        .map(|(txid, output_index)| {
            let spending_txid = service
                .node_ref()
                .mempool_spending_txid(txid, *output_index)
                .map(hex::encode);
            json!({
                "txid": hex::encode(txid),
                "output_index": output_index,
                "conflicted": spending_txid.is_some(),
                "mempool_spending_txid": spending_txid,
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "tip_height": service.node_ref().height(),
        "tip_hash": hex::encode(service.node_ref().tip_hash()),
        "mempool_fingerprint": hex::encode(service.node_ref().mempool_fingerprint()),
        "requested_count": outpoints.len(),
        "results": results,
    }))
}

fn transaction_parts_value(
    service: &NodeService,
    txid: &str,
    part: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let (transaction, _, _, _) = explorer_transaction(service, txid)?;
    let limit = parse_limit(query, 25, MAX_EXPLORER_PAGE_ITEMS)?;
    let offset = parse_offset(query)?;
    let (total, items) = if part == "inputs" {
        (
            transaction.inputs.len(),
            transaction
                .inputs
                .iter()
                .enumerate()
                .skip(offset)
                .take(limit)
                .map(|(index, input)| {
                    json!({
                        "index": index,
                        "previous_txid": hex::encode(input.previous_txid),
                        "output_index": input.output_index,
                        "unlocking_script_bytes": input.unlocking_script.len(),
                    })
                })
                .collect::<Vec<_>>(),
        )
    } else {
        (
            transaction.outputs.len(),
            transaction
                .outputs
                .iter()
                .enumerate()
                .skip(offset)
                .take(limit)
                .map(|(index, output)| {
                    let address =
                        visible_address_for_lock(service.network(), &output.locking_script);
                    let typo_check = address
                        .as_deref()
                        .and_then(|address| address_typo_check(address).ok());
                    json!({
                        "index": index,
                        "value_atoms": output.value_atoms,
                        "value_atho": format_atoms_decimal(output.value_atoms),
                        "address_hint": address,
                        "address_typo_check": typo_check,
                        "locking_script_bytes": output.locking_script.len(),
                    })
                })
                .collect::<Vec<_>>(),
        )
    };
    Ok(json!({
        "txid": txid,
        "offset": offset,
        "limit": limit,
        "total": total,
        "has_more": offset.saturating_add(items.len()) < total,
        "items": items,
    }))
}

fn address_check_value(
    network: Network,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let input = query
        .get("input")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or(ApiError {
            status: 400,
            code: "missing_input",
        })?;

    let (address, address_network, typo_check, provided_typo_check, input_kind) =
        if input.starts_with("atho:") {
            let request = PaymentUri::parse(input).map_err(|_| ApiError {
                status: 400,
                code: "invalid_address_or_uri",
            })?;
            (
                request.address,
                request.network,
                request.typo_check,
                request.provided_typo_check,
                "payment_uri",
            )
        } else {
            let decoded = decode_payment_address_auto(input).map_err(|_| ApiError {
                status: 400,
                code: "invalid_address_or_uri",
            })?;
            let typo_check = address_typo_check(input).map_err(|_| ApiError {
                status: 400,
                code: "invalid_address_or_uri",
            })?;
            (
                input.to_string(),
                decoded.network,
                typo_check,
                None,
                "address",
            )
        };

    if address_network != network {
        return Err(ApiError {
            status: 400,
            code: "wrong_network",
        });
    }

    let typo_check_machine = address_typo_check_machine(&typo_check).ok_or(ApiError {
        status: 500,
        code: "address_check_failed",
    })?;
    let supplied_matches = provided_typo_check
        .as_deref()
        .map(|provided| provided == typo_check_machine);
    let check_status = match supplied_matches {
        None => "absent",
        Some(true) => "match",
        Some(false) => "mismatch",
    };
    let provided_typo_check_display = provided_typo_check
        .as_deref()
        .and_then(address_typo_check_display);

    Ok(json!({
        "input_kind": input_kind,
        "address": address,
        "network": network.domain_tag(),
        "typo_check": typo_check,
        "typo_check_machine": typo_check_machine,
        "provided_typo_check": provided_typo_check,
        "provided_typo_check_display": provided_typo_check_display,
        "check_status": check_status,
        "mismatch": supplied_matches == Some(false),
        "navigation_allowed": true,
        "address_path": format!("/api/v1/address/{address}"),
    }))
}

fn address_summary_value(
    service: &NodeService,
    network: Network,
    address: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    validate_address_for_network(address, network)?;
    ensure_explorer_index_available(service)?;
    let limit = parse_limit(query, 25, 100)?;
    let offset = parse_offset(query)?;
    let min_confirmations = parse_min_confirmations(query)?;
    service
        .explorer_index()
        .address_summary_value(network, address, min_confirmations, limit, offset)
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })
}

fn address_utxos_value(
    service: &NodeService,
    network: Network,
    address: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    validate_address_for_network(address, network)?;
    ensure_explorer_index_available(service)?;
    let limit = parse_limit(query, 25, 100)?;
    let offset = parse_offset(query)?;
    let min_confirmations = parse_min_confirmations(query)?;
    service
        .explorer_index()
        .address_utxos_value(
            network,
            service.node_ref().height(),
            address,
            min_confirmations,
            limit,
            offset,
        )
        .ok_or(ApiError {
            status: 404,
            code: "not_found",
        })
}

fn wallet_scan_query_value(
    service: &NodeService,
    network: Network,
    body: &str,
    mode: &str,
) -> Result<Value, ApiError> {
    let request: Value = serde_json::from_str(body).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    let address_values = request
        .get("addresses")
        .and_then(Value::as_array)
        .ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if address_values.is_empty() || address_values.len() > MAX_WALLET_QUERY_ADDRESSES {
        return Err(ApiError {
            status: 400,
            code: "batch_limit_exceeded",
        });
    }
    let min_confirmations = request
        .get("min_confirmations")
        .map(|value| {
            value.as_u64().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?
        .unwrap_or(DEFAULT_WALLET_MIN_CONFIRMATIONS);
    let address_cursor = parse_json_usize(&request, "address_cursor", 0)?;
    if address_cursor >= address_values.len() {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    let address_limit = parse_json_usize(
        &request,
        "address_limit",
        address_values.len().saturating_sub(address_cursor),
    )?
    .clamp(1, MAX_WALLET_QUERY_ADDRESSES);
    let result_cursor = parse_json_usize(&request, "result_cursor", 0)?;
    let result_limit = parse_json_usize(&request, "result_limit", 64)?.clamp(1, 1_024);

    let mut seen = std::collections::BTreeSet::new();
    let mut addresses = Vec::with_capacity(address_values.len());
    for value in address_values {
        let address = value.as_str().ok_or(ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        validate_address_for_network(address, network)?;
        if !seen.insert(address.to_owned()) {
            return Err(ApiError {
                status: 400,
                code: "duplicate_input",
            });
        }
        let decoded = decode_payment_address(address, network).map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
        // This fixed-width field is the wallet-scan identifier. For Standard
        // addresses it equals the lock; Hash locks are represented by a
        // collision-resistant digest while matching is still done on the full
        // decoded locking script inside the node.
        let payment_digest = atho_core::address::payment_lock_identifier(&decoded.locking_script)
            .expect("validated lock");
        addresses.push(WalletHistoryAddress {
            payment_digest,
            address: address.to_owned(),
        });
    }
    let address_end = address_cursor
        .saturating_add(address_limit)
        .min(addresses.len());
    let page_addresses = addresses[address_cursor..address_end].to_vec();

    let snapshot = match service.handle(RpcRequest::GetWalletScanSnapshotPage {
        addresses: page_addresses.clone(),
        cursor: address_cursor,
        limit: page_addresses.len(),
        total_address_count: addresses.len(),
        result_cursor,
        result_limit,
    }) {
        RpcResponse::WalletScanSnapshot(snapshot) => snapshot,
        RpcResponse::Error(error) => return Err(map_rpc_error(error)),
        _ => {
            return Err(ApiError {
                status: 500,
                code: "internal_error",
            })
        }
    };
    enforce_expected_wallet_snapshot(&request, &snapshot)?;

    let utxos = snapshot
        .owned_unspent_outputs
        .iter()
        .map(|entry| wallet_utxo_value(entry, snapshot.height, min_confirmations))
        .collect::<Vec<_>>();
    let activity = snapshot
        .activity
        .iter()
        .map(wallet_activity_value)
        .collect::<Vec<_>>();
    let used_addresses = page_addresses
        .iter()
        .filter(|entry| {
            snapshot
                .used_payment_digests
                .contains(&entry.payment_digest)
        })
        .map(|entry| entry.address.clone())
        .collect::<Vec<_>>();
    let used_addresses_included = snapshot.result_cursor == 0;
    let page_policy_spendable_atoms = snapshot
        .owned_unspent_outputs
        .iter()
        .filter(|entry| {
            entry.is_spendable_at(snapshot.height)
                && entry.confirmation_count(snapshot.height) >= min_confirmations
        })
        .map(|entry| u128::from(entry.value_atoms))
        .sum::<u128>();
    let consistency_token = format!(
        "{}:{}:{}",
        snapshot.height,
        hex::encode(snapshot.tip_hash),
        hex::encode(snapshot.mempool_fingerprint)
    );

    Ok(json!({
        "schema": "atho.wallet-sync.v1",
        "query": mode,
        "source": "wallet_scan_snapshot",
        "network": network.domain_tag(),
        "snapshot": {
            "height": snapshot.height,
            "tip_hash": hex::encode(snapshot.tip_hash),
            "mempool_fingerprint": hex::encode(snapshot.mempool_fingerprint),
            "consistency_token": consistency_token,
        },
        "pagination": {
            "address_cursor": snapshot.scan_cursor,
            "next_address_cursor": snapshot.next_scan_cursor,
            "result_cursor": snapshot.result_cursor,
            "next_result_cursor": snapshot.next_result_cursor,
            "scanned_address_count": snapshot.scanned_address_count,
            "total_address_count": snapshot.total_address_count,
            "result_limit": result_limit,
        },
        "addresses": page_addresses.iter().map(|entry| json!({
            "address": entry.address,
            "payment_digest": hex::encode(entry.payment_digest),
            "typo_check": address_typo_check(&entry.address).ok(),
            "used_on_chain": used_addresses_included
                .then(|| snapshot.used_payment_digests.contains(&entry.payment_digest)),
        })).collect::<Vec<_>>(),
        "used_addresses": used_addresses,
        "used_addresses_included": used_addresses_included,
        "balance": {
            "unspent_atoms": snapshot.total_owned_unspent_atoms.to_string(),
            "consensus_spendable_atoms": snapshot.total_consensus_spendable_atoms.to_string(),
            "default_policy_spendable_atoms": snapshot.total_default_policy_spendable_atoms.to_string(),
            "default_policy_confirmations": DEFAULT_WALLET_MIN_CONFIRMATIONS,
            "requested_policy_confirmations": min_confirmations,
            "requested_policy_spendable_atoms_in_result_page": page_policy_spendable_atoms.to_string(),
            "totals_cover_complete_scanned_address_page": true,
        },
        "counts": {
            "owned_unspent_outputs": snapshot.total_owned_unspent_output_count,
            "activity": snapshot.total_activity_count,
            "returned_utxos": utxos.len(),
            "returned_activity": activity.len(),
        },
        "utxos": utxos,
        "activity": activity,
        "activity_complete": snapshot.activity_complete,
        "verification": {
            "classification": "untrusted_node_candidate_data",
            "header_chain": "/api/v1/headers",
            "transaction_proof_template": "/api/v1/tx/{txid}/proof",
            "outpoint_status_template": "/api/v1/outpoint/{txid}/{vout}",
            "rule": "verify headers, transaction and witness branches, then check outpoint state before signing",
        },
    }))
}

fn parse_json_usize(request: &Value, field: &str, default: usize) -> Result<usize, ApiError> {
    Ok(request
        .get(field)
        .map(|value| {
            value
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
                .ok_or(ApiError {
                    status: 400,
                    code: "invalid_input",
                })
        })
        .transpose()?
        .unwrap_or(default))
}

fn enforce_expected_wallet_snapshot(
    request: &Value,
    snapshot: &WalletScanSnapshot,
) -> Result<(), ApiError> {
    let expected_tip = request
        .get("expected_tip_hash")
        .map(|value| {
            value.as_str().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?
        .map(parse_hash48_value)
        .transpose()?;
    let expected_mempool = request
        .get("expected_mempool_fingerprint")
        .map(|value| {
            let encoded = value.as_str().ok_or(ApiError {
                status: 400,
                code: "invalid_input",
            })?;
            let bytes = hex::decode(encoded).map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })?;
            <[u8; 32]>::try_from(bytes).map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()?;
    if expected_tip.is_some_and(|hash| hash != snapshot.tip_hash)
        || expected_mempool.is_some_and(|hash| hash != snapshot.mempool_fingerprint)
    {
        return Err(ApiError {
            status: 409,
            code: "stale_wallet_snapshot",
        });
    }
    Ok(())
}

fn wallet_utxo_value(
    entry: &atho_storage::utxo::UtxoEntry,
    tip_height: u64,
    min_confirmations: u64,
) -> Value {
    let confirmations = entry.confirmation_count(tip_height);
    let required_confirmations = entry.required_confirmations();
    let address = atho_core::address::encode_payment_lock(entry.network, &entry.locking_script);
    let txid = hex::encode(entry.txid);
    json!({
        "txid": txid,
        "vout": entry.output_index,
        "value_atoms": entry.value_atoms,
        "value_atoms_exact": entry.value_atoms.to_string(),
        "value_atho": format_atoms_decimal(entry.value_atoms),
        "address": address,
        "locking_script_hex": hex::encode(&entry.locking_script),
        "created_height": entry.created_height,
        "confirmations": confirmations,
        "coinbase": entry.is_coinbase,
        "consensus_confirmations_required": required_confirmations,
        "consensus_confirmations_remaining": required_confirmations.saturating_sub(confirmations),
        "consensus_spendable": entry.is_spendable_at(tip_height),
        "policy_confirmations_required": min_confirmations,
        "policy_spendable": entry.is_spendable_at(tip_height) && confirmations >= min_confirmations,
        "verification": {
            "transaction_proof": format!("/api/v1/tx/{txid}/proof"),
            "transaction": format!("/api/v1/tx/{txid}"),
            "outpoint_status": format!("/api/v1/outpoint/{txid}/{}", entry.output_index),
        },
    })
}

fn wallet_activity_value(entry: &atho_rpc::response::WalletActivityEntry) -> Value {
    let txid = hex::encode(entry.txid);
    let kind = match entry.kind {
        WalletActivityKind::Mined => "mined",
        WalletActivityKind::Received => "received",
        WalletActivityKind::Sent => "sent",
    };
    let status = serde_json::to_value(entry.status).unwrap_or_else(|_| json!("unknown"));
    json!({
        "txid": txid,
        "height": entry.height,
        "timestamp_unix": entry.timestamp_unix,
        "kind": kind,
        "status": status,
        "pending": entry.pending,
        "label": entry.label,
        "amount_atoms": entry.amount_atoms.to_string(),
        "fee_atoms": entry.fee_atoms,
        "confirmations": entry.confirmations,
        "wallet_addresses": entry.wallet_addresses,
        "external_output_addresses": entry.external_output_addresses,
        "outputs": entry.outputs.iter().map(|output| json!({
            "address": output.address,
            "amount_atoms": output.amount_atoms,
            "amount_atoms_exact": output.amount_atoms.to_string(),
            "wallet_owned": output.wallet_owned,
        })).collect::<Vec<_>>(),
        "settlement": {
            "confirmations_required": entry.settlement_confirmations_required,
            "eligible": entry.settlement_eligible,
            "quarantined": entry.settlement_quarantined,
            "quarantine_reason": entry.settlement_quarantine_reason,
            "fast_eligible": entry.fast_settlement_eligible,
            "fast_status": entry.fast_settlement_status,
        },
        "reorg_details": entry.reorg_details,
        "verification": {
            "transaction": format!("/api/v1/tx/{txid}"),
            "status": format!("/api/v1/tx/{txid}/status"),
            "proof": (!entry.pending).then(|| format!("/api/v1/tx/{txid}/proof")),
        },
    })
}

fn mempool_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let limit = parse_limit(query, 25, 100)?;
    let offset = parse_offset(query)?;
    let mut entries = service
        .node_ref()
        .mempool_entries_iter()
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| {
        right
            .received_at_unix()
            .cmp(&left.received_at_unix())
            .then(right.fee_atoms.cmp(&left.fee_atoms))
            .then(left.txid().cmp(&right.txid()))
    });
    let total = entries.len();
    let selected = paginate(&entries, limit, offset);
    let items = selected
        .iter()
        .map(|entry| {
            json!({
                "txid": hex::encode(entry.txid()),
                "wtxid": hex::encode(entry.wtxid()),
                "fee_atoms": entry.fee_atoms,
                "fee_atho": format_atoms_decimal(entry.fee_atoms),
                "size_bytes": entry.full_size_bytes(),
                "vsize_bytes": entry.vsize_bytes(),
                "feerate_atoms_per_vbyte": entry.feerate_atoms_per_vbyte(),
                "received_at": entry.received_at_unix(),
            })
        })
        .collect::<Vec<_>>();
    let summary = service.mempool_summary();
    Ok(json!({
        "transaction_count": total,
        "mempool_size_bytes": summary.mempool_size_bytes,
        "mempool_vsize_bytes": summary.mempool_vsize_bytes,
        "total_fee_atoms": summary.total_fee_atoms,
        "average_fee_atoms": summary.average_fee_atoms,
        "average_fee": format!("{} ATHO", format_atoms_decimal(summary.average_fee_atoms)),
        "highest_fee": summary.highest_fee.as_ref().map(render_cached_pending_transaction_summary),
        "lowest_fee": summary.lowest_fee.as_ref().map(render_cached_pending_transaction_summary),
        "estimated_next_block_tx_count": summary.estimated_next_block_tx_count,
        "status": summary.status,
        "replacement_policy": "disabled_first_seen",
        "zero_confirmation_safe": false,
        "fingerprint": hex::encode(service.node_ref().mempool_fingerprint()),
        "transactions": items,
        "page": {
            "limit": limit,
            "offset": offset,
            "returned": items.len(),
            "total": total,
        }
    }))
}

fn mempool_summary_value(service: &NodeService) -> Result<Value, ApiError> {
    let summary = service.mempool_summary();
    Ok(json!({
        "pending_transactions": summary.transaction_count,
        "mempool_size_bytes": summary.mempool_size_bytes,
        "mempool_vsize_bytes": summary.mempool_vsize_bytes,
        "total_fee_atoms": summary.total_fee_atoms,
        "average_fee_atoms": summary.average_fee_atoms,
        "average_fee": format!("{} ATHO", format_atoms_decimal(summary.average_fee_atoms)),
        "highest_fee": summary.highest_fee.as_ref().map(render_cached_pending_transaction_summary),
        "lowest_fee": summary.lowest_fee.as_ref().map(render_cached_pending_transaction_summary),
        "estimated_next_block_tx_count": summary.estimated_next_block_tx_count,
        "status": summary.status,
        "replacement_policy": "disabled_first_seen",
        "zero_confirmation_safe": false,
        "recent_transactions": summary
            .recent_transactions
            .iter()
            .map(render_cached_pending_transaction_summary)
            .collect::<Vec<_>>(),
    }))
}

fn mempool_fee_estimate_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let tx_vsize = parse_optional_u64(
        query.get("tx_vsize"),
        crate::service::DEFAULT_FEE_ESTIMATE_TX_VSIZE,
    )?;
    serde_json::to_value(service.mempool_fee_estimate(tx_vsize)).map_err(|_| ApiError {
        status: 500,
        code: "internal_error",
    })
}

fn mempool_tx_value(
    service: &NodeService,
    network: Network,
    txid_hex: &str,
) -> Result<Value, ApiError> {
    let txid = parse_hash48_value(txid_hex)?;
    let entry = service.node_ref().mempool_entry(&txid).ok_or(ApiError {
        status: 404,
        code: "not_found",
    })?;
    let depends = service
        .node_ref()
        .mempool_dependency_txids(&txid)
        .unwrap_or_default()
        .into_iter()
        .map(hex::encode)
        .collect::<Vec<_>>();
    let descendants = service
        .node_ref()
        .mempool_descendant_txids(&txid)
        .unwrap_or_default()
        .into_iter()
        .map(hex::encode)
        .collect::<Vec<_>>();
    let transaction = command_value(service, "getrawtransaction", vec![txid_hex.to_string()])?
        .get("transaction")
        .cloned()
        .ok_or(ApiError {
            status: 500,
            code: "internal_error",
        })?;
    Ok(json!({
        "source": "mempool",
        "txid": hex::encode(entry.txid()),
        "fee_atoms": entry.fee_atoms,
        "fee_atho": format_atoms_decimal(entry.fee_atoms),
        "received_at_unix": entry.received_at_unix(),
        "entry": render_mempool_entry_value(network, &entry, &depends, &descendants),
        "transaction": transaction,
    }))
}

fn fees_value(service: &NodeService, network: Network) -> Result<Value, ApiError> {
    let mut feerates = service
        .node_ref()
        .mempool_entries_iter()
        .map(|entry| entry.feerate_atoms_per_vbyte())
        .collect::<Vec<_>>();
    feerates.sort_unstable();
    let median = if feerates.is_empty() {
        MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
    } else {
        feerates[feerates.len() / 2]
    };
    let min = feerates
        .first()
        .copied()
        .unwrap_or(MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE);
    let max = feerates
        .last()
        .copied()
        .unwrap_or(MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE);
    Ok(json!({
        "network": network.domain_tag(),
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "minimum_tx_fee_atoms": MIN_TX_FEE_ATOMS,
        "required_fee_atoms": MIN_TX_FEE_ATOMS,
        "zero_tip_allowed": true,
        "minimum_relay_fee_rate_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "suggested_optional_tip_rate_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "minimum_fee_floor_unit": "profile_dependent",
        "signature_profiles": signature_profiles_value(),
        "minimum_fee_floor_atoms_per_serialized_byte": MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
        "minimum_output_amount_atoms": MIN_OUTPUT_AMOUNT_ATOMS,
        "max_standard_inputs": MAX_STANDARD_INPUTS,
        "max_standard_outputs": MAX_STANDARD_OUTPUTS,
        "mempool": {
            "minimum_feerate_atoms_per_vbyte": min,
            "median_feerate_atoms_per_vbyte": median,
            "maximum_feerate_atoms_per_vbyte": max,
        },
        "examples": [
            {"tx_bytes": 250, "tx_vbytes": 250, "required_fee_atoms": minimum_required_fee_atoms_for_serialized_size(250), "suggested_tip_atoms": 250 * MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE},
            {"tx_bytes": 500, "tx_vbytes": 500, "required_fee_atoms": minimum_required_fee_atoms_for_serialized_size(500), "suggested_tip_atoms": 500 * MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE},
            {"tx_bytes": 650, "tx_vbytes": 650, "required_fee_atoms": minimum_required_fee_atoms_for_serialized_size(650), "suggested_tip_atoms": 650 * MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE},
            {"tx_bytes": 1000, "tx_vbytes": 1000, "required_fee_atoms": minimum_required_fee_atoms_for_serialized_size(1000), "suggested_tip_atoms": 1000 * MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE},
        ]
    }))
}

fn supply_value(service: &NodeService, network: Network) -> Result<Value, ApiError> {
    let supply = supply_snapshot(service, network);
    let node = service.node_ref();
    let reward_height = next_reward_reference_height(supply.height);
    let current_era = current_emission_era_view(supply.height, reward_height);
    let current_daily_issuance_atoms = u128::from(supply.current_block_reward_atoms)
        .saturating_mul(u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_day));
    let (annualized_inflation_rate_ratio, annualized_inflation_rate_percent) =
        annualized_inflation_strings(
            supply.current_annualized_issuance_atoms,
            supply.circulating_supply_atoms,
        );
    Ok(json!({
        "height": supply.height,
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "decimal_places": DECIMALS,
        "atoms_per_coin": ATOMS_PER_ATHO,
        "total_mined_supply_atoms": supply.total_mined_supply_atoms.to_string(),
        "total_mined_supply": format!("{} ATHO", format_u128_atoms_decimal(supply.total_mined_supply_atoms)),
        "circulating_supply_atoms": supply.circulating_supply_atoms.to_string(),
        "circulating_supply": format!("{} ATHO", format_u128_atoms_decimal(supply.circulating_supply_atoms)),
        "burned_supply_atoms": supply.burned_supply_atoms.to_string(),
        "burned_supply": format!("{} ATHO", format_u128_atoms_decimal(supply.burned_supply_atoms)),
        "current_supply_atoms": supply.total_mined_supply_atoms.to_string(),
        "current_supply_atho": format_u128_atoms_decimal(supply.total_mined_supply_atoms),
        "bootstrap_supply_atoms": supply.bootstrap_supply_atoms.to_string(),
        "bootstrap_supply_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_display": "15.875 million ATHO",
        "soft_cap_exact_atoms": supply.bootstrap_supply_atoms.to_string(),
        "soft_cap_exact_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_height": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
        "soft_cap_excludes_tail_issuance": true,
        "has_hard_supply_cap": false,
        "remaining_bootstrap_supply_atoms": supply.remaining_bootstrap_supply_atoms.to_string(),
        "remaining_bootstrap_supply_atho": format_u128_atoms_decimal(supply.remaining_bootstrap_supply_atoms),
        "tail_start_height": TAIL_START_HEIGHT,
        "tail_reward_atoms": TAIL_REWARD_ATOMS,
        "tail_reward_atho": format_atoms_decimal(TAIL_REWARD_ATOMS),
        "tail_emission_forever": true,
        "has_supply_cap": false,
        "maximum_supply_atoms": Value::Null,
        "maximum_supply_atho": Value::Null,
        "remaining_issuance_atoms": Value::Null,
        "remaining_issuance_atho": Value::Null,
        "final_subsidy_height": Value::Null,
        "current_block_reward_atoms": supply.current_block_reward_atoms,
        "current_block_reward": format!("{} ATHO", format_atoms_decimal(supply.current_block_reward_atoms)),
        "block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "block_reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
        "base_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "base_block_reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
        "current_reward_atoms": supply.current_block_reward_atoms,
        "current_reward_atho": format_atoms_decimal(supply.current_block_reward_atoms),
        "current_era": current_era.name.clone(),
        "current_era_start_height": current_era.start_height,
        "current_era_end_height": current_era.end_height,
        "blocks_remaining_in_current_era": current_era.blocks_remaining_in_current_era,
        "blocks_until_next_era": current_era.blocks_until_next_era,
        "next_era_reward_atoms": current_era.next_era_reward_atoms,
        "next_era_reward_atho": format_atoms_decimal(current_era.next_era_reward_atoms),
        "blocks_until_tail_activation": supply.estimated_blocks_to_tail_activation,
        "coinbase_maturity_blocks": supply.coinbase_maturity_blocks,
        "emission_model": subsidy::EMISSION_MODEL,
        "initial_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "initial_block_reward": format!("{} ATHO", format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms)),
        "bootstrap_era_2_reward_atoms": SECOND_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_2_reward_atho": format_atoms_decimal(SECOND_ERA_BLOCK_REWARD_ATOMS),
        "bootstrap_era_3_reward_atoms": THIRD_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_3_reward_atho": format_atoms_decimal(THIRD_ERA_BLOCK_REWARD_ATOMS),
        "bootstrap_era_4_reward_atoms": FOURTH_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_4_reward_atho": format_atoms_decimal(FOURTH_ERA_BLOCK_REWARD_ATOMS),
        "bootstrap_era_5_reward_atoms": FIFTH_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_5_reward_atho": format_atoms_decimal(FIFTH_ERA_BLOCK_REWARD_ATOMS),
        "bootstrap_era_6_reward_atoms": SIXTH_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_6_reward_atho": format_atoms_decimal(SIXTH_ERA_BLOCK_REWARD_ATOMS),
        "bootstrap_era_7_reward_atoms": SEVENTH_ERA_BLOCK_REWARD_ATOMS,
        "bootstrap_era_7_reward_atho": format_atoms_decimal(SEVENTH_ERA_BLOCK_REWARD_ATOMS),
        "halving_interval_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
        "initial_era_duration_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
        "total_eras": emission_total_eras(),
        "bootstrap_blocks": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
        "estimated_blocks_to_tail_activation": supply.estimated_blocks_to_tail_activation,
        "estimated_years_to_tail_activation": format_u128_scaled_decimal(
            u128::from(supply.estimated_blocks_to_tail_activation).saturating_mul(1_000_000_000_000u128)
                / u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_year.max(1)),
            12,
        ),
        "bootstrap_supply_milestone_atoms": BOOTSTRAP_SUPPLY_ATOMS.to_string(),
        "bootstrap_supply_milestone_atho": format_u128_atoms_decimal(BOOTSTRAP_SUPPLY_ATOMS),
        "era_schedule": emission_era_schedule_value(),
        "has_premine": false,
        "has_halvings": subsidy::EMISSION_SCHEDULE.has_halvings,
        "has_tail_emission": subsidy::EMISSION_SCHEDULE.has_tail_emission,
        "tail_active": supply.tail_active,
        "target_block_time_seconds": consensus_params_for_network(network).block_time_seconds,
        "blocks_per_day": subsidy::EMISSION_SCHEDULE.blocks_per_day,
        "blocks_per_year": subsidy::EMISSION_SCHEDULE.blocks_per_year,
        "daily_emission_atoms": current_daily_issuance_atoms.to_string(),
        "daily_emission_atho": format_u128_atoms_decimal(current_daily_issuance_atoms),
        "annual_base_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms.to_string(),
        "annual_base_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms),
        "annual_tail_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms.to_string(),
        "annual_tail_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms),
        "annual_emission_atho": format_u128_atoms_decimal(supply.current_annualized_issuance_atoms),
        "current_annualized_issuance_atoms": supply.current_annualized_issuance_atoms.to_string(),
        "current_annualized_issuance_atho": format_u128_atoms_decimal(supply.current_annualized_issuance_atoms),
        "inflation_rate_basis": "annualized_issuance_divided_by_circulating_supply",
        "annualized_inflation_defined": annualized_inflation_rate_ratio.is_some(),
        "annualized_inflation_rate_ratio": annualized_inflation_rate_ratio,
        "annualized_inflation_rate_percent": annualized_inflation_rate_percent,
        "coinbase_rule": "seven 1,000,000-block eras paying 8, 4, 2, 1, 0.5, 0.25, and 0.125 ATHO, then 0.0625 ATHO per block forever, plus optional miner tips",
        "required_fee_atoms": MIN_TX_FEE_ATOMS,
        "min_fee_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "minimum_fee_floor_atoms_per_serialized_byte": MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
        "suggested_tip_rate_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "optional_tips_enabled": true,
        "dust_threshold_atoms": MIN_OUTPUT_AMOUNT_ATOMS,
        "active_block_limit_vbytes": supply.active_block_limit_vbytes,
        "signature_work_rule": atho_core::consensus::signature_work::RESOURCE_RULE_ID,
        "active_signature_work_budget": atho_core::consensus::signature_work::work_budget(supply.active_block_limit_vbytes).ok(),
        "active_block_limit_unit": "virtual_bytes",
        "min_block_limit_vbytes": MIN_BLOCK_LIMIT_VBYTES as u64,
        "max_block_limit_vbytes": MAX_BLOCK_LIMIT_VBYTES as u64,
        "max_block_raw_bytes": MAX_BLOCK_RAW_BYTES as u64,
        "max_block_vbytes": MAX_BLOCK_VBYTES as u64,
        "max_block_weight": MAX_BLOCK_WEIGHT as u64,
        "max_falcon_signature_checks": MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK as u64,
        "max_signature_verification_units": atho_core::constants::MAX_SIGNATURE_VERIFICATION_UNITS_PER_BLOCK,
        "slh_signature_verification_units": atho_core::constants::SLH_SIGNATURE_VERIFICATION_UNITS,
        "max_slh_signature_checks": atho_core::constants::MAX_SLH_SIGNATURE_CHECKS_PER_BLOCK,
        "previous_epoch_usage_bps": supply.previous_epoch_usage_bps,
        "current_epoch_usage_bps": supply.current_epoch_usage_bps,
        "previous_epoch_usage_percent": format_u128_scaled_decimal(
            u128::from(supply.previous_epoch_usage_bps).saturating_mul(100_000_000u128)
                / u128::from(BPS_DENOMINATOR),
            6,
        ),
        "current_epoch_usage_percent": format_u128_scaled_decimal(
            u128::from(supply.current_epoch_usage_bps).saturating_mul(100_000_000u128)
                / u128::from(BPS_DENOMINATOR),
            6,
        ),
        "next_epoch_direction_if_closed_now": adaptive_direction_label(node.next_epoch_direction_if_closed_now()),
    }))
}

fn inflation_value(service: &NodeService, network: Network) -> Result<Value, ApiError> {
    let supply = supply_snapshot(service, network);
    let reward_height = next_reward_reference_height(supply.height);
    let current_era = current_emission_era_view(supply.height, reward_height);
    let current_daily_issuance_atoms = u128::from(supply.current_block_reward_atoms)
        .saturating_mul(u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_day));
    let (annualized_inflation_rate_ratio, annualized_inflation_rate_percent) =
        annualized_inflation_strings(
            supply.current_annualized_issuance_atoms,
            supply.circulating_supply_atoms,
        );
    Ok(json!({
        "height": supply.height,
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "emission_model": subsidy::EMISSION_MODEL,
        "decimal_places": DECIMALS,
        "atoms_per_coin": ATOMS_PER_ATHO,
        "target_block_time_seconds": consensus_params_for_network(network).block_time_seconds,
        "coinbase_maturity_blocks": supply.coinbase_maturity_blocks,
        "blocks_per_day": subsidy::EMISSION_SCHEDULE.blocks_per_day,
        "blocks_per_year": subsidy::EMISSION_SCHEDULE.blocks_per_year,
        "block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "block_reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
        "base_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "base_block_reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
        "bootstrap_supply_atoms": supply.bootstrap_supply_atoms.to_string(),
        "bootstrap_supply_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_display": "15.875 million ATHO",
        "soft_cap_exact_atoms": supply.bootstrap_supply_atoms.to_string(),
        "soft_cap_exact_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_height": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
        "soft_cap_excludes_tail_issuance": true,
        "has_hard_supply_cap": false,
        "remaining_bootstrap_supply_atoms": supply.remaining_bootstrap_supply_atoms.to_string(),
        "remaining_bootstrap_supply_atho": format_u128_atoms_decimal(supply.remaining_bootstrap_supply_atoms),
        "tail_start_height": TAIL_START_HEIGHT,
        "tail_reward_atoms": TAIL_REWARD_ATOMS,
        "tail_reward_atho": format_atoms_decimal(TAIL_REWARD_ATOMS),
        "tail_active": supply.tail_active,
        "halving_interval_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
        "has_halvings": subsidy::EMISSION_SCHEDULE.has_halvings,
        "has_tail_emission": subsidy::EMISSION_SCHEDULE.has_tail_emission,
        "current_era": current_era.name.clone(),
        "current_era_start_height": current_era.start_height,
        "current_era_end_height": current_era.end_height,
        "blocks_until_next_era": current_era.blocks_until_next_era,
        "next_era_reward_atoms": current_era.next_era_reward_atoms,
        "next_era_reward_atho": format_atoms_decimal(current_era.next_era_reward_atoms),
        "current_block_reward_atoms": supply.current_block_reward_atoms,
        "current_block_reward_atho": format_atoms_decimal(supply.current_block_reward_atoms),
        "daily_emission_atoms": current_daily_issuance_atoms.to_string(),
        "daily_emission_atho": format_u128_atoms_decimal(current_daily_issuance_atoms),
        "annual_base_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms.to_string(),
        "annual_base_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms),
        "annual_tail_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms.to_string(),
        "annual_tail_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms),
        "current_annualized_issuance_atoms": supply.current_annualized_issuance_atoms.to_string(),
        "current_annualized_issuance_atho": format_u128_atoms_decimal(supply.current_annualized_issuance_atoms),
        "total_mined_supply_atoms": supply.total_mined_supply_atoms.to_string(),
        "total_mined_supply_atho": format_u128_atoms_decimal(supply.total_mined_supply_atoms),
        "current_supply_atoms": supply.total_mined_supply_atoms.to_string(),
        "current_supply_atho": format_u128_atoms_decimal(supply.total_mined_supply_atoms),
        "circulating_supply_atoms": supply.circulating_supply_atoms.to_string(),
        "circulating_supply_atho": format_u128_atoms_decimal(supply.circulating_supply_atoms),
        "estimated_blocks_to_tail_activation": supply.estimated_blocks_to_tail_activation,
        "estimated_years_to_tail_activation": format_u128_scaled_decimal(
            u128::from(supply.estimated_blocks_to_tail_activation)
                .saturating_mul(1_000_000_000_000u128)
                / u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_year.max(1)),
            12,
        ),
        "inflation_rate_basis": "annualized_issuance_divided_by_circulating_supply",
        "annualized_inflation_defined": annualized_inflation_rate_ratio.is_some(),
        "annualized_inflation_rate_ratio": annualized_inflation_rate_ratio,
        "annualized_inflation_rate_percent": annualized_inflation_rate_percent,
        "required_fee_atoms": MIN_TX_FEE_ATOMS,
        "minimum_fee_floor_atoms_per_serialized_byte": MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
        "optional_tips_enabled": true,
    }))
}

fn peers_summary_value(service: &NodeService) -> Result<Value, ApiError> {
    let diagnostics = service.network_diagnostics();
    let network = service.network();
    let known_peer_addresses = known_peer_addresses_value(service, 128)?;
    let outbound_network_groups = diagnostics
        .peers
        .iter()
        .filter(|peer| peer.direction == atho_rpc::response::NetworkPeerDirection::Outbound)
        .filter_map(|peer| {
            atho_p2p::address_manager::parse_remote_addr(&peer.remote_addr, network.p2p_port()).map(
                |address| match address.host.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => {
                        let octets = ip.octets();
                        format!("{}.{}.0.0/16", octets[0], octets[1])
                    }
                    Ok(std::net::IpAddr::V6(ip)) => {
                        let segments = ip.segments();
                        format!("{:x}:{:x}::/32", segments[0], segments[1])
                    }
                    Err(_) => format!("host:{}", address.host.to_ascii_lowercase()),
                },
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    let outbound_address_families = diagnostics
        .peers
        .iter()
        .filter(|peer| peer.direction == atho_rpc::response::NetworkPeerDirection::Outbound)
        .filter_map(|peer| {
            atho_p2p::address_manager::parse_remote_addr(&peer.remote_addr, network.p2p_port()).map(
                |address| match address.host.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(_)) => "ipv4",
                    Ok(std::net::IpAddr::V6(_)) => "ipv6",
                    Err(_) => "dns",
                },
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "peer_count": diagnostics.peer_count,
        "inbound_peer_count": diagnostics.inbound_peer_count,
        "outbound_peer_count": diagnostics.outbound_peer_count,
        "outbound_network_group_count": outbound_network_groups.len(),
        "outbound_network_groups": outbound_network_groups,
        "outbound_address_family_count": outbound_address_families.len(),
        "outbound_address_families": outbound_address_families,
        "manual_peer_count": service.manual_peer_count(),
        "full_relay_peer_count": diagnostics.full_relay_peer_count,
        "block_relay_peer_count": diagnostics.block_relay_peer_count,
        "sync_peer_count": diagnostics.sync_peer_count,
        "tx_relay_peer_count": diagnostics.tx_relay_peer_count,
        "addr_relay_peer_count": diagnostics.addr_relay_peer_count,
        "topology_health_score": diagnostics.topology_health_score,
        "topology_warnings": diagnostics.topology_warnings.clone(),
        "sync_mode": diagnostics.sync_mode.clone(),
        "chain_validation_status": diagnostics.chain_validation_status.clone(),
        "best_header_height": diagnostics.best_header_height,
        "best_downloaded_body_height": diagnostics.best_downloaded_body_height,
        "best_validated_height": diagnostics.best_validated_height,
        "best_connected_height": diagnostics.best_connected_height,
        "latest_finalized_height": diagnostics.latest_finalized_height,
        "latest_finalized_hash": hex::encode(diagnostics.latest_finalized_hash),
        "pending_validation_blocks": diagnostics.pending_validation_blocks,
        "untrusted_downloaded_blocks": diagnostics.untrusted_downloaded_blocks,
        "untrusted_downloaded_bytes": diagnostics.untrusted_downloaded_bytes,
        "fast_download_enabled": diagnostics.fast_download_enabled,
        "checkpoint_anchored_sync_enabled": diagnostics.checkpoint_anchored_sync_enabled,
        "background_validation_enabled": diagnostics.background_validation_enabled,
        "safe_to_mine": diagnostics.safe_to_mine,
        "safe_to_serve": diagnostics.safe_to_serve,
        "validation_lag_blocks": diagnostics.validation_lag_blocks,
        "connecting_peer_count": diagnostics.connecting_peer_count,
        "known_peer_addresses": known_peer_addresses,
        "bytes_sent": diagnostics.bytes_sent,
        "bytes_received": diagnostics.bytes_received,
        "peers": diagnostics.peers.iter().map(|peer| json!({
            "remote_addr": peer.remote_addr,
            "direction": peer.direction,
            "roles": peer.roles.clone(),
            "handshake_ready": peer.handshake_ready,
            "best_height": peer.best_height,
            "protocol_version": peer.protocol_version,
            "services": peer.services,
            "quality_score": peer.quality_score,
            "is_anchor": peer.is_anchor,
            "successful_sessions": peer.successful_sessions,
            "useful_blocks": peer.useful_blocks,
            "useful_headers": peer.useful_headers,
            "useful_transactions": peer.useful_transactions,
            "invalid_responses": peer.invalid_responses,
            "stalled_requests": peer.stalled_requests,
            "resource_limit_hits": peer.resource_limit_hits,
            "dropped_outbound_messages": peer.dropped_outbound_messages,
            "average_validation_latency_ms": peer.average_validation_latency_ms,
        })).collect::<Vec<_>>(),
    }))
}

fn network_stats_value(service: &NodeService) -> Result<Value, ApiError> {
    let chain = service.chain_stats();
    let mempool = service.mempool_summary();
    let status = service.node_status();
    let reorg = command_value(service, "getreorginfo", Vec::new())?;
    let diagnostics = &status.network_diagnostics;
    let known_nodes = service.known_node_count();
    let chain_uptime_seconds = unix_timestamp().saturating_sub(chain.genesis_timestamp);
    let node_uptime_seconds = service.runtime_uptime_seconds();
    let node_uptime = format_uptime(node_uptime_seconds);
    let supply = supply_snapshot(service, status.network);
    let reward_height = next_reward_reference_height(supply.height);
    let current_era = current_emission_era_view(supply.height, reward_height);
    let genesis_hash = hex::encode(atho_core::genesis::genesis_hash(status.network));
    let latest_block_hash = hex::encode(chain.tip_hash);
    let estimated_hashrate = format_hashrate(chain.estimated_hashrate_hps);
    let difficulty = chain.difficulty_ratio_scaled as f64 / DIFFICULTY_DISPLAY_SCALE as f64;
    let difficulty_display = format_scaled_decimal(chain.difficulty_ratio_scaled, 8);
    let block_reward = format!(
        "{} ATHO",
        format_atoms_decimal(chain.current_block_reward_atoms)
    );
    let current_block_reward = format!(
        "{} ATHO",
        format_atoms_decimal(supply.current_block_reward_atoms)
    );
    let (annualized_inflation_rate_ratio, annualized_inflation_rate_percent) =
        annualized_inflation_strings(
            supply.current_annualized_issuance_atoms,
            supply.circulating_supply_atoms,
        );
    let total_mined_supply = format!(
        "{} ATHO",
        format_u128_atoms_decimal(supply.total_mined_supply_atoms)
    );
    let average_block_time = format_duration_seconds(chain.average_block_time_millis);
    let chain_uptime = format_uptime(chain_uptime_seconds);
    let current_daily_issuance_atoms = u128::from(supply.current_block_reward_atoms)
        .saturating_mul(u128::from(subsidy::EMISSION_SCHEDULE.blocks_per_day));
    let circulating_supply = format!(
        "{} ATHO",
        format_u128_atoms_decimal(chain.circulating_supply_atoms)
    );
    let burned_supply = format!(
        "{} ATHO",
        format_u128_atoms_decimal(supply.burned_supply_atoms)
    );
    let average_fee = format!(
        "{} ATHO",
        format_atoms_decimal(chain.average_confirmed_fee_atoms)
    );
    let status_label = network_health_label(&status);
    let index_source = service.explorer_index_source();
    let window = json!({
        "hashrate_blocks": chain.hashrate_window_blocks,
        "blocktime_blocks": chain.blocktime_window_blocks,
        "fee_transactions": chain.average_fee_window_transactions,
        "fee_blocks": chain.average_fee_window_blocks,
    });
    Ok(json!({
        "api_version": "v1",
        "network_id": status.network.id(),
        "network_name": status.network.domain_tag(),
        "node_version": atho_core::version::VERSION,
        "genesis_hash": genesis_hash,
        "decimal_places": DECIMALS,
        "atoms_per_coin": ATOMS_PER_ATHO,
        "height": chain.tip_height,
        "latest_block_hash": latest_block_hash,
        "estimated_hashrate_hps": chain.estimated_hashrate_hps,
        "estimated_hashrate": estimated_hashrate,
        "active_peers": diagnostics.peer_count,
        "known_nodes": known_nodes,
        "total_transactions": chain.total_transactions,
        "total_blocks": chain.total_blocks,
        "total_blocks_exact": crate::service::total_block_count_at_tip(chain.tip_height).to_string(),
        "difficulty": difficulty,
        "difficulty_display": difficulty_display,
        "block_reward_atoms": chain.current_block_reward_atoms,
        "block_reward": block_reward,
        "current_block_reward_atoms": supply.current_block_reward_atoms,
        "current_block_reward": current_block_reward,
        "total_mined_supply_atoms": supply.total_mined_supply_atoms.to_string(),
        "total_mined_supply": total_mined_supply,
        "average_block_time_seconds": chain.average_block_time_millis as f64 / 1_000.0,
        "average_block_time": average_block_time,
        "network_uptime_seconds": node_uptime_seconds,
        "network_uptime": node_uptime,
        "node_started_at_unix": service.runtime_started_at_unix(),
        "node_uptime_seconds": node_uptime_seconds,
        "node_uptime": node_uptime,
        "genesis_timestamp": chain.genesis_timestamp,
        "chain_uptime_seconds": chain_uptime_seconds,
        "chain_uptime": chain_uptime,
        "circulating_supply_atoms": chain.circulating_supply_atoms.to_string(),
        "circulating_supply": circulating_supply,
        "burned_supply_atoms": supply.burned_supply_atoms.to_string(),
        "burned_supply": burned_supply,
        "emission_model": subsidy::EMISSION_MODEL,
        "initial_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "initial_block_reward": format!("{} ATHO", format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms)),
        "base_block_reward_atoms": subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms,
        "base_block_reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.initial_block_reward_atoms),
        "bootstrap_supply_atoms": supply.bootstrap_supply_atoms.to_string(),
        "bootstrap_supply_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_display": "15.875 million ATHO",
        "soft_cap_exact_atoms": supply.bootstrap_supply_atoms.to_string(),
        "soft_cap_exact_atho": format_u128_atoms_decimal(supply.bootstrap_supply_atoms),
        "soft_cap_height": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
        "soft_cap_excludes_tail_issuance": true,
        "has_hard_supply_cap": false,
        "remaining_bootstrap_supply_atoms": supply.remaining_bootstrap_supply_atoms.to_string(),
        "remaining_bootstrap_supply_atho": format_u128_atoms_decimal(supply.remaining_bootstrap_supply_atoms),
        "tail_start_height": TAIL_START_HEIGHT,
        "tail_reward_atoms": TAIL_REWARD_ATOMS,
        "tail_reward_atho": format_atoms_decimal(TAIL_REWARD_ATOMS),
        "tail_emission_forever": true,
        "has_supply_cap": false,
        "maximum_supply_atoms": Value::Null,
        "maximum_supply_atho": Value::Null,
        "remaining_issuance_atoms": Value::Null,
        "remaining_issuance_atho": Value::Null,
        "final_subsidy_height": Value::Null,
        "halving_interval_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
        "initial_era_duration_blocks": subsidy::EMISSION_SCHEDULE.halving_interval_blocks,
        "total_eras": emission_total_eras(),
        "current_reward_atoms": supply.current_block_reward_atoms,
        "current_reward_atho": format_atoms_decimal(supply.current_block_reward_atoms),
        "current_era": current_era.name.clone(),
        "current_era_start_height": current_era.start_height,
        "current_era_end_height": current_era.end_height,
        "blocks_remaining_in_current_era": current_era.blocks_remaining_in_current_era,
        "blocks_until_next_era": current_era.blocks_until_next_era,
        "next_era_reward_atoms": current_era.next_era_reward_atoms,
        "next_era_reward_atho": format_atoms_decimal(current_era.next_era_reward_atoms),
        "blocks_until_tail_activation": supply.estimated_blocks_to_tail_activation,
        "bootstrap_blocks": subsidy::EMISSION_SCHEDULE.bootstrap_blocks,
        "era_schedule": emission_era_schedule_value(),
        "has_premine": false,
        "has_halvings": subsidy::EMISSION_SCHEDULE.has_halvings,
        "has_tail_emission": subsidy::EMISSION_SCHEDULE.has_tail_emission,
        "tail_active": supply.tail_active,
        "target_block_time_seconds": consensus_params_for_network(status.network).block_time_seconds,
        "blocks_per_day": subsidy::EMISSION_SCHEDULE.blocks_per_day,
        "blocks_per_year": subsidy::EMISSION_SCHEDULE.blocks_per_year,
        "daily_emission_atoms": current_daily_issuance_atoms.to_string(),
        "daily_emission_atho": format_u128_atoms_decimal(current_daily_issuance_atoms),
        "annual_base_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms.to_string(),
        "annual_base_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms),
        "annual_tail_issuance_atoms": subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms.to_string(),
        "annual_tail_issuance_atho": format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_tail_issuance_atoms),
        "current_annualized_issuance_atoms": supply.current_annualized_issuance_atoms.to_string(),
        "current_annualized_issuance_atho": format_u128_atoms_decimal(supply.current_annualized_issuance_atoms),
        "inflation_rate_basis": "annualized_issuance_divided_by_circulating_supply",
        "annualized_inflation_defined": annualized_inflation_rate_ratio.is_some(),
        "annualized_inflation_rate_ratio": annualized_inflation_rate_ratio,
        "annualized_inflation_rate_percent": annualized_inflation_rate_percent,
        "coinbase_rule": "seven 1,000,000-block eras paying 8, 4, 2, 1, 0.5, 0.25, and 0.125 ATHO, then 0.0625 ATHO per block forever, plus optional miner tips",
        "required_fee_atoms": MIN_TX_FEE_ATOMS,
        "min_fee_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "minimum_fee_floor_atoms_per_serialized_byte": MIN_TX_FEE_PER_SERIALIZED_BYTE_ATOMS,
        "suggested_tip_rate_atoms_per_vbyte": MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE,
        "optional_tips_enabled": true,
        "dust_threshold_atoms": MIN_OUTPUT_AMOUNT_ATOMS,
        "active_block_limit_vbytes": supply.active_block_limit_vbytes,
        "signature_work_rule": atho_core::consensus::signature_work::RESOURCE_RULE_ID,
        "active_signature_work_budget": atho_core::consensus::signature_work::work_budget(supply.active_block_limit_vbytes).ok(),
        "active_block_limit_unit": "virtual_bytes",
        "min_block_limit_vbytes": MIN_BLOCK_LIMIT_VBYTES as u64,
        "max_block_limit_vbytes": MAX_BLOCK_LIMIT_VBYTES as u64,
        "max_block_raw_bytes": MAX_BLOCK_RAW_BYTES as u64,
        "max_block_vbytes": MAX_BLOCK_VBYTES as u64,
        "max_block_weight": MAX_BLOCK_WEIGHT as u64,
        "max_falcon_signature_checks": MAX_FALCON_SIGNATURE_CHECKS_PER_BLOCK as u64,
        "max_signature_verification_units": atho_core::constants::MAX_SIGNATURE_VERIFICATION_UNITS_PER_BLOCK,
        "slh_signature_verification_units": atho_core::constants::SLH_SIGNATURE_VERIFICATION_UNITS,
        "max_slh_signature_checks": atho_core::constants::MAX_SLH_SIGNATURE_CHECKS_PER_BLOCK,
        "previous_epoch_usage_bps": supply.previous_epoch_usage_bps,
        "current_epoch_usage_bps": supply.current_epoch_usage_bps,
        "next_epoch_direction_if_closed_now": adaptive_direction_label(service.node_ref().next_epoch_direction_if_closed_now()),
        "mempool_transactions": mempool.transaction_count,
        "reorg": reorg,
        "average_fee_atoms": chain.average_confirmed_fee_atoms,
        "average_fee": average_fee,
        "status": status_label,
        "label": status.network.id(),
        "index_ready": service.explorer_index_ready(),
        "index_source": index_source,
        "window": window,
    }))
}

fn network_reorgs_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let args = query
        .get("limit")
        .map(|limit| vec![limit.clone()])
        .unwrap_or_default();
    command_value(service, "getreorghistory", args)
}

fn network_changes_value(
    service: &NodeService,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let after_sequence = parse_optional_u64(query.get("after_sequence"), 0)?;
    let limit = parse_limit(query, 100, 1_000)?;
    let mut args = vec![after_sequence.to_string(), limit.to_string()];
    if let Some(known_tip_hash) = query.get("known_tip_hash") {
        args.push(known_tip_hash.clone());
    }
    command_value(service, "getchainchanges", args)
}

fn network_hashrate_value(service: &NodeService) -> Result<Value, ApiError> {
    let chain = service.chain_stats();
    let network = service.network();
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "height": chain.tip_height,
        "window_blocks": chain.hashrate_window_blocks,
        "estimated_hashrate_hps": chain.estimated_hashrate_hps,
        "estimated_hashrate": format_hashrate(chain.estimated_hashrate_hps),
    }))
}

fn network_uptime_value(service: &NodeService) -> Result<Value, ApiError> {
    let chain = service.chain_stats();
    let chain_uptime_seconds = unix_timestamp().saturating_sub(chain.genesis_timestamp);
    let node_uptime_seconds = service.runtime_uptime_seconds();
    let node_uptime = format_uptime(node_uptime_seconds);
    let network = service.network();
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "running": service.is_running(),
        "node_started_at_unix": service.runtime_started_at_unix(),
        "node_uptime_seconds": node_uptime_seconds,
        "node_uptime": node_uptime,
        "genesis_timestamp": chain.genesis_timestamp,
        "chain_uptime_seconds": chain_uptime_seconds,
        "chain_uptime": format_uptime(chain_uptime_seconds),
        "network_uptime_seconds": node_uptime_seconds,
        "network_uptime": node_uptime,
        "uptime_seconds": node_uptime_seconds,
        "uptime": node_uptime,
    }))
}

fn network_peers_value(service: &NodeService) -> Result<Value, ApiError> {
    let diagnostics = service.network_diagnostics();
    let network = service.network();
    let known_peer_addresses = known_peer_addresses_value(service, 128)?;
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "active_peers": diagnostics.peer_count,
        "inbound_peers": diagnostics.inbound_peer_count,
        "outbound_peers": diagnostics.outbound_peer_count,
        "full_relay_peers": diagnostics.full_relay_peer_count,
        "block_relay_peers": diagnostics.block_relay_peer_count,
        "sync_peers": diagnostics.sync_peer_count,
        "tx_relay_peers": diagnostics.tx_relay_peer_count,
        "addr_relay_peers": diagnostics.addr_relay_peer_count,
        "topology_health_score": diagnostics.topology_health_score,
        "topology_warnings": diagnostics.topology_warnings.clone(),
        "sync_mode": diagnostics.sync_mode.clone(),
        "chain_validation_status": diagnostics.chain_validation_status.clone(),
        "safe_to_mine": diagnostics.safe_to_mine,
        "validation_lag_blocks": diagnostics.validation_lag_blocks,
        "pending_validation_blocks": diagnostics.pending_validation_blocks,
        "untrusted_downloaded_blocks": diagnostics.untrusted_downloaded_blocks,
        "connecting_peers": diagnostics.connecting_peer_count,
        "known_nodes": service.known_node_count(),
        "known_peer_addresses": known_peer_addresses,
        "bytes_sent": diagnostics.bytes_sent,
        "bytes_received": diagnostics.bytes_received,
    }))
}

fn known_peer_addresses_value(service: &NodeService, limit: usize) -> Result<Value, ApiError> {
    command_value(service, "getnodeaddresses", vec![limit.to_string()])
}

fn network_difficulty_value(service: &NodeService) -> Result<Value, ApiError> {
    let chain = service.chain_stats();
    let network = service.network();
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "height": chain.tip_height,
        "difficulty": chain.difficulty_ratio_scaled as f64 / DIFFICULTY_DISPLAY_SCALE as f64,
        "difficulty_display": format_scaled_decimal(chain.difficulty_ratio_scaled, 8),
    }))
}

fn network_blocktime_value(service: &NodeService) -> Result<Value, ApiError> {
    let chain = service.chain_stats();
    let network = service.network();
    Ok(json!({
        "network_id": network.id(),
        "network_name": network.domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(network)),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "height": chain.tip_height,
        "window_blocks": chain.blocktime_window_blocks,
        "average_block_time_seconds": chain.average_block_time_millis as f64 / 1_000.0,
        "average_block_time": format_duration_seconds(chain.average_block_time_millis),
    }))
}

fn network_value(config: &ApiConfig, service: &NodeService) -> Result<Value, ApiError> {
    let network_info = command_value(service, "getnetworkinfo", Vec::new())?;
    let network_params = command_value(service, "getnetworkparams", Vec::new())?;
    let ruleset = command_value(service, "getrulesetinfo", Vec::new())?;
    let genesis_info = command_value(service, "getgenesisinfo", Vec::new())?;
    Ok(json!({
        "network_id": service.network().id(),
        "network_name": service.network().domain_tag(),
        "genesis_hash": hex::encode(atho_core::genesis::genesis_hash(service.network())),
        "api_version": "v1",
        "node_version": atho_core::version::VERSION,
        "network_info": network_info,
        "network_params": network_params,
        "ruleset": ruleset,
        "genesis": genesis_info,
        "api": {
            "version": "v1",
            "public_read_only": config.public_read_only,
            "cors_allowed_origins": config.cors.allowed_origins,
            "explorer": {
                "index_enabled": service.explorer_index_enabled(),
                "index_ready": service.explorer_index_ready(),
                "index_source": service.explorer_index_source(),
                "snapshot_enabled": service.explorer_snapshot_enabled(),
            }
        }
    }))
}

fn metrics_value(service: &NodeService) -> Result<Value, ApiError> {
    Ok(service.metrics_snapshot_value())
}

fn mining_info_value(config: &ApiConfig, service: &NodeService) -> Result<Value, ApiError> {
    require_mining_api_enabled(config)?;
    command_value(service, "getmininginfo", Vec::new())
}

fn mining_template_value(config: &ApiConfig, service: &NodeService) -> Result<Value, ApiError> {
    require_mining_api_enabled(config)?;
    command_value(service, "getblocktemplate", Vec::new())
}

fn mining_template_summary_value(
    config: &ApiConfig,
    service: &NodeService,
) -> Result<Value, ApiError> {
    require_mining_api_enabled(config)?;
    command_value(service, "gettemplateinfo", Vec::new())
}

fn require_mining_api_enabled(config: &ApiConfig) -> Result<(), ApiError> {
    if config.mining_enabled {
        return Ok(());
    }
    Err(ApiError {
        status: 403,
        code: "mining_api_disabled",
    })
}

fn adaptive_direction_label(
    direction: atho_core::consensus::block_size::AdaptiveBlockLimitDirection,
) -> &'static str {
    match direction {
        atho_core::consensus::block_size::AdaptiveBlockLimitDirection::Expand => "expand",
        atho_core::consensus::block_size::AdaptiveBlockLimitDirection::Shrink => "shrink",
        atho_core::consensus::block_size::AdaptiveBlockLimitDirection::Hold => "hold",
    }
}

fn supply_snapshot(service: &NodeService, network: Network) -> SupplySnapshot {
    let height = service.node_ref().height();
    let params = consensus_params_for_network(network);
    let total_mined_supply_atoms =
        subsidy::cumulative_issued_through_height_for_network(network, height);
    let burned_supply_atoms = 0u128;
    let circulating_supply_atoms = service.chain_stats().circulating_supply_atoms;
    let reward_height = next_reward_reference_height(height);
    let current_block_reward_atoms =
        subsidy::block_subsidy_atoms_for_network(network, reward_height);
    let current_annualized_issuance_atoms =
        subsidy::annualized_issuance_atoms_at_height(reward_height);
    let bootstrap_supply_atoms = subsidy::bootstrap_supply_atoms_for_network(network);
    let remaining_bootstrap_supply_atoms =
        subsidy::remaining_bootstrap_supply_before_height(reward_height);
    let estimated_blocks_to_tail_activation =
        subsidy::estimated_blocks_to_tail_after_height(height);
    let node = service.node_ref();

    SupplySnapshot {
        height,
        total_mined_supply_atoms,
        circulating_supply_atoms: circulating_supply_atoms.saturating_sub(burned_supply_atoms),
        burned_supply_atoms,
        bootstrap_supply_atoms,
        remaining_bootstrap_supply_atoms,
        estimated_blocks_to_tail_activation,
        tail_active: subsidy::tail_emission_active_at_height(reward_height),
        current_block_reward_atoms,
        current_annualized_issuance_atoms,
        coinbase_maturity_blocks: params.coinbase_maturity_blocks,
        active_block_limit_vbytes: node.active_block_limit_vbytes_for_next_block(),
        previous_epoch_usage_bps: node.previous_epoch_block_usage_bps(),
        current_epoch_usage_bps: node.current_epoch_block_usage_bps(),
    }
}

fn command_value(
    service: &NodeService,
    command: &str,
    args: Vec<String>,
) -> Result<Value, ApiError> {
    let response = service.handle(RpcRequest::ExecuteCommand(CommandInvocation::new(
        command, args,
    )));
    match response {
        RpcResponse::Command(command) => Ok(command.data),
        RpcResponse::Error(error) => Err(map_rpc_error(error)),
        _ => Err(ApiError {
            status: 500,
            code: "internal_error",
        }),
    }
}

fn map_rpc_error(error: RpcError) -> ApiError {
    let lowered = error
        .details
        .as_deref()
        .unwrap_or(error.message.as_str())
        .to_ascii_lowercase();
    if lowered.contains("unknown")
        || lowered.contains("not in the mempool")
        || lowered.contains("transaction is not in the mempool")
    {
        return ApiError {
            status: 404,
            code: "not_found",
        };
    }
    ApiError {
        status: 400,
        code: "invalid_input",
    }
}

fn validate_address_for_network(address: &str, network: Network) -> Result<(), ApiError> {
    if address.len() > 128 {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    let decoded = decode_payment_address_auto(address).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    if decoded.network != network {
        return Err(ApiError {
            status: 400,
            code: "wrong_network",
        });
    }
    Ok(())
}

fn visible_address_for_lock(network: Network, locking_script: &[u8]) -> Option<String> {
    if let Some(digest) = atho_core::address::payment_digest_from_locking_script(locking_script) {
        return Some(encode_base56_address(network, &digest));
    }
    slh_commitment_from_locking_script(locking_script)
        .map(|commitment| encode_slh_address(network, &commitment))
}

fn ensure_explorer_index_available(service: &NodeService) -> Result<(), ApiError> {
    if !service.explorer_index_enabled() {
        return Err(ApiError {
            status: 503,
            code: "explorer_index_disabled",
        });
    }
    if !service.explorer_index_ready() {
        return Err(ApiError {
            status: 503,
            code: "explorer_index_not_ready",
        });
    }
    Ok(())
}

fn parse_hash48_value(value: &str) -> Result<[u8; 48], ApiError> {
    let bytes = hex::decode(value).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })?;
    if bytes.len() != 48 {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    let mut hash = [0u8; 48];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn classify_endpoint(path: &str) -> EndpointClass {
    if path.starts_with("/api/v1/address/")
        || path.starts_with("/api/v1/tx/")
        || path.starts_with("/api/v1/outpoints/")
        || path == "/api/v1/blocks/raw/batch"
        || path.starts_with("/api/v1/wallet/")
        || path == "/api/v1/headers"
        || path == "/api/v1/block-filters"
        || path.starts_with("/api/v1/block-filter/")
        || path == "/api/v1/events"
        || (path.starts_with("/api/v1/block/") && !path.ends_with("/summary"))
        || path.starts_with("/api/v1/mempool/tx/")
        || path == "/api/v1/mempool/conflicts/query"
        || path == "/api/v1/mempool"
        || path == "/api/v1/mining/template"
    {
        EndpointClass::Heavy
    } else {
        EndpointClass::Standard
    }
}

fn split_url(url: &str) -> (String, BTreeMap<String, String>) {
    let mut parts = url.splitn(2, '?');
    let path = parts.next().unwrap_or("/").to_string();
    let query = parts.next().map(parse_query_string).unwrap_or_default();
    (path, query)
}

fn read_limited_body(request: &mut Request, max_bytes: usize) -> Result<String, ApiError> {
    if request
        .body_length()
        .is_some_and(|body_length| body_length > max_bytes)
    {
        return Err(ApiError {
            status: 413,
            code: "request_too_large",
        });
    }

    let mut bytes = Vec::new();
    request
        .as_reader()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ApiError {
            status: 400,
            code: "invalid_input",
        })?;
    if bytes.len() > max_bytes {
        return Err(ApiError {
            status: 413,
            code: "request_too_large",
        });
    }
    String::from_utf8(bytes).map_err(|_| ApiError {
        status: 400,
        code: "invalid_input",
    })
}

fn parse_query_string(query: &str) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

fn parse_limit(
    query: &BTreeMap<String, String>,
    default: usize,
    max: usize,
) -> Result<usize, ApiError> {
    match query.get("limit") {
        Some(value) => {
            let parsed = value.parse::<usize>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })?;
            Ok(parsed.clamp(1, max))
        }
        None => Ok(default),
    }
}

fn parse_offset(query: &BTreeMap<String, String>) -> Result<usize, ApiError> {
    query
        .get("offset")
        .map(|value| {
            value.parse::<usize>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(0))
}

fn parse_optional_u64(value: Option<&String>, default: u64) -> Result<u64, ApiError> {
    value
        .map(|value| {
            value.parse::<u64>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn parse_min_confirmations(query: &BTreeMap<String, String>) -> Result<u64, ApiError> {
    query
        .get("min_confirmations")
        .or_else(|| query.get("minconf"))
        .map(|value| {
            value.parse::<u64>().map_err(|_| ApiError {
                status: 400,
                code: "invalid_input",
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(DEFAULT_WALLET_MIN_CONFIRMATIONS))
}

fn allow_rate_limit(bucket: &mut VecDeque<u64>, limit: usize, now: u64) -> bool {
    while bucket
        .front()
        .copied()
        .is_some_and(|seen| now.saturating_sub(seen) >= 60)
    {
        let _ = bucket.pop_front();
    }
    if bucket.len() >= limit {
        return false;
    }
    bucket.push_back(now);
    true
}

fn prune_rate_limit_identities(buckets: &mut BTreeMap<String, VecDeque<u64>>, now: u64) {
    buckets.retain(|_, bucket| {
        while bucket
            .front()
            .copied()
            .is_some_and(|seen| now.saturating_sub(seen) >= 60)
        {
            let _ = bucket.pop_front();
        }
        !bucket.is_empty()
    });
    while buckets.len() >= MAX_RATE_LIMIT_IDENTITIES {
        let Some(oldest) = buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.front().copied().unwrap_or_default())
            .map(|(identity, _)| identity.clone())
        else {
            break;
        };
        buckets.remove(&oldest);
    }
}

fn validate_path(path: &str) -> Result<(), ApiError> {
    if path.len() > 512 {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    if path.as_bytes().contains(&0) {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    Ok(())
}

fn validate_query(query: &BTreeMap<String, String>) -> Result<(), ApiError> {
    if query.len() > MAX_QUERY_PARAMS {
        return Err(ApiError {
            status: 400,
            code: "invalid_input",
        });
    }
    for (key, value) in query {
        let max_value_bytes = if key == "input" {
            MAX_PAYMENT_URI_BYTES
        } else {
            MAX_QUERY_VALUE_BYTES
        };
        if key.len() > MAX_QUERY_KEY_BYTES
            || value.len() > max_value_bytes
            || key.as_bytes().contains(&0)
            || value.as_bytes().contains(&0)
        {
            return Err(ApiError {
                status: 400,
                code: "invalid_input",
            });
        }
    }
    Ok(())
}

fn render_block_summary(record: &atho_storage::db::BlockArchiveRecord) -> Value {
    json!({
        "height": record.height,
        "hash": hex::encode(record.block_hash),
        "previous_block_hash": hex::encode(record.previous_block_hash),
        "timestamp": record.timestamp,
        "transaction_count": record.tx_count,
        "fees_total_atoms": record.fees_total_atoms,
        "fees_total_atho": format_atoms_decimal(record.fees_total_atoms),
        "size_bytes": record.raw_block_size,
        "vsize_bytes": record.vsize_bytes,
        "weight_bytes": record.weight_bytes,
    })
}

fn render_cached_pending_transaction_summary(
    entry: &crate::service::CachedPendingTransaction,
) -> Value {
    json!({
        "txid": hex::encode(entry.txid),
        "fee_atoms": entry.fee_atoms,
        "fee": format!("{} ATHO", format_atoms_decimal(entry.fee_atoms)),
        "size_bytes": entry.size_bytes,
        "size_vbytes": entry.size_vbytes,
        "feerate_atoms_per_vbyte": entry.feerate_atoms_per_vbyte,
        "received_at": entry.received_at_unix,
    })
}

fn render_mempool_entry_value(
    network: Network,
    entry: &MempoolEntry,
    depends: &[String],
    descendants: &[String],
) -> Value {
    json!({
        "txid": hex::encode(entry.txid()),
        "wtxid": hex::encode(entry.wtxid()),
        "fee_atoms": entry.fee_atoms,
        "fee_atho": format_atoms_decimal(entry.fee_atoms),
        "base_size_bytes": entry.base_size_bytes(),
        "size_bytes": entry.raw_size_bytes(),
        "vsize_bytes": entry.vsize_bytes(),
        "feerate_atoms_per_vbyte": entry.feerate_atoms_per_vbyte(),
        "received_at_unix": entry.received_at_unix(),
        "depends": depends,
        "ancestor_count": depends.len(),
        "descendant_count": descendants.len(),
        "descendants": descendants,
        "network": network.domain_tag(),
    })
}

fn current_emission_era_view(tip_height: u64, reward_height: u64) -> EmissionEraView {
    if reward_height >= TAIL_START_HEIGHT {
        return EmissionEraView {
            name: "tail_emission".to_string(),
            start_height: TAIL_START_HEIGHT,
            end_height: None,
            blocks_remaining_in_current_era: u64::MAX,
            blocks_until_next_era: u64::MAX,
            next_era_reward_atoms: TAIL_REWARD_ATOMS,
        };
    }

    let era_index = reward_height
        .saturating_sub(1)
        .checked_div(HALVING_INTERVAL_BLOCKS)
        .unwrap_or(0);
    let start_height = era_index
        .saturating_mul(HALVING_INTERVAL_BLOCKS)
        .saturating_add(1);
    let end_height = start_height.saturating_add(HALVING_INTERVAL_BLOCKS.saturating_sub(1));
    let next_era_height = end_height.saturating_add(1);
    EmissionEraView {
        name: format!("bootstrap_era_{}", era_index.saturating_add(1)),
        start_height,
        end_height: Some(end_height),
        blocks_remaining_in_current_era: end_height.saturating_sub(tip_height),
        blocks_until_next_era: next_era_height.saturating_sub(tip_height),
        next_era_reward_atoms: subsidy::get_block_reward_atoms(next_era_height),
    }
}

fn emission_total_eras() -> u64 {
    8
}

fn emission_era_schedule_value() -> Vec<Value> {
    vec![
        json!({
            "name": "bootstrap_era_1",
            "start_height": 1u64,
            "end_height": HALVING_INTERVAL_BLOCKS,
            "reward_atoms": subsidy::EMISSION_SCHEDULE.first_era_block_reward_atoms,
            "reward_atho": format_atoms_decimal(subsidy::EMISSION_SCHEDULE.first_era_block_reward_atoms),
        }),
        json!({
            "name": "bootstrap_era_2",
            "start_height": HALVING_INTERVAL_BLOCKS + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 2,
            "reward_atoms": SECOND_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(SECOND_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "bootstrap_era_3",
            "start_height": HALVING_INTERVAL_BLOCKS * 2 + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 3,
            "reward_atoms": THIRD_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(THIRD_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "bootstrap_era_4",
            "start_height": HALVING_INTERVAL_BLOCKS * 3 + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 4,
            "reward_atoms": FOURTH_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(FOURTH_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "bootstrap_era_5",
            "start_height": HALVING_INTERVAL_BLOCKS * 4 + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 5,
            "reward_atoms": FIFTH_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(FIFTH_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "bootstrap_era_6",
            "start_height": HALVING_INTERVAL_BLOCKS * 5 + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 6,
            "reward_atoms": SIXTH_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(SIXTH_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "bootstrap_era_7",
            "start_height": HALVING_INTERVAL_BLOCKS * 6 + 1,
            "end_height": HALVING_INTERVAL_BLOCKS * 7,
            "reward_atoms": SEVENTH_ERA_BLOCK_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(SEVENTH_ERA_BLOCK_REWARD_ATOMS),
        }),
        json!({
            "name": "tail_emission",
            "start_height": TAIL_START_HEIGHT,
            "end_height": Value::Null,
            "reward_atoms": TAIL_REWARD_ATOMS,
            "reward_atho": format_atoms_decimal(TAIL_REWARD_ATOMS),
        }),
    ]
}

fn format_atoms_decimal(atoms: u64) -> String {
    let whole = atoms / ATOMS_PER_ATHO;
    let fractional = atoms % ATOMS_PER_ATHO;
    format!("{whole}.{fractional:0DECIMALS$}")
}

fn format_u128_atoms_decimal(atoms: u128) -> String {
    let whole = atoms / ATOMS_PER_ATHO as u128;
    let fractional = atoms % ATOMS_PER_ATHO as u128;
    format!("{whole}.{fractional:0DECIMALS$}")
}

fn format_u128_scaled_decimal(value: u128, scale_digits: usize) -> String {
    if scale_digits == 0 {
        return value.to_string();
    }
    let divisor = 10u128.saturating_pow(scale_digits as u32).max(1);
    let whole = value / divisor;
    let fractional = value % divisor;
    format!("{whole}.{fractional:0scale_digits$}")
}

fn format_scaled_decimal(value: u64, scale_digits: usize) -> String {
    if scale_digits == 0 {
        return value.to_string();
    }
    let divisor = 10u64.saturating_pow(scale_digits as u32).max(1);
    let whole = value / divisor;
    let fractional = value % divisor;
    format!("{whole}.{fractional:0scale_digits$}")
}

fn format_hashrate(hps: u64) -> String {
    const UNITS: [&str; 5] = ["H/s", "KH/s", "MH/s", "GH/s", "TH/s"];
    let mut value = hps as f64;
    let mut unit_index = 0usize;
    while value >= 1_000.0 && unit_index < UNITS.len().saturating_sub(1) {
        value /= 1_000.0;
        unit_index += 1;
    }
    if unit_index == 0 {
        format!("{value:.0} {}", UNITS[unit_index])
    } else {
        format!("{value:.2} {}", UNITS[unit_index])
    }
}

fn format_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days} Days {hours} Hours")
    } else if hours > 0 {
        format!("{hours} Hours {minutes} Minutes")
    } else {
        format!("{minutes} Minutes")
    }
}

fn format_duration_seconds(milliseconds: u64) -> String {
    format!("{:.1}s", milliseconds as f64 / 1_000.0)
}

fn network_health_label(status: &atho_rpc::response::NodeStatus) -> &'static str {
    if !status.running {
        return "Offline";
    }
    let chain_synced = status.headers_synced && status.network_diagnostics.safe_to_serve;
    let peers_ok = status.network_diagnostics.peer_count > 0
        || matches!(status.network, Network::Regnet | Network::Prunetest);
    let validation_safe = status
        .network_diagnostics
        .chain_validation_status
        .is_empty()
        || status.network_diagnostics.safe_to_serve;
    if chain_synced && peers_ok && validation_safe {
        "Healthy"
    } else {
        "Warning"
    }
}

fn unix_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn header_value(request: &Request, key: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|header| header.field.to_string().eq_ignore_ascii_case(key))
        .map(|header| header.value.as_str().to_string())
}

fn proxy_client_ip(peer: Option<std::net::IpAddr>, trust: bool, forwarded: Option<&str>) -> String {
    if trust && peer.is_some_and(|ip| ip.is_loopback()) {
        // Accept one numeric address only, never a client-supplied chain,
        // hostname or arbitrary limiter identity. The operator must arrange
        // for its loopback proxy to overwrite (not append) this header.
        if let Some(ip) = forwarded.and_then(|text| text.trim().parse::<std::net::IpAddr>().ok()) {
            return ip.to_string();
        }
    }
    peer.map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn request_client_ip(request: &Request, config: &ApiConfig) -> String {
    let headers = request
        .headers()
        .iter()
        .filter(|h| h.field.equiv("X-Forwarded-For"))
        .collect::<Vec<_>>();
    proxy_client_ip(
        request.remote_addr().map(|a| a.ip()),
        config.trust_loopback_proxy,
        (headers.len() == 1).then(|| headers[0].value.as_str()),
    )
}

fn paginate<T>(items: &[T], limit: usize, offset: usize) -> &[T] {
    if offset >= items.len() {
        return &items[0..0];
    }
    let end = offset.saturating_add(limit).min(items.len());
    &items[offset..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_upgrade_requires_valid_nonce_and_connection_token() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert!(valid_event_upgrade(
            "websocket",
            "keep-alive, Upgrade",
            "13",
            key
        ));
        assert!(!valid_event_upgrade("websocket", "keep-alive", "13", key));
        assert!(!valid_event_upgrade("websocket", "Upgrade", "12", key));
        assert!(!valid_event_upgrade(
            "websocket",
            "Upgrade",
            "13",
            "not-base64"
        ));
        assert!(!valid_event_upgrade(
            "websocket",
            "Upgrade",
            "13",
            "YWJjZA=="
        ));
    }
    use crate::config::NodeConfig;
    use crate::dev::{
        seed_utxo, signed_spend_transaction, signed_spend_transaction_with_signer_seed,
    };
    use crate::mempool::MempoolEntry;
    use crate::miner::Miner;
    use crate::node::Node;
    use crate::test_support::acquire_global_test_lock;
    use atho_core::address::{encode_base56_address, encode_slh_address};
    use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
    use atho_core::genesis;
    use atho_core::transaction::{Transaction, TxInput, TxOutput, TxWitness, WitnessSignerGroup};
    use atho_crypto::falcon::generate_from_seed;
    use atho_storage::chainstate::ChainSelectionOutcome;
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_storage::utxo::UtxoEntry;
    use std::ffi::OsString;
    use std::fs;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn direct_http_bind_helper_cannot_bypass_loopback_policy() {
        let mut config = ApiConfig::for_network(Network::Regnet);
        config.port = 0;
        for bind in ["0.0.0.0", "[::]", "8.8.8.8"] {
            config.bind = bind.into();
            assert!(bind_http_server(&config).is_err());
        }
        config.bind = "127.0.0.1".into();
        let server = bind_http_server(&config).unwrap();
        assert!(server.server_addr().to_ip().unwrap().ip().is_loopback());
    }

    #[test]
    fn both_signature_descriptors_report_common_wallet_safety_properties() {
        let descriptors = signature_profiles_value();
        let profiles = descriptors.as_array().unwrap();
        assert_eq!(profiles.len(), 2);
        for (profile, id) in profiles.iter().zip([1, 2]) {
            assert_eq!(profile["id"], id);
            assert_eq!(profile["stateless_signing"], true);
            assert_eq!(profile["persistent_signing_counter"], false);
            assert_eq!(profile["typo_check_display_characters"], 17);
            assert_eq!(profile["typo_check_uri_characters"], 14);
            assert_eq!(profile["profile_hidden_from_address_decoding"], false);
            assert_eq!(profile["address_characters"], 53);
        }
        assert_eq!(profiles[0]["signature_bytes"], 666);
        assert_eq!(profiles[1]["signature_bytes"], 7856);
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

    fn temp_data_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "atho-api-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    fn test_service(network: Network) -> (NodeService, EnvVarGuard) {
        let root = temp_data_dir("service");
        fs::create_dir_all(&root).expect("root");
        let guard = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);
        let mut config = NodeConfig::new(network);
        if matches!(network, Network::Mainnet | Network::Testnet) {
            let keypair = generate_from_seed(b"atho-api-test-mining-reward")
                .expect("api test mining reward keypair");
            let digest = atho_core::address::public_key_digest(network, &keypair.public_key.0);
            config.mining_reward_address = encode_base56_address(network, &digest);
        }
        let mut service = NodeService::new(config);
        service.start();
        (service, guard)
    }

    #[test]
    fn compact_filter_routes_are_chained_pruning_safe_and_discoverable() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let capabilities = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/capabilities",
            &BTreeMap::new(),
        )
        .expect("capabilities");
        assert_eq!(capabilities["compact_filters"], true);
        assert_eq!(capabilities["compact_filter_pruning_safe"], true);
        assert_eq!(capabilities["compact_filter_type"], "atho-gcs-v1");

        let by_height = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/block-filter/height/0",
            &BTreeMap::new(),
        )
        .expect("genesis filter");
        assert_eq!(by_height["height"], 0);
        assert_eq!(by_height["filter_type"], "atho-gcs-v1");
        assert_eq!(by_height["filter_hash"].as_str().unwrap().len(), 96);
        assert_eq!(by_height["filter_header"].as_str().unwrap().len(), 96);
        assert!(!by_height["filter_hex"].as_str().unwrap().is_empty());

        let batch = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/block-filters",
            &BTreeMap::from([
                (String::from("from"), String::from("0")),
                (String::from("count"), String::from("512")),
            ]),
        )
        .expect("filter batch");
        assert_eq!(batch["returned_count"], 1);
        assert_eq!(batch["filters"][0], by_height);
    }

    #[test]
    fn light_client_merkle_branch_matches_consensus_for_odd_leaf_count() {
        let transactions = (0..3u8)
            .map(|tag| Transaction {
                version: 1,
                inputs: Vec::new(),
                outputs: vec![TxOutput {
                    value_atoms: u64::from(tag) + 1,
                    locking_script: atho_core::address::falcon_locking_script(&[tag; 32]).to_vec(),
                }],
                lock_time: u32::from(tag),
                witness: vec![tag],
            })
            .collect::<Vec<_>>();
        let expected_root = atho_core::block::merkle_root(&transactions);
        let leaves = transactions
            .iter()
            .map(Transaction::txid)
            .collect::<Vec<_>>();
        for (index, leaf) in leaves.iter().copied().enumerate() {
            let branch = merkle_branch(&leaves, index).expect("proof branch");
            assert_eq!(root_from_merkle_branch(leaf, &branch), expected_root);
        }
    }

    fn test_state(network: Network) -> (HttpApiState, EnvVarGuard) {
        let (service, guard) = test_service(network);
        (
            HttpApiState {
                shared: Arc::new(RwLock::new(service)),
                config: NodeConfig::new(network).api,
                rate_limiter: Mutex::new(RateLimiter::default()),
                heavy_inflight: AtomicUsize::new(0),
                stream_inflight: Arc::new(AtomicUsize::new(0)),
            },
            guard,
        )
    }

    #[test]
    fn large_transaction_explorer_pages_stay_bounded() {
        let (state, _guard) = test_state(Network::Regnet);
        let tx = Transaction {
            version: 1,
            inputs: (0..5_000u32)
                .map(|index| TxInput {
                    previous_txid: [index as u8; 48],
                    output_index: index,
                    unlocking_script: atho_core::address::falcon_locking_script(&[0x11; 32])
                        .to_vec(),
                })
                .collect(),
            outputs: vec![TxOutput {
                value_atoms: 100,
                locking_script: atho_core::address::falcon_locking_script(&[0x22; 32]).to_vec(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let txid = hex::encode(tx.txid());
        state
            .shared
            .write()
            .expect("service lock")
            .sandbox_with_node_mut(|node| {
                node.mempool.insert_unchecked(MempoolEntry::new(tx, 1_000));
            });

        let summary = state
            .dispatch(
                &Method::Get,
                &format!("/api/v1/tx/{txid}/summary"),
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .expect("bounded summary");
        assert_eq!(summary.body["data"]["transaction"]["input_count"], 5_000);
        assert!(serde_json::to_vec(&summary.body).unwrap().len() < 10_000);

        let inputs = state.dispatch(
            &Method::Get,
            &format!("/api/v1/tx/{txid}/inputs"),
            &BTreeMap::from([
                (String::from("offset"), String::from("4_950")),
                (String::from("limit"), String::from("50")),
            ]),
            "127.0.0.1",
            false,
            None,
        );
        assert_eq!(inputs.unwrap_err().code, "invalid_input");
        let inputs = state
            .dispatch(
                &Method::Get,
                &format!("/api/v1/tx/{txid}/inputs"),
                &BTreeMap::from([
                    (String::from("offset"), String::from("4950")),
                    (String::from("limit"), String::from("50")),
                ]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("last input page");
        assert_eq!(inputs.body["data"]["total"], 5_000);
        assert_eq!(inputs.body["data"]["items"].as_array().unwrap().len(), 50);
        assert_eq!(inputs.body["data"]["has_more"], false);
        assert!(serde_json::to_vec(&inputs.body).unwrap().len() < 25_000);
    }

    #[test]
    fn heavy_explorer_budget_does_not_block_status() {
        let (state, _guard) = test_state(Network::Regnet);
        state
            .heavy_inflight
            .store(MAX_CONCURRENT_HEAVY_REQUESTS, Ordering::Release);
        let busy = state
            .dispatch(
                &Method::Get,
                "/api/v1/tx/not-a-txid/summary",
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .unwrap_err();
        assert_eq!(busy.status, 503);
        assert_eq!(busy.code, "server_busy");
        let status = state
            .dispatch(
                &Method::Get,
                "/api/v1/status",
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .expect("status remains available");
        assert_eq!(status.status, 200);
    }

    #[test]
    fn block_summary_and_transaction_pages_follow_offsets() {
        let (state, _guard) = test_state(Network::Regnet);
        state
            .shared
            .write()
            .expect("service lock")
            .sandbox_with_node_mut(|node| {
                node.mine_and_connect_candidate_block(&Miner::new(1))
                    .expect("mine block");
            });
        let summary = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1/summary",
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .expect("block summary");
        assert_eq!(summary.body["data"]["header"]["height"], 1);
        assert_eq!(summary.body["data"]["transaction_count"], 1);
        let page = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1/transactions",
                &BTreeMap::from([(String::from("limit"), String::from("25"))]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("block transaction page");
        assert_eq!(page.body["data"]["total"], 1);
        assert_eq!(
            page.body["data"]["transactions"].as_array().unwrap().len(),
            1
        );
        let older = state
            .dispatch(
                &Method::Get,
                "/api/v1/blocks/latest",
                &BTreeMap::from([(String::from("offset"), String::from("1"))]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("older block summaries");
        assert_eq!(older.body["data"]["blocks"][0]["height"], 0);

        let old_url = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1",
                &BTreeMap::from([(String::from("offset"), String::from("0"))]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("paged detail at old URL");
        assert_eq!(old_url.body["data"]["detail_mode"], "paged");
        assert_eq!(old_url.body["data"]["transactions_page"]["total"], 1);
        assert_eq!(old_url.body["data"]["header"]["height"], 1);

        let full = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1",
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .expect("small-block compatibility");
        assert!(full.body["data"].get("detail_mode").is_none());

        let expected = state
            .shared
            .read()
            .expect("service lock")
            .node_ref()
            .block_by_height(1)
            .expect("block")
            .canonical_bytes();
        let mut tight_config = state.config.clone();
        tight_config.max_response_bytes = expected.len() * 8 - 1;
        let auto_paged = route_request(
            &tight_config,
            &state.shared.read().expect("service lock"),
            Network::Regnet,
            "/api/v1/block/height/1",
            &BTreeMap::new(),
        )
        .expect("automatic page mode");
        assert_eq!(auto_paged["detail_mode"], "paged");
        let mut assembled = Vec::new();
        while assembled.len() < expected.len() {
            let response = state
                .dispatch(
                    &Method::Get,
                    "/api/v1/block/height/1/raw",
                    &BTreeMap::from([
                        (String::from("offset"), assembled.len().to_string()),
                        (String::from("limit"), String::from("37")),
                    ]),
                    "127.0.0.1",
                    false,
                    None,
                )
                .expect("raw chunk");
            let chunk = hex::decode(response.body["data"]["data_hex"].as_str().unwrap())
                .expect("hex chunk");
            assert_eq!(response.body["data"]["returned_bytes"], chunk.len());
            assert_eq!(response.body["data"]["total_bytes"], expected.len());
            assert_eq!(
                response.body["data"]["next_offset"],
                assembled.len() + chunk.len()
            );
            assert_eq!(
                response.body["data"]["chunk_sha3_384"],
                hex::encode(atho_core::crypto::hash::sha3_384(&chunk))
            );
            assembled.extend_from_slice(&chunk);
        }
        assert_eq!(assembled, expected);
    }

    #[test]
    fn four_megabyte_archived_block_detail_returns_page_instead_of_413() {
        let (state, _guard) = test_state(Network::Regnet);
        let genesis = genesis::genesis_block(Network::Regnet);
        let signer = WitnessSignerGroup {
            signature: vec![0; atho_core::constants::FALCON_512_SIGNATURE_BYTES],
            pubkey: vec![0; atho_core::constants::FALCON_512_PUBLIC_KEY_BYTES],
            input_refs: vec![],
        };
        let witness = TxWitness {
            signature: signer.signature.clone(),
            pubkey: signer.pubkey.clone(),
            input_refs: vec![],
            additional_signers: vec![signer; 140],
        }
        .canonical_bytes();
        let transactions = (0..19u32)
            .map(|index| Transaction {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value_atoms: index as u64 + 1,
                    locking_script: atho_core::address::falcon_locking_script(&[index as u8; 32])
                        .to_vec(),
                }],
                lock_time: index,
                witness: witness.clone(),
            })
            .collect::<Vec<_>>();
        let mut header = genesis.header.clone();
        header.height = 1;
        header.previous_block_hash = genesis.header.block_hash();
        header.timestamp += 1;
        header.nonce += 1;
        header.merkle_root = atho_core::block::merkle_root(&transactions);
        header.witness_root = atho_core::block::witness_root(&transactions);
        let block = atho_core::block::Block::new(header, transactions);
        let expected = block.canonical_bytes();
        assert!(expected.len() > 4_000_000);
        let database = atho_storage::db::Database::open(Network::Regnet).expect("archive db");
        database.append_block(0, &genesis).expect("archive genesis");
        database.append_block(1, &block).expect("archive block");

        let detail = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1",
                &BTreeMap::new(),
                "127.0.0.1",
                false,
                None,
            )
            .expect("large detail should be paged");
        assert_eq!(detail.status, 200);
        assert_eq!(detail.body["data"]["detail_mode"], "paged");
        assert_eq!(detail.body["data"]["transaction_count"], 19);
        assert_eq!(detail.body["data"]["transactions_page"]["total"], 19);
        assert!(serde_json::to_vec(&detail.body).unwrap().len() < 50_000);

        let page = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1/transactions",
                &BTreeMap::from([
                    (String::from("offset"), String::from("17")),
                    (String::from("limit"), String::from("2")),
                ]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("last transaction page");
        assert_eq!(
            page.body["data"]["transactions"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            page.body["data"]["transactions"][1]["txid"],
            hex::encode(block.transactions[18].txid())
        );

        let offset = 4_000_000;
        let raw = state
            .dispatch(
                &Method::Get,
                "/api/v1/block/height/1/raw",
                &BTreeMap::from([(String::from("offset"), offset.to_string())]),
                "127.0.0.1",
                false,
                None,
            )
            .expect("tail raw chunk");
        let chunk = hex::decode(raw.body["data"]["data_hex"].as_str().unwrap()).unwrap();
        assert_eq!(chunk, expected[offset..offset + chunk.len()]);
        assert!(chunk.len() <= 64 * 1024);
    }

    fn read_http_response(client: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = client.read(&mut chunk).expect("response bytes");
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..read]);
            let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]);
            let content_length = headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            if content_length.is_some_and(|length| bytes.len() >= header_end + 4 + length) {
                break;
            }
        }
        String::from_utf8(bytes).expect("UTF-8 HTTP response")
    }

    fn mine_with_timestamp_offset(
        node: &mut Node,
        miner: &Miner,
        offset: u64,
    ) -> atho_core::block::Block {
        let mut candidate = node.build_candidate_block().expect("candidate block");
        let minimum = atho_core::consensus::pow::minimum_next_block_timestamp(node.blocks())
            .expect("candidate history has a timestamp floor");
        let maximum = atho_core::consensus::pow::maximum_next_block_timestamp(node.blocks())
            .expect("candidate history has a timestamp ceiling");
        candidate.header.timestamp =
            minimum.saturating_add(offset.min(maximum.saturating_sub(minimum)));
        candidate.header.difficulty_target_or_bits =
            node.difficulty_target_for_next_block_at(candidate.header.timestamp);
        let block = miner.solve_block(candidate);
        node.connect_block(&block).expect("connect mined block");
        block
    }

    #[test]
    fn status_and_tip_routes_render_success() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let status = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/status",
            &BTreeMap::new(),
        )
        .expect("status");
        assert_eq!(status["height"], 0);
        assert_eq!(status["api_online"], true);
        assert_eq!(status["api_version"], "v1");
        assert_eq!(status["network_id"], "atho-regnet");
        assert!(status["blockchain_size_bytes"].is_u64());
        assert_eq!(status["index"]["ready"], true);
        assert_eq!(status["index"]["source"], "rebuilt");
        assert_eq!(status["pruning"]["healthy"], true);
        assert_eq!(status["pruning"]["prune_depth_blocks"], 500_000);
        let tip = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/tip",
            &BTreeMap::new(),
        )
        .expect("tip");
        assert_eq!(tip["height"], 0);
    }

    #[test]
    fn address_check_route_reports_uri_matches_without_blocking_mismatches() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let address = encode_base56_address(Network::Regnet, &[0x2au8; 32]);
        let expected = address_typo_check(&address).expect("address typo check");
        let expected_machine = address_typo_check_machine(&expected).expect("compact check");

        let raw = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/address-check",
            &BTreeMap::from([(String::from("input"), address.clone())]),
        )
        .expect("raw address check");
        assert_eq!(raw["address"], address);
        assert_eq!(raw["typo_check"], expected);
        assert_eq!(raw["check_status"], "absent");
        assert_eq!(raw["navigation_allowed"], true);

        let slh_address = encode_slh_address(Network::Regnet, &[0x6b; 32]);
        let slh_expected = address_typo_check(&slh_address).expect("Hash typo check");
        let slh = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/address-check",
            &BTreeMap::from([(String::from("input"), slh_address.clone())]),
        )
        .expect("Hash address check");
        assert_eq!(slh["address"], slh_address);
        assert_eq!(slh["typo_check"], slh_expected);
        // Both profiles use the same XX-0000-0000-0000 presentation.
        assert_eq!(slh_expected.len(), 17);

        let matching_uri = format!("atho:{address}?chk={expected_machine}");
        let matching = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/address-check",
            &BTreeMap::from([(String::from("input"), matching_uri.clone())]),
        )
        .expect("matching payment URI");
        assert_eq!(matching["check_status"], "match");
        assert_eq!(matching["mismatch"], false);

        let uri_with_amount = format!("{matching_uri}&amount=1.25");
        let encoded_uri: String =
            url::form_urlencoded::byte_serialize(uri_with_amount.as_bytes()).collect();
        let (encoded_path, encoded_query) =
            split_url(&format!("/api/v1/address-check?input={encoded_uri}"));
        validate_query(&encoded_query).expect("encoded payment URI query");
        let encoded = route_request(
            &config,
            &service,
            Network::Regnet,
            &encoded_path,
            &encoded_query,
        )
        .expect("percent-encoded payment URI");
        assert_eq!(encoded["check_status"], "match");
        assert_eq!(encoded["address"], address);

        let mismatching_machine = if expected_machine == "AA000000000000" {
            "AB000000000000"
        } else {
            "AA000000000000"
        };
        let mismatching_uri = format!("atho:{address}?chk={mismatching_machine}");
        let mismatching = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/address-check",
            &BTreeMap::from([(String::from("input"), mismatching_uri)]),
        )
        .expect("mismatching checks are advisory");
        assert_eq!(mismatching["check_status"], "mismatch");
        assert_eq!(mismatching["mismatch"], true);
        assert_eq!(mismatching["navigation_allowed"], true);

        let invalid = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/address-check",
            &BTreeMap::from([(String::from("input"), String::from("not-an-address"))]),
        )
        .expect_err("invalid input");
        assert_eq!(invalid.status, 400);
        assert_eq!(invalid.code, "invalid_address_or_uri");
    }

    #[test]
    fn mainnet_genesis_api_preserves_full_inscription_and_proofs_without_a_data_utxo() {
        let (service, _guard) = test_service(Network::Mainnet);
        let config = NodeConfig::new(Network::Mainnet).api;
        let state = genesis::genesis_state(Network::Mainnet);
        let query = BTreeMap::new();
        let network = route_request(
            &config,
            &service,
            Network::Mainnet,
            "/api/v1/network",
            &query,
        )
        .unwrap();
        assert_eq!(
            network["genesis"]["message"],
            genesis::MAINNET_GENESIS_MESSAGE
        );
        assert_eq!(network["genesis_hash"], hex::encode(state.block_hash));
        let raw = route_request(
            &config,
            &service,
            Network::Mainnet,
            "/api/v1/block/height/0/raw",
            &query,
        )
        .unwrap();
        assert_eq!(raw["has_more"], false);
        let bytes = hex::decode(raw["data_hex"].as_str().unwrap()).unwrap();
        let block = atho_core::block::Block::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(block, state.block);
        let txid = hex::encode(state.coinbase_txid);
        let proof = route_request(
            &config,
            &service,
            Network::Mainnet,
            &format!("/api/v1/tx/{txid}/proof"),
            &query,
        )
        .unwrap();
        assert_eq!(proof["merkle_root"], txid);
        assert_eq!(proof["witness_root"], txid);
        let transaction = Transaction::from_full_bytes(
            &hex::decode(proof["raw_transaction_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            &transaction.outputs[1].locking_script[4..],
            genesis::MAINNET_GENESIS_MESSAGE.as_bytes()
        );
        let output = command_value(&service, "gettxout", vec![txid, "1".to_owned()]).unwrap();
        assert!(
            output.is_null(),
            "the inscription is not a spendable output"
        );
    }

    #[test]
    fn address_routes_validate_network_and_return_genesis_state() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let digest = [0x44; 32];
        let address = encode_base56_address(Network::Regnet, &digest);
        service.sandbox_with_node_mut(|node| {
            node.dev_seed_chainstate(
                node.height(),
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    [0x55; 48],
                    0,
                    9_999,
                    atho_core::address::falcon_locking_script(&digest).to_vec(),
                    node.height(),
                    false,
                )],
            )
            .expect("seed visible utxo");
        });
        let summary = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/address/{address}"),
            &BTreeMap::new(),
        )
        .expect("summary");
        assert_eq!(summary["address"], address);
        let err = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!(
                "/api/v1/address/{}",
                encode_base56_address(Network::Testnet, &digest)
            ),
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(err.code, "wrong_network");
    }

    #[test]
    fn invalid_txid_and_unknown_routes_fail_closed() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let bad = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/tx/not-a-hash",
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(bad.code, "invalid_input");
        let missing = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/nope",
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(missing.code, "not_found");
    }

    #[test]
    fn fees_and_network_routes_expose_read_only_policy() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;

        let fees = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/fees",
            &BTreeMap::new(),
        )
        .expect("fees");
        assert_eq!(fees["minimum_tx_fee_atoms"], MIN_TX_FEE_ATOMS);
        assert_eq!(fees["required_fee_atoms"], MIN_TX_FEE_ATOMS);
        assert_eq!(fees["zero_tip_allowed"], true);
        assert_eq!(
            fees["minimum_relay_fee_rate_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(fees["suggested_optional_tip_rate_atoms_per_vbyte"], 1u64);
        assert_eq!(fees["minimum_fee_floor_unit"], "profile_dependent");
        assert_eq!(fees["signature_profiles"][1]["signature_bytes"], 7856);
        assert_eq!(fees["signature_profiles"][1]["fee_basis"], "virtual_byte");
        assert_eq!(fees["minimum_fee_floor_atoms_per_serialized_byte"], 1u64);
        assert_eq!(fees["minimum_output_amount_atoms"], MIN_OUTPUT_AMOUNT_ATOMS);

        let network_fees = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/fees",
            &BTreeMap::new(),
        )
        .expect("network fee-policy alias");
        assert_eq!(network_fees, fees);

        let network = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network",
            &BTreeMap::new(),
        )
        .expect("network");
        assert_eq!(network["api"]["public_read_only"], true);
        assert_eq!(network["network_params"]["network"], "atho-regnet");
        assert!(
            network["network_params"]["p2p_port"]
                .as_u64()
                .unwrap_or_default()
                > 0
        );
    }

    #[test]
    fn mempool_fee_estimate_is_lightweight_and_minimum_when_empty() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let mut query = BTreeMap::new();
        query.insert(String::from("tx_vsize"), String::from("590"));

        let estimate = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/mempool/fee-estimate",
            &query,
        )
        .expect("fee estimate");

        assert_eq!(
            estimate["min_fee_rate_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(estimate["block_vbytes"], 1_000_000u64);
        assert_eq!(estimate["max_lookahead_blocks"], 50u64);
        assert_eq!(estimate["max_scanned_vbytes"], 50_000_000u64);
        assert_eq!(estimate["sample_limit"], 50u64);
        assert_eq!(estimate["sample_size"], 0u64);
        assert_eq!(estimate["mempool_tx_count"], 0u64);
        assert_eq!(estimate["mempool_vbytes_total"], 0u64);
        assert_eq!(estimate["mempool_blocks_estimated"], 0u64);
        assert_eq!(estimate["network_pressure"], "low");
        assert_eq!(estimate["scan_limited_by"], "end_of_mempool");
        assert_eq!(
            estimate["fee_rate_by_depth"]["one_block"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(
            estimate["suggestions"]["minimum"]["total_fee_atoms"],
            MIN_TX_FEE_ATOMS
        );
        assert_eq!(
            estimate["suggestions"]["fast"]["fee_rate_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(
            estimate["suggested_fee_rate_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(
            estimate["minimum_total_fee_atoms_for_vsize"],
            MIN_TX_FEE_ATOMS
        );
        assert_eq!(
            estimate["suggested_total_fee_atoms_for_vsize"],
            MIN_TX_FEE_ATOMS
        );
        assert!(estimate.get("transactions").is_none());
        assert!(estimate.get("transaction").is_none());
    }

    #[test]
    fn mempool_fee_estimate_rejects_malformed_vsize() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let mut query = BTreeMap::new();
        query.insert(String::from("tx_vsize"), String::from("not-a-number"));

        let err = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/mempool/fee-estimate",
            &query,
        )
        .unwrap_err();

        assert_eq!(err.status, 400);
        assert_eq!(err.code, "invalid_input");
    }

    #[test]
    fn mempool_fee_estimate_uses_block_space_depths_without_payloads() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        service.sandbox_with_node_mut(|node| {
            let mut index = 0u32;
            let mut cumulative_vbytes = 0u64;
            let mut push_until = |target_vbytes: u64, rate: u64, node: &mut crate::node::Node| {
                while cumulative_vbytes < target_vbytes {
                    let script_len = 240_000usize;
                    let tx = Transaction {
                        version: 1,
                        inputs: vec![],
                        outputs: vec![TxOutput {
                            value_atoms: 1,
                            locking_script: vec![(index % 251) as u8; script_len],
                        }],
                        lock_time: index,
                        witness: vec![],
                    };
                    index = index.saturating_add(1);
                    let vsize = tx.vsize_bytes().max(1) as u64;
                    let fee = vsize.saturating_mul(rate);
                    cumulative_vbytes = cumulative_vbytes.saturating_add(vsize);
                    node.mempool.insert_unchecked(MempoolEntry::new(tx, fee));
                }
            };
            push_until(2_000_000 / 4, 20, node);
            push_until(2_000_000, 10, node);
            push_until(2_000_000 * 3, 4, node);
            for _ in 0..3 {
                let tx = Transaction {
                    version: 1,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value_atoms: 1,
                        locking_script: vec![(index % 251) as u8; 240_000],
                    }],
                    lock_time: index,
                    witness: vec![],
                };
                index = index.saturating_add(1);
                let vsize = tx.vsize_bytes().max(1) as u64;
                cumulative_vbytes = cumulative_vbytes.saturating_add(vsize);
                let fee = vsize.saturating_mul(2);
                node.mempool.insert_unchecked(MempoolEntry::new(tx, fee));
            }
        });

        let estimate = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/mempool/fee-estimate",
            &BTreeMap::new(),
        )
        .expect("fee estimate");

        assert!(estimate["mempool_tx_count"].as_u64().unwrap_or_default() > 0);
        assert!(
            estimate["mempool_vbytes_total"]
                .as_u64()
                .unwrap_or_default()
                >= 6_000_000
        );
        assert_eq!(estimate["network_pressure"], "busy");
        assert_eq!(estimate["scan_limited_by"], "end_of_mempool");
        assert_eq!(estimate["fee_rate_by_depth"]["quarter_block"], 20u64);
        assert_eq!(estimate["fee_rate_by_depth"]["one_block"], 10u64);
        assert_eq!(estimate["fee_rate_by_depth"]["three_blocks"], 4u64);
        assert_eq!(estimate["fee_rate_by_depth"]["six_blocks"], 4u64);
        assert_eq!(
            estimate["suggestions"]["fast"]["fee_rate_atoms_per_vbyte"],
            20u64
        );
        assert_eq!(
            estimate["suggestions"]["priority"]["fee_rate_atoms_per_vbyte"],
            10u64
        );
        assert_eq!(
            estimate["suggestions"]["normal"]["fee_rate_atoms_per_vbyte"],
            4u64
        );
        assert_eq!(
            estimate["suggestions"]["normal"]["total_fee_atoms"],
            estimate["tx_vsize_used_for_estimate"]
                .as_u64()
                .unwrap_or_default()
                * 4
        );
        assert_eq!(estimate["suggested_fee_rate_atoms_per_vbyte"], 4u64);
        assert!(estimate.get("transactions").is_none());
        assert!(estimate.get("transaction").is_none());
    }

    #[test]
    fn mempool_and_network_stats_routes_expose_cached_views() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            witness: vec![],
        };
        let txid = hex::encode(tx.txid());
        service.sandbox_with_node_mut(|node| {
            node.mempool.insert_unchecked(MempoolEntry::new(tx, 1_500));
        });

        let summary = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/mempool/summary",
            &BTreeMap::new(),
        )
        .expect("mempool summary");
        assert_eq!(summary["pending_transactions"], 1);
        assert_eq!(summary["status"], "Normal");
        assert_eq!(summary["replacement_policy"], "disabled_first_seen");
        assert_eq!(summary["zero_confirmation_safe"], false);
        assert_eq!(summary["recent_transactions"][0]["txid"], txid);

        let tx_view = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/mempool/tx/{txid}"),
            &BTreeMap::new(),
        )
        .expect("mempool tx");
        assert_eq!(tx_view["source"], "mempool");
        assert_eq!(tx_view["fee_atoms"], 1_500);
        assert_eq!(tx_view["fee_atho"], format_atoms_decimal(1_500));
        assert_eq!(tx_view["transaction"]["txid"], txid);

        let stats = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/stats",
            &BTreeMap::new(),
        )
        .expect("network stats");
        assert_eq!(stats["label"], "atho-regnet");
        assert_eq!(stats["network_id"], "atho-regnet");
        assert_eq!(stats["api_version"], "v1");
        assert_eq!(stats["mempool_transactions"], 1);
        assert_eq!(stats["status"], "Healthy");
        assert_eq!(stats["index_ready"], true);
        assert_eq!(stats["index_source"], "rebuilt");
        assert!(stats["circulating_supply"]
            .as_str()
            .unwrap_or_default()
            .ends_with("ATHO"));
    }

    #[test]
    fn chain_changes_and_prevout_spender_routes_expose_reorg_safe_contract() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let previous_txid = [0x72; 48];
        let (tip_hash, spending_txid) = service.sandbox_with_node_mut(|node| {
            let block = node
                .mine_and_connect_candidate_block(&Miner::new(1))
                .expect("mine change-feed block");
            let transaction = Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous_txid,
                    output_index: 3,
                    unlocking_script: atho_core::address::falcon_locking_script(&[0x11; 32])
                        .to_vec(),
                }],
                outputs: vec![TxOutput {
                    value_atoms: 1_000,
                    locking_script: atho_core::address::falcon_locking_script(&[0x22; 32]).to_vec(),
                }],
                lock_time: 0,
                witness: vec![],
            };
            let spending_txid = transaction.txid();
            node.mempool
                .insert_unchecked(MempoolEntry::new(transaction, 600));
            (hex::encode(block.header.block_hash()), spending_txid)
        });

        let changes = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/network/changes",
            &BTreeMap::from([
                (String::from("after_sequence"), String::from("0")),
                (String::from("limit"), String::from("10")),
            ]),
        )
        .expect("chain changes");
        assert_eq!(changes["gap_detected"], false);
        assert_eq!(changes["rescan_required"], false);
        assert_eq!(changes["canonical_tip"]["hash"], tip_hash);
        assert_eq!(changes["events"][0]["kind"], "block_connected");

        let spender = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!("/api/v1/tx/{}/spending/3", hex::encode(previous_txid)),
            &BTreeMap::new(),
        )
        .expect("prevout spender");
        assert_eq!(spender["status"], "spent_in_mempool");
        assert_eq!(spender["spending_txid"], hex::encode(spending_txid));
        assert_eq!(spender["replacement_policy"], "disabled_first_seen");
        assert_eq!(spender["zero_confirmation_safe"], false);

        // FABLE-080: a made-up txid is answered without reading the chain.
        let unknown = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!("/api/v1/tx/{}/spending/0", hex::encode([0xAB; 48])),
            &BTreeMap::new(),
        )
        .expect("unknown prevout");
        assert_eq!(unknown["status"], "unknown_prevout");
        assert_eq!(unknown["confirmed_lookup_complete"], false);
        assert_eq!(unknown["confirmed_spending_txid"], Value::Null);

        let conflicts = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/mempool/conflicts/query",
            &BTreeMap::new(),
            &json!({"outpoints": [{
                "txid": hex::encode(previous_txid),
                "output_index": 3
            }]})
            .to_string(),
        )
        .expect("mempool conflict batch");
        assert_eq!(conflicts["results"][0]["conflicted"], true);
        assert_eq!(
            conflicts["results"][0]["mempool_spending_txid"],
            hex::encode(spending_txid)
        );
    }

    #[test]
    fn confirmed_transaction_and_block_routes_expose_fee_fields() {
        let (mut service, _guard) = test_service(Network::Testnet);
        let config = NodeConfig::new(Network::Testnet).api;
        let miner = Miner::new(4);
        let (txid_hex, block_hash_hex, fee_atoms) = service.sandbox_with_node_mut(|node| {
            let (seed_txid, _seed_value, seed_script) = seed_utxo(Network::Testnet);
            let seed_value = 25_000u64;
            node.dev_use_in_memory_chainstate();
            node.dev_seed_chainstate(
                0,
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

            let tx1 = signed_spend_transaction(
                Network::Testnet,
                seed_txid,
                seed_value,
                seed_script.clone(),
            )
            .expect("signed first spend");
            let tx1id = tx1.txid();
            let tx1_output_value = tx1.outputs[0].value_atoms;
            let tx1_fee_atoms = minimum_required_fee_atoms(Network::Testnet, &tx1);
            node.admit_transaction(MempoolEntry::new(tx1, tx1_fee_atoms))
                .expect("admit first tx");
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine first block");
            for _ in 0..5 {
                node.mine_and_connect_candidate_block(&miner)
                    .expect("mine confirmation block");
            }

            let tx2 = signed_spend_transaction_with_signer_seed(
                Network::Testnet,
                tx1id,
                tx1_output_value,
                seed_script.clone(),
                seed_txid,
            )
            .expect("signed second spend");
            let fee_atoms = minimum_required_fee_atoms(Network::Testnet, &tx2);
            let txid = tx2.txid();
            node.admit_transaction(MempoolEntry::new(tx2, fee_atoms))
                .expect("admit second tx");
            let block = node
                .mine_and_connect_candidate_block(&miner)
                .expect("mine second block");
            (
                hex::encode(txid),
                hex::encode(block.header.block_hash()),
                fee_atoms,
            )
        });

        let tx_view = route_request(
            &config,
            &mut service,
            Network::Testnet,
            &format!("/api/v1/tx/{txid_hex}"),
            &BTreeMap::new(),
        )
        .expect("confirmed tx");
        assert_eq!(tx_view["source"], "chain");
        assert_eq!(tx_view["fee_atoms"], fee_atoms);
        assert_eq!(tx_view["fee_atho"], format_atoms_decimal(fee_atoms));

        let block_view = route_request(
            &config,
            &mut service,
            Network::Testnet,
            &format!("/api/v1/block/hash/{block_hash_hex}"),
            &BTreeMap::new(),
        )
        .expect("block");
        assert_eq!(block_view["fees_total_atoms"], fee_atoms);
        assert_eq!(
            block_view["fees_total_atho"],
            format_atoms_decimal(fee_atoms)
        );
        assert_eq!(block_view["transactions"][1]["fee_atoms"], fee_atoms);
        assert_eq!(
            block_view["transactions"][1]["fee_atho"],
            format_atoms_decimal(fee_atoms)
        );
    }

    #[test]
    fn block_lookup_and_confirmed_transaction_routes_follow_tip() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let miner = Miner::new(1);
        let expected_tip_hash = service.sandbox_with_node_mut(|node| {
            node.mine_and_connect_candidate_block(&miner)
                .expect("mine block 1");
            let block = node
                .mine_and_connect_candidate_block(&miner)
                .expect("mine block 2");
            hex::encode(block.header.block_hash())
        });
        let expected_tip_height = service.node_ref().height();

        let latest = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/blocks/latest",
            &BTreeMap::from([(String::from("limit"), String::from("1"))]),
        )
        .expect("latest blocks");
        assert_eq!(latest["count"], 1);
        assert_eq!(latest["blocks"][0]["height"], expected_tip_height);
        assert_eq!(latest["blocks"][0]["hash"], expected_tip_hash);

        let by_height = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/block/height/{expected_tip_height}"),
            &BTreeMap::new(),
        )
        .expect("block by height");
        assert_eq!(by_height["hash"], expected_tip_hash);

        let by_hash = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/block/hash/{expected_tip_hash}"),
            &BTreeMap::new(),
        )
        .expect("block by hash");
        assert_eq!(by_hash["header"]["height"], expected_tip_height);
        assert_eq!(by_hash["hash"], expected_tip_hash);

        let genesis_state = genesis::genesis_state(Network::Regnet);
        let genesis_block = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/block/height/0",
            &BTreeMap::new(),
        )
        .expect("genesis block");
        assert_eq!(genesis_block["hash"], hex::encode(genesis_state.block_hash));

        let confirmed_tx = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/tx/{}", hex::encode(genesis_state.coinbase_txid)),
            &BTreeMap::new(),
        )
        .expect("confirmed tx");
        assert_eq!(confirmed_tx["source"], "chain");
        assert_eq!(confirmed_tx["height"], 0);
        assert_eq!(
            confirmed_tx["transaction"]["txid"],
            hex::encode(genesis_state.coinbase_txid)
        );

        let chain_tip = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/chain/tip",
            &BTreeMap::new(),
        )
        .expect("light-client tip");
        assert_eq!(chain_tip["height"], expected_tip_height);
        assert_eq!(chain_tip["hash"], expected_tip_hash);
        assert!(chain_tip["raw_header_hex"].as_str().is_some());

        let headers = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/headers",
            &BTreeMap::from([
                (String::from("from"), String::from("0")),
                (String::from("count"), String::from("2")),
            ]),
        )
        .expect("header batch");
        assert_eq!(headers["returned_count"], 2);
        assert_eq!(headers["headers"][0]["height"], 0);
        assert_eq!(headers["headers"][1]["height"], 1);

        let genesis_txid = hex::encode(genesis_state.coinbase_txid);
        let proof = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!("/api/v1/tx/{genesis_txid}/proof"),
            &BTreeMap::new(),
        )
        .expect("genesis inclusion proof");
        assert_eq!(proof["txid"], genesis_txid);
        assert_eq!(proof["node_archive_consistency_check"], "passed_untrusted");
        assert_eq!(proof["transaction_index"], 0);
        assert_eq!(
            proof["witness_root"],
            hex::encode(genesis_state.block.header.witness_root)
        );

        let tx_status = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!("/api/v1/tx/{genesis_txid}/status"),
            &BTreeMap::new(),
        )
        .expect("confirmed transaction status");
        assert_eq!(tx_status["status"], "confirmed");
        assert_eq!(tx_status["canonical"], true);

        let batch = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/tx/proofs/batch",
            &BTreeMap::new(),
            &json!({"txids": [genesis_txid]}).to_string(),
        )
        .expect("batch inclusion proof");
        assert_eq!(batch["requested_count"], 1);
        assert!(batch["results"][0]["proof"].is_object());
        assert!(batch["results"][0]["proof"]
            .get("raw_transaction_hex")
            .is_none());
        let raw_batch = transaction_merkle_proof_batch_value(
            &service,
            &json!({"txids": [genesis_txid], "include_transaction": true}).to_string(),
        )
        .expect("bounded raw proof batch");
        assert_eq!(
            raw_batch["results"][0]["proof"]["raw_transaction_hex"],
            proof["raw_transaction_hex"]
        );
        let invalid = transaction_merkle_proof_batch_value(
            &service,
            &json!({"txids": [genesis_txid], "include_transaction": "true"}).to_string(),
        )
        .unwrap_err();
        assert_eq!(invalid.code, "invalid_input");
        let oversized = transaction_merkle_proof_batch_value(
            &service,
            &json!({"txids": vec![genesis_txid.clone(); 65], "include_transaction": true})
                .to_string(),
        )
        .unwrap_err();
        assert_eq!(oversized.code, "batch_limit_exceeded");

        let outpoint = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!(
                "/api/v1/outpoint/{}/0",
                hex::encode(genesis_state.coinbase_txid)
            ),
            &BTreeMap::new(),
        )
        .expect("outpoint status");
        assert_eq!(outpoint["output_index"], 0);
        assert_eq!(outpoint["status"]["status"], "unspent");

        let statuses = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/tx/status/batch",
            &BTreeMap::new(),
            &json!({"txids": [genesis_txid]}).to_string(),
        )
        .expect("batch transaction status");
        assert_eq!(
            statuses["results"][0]["transaction_status"]["status"],
            "confirmed"
        );

        let address_batch = (0..MAX_WALLET_QUERY_ADDRESSES)
            .map(|i| atho_core::address::encode_base56_address(Network::Regnet, &[i as u8; 32]))
            .collect::<Vec<_>>();
        let scanned = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/utxos/query",
            &BTreeMap::new(),
            &json!({"addresses": address_batch, "address_limit": 256}).to_string(),
        )
        .expect("bounded 256-address input query");
        assert_eq!(scanned["addresses"].as_array().unwrap().len(), 256);
        let mut oversized = address_batch;
        oversized.push("invalid-address".to_owned());
        let rejected = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/utxos/query",
            &BTreeMap::new(),
            &json!({"addresses": oversized}).to_string(),
        )
        .expect_err("257 addresses must be rejected before scan work");
        assert_eq!(rejected.status, 400);

        let outpoints = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/outpoints/status/batch",
            &BTreeMap::new(),
            &json!({"outpoints": [{
                "txid": hex::encode(genesis_state.coinbase_txid),
                "output_index": 0
            }]})
            .to_string(),
        )
        .expect("batch outpoint status");
        assert_eq!(
            outpoints["results"][0]["outpoint_status"]["status"]["status"],
            "unspent"
        );

        let raw_blocks = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/blocks/raw/batch",
            &BTreeMap::new(),
            &json!({
                "expected_tip_hash": expected_tip_hash,
                "blocks": [{
                    "hash": hex::encode(genesis_state.block.header.block_hash()),
                    "offset": 0,
                    "limit": 64
                }]
            })
            .to_string(),
        )
        .expect("matched raw block batch");
        assert_eq!(raw_blocks["requested_count"], 1);
        assert!(
            raw_blocks["results"][0]["chunk"]["returned_bytes"]
                .as_u64()
                .unwrap_or_default()
                > 0
        );
    }

    #[test]
    fn wallet_scan_queries_are_bounded_tip_consistent_and_return_unused_addresses() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let address = encode_base56_address(Network::Regnet, &[0x91; 32]);
        let body = json!({
            "addresses": [address.clone()],
            "min_confirmations": 1,
            "address_limit": 1,
            "result_cursor": 0,
        })
        .to_string();
        let response = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/sync",
            &BTreeMap::new(),
            &body,
        )
        .expect("wallet sync snapshot");
        assert_eq!(response["schema"], "atho.wallet-sync.v1");
        assert_eq!(response["source"], "wallet_scan_snapshot");
        assert_eq!(response["addresses"][0]["used_on_chain"], false);
        assert_eq!(response["utxos"], json!([]));
        assert_eq!(response["snapshot"]["height"], 0);
        assert_eq!(response["activity_complete"], true);

        let slh_address = encode_slh_address(Network::Regnet, &[0x92; 32]);
        let slh_body = json!({
            "addresses": [slh_address.clone()],
            "min_confirmations": 1,
        })
        .to_string();
        let slh_response = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/sync",
            &BTreeMap::new(),
            &slh_body,
        )
        .expect("Hash wallet sync snapshot");
        assert_eq!(slh_response["addresses"][0]["address"], slh_address);
        assert_eq!(
            slh_response["addresses"][0]["typo_check"]
                .as_str()
                .map(str::len),
            Some(17)
        );
        assert_eq!(slh_response["addresses"][0]["used_on_chain"], false);

        let balance = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/balance/query",
            &BTreeMap::new(),
            &body,
        )
        .expect("wallet balance snapshot");
        assert_eq!(balance["balance"]["unspent_atoms"], "0");
        assert_eq!(balance["counts"]["owned_unspent_outputs"], 0);

        let stale = json!({
            "addresses": [address.clone()],
            "expected_tip_hash": hex::encode([0x55; 48]),
        })
        .to_string();
        let error = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/sync",
            &BTreeMap::new(),
            &stale,
        )
        .expect_err("a mismatched snapshot token must force a retry");
        assert_eq!(error.status, 409);
        assert_eq!(error.code, "stale_wallet_snapshot");

        let duplicate = json!({"addresses": [address, address]}).to_string();
        let error = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/wallet/history/query",
            &BTreeMap::new(),
            &duplicate,
        )
        .expect_err("duplicates must be rejected");
        assert_eq!(error.code, "duplicate_input");
    }

    #[test]
    fn malformed_inputs_and_hidden_routes_fail_closed() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        for (path, expected_code) in [
            ("/api/v1/tx/not-a-hash", "invalid_input"),
            ("/api/v1/tx/", "not_found"),
            ("/api/v1/block/height/-1", "invalid_input"),
            (
                "/api/v1/block/height/999999999999999999999999999999",
                "invalid_input",
            ),
            ("/api/v1/block/hash/deadbeef", "invalid_input"),
            ("/api/v1/address/%00", "invalid_input"),
            ("/api/v1/address/\u{2603}", "invalid_input"),
            ("/api/v1/seed", "not_found"),
            ("/api/v1/private-keys", "not_found"),
            ("/api/v1/../wallet/seed", "not_found"),
        ] {
            let err = route_request(
                &config,
                &mut service,
                Network::Regnet,
                path,
                &BTreeMap::new(),
            )
            .unwrap_err();
            assert_eq!(err.code, expected_code, "path={path}");
        }

        let too_long_address = format!("/api/v1/address/{}", "A".repeat(129));
        let err = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &too_long_address,
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_input");
    }

    #[test]
    fn hidden_write_and_wallet_routes_are_not_publicly_reachable() {
        let (state, _guard) = test_state(Network::Regnet);
        for path in [
            "/api/v1/miner/start",
            "/api/v1/miner/stop",
            "/api/v1/node/shutdown",
            "/api/v1/reindex",
            "/api/v1/config",
            "/api/v1/database/write",
            "/api/v1/admin/ping",
            "/api/v1/wallet/list",
        ] {
            let err = state
                .dispatch(
                    &Method::Post,
                    path,
                    &BTreeMap::new(),
                    "127.0.0.1",
                    true,
                    Some(String::from("https://atho.io")),
                )
                .unwrap_err();
            assert_eq!(err.status, 405, "path={path}");
            assert_eq!(err.code, "method_not_allowed", "path={path}");
        }

        for path in [
            "/api/v1/private-keys",
            "/api/v1/seed",
            "/api/v1/mnemonic",
            "/api/v1/admin/status",
            "/api/v1/wallet/list",
        ] {
            let err = state
                .dispatch(
                    &Method::Get,
                    path,
                    &BTreeMap::new(),
                    "127.0.0.1",
                    true,
                    Some(String::from("https://atho.io")),
                )
                .unwrap_err();
            assert_eq!(err.status, 404, "path={path}");
            assert_eq!(err.code, "not_found", "path={path}");
        }
    }

    #[test]
    fn transaction_broadcast_route_is_disabled_by_default() {
        let (state, _guard) = test_state(Network::Regnet);
        let err = state
            .dispatch_with_body(
                &Method::Post,
                "/api/v1/tx/broadcast",
                &BTreeMap::new(),
                Some(r#"{"raw_tx_hex":"00"}"#),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
                false,
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "wallet_api_disabled");
    }

    #[test]
    fn transaction_test_accept_runs_full_admission_without_mutating_mempool() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let (seed_txid, seed_value, seed_script) = seed_utxo(Network::Regnet);
        service.sandbox_with_node_mut(|node| {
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
            .expect("seed spendable utxo");
        });
        let transaction =
            signed_spend_transaction(Network::Regnet, seed_txid, seed_value, seed_script)
                .expect("signed transaction");
        let body = json!({"raw_tx_hex": hex::encode(transaction.full_bytes())}).to_string();

        let accepted = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/tx/test-accept",
            &BTreeMap::new(),
            &body,
        )
        .expect("preflight accepted transaction");
        assert_eq!(accepted["allowed"], true);
        assert_eq!(service.node_ref().mempool_len(), 0);

        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        service.sandbox_with_node_mut(|node| {
            node.admit_transaction(MempoolEntry::new(transaction, fee_atoms))
                .expect("admit transaction after non-mutating preflight");
        });
        let conflict = route_read_post_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/tx/test-accept",
            &BTreeMap::new(),
            &body,
        )
        .expect("preflight conflict response");
        assert_eq!(conflict["allowed"], false);
        assert!(conflict["reject_code"].as_str().is_some());
        assert_eq!(service.node_ref().mempool_len(), 1);
    }

    #[test]
    fn transaction_broadcast_route_accepts_signed_raw_transaction_when_enabled() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let mut config = NodeConfig::new(Network::Regnet).api;
        config.wallet_enabled = true;

        let (seed_txid, seed_value, seed_script) = seed_utxo(Network::Regnet);
        service.sandbox_with_node_mut(|node| {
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
            .expect("seed spendable utxo");
        });
        let transaction =
            signed_spend_transaction(Network::Regnet, seed_txid, seed_value, seed_script)
                .expect("signed transaction");
        let txid = transaction.txid();
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);
        let body = json!({
            "raw_tx_hex": hex::encode(transaction.full_bytes()),
        })
        .to_string();
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config,
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let reply = state
            .dispatch_with_body(
                &Method::Post,
                "/api/v1/tx/broadcast",
                &BTreeMap::new(),
                Some(&body),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
                false,
            )
            .expect("broadcast response");

        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["success"], true);
        assert_eq!(reply.body["data"]["accepted"], true);
        assert_eq!(reply.body["data"]["txid"], hex::encode(txid));
        assert_eq!(reply.body["data"]["fee_atoms"], fee_atoms);
        let guard = state.shared.read().expect("state");
        assert!(guard.node_ref().mempool_contains(&txid));
    }

    #[test]
    fn transaction_broadcast_body_accepts_json_or_plain_hex() {
        assert_eq!(
            parse_raw_transaction_request_body(r#"{"raw_tx_hex":"0abc"}"#).unwrap(),
            "0abc"
        );
        assert_eq!(
            parse_raw_transaction_request_body("0abc\n").unwrap(),
            "0abc"
        );
        assert_eq!(
            parse_raw_transaction_request_body(r#"{"fee_atoms":500}"#)
                .unwrap_err()
                .code,
            "invalid_input"
        );
    }

    #[test]
    fn mining_api_routes_are_disabled_by_default() {
        let (state, _guard) = test_state(Network::Regnet);

        let err = state
            .dispatch(
                &Method::Get,
                "/api/v1/mining/info",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "mining_api_disabled");

        let err = state
            .dispatch_with_body(
                &Method::Post,
                "/api/v1/mining/submitblock",
                &BTreeMap::new(),
                Some(r#"{"raw_block_hex":"00"}"#),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
                false,
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "mining_api_disabled");
    }

    #[test]
    fn mining_read_and_metrics_routes_expose_operator_snapshot_when_enabled() {
        let (service, _guard) = test_service(Network::Regnet);
        let mut config = NodeConfig::new(Network::Regnet).api;
        config.mining_enabled = true;
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config,
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let info = state
            .dispatch(
                &Method::Get,
                "/api/v1/mining/info",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .expect("mining info");
        assert_eq!(info.status, 200);
        assert_eq!(info.body["data"]["network"], "atho-regnet");
        assert!(info.body["data"]["safe_to_mine"].is_boolean());

        let template = state
            .dispatch(
                &Method::Get,
                "/api/v1/mining/template",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .expect("mining template");
        assert_eq!(template.status, 200);
        assert!(
            template.body["data"]["block"]["transaction_count"]
                .as_u64()
                .unwrap_or_default()
                >= 1
        );

        let metrics = state
            .dispatch(
                &Method::Get,
                "/api/v1/metrics",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .expect("metrics");
        assert_eq!(metrics.status, 200);
        assert_eq!(metrics.body["data"]["node"]["network"], "atho-regnet");
        assert!(metrics.body["data"]["mempool"]["transaction_count"].is_u64());
    }

    #[test]
    fn mining_submitblock_route_accepts_solved_block_when_enabled() {
        let (service, _guard) = test_service(Network::Regnet);
        let mut config = NodeConfig::new(Network::Regnet).api;
        config.mining_enabled = true;
        let block = crate::miner::Miner::new(1).solve_block(
            service
                .node_ref()
                .build_candidate_block()
                .expect("candidate block"),
        );
        let block_hash = block.header.block_hash();
        let body = json!({
            "raw_block_hex": hex::encode(block.full_bytes()),
        })
        .to_string();
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config,
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let reply = state
            .dispatch_with_body(
                &Method::Post,
                "/api/v1/mining/submitblock",
                &BTreeMap::new(),
                Some(&body),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
                false,
            )
            .expect("submitblock response");

        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["data"]["accepted"], true);
        assert_eq!(reply.body["data"]["block_hash"], hex::encode(block_hash));
        let guard = state.shared.read().expect("state");
        assert_eq!(guard.node_ref().height(), 1);
        assert_eq!(guard.node_ref().tip_hash(), block_hash);
    }

    #[test]
    fn query_validation_and_response_cap_fail_safely() {
        let (service, _guard) = test_service(Network::Regnet);
        let mut config = NodeConfig::new(Network::Regnet).api;
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config: config.clone(),
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let err = state
            .dispatch(
                &Method::Get,
                "/api/v1/mempool",
                &BTreeMap::from([(String::from("limit"), "9".repeat(300))]),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .unwrap_err();
        assert_eq!(err.code, "invalid_input");

        let duplicate = state
            .dispatch(
                &Method::Get,
                "/api/v1/mempool",
                &parse_query_string("limit=1&limit=999&offset=0"),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .expect("duplicate params stay safe");
        assert_eq!(duplicate.status, 200);
        assert_eq!(duplicate.body["network_id"], "atho-regnet");
        assert_eq!(duplicate.body["network_name"], "regnet");
        assert_eq!(duplicate.body["api_version"], "v1");
        assert_eq!(duplicate.body["node_version"], atho_core::version::VERSION);
        assert_eq!(duplicate.body["data"]["page"]["limit"], 100);

        config.max_response_bytes = 128;
        let state = HttpApiState {
            shared: state.shared.clone(),
            config,
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };
        let err = state
            .dispatch(
                &Method::Get,
                "/api/v1/network",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .unwrap_err();
        assert_eq!(err.status, 413);
        assert_eq!(err.code, "response_too_large");
    }

    #[test]
    fn network_stats_match_emission_logic_at_genesis() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let stats = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/stats",
            &BTreeMap::new(),
        )
        .expect("network stats");
        assert_eq!(stats["height"], 0);
        assert_eq!(stats["total_blocks"], 1);
        assert_eq!(stats["total_blocks_exact"], "1");
        assert_eq!(
            stats["block_reward_atoms"],
            subsidy::block_subsidy_atoms_for_network(Network::Regnet, 1)
        );
        assert!(stats["node_uptime_seconds"].as_u64().is_some());
        assert_eq!(
            stats["network_uptime_seconds"],
            stats["node_uptime_seconds"]
        );
        assert!(stats["chain_uptime_seconds"].as_u64().is_some());
        let uptime = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/uptime",
            &BTreeMap::new(),
        )
        .expect("network uptime");
        assert_eq!(uptime["uptime_seconds"], uptime["node_uptime_seconds"]);
        assert_eq!(
            uptime["network_uptime_seconds"],
            uptime["node_uptime_seconds"]
        );
        assert!(uptime["chain_uptime_seconds"].as_u64().is_some());
        assert_eq!(
            stats["total_mined_supply_atoms"],
            subsidy::cumulative_issued_through_height_for_network(Network::Regnet, 0).to_string()
        );
        assert_eq!(stats["circulating_supply_atoms"], "0");
        assert_eq!(stats["label"], "atho-regnet");
        assert_eq!(stats["decimal_places"], 8);
        assert_eq!(stats["atoms_per_coin"], 100_000_000u64);
        assert_eq!(
            stats["emission_model"],
            "model_8_to_0_0625_seven_era_halving_with_permanent_tail"
        );
        assert_eq!(stats["initial_block_reward_atoms"], 800_000_000u64);
        assert_eq!(stats["base_block_reward_atoms"], 800_000_000u64);
        assert_eq!(stats["bootstrap_supply_atoms"], "1587500000000000");
        assert_eq!(stats["soft_cap_display"], "15.875 million ATHO");
        assert_eq!(stats["soft_cap_exact_atoms"], "1587500000000000");
        assert_eq!(stats["soft_cap_exact_atho"], "15875000.00000000");
        assert_eq!(stats["soft_cap_height"], 7_000_000u64);
        assert_eq!(stats["soft_cap_excludes_tail_issuance"], true);
        assert_eq!(stats["has_hard_supply_cap"], false);
        assert_eq!(
            stats["remaining_bootstrap_supply_atoms"],
            "1587500000000000"
        );
        assert_eq!(stats["tail_start_height"], 7_000_001u64);
        assert_eq!(stats["tail_reward_atoms"], 6_250_000u64);
        assert_eq!(stats["tail_emission_forever"], true);
        assert_eq!(stats["has_supply_cap"], false);
        assert_eq!(stats["maximum_supply_atoms"], Value::Null);
        assert_eq!(stats["final_subsidy_height"], Value::Null);
        assert_eq!(stats["halving_interval_blocks"], 1_000_000u64);
        assert_eq!(stats["initial_era_duration_blocks"], 1_000_000u64);
        assert_eq!(stats["total_eras"], 8u64);
        assert_eq!(stats["current_reward_atoms"], 800_000_000u64);
        assert_eq!(stats["current_reward_atho"], "8.00000000");
        assert_eq!(stats["current_era"], "bootstrap_era_1");
        assert_eq!(stats["current_era_start_height"], 1u64);
        assert_eq!(stats["current_era_end_height"], 1_000_000u64);
        assert_eq!(stats["blocks_remaining_in_current_era"], 1_000_000u64);
        assert_eq!(stats["blocks_until_next_era"], 1_000_001u64);
        assert_eq!(stats["next_era_reward_atoms"], 400_000_000u64);
        assert_eq!(stats["blocks_until_tail_activation"], 7_000_000u64);
        assert_eq!(stats["bootstrap_blocks"], 7_000_000u64);
        assert_eq!(stats["blocks_per_day"], 2_468u64);
        assert_eq!(stats["blocks_per_year"], 900_820u64);
        assert_eq!(stats["daily_emission_atoms"], "1974400000000");
        assert_eq!(stats["annual_base_issuance_atoms"], "720656000000000");
        assert_eq!(stats["annual_base_issuance_atho"], "7206560.00000000");
        assert_eq!(stats["annual_tail_issuance_atoms"], "5630125000000");
        assert_eq!(stats["annual_tail_issuance_atho"], "56301.25000000");
        assert_eq!(
            stats["current_annualized_issuance_atoms"],
            "720656000000000"
        );
        assert_eq!(
            stats["current_annualized_issuance_atho"],
            "7206560.00000000"
        );
        assert_eq!(
            stats["inflation_rate_basis"],
            "annualized_issuance_divided_by_circulating_supply"
        );
        assert_eq!(stats["annualized_inflation_defined"], false);
        assert_eq!(stats["annualized_inflation_rate_ratio"], Value::Null);
        assert_eq!(stats["annualized_inflation_rate_percent"], Value::Null);
        assert_eq!(stats["required_fee_atoms"], MIN_TX_FEE_ATOMS);
        assert_eq!(
            stats["min_fee_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(stats["minimum_fee_floor_atoms_per_serialized_byte"], 1u64);
        assert_eq!(stats["dust_threshold_atoms"], 100u64);
        assert_eq!(stats["active_block_limit_vbytes"], 1_000_000u64);
        assert_eq!(stats["active_block_limit_unit"], "virtual_bytes");
        assert_eq!(stats["min_block_limit_vbytes"], 1_000_000u64);
        assert_eq!(stats["max_block_limit_vbytes"], 3_000_000u64);
        assert_eq!(stats["max_block_raw_bytes"], 12_000_000u64);
        assert_eq!(stats["max_block_vbytes"], 3_000_000u64);
        assert_eq!(stats["max_block_weight"], 12_000_000u64);
        assert_eq!(stats["max_falcon_signature_checks"], 93_000u64);
        assert_eq!(stats["active_signature_work_budget"], 31_000u64);
        assert_eq!(stats["previous_epoch_usage_bps"], 0u64);
        assert_eq!(stats["current_epoch_usage_bps"], 0u64);
        assert_eq!(stats["next_epoch_direction_if_closed_now"], "shrink");
        assert_eq!(stats["tail_active"], false);
        assert_eq!(
            stats["era_schedule"]
                .as_array()
                .expect("era schedule")
                .len(),
            8
        );
        assert_eq!(
            stats["latest_block_hash"],
            hex::encode(genesis::genesis_hash(Network::Regnet))
        );
    }

    #[test]
    fn supply_route_exposes_bootstrap_tail_emission_and_network_fields() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let supply = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/supply",
            &BTreeMap::new(),
        )
        .expect("supply");
        assert_eq!(supply["network_id"], "atho-regnet");
        assert_eq!(
            supply["genesis_hash"],
            hex::encode(genesis::genesis_hash(Network::Regnet))
        );
        assert_eq!(
            supply["total_mined_supply_atoms"],
            subsidy::cumulative_issued_through_height_for_network(Network::Regnet, 0).to_string()
        );
        assert_eq!(supply["circulating_supply_atoms"], "0");
        assert_eq!(supply["burned_supply_atoms"], "0");
        assert_eq!(supply["decimal_places"], 8);
        assert_eq!(supply["atoms_per_coin"], 100_000_000u64);
        assert_eq!(supply["current_block_reward_atoms"], 800_000_000u64);
        assert_eq!(
            supply["emission_model"],
            "model_8_to_0_0625_seven_era_halving_with_permanent_tail"
        );
        assert_eq!(supply["initial_block_reward_atoms"], 800_000_000u64);
        assert_eq!(supply["base_block_reward_atoms"], 800_000_000u64);
        assert_eq!(supply["bootstrap_supply_atoms"], "1587500000000000");
        assert_eq!(supply["soft_cap_display"], "15.875 million ATHO");
        assert_eq!(supply["soft_cap_exact_atoms"], "1587500000000000");
        assert_eq!(supply["soft_cap_exact_atho"], "15875000.00000000");
        assert_eq!(supply["soft_cap_height"], 7_000_000u64);
        assert_eq!(supply["soft_cap_excludes_tail_issuance"], true);
        assert_eq!(supply["has_hard_supply_cap"], false);
        assert_eq!(
            supply["remaining_bootstrap_supply_atoms"],
            "1587500000000000"
        );
        assert_eq!(supply["tail_start_height"], 7_000_001u64);
        assert_eq!(supply["tail_reward_atoms"], 6_250_000u64);
        assert_eq!(supply["tail_emission_forever"], true);
        assert_eq!(supply["has_supply_cap"], false);
        assert_eq!(supply["maximum_supply_atoms"], Value::Null);
        assert_eq!(supply["final_subsidy_height"], Value::Null);
        assert_eq!(supply["halving_interval_blocks"], 1_000_000u64);
        assert_eq!(supply["initial_era_duration_blocks"], 1_000_000u64);
        assert_eq!(supply["total_eras"], 8u64);
        assert_eq!(supply["current_reward_atoms"], 800_000_000u64);
        assert_eq!(supply["current_reward_atho"], "8.00000000");
        assert_eq!(supply["current_era"], "bootstrap_era_1");
        assert_eq!(supply["current_era_start_height"], 1u64);
        assert_eq!(supply["current_era_end_height"], 1_000_000u64);
        assert_eq!(supply["blocks_remaining_in_current_era"], 1_000_000u64);
        assert_eq!(supply["blocks_until_next_era"], 1_000_001u64);
        assert_eq!(supply["next_era_reward_atoms"], 400_000_000u64);
        assert_eq!(supply["blocks_until_tail_activation"], 7_000_000u64);
        assert_eq!(supply["estimated_blocks_to_tail_activation"], 7_000_000u64);
        assert_eq!(supply["blocks_per_day"], 2_468u64);
        assert_eq!(supply["blocks_per_year"], 900_820u64);
        assert_eq!(supply["daily_emission_atoms"], "1974400000000");
        assert_eq!(supply["annual_base_issuance_atoms"], "720656000000000");
        assert_eq!(supply["annual_base_issuance_atho"], "7206560.00000000");
        assert_eq!(supply["annual_tail_issuance_atoms"], "5630125000000");
        assert_eq!(supply["annual_tail_issuance_atho"], "56301.25000000");
        assert_eq!(
            supply["current_annualized_issuance_atoms"],
            "720656000000000"
        );
        assert_eq!(
            supply["current_annualized_issuance_atho"],
            "7206560.00000000"
        );
        assert_eq!(
            supply["inflation_rate_basis"],
            "annualized_issuance_divided_by_circulating_supply"
        );
        assert_eq!(supply["annualized_inflation_defined"], false);
        assert_eq!(supply["annualized_inflation_rate_ratio"], Value::Null);
        assert_eq!(supply["annualized_inflation_rate_percent"], Value::Null);
        assert_eq!(supply["required_fee_atoms"], MIN_TX_FEE_ATOMS);
        assert_eq!(
            supply["min_fee_atoms_per_vbyte"],
            MIN_RELAY_FEE_RATE_ATOMS_PER_VBYTE
        );
        assert_eq!(supply["minimum_fee_floor_atoms_per_serialized_byte"], 1u64);
        assert_eq!(supply["dust_threshold_atoms"], 100u64);
        assert_eq!(supply["active_block_limit_vbytes"], 1_000_000u64);
        assert_eq!(supply["active_block_limit_unit"], "virtual_bytes");
        assert_eq!(supply["min_block_limit_vbytes"], 1_000_000u64);
        assert_eq!(supply["max_block_limit_vbytes"], 3_000_000u64);
        assert_eq!(supply["max_block_raw_bytes"], 12_000_000u64);
        assert_eq!(supply["max_block_vbytes"], 3_000_000u64);
        assert_eq!(supply["max_block_weight"], 12_000_000u64);
        assert_eq!(supply["max_falcon_signature_checks"], 93_000u64);
        assert_eq!(supply["active_signature_work_budget"], 31_000u64);
        assert_eq!(
            supply["era_schedule"]
                .as_array()
                .expect("era schedule")
                .len(),
            8
        );
        assert_eq!(supply["coinbase_maturity_blocks"], 200);
    }

    #[test]
    fn inflation_routes_expose_lightweight_rate_snapshot() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let inflation = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/inflation",
            &BTreeMap::new(),
        )
        .expect("inflation");
        assert_eq!(inflation["network_id"], "atho-regnet");
        assert_eq!(inflation["height"], 0);
        assert_eq!(inflation["current_block_reward_atoms"], 800_000_000u64);
        assert_eq!(inflation["base_block_reward_atoms"], 800_000_000u64);
        assert_eq!(inflation["halving_interval_blocks"], 1_000_000u64);
        assert_eq!(inflation["has_halvings"], true);
        assert_eq!(inflation["has_tail_emission"], true);
        assert_eq!(inflation["soft_cap_display"], "15.875 million ATHO");
        assert_eq!(inflation["soft_cap_exact_atoms"], "1587500000000000");
        assert_eq!(inflation["soft_cap_exact_atho"], "15875000.00000000");
        assert_eq!(inflation["soft_cap_height"], 7_000_000u64);
        assert_eq!(inflation["soft_cap_excludes_tail_issuance"], true);
        assert_eq!(inflation["has_hard_supply_cap"], false);
        assert_eq!(inflation["current_era"], "bootstrap_era_1");
        assert_eq!(inflation["next_era_reward_atoms"], 400_000_000u64);
        assert_eq!(inflation["tail_start_height"], 7_000_001u64);
        assert_eq!(inflation["tail_reward_atoms"], 6_250_000u64);
        assert_eq!(
            inflation["current_annualized_issuance_atoms"],
            "720656000000000"
        );
        assert_eq!(inflation["circulating_supply_atoms"], "0");
        assert_eq!(
            inflation["inflation_rate_basis"],
            "annualized_issuance_divided_by_circulating_supply"
        );
        assert_eq!(inflation["annualized_inflation_defined"], false);
        assert_eq!(inflation["annualized_inflation_rate_ratio"], Value::Null);
        assert_eq!(inflation["annualized_inflation_rate_percent"], Value::Null);

        let alias = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/inflation",
            &BTreeMap::new(),
        )
        .expect("inflation alias");
        assert_eq!(inflation, alias);
    }

    /// FABLE-064: storage keeps the transaction records of blocks a reorg
    /// disconnected. A transaction that exists only in such a block must not
    /// be reported as confirmed by the RPC or the HTTP API.
    #[test]
    fn transaction_only_in_a_reorged_out_block_is_not_reported_as_on_chain() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let miner = Miner::new(1);
        let stale_block =
            service.sandbox_with_node_mut(|node| mine_with_timestamp_offset(node, &miner, 0));
        let stale_txid = stale_block.transactions[0].txid();
        let stale_txid_hex = hex::encode(stale_txid);
        let getrawtransaction = |service: &mut NodeService| {
            service.handle_mut(RpcRequest::ExecuteCommand(CommandInvocation::new(
                "getrawtransaction",
                vec![stale_txid_hex.clone()],
            )))
        };

        // While its block is the tip, the transaction is on chain.
        let RpcResponse::Command(before) = getrawtransaction(&mut service) else {
            panic!("getrawtransaction must succeed before the reorg");
        };
        assert_eq!(before.data["source"], "chain");
        assert_eq!(before.data["height"], 1);

        // A heavier branch replaces that block. It pays a different address,
        // so its coinbases differ and the transaction exists only in the
        // disconnected block.
        let mut other_lock = stale_block.transactions[0].outputs[0]
            .locking_script
            .clone();
        *other_lock.last_mut().expect("payment lock") ^= 0x01;
        let mut fork_config = NodeConfig::new(Network::Regnet);
        fork_config.mining_reward_address =
            atho_core::address::encode_payment_lock(Network::Regnet, &other_lock)
                .expect("typed reward address");
        let mut fork = Node::new(fork_config);
        let fork_block_1 = mine_with_timestamp_offset(&mut fork, &miner, 100);
        mine_with_timestamp_offset(&mut fork, &miner, 101);
        assert_ne!(
            fork_block_1.transactions[0].txid(),
            stale_txid,
            "the two branches must not share a coinbase"
        );
        let fork_blocks = fork.canonical_blocks().expect("fork blocks");
        service.sandbox_with_node_mut(|node| {
            let selection = node.consider_branch(&fork_blocks[1..]).expect("reorg");
            assert_eq!(selection.outcome, ChainSelectionOutcome::Reorged);
        });

        // The record is still stored, pointing at the disconnected block.
        let stored = service
            .node_ref()
            .transaction_record_by_txid(stale_txid)
            .expect("stale record is retained");
        assert_eq!(stored.block_hash, stale_block.header.block_hash());
        assert!(!service.node_ref().is_canonical_block(&stored.block_hash));
        assert!(service
            .node_ref()
            .canonical_transaction_record_by_txid(stale_txid)
            .is_none());

        // RPC: no longer "chain".
        match getrawtransaction(&mut service) {
            RpcResponse::Command(after) => panic!(
                "getrawtransaction reported a reorged-out transaction: source={} height={}",
                after.data["source"], after.data["height"]
            ),
            RpcResponse::Error(_) => {}
            other => panic!("unexpected getrawtransaction response: {other:?}"),
        }

        // HTTP API: the transaction route (backed by the RPC) and the explorer
        // summary route both refuse it.
        let plain = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/tx/{stale_txid_hex}"),
            &BTreeMap::new(),
        );
        assert!(
            plain.is_err(),
            "the transaction route must not return a reorged-out transaction"
        );
        let summary = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/tx/{stale_txid_hex}/summary"),
            &BTreeMap::new(),
        );
        let err =
            summary.expect_err("explorer must not show a reorged-out transaction as confirmed");
        assert_eq!(err.status, 409);
        assert_eq!(err.code, "transaction_not_canonical");
    }

    #[test]
    fn transaction_mined_on_both_branches_stays_on_chain_after_reorg_back() {
        // A transaction T is mined in block X. A reorg replaces X with Y,
        // which also contains T. Then X's branch wins again. T is confirmed
        // the whole time, so the lookup must keep saying so.
        let (mut service, _guard) = test_service(Network::Regnet);
        let miner = Miner::new(1);
        let block_x =
            service.sandbox_with_node_mut(|node| mine_with_timestamp_offset(node, &miner, 0));
        let txid = block_x.transactions[0].txid();

        // Branch B: same reward address and height, so the same coinbase
        // txid, in a different block.
        let mut fork_b = Node::new(NodeConfig::new(Network::Regnet));
        let block_y = mine_with_timestamp_offset(&mut fork_b, &miner, 100);
        mine_with_timestamp_offset(&mut fork_b, &miner, 101);
        assert_eq!(block_y.transactions[0].txid(), txid, "T must be in both");
        assert_ne!(block_y.header.block_hash(), block_x.header.block_hash());
        let b_blocks = fork_b.canonical_blocks().expect("branch B");
        service.sandbox_with_node_mut(|node| {
            let selection = node.consider_branch(&b_blocks[1..]).expect("reorg to B");
            assert_eq!(selection.outcome, ChainSelectionOutcome::Reorged);
        });
        assert_eq!(
            service
                .node_ref()
                .canonical_transaction_record_by_txid(txid)
                .expect("T is on chain in Y")
                .block_hash,
            block_y.header.block_hash()
        );

        // Branch A again: X plus enough blocks to beat B and to push X out
        // of the in-memory window of recent blocks.
        let mut fork_a = Node::new(NodeConfig::new(Network::Regnet));
        fork_a
            .consider_branch(std::slice::from_ref(&block_x))
            .expect("branch A starts with X");
        for offset in 0..45 {
            mine_with_timestamp_offset(&mut fork_a, &miner, 200 + offset);
        }
        let a_blocks = fork_a.canonical_blocks().expect("branch A");
        assert_eq!(a_blocks[1].header.block_hash(), block_x.header.block_hash());
        service.sandbox_with_node_mut(|node| {
            let selection = node
                .consider_branch(&a_blocks[1..])
                .expect("reorg back to A");
            assert_eq!(selection.outcome, ChainSelectionOutcome::Reorged);
        });
        assert!(service
            .node_ref()
            .is_canonical_block(&block_x.header.block_hash()));

        let record = service
            .node_ref()
            .canonical_transaction_record_by_txid(txid)
            .expect("T is confirmed in X, 45 blocks deep, and must be reported on chain");
        assert_eq!(record.block_hash, block_x.header.block_hash());
    }

    #[test]
    fn reorg_refreshes_latest_block_address_index_and_stats() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let miner = Miner::new(1);
        let old_tip_hash = service.sandbox_with_node_mut(|node| {
            mine_with_timestamp_offset(node, &miner, 0);
            node.tip_hash()
        });

        let mut fork = Node::new(NodeConfig::new(Network::Regnet));
        mine_with_timestamp_offset(&mut fork, &miner, 100);
        let fork_block_2 = mine_with_timestamp_offset(&mut fork, &miner, 101);
        let fork_tip_hash = fork_block_2.header.block_hash();
        let reward_digest = fork_block_2.transactions[0].outputs[0]
            .locking_script
            .clone();
        let reward_address =
            atho_core::address::encode_payment_lock(Network::Regnet, &reward_digest)
                .expect("typed reward address");
        let fork_blocks = fork.canonical_blocks().expect("fork blocks");
        let expected_utxo_count = fork_blocks
            .iter()
            .filter(|block| {
                block.transactions[0].outputs[0].locking_script.as_slice()
                    == reward_digest.as_slice()
            })
            .count() as u64;
        let expected_balance_atoms = fork_blocks
            .iter()
            .filter_map(|block| {
                let output = &block.transactions[0].outputs[0];
                (output.locking_script.as_slice() == reward_digest.as_slice())
                    .then_some(output.value_atoms)
            })
            .sum::<u64>();

        service.sandbox_with_node_mut(|node| {
            let selection = node.consider_branch(&fork_blocks[1..]).expect("reorg");
            assert_eq!(selection.outcome, ChainSelectionOutcome::Reorged);
        });

        assert_ne!(old_tip_hash, fork_tip_hash);
        assert_eq!(service.node_ref().tip_hash(), fork_tip_hash);

        let latest = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/blocks/latest",
            &BTreeMap::from([(String::from("limit"), String::from("1"))]),
        )
        .expect("latest after reorg");
        assert_eq!(latest["blocks"][0]["hash"], hex::encode(fork_tip_hash));
        assert_eq!(latest["blocks"][0]["height"], 2);

        let stats = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/stats",
            &BTreeMap::new(),
        )
        .expect("stats after reorg");
        assert_eq!(stats["height"], 2);
        assert_eq!(stats["total_blocks"], 3);

        let address = route_request(
            &config,
            &mut service,
            Network::Regnet,
            &format!("/api/v1/address/{reward_address}"),
            &BTreeMap::new(),
        )
        .expect("reorg reward address");
        assert_eq!(address["utxo_count"], expected_utxo_count);
        assert_eq!(address["balance_atoms"], expected_balance_atoms);
    }

    #[test]
    fn dispatch_rejects_post_and_allows_configured_cors_preflight() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config: config.clone(),
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let post = state
            .dispatch(
                &Method::Post,
                "/api/v1/status",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .unwrap_err();
        assert_eq!(post.status, 405);
        assert_eq!(post.code, "method_not_allowed");

        let preflight = state
            .dispatch(
                &Method::Options,
                "/api/v1/status",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                Some(String::from("https://atho.io")),
            )
            .expect("preflight");
        assert_eq!(preflight.status, 204);
        assert_eq!(preflight.allow_origin.as_deref(), Some("https://atho.io"));
        assert_eq!(preflight.body["network_id"], "atho-regnet");
        assert_eq!(preflight.body["api_version"], "v1");

        let denied = state
            .dispatch(
                &Method::Options,
                "/api/v1/status",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                None,
            )
            .unwrap_err();
        assert_eq!(denied.status, 403);
        assert_eq!(denied.code, "origin_not_allowed");
    }

    #[test]
    fn cors_advertises_post_for_read_batches_and_enabled_write_apis() {
        let mut config = NodeConfig::new(Network::Regnet).api;
        assert_eq!(cors_allowed_methods(&config), "GET, POST, OPTIONS");

        config.wallet_enabled = true;
        assert_eq!(cors_allowed_methods(&config), "GET, POST, OPTIONS");

        config.wallet_enabled = false;
        config.mining_enabled = true;
        assert_eq!(cors_allowed_methods(&config), "GET, POST, OPTIONS");
    }

    #[test]
    fn browser_requests_from_unapproved_origins_are_rejected() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let state = HttpApiState {
            shared: Arc::new(RwLock::new(service)),
            config,
            rate_limiter: Mutex::new(RateLimiter::default()),
            heavy_inflight: AtomicUsize::new(0),
            stream_inflight: Arc::new(AtomicUsize::new(0)),
        };

        let err = state
            .dispatch(
                &Method::Get,
                "/api/v1/status",
                &BTreeMap::new(),
                "127.0.0.1",
                true,
                None,
            )
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "origin_not_allowed");
    }

    #[test]
    fn health_route_exposes_readiness_and_sync_state() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let health = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/health",
            &BTreeMap::new(),
        )
        .expect("health");
        assert_eq!(health["network_id"], "atho-regnet");
        assert_eq!(health["network_name"], "regnet");
        assert_eq!(health["api_online"], true);
        assert_eq!(health["index_ready"], true);
        assert_eq!(health["status"], "Healthy");
    }

    #[test]
    fn reorg_route_exposes_settlement_baseline() {
        let (mut service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let reorgs = route_request(
            &config,
            &mut service,
            Network::Regnet,
            "/api/v1/network/reorgs",
            &BTreeMap::from([(String::from("limit"), String::from("5"))]),
        )
        .expect("reorg status");

        assert_eq!(reorgs["reorg_count"], 0);
        assert_eq!(reorgs["history"], json!([]));
        assert_eq!(reorgs["settlement"]["automated_settlement_safe"], true);
    }

    #[test]
    fn settlement_assurance_and_evidence_routes_are_read_only_and_fail_closed() {
        let (service, _guard) = test_service(Network::Regnet);
        let config = NodeConfig::new(Network::Regnet).api;
        let genesis = atho_core::genesis::genesis_state(Network::Regnet);
        let assurance = route_request(
            &config,
            &service,
            Network::Regnet,
            &format!(
                "/api/v1/tx/{}/assurance",
                hex::encode(genesis.coinbase_txid)
            ),
            &BTreeMap::new(),
        )
        .expect("assurance route");
        assert_eq!(assurance["canonical"], true);
        assert_eq!(assurance["fast_settlement_eligible"], false);
        assert_eq!(assurance["consensus_finality"], false);

        let evidence = route_request(
            &config,
            &service,
            Network::Regnet,
            "/api/v1/network/settlement-evidence",
            &BTreeMap::new(),
        )
        .expect("settlement evidence route");
        assert!(evidence["competing_forks"].is_array());
        assert!(evidence["rejected_conflicts"].is_array());
        assert!(evidence["observer_reports"].is_array());
        assert!(evidence["partial_work_receipts"].is_array());
    }

    #[test]
    fn rate_limiter_caps_requests_per_minute() {
        let mut bucket = VecDeque::new();
        assert!(allow_rate_limit(&mut bucket, 2, 10));
        assert!(allow_rate_limit(&mut bucket, 2, 11));
        assert!(!allow_rate_limit(&mut bucket, 2, 12));
        assert!(allow_rate_limit(&mut bucket, 2, 71));
    }

    #[test]
    fn rate_limit_identity_maps_prune_stale_entries_and_stay_bounded() {
        let mut buckets = BTreeMap::new();
        buckets.insert("stale".to_string(), VecDeque::from([1]));
        prune_rate_limit_identities(&mut buckets, 61);
        assert!(buckets.is_empty());

        for index in 0..MAX_RATE_LIMIT_IDENTITIES.saturating_add(100) {
            prune_rate_limit_identities(&mut buckets, 100);
            buckets.insert(format!("client-{index}"), VecDeque::from([100]));
            assert!(buckets.len() <= MAX_RATE_LIMIT_IDENTITIES);
        }
    }

    #[test]
    fn websocket_event_route_upgrades_and_emits_cursor_bound_changes() {
        let (state, _guard) = test_state(Network::Regnet);
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = Server::from_listener(listener, None).expect("HTTP server");
        let worker = thread::spawn(move || {
            let request = server.recv().expect("request");
            state.handle_request(request);
        });

        let mut client = TcpStream::connect(address).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        client
            .write_all(
                b"GET /api/v1/events?after_sequence=0 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .expect("upgrade request");
        client.flush().expect("flush request");
        let mut response = [0_u8; 4096];
        let read = client.read(&mut response).expect("upgrade response");
        let response_text = String::from_utf8_lossy(&response[..read]);
        assert!(response_text.starts_with("HTTP/1.1 101"));
        assert!(response_text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(response_text
            .to_ascii_lowercase()
            .contains("upgrade: websocket"));
        drop(client);
        worker.join().expect("HTTP worker");
    }

    #[test]
    fn real_socket_rejects_forbidden_posts_before_accepting_the_body() {
        for (path, origin, expected_status, code) in [
            ("/api/v1/tx/broadcast", "", 403, "wallet_api_disabled"),
            ("/api/v1/mining/submitblock", "", 403, "mining_api_disabled"),
            ("/api/v1/rpc", "", 405, "method_not_allowed"),
            (
                "/api/v1/wallet/sync",
                "Origin: https://untrusted.invalid\r\n",
                403,
                "origin_not_allowed",
            ),
        ] {
            let (state, _guard) = test_state(Network::Regnet);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = Server::from_listener(listener, None).unwrap();
            let worker = thread::spawn(move || state.handle_request(server.recv().unwrap()));
            let mut client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            // Deliberately send no body. A denied request must receive its
            // final rejection, not a continue response or a body-read stall.
            write!(client, "POST {path} HTTP/1.1\r\nHost: localhost\r\n{origin}Content-Length: 2048\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
            client.flush().unwrap();
            let reply = read_http_response(&mut client);
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {expected_status}")),
                "{path}: {reply}"
            );
            assert!(reply.contains(code));
            assert!(!reply.contains("100 Continue"));
            drop(client);
            worker.join().unwrap();
        }
    }

    #[test]
    fn real_socket_rejects_declared_oversized_body_without_reading_it() {
        let (state, _guard) = test_state(Network::Regnet);
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = Server::from_listener(listener, None).expect("HTTP server");
        let worker = thread::spawn(move || {
            let request = server.recv().expect("request");
            state.handle_request(request);
        });

        let mut client = TcpStream::connect(address).expect("connect");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("read timeout");
        write!(
            client,
            "POST /api/v1/mining/submitheader HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_HEADER_SUBMIT_BODY_BYTES + 1
        )
        .expect("request headers");
        client.flush().expect("flush request");
        let response = read_http_response(&mut client);

        assert!(response.starts_with("HTTP/1.1 413"));
        assert!(response.contains("request_too_large"));
        drop(client);
        worker.join().expect("HTTP worker");
    }

    #[test]
    fn real_socket_rate_limit_is_applied_to_post_requests() {
        let (mut state, _guard) = test_state(Network::Regnet);
        state.config.rate_limit.enabled = true;
        state.config.rate_limit.requests_per_minute = 0;
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = Server::from_listener(listener, None).expect("HTTP server");
        let worker = thread::spawn(move || {
            let request = server.recv().expect("request");
            state.handle_request(request);
        });

        let mut client = TcpStream::connect(address).expect("connect");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("read timeout");
        client
            .write_all(
                b"POST /api/v1/tx/broadcast HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )
            .expect("request headers");
        client.flush().expect("flush request");
        let response = read_http_response(&mut client);

        assert!(response.starts_with("HTTP/1.1 429"));
        assert!(response.contains("rate_limited"));
        drop(client);
        worker.join().expect("HTTP worker");
    }

    #[test]
    fn http_server_stops_when_runtime_shutdown_is_requested() {
        let (service, _guard) = test_service(Network::Regnet);
        let server = Server::http("127.0.0.1:0").expect("HTTP server");
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let config = NodeConfig::new(Network::Regnet).api;
        let worker = thread::spawn(move || {
            run_http_server(
                server,
                Arc::new(RwLock::new(service)),
                config,
                server_shutdown,
            )
        });

        thread::sleep(Duration::from_millis(50));
        shutdown.store(true, Ordering::Release);

        assert!(worker.join().expect("HTTP server thread").is_ok());
    }

    #[test]
    fn heavy_endpoint_classification_targets_the_most_expensive_public_routes() {
        assert_eq!(
            classify_endpoint("/api/v1/address/Rabc"),
            EndpointClass::Heavy
        );
        assert_eq!(
            classify_endpoint("/api/v1/tx/deadbeef"),
            EndpointClass::Heavy
        );
        assert_eq!(classify_endpoint("/api/v1/mempool"), EndpointClass::Heavy);
        assert_eq!(
            classify_endpoint("/api/v1/mining/template"),
            EndpointClass::Heavy
        );
        assert_eq!(
            classify_endpoint("/api/v1/network/stats"),
            EndpointClass::Standard
        );
        assert_eq!(
            classify_endpoint("/api/v1/inflation"),
            EndpointClass::Standard
        );
        assert_eq!(classify_endpoint("/api/v1/status"), EndpointClass::Standard);
    }

    #[test]
    fn path_validation_rejects_oversized_inputs() {
        let oversized = format!("/api/v1/tx/{}", "a".repeat(600));
        let err = validate_path(&oversized).unwrap_err();
        assert_eq!(err.code, "invalid_input");
    }
    #[test]
    fn proxy_rate_identity_requires_opt_in_loopback_and_one_numeric_address() {
        let local = Some("127.0.0.1".parse().unwrap());
        let remote = Some("198.51.100.8".parse().unwrap());
        assert_eq!(
            proxy_client_ip(local, false, Some("198.51.100.9")),
            "127.0.0.1"
        );
        assert_eq!(
            proxy_client_ip(remote, true, Some("198.51.100.9")),
            "198.51.100.8"
        );
        assert_eq!(
            proxy_client_ip(local, true, Some("198.51.100.9")),
            "198.51.100.9"
        );
        assert_eq!(
            proxy_client_ip(local, true, Some("198.51.100.9, 198.51.100.10")),
            "127.0.0.1"
        );
        assert_eq!(
            proxy_client_ip(local, true, Some("unbounded-attacker-identity")),
            "127.0.0.1"
        );
        assert_eq!(proxy_client_ip(None, true, Some("198.51.100.9")), "unknown");
        assert_eq!(
            proxy_client_ip(Some("::1".parse().unwrap()), true, Some("2001:db8::1")),
            "2001:db8::1"
        );
        assert!(!NodeConfig::new(Network::Regnet).api.trust_loopback_proxy);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Network-specific P2P configuration defaults.
use atho_core::consensus::rules::PROTOCOL_VERSION;
use atho_core::constants::MAX_BLOCK_RAW_BYTES;
use atho_core::network::Network;

/// Launch V1 protocol line; genesis and ruleset checks independently bind peers.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 1;

// Launch uses operator-provisioned static IPs. Private testnets must explicitly
// configure their own peers; retired public testnet hosts are now mainnet hosts.
pub const MAINNET_DNS_SEEDS: &[&str] = &[];
pub const TESTNET_DNS_SEEDS: &[&str] = &[];
pub const REGNET_DNS_SEEDS: &[&str] = &[];
pub const PRUNETEST_DNS_SEEDS: &[&str] = &[];

pub const MAINNET_BOOTSTRAP_PEERS: &[&str] = &[
    "74.208.219.116:56000",
    "74.208.148.79:56000",
    "18.226.219.140:56000",
    "18.226.188.182:56000",
];
pub const TESTNET_BOOTSTRAP_PEERS: &[&str] = &[];
pub const REGNET_BOOTSTRAP_PEERS: &[&str] = &[];
pub const PRUNETEST_BOOTSTRAP_PEERS: &[&str] = &[];
pub const ATHO_P2P_ADVERTISE_ADDR_ENV: &str = "ATHO_P2P_ADVERTISE_ADDR";
pub const ATHO_P2P_DNS_SEEDS_ENV: &str = "ATHO_P2P_DNS_SEEDS";
pub const ATHO_P2P_PEER_ONLY_ENV: &str = "ATHO_P2P_PEER_ONLY";
pub const ATHO_P2P_TRANSPORT_ENCRYPTION_ENV: &str = "ATHO_P2P_TRANSPORT_ENCRYPTION";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pLimits {
    pub max_message_size: u32,
    pub resource_window_ms: u64,
    pub max_inbound_bytes_per_window: usize,
    pub max_messages_per_window: u32,
    pub max_transaction_units_per_window: u32,
    pub max_header_units_per_window: u32,
    pub max_expensive_request_units_per_window: u32,
    pub max_outbound_response_bytes_per_window: usize,
    pub max_response_work_units_per_window: u32,
    pub max_outbound_queue_messages: usize,
    pub max_outbound_queue_bytes: usize,
    pub max_validation_queue_messages: usize,
    pub max_validation_queue_bytes: usize,
    pub validation_enqueue_timeout_ms: u64,
    pub validation_response_timeout_ms: u64,
    pub max_addr_per_message: usize,
    pub max_inv_per_message: usize,
    pub max_headers_per_message: usize,
    pub max_blocks_in_flight: usize,
    pub max_requests_per_peer: usize,
    pub max_block_responses_per_getdata: usize,
    pub max_getdata_response_bytes: usize,
    pub block_request_timeout_ms: u64,
    pub headers_request_timeout_ms: u64,
    pub block_download_lookahead: u64,
    pub max_fast_download_ahead: u64,
    pub block_request_batch_limit: usize,
    pub max_untrusted_block_cache: usize,
    pub max_untrusted_block_cache_bytes: usize,
    pub max_runtime_buffer_bytes: usize,
    pub max_pending_validation_blocks: usize,
    pub enable_fast_body_download: bool,
    pub enable_background_validation: bool,
    pub enable_checkpoint_anchored_sync: bool,
    pub require_full_validation_before_mining: bool,
    pub sync_maintenance_interval_ms: u64,
    pub handshake_timeout_ms: u64,
    pub max_concurrent_handshakes: usize,
    pub read_timeout_ms: u64,
    pub write_timeout_ms: u64,
    pub max_inbound_peers: usize,
    pub max_outbound_peers: usize,
    pub target_block_relay_peers: usize,
    pub target_sync_peers: usize,
    pub target_tx_relay_peers: usize,
    pub target_addr_relay_peers: usize,
    pub max_peers_per_ip: usize,
    pub max_peers_per_subnet: usize,
    pub max_known_peers: usize,
    pub trusted_peer_reserve: usize,
    pub max_addr_per_source: usize,
    pub max_addr_messages_per_window: u32,
    pub addr_rate_limit_window_secs: u64,
    pub getaddr_response_cooldown_secs: u64,
    pub max_peer_address_age_secs: u64,
    pub max_peer_address_future_secs: u64,
    pub max_anchor_peers: usize,
    pub anchor_max_age_secs: u64,
    pub feeler_interval_secs: u64,
    pub max_user_agent_bytes: usize,
    pub ban_score_threshold: u32,
    pub peer_decay_interval_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: Network,
    pub magic: [u8; 4],
    pub default_port: u16,
    pub protocol_version: u32,
    pub min_supported_protocol_version: u32,
    pub dns_seeds: &'static [&'static str],
    pub limits: P2pLimits,
}

const DEFAULT_LIMITS: P2pLimits = P2pLimits {
    // Block payloads use bounded bincode framing, whose collection lengths are
    // not byte-identical to canonical consensus encoding. The raw block ceiling
    // plus 1 MiB safely carries every valid block without preserving the older,
    // much larger weight-derived allocation window.
    max_message_size: (MAX_BLOCK_RAW_BYTES as u32) + 1024 * 1024,
    resource_window_ms: 60_000,
    max_inbound_bytes_per_window: 1024 * 1024 * 1024,
    max_messages_per_window: 30_000,
    max_transaction_units_per_window: 150_000,
    max_header_units_per_window: 50_000,
    max_expensive_request_units_per_window: 200_000,
    max_outbound_response_bytes_per_window: 256 * 1024 * 1024,
    max_response_work_units_per_window: 500_000,
    max_outbound_queue_messages: 4_096,
    // Holds one complete maximum block-response batch, including framing,
    // without evicting the tail of the response under ordinary backpressure.
    max_outbound_queue_bytes: 80 * 1024 * 1024,
    // A single validation worker consumes this queue. Bound both item count and
    // aggregate bytes so a handful of maximum-size frames cannot monopolize RAM.
    max_validation_queue_messages: 4,
    max_validation_queue_bytes: 40 * 1024 * 1024,
    validation_enqueue_timeout_ms: 1_000,
    validation_response_timeout_ms: 120_000,
    max_addr_per_message: 1_000,
    max_inv_per_message: 50_000,
    max_headers_per_message: 2_000,
    max_blocks_in_flight: 1_024,
    max_requests_per_peer: 256,
    max_block_responses_per_getdata: 8,
    // Eight blocks is the protocol response-count ceiling. The independent
    // 64 MiB byte ceiling limits worst-case 12 MB block batches to five.
    max_getdata_response_bytes: 64 * 1024 * 1024,
    block_request_timeout_ms: 60_000,
    headers_request_timeout_ms: 20_000,
    block_download_lookahead: 160,
    max_fast_download_ahead: 4_096,
    block_request_batch_limit: 128,
    max_untrusted_block_cache: 4_096,
    max_untrusted_block_cache_bytes: 256 * 1024 * 1024,
    // Covers the large runtime-owned pools (untrusted blocks, compact-block
    // reconstruction and mempool payloads). Individual pools retain their own
    // limits while this aggregate ceiling supplies early backpressure.
    max_runtime_buffer_bytes: 384 * 1024 * 1024,
    max_pending_validation_blocks: 4_096,
    enable_fast_body_download: true,
    enable_background_validation: true,
    enable_checkpoint_anchored_sync: true,
    require_full_validation_before_mining: true,
    sync_maintenance_interval_ms: 50,
    handshake_timeout_ms: 5_000,
    max_concurrent_handshakes: 16,
    read_timeout_ms: 10_000,
    write_timeout_ms: 10_000,
    max_inbound_peers: 32,
    max_outbound_peers: 8,
    target_block_relay_peers: 6,
    target_sync_peers: 3,
    target_tx_relay_peers: 4,
    target_addr_relay_peers: 2,
    // Keep one host or IPv4 /24 (IPv6 /64) from occupying a large fraction of
    // the public peer table. Developer networks override these caps below so
    // local multi-node testing remains unrestricted.
    max_peers_per_ip: 4,
    max_peers_per_subnet: 8,
    max_known_peers: 4_096,
    trusted_peer_reserve: 32,
    max_addr_per_source: 128,
    max_addr_messages_per_window: 8,
    addr_rate_limit_window_secs: 60,
    getaddr_response_cooldown_secs: 60,
    max_peer_address_age_secs: 30 * 24 * 60 * 60,
    max_peer_address_future_secs: 10 * 60,
    max_anchor_peers: 16,
    anchor_max_age_secs: 14 * 24 * 60 * 60,
    feeler_interval_secs: 120,
    max_user_agent_bytes: 256,
    ban_score_threshold: 100,
    peer_decay_interval_secs: 60,
};

pub fn network_params(network: Network) -> NetworkParams {
    let limits = runtime_limits(DEFAULT_LIMITS);
    let local_limits = P2pLimits {
        // Developer-only networks commonly run many nodes behind one loopback address.
        max_peers_per_ip: limits.max_inbound_peers,
        max_peers_per_subnet: limits.max_inbound_peers,
        max_addr_messages_per_window: limits
            .max_addr_messages_per_window
            .max(u32::try_from(limits.max_inbound_peers).unwrap_or(u32::MAX)),
        ..limits
    };
    match network {
        Network::Mainnet => NetworkParams {
            network,
            magic: network.p2p_magic(),
            default_port: network.p2p_port(),
            protocol_version: PROTOCOL_VERSION,
            min_supported_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            dns_seeds: MAINNET_DNS_SEEDS,
            limits,
        },
        Network::Testnet => NetworkParams {
            network,
            magic: network.p2p_magic(),
            default_port: network.p2p_port(),
            protocol_version: PROTOCOL_VERSION,
            min_supported_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            dns_seeds: TESTNET_DNS_SEEDS,
            limits,
        },
        Network::Regnet => NetworkParams {
            network,
            magic: network.p2p_magic(),
            default_port: network.p2p_port(),
            protocol_version: PROTOCOL_VERSION,
            min_supported_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            dns_seeds: REGNET_DNS_SEEDS,
            limits: local_limits,
        },
        Network::Prunetest => NetworkParams {
            network,
            magic: network.p2p_magic(),
            default_port: network.p2p_port(),
            protocol_version: PROTOCOL_VERSION,
            min_supported_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            dns_seeds: PRUNETEST_DNS_SEEDS,
            limits: local_limits,
        },
    }
}

fn runtime_limits(mut limits: P2pLimits) -> P2pLimits {
    if let Ok(raw) = std::env::var("ATHO_MAX_PEER_CONNECTIONS") {
        if let Ok(total) = raw.trim().parse::<usize>() {
            let total = total.clamp(8, 512);
            limits.max_outbound_peers = (total / 5).clamp(2, 128);
            limits.max_inbound_peers = total.saturating_sub(limits.max_outbound_peers).max(4);
        }
    }
    if let Ok(raw) = std::env::var("ATHO_SYNC_FAST_BODY_DOWNLOAD") {
        if let Some(value) = parse_bool(&raw) {
            limits.enable_fast_body_download = value;
        }
    }
    if let Ok(raw) = std::env::var("ATHO_SYNC_BACKGROUND_VALIDATION") {
        if let Some(value) = parse_bool(&raw) {
            limits.enable_background_validation = value;
        }
    }
    if let Ok(raw) = std::env::var("ATHO_SYNC_CHECKPOINT_ANCHORED") {
        if let Some(value) = parse_bool(&raw) {
            limits.enable_checkpoint_anchored_sync = value;
        }
    }
    limits
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn network_from_magic(magic: [u8; 4]) -> Option<Network> {
    Network::from_p2p_magic(magic)
}

pub fn encrypted_transport_required_from_env() -> bool {
    std::env::var(ATHO_P2P_TRANSPORT_ENCRYPTION_ENV)
        .ok()
        .and_then(|raw| parse_encrypted_transport_required(&raw))
        .unwrap_or(true)
}

pub fn encrypted_transport_required(network: Network) -> bool {
    if network != Network::Regnet {
        return true;
    }
    encrypted_transport_required_from_env()
}

pub fn parse_encrypted_transport_required(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "no" | "off" | "plain" | "plaintext" | "disabled" => Some(false),
        "1" | "true" | "yes" | "on" | "required" | "pqc" | "encrypted" => Some(true),
        _ => None,
    }
}

/// Returns explicit peer addresses supplied through `ATHO_P2P_PEERS`.
///
/// Manual peers are tried first, but remain additive to network discovery by
/// default. Set `ATHO_P2P_PEER_ONLY=1` only for intentionally isolated nodes.
pub fn configured_peer_addresses_from_env() -> Vec<String> {
    std::env::var("ATHO_P2P_PEERS")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns whether startup must use only the operator's explicit peer list.
///
/// This is deliberately opt-in. A stale VPN, tunnel, or dynamic endpoint must
/// not silently disable public discovery and strand an otherwise healthy node.
pub fn peer_only_from_env() -> bool {
    std::env::var(ATHO_P2P_PEER_ONLY_ENV)
        .ok()
        .and_then(|raw| parse_bool(&raw))
        .unwrap_or(false)
}

/// Returns operator-declared reachable P2P addresses to relay to peers.
///
/// Nodes that bind `0.0.0.0` need an explicit public host/IP here because the
/// bind address itself is not routable. Multiple addresses may be comma-separated.
pub fn configured_advertise_addresses_from_env() -> Vec<String> {
    std::env::var(ATHO_P2P_ADVERTISE_ADDR_ENV)
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns additional independently operated DNS seed names supplied by an operator.
pub fn configured_dns_seed_hosts_from_env() -> Vec<String> {
    std::env::var(ATHO_P2P_DNS_SEEDS_ENV)
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('.').to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

/// Returns the built-in bootstrap peer list for a network.
///
/// Static bootstrap peers remain as a last-resort fallback if DNS seed
/// resolution is unavailable or an operator wants direct peer overrides.
pub fn default_bootstrap_peers(network: Network) -> &'static [&'static str] {
    match network {
        Network::Mainnet => MAINNET_BOOTSTRAP_PEERS,
        Network::Testnet => TESTNET_BOOTSTRAP_PEERS,
        Network::Regnet => REGNET_BOOTSTRAP_PEERS,
        Network::Prunetest => PRUNETEST_BOOTSTRAP_PEERS,
    }
}

/// Returns DNS seed targets formatted as `host:port` for outbound bootstrap.
pub fn dns_seed_targets(network: Network) -> Vec<String> {
    let mut hosts = network_params(network)
        .dns_seeds
        .iter()
        .map(|host| (*host).to_owned())
        .collect::<Vec<_>>();
    hosts.extend(configured_dns_seed_hosts_from_env());
    hosts.sort();
    hosts.dedup();
    hosts
        .into_iter()
        .map(|host| format!("{host}:{}", network.p2p_port()))
        .collect()
}

/// Returns startup peers in operator-priority and discovery-fallback order.
///
/// Explicit peers supplied by `ATHO_P2P_PEERS` are attempted first. Unless
/// `ATHO_P2P_PEER_ONLY=1`, independently operated DNS seeds, built-in DNS
/// seeds, and static bootstrap peers remain available so one stale manual
/// endpoint cannot prevent a node from joining the network.
pub fn configured_bootstrap_peers(network: Network) -> Vec<String> {
    let mut peers = configured_peer_addresses_from_env();
    if peer_only_from_env() {
        let mut seen = std::collections::BTreeSet::new();
        peers.retain(|peer| seen.insert(peer.clone()));
        return peers;
    }

    peers.extend(dns_seed_targets(network));
    peers.extend(
        default_bootstrap_peers(network)
            .iter()
            .map(|peer| (*peer).to_owned()),
    );
    let mut seen = std::collections::BTreeSet::new();
    peers.retain(|peer| seen.insert(peer.clone()));
    peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::constants::MAX_BLOCK_RAW_BYTES;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }

        fn unset(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .expect("env lock")
    }

    #[test]
    fn network_params_have_unique_magic_and_expected_dns_seeds() {
        let main = network_params(Network::Mainnet);
        let test = network_params(Network::Testnet);
        let reg = network_params(Network::Regnet);
        let prune = network_params(Network::Prunetest);
        assert_ne!(main.magic, test.magic);
        assert_ne!(main.magic, reg.magic);
        assert_ne!(main.magic, prune.magic);
        assert_ne!(test.magic, reg.magic);
        assert_ne!(test.magic, prune.magic);
        assert_ne!(reg.magic, prune.magic);
        assert_eq!(main.dns_seeds, MAINNET_DNS_SEEDS);
        assert_eq!(test.dns_seeds, TESTNET_DNS_SEEDS);
        assert!(reg.dns_seeds.is_empty());
        assert!(prune.dns_seeds.is_empty());
        assert_eq!(main.default_port, Network::Mainnet.p2p_port());
        for params in [main, test, reg, prune] {
            assert_eq!(params.protocol_version, PROTOCOL_VERSION);
            assert_eq!(
                params.min_supported_protocol_version,
                MIN_SUPPORTED_PROTOCOL_VERSION
            );
        }
        assert_eq!(network_from_magic(prune.magic), Some(Network::Prunetest));
    }

    #[test]
    fn configured_bootstrap_peers_default_to_dns_seed_then_fallback_when_no_env_is_set() {
        let _lock = env_lock();
        let _peers = EnvVarGuard::unset("ATHO_P2P_PEERS");
        let _dns = EnvVarGuard::unset(ATHO_P2P_DNS_SEEDS_ENV);
        let _peer_only = EnvVarGuard::unset(ATHO_P2P_PEER_ONLY_ENV);

        assert_eq!(
            configured_bootstrap_peers(Network::Mainnet),
            vec![
                String::from("74.208.219.116:56000"),
                String::from("74.208.148.79:56000"),
                String::from("18.226.219.140:56000"),
                String::from("18.226.188.182:56000"),
            ]
        );
        assert!(configured_bootstrap_peers(Network::Testnet).is_empty());
        assert!(configured_bootstrap_peers(Network::Regnet).is_empty());
    }

    #[test]
    fn configured_bootstrap_peers_try_explicit_peers_before_public_fallbacks() {
        let _lock = env_lock();
        let _peers = EnvVarGuard::set("ATHO_P2P_PEERS", "1.1.1.1:56000, 2.2.2.2:56000");
        let _dns = EnvVarGuard::unset(ATHO_P2P_DNS_SEEDS_ENV);
        let _peer_only = EnvVarGuard::unset(ATHO_P2P_PEER_ONLY_ENV);

        let peers = configured_bootstrap_peers(Network::Mainnet);
        assert_eq!(
            peers,
            vec![
                String::from("1.1.1.1:56000"),
                String::from("2.2.2.2:56000"),
                String::from("74.208.219.116:56000"),
                String::from("74.208.148.79:56000"),
                String::from("18.226.219.140:56000"),
                String::from("18.226.188.182:56000"),
            ]
        );
    }

    #[test]
    fn configured_custom_dns_seeds_remain_additive_with_explicit_peers() {
        let _lock = env_lock();
        let _peers = EnvVarGuard::set("ATHO_P2P_PEERS", "1.1.1.1:56000");
        let _dns = EnvVarGuard::set(
            ATHO_P2P_DNS_SEEDS_ENV,
            "seed.community.example,seed.community.example",
        );
        let _peer_only = EnvVarGuard::unset(ATHO_P2P_PEER_ONLY_ENV);

        assert_eq!(
            configured_bootstrap_peers(Network::Mainnet),
            vec![
                String::from("1.1.1.1:56000"),
                String::from("seed.community.example:56000"),
                String::from("74.208.219.116:56000"),
                String::from("74.208.148.79:56000"),
                String::from("18.226.219.140:56000"),
                String::from("18.226.188.182:56000"),
            ]
        );
    }

    #[test]
    fn peer_only_mode_disables_all_discovery_fallbacks() {
        let _lock = env_lock();
        let _peers = EnvVarGuard::set("ATHO_P2P_PEERS", "1.1.1.1:56000,1.1.1.1:56000");
        let _dns = EnvVarGuard::set(ATHO_P2P_DNS_SEEDS_ENV, "seed.community.example");
        let _peer_only = EnvVarGuard::set(ATHO_P2P_PEER_ONLY_ENV, "1");

        assert_eq!(
            configured_bootstrap_peers(Network::Mainnet),
            vec![String::from("1.1.1.1:56000")]
        );
    }

    #[test]
    fn local_address_rate_limit_covers_allowed_same_host_peers() {
        let public = network_params(Network::Mainnet).limits;
        let local = network_params(Network::Regnet).limits;

        assert!(public.max_addr_messages_per_window >= public.max_peers_per_ip as u32);
        assert!(local.max_addr_messages_per_window >= local.max_peers_per_ip as u32);
    }

    #[test]
    fn configured_advertise_addresses_parse_comma_separated_env() {
        let _lock = env_lock();
        let _advertise = EnvVarGuard::set(
            ATHO_P2P_ADVERTISE_ADDR_ENV,
            "203.0.113.10:56000, node.example.com:56000 ",
        );

        assert_eq!(
            configured_advertise_addresses_from_env(),
            vec![
                String::from("203.0.113.10:56000"),
                String::from("node.example.com:56000")
            ]
        );
    }

    #[test]
    fn max_peer_connection_env_updates_inbound_and_outbound_limits() {
        let _lock = env_lock();
        let _connections = EnvVarGuard::set("ATHO_MAX_PEER_CONNECTIONS", "60");
        let params = network_params(Network::Mainnet);

        assert_eq!(params.limits.max_outbound_peers, 12);
        assert_eq!(params.limits.max_inbound_peers, 48);
    }

    #[test]
    fn block_transport_limit_tracks_hard_block_cap_with_headroom() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let params = network_params(network);
            assert_eq!(
                params.limits.max_message_size as usize,
                MAX_BLOCK_RAW_BYTES + 1024 * 1024
            );
            assert!(params.limits.max_message_size as usize > MAX_BLOCK_RAW_BYTES);
        }
    }

    #[test]
    fn runtime_resource_limits_are_bounded_and_allow_maximum_blocks() {
        let limits = network_params(Network::Mainnet).limits;
        assert!(limits.max_inbound_bytes_per_window > limits.max_message_size as usize);
        assert!(limits.max_outbound_queue_bytes > limits.max_message_size as usize);
        assert!(limits.max_outbound_queue_messages > 0);
        assert!(limits.max_validation_queue_messages > 0);
        assert!(limits.max_validation_queue_bytes > limits.max_message_size as usize);
        assert!(limits.max_runtime_buffer_bytes > limits.max_untrusted_block_cache_bytes);
        assert!(limits.max_messages_per_window > 0);
        assert!(limits.validation_response_timeout_ms >= limits.read_timeout_ms);
        assert!(limits.max_anchor_peers >= limits.max_outbound_peers);
        assert_eq!(limits.target_block_relay_peers, 6);
        assert!(limits.feeler_interval_secs > 0);
        assert_eq!(limits.max_peers_per_ip, 4);
        assert_eq!(limits.max_peers_per_subnet, 8);
        let local_limits = network_params(Network::Regnet).limits;
        assert_eq!(
            local_limits.max_peers_per_ip,
            local_limits.max_inbound_peers
        );
        assert_eq!(
            local_limits.max_peers_per_subnet,
            local_limits.max_inbound_peers
        );
    }

    #[test]
    fn dns_seed_targets_use_network_default_ports() {
        let _lock = env_lock();
        let _dns = EnvVarGuard::unset(ATHO_P2P_DNS_SEEDS_ENV);
        assert!(dns_seed_targets(Network::Mainnet).is_empty());
        assert!(dns_seed_targets(Network::Testnet).is_empty());
        assert!(dns_seed_targets(Network::Regnet).is_empty());
    }

    #[test]
    fn operator_can_add_independent_dns_seed_sources() {
        let _lock = env_lock();
        let _dns = EnvVarGuard::set(
            ATHO_P2P_DNS_SEEDS_ENV,
            "Seed-A.Example.org.,seed-b.example.net,seed-a.example.org",
        );
        let targets = dns_seed_targets(Network::Mainnet);

        assert!(targets
            .iter()
            .any(|target| target == "seed-a.example.org:56000"));
        assert!(targets
            .iter()
            .any(|target| target == "seed-b.example.net:56000"));
        assert_eq!(
            targets
                .iter()
                .filter(|target| target.as_str() == "seed-a.example.org:56000")
                .count(),
            1
        );
    }

    #[test]
    fn encrypted_transport_policy_parser_accepts_required_and_plaintext_aliases() {
        assert_eq!(parse_encrypted_transport_required("required"), Some(true));
        assert_eq!(parse_encrypted_transport_required("pqc"), Some(true));
        assert_eq!(parse_encrypted_transport_required("encrypted"), Some(true));
        assert_eq!(parse_encrypted_transport_required("off"), Some(false));
        assert_eq!(parse_encrypted_transport_required("plaintext"), Some(false));
        assert_eq!(parse_encrypted_transport_required("maybe"), None);
    }

    #[test]
    fn plaintext_transport_override_is_local_regnet_only() {
        let _lock = env_lock();
        let _transport = EnvVarGuard::set(ATHO_P2P_TRANSPORT_ENCRYPTION_ENV, "off");

        assert!(!encrypted_transport_required(Network::Regnet));
        assert!(encrypted_transport_required(Network::Mainnet));
        assert!(encrypted_transport_required(Network::Testnet));
        assert!(encrypted_transport_required(Network::Prunetest));
    }
}

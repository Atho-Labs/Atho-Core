// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Node configuration defaults and runtime selection helpers.
use atho_core::address::{address_from_public_key, decode_payment_address_auto};
use atho_core::network::Network;
use atho_crypto::falcon;
use atho_p2p::external_address::AdvertiseMode;
use atho_storage::db::{ATHO_DB_CACHE_BYTES_ENV, ATHO_DB_MAX_READERS_ENV};
use getrandom::getrandom;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const DEFAULT_API_BIND: &str = "127.0.0.1";
const DEFAULT_API_PORT: u16 = 8080;
const DEFAULT_API_MAX_RESPONSE_BYTES: usize = 1_048_576;
const DEFAULT_ALLOWED_ORIGINS: &[&str] = &["https://atho.io", "https://www.atho.io"];
const DEFAULT_RATE_LIMIT_RPM: u32 = 180;
const DEFAULT_HEAVY_RATE_LIMIT_RPM: u32 = 90;
pub const ATHO_CONF_FILE_ENV: &str = "ATHO_CONF_FILE";
pub const ATHO_RPC_DEFAULT_USER: &str = "atho";
pub const ATHO_RPC_DEFAULT_PASSWORD: &str = "change-this-before-public-rpc";
pub const ATHO_RPC_COOKIE_USER: &str = "__cookie__";
pub const DEFAULT_MAX_MEMPOOL_TRANSACTIONS: usize = 50_000;
pub const DEFAULT_MAX_MEMPOOL_VBYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_PRUNE_TARGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_DB_CACHE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_DB_MAX_READERS: u32 = 128;
pub const DEFAULT_MAX_PEER_CONNECTIONS: usize = 40;
const RPCAUTH_SALT_BYTES: usize = 16;
const DEV_MINING_REWARD_SEED: &[u8] = b"atho-dev-mining-reward-address";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
    pub network: Network,
    pub api: ApiConfig,
    pub rpc_auth: RpcAuthConfig,
    pub mining_reward_address: String,
    pub mempool: MempoolConfig,
    pub storage: StorageConfig,
    pub peers: PeerConfig,
    pub sync: SyncConfig,
    pub wallet: WalletRuntimeConfig,
    pub notifications: NotificationConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiConfig {
    pub enabled: bool,
    pub bind: String,
    pub port: u16,
    pub public_read_only: bool,
    pub admin_enabled: bool,
    pub wallet_enabled: bool,
    pub mining_enabled: bool,
    /// Opt in only behind a loopback proxy which overwrites X-Forwarded-For.
    pub trust_loopback_proxy: bool,
    pub max_response_bytes: usize,
    pub cors: CorsConfig,
    pub rate_limit: RateLimitConfig,
    pub explorer: ExplorerConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub requests_per_minute: u32,
    pub heavy_requests_per_minute: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerConfig {
    pub index_enabled: bool,
    pub snapshot_enabled: bool,
    pub network: Network,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RpcAuthConfig {
    pub enabled: bool,
    pub bind: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub password_hmac: Option<RpcHashedCredential>,
    pub cookie_auth: bool,
    pub cookie_secret: Option<String>,
}

impl std::fmt::Debug for RpcAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcAuthConfig")
            .field("enabled", &self.enabled)
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("password_hmac_configured", &self.password_hmac.is_some())
            .field("cookie_auth", &self.cookie_auth)
            .field("cookie_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolConfig {
    pub max_transactions: usize,
    pub max_vbytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageConfig {
    pub archive_mode: bool,
    pub prune_target_bytes: u64,
    pub db_cache_bytes: u64,
    pub db_max_readers: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub max_connections: usize,
    pub auto_port_mapping: bool,
    pub peer_only: bool,
    pub advertise_mode: AdvertiseMode,
    pub manual_peers: Vec<String>,
    pub dns_seed_hosts: Vec<String>,
    pub advertise_addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConfig {
    pub fast_body_download: bool,
    pub background_validation: bool,
    pub checkpoint_anchored_sync: bool,
    pub bootstrap_snapshot_path: String,
    pub bootstrap_snapshot_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletRuntimeConfig {
    pub enabled: bool,
    pub require_encryption: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub node_events: bool,
    pub sync_events: bool,
    pub block_events: bool,
    pub peer_events: bool,
    pub mining_events: bool,
    pub transaction_events: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcHashedCredential {
    pub username: String,
    pub salt_hex: String,
    pub password_hmac_hex: String,
}

impl NodeConfig {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            api: ApiConfig::for_network(network),
            rpc_auth: RpcAuthConfig::for_network(network),
            mining_reward_address: default_mining_reward_address(network),
            mempool: MempoolConfig::default(),
            storage: StorageConfig::default(),
            peers: PeerConfig::default(),
            sync: SyncConfig::default(),
            wallet: WalletRuntimeConfig::default(),
            notifications: NotificationConfig::default(),
        }
    }

    pub fn from_env(network: Network) -> Self {
        let mut config = Self::new(network);
        // Constrain only first-run defaults. Operator config and environment
        // overrides below retain final authority over resource limits.
        if low_resource_machine() {
            config.mempool.max_transactions = 10_000;
            config.mempool.max_vbytes = 16 * 1024 * 1024;
            config.storage.db_cache_bytes = 128 * 1024 * 1024;
            config.storage.db_max_readers = 64;
            config.peers.max_connections = 24;
        }
        if let Ok(file) = OperatorConfigFile::load_default() {
            config.apply_file_overrides(&file);
        }
        config.api.enabled = env_bool("ATHO_API_ENABLED", config.api.enabled);
        config.api.bind = std::env::var("ATHO_API_BIND").unwrap_or(config.api.bind);
        config.api.port = env_u16("ATHO_API_PORT", config.api.port);
        config.api.public_read_only =
            env_bool("ATHO_API_PUBLIC_READ_ONLY", config.api.public_read_only);
        config.api.admin_enabled = env_bool("ATHO_API_ADMIN_ENABLED", config.api.admin_enabled);
        config.api.wallet_enabled = env_bool("ATHO_API_WALLET_ENABLED", config.api.wallet_enabled);
        config.api.mining_enabled = env_bool("ATHO_API_MINING_ENABLED", config.api.mining_enabled);
        config.api.max_response_bytes =
            env_usize("ATHO_API_MAX_RESPONSE_BYTES", config.api.max_response_bytes);
        config.api.trust_loopback_proxy = env_bool(
            "ATHO_API_TRUST_LOOPBACK_PROXY",
            config.api.trust_loopback_proxy,
        );
        config.api.cors.allowed_origins =
            env_csv("ATHO_API_ALLOWED_ORIGINS", &config.api.cors.allowed_origins);
        config.api.rate_limit.enabled =
            env_bool("ATHO_API_RATE_LIMIT_ENABLED", config.api.rate_limit.enabled);
        config.api.rate_limit.requests_per_minute = env_u32(
            "ATHO_API_RATE_LIMIT_RPM",
            config.api.rate_limit.requests_per_minute,
        );
        config.api.rate_limit.heavy_requests_per_minute = env_u32(
            "ATHO_API_HEAVY_RATE_LIMIT_RPM",
            config.api.rate_limit.heavy_requests_per_minute,
        );
        config.api.explorer.index_enabled = env_bool(
            "ATHO_EXPLORER_INDEX_ENABLED",
            config.api.explorer.index_enabled,
        );
        config.api.explorer.snapshot_enabled = env_bool(
            "ATHO_EXPLORER_SNAPSHOT_ENABLED",
            config.api.explorer.snapshot_enabled,
        );
        config.api.explorer.network = network;
        config.rpc_auth.enabled = env_bool("ATHO_RPC_AUTH_ENABLED", config.rpc_auth.enabled);
        config.rpc_auth.bind = std::env::var("ATHO_RPC_BIND").unwrap_or(config.rpc_auth.bind);
        config.rpc_auth.port = env_u16("ATHO_RPC_PORT", config.rpc_auth.port);
        config.rpc_auth.username =
            std::env::var("ATHO_RPC_USER").unwrap_or(config.rpc_auth.username);
        config.rpc_auth.password =
            std::env::var("ATHO_RPC_PASSWORD").unwrap_or(config.rpc_auth.password);
        config.mining_reward_address =
            std::env::var("ATHO_MINING_REWARD_ADDRESS").unwrap_or(config.mining_reward_address);
        config.mempool.max_transactions = env_usize(
            "ATHO_MAX_MEMPOOL_TRANSACTIONS",
            config.mempool.max_transactions,
        );
        config.mempool.max_vbytes = env_usize("ATHO_MAX_MEMPOOL_VBYTES", config.mempool.max_vbytes);
        config.storage.prune_target_bytes =
            env_u64("ATHO_PRUNE_TARGET_BYTES", config.storage.prune_target_bytes);
        config.storage.archive_mode = env_bool("ATHO_ARCHIVE_MODE", config.storage.archive_mode);
        config.storage.db_cache_bytes =
            env_u64(ATHO_DB_CACHE_BYTES_ENV, config.storage.db_cache_bytes);
        config.storage.db_max_readers =
            env_u32(ATHO_DB_MAX_READERS_ENV, config.storage.db_max_readers);
        config.peers.max_connections =
            env_usize("ATHO_MAX_PEER_CONNECTIONS", config.peers.max_connections);
        config.peers.auto_port_mapping =
            env_bool("ATHO_P2P_AUTO_PORT_MAPPING", config.peers.auto_port_mapping);
        config.peers.peer_only = env_bool("ATHO_P2P_PEER_ONLY", config.peers.peer_only);
        config.peers.advertise_mode = std::env::var("ATHO_P2P_ADVERTISE_MODE")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(config.peers.advertise_mode);
        config.peers.manual_peers = env_csv("ATHO_P2P_PEERS", &config.peers.manual_peers);
        config.peers.dns_seed_hosts = env_csv("ATHO_P2P_DNS_SEEDS", &config.peers.dns_seed_hosts);
        config.peers.advertise_addresses =
            env_csv("ATHO_P2P_ADVERTISE_ADDR", &config.peers.advertise_addresses);
        config.sync.fast_body_download = env_bool(
            "ATHO_SYNC_FAST_BODY_DOWNLOAD",
            config.sync.fast_body_download,
        );
        config.sync.background_validation = env_bool(
            "ATHO_SYNC_BACKGROUND_VALIDATION",
            config.sync.background_validation,
        );
        config.sync.checkpoint_anchored_sync = env_bool(
            "ATHO_SYNC_CHECKPOINT_ANCHORED",
            config.sync.checkpoint_anchored_sync,
        );
        config.sync.bootstrap_snapshot_path =
            std::env::var("ATHO_BOOTSTRAP_SNAPSHOT").unwrap_or(config.sync.bootstrap_snapshot_path);
        config.sync.bootstrap_snapshot_hash = std::env::var("ATHO_BOOTSTRAP_SNAPSHOT_HASH")
            .unwrap_or(config.sync.bootstrap_snapshot_hash);
        config.wallet.enabled = env_bool("ATHO_WALLET_ENABLED", config.wallet.enabled);
        config.wallet.require_encryption = env_bool(
            "ATHO_WALLET_REQUIRE_ENCRYPTION",
            config.wallet.require_encryption,
        );
        config.notifications.enabled =
            env_bool("ATHO_DESKTOP_NOTIFICATIONS", config.notifications.enabled);
        config.notifications.node_events =
            env_bool("ATHO_NOTIFY_NODE_EVENTS", config.notifications.node_events);
        config.notifications.sync_events =
            env_bool("ATHO_NOTIFY_SYNC_EVENTS", config.notifications.sync_events);
        config.notifications.block_events = env_bool(
            "ATHO_NOTIFY_BLOCK_EVENTS",
            config.notifications.block_events,
        );
        config.notifications.peer_events =
            env_bool("ATHO_NOTIFY_PEER_EVENTS", config.notifications.peer_events);
        config.notifications.mining_events = env_bool(
            "ATHO_NOTIFY_MINING_EVENTS",
            config.notifications.mining_events,
        );
        config.notifications.transaction_events = env_bool(
            "ATHO_NOTIFY_TRANSACTION_EVENTS",
            config.notifications.transaction_events,
        );
        config.normalize_network_scoped_values();
        config.clamp_user_tunable_bounds();
        config
    }

    pub fn network_from_sources(default: Network) -> Result<Network, String> {
        let file_network = OperatorConfigFile::load_default()
            .ok()
            .and_then(|file| file.get("network").and_then(Network::parse))
            .unwrap_or(default);
        match std::env::var("ATHO_NETWORK") {
            Ok(raw) => Network::parse(&raw).ok_or_else(|| format!("invalid network {raw}")),
            Err(_) => Ok(file_network),
        }
    }

    pub fn config_file_path() -> PathBuf {
        std::env::var_os(ATHO_CONF_FILE_ENV)
            .map(PathBuf::from)
            .unwrap_or_else(|| atho_storage::path::sandbox_root().join("atho.conf"))
    }

    pub fn rpc_bind_address(&self) -> String {
        std::env::var("ATHO_RPC_ADDR")
            .unwrap_or_else(|_| format!("{}:{}", self.rpc_auth.bind, self.rpc_auth.port))
    }

    pub fn rpc_cookie_path(&self) -> PathBuf {
        atho_storage::path::rpc_cookie_path(self.network)
    }

    pub fn load_rpc_cookie_secret(&self) -> io::Result<Option<String>> {
        match fs::read_to_string(self.rpc_cookie_path()) {
            Ok(contents) => {
                let secret = contents.trim().to_string();
                if secret.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(secret))
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn write_operator_config_file(&self) -> io::Result<()> {
        let path = Self::config_file_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_write_owner_only(&path, self.to_operator_config_text()?.as_bytes())
    }

    pub fn ensure_operator_config_file(&self) -> io::Result<bool> {
        let path = Self::config_file_path();
        match fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => Ok(false),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists but is not a file", path.display()),
            )),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.write_operator_config_file()?;
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

    pub fn to_operator_config_text(&self) -> io::Result<String> {
        let prune_mib = bytes_to_mib_ceil(self.storage.prune_target_bytes);
        let db_cache_mib = bytes_to_mib_ceil(self.storage.db_cache_bytes);
        let max_mempool_mib = bytes_to_mib_ceil(self.mempool.max_vbytes as u64);
        let rpcauth_line = if !self.rpc_auth.enabled {
            String::from("0")
        } else if let Some(entry) = self.rpc_auth.persisted_hashed_credential()? {
            entry.as_config_value()
        } else {
            String::from("1")
        };
        Ok(format!(
            concat!(
                "# Atho node configuration\n",
                "# Edit manually or through the desktop client's Node Settings page.\n",
                "network={}\n",
                "rpcuser={}\n",
                "rpcauth={}\n",
                "rpccookieauth={}\n",
                "rpcbind={}\n",
                "rpcport={}\n",
                "miningrewardaddress={}\n",
                "wallet={}\n",
                "walletrequireencryption={}\n",
                "maxmempool={}\n",
                "maxmempooltx={}\n",
                "archive={}\n",
                "prune={}\n",
                "dbcache={}\n",
                "dbmaxreaders={}\n",
                "maxconnections={}\n",
                "portmapping={}\n",
                "peeronly={}\n",
                "advertisemode={}\n",
                "peers={}\n",
                "dnsseeds={}\n",
                "advertiseaddr={}\n",
                "fastsync={}\n",
                "backgroundvalidation={}\n",
                "checkpointsync={}\n",
                "bootstrapsnapshot={}\n",
                "bootstrapsnapshothash={}\n",
                "desktopnotifications={}\n",
                "notifynode={}\n",
                "notifysync={}\n",
                "notifyblocks={}\n",
                "notifypeers={}\n",
                "notifymining={}\n",
                "notifytransactions={}\n",
                "api={}\n",
                "apiwallet={}\n",
                "apimining={}\n"
            ),
            self.network.cli_arg(),
            self.rpc_auth.username,
            rpcauth_line,
            bool_as_conf(self.rpc_auth.cookie_auth),
            self.rpc_auth.bind,
            self.rpc_auth.port,
            self.mining_reward_address,
            bool_as_conf(self.wallet.enabled),
            bool_as_conf(self.wallet.require_encryption),
            max_mempool_mib,
            self.mempool.max_transactions,
            bool_as_conf(self.storage.archive_mode),
            prune_mib,
            db_cache_mib,
            self.storage.db_max_readers,
            self.peers.max_connections,
            bool_as_conf(self.peers.auto_port_mapping),
            bool_as_conf(self.peers.peer_only),
            self.peers.advertise_mode,
            self.peers.manual_peers.join(","),
            self.peers.dns_seed_hosts.join(","),
            self.peers.advertise_addresses.join(","),
            bool_as_conf(self.sync.fast_body_download),
            bool_as_conf(self.sync.background_validation),
            bool_as_conf(self.sync.checkpoint_anchored_sync),
            self.sync.bootstrap_snapshot_path,
            self.sync.bootstrap_snapshot_hash,
            bool_as_conf(self.notifications.enabled),
            bool_as_conf(self.notifications.node_events),
            bool_as_conf(self.notifications.sync_events),
            bool_as_conf(self.notifications.block_events),
            bool_as_conf(self.notifications.peer_events),
            bool_as_conf(self.notifications.mining_events),
            bool_as_conf(self.notifications.transaction_events),
            bool_as_conf(self.api.enabled),
            bool_as_conf(self.api.wallet_enabled),
            bool_as_conf(self.api.mining_enabled)
        ))
    }

    pub fn apply_process_overrides(&self) {
        std::env::set_var(
            "ATHO_ARCHIVE_MODE",
            if self.storage.archive_mode { "1" } else { "0" },
        );
        std::env::set_var(
            "ATHO_PRUNE_TARGET_BYTES",
            self.storage.prune_target_bytes.to_string(),
        );
        std::env::set_var(
            ATHO_DB_CACHE_BYTES_ENV,
            self.storage.db_cache_bytes.to_string(),
        );
        std::env::set_var(
            ATHO_DB_MAX_READERS_ENV,
            self.storage.db_max_readers.to_string(),
        );
        std::env::set_var(
            "ATHO_MAX_PEER_CONNECTIONS",
            self.peers.max_connections.to_string(),
        );
        std::env::set_var(
            "ATHO_P2P_AUTO_PORT_MAPPING",
            bool_as_env(self.peers.auto_port_mapping),
        );
        std::env::set_var("ATHO_P2P_PEER_ONLY", bool_as_env(self.peers.peer_only));
        std::env::set_var(
            "ATHO_P2P_ADVERTISE_MODE",
            self.peers.advertise_mode.as_str(),
        );
        std::env::set_var("ATHO_P2P_PEERS", self.peers.manual_peers.join(","));
        std::env::set_var("ATHO_P2P_DNS_SEEDS", self.peers.dns_seed_hosts.join(","));
        std::env::set_var(
            "ATHO_P2P_ADVERTISE_ADDR",
            self.peers.advertise_addresses.join(","),
        );
        std::env::set_var(
            "ATHO_SYNC_FAST_BODY_DOWNLOAD",
            bool_as_env(self.sync.fast_body_download),
        );
        std::env::set_var(
            "ATHO_SYNC_BACKGROUND_VALIDATION",
            bool_as_env(self.sync.background_validation),
        );
        std::env::set_var(
            "ATHO_SYNC_CHECKPOINT_ANCHORED",
            bool_as_env(self.sync.checkpoint_anchored_sync),
        );
        std::env::set_var(
            "ATHO_BOOTSTRAP_SNAPSHOT",
            &self.sync.bootstrap_snapshot_path,
        );
        std::env::set_var(
            "ATHO_BOOTSTRAP_SNAPSHOT_HASH",
            &self.sync.bootstrap_snapshot_hash,
        );
        std::env::set_var("ATHO_MINING_REWARD_ADDRESS", &self.mining_reward_address);
    }

    fn apply_file_overrides(&mut self, file: &OperatorConfigFile) {
        if let Some(value) = file.get("rpcuser") {
            self.rpc_auth.username = value.to_string();
        }
        if let Some(value) = file.get("rpcpassword") {
            self.rpc_auth.password = value.to_string();
        }
        if let Some(value) = file.get("rpcauth") {
            if let Some(parsed) = RpcHashedCredential::parse(value) {
                self.rpc_auth.enabled = true;
                self.rpc_auth.username = parsed.username.clone();
                self.rpc_auth.password_hmac = Some(parsed);
                self.rpc_auth.password.clear();
            } else if let Some(enabled) = parse_bool(value) {
                self.rpc_auth.enabled = enabled;
            }
        }
        if let Some(value) = file.bool("rpccookieauth") {
            self.rpc_auth.cookie_auth = value;
        }
        if let Some(value) = file.get("rpcbind") {
            self.rpc_auth.bind = value.to_string();
        }
        if let Some(value) = file.u16("rpcport") {
            self.rpc_auth.port = value;
        }
        if let Some(value) = file.get("miningrewardaddress") {
            self.mining_reward_address = value.to_string();
        }
        if let Some(value) = file.bool("api") {
            self.api.enabled = value;
        }
        if let Some(value) = file.bool("apiwallet") {
            self.api.wallet_enabled = value;
        }
        if let Some(value) = file.bool("apimining") {
            self.api.mining_enabled = value;
        }
        if let Some(value) = file.bool("wallet") {
            self.wallet.enabled = value;
        }
        if let Some(value) = file.bool("walletrequireencryption") {
            self.wallet.require_encryption = value;
        }
        if let Some(value) = file.usize("maxmempooltx") {
            self.mempool.max_transactions = value;
        }
        if let Some(value) = file.u64("maxmempool") {
            self.mempool.max_vbytes = mib_to_bytes(value) as usize;
        }
        if let Some(value) = file.usize("maxmempoolvbytes") {
            self.mempool.max_vbytes = value;
        }
        if let Some(value) = file.u64("prune") {
            self.storage.prune_target_bytes = mib_to_bytes(value);
        }
        if let Some(value) = file.bool("archive") {
            self.storage.archive_mode = value;
        }
        if let Some(value) = file.u64("prunebytes") {
            self.storage.prune_target_bytes = value;
        }
        if let Some(value) = file.u64("dbcache") {
            self.storage.db_cache_bytes = mib_to_bytes(value);
        }
        if let Some(value) = file.u64("dbcachebytes") {
            self.storage.db_cache_bytes = value;
        }
        if let Some(value) = file.u32("dbmaxreaders") {
            self.storage.db_max_readers = value;
        }
        if let Some(value) = file.u32("dbreaders") {
            self.storage.db_max_readers = value;
        }
        if let Some(value) = file.usize("maxconnections") {
            self.peers.max_connections = value;
        }
        if let Some(value) = file.bool("portmapping") {
            self.peers.auto_port_mapping = value;
        }
        if let Some(value) = file.bool("peeronly") {
            self.peers.peer_only = value;
        }
        if let Some(value) = file.get("advertisemode") {
            if let Ok(mode) = value.parse() {
                self.peers.advertise_mode = mode;
            }
        }
        if let Some(value) = file.get("peers") {
            self.peers.manual_peers = parse_csv_values(value);
        }
        if let Some(value) = file.get("dnsseeds") {
            self.peers.dns_seed_hosts = parse_csv_values(value);
        }
        if let Some(value) = file.get("advertiseaddr") {
            self.peers.advertise_addresses = parse_csv_values(value);
        }
        if let Some(value) = file.bool("fastsync") {
            self.sync.fast_body_download = value;
        }
        if let Some(value) = file.bool("backgroundvalidation") {
            self.sync.background_validation = value;
        }
        if let Some(value) = file.bool("checkpointsync") {
            self.sync.checkpoint_anchored_sync = value;
        }
        if let Some(value) = file.get("bootstrapsnapshot") {
            self.sync.bootstrap_snapshot_path = value.to_string();
        }
        if let Some(value) = file.get("bootstrapsnapshothash") {
            self.sync.bootstrap_snapshot_hash = value.to_string();
        }
        if let Some(value) = file.bool("desktopnotifications") {
            self.notifications.enabled = value;
        }
        if let Some(value) = file.bool("notifynode") {
            self.notifications.node_events = value;
        }
        if let Some(value) = file.bool("notifysync") {
            self.notifications.sync_events = value;
        }
        if let Some(value) = file.bool("notifyblocks") {
            self.notifications.block_events = value;
        }
        if let Some(value) = file.bool("notifypeers") {
            self.notifications.peer_events = value;
        }
        if let Some(value) = file.bool("notifymining") {
            self.notifications.mining_events = value;
        }
        if let Some(value) = file.bool("notifytransactions") {
            self.notifications.transaction_events = value;
        }
    }

    fn normalize_network_scoped_values(&mut self) {
        let configured = self.mining_reward_address.trim();
        if configured.is_empty() {
            return;
        }
        if let Ok(decoded) = decode_payment_address_auto(configured) {
            if decoded.network != self.network {
                self.mining_reward_address = default_mining_reward_address(self.network);
            }
        }
    }

    fn clamp_user_tunable_bounds(&mut self) {
        self.mempool.max_transactions = self.mempool.max_transactions.clamp(1_000, 1_000_000);
        self.mempool.max_vbytes = self
            .mempool
            .max_vbytes
            .clamp(8 * 1024 * 1024, 1024 * 1024 * 1024);
        self.storage.prune_target_bytes = self
            .storage
            .prune_target_bytes
            .max(DEFAULT_PRUNE_TARGET_BYTES);
        self.storage.db_cache_bytes = self
            .storage
            .db_cache_bytes
            .clamp(64 * 1024 * 1024, 8 * 1024 * 1024 * 1024);
        self.storage.db_max_readers = self.storage.db_max_readers.clamp(16, 4096);
        self.peers.max_connections = self.peers.max_connections.clamp(8, 512);
        normalize_bounded_string_list(&mut self.peers.manual_peers, 256);
        normalize_bounded_string_list(&mut self.peers.dns_seed_hosts, 64);
        normalize_bounded_string_list(&mut self.peers.advertise_addresses, 64);
    }
}

fn low_resource_machine() -> bool {
    let few_cores = std::thread::available_parallelism().is_ok_and(|cores| cores.get() <= 2);
    let memory = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .or_else(|| {
            std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|contents| {
                    contents.lines().find_map(|line| {
                        line.strip_prefix("MemTotal:")?
                            .split_whitespace()
                            .next()?
                            .parse::<u64>()
                            .ok()
                            .and_then(|kib| kib.checked_mul(1024))
                    })
                })
        });
    few_cores || memory.is_some_and(|bytes| bytes <= 8 * 1024 * 1024 * 1024)
}

impl ApiConfig {
    pub fn for_network(network: Network) -> Self {
        Self {
            enabled: true,
            bind: DEFAULT_API_BIND.to_string(),
            port: DEFAULT_API_PORT,
            public_read_only: true,
            admin_enabled: false,
            wallet_enabled: false,
            mining_enabled: false,
            max_response_bytes: DEFAULT_API_MAX_RESPONSE_BYTES,
            trust_loopback_proxy: false,
            cors: CorsConfig {
                allowed_origins: DEFAULT_ALLOWED_ORIGINS
                    .iter()
                    .map(|origin| (*origin).to_string())
                    .collect(),
            },
            rate_limit: RateLimitConfig {
                enabled: true,
                requests_per_minute: DEFAULT_RATE_LIMIT_RPM,
                heavy_requests_per_minute: DEFAULT_HEAVY_RATE_LIMIT_RPM,
            },
            explorer: ExplorerConfig {
                index_enabled: true,
                snapshot_enabled: true,
                network,
            },
        }
    }

    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.bind, self.port)
    }
}

impl Default for RpcAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: DEFAULT_API_BIND.to_string(),
            port: 0,
            username: ATHO_RPC_DEFAULT_USER.to_string(),
            password: ATHO_RPC_DEFAULT_PASSWORD.to_string(),
            password_hmac: None,
            cookie_auth: true,
            cookie_secret: None,
        }
    }
}

impl RpcAuthConfig {
    pub fn for_network(network: Network) -> Self {
        Self {
            // Mainnet starts with owner-only cookie authentication, never a
            // shared default password. Development-network behavior remains
            // compatible; explicit operator configuration is applied later.
            enabled: network == Network::Mainnet,
            password: if network == Network::Mainnet {
                String::new()
            } else {
                ATHO_RPC_DEFAULT_PASSWORD.to_string()
            },
            port: network.rpc_port(),
            ..Self::default()
        }
    }

    pub fn credentials_are_default(&self) -> bool {
        self.username == ATHO_RPC_DEFAULT_USER && self.password == ATHO_RPC_DEFAULT_PASSWORD
    }

    pub fn securely_configured_for_public_rpc(&self) -> bool {
        if !self.enabled {
            return false;
        }
        if self.password_hmac.is_some() {
            return true;
        }
        !self.username.trim().is_empty()
            && !self.password.trim().is_empty()
            && !self.credentials_are_default()
    }

    pub fn persisted_hashed_credential(&self) -> io::Result<Option<RpcHashedCredential>> {
        if let Some(entry) = &self.password_hmac {
            return Ok(Some(entry.clone()));
        }
        if self.enabled
            && !self.username.trim().is_empty()
            && !self.password.trim().is_empty()
            && self.password.trim() != ATHO_RPC_DEFAULT_PASSWORD
        {
            return Ok(Some(RpcHashedCredential::from_password(
                self.username.trim(),
                self.password.trim(),
            )?));
        }
        Ok(None)
    }

    pub fn verify_username_password(&self, username: &str, password: &str) -> bool {
        // Hashed-credential loading deliberately clears the legacy password.
        // An absent credential must never become a successful empty comparison.
        if password.is_empty() {
            return false;
        }
        if self.cookie_auth
            && username == ATHO_RPC_COOKIE_USER
            && self
                .cookie_secret
                .as_deref()
                .is_some_and(|secret| constant_time_eq(secret.as_bytes(), password.as_bytes()))
        {
            return true;
        }

        // Existing rpcauth entries may contain a hash of the old published
        // placeholder. Reject that submitted value on the hashed path too.
        // Cookie authentication above remains independent of password login.
        if password == ATHO_RPC_DEFAULT_PASSWORD {
            return false;
        }

        // The placeholder password is published in the source, so it never
        // authenticates, on any network. Cookie auth still works.
        if !self.username.trim().is_empty()
            && username == self.username
            && self.password != ATHO_RPC_DEFAULT_PASSWORD
            && constant_time_eq(password.as_bytes(), self.password.as_bytes())
        {
            return true;
        }

        self.password_hmac
            .as_ref()
            .is_some_and(|credential| credential.verify(username, password))
    }
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_transactions: DEFAULT_MAX_MEMPOOL_TRANSACTIONS,
            max_vbytes: DEFAULT_MAX_MEMPOOL_VBYTES,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        let db_cache_bytes = DEFAULT_DB_CACHE_BYTES;
        // Node fixtures also construct configs directly (not only from_env).
        // Honor CI's bounded initial map in tests; production defaults and
        // automatic map growth are unchanged.
        #[cfg(test)]
        let db_cache_bytes = env_u64(ATHO_DB_CACHE_BYTES_ENV, db_cache_bytes);
        Self {
            archive_mode: false,
            prune_target_bytes: DEFAULT_PRUNE_TARGET_BYTES,
            db_cache_bytes,
            db_max_readers: DEFAULT_DB_MAX_READERS,
        }
    }
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_PEER_CONNECTIONS,
            auto_port_mapping: false,
            peer_only: false,
            advertise_mode: AdvertiseMode::Off,
            manual_peers: Vec::new(),
            dns_seed_hosts: Vec::new(),
            advertise_addresses: Vec::new(),
        }
    }
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            fast_body_download: true,
            background_validation: true,
            checkpoint_anchored_sync: true,
            bootstrap_snapshot_path: String::new(),
            bootstrap_snapshot_hash: String::new(),
        }
    }
}

impl Default for WalletRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_encryption: true,
        }
    }
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_events: true,
            sync_events: true,
            block_events: true,
            peer_events: true,
            mining_events: true,
            transaction_events: true,
        }
    }
}

impl RpcHashedCredential {
    pub fn from_password(username: &str, password: &str) -> io::Result<Self> {
        if username.trim().is_empty() || password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rpc credentials require a nonempty username and password",
            ));
        }
        let mut salt = [0u8; RPCAUTH_SALT_BYTES];
        getrandom(&mut salt).map_err(|_| io::Error::other("failed to generate rpc salt"))?;
        let salt_hex = hex::encode(salt);
        let password_hmac_hex = rpc_password_hmac_hex(&salt_hex, password)?;
        Ok(Self {
            username: username.trim().to_string(),
            salt_hex,
            password_hmac_hex,
        })
    }

    pub fn parse(value: &str) -> Option<Self> {
        let (username, rest) = value.split_once(':')?;
        let (salt_hex, password_hmac_hex) = rest.split_once('$')?;
        if username.trim().is_empty()
            || salt_hex.trim().is_empty()
            || password_hmac_hex.trim().is_empty()
        {
            return None;
        }
        Some(Self {
            username: username.trim().to_string(),
            salt_hex: salt_hex.trim().to_string(),
            password_hmac_hex: password_hmac_hex.trim().to_string(),
        })
    }

    pub fn as_config_value(&self) -> String {
        format!(
            "{}:{}${}",
            self.username, self.salt_hex, self.password_hmac_hex
        )
    }

    pub fn verify(&self, username: &str, password: &str) -> bool {
        username == self.username
            && rpc_password_hmac_hex(&self.salt_hex, password)
                .map(|computed| {
                    constant_time_eq(computed.as_bytes(), self.password_hmac_hex.as_bytes())
                })
                .unwrap_or(false)
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OperatorConfigFile {
    values: BTreeMap<String, String>,
}

impl OperatorConfigFile {
    fn load_default() -> std::io::Result<Self> {
        Self::load(NodeConfig::config_file_path())
    }

    fn load(path: PathBuf) -> std::io::Result<Self> {
        match fs::read_to_string(path) {
            Ok(contents) => Ok(Self::parse(&contents)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }

    fn parse(contents: &str) -> Self {
        let mut values = BTreeMap::new();
        for line in contents.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim().trim_matches('"').to_string();
            if !key.is_empty() {
                values.insert(key, value);
            }
        }
        Self { values }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(parse_bool)
    }

    fn u16(&self, key: &str) -> Option<u16> {
        self.get(key).and_then(|value| value.parse().ok())
    }

    fn u32(&self, key: &str) -> Option<u32> {
        self.get(key).and_then(|value| value.parse().ok())
    }

    fn u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|value| value.parse().ok())
    }

    fn usize(&self, key: &str) -> Option<usize> {
        self.get(key).and_then(|value| value.parse().ok())
    }
}

fn default_mining_reward_address(network: Network) -> String {
    match network {
        Network::Regnet | Network::Prunetest => {
            let keypair = falcon::generate_from_seed(DEV_MINING_REWARD_SEED)
                .expect("deterministic dev mining reward keypair");
            address_from_public_key(network, keypair.public_key.as_bytes())
        }
        Network::Mainnet | Network::Testnet => String::new(),
    }
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(value) => parse_bool(&value).unwrap_or(default),
        Err(_) => default,
    }
}

fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .unwrap_or(default)
}

fn env_u32(key: &str, default: u32) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn bool_as_conf(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

fn bool_as_env(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

fn mib_to_bytes(mib: u64) -> u64 {
    mib.saturating_mul(1024).saturating_mul(1024)
}

fn bytes_to_mib_ceil(bytes: u64) -> u64 {
    bytes.saturating_add(1024 * 1024 - 1) / (1024 * 1024)
}

fn env_csv(key: &str, default: &[String]) -> Vec<String> {
    match std::env::var(key) {
        Ok(value) => {
            let values = parse_csv_values(&value);
            if values.is_empty() {
                default.to_vec()
            } else {
                values
            }
        }
        Err(_) => default.to_vec(),
    }
}

fn parse_csv_values(value: &str) -> Vec<String> {
    value
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn normalize_bounded_string_list(values: &mut Vec<String>, limit: usize) {
    let mut seen = std::collections::BTreeSet::new();
    values.retain_mut(|value| {
        *value = value.trim().to_string();
        !value.is_empty()
            && value.len() <= 255
            && !value.chars().any(char::is_control)
            && seen.insert(value.clone())
    });
    values.truncate(limit);
}

fn rpc_password_hmac_hex(salt_hex: &str, password: &str) -> io::Result<String> {
    type HmacSha256 = Hmac<Sha256>;

    let salt = hex::decode(salt_hex)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid rpcauth salt"))?;
    let mut mac = HmacSha256::new_from_slice(&salt)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid rpcauth key"))?;
    mac.update(password.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn atomic_write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::runtime::atomic_write_owner_only(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{acquire_global_test_lock, TestLockGuard};
    use std::ffi::OsString;

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
        _lock: TestLockGuard,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &Path) -> Self {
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

        fn clear(key: &'static str) -> Self {
            let lock = acquire_global_test_lock();
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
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
    fn published_default_rpc_password_is_rejected_for_hashed_credentials() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let mut auth = RpcAuthConfig::for_network(network);
            auth.enabled = true;
            auth.cookie_auth = true;
            auth.cookie_secret = Some(String::from("nondefault-cookie-fixture"));
            auth.password.clear();
            auth.password_hmac = Some(
                RpcHashedCredential::from_password(
                    ATHO_RPC_DEFAULT_USER,
                    ATHO_RPC_DEFAULT_PASSWORD,
                )
                .expect("legacy hashed default fixture"),
            );
            assert!(
                !auth.verify_username_password(ATHO_RPC_DEFAULT_USER, ATHO_RPC_DEFAULT_PASSWORD,),
                "hashing a published placeholder must not turn it into a valid credential"
            );
            assert!(
                auth.verify_username_password(ATHO_RPC_COOKIE_USER, "nondefault-cookie-fixture",)
            );
            auth.password_hmac = Some(
                RpcHashedCredential::from_password(
                    ATHO_RPC_DEFAULT_USER,
                    "custom-password-fixture",
                )
                .expect("custom hashed credential fixture"),
            );
            assert!(
                auth.verify_username_password(ATHO_RPC_DEFAULT_USER, "custom-password-fixture",)
            );
        }
    }

    #[test]
    fn published_default_rpc_password_never_authenticates() {
        for network in [Network::Regnet, Network::Testnet] {
            let mut auth = RpcAuthConfig::for_network(network);
            auth.enabled = true;
            auth.cookie_secret = Some(String::from("cookie-secret"));
            assert!(auth.credentials_are_default());
            assert!(
                !auth.verify_username_password(ATHO_RPC_DEFAULT_USER, ATHO_RPC_DEFAULT_PASSWORD)
            );
            assert!(auth.verify_username_password(ATHO_RPC_COOKIE_USER, "cookie-secret"));
            assert!(auth.persisted_hashed_credential().unwrap().is_none());

            auth.password = String::from("operator-chosen");
            assert!(auth.verify_username_password(ATHO_RPC_DEFAULT_USER, "operator-chosen"));
        }
    }

    #[test]
    fn mainnet_rpc_defaults_require_cookie_without_a_shared_password() {
        let auth = RpcAuthConfig::for_network(Network::Mainnet);
        assert!(auth.enabled);
        assert!(auth.cookie_auth);
        assert!(auth.password.is_empty());
        assert!(!auth.verify_username_password(ATHO_RPC_DEFAULT_USER, ATHO_RPC_DEFAULT_PASSWORD));
        assert!(!auth.verify_username_password(ATHO_RPC_COOKIE_USER, ""));
        let text = NodeConfig::new(Network::Mainnet)
            .to_operator_config_text()
            .unwrap();
        assert!(text.contains("rpcauth=1\n"));
        assert!(text.contains("rpccookieauth=1\n"));
    }

    #[test]
    fn defaults_match_public_read_only_api_profile() {
        let config = NodeConfig::new(Network::Testnet);
        assert_eq!(config.network, Network::Testnet);
        assert!(config.api.enabled);
        assert_eq!(config.api.bind, "127.0.0.1");
        assert_eq!(config.api.port, 8080);
        assert!(config.api.public_read_only);
        assert!(!config.api.admin_enabled);
        assert!(!config.api.wallet_enabled);
        assert!(!config.api.mining_enabled);
        assert_eq!(config.api.max_response_bytes, 1_048_576);
        assert_eq!(config.rpc_bind_address(), "127.0.0.1:9110");
        assert_eq!(
            config.api.cors.allowed_origins,
            vec![
                "https://atho.io".to_string(),
                "https://www.atho.io".to_string()
            ]
        );
        assert_eq!(config.api.rate_limit.requests_per_minute, 180);
        assert_eq!(config.api.rate_limit.heavy_requests_per_minute, 90);
        assert_eq!(config.api.bind_address(), "127.0.0.1:8080");
        assert!(config.api.explorer.index_enabled);
        assert!(config.api.explorer.snapshot_enabled);
    }

    #[test]
    fn env_overrides_api_defaults() {
        std::env::set_var("ATHO_API_ENABLED", "false");
        std::env::set_var("ATHO_API_BIND", "0.0.0.0");
        std::env::set_var("ATHO_API_PORT", "18080");
        std::env::set_var(
            "ATHO_API_ALLOWED_ORIGINS",
            "https://example.com,https://atho.io",
        );
        std::env::set_var("ATHO_API_RATE_LIMIT_RPM", "42");
        std::env::set_var("ATHO_API_HEAVY_RATE_LIMIT_RPM", "7");
        std::env::set_var("ATHO_API_MAX_RESPONSE_BYTES", "2048");
        std::env::set_var("ATHO_EXPLORER_SNAPSHOT_ENABLED", "false");
        let config = NodeConfig::from_env(Network::Regnet);
        std::env::remove_var("ATHO_API_ENABLED");
        std::env::remove_var("ATHO_API_BIND");
        std::env::remove_var("ATHO_API_PORT");
        std::env::remove_var("ATHO_API_ALLOWED_ORIGINS");
        std::env::remove_var("ATHO_API_RATE_LIMIT_RPM");
        std::env::remove_var("ATHO_API_HEAVY_RATE_LIMIT_RPM");
        std::env::remove_var("ATHO_API_MAX_RESPONSE_BYTES");
        std::env::remove_var("ATHO_EXPLORER_SNAPSHOT_ENABLED");

        assert!(!config.api.enabled);
        assert_eq!(config.api.bind, "0.0.0.0");
        assert_eq!(config.api.port, 18080);
        assert_eq!(
            config.api.cors.allowed_origins,
            vec![
                "https://example.com".to_string(),
                "https://atho.io".to_string()
            ]
        );
        assert_eq!(config.api.rate_limit.requests_per_minute, 42);
        assert_eq!(config.api.rate_limit.heavy_requests_per_minute, 7);
        assert_eq!(config.api.max_response_bytes, 2048);
        assert!(!config.api.explorer.snapshot_enabled);
    }

    #[test]
    fn mining_reward_address_defaults_to_dev_only_networks() {
        assert!(NodeConfig::new(Network::Mainnet)
            .mining_reward_address
            .is_empty());
        assert!(NodeConfig::new(Network::Testnet)
            .mining_reward_address
            .is_empty());
        assert!(!NodeConfig::new(Network::Regnet)
            .mining_reward_address
            .is_empty());
        assert!(!NodeConfig::new(Network::Prunetest)
            .mining_reward_address
            .is_empty());
    }

    #[test]
    fn wrong_network_configured_mining_reward_address_is_ignored() {
        let wrong_network_address = default_mining_reward_address(Network::Regnet);
        let path = std::env::temp_dir().join(format!(
            "atho-conf-test-{}-{}.conf",
            std::process::id(),
            "wrong-network-reward"
        ));
        fs::write(
            &path,
            format!("miningrewardaddress={wrong_network_address}\n"),
        )
        .expect("write config");
        let _conf = EnvVarGuard::set_path(ATHO_CONF_FILE_ENV, &path);
        let _env_reward = EnvVarGuard::clear("ATHO_MINING_REWARD_ADDRESS");

        let config = NodeConfig::from_env(Network::Testnet);

        let _ = fs::remove_file(&path);
        assert!(config.mining_reward_address.is_empty());
    }

    #[test]
    fn wrong_network_env_mining_reward_address_is_reset_to_selected_network() {
        let wrong_network_address = default_mining_reward_address(Network::Regnet);
        let expected_address = default_mining_reward_address(Network::Prunetest);
        let _conf = EnvVarGuard::clear(ATHO_CONF_FILE_ENV);
        let _env_reward =
            EnvVarGuard::set_value("ATHO_MINING_REWARD_ADDRESS", &wrong_network_address);

        let config = NodeConfig::from_env(Network::Prunetest);

        assert_eq!(config.mining_reward_address, expected_address);
        assert_ne!(config.mining_reward_address, wrong_network_address);
    }

    #[test]
    fn operator_config_file_overrides_node_tunables() {
        let rpcauth = format!(
            "operator:00112233445566778899aabbccddeeff${}",
            rpc_password_hmac_hex("00112233445566778899aabbccddeeff", "secret")
                .expect("rpcauth hmac")
        );
        let path = std::env::temp_dir().join(format!(
            "atho-conf-test-{}-{}.conf",
            std::process::id(),
            "node-tunables"
        ));
        fs::write(
            &path,
            format!(
                "\
rpcuser=operator
rpcauth={rpcauth}
rpccookieauth=0
rpcbind=127.0.0.2
rpcport=18100
miningrewardaddress=AExampleRewardAddress
maxmempool=96
maxmempooltx=12345
prune=2048
dbcache=768
dbmaxreaders=256
maxconnections=64
peeronly=1
peers=node1.example.org:56000,203.0.113.5:56000
dnsseeds=seed1.example.org,seed2.example.org
advertiseaddr=node.example.org:56000
fastsync=0
backgroundvalidation=0
checkpointsync=1
desktopnotifications=1
notifynode=0
notifysync=1
notifyblocks=0
notifypeers=1
notifymining=0
notifytransactions=1
wallet=0
walletrequireencryption=1
"
            ),
        )
        .expect("write config");
        let _conf = EnvVarGuard::set_path(ATHO_CONF_FILE_ENV, &path);
        // This fixture tests file configuration without an environment override.
        // CI may set a smaller initial database cache for temporary databases.
        let _cache = EnvVarGuard::clear("ATHO_DB_CACHE_BYTES");
        let config = NodeConfig::from_env(Network::Mainnet);
        let _ = fs::remove_file(&path);

        assert!(config.rpc_auth.enabled);
        assert_eq!(config.rpc_auth.username, "operator");
        assert!(config.rpc_auth.password.is_empty());
        assert!(config.rpc_auth.password_hmac.is_some());
        assert!(!config.rpc_auth.cookie_auth);
        assert_eq!(config.rpc_bind_address(), "127.0.0.2:18100");
        assert_eq!(config.mining_reward_address, "AExampleRewardAddress");
        assert_eq!(config.mempool.max_vbytes, 96 * 1024 * 1024);
        assert_eq!(config.mempool.max_transactions, 12_345);
        assert_eq!(
            config.storage.prune_target_bytes,
            DEFAULT_PRUNE_TARGET_BYTES
        );
        assert_eq!(config.storage.db_cache_bytes, 768 * 1024 * 1024);
        assert_eq!(config.storage.db_max_readers, 256);
        assert_eq!(config.peers.max_connections, 64);
        assert!(config.peers.peer_only);
        assert_eq!(config.peers.manual_peers.len(), 2);
        assert_eq!(config.peers.dns_seed_hosts.len(), 2);
        assert_eq!(
            config.peers.advertise_addresses,
            vec!["node.example.org:56000"]
        );
        assert!(!config.sync.fast_body_download);
        assert!(!config.sync.background_validation);
        assert!(config.sync.checkpoint_anchored_sync);
        assert!(config.notifications.enabled);
        assert!(!config.notifications.node_events);
        assert!(config.notifications.sync_events);
        assert!(!config.notifications.block_events);
        assert!(config.notifications.peer_events);
        assert!(!config.notifications.mining_events);
        assert!(config.notifications.transaction_events);
        assert!(!config.wallet.enabled);
        assert!(config.wallet.require_encryption);
    }

    #[test]
    fn operator_config_text_uses_hashed_rpcauth_and_no_plaintext_password() {
        let mut config = NodeConfig::new(Network::Mainnet);
        config.rpc_auth.enabled = true;
        config.rpc_auth.username = String::from("operator");
        config.rpc_auth.password = String::from("secret");
        let text = config.to_operator_config_text().expect("config text");
        assert!(text.contains("rpcuser=operator"));
        assert!(text.contains("rpcauth=operator:"));
        assert!(text.contains("rpccookieauth=1"));
        assert!(text.contains("miningrewardaddress="));
        assert!(text.contains("peers=\n"));
        assert!(text.contains("peeronly=0"));
        assert!(text.contains("dnsseeds=\n"));
        assert!(text.contains("advertiseaddr=\n"));
        assert!(text.contains("desktopnotifications=0"));
        assert!(text.contains("notifynode=1"));
        assert!(text.contains("notifysync=1"));
        assert!(text.contains("notifyblocks=1"));
        assert!(text.contains("notifypeers=1"));
        assert!(text.contains("notifymining=1"));
        assert!(text.contains("notifytransactions=1"));
        assert!(!text.contains("rpcpassword="));
    }

    #[test]
    fn port_mapping_is_opt_in_and_round_trips_through_operator_config() {
        let mut config = NodeConfig::new(Network::Testnet);
        assert!(!config.peers.auto_port_mapping);
        assert_eq!(config.peers.advertise_mode, AdvertiseMode::Off);
        assert!(config
            .to_operator_config_text()
            .expect("default config")
            .contains("portmapping=0"));
        assert!(config
            .to_operator_config_text()
            .expect("default config")
            .contains("advertisemode=off"));

        config.apply_file_overrides(&OperatorConfigFile::parse(
            "portmapping=1\nadvertisemode=auto\n",
        ));
        assert!(config.peers.auto_port_mapping);
        assert_eq!(config.peers.advertise_mode, AdvertiseMode::Auto);
        assert!(config
            .to_operator_config_text()
            .expect("enabled config")
            .contains("portmapping=1"));
    }

    #[test]
    fn process_overrides_do_not_freeze_live_notification_preferences() {
        let _notifications = EnvVarGuard::clear("ATHO_DESKTOP_NOTIFICATIONS");
        let mut config = NodeConfig::new(Network::Regnet);
        config.notifications.enabled = true;

        config.apply_process_overrides();

        assert!(std::env::var_os("ATHO_DESKTOP_NOTIFICATIONS").is_none());
    }

    #[test]
    fn ensure_operator_config_file_creates_missing_file_once() {
        let path = std::env::temp_dir().join(format!(
            "atho-conf-test-{}-{}.conf",
            std::process::id(),
            "ensure-create"
        ));
        let _ = fs::remove_file(&path);
        let _conf = EnvVarGuard::set_path(ATHO_CONF_FILE_ENV, &path);

        let config = NodeConfig::new(Network::Testnet);
        assert!(config.ensure_operator_config_file().expect("create config"));
        assert!(!config
            .ensure_operator_config_file()
            .expect("preserve existing config"));
        let text = fs::read_to_string(&path).expect("read config");

        let _ = fs::remove_file(&path);

        assert!(text.contains("network=testnet"));
        assert!(text.contains("miningrewardaddress="));
    }

    #[test]
    fn hashed_rpc_auth_verifies_expected_password() {
        let salt_hex = "00112233445566778899aabbccddeeff";
        let credential = RpcHashedCredential {
            username: String::from("operator"),
            salt_hex: String::from(salt_hex),
            password_hmac_hex: rpc_password_hmac_hex(salt_hex, "secret").expect("hmac"),
        };
        assert!(credential.verify("operator", "secret"));
        assert!(!credential.verify("operator", "wrong"));
        assert!(!credential.verify("other", "secret"));
    }

    #[test]
    fn rpc_auth_verifies_cookie_and_legacy_password_without_prefix_acceptance() {
        let mut auth = RpcAuthConfig::for_network(Network::Regnet);
        auth.enabled = true;
        auth.cookie_auth = true;
        auth.cookie_secret = Some(String::from("cookie-secret"));
        auth.username = String::from("operator");
        auth.password = String::from("legacy-secret");

        assert!(auth.verify_username_password(ATHO_RPC_COOKIE_USER, "cookie-secret"));
        assert!(!auth.verify_username_password(ATHO_RPC_COOKIE_USER, "cookie"));
        assert!(auth.verify_username_password("operator", "legacy-secret"));
        assert!(!auth.verify_username_password("operator", "legacy"));
        assert!(!auth.verify_username_password("operator", "legacy-secret-extra"));
    }

    #[test]
    fn hashed_rpc_auth_rejects_empty_plaintext_fallback() {
        let mut auth = RpcAuthConfig::for_network(Network::Regnet);
        auth.enabled = true;
        auth.username = String::from("operator");
        auth.password.clear();
        auth.password_hmac = Some(
            RpcHashedCredential::from_password("operator", "correct-password").expect("credential"),
        );
        assert!(!auth.verify_username_password("operator", ""));
        assert!(!auth.verify_username_password("operator", "incorrect"));
        assert!(auth.verify_username_password("operator", "correct-password"));
    }

    #[test]
    fn empty_rpc_password_and_empty_cookie_are_not_credentials() {
        let mut auth = RpcAuthConfig::for_network(Network::Regnet);
        auth.enabled = true;
        auth.password.clear();
        auth.cookie_auth = true;
        auth.cookie_secret = Some(String::new());
        assert!(!auth.verify_username_password(&auth.username, ""));
        assert!(!auth.verify_username_password(ATHO_RPC_COOKIE_USER, ""));
        assert!(RpcHashedCredential::from_password("operator", "").is_err());
        assert!(RpcHashedCredential::from_password("  ", "secret").is_err());
    }

    #[test]
    fn rpc_config_debug_redacts_password_and_cookie() {
        let mut auth = RpcAuthConfig::for_network(Network::Regnet);
        auth.password = "do-not-log-password".into();
        auth.cookie_secret = Some("do-not-log-cookie".into());
        let debug = format!("{auth:?}");
        assert!(!debug.contains("do-not-log-password"));
        assert!(!debug.contains("do-not-log-cookie"));
    }
}

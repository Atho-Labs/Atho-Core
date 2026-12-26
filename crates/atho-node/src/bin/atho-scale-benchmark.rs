#![forbid(unsafe_code)]
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Reproducible large-state benchmark and correctness harness.

use atho_core::block::{merkle_root, witness_root, Block, BlockHeader};
use atho_core::consensus::{rules, subsidy};
use atho_core::constants::{MAX_REORG_DEPTH_BLOCKS, PRUNE_DEPTH_BLOCKS, TARGET_BLOCK_TIME_SECONDS};
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::transaction::{Transaction, TxInput, TxOutput};
use atho_node::config::{DEFAULT_MAX_MEMPOOL_TRANSACTIONS, DEFAULT_MAX_MEMPOOL_VBYTES};
use atho_node::mempool::{Mempool, MempoolEntry, MempoolLimits};
use atho_node::miner::Miner;
use atho_node::node::Node;
use atho_node::sync::NodeSync;
use atho_p2p::protocol::{
    Hash48, MessagePayload, NetworkMessage, VersionMessage, LOCAL_NODE_SERVICES,
};
use atho_storage::chainstate::{ChainSelectionOutcome, Chainstate};
use atho_storage::db::{ChainstateSnapshot, Database};
use atho_storage::path::ATHO_DATA_DIR_ENV;
use atho_storage::utxo::{UtxoEntry, UtxoSet};
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NETWORK: Network = Network::Regnet;

#[derive(Debug, Clone, Copy)]
struct ScaleProfile {
    name: &'static str,
    utxos: usize,
    lookup_samples: usize,
    mempool_transactions: usize,
    peers: usize,
    chain_blocks: usize,
    reorg_depth: usize,
}

impl ScaleProfile {
    fn named(name: &str) -> Result<Self, String> {
        match name {
            "smoke" => Ok(Self {
                name: "smoke",
                utxos: 10_000,
                lookup_samples: 25_000,
                mempool_transactions: 1_000,
                peers: 32,
                chain_blocks: 128,
                reorg_depth: 32,
            }),
            "local" => Ok(Self {
                name: "local",
                utxos: 1_000_000,
                lookup_samples: 250_000,
                mempool_transactions: DEFAULT_MAX_MEMPOOL_TRANSACTIONS,
                peers: 400,
                chain_blocks: 10_000,
                reorg_depth: 1_000,
            }),
            "production" => Ok(Self {
                name: "production",
                utxos: 10_000_000,
                lookup_samples: 1_000_000,
                mempool_transactions: DEFAULT_MAX_MEMPOOL_TRANSACTIONS,
                peers: 400,
                chain_blocks: 210_240,
                reorg_depth: MAX_REORG_DEPTH_BLOCKS as usize,
            }),
            _ => Err(format!(
                "unknown profile {name}; use smoke, local, or production"
            )),
        }
    }
}

#[derive(Debug, Clone)]
struct Cli {
    profile: ScaleProfile,
    data_dir: Option<PathBuf>,
    output: Option<PathBuf>,
    keep_data: bool,
}

#[derive(Debug, Clone)]
struct Metric {
    scenario: &'static str,
    operation: &'static str,
    items: usize,
    elapsed: Duration,
    detail: String,
}

struct SnapshotArtifact {
    bytes: Vec<u8>,
    height: u64,
    tip_hash: [u8; 48],
    utxo_count: usize,
}

struct EnvironmentGuard {
    key: &'static str,
    previous: Option<OsString>,
}

impl EnvironmentGuard {
    fn set_path(key: &'static str, value: &Path) -> Self {
        let previous = env::var_os(key);
        env::set_var(key, value);
        Self { key, previous }
    }

    fn set_value(key: &'static str, value: &str) -> Self {
        let previous = env::var_os(key);
        env::set_var(key, value);
        Self { key, previous }
    }
}

impl Drop for EnvironmentGuard {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            env::set_var(self.key, previous);
        } else {
            env::remove_var(self.key);
        }
    }
}

struct BenchmarkRoot {
    path: PathBuf,
    keep: bool,
}

impl Drop for BenchmarkRoot {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("scale benchmark failed: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = parse_cli(&env::args().skip(1).collect::<Vec<_>>())?;
    validate_profile(cli.profile)?;
    let root = prepare_root(&cli)?;
    let root_guard = BenchmarkRoot {
        path: root.clone(),
        keep: cli.keep_data,
    };
    let total_start = Instant::now();
    let mut metrics = Vec::new();

    eprintln!("[scale] UTXO storage: {} entries", cli.profile.utxos);
    bench_utxo_storage(&root, cli.profile, &mut metrics)?;

    eprintln!(
        "[scale] mempool indexes: {} transactions",
        cli.profile.mempool_transactions
    );
    bench_mempool(cli.profile, &mut metrics)?;

    eprintln!("[scale] peer sessions: {} handshakes", cli.profile.peers);
    bench_peer_sessions(cli.profile, &mut metrics)?;

    eprintln!(
        "[scale] long chain: {} fully validated blocks",
        cli.profile.chain_blocks
    );
    let snapshot = bench_long_chain(&root, cli.profile, &mut metrics)?;

    eprintln!("[scale] persisted snapshot import and restart");
    bench_snapshot_import(&root, snapshot, &mut metrics)?;

    eprintln!(
        "[scale] persisted reorg: depth {} plus one replacement block",
        cli.profile.reorg_depth
    );
    bench_persisted_reorg(&root, cli.profile, &mut metrics)?;

    let elapsed = total_start.elapsed();
    let report = render_report(&cli, &root, &metrics, elapsed);
    if let Some(output) = &cli.output {
        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        fs::write(output, &report).map_err(|err| err.to_string())?;
        println!("scale benchmark report written to {}", output.display());
    } else {
        print!("{report}");
    }
    if cli.keep_data {
        println!("scale benchmark data retained at {}", root.display());
    }
    drop(root_guard);
    Ok(())
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    let mut profile_name = String::from("smoke");
    let mut data_dir = None;
    let mut output = None;
    let mut keep_data = false;
    let mut overrides = Vec::<(&str, usize)>::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            "--profile" => {
                profile_name = required_value(args, index, "profile")?.to_owned();
                index += 2;
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(required_value(args, index, "data-dir")?));
                index += 2;
            }
            "--output" => {
                output = Some(PathBuf::from(required_value(args, index, "output")?));
                index += 2;
            }
            "--keep-data" => {
                keep_data = true;
                index += 1;
            }
            flag @ ("--utxos"
            | "--lookup-samples"
            | "--mempool-transactions"
            | "--peers"
            | "--chain-blocks"
            | "--reorg-depth") => {
                let value = required_value(args, index, &flag[2..])?
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {} value", &flag[2..]))?;
                overrides.push((flag, value));
                index += 2;
            }
            other => return Err(format!("unrecognized argument {other}")),
        }
    }

    let mut profile = ScaleProfile::named(&profile_name)?;
    let has_overrides = !overrides.is_empty();
    for (flag, value) in overrides {
        match flag {
            "--utxos" => profile.utxos = value,
            "--lookup-samples" => profile.lookup_samples = value,
            "--mempool-transactions" => profile.mempool_transactions = value,
            "--peers" => profile.peers = value,
            "--chain-blocks" => profile.chain_blocks = value,
            "--reorg-depth" => profile.reorg_depth = value,
            _ => unreachable!("override parser only stores known flags"),
        }
    }
    if has_overrides {
        profile.name = "custom";
    }
    Ok(Cli {
        profile,
        data_dir,
        output,
        keep_data,
    })
}

fn required_value<'a>(args: &'a [String], index: usize, name: &str) -> Result<&'a str, String> {
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("missing {name} value"))
}

fn validate_profile(profile: ScaleProfile) -> Result<(), String> {
    if profile.utxos == 0
        || profile.lookup_samples == 0
        || profile.mempool_transactions == 0
        || profile.peers == 0
        || profile.chain_blocks == 0
        || profile.reorg_depth == 0
    {
        return Err(String::from("all scale counts must be at least one"));
    }
    if profile.mempool_transactions > DEFAULT_MAX_MEMPOOL_TRANSACTIONS {
        return Err(format!(
            "mempool-transactions exceeds the production cap of {DEFAULT_MAX_MEMPOOL_TRANSACTIONS}"
        ));
    }
    if profile.peers > 410 {
        return Err(String::from(
            "peers exceeds the maximum 410 inbound sessions allowed by the 512-connection cap",
        ));
    }
    if profile.reorg_depth > MAX_REORG_DEPTH_BLOCKS as usize {
        return Err(format!(
            "reorg-depth exceeds the consensus-policy maximum of {MAX_REORG_DEPTH_BLOCKS}"
        ));
    }
    if profile.chain_blocks > u32::MAX as usize || profile.reorg_depth >= u32::MAX as usize {
        return Err(String::from(
            "block count exceeds the coinbase height commitment",
        ));
    }
    Ok(())
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  atho-scale-benchmark [--profile smoke|local|production]");
    eprintln!("    [--utxos N] [--lookup-samples N] [--mempool-transactions N]");
    eprintln!("    [--peers N] [--chain-blocks N] [--reorg-depth N]");
    eprintln!("    [--data-dir PATH] [--output REPORT.md] [--keep-data]");
}

fn prepare_root(cli: &Cli) -> Result<PathBuf, String> {
    let path = cli.data_dir.clone().unwrap_or_else(|| {
        env::temp_dir().join(format!(
            "atho-scale-benchmark-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    });
    if path.exists() {
        return Err(format!(
            "benchmark data directory already exists: {}; choose a new scratch path",
            path.display()
        ));
    }
    fs::create_dir_all(&path).map_err(|err| err.to_string())?;
    Ok(path)
}

fn bench_utxo_storage(
    root: &Path,
    profile: ScaleProfile,
    metrics: &mut Vec<Metric>,
) -> Result<(), String> {
    let start = Instant::now();
    let mut set = UtxoSet::new(NETWORK);
    for index in 0..profile.utxos {
        set.insert(synthetic_utxo(index))
            .map_err(|err| err.to_string())?;
        report_progress("utxo-build", index + 1, profile.utxos);
    }
    let build_elapsed = start.elapsed();
    if set.len() != profile.utxos {
        return Err(format!("UTXO build count mismatch: {}", set.len()));
    }
    metrics.push(Metric {
        scenario: "utxo",
        operation: "build_btree",
        items: profile.utxos,
        elapsed: build_elapsed,
        detail: format!(
            "count={} peak_rss={}",
            set.len(),
            format_kib(process_peak_rss_kib())
        ),
    });

    let start = Instant::now();
    let mut checksum = 0u64;
    for sample in 0..profile.lookup_samples {
        let index = deterministic_sample_index(sample, profile.utxos);
        let entry = set
            .get(synthetic_id(0x55, index), 0)
            .ok_or_else(|| format!("missing sampled UTXO {index}"))?;
        checksum ^= entry.value_atoms.rotate_left((sample % 63) as u32);
    }
    metrics.push(Metric {
        scenario: "utxo",
        operation: "random_lookup",
        items: profile.lookup_samples,
        elapsed: start.elapsed(),
        detail: format!("checksum={checksum:016x}"),
    });

    let start = Instant::now();
    let entries = set.entries().cloned().collect::<Vec<_>>();
    let materialize_elapsed = start.elapsed();
    drop(set);
    metrics.push(Metric {
        scenario: "utxo",
        operation: "materialize_snapshot",
        items: entries.len(),
        elapsed: materialize_elapsed,
        detail: String::from("deterministic BTreeMap iteration"),
    });

    let storage_root = root.join("utxo-storage");
    fs::create_dir_all(&storage_root).map_err(|err| err.to_string())?;
    let _data_dir = EnvironmentGuard::set_path(ATHO_DATA_DIR_ENV, &storage_root);
    let database = Database::open(NETWORK).map_err(|err| err.to_string())?;
    let storage_tuning = database.runtime_tuning();
    let genesis = genesis::genesis_state(NETWORK);
    let genesis_block = genesis.block;
    let snapshot = ChainstateSnapshot {
        height: 0,
        tip_hash: genesis.block_hash,
        tip_header: Some(genesis_block.header.clone()),
        adaptive_block_limit: atho_core::consensus::block_size::initial_limit_state(),
    };
    let start = Instant::now();
    database
        .replace_chainstate(&snapshot, &entries, std::slice::from_ref(&genesis_block))
        .map_err(|err| err.to_string())?;
    metrics.push(Metric {
        scenario: "utxo",
        operation: "lmdb_atomic_save",
        items: entries.len(),
        elapsed: start.elapsed(),
        detail: format!(
            "disk={} map_size={} max_readers={}",
            format_bytes(directory_size(&storage_root)?),
            format_bytes(storage_tuning.map_size_bytes as u64),
            storage_tuning.max_readers
        ),
    });

    let start = Instant::now();
    let loaded = database.load_utxos().map_err(|err| err.to_string())?;
    let load_elapsed = start.elapsed();
    if loaded.len() != profile.utxos
        || !loaded
            .iter()
            .any(|entry| entry.txid == synthetic_id(0x55, 0))
        || !loaded
            .iter()
            .any(|entry| entry.txid == synthetic_id(0x55, profile.utxos - 1))
    {
        return Err(String::from(
            "LMDB UTXO reload failed count or boundary checks",
        ));
    }
    metrics.push(Metric {
        scenario: "utxo",
        operation: "lmdb_load",
        items: loaded.len(),
        elapsed: load_elapsed,
        detail: format!(
            "count={} boundary_samples=ok map_size={} max_readers={}",
            loaded.len(),
            format_bytes(storage_tuning.map_size_bytes as u64),
            storage_tuning.max_readers
        ),
    });
    Ok(())
}

fn bench_mempool(profile: ScaleProfile, metrics: &mut Vec<Metric>) -> Result<(), String> {
    let limits = MempoolLimits {
        max_transactions: profile.mempool_transactions,
        max_vbytes: DEFAULT_MAX_MEMPOOL_VBYTES,
        ..MempoolLimits::default()
    };
    let mut mempool = Mempool::with_limits(limits);
    let start = Instant::now();
    for index in 0..profile.mempool_transactions {
        let entry = MempoolEntry::new(synthetic_mempool_transaction(index), 600 + index as u64);
        mempool
            .dev_insert_prevalidated(entry)
            .map_err(|err| format!("prevalidated mempool insert {index}: {err}"))?;
        report_progress("mempool-fill", index + 1, profile.mempool_transactions);
    }
    let fill_elapsed = start.elapsed();
    if mempool.len() != profile.mempool_transactions {
        return Err(format!("mempool count mismatch: {}", mempool.len()));
    }
    let overflow = MempoolEntry::new(
        synthetic_mempool_transaction(profile.mempool_transactions),
        1_000,
    );
    if mempool.dev_insert_prevalidated(overflow).is_ok() {
        return Err(String::from(
            "mempool accepted a transaction above its configured cap",
        ));
    }
    metrics.push(Metric {
        scenario: "mempool",
        operation: "fill_indexes",
        items: mempool.len(),
        elapsed: fill_elapsed,
        detail: format!(
            "vbytes={} raw_bytes={} cap_rejection=ok peak_rss={}",
            mempool.total_vbytes(),
            mempool.total_raw_bytes(),
            format_kib(process_peak_rss_kib())
        ),
    });

    let start = Instant::now();
    let ordered_count = mempool.ordered_entries_iter().count();
    let ordered_elapsed = start.elapsed();
    if ordered_count != profile.mempool_transactions {
        return Err(String::from("mempool mining-order index lost entries"));
    }
    metrics.push(Metric {
        scenario: "mempool",
        operation: "ordered_scan",
        items: ordered_count,
        elapsed: ordered_elapsed,
        detail: String::from("fee order count verified"),
    });

    let start = Instant::now();
    let fingerprint = mempool.fingerprint(NETWORK);
    let cold = start.elapsed();
    let start = Instant::now();
    let cached = mempool.fingerprint(NETWORK);
    let warm = start.elapsed();
    if fingerprint != cached {
        return Err(String::from("mempool fingerprint cache mismatch"));
    }
    metrics.push(Metric {
        scenario: "mempool",
        operation: "fingerprint_cold",
        items: mempool.len(),
        elapsed: cold,
        detail: format!("digest={}", hex::encode(fingerprint)),
    });
    metrics.push(Metric {
        scenario: "mempool",
        operation: "fingerprint_cached",
        items: mempool.len(),
        elapsed: warm,
        detail: String::from("cached digest matched"),
    });
    Ok(())
}

fn bench_peer_sessions(profile: ScaleProfile, metrics: &mut Vec<Metric>) -> Result<(), String> {
    let total_connections = profile.peers.saturating_mul(5).div_ceil(4).clamp(8, 512);
    let inbound_limit = total_connections.saturating_sub(total_connections / 5);
    if inbound_limit < profile.peers {
        return Err(format!(
            "peer request {} exceeds derived inbound limit {inbound_limit}",
            profile.peers
        ));
    }
    let connections_guard =
        EnvironmentGuard::set_value("ATHO_MAX_PEER_CONNECTIONS", &total_connections.to_string());
    let mut node_config = atho_node::config::NodeConfig::new(NETWORK);
    node_config.peers.max_connections = total_connections;
    let mut node = Node::new(node_config);
    let effective_inbound_limit = atho_p2p::config::network_params(NETWORK)
        .limits
        .max_inbound_peers;
    eprintln!(
        "[scale] peer limits: total={} inbound={effective_inbound_limit}",
        total_connections
    );
    if effective_inbound_limit < profile.peers {
        return Err(format!(
            "runtime peer limit override failed: requested={} effective_inbound={effective_inbound_limit}",
            profile.peers
        ));
    }
    let mut sync = NodeSync::new(NETWORK);
    sync.prime(&node);
    let remote_version = NetworkMessage::new(
        NETWORK,
        MessagePayload::Version(VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: atho_p2p::config::MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: current_unix() as i64,
            network: NETWORK,
            user_agent: atho_core::version::user_agent("Atho-Scale-Benchmark"),
            best_height: node.height(),
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(NETWORK)),
            tip_hash: Hash48::from(node.tip_hash()),
            chainwork: Hash48::from(node.chainwork_bytes()),
        }),
    );
    let start = Instant::now();
    for index in 0..profile.peers {
        let peer = format!("scale-peer-{index:04}");
        sync.accept_inbound(peer.clone())
            .map_err(|err| format!("accept {peer}: {err}"))?;
        let _ = sync
            .receive(&peer, remote_version.clone(), &mut node)
            .map_err(|err| format!("version {peer}: {err}"))?;
        let _ = sync
            .receive(
                &peer,
                NetworkMessage::new(NETWORK, MessagePayload::Verack),
                &mut node,
            )
            .map_err(|err| format!("verack {peer}: {err}"))?;
        report_progress("peer-handshake", index + 1, profile.peers);
    }
    let handshake_elapsed = start.elapsed();
    let snapshots = sync.connections().peer_snapshots();
    let ready = snapshots
        .iter()
        .filter(|snapshot| snapshot.handshake_ready)
        .count();
    let summary = sync.peer_sync_inconsistency_summary();
    if snapshots.len() != profile.peers
        || ready != profile.peers
        || summary.healthy_sync_peer_count != profile.peers
    {
        return Err(format!(
            "peer readiness mismatch sessions={} ready={} healthy={}",
            snapshots.len(),
            ready,
            summary.healthy_sync_peer_count
        ));
    }
    metrics.push(Metric {
        scenario: "peers",
        operation: "version_verack",
        items: ready,
        elapsed: handshake_elapsed,
        detail: format!(
            "sessions={} healthy={} inbound_limit={inbound_limit}",
            snapshots.len(),
            summary.healthy_sync_peer_count
        ),
    });

    let start = Instant::now();
    for peer in snapshots
        .iter()
        .map(|snapshot| snapshot.remote_addr.as_str())
    {
        if sync
            .disconnect_peer(peer, String::from("scale benchmark teardown"), &node)
            .is_none()
        {
            return Err(format!("failed to disconnect {peer}"));
        }
    }
    let disconnect_elapsed = start.elapsed();
    if sync.connections().peer_count() != 0 {
        return Err(String::from("peer teardown left live sessions"));
    }
    metrics.push(Metric {
        scenario: "peers",
        operation: "disconnect_all",
        items: snapshots.len(),
        elapsed: disconnect_elapsed,
        detail: String::from("remaining_sessions=0"),
    });
    drop(connections_guard);
    Ok(())
}

fn bench_long_chain(
    root: &Path,
    profile: ScaleProfile,
    metrics: &mut Vec<Metric>,
) -> Result<SnapshotArtifact, String> {
    let persisted = profile.chain_blocks as u64 > PRUNE_DEPTH_BLOCKS;
    let long_chain_root = root.join("long-chain-donor");
    let data_dir_guard = if persisted {
        fs::create_dir_all(&long_chain_root).map_err(|err| err.to_string())?;
        Some(EnvironmentGuard::set_path(
            ATHO_DATA_DIR_ENV,
            &long_chain_root,
        ))
    } else {
        None
    };
    let mut state = if persisted {
        Chainstate::try_load_or_new(NETWORK).map_err(|err| err.to_string())?
    } else {
        Chainstate::new(NETWORK)
    };
    let miner = Miner::new(available_workers());
    let elapsed = extend_chain(
        &mut state,
        &miner,
        profile.chain_blocks,
        [0x31; 32],
        "long-chain",
    )?;
    if state.height != profile.chain_blocks as u64
        || state.utxo_count() != profile.chain_blocks.saturating_add(1)
    {
        return Err(format!(
            "long-chain state mismatch height={} utxos={}",
            state.height,
            state.utxo_count()
        ));
    }
    metrics.push(Metric {
        scenario: "chain",
        operation: "mine_validate_connect",
        items: profile.chain_blocks,
        elapsed,
        detail: format!(
            "height={} utxos={} tip={} storage={}",
            state.height,
            state.utxo_count(),
            short_hash(state.tip_hash),
            if persisted { "persisted" } else { "in_memory" }
        ),
    });

    let start = Instant::now();
    let bundle = state
        .export_snapshot_bundle()
        .map_err(|err| err.to_string())?;
    let export_elapsed = start.elapsed();
    if bundle.blocks.len() != profile.chain_blocks.saturating_add(1)
        || bundle.utxos.len() != profile.chain_blocks.saturating_add(1)
    {
        return Err(String::from("snapshot export count mismatch"));
    }
    metrics.push(Metric {
        scenario: "snapshot",
        operation: "export_bundle",
        items: bundle.blocks.len(),
        elapsed: export_elapsed,
        detail: format!(
            "blocks={} utxos={}",
            bundle.blocks.len(),
            bundle.utxos.len()
        ),
    });

    let height = bundle.snapshot.height;
    let tip_hash = bundle.snapshot.tip_hash;
    let utxo_count = bundle.utxos.len();
    let start = Instant::now();
    let bytes = bincode::serialize(&bundle).map_err(|err| err.to_string())?;
    metrics.push(Metric {
        scenario: "snapshot",
        operation: "encode_bundle",
        items: bundle.blocks.len(),
        elapsed: start.elapsed(),
        detail: format!(
            "bytes={} sha3_384={}",
            bytes.len(),
            hex::encode(sha3_384(&bytes))
        ),
    });
    drop(state);
    drop(data_dir_guard);
    Ok(SnapshotArtifact {
        bytes,
        height,
        tip_hash,
        utxo_count,
    })
}

fn bench_snapshot_import(
    root: &Path,
    artifact: SnapshotArtifact,
    metrics: &mut Vec<Metric>,
) -> Result<(), String> {
    let storage_root = root.join("snapshot-import");
    fs::create_dir_all(&storage_root).map_err(|err| err.to_string())?;
    let _data_dir = EnvironmentGuard::set_path(ATHO_DATA_DIR_ENV, &storage_root);
    let start = Instant::now();
    let bundle = bincode::deserialize(&artifact.bytes).map_err(|err| err.to_string())?;
    metrics.push(Metric {
        scenario: "snapshot",
        operation: "decode_bundle",
        items: artifact.bytes.len(),
        elapsed: start.elapsed(),
        detail: format!("bytes={}", artifact.bytes.len()),
    });

    let mut receiver = Chainstate::try_load_or_new(NETWORK).map_err(|err| err.to_string())?;
    let start = Instant::now();
    receiver
        .import_snapshot_bundle(bundle)
        .map_err(|err| err.to_string())?;
    let import_elapsed = start.elapsed();
    verify_chain_tip(
        &receiver,
        artifact.height,
        artifact.tip_hash,
        artifact.utxo_count,
    )?;
    metrics.push(Metric {
        scenario: "snapshot",
        operation: "validate_persist_import",
        items: artifact.height as usize,
        elapsed: import_elapsed,
        detail: format!(
            "height={} utxos={} disk={}",
            artifact.height,
            artifact.utxo_count,
            format_bytes(directory_size(&storage_root)?)
        ),
    });
    drop(receiver);

    let start = Instant::now();
    let reloaded = Chainstate::try_load_or_new(NETWORK).map_err(|err| err.to_string())?;
    let reload_elapsed = start.elapsed();
    verify_chain_tip(
        &reloaded,
        artifact.height,
        artifact.tip_hash,
        artifact.utxo_count,
    )?;
    metrics.push(Metric {
        scenario: "snapshot",
        operation: "restart_reload",
        items: artifact.height as usize,
        elapsed: reload_elapsed,
        detail: String::from("tip and UTXO count survived restart"),
    });
    Ok(())
}

fn bench_persisted_reorg(
    root: &Path,
    profile: ScaleProfile,
    metrics: &mut Vec<Metric>,
) -> Result<(), String> {
    let storage_root = root.join("persisted-reorg");
    fs::create_dir_all(&storage_root).map_err(|err| err.to_string())?;
    let _data_dir = EnvironmentGuard::set_path(ATHO_DATA_DIR_ENV, &storage_root);
    let miner = Miner::new(available_workers());
    let mut main = Chainstate::try_load_or_new(NETWORK).map_err(|err| err.to_string())?;
    let main_elapsed = extend_chain(
        &mut main,
        &miner,
        profile.reorg_depth,
        [0x41; 32],
        "reorg-main",
    )?;
    let original_tip_transaction = main
        .blocks()
        .last()
        .and_then(|block| block.transactions.first())
        .map(Transaction::txid)
        .ok_or_else(|| String::from("canonical reorg fixture has no tip coinbase"))?;

    let mut fork = Chainstate::new(NETWORK);
    let fork_elapsed = extend_chain(
        &mut fork,
        &miner,
        profile.reorg_depth.saturating_add(1),
        [0x42; 32],
        "reorg-fork",
    )?;
    let expected_tip = fork.tip_hash;
    let expected_height = fork.height;
    let expected_utxos = fork.utxo_count();
    let replacement_tip_transaction = fork
        .blocks()
        .last()
        .and_then(|block| block.transactions.first())
        .map(Transaction::txid)
        .ok_or_else(|| String::from("replacement reorg fixture has no tip coinbase"))?;
    metrics.push(Metric {
        scenario: "reorg",
        operation: "prepare_branches",
        items: profile.reorg_depth.saturating_mul(2).saturating_add(1),
        elapsed: main_elapsed.saturating_add(fork_elapsed),
        detail: format!(
            "canonical={} replacement={}",
            profile.reorg_depth,
            profile.reorg_depth + 1
        ),
    });

    let start = Instant::now();
    let selection = main
        .select_branch(&fork.blocks()[1..])
        .map_err(|err| err.to_string())?;
    let reorg_elapsed = start.elapsed();
    if selection.outcome != ChainSelectionOutcome::Reorged
        || selection.disconnected.len() != profile.reorg_depth
        || main.height != expected_height
        || main.tip_hash != expected_tip
        || main.utxo_count() != expected_utxos
        || main.utxo_entry(original_tip_transaction, 0).is_some()
        || main.utxo_entry(replacement_tip_transaction, 0).is_none()
    {
        return Err(format!(
            "reorg state mismatch outcome={:?} disconnected={} height={} utxos={}",
            selection.outcome,
            selection.disconnected.len(),
            main.height,
            main.utxo_count()
        ));
    }
    metrics.push(Metric {
        scenario: "reorg",
        operation: "persisted_switch",
        items: selection.disconnected.len() + fork.blocks().len().saturating_sub(1),
        elapsed: reorg_elapsed,
        detail: format!(
            "depth={} new_height={} old_utxo_removed=ok new_utxo_present=ok",
            profile.reorg_depth, main.height
        ),
    });
    drop(selection);
    drop(fork);
    drop(main);

    let start = Instant::now();
    let reloaded = Chainstate::try_load_or_new(NETWORK).map_err(|err| err.to_string())?;
    let reload_elapsed = start.elapsed();
    verify_chain_tip(&reloaded, expected_height, expected_tip, expected_utxos)?;
    if reloaded.utxo_entry(original_tip_transaction, 0).is_some()
        || reloaded
            .utxo_entry(replacement_tip_transaction, 0)
            .is_none()
    {
        return Err(String::from("reorg UTXO state did not survive restart"));
    }
    metrics.push(Metric {
        scenario: "reorg",
        operation: "restart_reload",
        items: expected_height as usize,
        elapsed: reload_elapsed,
        detail: format!(
            "tip={} disk={}",
            short_hash(expected_tip),
            format_bytes(directory_size(&storage_root)?)
        ),
    });
    Ok(())
}

fn extend_chain(
    state: &mut Chainstate,
    miner: &Miner,
    block_count: usize,
    locking_script: [u8; 32],
    label: &str,
) -> Result<Duration, String> {
    let start = Instant::now();
    for index in 0..block_count {
        let candidate = next_coinbase_block(state, locking_script)?;
        let solved = miner.solve_block(candidate);
        state.connect_block(&solved).map_err(|err| {
            format!(
                "{label} connect height {} failed: {err}",
                solved.header.height
            )
        })?;
        report_progress(label, index + 1, block_count);
    }
    Ok(start.elapsed())
}

fn next_coinbase_block(state: &Chainstate, locking_script: [u8; 32]) -> Result<Block, String> {
    let height = state.height.saturating_add(1);
    let lock_time = u32::try_from(height)
        .map_err(|_| String::from("chain height exceeds coinbase lock-time commitment"))?;
    let timestamp = state
        .tip
        .as_ref()
        .map(|header| header.timestamp.saturating_add(TARGET_BLOCK_TIME_SECONDS))
        .unwrap_or_else(current_unix);
    let active_rules = rules::rules_at_height(height);
    let coinbase = Transaction {
        version: active_rules.transaction_version,
        inputs: Vec::new(),
        outputs: vec![TxOutput {
            value_atoms: subsidy::block_subsidy_atoms_for_network(NETWORK, height),
            locking_script: atho_core::address::falcon_locking_script(&locking_script).to_vec(),
        }],
        lock_time,
        witness: Vec::new(),
    };
    let transactions = vec![coinbase];
    let header = BlockHeader {
        version: active_rules.block_version,
        network_id: NETWORK,
        height,
        previous_block_hash: state.tip_hash,
        merkle_root: merkle_root(&transactions),
        witness_root: witness_root(&transactions),
        founders_hash_sha3_384: BlockHeader::consensus_founders_hash_sha3_384(),
        founders_hash_sha3_512: BlockHeader::consensus_founders_hash_sha3_512(),
        timestamp,
        difficulty_target_or_bits: state.next_difficulty_target_for_timestamp(timestamp),
        nonce: 0,
    };
    Ok(Block::new(header, transactions))
}

fn synthetic_utxo(index: usize) -> UtxoEntry {
    UtxoEntry::new(
        NETWORK,
        synthetic_id(0x55, index),
        0,
        1_000 + index as u64,
        vec![0x56; 32],
        (index % 1_000_000) as u64,
        false,
    )
}

fn synthetic_mempool_transaction(index: usize) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous_txid: synthetic_id(0x61, index),
            output_index: 0,
            unlocking_script: vec![0x62; 32],
        }],
        outputs: vec![TxOutput {
            value_atoms: 10_000 + index as u64,
            locking_script: vec![0x63; 32],
        }],
        lock_time: index as u32,
        witness: Vec::new(),
    }
}

fn synthetic_id(domain: u8, index: usize) -> [u8; 48] {
    let mut id = [0u8; 48];
    id[0] = domain;
    id[40..].copy_from_slice(&(index as u64).to_be_bytes());
    id
}

fn deterministic_sample_index(sample: usize, count: usize) -> usize {
    ((sample as u64).wrapping_mul(11_400_714_819_323_198_485) % count as u64) as usize
}

fn verify_chain_tip(
    state: &Chainstate,
    expected_height: u64,
    expected_tip: [u8; 48],
    expected_utxos: usize,
) -> Result<(), String> {
    if state.height != expected_height
        || state.tip_hash != expected_tip
        || state.utxo_count() != expected_utxos
    {
        return Err(format!(
            "chain tip verification failed height={} tip={} utxos={}",
            state.height,
            short_hash(state.tip_hash),
            state.utxo_count()
        ));
    }
    Ok(())
}

fn report_progress(label: &str, completed: usize, total: usize) {
    let interval = (total / 10).max(1);
    if completed == total || completed.is_multiple_of(interval) {
        eprintln!("[scale] {label}: {completed}/{total}");
    }
}

fn render_report(cli: &Cli, root: &Path, metrics: &[Metric], total_elapsed: Duration) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Atho Large-State Scale Benchmark\n");
    let _ = writeln!(out, "- Profile: {}", cli.profile.name);
    let _ = writeln!(
        out,
        "- Commit: {}",
        command_output("git", &["rev-parse", "HEAD"])
    );
    let _ = writeln!(out, "- CPU: {}", cpu_name());
    let _ = writeln!(out, "- Logical workers: {}", available_workers());
    let _ = writeln!(out, "- Peak RSS: {}", format_kib(process_peak_rss_kib()));
    let _ = writeln!(out, "- Total elapsed: {}", format_duration(total_elapsed));
    let _ = writeln!(out, "- Data root: {}", root.display());
    let _ = writeln!(out, "- Data retained: {}\n", cli.keep_data);

    out.push_str("## Configured Scale\n\n");
    let _ = writeln!(out, "- UTXOs: {}", cli.profile.utxos);
    let _ = writeln!(out, "- Random UTXO lookups: {}", cli.profile.lookup_samples);
    let _ = writeln!(
        out,
        "- Mempool transactions: {}",
        cli.profile.mempool_transactions
    );
    let _ = writeln!(out, "- Completed peer handshakes: {}", cli.profile.peers);
    let _ = writeln!(
        out,
        "- Long-chain blocks after genesis: {}",
        cli.profile.chain_blocks
    );
    let _ = writeln!(
        out,
        "- Persisted reorg depth: {}\n",
        cli.profile.reorg_depth
    );

    out.push_str("## Results\n\n");
    out.push_str("| Scenario | Operation | Items | Elapsed | Items/sec | Correctness evidence |\n");
    out.push_str("|---|---|---:|---:|---:|---|\n");
    for metric in metrics {
        let rate = metric.items as f64 / metric.elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {:.2} | {} |",
            metric.scenario,
            metric.operation,
            metric.items,
            format_duration(metric.elapsed),
            rate,
            metric.detail.replace('|', "\\|")
        );
    }

    out.push_str("\n## Scope\n\n");
    out.push_str("- UTXO persistence uses synthetic entries to isolate LMDB and deterministic-map scale. It is not a claim that those entries form a consensus-valid chain.\n");
    out.push_str("- Mempool capacity uses devtools-only prevalidated entries. Capacity, duplicate, conflict, ordering, byte accounting, and fingerprint indexes remain active; Falcon verification cost is measured by the separate end-to-end benchmark.\n");
    out.push_str("- Peer scale completes real Version/Verack state machines in memory. It does not replace a public multi-host socket soak.\n");
    out.push_str("- Long-chain, snapshot, and reorg blocks are mined and pass normal deterministic consensus validation. Snapshot import and reorg checks include LMDB persistence and process-style reopen verification.\n");
    out
}

fn directory_size(path: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    for entry in fs::read_dir(path).map_err(|err| err.to_string())? {
        let entry = entry.map_err(|err| err.to_string())?;
        let metadata = entry.metadata().map_err(|err| err.to_string())?;
        if metadata.is_dir() {
            total = total.saturating_add(directory_size(&entry.path())?);
        } else {
            total = total.saturating_add(metadata.len());
        }
    }
    Ok(total)
}

fn process_peak_rss_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")
                    .and_then(|value| value.split_whitespace().next())
                    .and_then(|value| value.parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

fn cpu_name() -> String {
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("model name")
                    .and_then(|line| line.split_once(':'))
                    .map(|(_, value)| value.trim().to_owned())
            })
        })
        .unwrap_or_else(|| String::from("unknown"))
}

fn command_output(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|output| !output.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

fn available_workers() -> u32 {
    std::thread::available_parallelism()
        .map(|workers| workers.get())
        .unwrap_or(1) as u32
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn short_hash(hash: [u8; 48]) -> String {
    hex::encode(&hash[..8])
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() > 0 {
        format!("{:.3}s", duration.as_secs_f64())
    } else if duration.as_millis() > 0 {
        format!("{}ms", duration.as_millis())
    } else if duration.as_micros() > 0 {
        format!("{}us", duration.as_micros())
    } else {
        format!("{}ns", duration.as_nanos())
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.2} KiB", bytes / KIB)
    } else {
        format!("{} B", bytes as u64)
    }
}

fn format_kib(kib: u64) -> String {
    format_bytes(kib.saturating_mul(1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_profile_matches_release_scale_contract() {
        let profile = ScaleProfile::named("local").expect("local profile");
        assert_eq!(profile.utxos, 1_000_000);
        assert_eq!(
            profile.mempool_transactions,
            DEFAULT_MAX_MEMPOOL_TRANSACTIONS
        );
        assert_eq!(profile.peers, 400);
        assert!(profile.chain_blocks >= 10_000);
        assert!(profile.reorg_depth >= 1_000);
        validate_profile(profile).expect("valid local profile");
    }

    #[test]
    fn parser_applies_explicit_scale_overrides() {
        let cli = parse_cli(&[
            String::from("--profile"),
            String::from("smoke"),
            String::from("--utxos"),
            String::from("123"),
            String::from("--reorg-depth"),
            String::from("7"),
        ])
        .expect("parse custom profile");
        assert_eq!(cli.profile.name, "custom");
        assert_eq!(cli.profile.utxos, 123);
        assert_eq!(cli.profile.reorg_depth, 7);
    }

    #[test]
    fn benchmark_refuses_to_delete_an_existing_data_directory() {
        let path = env::temp_dir().join(format!(
            "atho-scale-existing-root-{}-{}",
            std::process::id(),
            current_unix()
        ));
        fs::create_dir_all(&path).expect("create existing root");
        let cli = Cli {
            profile: ScaleProfile::named("smoke").expect("smoke profile"),
            data_dir: Some(path.clone()),
            output: None,
            keep_data: false,
        };
        let error = prepare_root(&cli).expect_err("existing path must be refused");
        assert!(error.contains("already exists"));
        fs::remove_dir_all(path).expect("remove existing root");
    }
}

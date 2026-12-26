// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Command-line mining client for requesting work from a running Atho node.

use atho_core::address::{address_typo_check, decode_payment_address_auto};
use atho_core::consensus::subsidy;
use atho_core::constants::{ATOMS_PER_ATHO, DECIMALS};
use atho_core::network::Network;
use atho_node::config::NodeConfig;
use atho_node::mining_backend::{
    mining_thread_budget, MiningAcceleratorInfo, MiningBackendKind, MiningController,
};
use atho_rpc::command::CommandInvocation;
use atho_rpc::request::RpcRequest;
use atho_rpc::response::{NodeStatus, RpcResponse};
use atho_rpc::transport::RpcClient;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Parsed mining CLI options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MinerCli {
    network: Option<Network>,
    rpc_addr: Option<String>,
    data_dir: Option<String>,
    reward_address: Option<String>,
    cores: Option<usize>,
    backend: Option<MiningBackendKind>,
    probe_gpu: bool,
    continuous: bool,
    retry_delay_secs: u64,
    max_consecutive_errors: Option<u32>,
    stop_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RewardAddressRotation {
    addresses: Vec<String>,
    index: usize,
}

impl RewardAddressRotation {
    fn current(&self) -> &str {
        &self.addresses[self.index]
    }

    fn advance(&mut self) {
        self.index = (self.index + 1) % self.addresses.len();
    }
}

impl MinerCli {
    /// Applies CLI overrides into the process environment before connecting.
    fn apply_env(&self) {
        if let Some(network) = self.network {
            std::env::set_var("ATHO_NETWORK", network.cli_arg());
        }
        if let Some(data_dir) = &self.data_dir {
            std::env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, data_dir);
        }
        if let Some(rpc_addr) = &self.rpc_addr {
            std::env::set_var("ATHO_RPC_ADDR", rpc_addr);
        }
    }
}

/// Entrypoint for `atho-mine`.
fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

/// Connects to the target node, configures the backend, and mines one or more rounds.
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_usage();
        return Ok(());
    }
    let cli = parse_cli(&args)?;
    cli.apply_env();
    let requested_backend = cli
        .backend
        .or_else(MiningBackendKind::from_env)
        .unwrap_or_default();
    if cli.probe_gpu {
        let info = MiningController::new(requested_backend, 1).gpu_probe_info();
        print_gpu_probe(&info);
        return Ok(());
    }
    let network = cli.network.unwrap_or_else(default_network);
    network.operator_launch_allowed().map_err(str::to_string)?;
    let thread_budget = mining_thread_budget(cli.cores);
    let cores = thread_budget.selected_threads;
    if thread_budget.clamped_to_available {
        eprintln!(
            "requested {} mining threads but only {} logical CPUs are visible; using {}",
            cli.cores.unwrap_or(cores),
            thread_budget.available_threads,
            cores
        );
    }
    if thread_budget.explicit_override && cores > thread_budget.recommended_threads {
        eprintln!(
            "mining thread warning: selected {cores} threads, recommended {} leaves {} logical CPU{} for node work",
            thread_budget.recommended_threads,
            thread_budget.reserved_threads,
            if thread_budget.reserved_threads == 1 { "" } else { "s" }
        );
    }
    let backend = requested_backend;
    let controller = MiningController::new(backend, cores as u32);
    let gpu_info = controller.gpu_probe_info();
    let desktop_notifier = atho_node::notifications::DesktopNotifier::new(
        network,
        NodeConfig::from_env(network).notifications,
    );
    let rpc_address = cli
        .rpc_addr
        .clone()
        .unwrap_or_else(|| default_rpc_address(network));
    let client = rpc_client_for_network(network, rpc_address.clone());
    let stop_requested = Arc::new(AtomicBool::new(false));
    let stop_file = cli.stop_file.as_ref().map(PathBuf::from);
    if let Some(path) = stop_file.clone() {
        spawn_stop_file_monitor(path, Arc::clone(&stop_requested));
    }
    let _ = atho_node::dev::append_log(
        "miner",
        &format!(
            "cli mining request network={} rpc={} cores={cores} recommended_cores={} reserved_cores={} backend={}",
            network.id(),
            rpc_address,
            thread_budget.recommended_threads,
            thread_budget.reserved_threads,
            controller.backend().label()
        ),
    );
    println!(
        "mining on {} rpc={} cores={cores} backend={}",
        network.id(),
        rpc_address,
        controller.backend().label()
    );
    let mut reward_rotation = cli
        .reward_address
        .as_deref()
        .map(|raw| parse_reward_address_rotation(raw, network))
        .transpose()?;
    if let Some(rotation) = reward_rotation.as_ref() {
        set_runtime_reward_address(&client, rotation.current())?;
        println!(
            "reward_address={} rotation_size={}",
            rotation.current(),
            rotation.addresses.len()
        );
        println!(
            "reward_address_typo_check={}",
            address_typo_check(rotation.current())
                .map_err(|err| format!("failed to derive reward address check: {err}"))?
        );
    }
    if !matches!(controller.backend(), MiningBackendKind::Cpu) {
        println!("{}", gpu_info.summary());
    }

    let mut round = 0u64;
    let mut consecutive_errors = 0u32;
    loop {
        if stop_requested.load(Ordering::Acquire) {
            break;
        }
        round = round.saturating_add(1);
        match mine_once(
            &client,
            &controller,
            network,
            &rpc_address,
            cores,
            round == 1,
            Arc::clone(&stop_requested),
        ) {
            Ok(()) => {
                consecutive_errors = 0;
                if cli.continuous {
                    if let Some(rotation) = reward_rotation.as_mut() {
                        if rotation.addresses.len() > 1 {
                            rotation.advance();
                            set_runtime_reward_address(&client, rotation.current())?;
                            println!("next_reward_address={}", rotation.current());
                            println!(
                                "next_reward_address_typo_check={}",
                                address_typo_check(rotation.current()).map_err(|err| format!(
                                    "failed to derive next reward address check: {err}"
                                ))?
                            );
                        }
                    }
                }
            }
            Err(_) if stop_requested.load(Ordering::Acquire) => break,
            Err(err) if cli.continuous && mining_error_is_refreshable(&err) => {
                consecutive_errors = 0;
                let delay = mining_refresh_delay(&err);
                eprintln!(
                    "mining round {round} needs fresh work: {err}; retrying in {}ms",
                    delay.as_millis()
                );
                let _ = atho_node::dev::append_log(
                    "miner",
                    &format!(
                        "cli mining refreshable round={} error={} retry_ms={}",
                        round,
                        err,
                        delay.as_millis()
                    ),
                );
                std::thread::sleep(delay);
                continue;
            }
            Err(err) if cli.continuous => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if cli
                    .max_consecutive_errors
                    .is_some_and(|limit| consecutive_errors >= limit)
                {
                    eprintln!(
                        "mining stopped after {consecutive_errors} consecutive errors: {err}"
                    );
                    let _ = atho_node::dev::append_log(
                        "miner",
                        &format!(
                            "cli mining stopped consecutive_errors={} error={}",
                            consecutive_errors, err
                        ),
                    );
                    break;
                }
                eprintln!(
                    "mining round {round} failed: {err}; retrying in {}s",
                    cli.retry_delay_secs
                );
                let _ = atho_node::dev::append_log(
                    "miner",
                    &format!(
                        "cli mining round failed round={} error={} retry_secs={}",
                        round, err, cli.retry_delay_secs
                    ),
                );
                std::thread::sleep(Duration::from_secs(cli.retry_delay_secs.max(1)));
                continue;
            }
            Err(err) => return Err(err),
        }
        if !cli.continuous {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if let Some(path) = stop_file {
        let _ = std::fs::remove_file(path);
    }
    desktop_notifier.flush(Duration::from_secs(2));
    Ok(())
}

fn mining_error_is_refreshable(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    // These are transient sync/template states; continuous miners should keep
    // the user's loop intent and wait for fresh tip-safe work instead of
    // counting them as fatal mining failures.
    error.contains("stale mining template")
        || error.contains("invalid block height")
        || error.contains("block template generation is paused until the node is synced")
        || error.contains("local chain tip is behind the advertised network target")
        || error.contains("headers are still synchronizing")
        || error.contains("chain validation is not safe for mining yet")
        || error.contains("chain state is not safe to serve yet")
}

fn mining_refresh_delay(error: &str) -> Duration {
    let error = error.to_ascii_lowercase();
    if error.contains("stale mining template") || error.contains("invalid block height") {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(1)
    }
}

fn spawn_stop_file_monitor(path: PathBuf, stop_requested: Arc<AtomicBool>) {
    std::thread::Builder::new()
        .name(String::from("atho-miner-stop-monitor"))
        .spawn(move || {
            while !stop_requested.load(Ordering::Acquire) {
                if path.exists() {
                    stop_requested.store(true, Ordering::Release);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .ok();
}

fn rpc_client_for_network(network: Network, rpc_address: String) -> RpcClient {
    let config = NodeConfig::from_env(network);
    if config.rpc_auth.enabled {
        if config.rpc_auth.cookie_auth {
            if let Ok(Some(secret)) = config.load_rpc_cookie_secret() {
                return RpcClient::with_cookie(rpc_address, secret);
            }
        }
        return RpcClient::with_auth(
            rpc_address,
            config.rpc_auth.username,
            config.rpc_auth.password,
        );
    }
    RpcClient::new(rpc_address)
}

/// Requests a template, mines it locally, and submits the solved block.
fn mine_once(
    client: &RpcClient,
    controller: &MiningController,
    network: Network,
    rpc_address: &str,
    cores: usize,
    announce_start: bool,
    stop_requested: Arc<AtomicBool>,
) -> Result<(), String> {
    let template = match client.call(&RpcRequest::GetBlockTemplate) {
        Ok(RpcResponse::BlockTemplate(template)) => template,
        Ok(RpcResponse::Error(err)) => return Err(err.to_string()),
        Ok(other) => return Err(format!("unexpected rpc response: {other:?}")),
        Err(err) => return Err(err.to_string()),
    };
    let reward_atoms = subsidy::block_subsidy_atoms_for_network(network, template.height);
    let template_fees_atoms = template.fees_atoms;
    let total_supply_before_atoms =
        subsidy::cumulative_issued_before_height_for_network(network, template.height);
    if announce_start {
        let _ = atho_node::notifications::notify_mining_started(
            network,
            template.height,
            cores,
            controller.backend().label(),
        );
    }
    if announce_start {
        println!(
            "mining_started network={} height={} backend={} cores={cores}",
            network.id(),
            template.height,
            controller.backend().label()
        );
    }
    let template_height = template.height;
    let template_parent = template.previous_block_hash;
    let round_cancel = Arc::new(AtomicBool::new(false));
    let template_stale = Arc::new(AtomicBool::new(false));
    let report = std::thread::scope(|scope| {
        let (monitor_stop, monitor_receiver) = mpsc::channel();
        let monitor_cancel = Arc::clone(&round_cancel);
        let monitor_stale = Arc::clone(&template_stale);
        let monitor = scope.spawn(move || {
            while monitor_receiver
                .recv_timeout(Duration::from_millis(500))
                .is_err()
            {
                if stop_requested.load(Ordering::Acquire) {
                    monitor_cancel.store(true, Ordering::Release);
                    break;
                }
                if let Ok(RpcResponse::NodeStatus(status)) = client.call(&RpcRequest::GetNodeStatus)
                {
                    if template_is_stale(template_height, template_parent, &status) {
                        monitor_stale.store(true, Ordering::Release);
                        monitor_cancel.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });
        let result = controller.mine_block_reported(template, round_cancel);
        let _ = monitor_stop.send(());
        let _ = monitor.join();
        result
    });
    if template_stale.load(Ordering::Acquire) {
        return Err(format!(
            "stale mining template: active chain tip changed while mining height={template_height}"
        ));
    }
    let report = report.map_err(|err| err.to_string())?;
    let effective_backend = report.backend_used.label();
    let fallback_reason = report.fallback_reason.clone();
    let accelerator = report.accelerator.clone();
    if let Some(reason) = fallback_reason.as_deref() {
        println!("backend fallback: {reason}");
    }
    let block = report.block;
    match client.call(&RpcRequest::SubmitBlock(block.clone())) {
        Ok(RpcResponse::BlockSubmitted { accepted: true, .. }) => {}
        Ok(RpcResponse::BlockSubmitted {
            accepted: false, ..
        }) => return Err("block rejected".to_string()),
        Ok(RpcResponse::Error(err)) => return Err(err.to_string()),
        Ok(other) => return Err(format!("unexpected rpc response: {other:?}")),
        Err(err) => return Err(err.to_string()),
    }

    println!(
        "block_mined network={} height={} hash={} reward_atoms={} fees_atoms={} backend={effective_backend}",
        network.id(),
        block.header.height,
        hex::encode(block.header.block_hash()),
        reward_atoms,
        template_fees_atoms
    );
    if atho_node::dev::trace_logs_enabled() {
        println!("emission_model={}", subsidy::EMISSION_MODEL);
        println!("current_reward_atho={}", format_atoms_decimal(reward_atoms));
        println!(
            "template_fees_atho={}",
            format_atoms_decimal(template_fees_atoms)
        );
        println!("total_supply_before_atoms={total_supply_before_atoms}");
        println!(
            "total_supply_before_atho={}",
            format_u128_atoms_decimal(total_supply_before_atoms)
        );
        println!(
            "annual_base_issuance_atoms={}",
            subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms
        );
        println!(
            "annual_base_issuance_atho={}",
            format_u128_atoms_decimal(subsidy::EMISSION_SCHEDULE.annual_base_issuance_atoms)
        );
        println!("requested_backend={}", controller.backend().label());
        if let Some(accelerator) = &accelerator {
            print_gpu_probe(accelerator);
        }
        println!("rpc_address={rpc_address}");
        println!(
            "previous_hash={}",
            hex::encode(block.header.previous_block_hash)
        );
        println!("merkle_root={}", hex::encode(block.header.merkle_root));
        println!("witness_root={}", hex::encode(block.header.witness_root));
        println!(
            "target={}",
            hex::encode(block.header.difficulty_target_or_bits)
        );
        println!("nonce={}", block.header.nonce);
        println!("tx_count={}", block.transactions.len());
        println!("block_bytes_hex={}", hex::encode(block.full_bytes()));
    }
    if atho_node::dev::trace_logs_enabled() {
        let _ = atho_node::dev::append_log(
            "miner",
            &format!(
                "cli mining complete hash={} height={}",
                hex::encode(block.header.block_hash()),
                block.header.height
            ),
        );
    }
    Ok(())
}

fn template_is_stale(height: u64, previous_block_hash: [u8; 48], status: &NodeStatus) -> bool {
    status.block_count.saturating_add(1) != height || status.tip_hash != previous_block_hash
}

fn set_runtime_reward_address(client: &RpcClient, reward_address: &str) -> Result<(), String> {
    let response = client.call(&RpcRequest::ExecuteCommand(CommandInvocation::new(
        "setminingrewardaddress",
        vec![reward_address.to_string()],
    )));
    match response {
        Ok(RpcResponse::Command(_)) => Ok(()),
        Ok(RpcResponse::Error(err)) => Err(err.to_string()),
        Ok(other) => Err(format!("unexpected rpc response: {other:?}")),
        Err(err) => Err(err.to_string()),
    }
}

fn parse_reward_address_rotation(
    raw: &str,
    network: Network,
) -> Result<RewardAddressRotation, String> {
    let mut addresses = Vec::new();
    let mut seen = HashSet::new();
    for (position, value) in raw.split(',').enumerate() {
        let address = value.trim();
        if address.is_empty() {
            return Err(format!(
                "reward address {} is empty; provide a comma-separated list with no blank entries",
                position + 1
            ));
        }
        let decoded = decode_payment_address_auto(address)
            .map_err(|err| format!("reward address {} is invalid: {err}", position + 1))?;
        if decoded.network != network {
            return Err(format!(
                "reward address {} belongs to {} not {}",
                position + 1,
                decoded.network.id(),
                network.id()
            ));
        }
        if !seen.insert(address.to_owned()) {
            return Err(format!(
                "reward address {} appears more than once",
                position + 1
            ));
        }
        addresses.push(address.to_owned());
    }
    if addresses.is_empty() {
        return Err(String::from("at least one reward address is required"));
    }
    Ok(RewardAddressRotation {
        addresses,
        index: 0,
    })
}

/// Prints human-readable GPU probe details for the selected backend.
fn print_gpu_probe(info: &MiningAcceleratorInfo) {
    println!("gpu_backend={}", info.backend);
    println!("gpu_usable={}", info.usable);
    println!("gpu_device_type={}", info.device_type.label());
    if let Some(name) = &info.device_name {
        println!("gpu_device_name={name}");
    }
    if let Some(vendor) = &info.vendor {
        println!("gpu_vendor={vendor}");
    }
    if let Some(driver) = &info.driver {
        println!("gpu_driver={driver}");
    }
    if let Some(compute_units) = info.compute_units {
        println!("gpu_compute_units={compute_units}");
    }
    if let Some(global_mem_mb) = info.global_mem_mb {
        println!("gpu_global_mem_mb={global_mem_mb}");
    }
    if let Some(local_mem_kb) = info.local_mem_kb {
        println!("gpu_local_mem_kb={local_mem_kb}");
    }
    if let Some(clock_mhz) = info.clock_mhz {
        println!("gpu_clock_mhz={clock_mhz}");
    }
    if let Some(kernel_path) = &info.kernel_path {
        println!("gpu_kernel_path={}", kernel_path.display());
    }
    println!("gpu_supports_fixed={}", info.supports_fixed);
    println!("gpu_supports_template={}", info.supports_template);
    if let Some(max_batch) = info.max_batch {
        println!("gpu_max_batch={max_batch}");
    }
    if let Some(template_max_bytes) = info.template_max_bytes {
        println!("gpu_template_max_bytes={template_max_bytes}");
    }
    if let Some(code) = &info.reason_code {
        println!("gpu_unavailable_code={code}");
    }
    if let Some(reason) = &info.reason_if_not {
        println!("gpu_unavailable_reason={reason}");
    }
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

/// Parses CLI flags into a miner configuration.
fn parse_cli(args: &[String]) -> Result<MinerCli, String> {
    let mut cli = MinerCli::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "mainnet" | "testnet" | "regnet" | "regtest" | "prunetest" | "prune-test"
            | "prune_test" => {
                cli.network = parse_network(&args[i]);
                i += 1;
            }
            "--network" | "-n" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing network value".to_string())?;
                cli.network = parse_network(value);
                if cli.network.is_none() {
                    return Err(format!("invalid network {value}"));
                }
                i += 2;
            }
            "--cores" | "-c" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing cores value".to_string())?;
                let cores = value
                    .parse::<usize>()
                    .map_err(|_| "invalid cores".to_string())?;
                if cores == 0 {
                    return Err("cores must be at least 1".to_string());
                }
                cli.cores = Some(cores);
                i += 2;
            }
            "--rpc-addr" => {
                cli.rpc_addr = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "missing rpc address value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--data-dir" => {
                cli.data_dir = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "missing data directory value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--reward-address" | "--reward-addresses" => {
                cli.reward_address = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "missing reward address list value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--backend" | "-b" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing backend value".to_string())?;
                cli.backend = MiningBackendKind::parse(value);
                if cli.backend.is_none() {
                    return Err(format!("invalid backend {value}"));
                }
                i += 2;
            }
            "--probe-gpu" => {
                cli.probe_gpu = true;
                i += 1;
            }
            "--loop" | "--continuous" => {
                cli.continuous = true;
                i += 1;
            }
            "--retry-delay" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing retry delay value".to_string())?;
                let secs = value
                    .parse::<u64>()
                    .map_err(|_| "invalid retry delay".to_string())?;
                if secs == 0 {
                    return Err("retry delay must be at least 1 second".to_string());
                }
                cli.retry_delay_secs = secs;
                i += 2;
            }
            "--max-consecutive-errors" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing maximum consecutive errors value".to_string())?;
                let limit = value
                    .parse::<u32>()
                    .map_err(|_| "invalid maximum consecutive errors".to_string())?;
                if limit == 0 {
                    return Err("maximum consecutive errors must be at least 1".to_string());
                }
                cli.max_consecutive_errors = Some(limit);
                i += 2;
            }
            "--stop-file" => {
                cli.stop_file = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "missing stop file value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            value => {
                return Err(format!("unrecognized argument {value}"));
            }
        }
    }
    if cli.retry_delay_secs == 0 {
        cli.retry_delay_secs = 5;
    }
    Ok(cli)
}

fn parse_network(value: &str) -> Option<Network> {
    Network::parse(value)
}

fn default_network() -> Network {
    std::env::var("ATHO_NETWORK")
        .ok()
        .and_then(|raw| Network::parse(&raw))
        .unwrap_or_else(Network::operator_default)
}

/// Prints command-line usage for `atho-mine`.
fn print_usage() {
    eprintln!("usage:");
    eprintln!(
        "  atho-mine [--network <mainnet|testnet|regnet|prunetest>] [--rpc-addr HOST:PORT] [--cores N] [--data-dir PATH] [--reward-address BASE56 | --reward-addresses BASE56,BASE56,...] [--backend <cpu|gpu|auto>] [--probe-gpu] [--loop] [--retry-delay SECS] [--max-consecutive-errors N] [--stop-file PATH]  (default backend: auto)"
    );
}

fn default_rpc_address(network: Network) -> String {
    atho_node::runtime::rpc_bind_address(network)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::address::{encode_base56_address, encode_slh_address};
    use atho_node::service::NodeService;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn miner_cli_parses_runtime_flags() {
        let args = vec![
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-addr"),
            String::from("127.0.0.1:9210"),
            String::from("--cores"),
            String::from("4"),
            String::from("--data-dir"),
            String::from("/tmp/atho"),
            String::from("--reward-address"),
            String::from("RExampleRewardAddress"),
            String::from("--backend"),
            String::from("gpu"),
            String::from("--stop-file"),
            String::from("/tmp/atho-miner.stop"),
            String::from("--max-consecutive-errors"),
            String::from("5"),
        ];
        let parsed = parse_cli(&args).expect("parse");
        assert_eq!(parsed.network, Some(Network::Regnet));
        assert_eq!(parsed.rpc_addr.as_deref(), Some("127.0.0.1:9210"));
        assert_eq!(parsed.cores, Some(4));
        assert_eq!(parsed.data_dir.as_deref(), Some("/tmp/atho"));
        assert_eq!(
            parsed.reward_address.as_deref(),
            Some("RExampleRewardAddress")
        );
        assert_eq!(parsed.backend, Some(MiningBackendKind::Gpu));
        assert_eq!(parsed.stop_file.as_deref(), Some("/tmp/atho-miner.stop"));
        assert_eq!(parsed.max_consecutive_errors, Some(5));
    }

    #[test]
    fn miner_cli_defaults_to_auto_when_backend_not_set() {
        let cli = parse_cli(&[String::from("--network"), String::from("regnet")]).unwrap();
        assert_eq!(cli.backend, None);
    }

    #[test]
    fn miner_cli_parses_probe_gpu_flag() {
        let cli = parse_cli(&[String::from("--probe-gpu")]).unwrap();
        assert!(cli.probe_gpu);
        assert_eq!(cli.retry_delay_secs, 5);
    }

    #[test]
    fn miner_cli_accepts_prunetest_shorthand() {
        let cli = parse_cli(&[String::from("prune-test")]).unwrap();
        assert_eq!(cli.network, Some(Network::Prunetest));
    }

    #[test]
    fn miner_cli_parses_continuous_loop_flags() {
        let cli = parse_cli(&[
            String::from("--loop"),
            String::from("--retry-delay"),
            String::from("7"),
        ])
        .unwrap();
        assert!(cli.continuous);
        assert_eq!(cli.retry_delay_secs, 7);
    }

    #[test]
    fn miner_cli_accepts_comma_separated_reward_addresses() {
        let first = encode_base56_address(Network::Regnet, &[1; 32]);
        let second = encode_slh_address(Network::Regnet, &[2; 32]);
        let raw = format!("{first},{second}");
        let cli = parse_cli(&[
            String::from("--network"),
            String::from("regnet"),
            String::from("--reward-addresses"),
            raw.clone(),
        ])
        .expect("parse reward address list");

        assert_eq!(cli.reward_address.as_deref(), Some(raw.as_str()));
        let mut rotation =
            parse_reward_address_rotation(cli.reward_address.as_deref().unwrap(), Network::Regnet)
                .expect("validate reward address list");
        assert_eq!(rotation.current(), first);
        rotation.advance();
        assert_eq!(rotation.current(), second);
        rotation.advance();
        assert_eq!(rotation.current(), first);
    }

    #[test]
    fn reward_address_rotation_rejects_blank_duplicate_and_wrong_network_entries() {
        let first = encode_base56_address(Network::Regnet, &[3; 32]);
        let mainnet = encode_base56_address(Network::Mainnet, &[4; 32]);

        assert!(
            parse_reward_address_rotation(&format!("{first},,{first}"), Network::Regnet)
                .expect_err("blank entry")
                .contains("empty")
        );
        assert!(
            parse_reward_address_rotation(&format!("{first},{first}"), Network::Regnet)
                .expect_err("duplicate entry")
                .contains("more than once")
        );
        let wrong_network =
            parse_reward_address_rotation(&format!("{first},{mainnet}"), Network::Regnet)
                .expect_err("wrong network");
        assert!(
            wrong_network.contains("belongs to") && wrong_network.contains("not atho-regnet"),
            "unexpected error: {wrong_network}"
        );
    }

    #[test]
    fn loop_miner_refreshable_errors_do_not_count_as_fatal_rounds() {
        assert!(mining_error_is_refreshable(
            "stale mining template: submitted_height=4 expected_height=5"
        ));
        assert!(mining_error_is_refreshable(
            "block template generation is paused until the node is synced"
        ));
        assert!(!mining_error_is_refreshable("connection refused"));
        assert_eq!(
            mining_refresh_delay("stale mining template").as_millis(),
            100
        );
        assert_eq!(
            mining_refresh_delay("block template generation is paused until the node is synced")
                .as_secs(),
            1
        );
    }

    #[test]
    fn mining_template_staleness_tracks_height_and_parent_not_peer_readiness() {
        let service = NodeService::new_ephemeral(NodeConfig::new(Network::Regnet));
        let status = service.node_status();
        assert!(!template_is_stale(
            status.block_count + 1,
            status.tip_hash,
            &status
        ));
        assert!(template_is_stale(
            status.block_count + 2,
            status.tip_hash,
            &status
        ));
        assert!(template_is_stale(
            status.block_count + 1,
            [0x55; 48],
            &status
        ));
    }

    #[test]
    fn managed_stop_file_interrupts_active_miner_control() {
        let path = std::env::temp_dir().join(format!(
            "atho-miner-stop-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let stop_requested = Arc::new(AtomicBool::new(false));
        spawn_stop_file_monitor(path.clone(), Arc::clone(&stop_requested));
        std::fs::write(&path, b"stop\n").expect("write stop file");

        for _ in 0..40 {
            if stop_requested.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(stop_requested.load(Ordering::Acquire));
        let _ = std::fs::remove_file(path);
    }
}

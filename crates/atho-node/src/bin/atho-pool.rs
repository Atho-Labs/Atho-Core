// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::consensus::pow;
use atho_core::network::Network;
use atho_node::config::NodeConfig;
use atho_node::pool::{
    derive_worker_credential, pool_server_identity_id, run_pool_server,
    share_target_from_leading_zero_bits, EncryptedPoolChannel, PoolRequest, PoolResponse,
    PoolServerConfig, ATHO_POOL_PROTOCOL_VERSION,
};
use atho_rpc::transport::RpcClient;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    if let Err(err) = run() {
        eprintln!("atho-pool: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("mine") => mine(&args[1..]),
        Some("identity") => identity(&args[1..]),
        Some("credential") => credential(&args[1..]),
        Some("help") | None => {
            usage();
            Ok(())
        }
        Some(command) => Err(format!("unknown command '{command}'")),
    }
}

fn serve(args: &[String]) -> Result<(), String> {
    let network = option(args, "--network")
        .and_then(Network::parse)
        .unwrap_or_else(Network::operator_default);
    network.operator_launch_allowed().map_err(str::to_string)?;
    let listen_addr = option(args, "--listen")
        .unwrap_or("127.0.0.1:29951")
        .to_string();
    let pool_id = option(args, "--pool-id")
        .map(str::to_string)
        .unwrap_or_else(|| listen_addr.clone());
    let token = pool_token(args)?;
    let server_id = pool_server_identity_id(network)?;
    let bits = option(args, "--share-leading-zero-bits")
        .unwrap_or("12")
        .parse::<u16>()
        .map_err(|_| "invalid share difficulty".to_string())?;
    let share_target = share_target_from_leading_zero_bits(bits)?;
    let node_config = NodeConfig::from_env(network);
    let rpc_addr = option(args, "--rpc-addr")
        .map(str::to_string)
        .unwrap_or_else(|| atho_node::runtime::rpc_bind_address(network));
    let rpc_client = rpc_client(&node_config, rpc_addr.clone());
    let ledger_path = option(args, "--ledger")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("atho-pool-{}.ledger.json", network.id())));
    println!(
        "pool_listening={listen_addr} network={} rpc={rpc_addr} encrypted=true server_id={server_id}",
        network.id(),
    );
    run_pool_server(PoolServerConfig {
        network,
        pool_id,
        listen_addr,
        authentication_token: token,
        share_target,
        ledger_path,
        rpc_client,
    })
}

fn mine(args: &[String]) -> Result<(), String> {
    let network = option(args, "--network")
        .and_then(Network::parse)
        .unwrap_or_else(Network::operator_default);
    network.operator_launch_allowed().map_err(str::to_string)?;
    let worker = required(args, "--worker")?.to_string();
    let token = pool_token(args)?;
    let pools = repeated(args, "--pool");
    if pools.is_empty() {
        return Err("mine requires at least one --pool HOST:PORT".to_string());
    }
    let server_ids = repeated(args, "--server-id");
    if server_ids.is_empty() || (server_ids.len() != 1 && server_ids.len() != pools.len()) {
        return Err(
            "mine requires one --server-id for all pools or one --server-id per --pool".to_string(),
        );
    }
    let mut failures = 0u64;
    loop {
        let address = &pools[(failures as usize) % pools.len()];
        let pool_index = (failures as usize) % pools.len();
        let server_id = if server_ids.len() == 1 {
            &server_ids[0]
        } else {
            &server_ids[pool_index]
        };
        match mine_connection(address, network, server_id, &worker, &token) {
            Ok(()) => failures = 0,
            Err(err) => {
                failures = failures.saturating_add(1);
                eprintln!("pool_failover address={address} error={err}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn mine_connection(
    address: &str,
    network: Network,
    server_id: &str,
    worker: &str,
    token: &str,
) -> Result<(), String> {
    let mut channel = EncryptedPoolChannel::connect(address, network, server_id)?;
    channel.send(&PoolRequest::Authorize {
        version: ATHO_POOL_PROTOCOL_VERSION,
        worker: worker.to_string(),
        token: token.to_string(),
    })?;
    match channel.receive::<PoolResponse>()? {
        PoolResponse::Authorized { .. } => {}
        PoolResponse::Rejected { message, .. } => return Err(message),
        _ => return Err("unexpected authorization response".to_string()),
    }
    loop {
        channel.send(&PoolRequest::GetJob)?;
        let job = loop {
            match channel.receive::<PoolResponse>()? {
                PoolResponse::Job(job) => break job,
                PoolResponse::JobCancelled { job_id, reason } => {
                    println!("job_cancelled={job_id} reason={reason}")
                }
                PoolResponse::Rejected { message, .. } => return Err(message),
                _ => return Err("unexpected job response".to_string()),
            }
        };
        let mut block = job.block.clone();
        let nonce = (job.nonce_start..=job.nonce_end)
            .find(|nonce| {
                block.header.nonce = *nonce;
                pow::meets_target(&block.header.block_hash(), &job.share_target)
            })
            .ok_or_else(|| "assigned nonce range exhausted; requesting a fresh job".to_string())?;
        channel.send(&PoolRequest::SubmitShare {
            job_id: job.job_id.clone(),
            nonce,
        })?;
        match channel.receive::<PoolResponse>()? {
            PoolResponse::ShareAccepted { block_candidate, credited_shares, .. } => println!("share_accepted pool={address} height={} credited={} block_candidate={block_candidate}", job.height, credited_shares),
            PoolResponse::Rejected { code, message } if code == "STALE_JOB" => eprintln!("stale_share={message}"),
            PoolResponse::Rejected { code, message } => return Err(format!("{code}: {message}")),
            _ => return Err("unexpected share response".to_string()),
        }
    }
}

fn identity(args: &[String]) -> Result<(), String> {
    let network = option(args, "--network")
        .and_then(Network::parse)
        .unwrap_or_else(Network::operator_default);
    println!("{}", pool_server_identity_id(network)?);
    Ok(())
}

fn credential(args: &[String]) -> Result<(), String> {
    let worker = required(args, "--worker")?;
    let master_secret = pool_token(args)?;
    println!("{}", derive_worker_credential(&master_secret, worker)?);
    Ok(())
}

fn rpc_client(config: &NodeConfig, address: String) -> RpcClient {
    if config.rpc_auth.enabled {
        if config.rpc_auth.cookie_auth {
            if let Ok(Some(secret)) = config.load_rpc_cookie_secret() {
                return RpcClient::with_cookie(address, secret);
            }
        }
        return RpcClient::with_auth(
            address,
            config.rpc_auth.username.clone(),
            config.rpc_auth.password.clone(),
        );
    }
    RpcClient::new(address)
}

fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == key)
        .map(|pair| pair[1].as_str())
}

fn required<'a>(args: &'a [String], key: &str) -> Result<&'a str, String> {
    option(args, key).ok_or_else(|| format!("missing {key}"))
}

fn repeated(args: &[String], key: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == key)
        .map(|pair| pair[1].clone())
        .collect()
}

fn pool_token(args: &[String]) -> Result<String, String> {
    if let Some(path) = option(args, "--token-file") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|err| format!("cannot inspect pool token file: {err}"))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(
                    "pool token file must not be accessible by group or other users".to_string(),
                );
            }
        }
        return std::fs::read_to_string(path)
            .map(|token| token.trim_end().to_string())
            .map_err(|err| format!("cannot read pool token file: {err}"));
    }
    if let Ok(token) = std::env::var("ATHO_POOL_TOKEN") {
        return Ok(token);
    }
    option(args, "--token")
        .map(str::to_string)
        .ok_or_else(|| "missing --token-file or ATHO_POOL_TOKEN".to_string())
}

fn usage() {
    eprintln!("atho-pool identity --network testnet");
    eprintln!("atho-pool credential --worker NAME --token-file MASTER_SECRET_FILE");
    eprintln!("atho-pool serve --network testnet --listen 0.0.0.0:29951 --rpc-addr 127.0.0.1:19850 --token-file MASTER_SECRET_FILE [--share-leading-zero-bits 12] [--ledger FILE]");
    eprintln!("atho-pool mine --network testnet --worker NAME --token-file WORKER_TOKEN_FILE --pool HOST:PORT --server-id FALCON_ID [--pool FAILOVER:PORT --server-id FAILOVER_FALCON_ID]");
}

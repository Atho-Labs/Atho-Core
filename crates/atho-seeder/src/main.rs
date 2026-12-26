// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::network::Network;
use atho_p2p::config::configured_bootstrap_peers;
use atho_seeder::{
    is_publishable_ip, DnsConfig, DnsServer, EndpointProbe, HealthPolicy, ProbeConfig,
    SeederDatabase,
};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Config {
    command: Command,
    network: Network,
    database: PathBuf,
    seeds: Vec<String>,
    zone: Option<String>,
    bind: SocketAddr,
    ttl_secs: u32,
    max_answers: usize,
    interval_secs: u64,
    retry_secs: u64,
    timeout_secs: u64,
    max_probes: usize,
    min_successes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Run,
    Crawl,
    Serve,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("atho-seeder: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty()
        || args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        usage();
        return Ok(());
    }
    let config = parse_config(&args)?;
    let database = Arc::new(RwLock::new(SeederDatabase::load(
        &config.database,
        config.network,
    )?));
    let mut health = HealthPolicy::for_network(config.network);
    health.min_consecutive_successes = config.min_successes;
    health.min_observations = config.min_successes as usize;

    if matches!(config.command, Command::Run | Command::Serve) {
        let zone = config
            .zone
            .clone()
            .ok_or_else(|| String::from("--zone is required for run and serve"))?;
        let server = DnsServer::new(
            DnsConfig {
                bind: config.bind,
                zone,
                ttl_secs: config.ttl_secs,
                max_answers: config.max_answers,
            },
            Arc::clone(&database),
            health,
        )?;
        let dns_socket = server.bind_socket()?;
        thread::Builder::new()
            .name(String::from("atho-seeder-dns"))
            .spawn(move || {
                if let Err(error) = server.serve_on(dns_socket) {
                    eprintln!("atho-seeder DNS stopped: {error}");
                }
            })
            .map_err(|err| err.to_string())?;
        eprintln!(
            "atho-seeder: DNS serving network={} bind={}",
            config.network.id(),
            config.bind
        );
    }

    if config.command == Command::Serve {
        loop {
            thread::park_timeout(Duration::from_secs(60));
            if let Ok(fresh) = SeederDatabase::load(&config.database, config.network) {
                if let Ok(mut active) = database.write() {
                    *active = fresh;
                }
            }
        }
    }

    let probe = EndpointProbe::new(
        config.network,
        ProbeConfig {
            timeout: Duration::from_secs(config.timeout_secs),
            max_discovered: 1_000,
        },
    )?;
    loop {
        crawl_once(&config, &database, &probe)?;
        if config.command == Command::Crawl {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(config.interval_secs));
    }
}

/// FABLE-076: longest one crawl cycle may spend probing. A node is served
/// in DNS answers only if it was probed successfully in the last 30
/// minutes. Proven nodes are probed first, so stopping the cycle here means
/// dead or deliberately slow candidates can no longer delay the next cycle
/// until every proven node has aged out and the answers go empty.
const CRAWL_CYCLE_BUDGET: Duration = Duration::from_secs(10 * 60);

fn crawl_budget_spent(elapsed: Duration) -> bool {
    elapsed >= CRAWL_CYCLE_BUDGET
}

fn crawl_once(
    config: &Config,
    shared: &Arc<RwLock<SeederDatabase>>,
    probe: &EndpointProbe,
) -> Result<(), String> {
    let now = atho_seeder::database::now_unix();
    let allow_private = matches!(config.network, Network::Regnet | Network::Prunetest);
    let mut initial = Vec::new();
    for seed in &config.seeds {
        match resolve_seed(seed, config.network.p2p_port()) {
            Ok(endpoints) => initial.extend(
                endpoints
                    .into_iter()
                    .filter(|endpoint| is_publishable_ip(endpoint.ip(), allow_private)),
            ),
            Err(error) => {
                eprintln!("atho-seeder: seed resolution failed seed={seed} error={error}")
            }
        }
    }
    {
        let mut database = shared
            .write()
            .map_err(|_| String::from("database lock poisoned"))?;
        for endpoint in initial {
            database.add_candidate(endpoint, now);
        }
    }

    let due = shared
        .read()
        .map_err(|_| String::from("database lock poisoned"))?
        .candidates_due(now, config.retry_secs, config.max_probes);
    let mut queue = VecDeque::from(due);
    let mut queued = queue.iter().copied().collect::<BTreeSet<_>>();
    let mut attempts = 0usize;
    let mut successes = 0usize;
    let mut discovered_count = 0usize;
    let cycle_started = Instant::now();
    while let Some(endpoint) = queue.pop_front() {
        if attempts >= config.max_probes {
            break;
        }
        if crawl_budget_spent(cycle_started.elapsed()) {
            eprintln!(
                "atho-seeder: crawl cycle stopped at its time budget attempts={attempts} unprobed={}",
                queue.len() + 1
            );
            break;
        }
        attempts += 1;
        match probe.probe(endpoint) {
            Ok(result) => {
                successes += 1;
                let discovered = result.discovered.clone();
                discovered_count = discovered_count.saturating_add(discovered.len());
                let mut database = shared
                    .write()
                    .map_err(|_| String::from("database lock poisoned"))?;
                database.record_success(result);
                for candidate in discovered {
                    let is_new = database.add_candidate(candidate, now);
                    if is_new
                        && queued.insert(candidate)
                        && attempts + queue.len() < config.max_probes
                    {
                        queue.push_back(candidate);
                    }
                }
            }
            Err(error) => {
                eprintln!(
                    "atho-seeder: probe failed endpoint={endpoint} class={:?} error={}",
                    error.kind, error.detail
                );
                shared
                    .write()
                    .map_err(|_| String::from("database lock poisoned"))?
                    .record_failure(endpoint, now, error.kind);
            }
        }
    }

    let (known, healthy_v4, healthy_v6) = {
        let mut database = shared
            .write()
            .map_err(|_| String::from("database lock poisoned"))?;
        database.prune(now, 30 * 24 * 60 * 60);
        database.save(&config.database)?;
        let mut health = HealthPolicy::for_network(config.network);
        health.min_consecutive_successes = config.min_successes;
        health.min_observations = config.min_successes as usize;
        (
            database.nodes.len(),
            database
                .healthy_endpoints(false, now, &health, usize::MAX, 0)
                .len(),
            database
                .healthy_endpoints(true, now, &health, usize::MAX, 0)
                .len(),
        )
    };
    println!(
        "{}",
        serde_json::to_string(&json!({
            "network": config.network.id(),
            "attempted": attempts,
            "successful": successes,
            "addresses_discovered": discovered_count,
            "known_endpoints": known,
            "published_ipv4": healthy_v4,
            "published_ipv6": healthy_v6,
            "database": config.database,
        }))
        .map_err(|err| err.to_string())?
    );
    Ok(())
}

fn resolve_seed(seed: &str, default_port: u16) -> Result<Vec<SocketAddr>, String> {
    let target = if let Ok(ip) = seed.parse::<IpAddr>() {
        SocketAddr::new(ip, default_port).to_string()
    } else if seed.parse::<SocketAddr>().is_ok()
        || seed
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    {
        seed.to_string()
    } else {
        format!("{seed}:{default_port}")
    };
    let mut endpoints = target
        .to_socket_addrs()
        .map_err(|err| format!("cannot resolve {target}: {err}"))?
        .collect::<Vec<_>>();
    endpoints.sort();
    endpoints.dedup();
    Ok(endpoints)
}

fn parse_config(args: &[String]) -> Result<Config, String> {
    let command = match args.first().map(String::as_str) {
        Some("run") => Command::Run,
        Some("crawl") => Command::Crawl,
        Some("serve") => Command::Serve,
        Some(value) => return Err(format!("unknown command '{value}'")),
        None => return Err(String::from("missing command")),
    };
    let network = option(args, "--network")
        .map(|raw| Network::parse(raw).ok_or_else(|| format!("unknown network '{raw}'")))
        .transpose()?
        .unwrap_or(Network::Testnet);
    let database = option(args, "--database")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("atho-seeder-{}.json", network.cli_arg())));
    let mut seeds = repeated(args, "--seed");
    if seeds.is_empty() {
        seeds = configured_bootstrap_peers(network);
    }
    if command != Command::Serve && seeds.is_empty() {
        return Err(String::from(
            "no bootstrap seeds configured; add --seed HOST[:PORT]",
        ));
    }
    Ok(Config {
        command,
        network,
        database,
        seeds,
        zone: option(args, "--zone").map(ToOwned::to_owned),
        bind: parse(args, "--bind", "127.0.0.1:5353")?,
        ttl_secs: parse(args, "--ttl", "300")?,
        max_answers: parse(args, "--max-answers", "8")?,
        interval_secs: parse::<u64>(args, "--interval", "300")?.max(30),
        retry_secs: parse::<u64>(args, "--retry", "300")?.max(30),
        timeout_secs: parse::<u64>(args, "--timeout", "5")?.clamp(1, 30),
        max_probes: parse::<usize>(args, "--max-probes", "2048")?.clamp(1, 100_000),
        min_successes: parse::<u32>(args, "--min-successes", "2")?.clamp(1, 16),
    })
}

fn parse<T: std::str::FromStr>(args: &[String], key: &str, default: &str) -> Result<T, String> {
    option(args, key)
        .unwrap_or(default)
        .parse::<T>()
        .map_err(|_| format!("invalid value for {key}"))
}

fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == key)
        .map(|pair| pair[1].as_str())
}

fn repeated(args: &[String], key: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == key)
        .map(|pair| pair[1].clone())
        .collect()
}

fn usage() {
    println!(
        "Atho endpoint crawler and DNS seed service\n\n\
Usage:\n  \
atho-seeder crawl [options]\n  \
atho-seeder run --zone seed.example.org [options]\n  \
atho-seeder serve --zone seed.example.org [options]\n\n\
Options:\n  \
--network NETWORK       mainnet, testnet, regnet, or prunetest (default testnet)\n  \
--database PATH         persistent health database\n  \
--seed HOST[:PORT]      initial candidate; repeat for independent sources\n  \
--zone DOMAIN           exact DNS name served by run/serve\n  \
--bind IP:PORT          UDP DNS bind (default 127.0.0.1:5353)\n  \
--ttl SECONDS           DNS TTL, clamped to 60..3600 (default 300)\n  \
--max-answers COUNT     A or AAAA records per response (default 8)\n  \
--interval SECONDS      run-mode crawl interval (default 300)\n  \
--retry SECONDS         minimum time between endpoint probes (default 300)\n  \
--timeout SECONDS       per-I/O probe timeout (default 5)\n  \
--max-probes COUNT      maximum probes per crawl cycle (default 2048)\n  \
--min-successes COUNT   successes required before DNS publication (default 2)"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crawl_cycle_budget_is_well_inside_the_dns_health_window() {
        // FABLE-076
        assert!(!crawl_budget_spent(Duration::from_secs(9 * 60)));
        assert!(crawl_budget_spent(CRAWL_CYCLE_BUDGET));
        assert!(CRAWL_CYCLE_BUDGET <= Duration::from_secs(30 * 60 / 2));
    }

    #[test]
    fn cli_defaults_to_testnet_and_builtin_sources() {
        let config = parse_config(&[String::from("crawl")]).unwrap();
        assert_eq!(config.network, Network::Testnet);
        assert!(!config.seeds.is_empty());
        assert_eq!(config.bind, "127.0.0.1:5353".parse().unwrap());
    }

    #[test]
    fn repeated_seed_arguments_are_preserved() {
        let config = parse_config(&[
            String::from("crawl"),
            String::from("--seed"),
            String::from("one.example"),
            String::from("--seed"),
            String::from("two.example:9100"),
        ])
        .unwrap();
        assert_eq!(config.seeds, ["one.example", "two.example:9100"]);
    }

    #[test]
    fn bare_ipv6_seed_uses_the_network_port() {
        assert_eq!(
            resolve_seed("::1", 9100).unwrap(),
            vec!["[::1]:9100".parse().unwrap()]
        );
    }
}

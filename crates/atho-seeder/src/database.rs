// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::network::Network;
use atho_p2p::protocol::{serves_blocks, NODE_PQC_TRANSPORT, NODE_WITNESS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SEEDER_DATABASE_VERSION: u32 = 1;
pub const MAX_OBSERVATIONS_PER_NODE: usize = 32;
pub const MAX_DATABASE_NODES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeFailure {
    Connect,
    Transport,
    Identity,
    Version,
    Timeout,
    Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeObservation {
    pub attempted_at_unix: u64,
    pub success: bool,
    pub latency_ms: Option<u64>,
    pub failure: Option<ProbeFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub endpoint: SocketAddr,
    pub attempted_at_unix: u64,
    pub latency_ms: u64,
    pub services: u64,
    pub protocol_version: u32,
    pub best_height: u64,
    pub node_identity: String,
    pub discovered: Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub endpoint: SocketAddr,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub last_attempt_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub services: u64,
    pub protocol_version: u32,
    pub best_height: u64,
    pub node_identity: Option<String>,
    pub observations: Vec<ProbeObservation>,
}

impl NodeRecord {
    fn candidate(endpoint: SocketAddr, now: u64) -> Self {
        Self {
            endpoint,
            first_seen_unix: now,
            last_seen_unix: now,
            last_attempt_unix: None,
            last_success_unix: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            services: 0,
            protocol_version: 0,
            best_height: 0,
            node_identity: None,
            observations: Vec::new(),
        }
    }

    pub fn success_ratio(&self) -> f64 {
        if self.observations.is_empty() {
            return 0.0;
        }
        let successes = self
            .observations
            .iter()
            .filter(|observation| observation.success)
            .count();
        successes as f64 / self.observations.len() as f64
    }

    pub fn median_latency_ms(&self) -> Option<u64> {
        let mut samples = self
            .observations
            .iter()
            .filter_map(|observation| {
                observation
                    .success
                    .then_some(observation.latency_ms)
                    .flatten()
            })
            .collect::<Vec<_>>();
        if samples.is_empty() {
            return None;
        }
        samples.sort_unstable();
        Some(samples[samples.len() / 2])
    }

    pub fn is_healthy(&self, now: u64, policy: &HealthPolicy) -> bool {
        let Some(last_success) = self.last_success_unix else {
            return false;
        };
        let required = NODE_WITNESS | NODE_PQC_TRANSPORT;
        self.endpoint.port() == policy.required_port
            && is_publishable_ip(self.endpoint.ip(), policy.allow_private_ips)
            && now.saturating_sub(last_success) <= policy.max_success_age_secs
            && self.consecutive_successes >= policy.min_consecutive_successes
            && self.observations.len() >= policy.min_observations
            && self.success_ratio() >= policy.min_success_ratio
            && self.services & required == required
            && serves_blocks(self.services)
    }

    fn push_observation(&mut self, observation: ProbeObservation) {
        self.observations.push(observation);
        if self.observations.len() > MAX_OBSERVATIONS_PER_NODE {
            let remove = self.observations.len() - MAX_OBSERVATIONS_PER_NODE;
            self.observations.drain(..remove);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealthPolicy {
    pub required_port: u16,
    pub min_consecutive_successes: u32,
    pub min_observations: usize,
    pub min_success_ratio: f64,
    pub max_success_age_secs: u64,
    pub allow_private_ips: bool,
}

impl HealthPolicy {
    pub fn for_network(network: Network) -> Self {
        Self {
            required_port: network.p2p_port(),
            min_consecutive_successes: 2,
            min_observations: 2,
            min_success_ratio: 0.5,
            max_success_age_secs: 30 * 60,
            allow_private_ips: matches!(network, Network::Regnet | Network::Prunetest),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeederDatabase {
    pub version: u32,
    pub network: Network,
    pub updated_at_unix: u64,
    pub nodes: BTreeMap<String, NodeRecord>,
}

impl SeederDatabase {
    pub fn new(network: Network) -> Self {
        Self {
            version: SEEDER_DATABASE_VERSION,
            network,
            updated_at_unix: now_unix(),
            nodes: BTreeMap::new(),
        }
    }

    pub fn load(path: &Path, network: Network) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new(network));
        }
        let bytes = fs::read(path)
            .map_err(|err| format!("cannot read seeder database {}: {err}", path.display()))?;
        let database: Self = serde_json::from_slice(&bytes)
            .map_err(|err| format!("invalid seeder database {}: {err}", path.display()))?;
        if database.version != SEEDER_DATABASE_VERSION || database.network != network {
            return Err(format!(
                "seeder database {} belongs to a different version or network",
                path.display()
            ));
        }
        if database.nodes.len() > MAX_DATABASE_NODES {
            return Err(format!(
                "seeder database {} exceeds its node limit",
                path.display()
            ));
        }
        Ok(database)
    }

    pub fn save(&mut self, path: &Path) -> Result<(), String> {
        self.updated_at_unix = now_unix();
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let temporary = path.with_extension("json.tmp");
        if temporary.exists() {
            fs::remove_file(&temporary).map_err(|err| err.to_string())?;
        }
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut output = options
            .open(&temporary)
            .map_err(|err| format!("cannot create {}: {err}", temporary.display()))?;
        serde_json::to_writer_pretty(&mut output, self).map_err(|err| err.to_string())?;
        output.write_all(b"\n").map_err(|err| err.to_string())?;
        output.sync_all().map_err(|err| err.to_string())?;
        fs::rename(&temporary, path).map_err(|err| err.to_string())?;
        Ok(())
    }

    pub fn add_candidate(&mut self, endpoint: SocketAddr, seen_at_unix: u64) -> bool {
        if self.nodes.contains_key(&endpoint.to_string()) {
            if let Some(record) = self.nodes.get_mut(&endpoint.to_string()) {
                record.last_seen_unix = record.last_seen_unix.max(seen_at_unix);
            }
            return false;
        }
        if self.nodes.len() >= MAX_DATABASE_NODES {
            self.evict_weakest_candidate();
        }
        if self.nodes.len() >= MAX_DATABASE_NODES {
            return false;
        }
        self.nodes.insert(
            endpoint.to_string(),
            NodeRecord::candidate(endpoint, seen_at_unix),
        );
        true
    }

    pub fn record_success(&mut self, result: ProbeResult) {
        self.add_candidate(result.endpoint, result.attempted_at_unix);
        let record = self
            .nodes
            .get_mut(&result.endpoint.to_string())
            .expect("candidate inserted before success update");
        record.last_seen_unix = result.attempted_at_unix;
        record.last_attempt_unix = Some(result.attempted_at_unix);
        record.last_success_unix = Some(result.attempted_at_unix);
        record.consecutive_successes = record.consecutive_successes.saturating_add(1);
        record.consecutive_failures = 0;
        record.services = result.services;
        record.protocol_version = result.protocol_version;
        record.best_height = result.best_height;
        record.node_identity = Some(result.node_identity);
        record.push_observation(ProbeObservation {
            attempted_at_unix: result.attempted_at_unix,
            success: true,
            latency_ms: Some(result.latency_ms),
            failure: None,
        });
    }

    pub fn record_failure(
        &mut self,
        endpoint: SocketAddr,
        attempted_at_unix: u64,
        failure: ProbeFailure,
    ) {
        self.add_candidate(endpoint, attempted_at_unix);
        let record = self
            .nodes
            .get_mut(&endpoint.to_string())
            .expect("candidate inserted before failure update");
        record.last_attempt_unix = Some(attempted_at_unix);
        record.consecutive_successes = 0;
        record.consecutive_failures = record.consecutive_failures.saturating_add(1);
        record.push_observation(ProbeObservation {
            attempted_at_unix,
            success: false,
            latency_ms: None,
            failure: Some(failure),
        });
    }

    /// Picks the endpoints to probe this cycle.
    ///
    /// Nodes that have answered before are re-probed first (stalest attempt
    /// first) so they stay inside the health window even when peers gossip
    /// thousands of never-tried addresses. Unproven candidates fill the rest
    /// of the budget, with at least a quarter of it reserved so discovery
    /// of new nodes is never starved.
    pub fn candidates_due(&self, now: u64, retry_secs: u64, max: usize) -> Vec<SocketAddr> {
        let (mut proven, mut unproven): (Vec<_>, Vec<_>) = self
            .nodes
            .values()
            .filter(|record| {
                record
                    .last_attempt_unix
                    .is_none_or(|last| now.saturating_sub(last) >= retry_secs)
            })
            .partition(|record| record.last_success_unix.is_some());
        proven.sort_by(|left, right| {
            left.last_attempt_unix
                .cmp(&right.last_attempt_unix)
                .then(left.consecutive_failures.cmp(&right.consecutive_failures))
                .then(left.endpoint.cmp(&right.endpoint))
        });
        unproven.sort_by(|left, right| {
            left.consecutive_failures
                .cmp(&right.consecutive_failures)
                .then(left.last_attempt_unix.cmp(&right.last_attempt_unix))
                .then(left.endpoint.cmp(&right.endpoint))
        });
        let reserved_for_unproven = unproven.len().min(max / 4);
        let proven_take = proven.len().min(max.saturating_sub(reserved_for_unproven));
        let unproven_take = max.saturating_sub(proven_take);
        proven
            .into_iter()
            .take(proven_take)
            .chain(unproven.into_iter().take(unproven_take))
            .map(|record| record.endpoint)
            .collect()
    }

    pub fn healthy_endpoints(
        &self,
        family_v6: bool,
        now: u64,
        policy: &HealthPolicy,
        max: usize,
        rotation: usize,
    ) -> Vec<SocketAddr> {
        let mut records = self
            .nodes
            .values()
            .filter(|record| record.endpoint.is_ipv6() == family_v6)
            .filter(|record| record.is_healthy(now, policy))
            .collect::<Vec<_>>();
        records.sort_by(|left, right| {
            right
                .success_ratio()
                .total_cmp(&left.success_ratio())
                .then(right.consecutive_successes.cmp(&left.consecutive_successes))
                .then(left.median_latency_ms().cmp(&right.median_latency_ms()))
                .then(left.endpoint.cmp(&right.endpoint))
        });
        if !records.is_empty() {
            let record_count = records.len();
            records.rotate_left(rotation % record_count);
        }
        let mut selected = Vec::new();
        let mut groups = BTreeSet::new();
        for record in &records {
            if groups.insert(network_group(record.endpoint.ip())) {
                selected.push(record.endpoint);
                if selected.len() >= max {
                    return selected;
                }
            }
        }
        for record in records {
            if !selected.contains(&record.endpoint) {
                selected.push(record.endpoint);
                if selected.len() >= max {
                    break;
                }
            }
        }
        selected
    }

    pub fn prune(&mut self, now: u64, max_age_secs: u64) {
        self.nodes.retain(|_, record| {
            now.saturating_sub(record.last_seen_unix) <= max_age_secs
                || record
                    .last_success_unix
                    .is_some_and(|last| now.saturating_sub(last) <= max_age_secs)
        });
    }

    fn evict_weakest_candidate(&mut self) {
        let key = self
            .nodes
            .iter()
            .filter(|(_, record)| record.last_success_unix.is_none())
            .max_by_key(|(_, record)| {
                (
                    record.consecutive_failures,
                    std::cmp::Reverse(record.last_seen_unix),
                )
            })
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            self.nodes.remove(&key);
        }
    }
}

pub fn network_group(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("v4-{}.{}", octets[0], octets[1])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!("v6-{:04x}-{:04x}", segments[0], segments[1])
        }
    }
}

pub fn is_publishable_ip(ip: IpAddr, allow_private: bool) -> bool {
    if allow_private {
        return !ip.is_unspecified() && !ip.is_multicast();
    }
    atho_p2p::external_address::is_public_ip(ip)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_p2p::protocol::{NODE_NETWORK, NODE_PQC_TRANSPORT, NODE_WITNESS};

    fn success(endpoint: SocketAddr, at: u64, latency: u64) -> ProbeResult {
        ProbeResult {
            endpoint,
            attempted_at_unix: at,
            latency_ms: latency,
            services: NODE_NETWORK | NODE_WITNESS | NODE_PQC_TRANSPORT,
            protocol_version: 1,
            best_height: 10,
            node_identity: format!("identity-{endpoint}"),
            discovered: Vec::new(),
        }
    }

    #[test]
    fn known_good_nodes_are_reprobed_before_gossiped_junk() {
        let mut database = SeederDatabase::new(Network::Testnet);
        let good: Vec<SocketAddr> = (1..=3)
            .map(|i| format!("8.8.{i}.1:9100").parse().unwrap())
            .collect();
        for endpoint in &good {
            database.record_success(success(*endpoint, 1_000, 20));
        }
        // A peer gossips far more never-tried addresses than the budget.
        for i in 0..500u32 {
            let endpoint = SocketAddr::from(([11, (i >> 8) as u8, i as u8, 7], 9100));
            database.add_candidate(endpoint, 1_000);
        }
        let due = database.candidates_due(2_000, 300, 8);
        assert_eq!(due.len(), 8);
        assert_eq!(&due[..3], good.as_slice(), "proven nodes come first");
        // The rest of the budget still explores new candidates.
        assert!(due[3..].iter().all(|endpoint| !good.contains(endpoint)));

        // With many proven nodes, a quarter of the budget stays for discovery.
        for i in 0..20u8 {
            let endpoint = SocketAddr::from(([9, 9, i, 1], 9100));
            database.record_success(success(endpoint, 1_000, 20));
        }
        let due = database.candidates_due(2_000, 300, 8);
        let unproven = due
            .iter()
            .filter(|endpoint| endpoint.ip().to_string().starts_with("11."))
            .count();
        assert_eq!(unproven, 2);
    }

    #[test]
    fn only_repeated_recent_successes_are_published() {
        let endpoint: SocketAddr = "8.8.8.8:9100".parse().unwrap();
        let mut database = SeederDatabase::new(Network::Testnet);
        let policy = HealthPolicy::for_network(Network::Testnet);
        database.record_success(success(endpoint, 1_000, 50));
        assert!(!database.nodes[&endpoint.to_string()].is_healthy(1_001, &policy));
        database.record_success(success(endpoint, 1_100, 40));
        assert!(database.nodes[&endpoint.to_string()].is_healthy(1_101, &policy));
        assert!(!database.nodes[&endpoint.to_string()].is_healthy(3_000, &policy));
    }

    #[test]
    fn response_selection_prefers_distinct_network_groups() {
        let mut database = SeederDatabase::new(Network::Testnet);
        for raw in ["8.8.1.1:9100", "8.8.2.2:9100", "9.9.1.1:9100"] {
            let endpoint = raw.parse().unwrap();
            database.record_success(success(endpoint, 1_000, 20));
            database.record_success(success(endpoint, 1_100, 20));
        }
        let selected = database.healthy_endpoints(
            false,
            1_101,
            &HealthPolicy::for_network(Network::Testnet),
            2,
            0,
        );
        assert_eq!(selected.len(), 2);
        assert_ne!(
            network_group(selected[0].ip()),
            network_group(selected[1].ip())
        );
    }

    #[test]
    fn public_filter_rejects_non_routable_ranges() {
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "ff02::1",
            "224.0.0.1",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.0.1",
            "0.1.2.3",
        ] {
            assert!(!is_publishable_ip(raw.parse().unwrap(), false), "{raw}");
        }
        assert!(is_publishable_ip("8.8.8.8".parse().unwrap(), false));
        assert!(is_publishable_ip(
            "2606:4700:4700::1111".parse().unwrap(),
            false
        ));
    }
}

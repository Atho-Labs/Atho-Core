// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Peer address discovery, scoring, and outbound candidate selection.
use crate::config::network_params;
use crate::peer::{PeerBook, PeerState};
use crate::protocol::{PeerAddress, ProtocolError, VersionMessage};
use atho_core::network::Network;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct AddressManager {
    network: Network,
    peers: PeerBook,
    peers_per_ip: BTreeMap<IpAddr, usize>,
    peers_per_subnet: BTreeMap<String, usize>,
    peers_per_source: BTreeMap<String, usize>,
}

impl AddressManager {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            peers: PeerBook::new(network),
            peers_per_ip: BTreeMap::new(),
            peers_per_subnet: BTreeMap::new(),
            peers_per_source: BTreeMap::new(),
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn add_manual_peer(&mut self, remote_addr: impl Into<String>) {
        self.peers.add_manual_peer(remote_addr);
    }

    pub fn manual_peers(&self) -> Vec<String> {
        self.peers.manual_peers()
    }

    pub fn accept_version(
        &mut self,
        remote_addr: impl Into<String>,
        version: &VersionMessage,
    ) -> Result<(), ProtocolError> {
        let remote_addr = remote_addr.into();
        let limits = network_params(self.network).limits;
        if self.peers.is_manual_peer(&remote_addr)
            && !self.peers.contains_address(&remote_addr)
            && self.peers.peer_count() >= limits.max_known_peers
        {
            self.evict_oldest_untrusted_peer();
        }
        self.peers.accept_version(remote_addr, version)
    }

    pub fn note_gossip_addresses(
        &mut self,
        addresses: &[PeerAddress],
        public_source: bool,
    ) -> Result<Vec<PeerAddress>, ProtocolError> {
        self.note_gossip_addresses_from_source(None, addresses, public_source)
    }

    pub fn note_gossip_addresses_from_source(
        &mut self,
        source_peer: Option<&str>,
        addresses: &[PeerAddress],
        public_source: bool,
    ) -> Result<Vec<PeerAddress>, ProtocolError> {
        let mut accepted = Vec::new();
        let mut seen = BTreeSet::new();
        let now = now_unix();
        let source_key = source_peer.map(normalized_peer_host);
        let source_count = source_key
            .as_ref()
            .and_then(|source| self.peers_per_source.get(source))
            .copied()
            .unwrap_or_default();
        let mut new_from_source = 0usize;
        let max_from_source = network_params(self.network).limits.max_addr_per_source;
        for address in addresses
            .iter()
            .take(network_params(self.network).limits.max_addr_per_message)
        {
            let key = format_remote_addr(address);
            if !seen.insert(key.clone()) {
                continue;
            }
            if source_key.is_some()
                && source_count.saturating_add(new_from_source) >= max_from_source
            {
                continue;
            }
            if !address_is_acceptable(self.network, address, public_source, now) {
                continue;
            }
            let mut address = address.clone();
            if address.last_seen_unix == 0 {
                address.last_seen_unix = now;
            }
            if let Some(ip) = parse_ip(&address.host) {
                if self.ip_count(ip) >= network_params(self.network).limits.max_peers_per_ip {
                    continue;
                }
                let subnet = subnet_key(ip);
                if self.subnet_count(&subnet)
                    >= network_params(self.network).limits.max_peers_per_subnet
                {
                    continue;
                }
            }
            let limits = network_params(self.network).limits;
            let untrusted_capacity = limits
                .max_known_peers
                .saturating_sub(limits.trusted_peer_reserve)
                .max(1);
            if !self.peers.contains_address(&key) && self.peers.peer_count() >= untrusted_capacity {
                self.evict_oldest_untrusted_peer();
                if self.peers.peer_count() >= untrusted_capacity {
                    break;
                }
            }
            match self
                .peers
                .note_address(address.clone(), source_key.as_deref())
            {
                Ok(is_new) => {
                    if is_new {
                        if let Some(ip) = parse_ip(&address.host) {
                            *self.peers_per_ip.entry(ip).or_default() += 1;
                            *self.peers_per_subnet.entry(subnet_key(ip)).or_default() += 1;
                        }
                        if let Some(source) = source_key.as_ref() {
                            *self.peers_per_source.entry(source.clone()).or_default() += 1;
                            new_from_source = new_from_source.saturating_add(1);
                        }
                    }
                    accepted.push(address.clone());
                }
                Err(ProtocolError::PeerBookFull) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(accepted)
    }

    pub fn advertisable_addresses(&self, max: usize) -> Vec<PeerAddress> {
        self.advertisable_addresses_inner(max, false)
    }

    pub fn relay_addresses(&self, max: usize) -> Vec<PeerAddress> {
        self.advertisable_addresses_inner(max, true)
    }

    pub fn disconnect(&mut self, remote_addr: &str) {
        self.peers.disconnect(remote_addr);
    }

    pub fn remove_address(&mut self, remote_addr: &str) -> bool {
        let Some(removed) = self.peers.remove_address(remote_addr) else {
            return false;
        };
        if let Some(ip) = parse_ip(&removed.address.host) {
            decrement_count(&mut self.peers_per_ip, &ip);
            decrement_count(&mut self.peers_per_subnet, &subnet_key(ip));
        }
        if let Some(source) = removed.source_peer {
            decrement_count(&mut self.peers_per_source, &source);
        }
        true
    }

    fn advertisable_addresses_inner(&self, max: usize, relay_safe: bool) -> Vec<PeerAddress> {
        let mut seen = BTreeSet::new();
        let mut addresses = Vec::new();
        let now = now_unix();
        let public_network = !matches!(self.network, Network::Regnet | Network::Prunetest);

        let mut peers = self.peers.peers();
        peers.sort_by(|left, right| {
            right
                .successful_connections
                .cmp(&left.successful_connections)
                .then(right.connected.cmp(&left.connected))
                .then(left.ban_score.cmp(&right.ban_score))
                .then(
                    right
                        .version
                        .as_ref()
                        .map(|version| version.best_height)
                        .cmp(&left.version.as_ref().map(|version| version.best_height)),
                )
                .then(
                    right
                        .address
                        .last_seen_unix
                        .cmp(&left.address.last_seen_unix),
                )
                .then(left.address.host.cmp(&right.address.host))
                .then(left.address.port.cmp(&right.address.port))
        });

        let eligible = |peer: &PeerState| {
            if !address_is_structurally_valid(&peer.address) {
                return false;
            }
            if !relay_safe {
                return true;
            }
            if public_network && !is_publicly_routable_host(&peer.address.host) {
                return false;
            }
            !is_stale_address(self.network, peer.address.last_seen_unix, now)
        };

        let mut seen_groups = BTreeSet::new();
        for peer in peers.iter().filter(|peer| peer.successful_connections > 0) {
            if !eligible(peer) {
                continue;
            }
            let group = selection_group_key(&peer.address);
            if !seen_groups.insert(group) {
                continue;
            }
            if seen.insert((peer.address.host.clone(), peer.address.port)) {
                addresses.push(peer.address.clone());
            }
            if addresses.len() >= max {
                return addresses;
            }
        }

        let mut seen_sources = BTreeSet::new();
        for peer in &peers {
            if !eligible(peer) {
                continue;
            }
            let Some(source_peer) = peer.source_peer.as_ref() else {
                continue;
            };
            if !seen_sources.insert(source_peer.clone()) {
                continue;
            }
            if seen.insert((peer.address.host.clone(), peer.address.port)) {
                addresses.push(peer.address.clone());
            }
            if addresses.len() >= max {
                return addresses;
            }
        }

        for peer in &peers {
            if !eligible(peer) {
                continue;
            }
            let group = selection_group_key(&peer.address);
            if !seen_groups.insert(group) {
                continue;
            }
            if seen.insert((peer.address.host.clone(), peer.address.port)) {
                addresses.push(peer.address.clone());
            }
            if addresses.len() >= max {
                return addresses;
            }
        }

        for peer in peers {
            if !eligible(&peer) {
                continue;
            }
            if seen.insert((peer.address.host.clone(), peer.address.port)) {
                addresses.push(peer.address);
            }
            if addresses.len() >= max {
                return addresses;
            }
        }

        for manual in self.peers.manual_peers() {
            if let Some(address) = parse_remote_addr(&manual, self.network.p2p_port()) {
                if !address_is_structurally_valid(&address) {
                    continue;
                }
                if relay_safe {
                    let public_network =
                        !matches!(self.network, Network::Regnet | Network::Prunetest);
                    if public_network && !is_publicly_routable_host(&address.host) {
                        continue;
                    }
                    if is_stale_address(self.network, address.last_seen_unix, now) {
                        continue;
                    }
                }
                if seen.insert((address.host.clone(), address.port)) {
                    addresses.push(address);
                }
            }
            if addresses.len() >= max {
                break;
            }
        }
        addresses
    }

    pub fn peers(&self) -> Vec<PeerState> {
        self.peers.peers()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.peer_count()
    }

    pub fn fresh_peer_count(&self) -> usize {
        let now = now_unix();
        self.peers
            .peers()
            .into_iter()
            .filter(|peer| !is_stale_address(self.network, peer.address.last_seen_unix, now))
            .count()
    }

    pub fn stale_peer_count(&self) -> usize {
        let now = now_unix();
        self.peers
            .peers()
            .into_iter()
            .filter(|peer| is_stale_address(self.network, peer.address.last_seen_unix, now))
            .count()
    }

    pub fn best_height(&self) -> u64 {
        self.peers.best_height()
    }

    fn ip_count(&self, ip: IpAddr) -> usize {
        self.peers_per_ip.get(&ip).copied().unwrap_or(0)
    }

    fn subnet_count(&self, subnet: &str) -> usize {
        self.peers_per_subnet.get(subnet).copied().unwrap_or(0)
    }

    fn evict_oldest_untrusted_peer(&mut self) {
        let candidate = self
            .peers
            .peers()
            .into_iter()
            .filter(|peer| {
                !peer.connected && peer.successful_connections == 0 && peer.source_peer.is_some()
            })
            .min_by_key(|peer| peer.address.last_seen_unix);
        let Some(candidate) = candidate else {
            return;
        };
        let key = format_remote_addr(&candidate.address);
        let Some(removed) = self.peers.remove_address(&key) else {
            return;
        };
        if let Some(ip) = parse_ip(&removed.address.host) {
            decrement_count(&mut self.peers_per_ip, &ip);
            decrement_count(&mut self.peers_per_subnet, &subnet_key(ip));
        }
        if let Some(source) = removed.source_peer {
            decrement_count(&mut self.peers_per_source, &source);
        }
    }
}

fn decrement_count<K: Ord>(counts: &mut BTreeMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

fn selection_group_key(address: &PeerAddress) -> String {
    parse_ip(&address.host)
        .map(subnet_key)
        .unwrap_or_else(|| address.host.to_ascii_lowercase())
}

pub fn parse_remote_addr(remote_addr: &str, default_port: u16) -> Option<PeerAddress> {
    if let Ok(socket_addr) = SocketAddr::from_str(remote_addr) {
        return Some(PeerAddress {
            host: canonical_ip(socket_addr.ip()).to_string(),
            port: socket_addr.port(),
            services: 0,
            last_seen_unix: 0,
        });
    }
    // A bare IPv6 address ends in a numeric segment, not an implicit port.
    // Parse it before considering the host:port form.
    if let Some(ip) = parse_ip(remote_addr) {
        return Some(PeerAddress {
            host: ip.to_string(),
            port: default_port,
            services: 0,
            last_seen_unix: 0,
        });
    }
    if let Some((host, port)) = remote_addr.rsplit_once(':') {
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(port) = port.parse::<u16>() {
            return Some(PeerAddress {
                host: host.to_string(),
                port,
                services: 0,
                last_seen_unix: 0,
            });
        }
    }
    Some(PeerAddress {
        host: remote_addr.to_string(),
        port: default_port,
        services: 0,
        last_seen_unix: 0,
    })
}

pub fn format_remote_addr(address: &PeerAddress) -> String {
    if let Some(ip) = parse_ip(&address.host) {
        return SocketAddr::new(ip, address.port).to_string();
    }
    format!("{}:{}", address.host, address.port)
}

/// Returns the stable host identity used for abuse accounting. Socket source ports are
/// intentionally discarded because an attacker can choose a new one for every connection.
pub fn normalized_peer_host(remote_addr: &str) -> String {
    let remote_addr = remote_addr.trim();
    if let Ok(socket_addr) = SocketAddr::from_str(remote_addr) {
        return canonical_ip(socket_addr.ip()).to_string();
    }
    if let Some(ip) = parse_ip(remote_addr) {
        return ip.to_string();
    }
    let host = remote_addr
        .rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .map(|(host, _)| host)
        .unwrap_or(remote_addr)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.to_ascii_lowercase()
}

fn parse_ip(host: &str) -> Option<IpAddr> {
    host.parse().ok().map(canonical_ip)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

fn is_publicly_routable_host(host: &str) -> bool {
    let Some(ip) = parse_ip(host) else {
        return is_public_dns_name(host);
    };
    crate::external_address::is_public_ip(ip)
}

fn is_public_dns_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".internal")
        || !host.contains('.')
    {
        return false;
    }
    dns_name_is_well_formed(host)
}

fn dns_name_is_well_formed(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || host.contains('/')
        || host.contains('\\')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn address_is_acceptable(
    network: Network,
    address: &PeerAddress,
    public_source: bool,
    now_unix: u64,
) -> bool {
    if !address_is_structurally_valid(address) {
        return false;
    }
    // Peer-controlled DNS lookups are both blocking and an accounting bypass. Public gossip
    // therefore carries resolved IPs only; configured/manual peers may still use DNS names.
    if public_source && parse_ip(&address.host).is_none() {
        return false;
    }
    if public_source && !is_publicly_routable_host(&address.host) {
        return false;
    }
    let too_far_in_future = address.last_seen_unix
        > now_unix.saturating_add(network_params(network).limits.max_peer_address_future_secs);
    !(public_source
        && (is_stale_address(network, address.last_seen_unix, now_unix) || too_far_in_future))
}

fn address_is_structurally_valid(address: &PeerAddress) -> bool {
    address.port != 0
        && (parse_ip(&address.host).is_some() || dns_name_is_well_formed(&address.host))
}

fn is_stale_address(network: Network, last_seen_unix: u64, now_unix: u64) -> bool {
    if last_seen_unix == 0 {
        return false;
    }
    now_unix.saturating_sub(last_seen_unix)
        > network_params(network).limits.max_peer_address_age_secs
}

pub fn subnet_key(ip: IpAddr) -> String {
    match canonical_ip(ip) {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("{}.{}", octets[0], octets[1])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!("{:x}:{:x}", segments[0], segments[1])
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MIN_SUPPORTED_PROTOCOL_VERSION;
    use crate::protocol::{Hash48, LOCAL_NODE_SERVICES};
    use atho_core::consensus::rules;
    use atho_core::genesis;

    #[test]
    fn ipv6_defaults_and_forwarded_ports_preserve_endpoint_identity() {
        let bare = parse_remote_addr("2001:4860:4860::8888", 56000).unwrap();
        assert_eq!(bare.host, "2001:4860:4860::8888");
        assert_eq!(bare.port, 56000);
        for endpoint in ["8.8.8.8:45678", "[2001:4860:4860::8888]:45678"] {
            let parsed = parse_remote_addr(endpoint, 56000).unwrap();
            assert_eq!(parsed.port, 45678);
            assert_eq!(format_remote_addr(&parsed), endpoint);
        }
    }

    #[test]
    fn mapped_ipv4_spellings_share_source_ip_and_subnet_quotas() {
        assert_eq!(
            normalized_peer_host("[::ffff:8.8.8.8]:45678"),
            normalized_peer_host("8.8.8.8:12345")
        );
        assert_eq!(
            subnet_key("::ffff:8.8.8.8".parse().unwrap()),
            subnet_key("8.8.8.8".parse().unwrap())
        );
        let mut manager = AddressManager::new(Network::Mainnet);
        let limit = network_params(Network::Mainnet).limits.max_addr_per_source;
        let first = (0..limit)
            .map(|index| PeerAddress {
                host: format!("11.{index}.1.1"),
                port: 45678,
                services: LOCAL_NODE_SERVICES,
                last_seen_unix: now_unix(),
            })
            .collect::<Vec<_>>();
        let accepted = manager
            .note_gossip_addresses_from_source(Some("8.8.8.8:1"), &first, true)
            .unwrap();
        // Each message is independently bounded; fill the per-source budget
        // without assuming that the message cap equals the source cap.
        let mut count = accepted.len();
        for chunk in
            first[count..].chunks(network_params(Network::Mainnet).limits.max_addr_per_message)
        {
            count += manager
                .note_gossip_addresses_from_source(Some("8.8.8.8:2"), chunk, true)
                .unwrap()
                .len();
        }
        assert_eq!(count, limit);
        let next = PeerAddress {
            host: "9.9.9.9".into(),
            port: 45678,
            services: LOCAL_NODE_SERVICES,
            last_seen_unix: now_unix(),
        };
        assert!(manager
            .note_gossip_addresses_from_source(Some("[::ffff:8.8.8.8]:3"), &[next], true)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn public_discovery_rejects_mapped_private_and_reserved_addresses() {
        for host in [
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
            assert!(!is_publicly_routable_host(host), "{host}");
        }
        assert!(is_publicly_routable_host("8.8.8.8"));
        assert!(is_publicly_routable_host("2606:4700:4700::1111"));
    }

    #[test]
    fn public_gossip_rejects_private_addresses() {
        let mut manager = AddressManager::new(Network::Mainnet);
        manager
            .note_gossip_addresses(
                &[
                    PeerAddress {
                        host: String::from("127.0.0.1"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: 0,
                    },
                    PeerAddress {
                        host: String::from("8.8.8.8"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: 0,
                    },
                ],
                true,
            )
            .expect("gossip");
        let addresses = manager.advertisable_addresses(8);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].host, "8.8.8.8");
    }

    #[test]
    fn public_gossip_rejects_malformed_local_and_stale_addresses() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let now = now_unix();
        manager
            .note_gossip_addresses(
                &[
                    PeerAddress {
                        host: String::from(""),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("bad host.example"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("Wallet.LOCAL"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("10.0.0.8"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("8.8.8.9"),
                        port: 0,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("8.8.8.10"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now
                            - network_params(Network::Mainnet)
                                .limits
                                .max_peer_address_age_secs
                            - 1,
                    },
                    PeerAddress {
                        host: String::from("8.8.8.11"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now
                            + network_params(Network::Mainnet)
                                .limits
                                .max_peer_address_future_secs
                            + 1,
                    },
                ],
                true,
            )
            .expect("gossip");

        let addresses = manager.advertisable_addresses(8);
        assert!(addresses.is_empty());
    }

    #[test]
    fn regnet_gossip_allows_local_addresses() {
        let mut manager = AddressManager::new(Network::Regnet);
        let accepted = manager
            .note_gossip_addresses(
                &[PeerAddress {
                    host: String::from("127.0.0.1"),
                    port: 18445,
                    services: 0,
                    last_seen_unix: 0,
                }],
                false,
            )
            .expect("gossip");
        assert_eq!(accepted.len(), 1);
        assert_eq!(manager.advertisable_addresses(8)[0].host, "127.0.0.1");
    }

    #[test]
    fn one_source_cannot_fill_the_peer_table() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let limit = network_params(Network::Mainnet).limits.max_addr_per_source;
        let now = now_unix();
        let addresses = (0..limit + 12)
            .map(|index| PeerAddress {
                host: format!("11.{}.0.1", index),
                port: 56000,
                services: 0,
                last_seen_unix: now,
            })
            .collect::<Vec<_>>();

        let accepted = manager
            .note_gossip_addresses_from_source(Some("source-a"), &addresses, true)
            .expect("first gossip");
        assert_eq!(accepted.len(), limit);

        let more = manager
            .note_gossip_addresses_from_source(
                Some("source-a"),
                &[PeerAddress {
                    host: String::from("12.0.0.1"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("second gossip");
        assert!(more.is_empty());

        let other_source = manager
            .note_gossip_addresses_from_source(
                Some("source-b"),
                &[PeerAddress {
                    host: String::from("12.0.0.1"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("other source");
        assert_eq!(other_source.len(), 1);
    }

    #[test]
    fn one_subnet_cannot_dominate_public_peer_table() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let limit = network_params(Network::Mainnet).limits.max_peers_per_subnet;
        let now = now_unix();
        let clustered = (0..limit + 8)
            .map(|index| PeerAddress {
                host: format!("11.7.7.{}", index + 1),
                port: 56000,
                services: 0,
                last_seen_unix: now,
            })
            .collect::<Vec<_>>();

        let accepted = manager
            .note_gossip_addresses_from_source(Some("source-a"), &clustered, true)
            .expect("cluster gossip");
        assert_eq!(accepted.len(), limit);

        let same_subnet_from_other_source = manager
            .note_gossip_addresses_from_source(
                Some("source-b"),
                &[PeerAddress {
                    host: String::from("11.7.7.250"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("same subnet gossip");
        assert!(same_subnet_from_other_source.is_empty());

        let diverse_subnet = manager
            .note_gossip_addresses_from_source(
                Some("source-b"),
                &[PeerAddress {
                    host: String::from("11.8.8.1"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("diverse subnet gossip");
        assert_eq!(diverse_subnet.len(), 1);
    }

    #[test]
    fn address_source_limit_uses_ip_not_ephemeral_port() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let limit = network_params(Network::Mainnet).limits.max_addr_per_source;
        let now = now_unix();
        let addresses = (0..limit)
            .map(|index| PeerAddress {
                host: format!("21.{}.0.1", index),
                port: 56000,
                services: 0,
                last_seen_unix: now,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            manager
                .note_gossip_addresses_from_source(Some("44.44.44.44:40000"), &addresses, true,)
                .expect("first source port")
                .len(),
            limit
        );
        let accepted = manager
            .note_gossip_addresses_from_source(
                Some("44.44.44.44:50000"),
                &[PeerAddress {
                    host: String::from("22.0.0.1"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("second source port");
        assert!(accepted.is_empty());
    }

    #[test]
    fn peer_advertised_dns_names_are_not_public_gossip() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let accepted = manager
            .note_gossip_addresses(
                &[PeerAddress {
                    host: String::from("seed.atho.io"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now_unix(),
                }],
                true,
            )
            .expect("gossip");
        assert!(accepted.is_empty());
    }

    #[test]
    fn relay_addresses_skip_private_manual_and_stale_entries_on_public_networks() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let now = now_unix();
        manager.add_manual_peer("127.0.0.9:56000");
        manager
            .note_gossip_addresses(
                &[
                    PeerAddress {
                        host: String::from("127.0.0.1"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("8.8.4.4"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now
                            - network_params(Network::Mainnet)
                                .limits
                                .max_peer_address_age_secs
                            - 1,
                    },
                    PeerAddress {
                        host: String::from("8.8.8.8"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                ],
                false,
            )
            .expect("gossip");

        let relay = manager.relay_addresses(8);
        assert_eq!(relay.len(), 1);
        assert_eq!(relay[0].host, "8.8.8.8");
    }

    #[test]
    fn tried_peers_are_preferred_over_fresh_gossip_candidates() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let version = VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: atho_core::version::user_agent("Atho"),
            best_height: 77,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };
        let now = now_unix();
        manager
            .note_gossip_addresses(
                &[
                    PeerAddress {
                        host: String::from("8.8.8.8"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now.saturating_sub(1),
                    },
                    PeerAddress {
                        host: String::from("9.9.9.9"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                ],
                true,
            )
            .expect("seed peers");
        manager
            .accept_version("8.8.8.8:56000", &version)
            .expect("mark tried");
        manager.disconnect("8.8.8.8:56000");

        let addresses = manager.advertisable_addresses(1);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].host, "8.8.8.8");
    }

    #[test]
    fn advertisable_addresses_prefer_source_diversity_before_same_source_fill() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let now = now_unix();
        manager
            .note_gossip_addresses_from_source(
                Some("source-a"),
                &[
                    PeerAddress {
                        host: String::from("31.0.0.1"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("32.0.0.1"),
                        port: 56000,
                        services: 0,
                        last_seen_unix: now,
                    },
                ],
                true,
            )
            .expect("source a");
        manager
            .note_gossip_addresses_from_source(
                Some("source-b"),
                &[PeerAddress {
                    host: String::from("33.0.0.1"),
                    port: 56000,
                    services: 0,
                    last_seen_unix: now,
                }],
                true,
            )
            .expect("source b");

        let addresses = manager.advertisable_addresses(2);
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].host, "31.0.0.1");
        assert_eq!(addresses[1].host, "33.0.0.1");
    }

    #[test]
    fn public_gossip_accepts_explicit_non_default_listening_ports() {
        let mut manager = AddressManager::new(Network::Testnet);
        let now = now_unix();
        let accepted = manager
            .note_gossip_addresses(
                &[
                    PeerAddress {
                        host: String::from("31.0.0.42"),
                        port: 33284,
                        services: 0,
                        last_seen_unix: now,
                    },
                    PeerAddress {
                        host: String::from("31.0.0.42"),
                        port: Network::Testnet.p2p_port(),
                        services: 0,
                        last_seen_unix: now,
                    },
                ],
                true,
            )
            .expect("gossip");

        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[0].port, 33284);
        assert_eq!(accepted[1].port, Network::Testnet.p2p_port());
        assert_eq!(manager.advertisable_addresses(8).len(), 2);
        assert_eq!(manager.relay_addresses(8).len(), 2);
    }

    #[test]
    fn malformed_manual_peers_are_not_advertised_or_relayed() {
        let mut manager = AddressManager::new(Network::Mainnet);
        manager.add_manual_peer("8.8.8.8:0");
        manager.add_manual_peer("bad host.example:56000");
        manager.add_manual_peer("seed.atho.io:56000");

        let local = manager.advertisable_addresses(8);
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].host, "seed.atho.io");

        let relay = manager.relay_addresses(8);
        assert_eq!(relay.len(), 1);
        assert_eq!(relay[0].host, "seed.atho.io");
    }

    #[test]
    fn version_acceptance_updates_best_height() {
        let mut manager = AddressManager::new(Network::Mainnet);
        let version = VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Mainnet,
            user_agent: atho_core::version::user_agent("Atho"),
            best_height: 77,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Mainnet)),
            tip_hash: Hash48::ZERO,
            chainwork: Hash48::ZERO,
        };
        manager
            .accept_version("8.8.8.8:56000", &version)
            .expect("accept");
        assert_eq!(manager.best_height(), 77);
    }

    #[test]
    fn remote_addr_helpers_round_trip_ipv6_literals() {
        let parsed = parse_remote_addr("[2001:db8::1]:56000", 56000).expect("parse");
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 56000);
        assert_eq!(format_remote_addr(&parsed), "[2001:db8::1]:56000");
    }
}

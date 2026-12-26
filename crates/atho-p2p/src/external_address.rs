// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Identity-bound external endpoint discovery and migration.
//!
//! Automatic advertisement is deliberately conservative: an address observed
//! by one peer is never sufficient, and observation is separate from proof
//! that the proposed listening endpoint is reachable.

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis::genesis_hash;
use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconPublicKey, FalconSecretKey, FalconSignature};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

pub const AUTO_ENDPOINT_TTL_SECS: u64 = 45 * 60;
pub const ENDPOINT_REVERIFY_INTERVAL_SECS: u64 = 15 * 60;
pub const MIN_ENDPOINT_OBSERVERS: usize = 3;
pub const MIN_OBSERVER_NETWORKS: usize = 2;
pub const MIN_REACHABILITY_CONFIRMATIONS: usize = 2;
pub const MAX_TRACKED_ENDPOINT_ANNOUNCEMENTS: usize = 1_024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvertiseMode {
    #[default]
    Off,
    Explicit,
    Auto,
}

impl AdvertiseMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Explicit => "explicit",
            Self::Auto => "auto",
        }
    }
}

impl fmt::Display for AdvertiseMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AdvertiseMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "explicit" => Ok(Self::Explicit),
            "auto" => Ok(Self::Auto),
            _ => Err(format!(
                "invalid advertise mode {value}; expected off, explicit, or auto"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSource {
    Explicit,
    PortMapping,
    PublicInterface,
    PeerConsensus,
    Dns,
}

impl EndpointSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::PortMapping => "port_mapping",
            Self::PublicInterface => "public_interface",
            Self::PeerConsensus => "peer_consensus",
            Self::Dns => "dns",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointAnnouncement {
    pub node_id: [u8; 32],
    pub node_public_key: Vec<u8>,
    pub endpoint: String,
    pub sequence_number: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAddressStatus {
    pub advertise_mode: AdvertiseMode,
    pub advertised_endpoint: Option<String>,
    pub endpoint_source: Option<EndpointSource>,
    pub endpoint_verified: bool,
    pub endpoint_observers: usize,
    pub last_verified_unix: Option<u64>,
    pub expires_at_unix: Option<u64>,
}

#[derive(Debug, Clone)]
struct Candidate {
    endpoint: String,
    source: EndpointSource,
    observers: BTreeMap<String, String>,
    confirmations: BTreeMap<String, String>,
    verified: bool,
    last_verified_unix: Option<u64>,
    expires_at_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ExternalAddressManager {
    mode: AdvertiseMode,
    candidates: BTreeMap<String, Candidate>,
    selected: Option<String>,
    announcements: BTreeMap<[u8; 32], EndpointAnnouncement>,
    retired_endpoints: BTreeSet<String>,
}

impl ExternalAddressManager {
    pub fn new(mode: AdvertiseMode) -> Self {
        Self {
            mode,
            candidates: BTreeMap::new(),
            selected: None,
            announcements: BTreeMap::new(),
            retired_endpoints: BTreeSet::new(),
        }
    }

    pub fn mode(&self) -> AdvertiseMode {
        self.mode
    }

    pub fn add_explicit(&mut self, endpoint: impl Into<String>, now: u64) {
        if self.mode == AdvertiseMode::Off {
            return;
        }
        let endpoint = endpoint.into();
        self.upsert_candidate(endpoint.clone(), EndpointSource::Explicit, true, now, None);
        if self.mode == AdvertiseMode::Explicit || self.selected.is_none() {
            self.selected = Some(endpoint);
        }
    }

    pub fn add_dns(&mut self, endpoint: impl Into<String>, now: u64) {
        if self.mode == AdvertiseMode::Off {
            return;
        }
        let endpoint = endpoint.into();
        self.upsert_candidate(endpoint.clone(), EndpointSource::Dns, true, now, None);
        if self.mode == AdvertiseMode::Explicit || self.selected.is_none() {
            self.selected = Some(endpoint);
        }
    }

    pub fn add_auto_candidate(
        &mut self,
        endpoint: impl Into<String>,
        source: EndpointSource,
        now: u64,
    ) {
        if self.mode != AdvertiseMode::Auto {
            return;
        }
        self.upsert_candidate(
            endpoint.into(),
            source,
            false,
            now,
            Some(now.saturating_add(AUTO_ENDPOINT_TTL_SECS)),
        );
    }

    /// Records an authenticated peer's view of this node's public endpoint.
    /// Returns true once independent observation quorum is reached and a
    /// reachability challenge should be requested.
    pub fn observe(
        &mut self,
        endpoint: impl Into<String>,
        observer_node_id: impl Into<String>,
        observer_ip: IpAddr,
        authenticated: bool,
        now: u64,
    ) -> bool {
        if self.mode != AdvertiseMode::Auto || !authenticated || !is_public_ip(observer_ip) {
            return false;
        }
        let endpoint = endpoint.into();
        let prior = self
            .candidates
            .get(&endpoint)
            .map(|candidate| (candidate.verified, candidate.expires_at_unix));
        self.add_auto_candidate(endpoint.clone(), EndpointSource::PeerConsensus, now);
        let candidate = self
            .candidates
            .get_mut(&endpoint)
            .expect("candidate inserted");
        if let Some((was_verified, prior_expiry)) = prior {
            if was_verified {
                candidate.expires_at_unix = prior_expiry;
            }
        }
        candidate
            .observers
            .insert(observer_node_id.into(), network_group(observer_ip));
        if candidate
            .last_verified_unix
            .is_some_and(|verified| now.saturating_sub(verified) >= ENDPOINT_REVERIFY_INTERVAL_SECS)
        {
            candidate.verified = false;
            candidate.confirmations.clear();
        }
        has_quorum(
            &candidate.observers,
            MIN_ENDPOINT_OBSERVERS,
            MIN_OBSERVER_NETWORKS,
        )
    }

    /// Records a peer's successful active TCP reachability challenge.
    pub fn confirm_reachable(
        &mut self,
        endpoint: &str,
        verifier_node_id: impl Into<String>,
        verifier_ip: IpAddr,
        now: u64,
    ) -> bool {
        let Some(candidate) = self.candidates.get_mut(endpoint) else {
            return false;
        };
        if self.mode != AdvertiseMode::Auto || !is_public_ip(verifier_ip) {
            return false;
        }
        candidate
            .confirmations
            .insert(verifier_node_id.into(), network_group(verifier_ip));
        let observations_ok = has_quorum(
            &candidate.observers,
            MIN_ENDPOINT_OBSERVERS,
            MIN_OBSERVER_NETWORKS,
        );
        let confirmations_ok = has_quorum(
            &candidate.confirmations,
            MIN_REACHABILITY_CONFIRMATIONS,
            MIN_OBSERVER_NETWORKS,
        );
        if observations_ok && confirmations_ok {
            candidate.verified = true;
            candidate.last_verified_unix = Some(now);
            candidate.expires_at_unix = Some(now.saturating_add(AUTO_ENDPOINT_TTL_SECS));
            if self.selected.as_deref().is_some_and(|old| old != endpoint) {
                if let Some(old) = self.selected.take() {
                    self.retired_endpoints.insert(old);
                }
            }
            self.selected = Some(endpoint.to_string());
            return true;
        }
        false
    }

    pub fn expire(&mut self, now: u64) -> Vec<String> {
        let mut expired = self
            .candidates
            .values()
            .filter(|candidate| {
                candidate
                    .expires_at_unix
                    .is_some_and(|expires| expires <= now)
            })
            .map(|candidate| candidate.endpoint.clone())
            .collect::<BTreeSet<_>>();
        expired.extend(
            self.announcements
                .values()
                .filter(|announcement| announcement.expires_at <= now)
                .map(|announcement| announcement.endpoint.clone()),
        );
        self.candidates.retain(|_, candidate| {
            candidate
                .expires_at_unix
                .is_none_or(|expires_at| expires_at > now)
        });
        if self
            .selected
            .as_ref()
            .is_some_and(|endpoint| !self.candidates.contains_key(endpoint))
        {
            self.selected = None;
        }
        self.announcements
            .retain(|_, announcement| announcement.expires_at > now);
        expired
            .into_iter()
            .filter(|endpoint| {
                !self.candidates.contains_key(endpoint)
                    && !self
                        .announcements
                        .values()
                        .any(|announcement| &announcement.endpoint == endpoint)
            })
            .collect()
    }

    pub fn status(&self) -> ExternalAddressStatus {
        let candidate = self
            .selected
            .as_ref()
            .and_then(|endpoint| self.candidates.get(endpoint));
        ExternalAddressStatus {
            advertise_mode: self.mode,
            advertised_endpoint: candidate.map(|value| value.endpoint.clone()),
            endpoint_source: candidate.map(|value| value.source),
            endpoint_verified: candidate.is_some_and(|value| value.verified),
            endpoint_observers: candidate.map_or(0, |value| value.observers.len()),
            last_verified_unix: candidate.and_then(|value| value.last_verified_unix),
            expires_at_unix: candidate.and_then(|value| value.expires_at_unix),
        }
    }

    pub fn challenge_target(&self) -> Option<String> {
        if self.mode != AdvertiseMode::Auto {
            return None;
        }
        self.candidates
            .values()
            .find(|candidate| {
                !candidate.verified
                    && has_quorum(
                        &candidate.observers,
                        MIN_ENDPOINT_OBSERVERS,
                        MIN_OBSERVER_NETWORKS,
                    )
            })
            .map(|candidate| candidate.endpoint.clone())
    }

    pub fn accept_announcement(
        &mut self,
        network: Network,
        announcement: EndpointAnnouncement,
        now: u64,
    ) -> bool {
        if verify_endpoint_announcement(network, &announcement, now).is_err() {
            return false;
        }
        if self
            .announcements
            .get(&announcement.node_id)
            .is_some_and(|old| old.sequence_number >= announcement.sequence_number)
        {
            return false;
        }
        if !self.announcements.contains_key(&announcement.node_id)
            && self.announcements.len() >= MAX_TRACKED_ENDPOINT_ANNOUNCEMENTS
        {
            if let Some(oldest) = self
                .announcements
                .values()
                .min_by_key(|entry| (entry.expires_at, entry.created_at))
                .map(|entry| entry.node_id)
            {
                self.announcements.remove(&oldest);
            }
        }
        // FABLE-077: an announcement proves who signed it, not that the
        // signer runs a node at the endpoint it names. Replacing or evicting
        // one therefore never retires its endpoint. Before, any peer could
        // name a third party's address, announce again with another, and
        // have the first address deleted from this node's address book.
        // Only this node's own former endpoint is retired (see `confirm`).
        self.announcements
            .insert(announcement.node_id, announcement);
        true
    }

    pub fn announcements(&self) -> Vec<EndpointAnnouncement> {
        self.announcements.values().cloned().collect()
    }

    pub fn take_retired_endpoints(&mut self) -> Vec<String> {
        std::mem::take(&mut self.retired_endpoints)
            .into_iter()
            .filter(|endpoint| {
                self.selected.as_deref() != Some(endpoint.as_str())
                    && !self
                        .announcements
                        .values()
                        .any(|announcement| &announcement.endpoint == endpoint)
            })
            .collect()
    }

    fn upsert_candidate(
        &mut self,
        endpoint: String,
        source: EndpointSource,
        verified: bool,
        now: u64,
        expires_at_unix: Option<u64>,
    ) {
        let entry = self
            .candidates
            .entry(endpoint.clone())
            .or_insert(Candidate {
                endpoint,
                source,
                observers: BTreeMap::new(),
                confirmations: BTreeMap::new(),
                verified,
                last_verified_unix: verified.then_some(now),
                expires_at_unix,
            });
        if source == EndpointSource::PeerConsensus || entry.source != EndpointSource::PeerConsensus
        {
            entry.source = source;
        }
        if verified {
            entry.verified = true;
            entry.last_verified_unix = Some(now);
            entry.expires_at_unix = expires_at_unix;
        } else if !entry.verified {
            entry.expires_at_unix = expires_at_unix;
        }
    }
}

pub fn sign_endpoint_announcement(
    network: Network,
    endpoint: String,
    sequence_number: u64,
    created_at: u64,
    expires_at: u64,
    public_key: &FalconPublicKey,
    secret_key: &FalconSecretKey,
) -> Result<EndpointAnnouncement, String> {
    if endpoint.is_empty() || expires_at <= created_at {
        return Err(String::from("invalid endpoint announcement lifetime"));
    }
    let node_id = crate::node_identity::node_identity_fingerprint(network, public_key.as_bytes());
    let digest = endpoint_announcement_digest(
        network,
        node_id,
        &endpoint,
        sequence_number,
        created_at,
        expires_at,
    );
    let signature = falcon::sign(AthoSignatureDomain::NodeIdentity, secret_key, &digest)
        .map_err(|err| err.to_string())?;
    Ok(EndpointAnnouncement {
        node_id,
        node_public_key: public_key.as_bytes().to_vec(),
        endpoint,
        sequence_number,
        created_at,
        expires_at,
        signature: signature.as_bytes().to_vec(),
    })
}

pub fn verify_endpoint_announcement(
    network: Network,
    announcement: &EndpointAnnouncement,
    now: u64,
) -> Result<(), String> {
    if announcement.endpoint.is_empty()
        || announcement.expires_at <= announcement.created_at
        || announcement.expires_at <= now
        || announcement.created_at > now.saturating_add(300)
    {
        return Err(String::from("invalid or expired endpoint announcement"));
    }
    let endpoint = announcement
        .endpoint
        .parse::<SocketAddr>()
        .map_err(|_| String::from("automatic endpoint announcement must be a numeric socket"))?;
    if !is_public_ip(endpoint.ip()) || endpoint.port() == 0 {
        return Err(String::from(
            "automatic endpoint announcement is not public",
        ));
    }
    let public_key = FalconPublicKey::from_bytes(&announcement.node_public_key)
        .map_err(|err| err.to_string())?;
    let expected_id =
        crate::node_identity::node_identity_fingerprint(network, public_key.as_bytes());
    if expected_id != announcement.node_id {
        return Err(String::from("endpoint announcement node identity mismatch"));
    }
    let signature =
        FalconSignature::from_bytes(&announcement.signature).map_err(|err| err.to_string())?;
    let digest = endpoint_announcement_digest(
        network,
        announcement.node_id,
        &announcement.endpoint,
        announcement.sequence_number,
        announcement.created_at,
        announcement.expires_at,
    );
    falcon::verify(
        AthoSignatureDomain::NodeIdentity,
        &public_key,
        &digest,
        &signature,
    )
    .map_err(|err| err.to_string())?
    .then_some(())
    .ok_or_else(|| String::from("invalid endpoint announcement signature"))
}

fn endpoint_announcement_digest(
    network: Network,
    node_id: [u8; 32],
    endpoint: &str,
    sequence_number: u64,
    created_at: u64,
    expires_at: u64,
) -> [u8; 48] {
    let mut preimage = Vec::with_capacity(160 + endpoint.len());
    preimage.extend_from_slice(b"ATHO_P2P_ENDPOINT_ANNOUNCEMENT_V1");
    preimage.push(network.consensus_id());
    preimage.extend_from_slice(&genesis_hash(network));
    preimage.extend_from_slice(&node_id);
    preimage.extend_from_slice(&(endpoint.len() as u32).to_le_bytes());
    preimage.extend_from_slice(endpoint.as_bytes());
    preimage.extend_from_slice(&sequence_number.to_le_bytes());
    preimage.extend_from_slice(&created_at.to_le_bytes());
    preimage.extend_from_slice(&expires_at.to_le_bytes());
    sha3_384(&preimage)
}

fn has_quorum(records: &BTreeMap<String, String>, peers: usize, networks: usize) -> bool {
    records.len() >= peers && records.values().cloned().collect::<BTreeSet<_>>().len() >= networks
}

pub fn network_group(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("{}.{}", octets[0], octets[1])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            format!("{:x}:{:x}:{:x}", segments[0], segments[1], segments[2])
        }
    }
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 192 && b == 0 && ip.octets()[2] == 0)
        && !(a == 198 && (18..=19).contains(&b))
        && a != 0
        && a < 224
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !ip.is_loopback()
        && !ip.is_unspecified()
        && (first & 0xfe00) != 0xfc00
        && (first & 0xffc0) != 0xfe80
        && !(ip.segments()[0] == 0x2001 && ip.segments()[1] == 0x0db8)
        && (first & 0xe000) == 0x2000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_endpoints_reject_mapped_private_and_reserved_addresses() {
        for raw in [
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
            assert!(!is_public_ip(raw.parse().unwrap()), "{raw}");
        }
    }

    #[test]
    fn auto_mode_requires_independent_observation_and_reachability_quorums() {
        let mut manager = ExternalAddressManager::new(AdvertiseMode::Auto);
        let endpoint = "8.8.8.8:9100";
        assert!(!manager.observe(endpoint, "a", "1.1.1.1".parse().unwrap(), true, 10));
        assert!(!manager.observe(endpoint, "b", "1.1.2.2".parse().unwrap(), true, 11));
        assert!(manager.observe(endpoint, "c", "9.9.9.9".parse().unwrap(), true, 12));
        assert!(!manager.status().endpoint_verified);
        assert!(!manager.confirm_reachable(endpoint, "a", "1.1.1.1".parse().unwrap(), 13));
        assert!(manager.confirm_reachable(endpoint, "c", "9.9.9.9".parse().unwrap(), 14));
        let status = manager.status();
        assert_eq!(status.advertised_endpoint.as_deref(), Some(endpoint));
        assert!(status.endpoint_verified);
        assert_eq!(status.endpoint_observers, 3);
    }

    #[test]
    fn passive_refresh_does_not_extend_verified_endpoint_lifetime() {
        let endpoint = "8.8.8.8:9100";
        let mut manager = ExternalAddressManager::new(AdvertiseMode::Auto);
        for (id, ip) in [("a", "1.1.1.1"), ("b", "9.9.9.9"), ("c", "4.2.2.2")] {
            manager.observe(endpoint, id, ip.parse().unwrap(), true, 100);
        }
        manager.confirm_reachable(endpoint, "a", "1.1.1.1".parse().unwrap(), 101);
        assert!(manager.confirm_reachable(endpoint, "b", "9.9.9.9".parse().unwrap(), 101));
        let verified_expiry = manager.status().expires_at_unix;

        manager.add_auto_candidate(endpoint, EndpointSource::PublicInterface, 200);
        assert_eq!(manager.status().expires_at_unix, verified_expiry);

        let reverify_at = 101 + ENDPOINT_REVERIFY_INTERVAL_SECS;
        assert!(manager.observe(endpoint, "a", "1.1.1.1".parse().unwrap(), true, reverify_at,));
        assert!(!manager.status().endpoint_verified);
        assert_eq!(manager.challenge_target().as_deref(), Some(endpoint));
    }

    #[test]
    fn one_network_cannot_manufacture_consensus() {
        let mut manager = ExternalAddressManager::new(AdvertiseMode::Auto);
        for (id, ip) in [("a", "8.8.1.1"), ("b", "8.8.2.2"), ("c", "8.8.3.3")] {
            assert!(!manager.observe("9.9.9.9:9100", id, ip.parse().unwrap(), true, 10));
        }
        assert!(manager.status().advertised_endpoint.is_none());
    }

    #[test]
    fn signed_announcements_are_identity_bound_and_monotonic() {
        let keys = falcon::generate_from_seed(b"endpoint announcement").unwrap();
        let announcement = sign_endpoint_announcement(
            Network::Regnet,
            String::from("8.8.8.8:9100"),
            7,
            100,
            200,
            &keys.public_key,
            &keys.secret_key,
        )
        .unwrap();
        verify_endpoint_announcement(Network::Regnet, &announcement, 150).unwrap();
        let mut tampered = announcement.clone();
        tampered.endpoint = String::from("9.9.9.9:9100");
        assert!(verify_endpoint_announcement(Network::Regnet, &tampered, 150).is_err());
        let mut manager = ExternalAddressManager::new(AdvertiseMode::Auto);
        assert!(manager.accept_announcement(Network::Regnet, announcement.clone(), 150));
        assert!(!manager.accept_announcement(Network::Regnet, announcement, 150));

        let replacement = sign_endpoint_announcement(
            Network::Regnet,
            String::from("9.9.9.9:9100"),
            8,
            151,
            220,
            &keys.public_key,
            &keys.secret_key,
        )
        .unwrap();
        assert!(manager.accept_announcement(Network::Regnet, replacement, 151));
        // FABLE-077: the first endpoint may belong to someone else, so a
        // peer moving its announcement must not remove it from the book.
        assert!(manager.take_retired_endpoints().is_empty());
        assert_eq!(manager.announcements().len(), 1);
        assert_eq!(manager.announcements()[0].endpoint, "9.9.9.9:9100");
    }

    #[test]
    fn automatic_endpoint_expires_and_is_removed() {
        let mut manager = ExternalAddressManager::new(AdvertiseMode::Auto);
        let endpoint = "8.8.8.8:9100";
        for (id, ip) in [("a", "1.1.1.1"), ("b", "9.9.9.9"), ("c", "4.2.2.2")] {
            manager.observe(endpoint, id, ip.parse().unwrap(), true, 100);
        }
        manager.confirm_reachable(endpoint, "a", "1.1.1.1".parse().unwrap(), 100);
        manager.confirm_reachable(endpoint, "b", "9.9.9.9".parse().unwrap(), 100);
        assert!(manager.status().endpoint_verified);
        let expired = manager.expire(100 + AUTO_ENDPOINT_TTL_SECS + 1);
        assert_eq!(expired, vec![endpoint.to_string()]);
        assert!(manager.status().advertised_endpoint.is_none());
    }
}

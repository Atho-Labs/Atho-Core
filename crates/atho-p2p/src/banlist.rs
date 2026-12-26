// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Peer banlist and temporary network isolation state.
use crate::address_manager::normalized_peer_host;
use crate::config::network_params;
use atho_core::network::Network;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanState {
    pub score: u32,
    pub banned_until_unix: Option<u64>,
    pub last_updated_unix: u64,
}

#[derive(Debug, Clone)]
pub struct BanList {
    network: Network,
    entries: BTreeMap<String, BanState>,
    next_decay_unix: u64,
}

impl BanList {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            entries: BTreeMap::new(),
            next_decay_unix: 0,
        }
    }

    pub fn is_banned(&self, peer: &str, now_unix: u64) -> bool {
        self.remaining_ban_secs(peer, now_unix).is_some()
    }

    pub fn remaining_ban_secs(&self, peer: &str, now_unix: u64) -> Option<u64> {
        let peer = normalized_peer_host(peer);
        self.entries
            .get(&peer)
            .and_then(|entry| entry.banned_until_unix)
            .and_then(|banned_until| {
                let remaining = banned_until.saturating_sub(now_unix);
                (remaining > 0).then_some(remaining)
            })
    }

    pub fn score(&self, peer: &str) -> u32 {
        self.entries
            .get(&normalized_peer_host(peer))
            .map(|entry| entry.score)
            .unwrap_or(0)
    }

    pub fn banned_count(&self, now_unix: u64) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                entry
                    .banned_until_unix
                    .is_some_and(|banned_until| banned_until > now_unix)
            })
            .count()
    }

    pub fn record(&mut self, peer: impl Into<String>, points: u32) -> bool {
        let now = unix_timestamp();
        self.record_at(peer, points, now)
    }

    pub fn record_at(&mut self, peer: impl Into<String>, points: u32, now_unix: u64) -> bool {
        let threshold = network_params(self.network).limits.ban_score_threshold;
        let decay_interval = network_params(self.network)
            .limits
            .peer_decay_interval_secs
            .max(1);
        if now_unix >= self.next_decay_unix {
            self.decay(now_unix);
        }
        let peer = normalized_peer_host(&peer.into());
        let entry = self.entries.entry(peer).or_insert(BanState {
            score: 0,
            banned_until_unix: None,
            last_updated_unix: now_unix,
        });
        let elapsed_intervals = now_unix
            .saturating_sub(entry.last_updated_unix)
            .saturating_div(decay_interval);
        if elapsed_intervals > 0 {
            entry.score = entry.score.saturating_sub(elapsed_intervals as u32);
        }
        entry.score = entry.score.saturating_add(points);
        entry.last_updated_unix = now_unix;
        if entry.score >= threshold {
            entry.banned_until_unix = Some(now_unix.saturating_add(decay_interval * 10));
            return true;
        }
        false
    }

    pub fn decay(&mut self, now_unix: u64) {
        let decay_interval = network_params(self.network)
            .limits
            .peer_decay_interval_secs
            .max(1);
        self.next_decay_unix = now_unix.saturating_add(decay_interval);
        self.entries.retain(|_, entry| {
            let elapsed_intervals = now_unix
                .saturating_sub(entry.last_updated_unix)
                .saturating_div(decay_interval);
            if elapsed_intervals > 0 {
                entry.score = entry.score.saturating_sub(elapsed_intervals as u32);
                entry.last_updated_unix = now_unix;
            }
            match entry.banned_until_unix {
                Some(banned_until) if banned_until <= now_unix && entry.score == 0 => false,
                Some(banned_until) if banned_until <= now_unix => {
                    entry.banned_until_unix = None;
                    true
                }
                // Peers that never reached the ban threshold must also be
                // removed once their score decays. Otherwise every transient
                // misbehaving address remains allocated for the process life.
                None => entry.score > 0,
                Some(_) => true,
            }
        });
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fully_decayed_unbanned_peers_are_removed() {
        let mut banlist = BanList::new(Network::Mainnet);
        banlist.record_at("1.1.1.1:56000", 1, 100);
        assert_eq!(banlist.entries.len(), 1);
        let interval = network_params(Network::Mainnet)
            .limits
            .peer_decay_interval_secs
            .max(1);
        banlist.decay(100 + interval);
        assert!(banlist.entries.is_empty());
    }

    #[test]
    fn recording_new_peers_periodically_cleans_up_old_scores() {
        let mut banlist = BanList::new(Network::Mainnet);
        let interval = network_params(Network::Mainnet)
            .limits
            .peer_decay_interval_secs
            .max(1);
        banlist.record_at("1.1.1.1", 1, 100);
        banlist.record_at("8.8.8.8", 1, 100 + interval);
        assert_eq!(banlist.entries.len(), 1);
        assert_eq!(banlist.score("8.8.8.8"), 1);
        assert!(!banlist.entries.contains_key("1.1.1.1"));
    }

    #[test]
    fn active_bans_survive_zero_score_until_expiry() {
        let mut banlist = BanList::new(Network::Mainnet);
        let mut state = BanState {
            score: 0,
            banned_until_unix: Some(200),
            last_updated_unix: 100,
        };
        banlist.entries.insert("1.1.1.1".into(), state.clone());
        banlist.decay(150);
        assert!(banlist.is_banned("1.1.1.1", 150));
        banlist.decay(200);
        assert!(banlist.entries.is_empty());
        state.banned_until_unix = None;
        banlist.entries.insert("1.1.1.1".into(), state);
        banlist.decay(200);
        assert!(banlist.entries.is_empty());
    }

    #[test]
    fn ban_threshold_is_enforced() {
        let mut banlist = BanList::new(Network::Mainnet);
        assert!(!banlist.record_at("1.1.1.1:56000", 40, 100));
        assert!(!banlist.is_banned("1.1.1.1:56000", 100));
        assert!(banlist.record_at("1.1.1.1:56000", 60, 100));
        assert!(banlist.is_banned("1.1.1.1:56000", 100));
    }

    #[test]
    fn scores_decay_over_time() {
        let mut banlist = BanList::new(Network::Mainnet);
        banlist.record_at("1.1.1.1:56000", 10, 100);
        banlist.decay(170);
        assert!(banlist.score("1.1.1.1:56000") < 10);
    }

    #[test]
    fn bans_and_scores_follow_ip_across_source_ports() {
        let mut banlist = BanList::new(Network::Mainnet);
        assert!(!banlist.record_at("1.1.1.1:40000", 50, 100));
        assert_eq!(banlist.score("1.1.1.1:50000"), 50);
        assert!(banlist.record_at("1.1.1.1:50000", 50, 100));
        assert!(banlist.is_banned("1.1.1.1:60000", 100));
        assert_eq!(banlist.banned_count(100), 1);
    }

    #[test]
    fn remaining_ban_time_counts_down_and_expires() {
        let mut banlist = BanList::new(Network::Mainnet);
        assert!(banlist.record_at("1.1.1.1:40000", 100, 100));
        assert_eq!(banlist.remaining_ban_secs("1.1.1.1:50000", 100), Some(600));
        assert_eq!(banlist.remaining_ban_secs("1.1.1.1:50000", 699), Some(1));
        assert_eq!(banlist.remaining_ban_secs("1.1.1.1:50000", 700), None);
    }
}

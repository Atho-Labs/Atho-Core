// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Block and header download coordination primitives.
use crate::protocol::{Hash48, InventoryKind, InventoryVector};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const PEER_TIMEOUT_PENALTY: u32 = 12;
const PEER_NOT_FOUND_PENALTY: u32 = 6;
const PEER_DISCONNECT_PENALTY: u32 = 18;
const PEER_SUCCESS_DECAY: u32 = 4;
const PEER_PENALTY_CAP: u32 = 100;
const PERFORMANCE_EWMA_OLD_WEIGHT: u64 = 7;
const PERFORMANCE_EWMA_TOTAL_WEIGHT: u64 = 8;
const DOWNLOAD_WINDOW_TARGET_MILLIS: u64 = 2_000;
const DOWNLOAD_WINDOW_MINIMUM: usize = 4;
// Do not let an unproven peer reserve the whole historical download window.
// One GetData batch is enough to establish that it can actually serve bodies.
const UNPROVEN_PEER_WINDOW: usize = 8;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerDownloadPerformance {
    pub completed_blocks: u64,
    pub completed_bytes: u64,
    pub latency_ewma_ms: u64,
    pub throughput_ewma_bytes_per_second: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadAssignment {
    pub peer: String,
    pub inventory: Vec<InventoryVector>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleDownload {
    pub peer: String,
    pub hash: Hash48,
}

/// Most block hashes that may hold announcement hints at once. Honest use is
/// a handful (new tips); headers-driven hints are not limited by this.
const MAX_ANNOUNCED_HINT_HASHES: usize = 4_096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DownloadStats {
    pub ready_peers: usize,
    pub pending_blocks: usize,
    pub inflight_blocks: usize,
    pub completed_blocks: usize,
    pub penalized_peers: usize,
}

#[derive(Debug, Clone, Copy)]
struct DownloadRequestLimits {
    per_peer: usize,
    per_batch: usize,
}

#[derive(Debug, Default, Clone)]
pub struct BlockDownloadScheduler {
    ready_peers: BTreeSet<String>,
    pending: VecDeque<Hash48>,
    inflight_by_peer: BTreeMap<String, VecDeque<Hash48>>,
    inflight_owner: BTreeMap<Hash48, String>,
    inflight_started: BTreeMap<Hash48, Instant>,
    peer_hints: BTreeMap<Hash48, BTreeSet<String>>,
    failed_peers: BTreeMap<Hash48, BTreeSet<String>>,
    completed: BTreeSet<Hash48>,
    peer_penalties: BTreeMap<String, u32>,
    peer_performance: BTreeMap<String, PeerDownloadPerformance>,
}

impl BlockDownloadScheduler {
    pub fn note_peer_ready(&mut self, peer: impl Into<String>) {
        let peer = peer.into();
        self.ready_peers.insert(peer.clone());
        self.inflight_by_peer.entry(peer.clone()).or_default();
        // Failure evidence belongs to a connection attempt, not forever to
        // an endpoint. A watchdog reconnect must be allowed to retry the
        // missing parent even when another ready peer cannot serve its height.
        for failed in self.failed_peers.values_mut() {
            failed.remove(&peer);
        }
        self.failed_peers.retain(|_, failed| !failed.is_empty());
    }

    pub fn is_peer_ready(&self, peer: &str) -> bool {
        self.ready_peers.contains(peer)
    }

    pub fn note_peer_disconnected(&mut self, peer: &str) {
        self.ready_peers.remove(peer);
        // A hint that names a peer which is gone is useless, and keeping it
        // lets announcements outlive the connection that made them.
        self.peer_hints.retain(|_, hints| {
            hints.remove(peer);
            !hints.is_empty()
        });
        if let Some(inflight) = self.inflight_by_peer.remove(peer) {
            if !inflight.is_empty() {
                self.penalize_peer(peer, PEER_DISCONNECT_PENALTY);
            }
            for hash in inflight {
                self.inflight_owner.remove(&hash);
                self.inflight_started.remove(&hash);
                if !self.pending.contains(&hash) && !self.completed.contains(&hash) {
                    self.pending.push_back(hash);
                }
                if let Some(hints) = self.peer_hints.get_mut(&hash) {
                    hints.remove(peer);
                }
                self.remove_empty_hints(hash);
                self.failed_peers
                    .entry(hash)
                    .or_default()
                    .insert(peer.to_string());
            }
        }
    }

    pub fn note_headers<I>(&mut self, peer: &str, hashes: I)
    where
        I: IntoIterator<Item = [u8; 48]>,
    {
        for hash in hashes.into_iter().map(Hash48::from) {
            self.peer_hints
                .entry(hash)
                .or_default()
                .insert(peer.to_string());
            if self.completed.contains(&hash)
                || self.inflight_owner.contains_key(&hash)
                || self.pending.contains(&hash)
            {
                continue;
            }
            self.pending.push_back(hash);
        }
    }

    pub fn note_inventory(&mut self, peer: &str, hash: [u8; 48]) {
        let hash = Hash48::from(hash);
        // A hint only helps pick a peer for a block that still has to be
        // downloaded. Announcements cost a peer nothing, so hints for
        // hashes nobody asked about are capped (FABLE-069).
        if self.completed.contains(&hash) {
            return;
        }
        if !self.peer_hints.contains_key(&hash)
            && self.peer_hints.len() >= MAX_ANNOUNCED_HINT_HASHES
        {
            return;
        }
        self.peer_hints
            .entry(hash)
            .or_default()
            .insert(peer.to_string());
    }

    pub fn queue_priority_block(&mut self, peer: Option<&str>, hash: [u8; 48]) -> bool {
        let hash = Hash48::from(hash);
        if let Some(peer) = peer {
            self.peer_hints
                .entry(hash)
                .or_default()
                .insert(peer.to_string());
        }
        if self.completed.contains(&hash)
            || self.inflight_owner.contains_key(&hash)
            || self.pending.contains(&hash)
        {
            return false;
        }
        self.pending.push_front(hash);
        true
    }

    pub fn reassign_priority_block(&mut self, peer: Option<&str>, hash: [u8; 48]) -> bool {
        let hash = Hash48::from(hash);
        if self.completed.contains(&hash) {
            return false;
        }
        if let Some(owner) = self.inflight_owner.get(&hash).cloned() {
            if peer.is_some_and(|preferred| preferred == owner) {
                return false;
            }
            self.inflight_owner.remove(&hash);
            self.inflight_started.remove(&hash);
            if let Some(inflight) = self.inflight_by_peer.get_mut(&owner) {
                inflight.retain(|candidate| *candidate != hash);
            }
        }
        if let Some(index) = self.pending.iter().position(|candidate| *candidate == hash) {
            self.pending.remove(index);
        }
        if let Some(peer) = peer {
            self.peer_hints
                .entry(hash)
                .or_default()
                .insert(peer.to_string());
        }
        self.pending.push_front(hash);
        true
    }

    /// Explicit bridge-parent retry after a bounded delay. A previous timeout
    /// on this peer must not cause the scheduler to silently send the queued
    /// parent back to a different, still-unresponsive peer.
    pub fn retry_priority_block_on_peer(&mut self, peer: &str, hash: [u8; 48]) -> bool {
        if !self.ready_peers.contains(peer) || !self.reassign_priority_block(Some(peer), hash) {
            return false;
        }
        let hash = Hash48::from(hash);
        // This is an explicit retry, not another inventory hint. Older hints
        // must not send the missing parent straight back to its stalled owner.
        self.peer_hints.insert(hash, [peer.to_string()].into());
        if let Some(failed) = self.failed_peers.get_mut(&hash) {
            failed.remove(peer);
            if failed.is_empty() {
                self.failed_peers.remove(&hash);
            }
        }
        true
    }

    pub fn note_block_received(&mut self, hash: [u8; 48]) {
        self.note_block_received_with_size(hash, 0);
    }

    pub fn note_block_received_with_size(&mut self, hash: [u8; 48], size_bytes: usize) {
        let hash = Hash48::from(hash);
        if let (Some(peer), Some(started)) = (
            self.inflight_owner.get(&hash).cloned(),
            self.inflight_started.get(&hash).copied(),
        ) {
            self.record_delivery(&peer, started.elapsed(), size_bytes);
        }
        self.note_hash_completed(hash);
    }

    /// Credit the peer that actually sent a block. A hedged parent can arrive
    /// from a different peer while the original request remains in flight.
    pub fn note_block_received_from_peer_with_size(
        &mut self,
        peer: &str,
        hash: [u8; 48],
        size_bytes: usize,
    ) {
        let hash = Hash48::from(hash);
        if let Some(started) = self.inflight_started.get(&hash).copied() {
            self.record_delivery(peer, started.elapsed(), size_bytes);
        }
        self.note_hash_completed_by(hash, Some(peer));
    }

    pub fn is_completed(&self, hash: [u8; 48]) -> bool {
        self.completed.contains(&Hash48::from(hash))
    }

    pub fn forget_blocks<I>(&mut self, hashes: I) -> usize
    where
        I: IntoIterator<Item = [u8; 48]>,
    {
        let mut removed = 0usize;
        for hash in hashes.into_iter().map(Hash48::from) {
            if self.forget_hash(hash) {
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    pub fn forget_completed(&mut self, hash: [u8; 48]) -> bool {
        self.completed.remove(&Hash48::from(hash))
    }

    /// Progress on a later response must not extend the deadline of an older
    /// missing block. Only requests queued after this response may still be
    /// waiting behind it in the peer's send queue.
    pub fn note_peer_delivery_progress(&mut self, peer: &str, received: [u8; 48]) {
        let Some(inflight) = self.inflight_by_peer.get(peer) else {
            return;
        };
        let received = Hash48::from(received);
        let Some(position) = inflight.iter().position(|hash| *hash == received) else {
            return;
        };
        let now = Instant::now();
        for hash in inflight.iter().skip(position + 1) {
            if let Some(started) = self.inflight_started.get_mut(hash) {
                *started = now;
            }
        }
    }

    pub fn inflight_age(&self, hash: [u8; 48]) -> Option<Duration> {
        self.inflight_started
            .get(&Hash48::from(hash))
            .map(Instant::elapsed)
    }

    pub fn oldest_inflight_age_for_peer(&self, peer: &str) -> Option<Duration> {
        self.inflight_by_peer
            .get(peer)?
            .iter()
            .filter_map(|hash| self.inflight_started.get(hash).map(Instant::elapsed))
            .max()
    }

    pub fn prune_completed_where(
        &mut self,
        mut is_completed: impl FnMut(&Hash48) -> bool,
    ) -> usize {
        let candidates = self
            .pending
            .iter()
            .chain(self.inflight_owner.keys())
            .copied()
            .collect::<BTreeSet<_>>();
        let mut pruned = 0usize;
        for hash in candidates {
            if is_completed(&hash) {
                self.note_hash_completed(hash);
                pruned = pruned.saturating_add(1);
            }
        }
        pruned
    }

    pub fn sort_pending_by_key<K: Ord>(&mut self, mut key: impl FnMut(&Hash48) -> K) {
        let mut pending = self.pending.drain(..).collect::<Vec<_>>();
        pending.sort_by_key(|hash| key(hash));
        self.pending = pending.into();
    }

    fn note_hash_completed(&mut self, hash: Hash48) {
        self.note_hash_completed_by(hash, None);
    }

    fn note_hash_completed_by(&mut self, hash: Hash48, delivered_by: Option<&str>) {
        self.completed.insert(hash);
        self.failed_peers.remove(&hash);
        self.peer_hints.remove(&hash);
        self.pending.retain(|candidate| *candidate != hash);
        if let Some(owner) = self.inflight_owner.remove(&hash) {
            self.decay_peer_penalty(delivered_by.unwrap_or(&owner), PEER_SUCCESS_DECAY);
            if let Some(inflight) = self.inflight_by_peer.get_mut(&owner) {
                inflight.retain(|candidate| *candidate != hash);
            }
        }
        self.inflight_started.remove(&hash);
    }

    fn forget_hash(&mut self, hash: Hash48) -> bool {
        let mut removed = self.completed.remove(&hash);
        let pending_len = self.pending.len();
        self.pending.retain(|candidate| *candidate != hash);
        removed |= self.pending.len() != pending_len;
        if self.inflight_owner.remove(&hash).is_some() {
            removed = true;
        }
        if self.inflight_started.remove(&hash).is_some() {
            removed = true;
        }
        for inflight in self.inflight_by_peer.values_mut() {
            let before = inflight.len();
            inflight.retain(|candidate| *candidate != hash);
            removed |= inflight.len() != before;
        }
        removed |= self.peer_hints.remove(&hash).is_some();
        removed |= self.failed_peers.remove(&hash).is_some();
        removed
    }

    pub fn is_inflight(&self, hash: [u8; 48]) -> bool {
        self.inflight_owner.contains_key(&Hash48::from(hash))
    }

    pub fn inflight_peer(&self, hash: [u8; 48]) -> Option<&str> {
        self.inflight_owner
            .get(&Hash48::from(hash))
            .map(String::as_str)
    }

    #[doc(hidden)]
    pub fn backdate_inflight_for_peer(&mut self, peer: &str, age: Duration) {
        let Some(inflight) = self.inflight_by_peer.get(peer) else {
            return;
        };
        let started_at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        for hash in inflight {
            if let Some(started) = self.inflight_started.get_mut(hash) {
                *started = started_at;
            }
        }
    }

    pub fn note_not_found(&mut self, peer: &str, hashes: &[[u8; 48]]) {
        let mut penalize = false;
        for hash in hashes.iter().copied().map(Hash48::from) {
            // NotFound is meaningful only as a reply to our outstanding
            // request. An unsolicited message must not rewrite queue state.
            if self.inflight_owner.get(&hash).map(String::as_str) != Some(peer) {
                continue;
            }
            penalize = true;
            self.inflight_owner.remove(&hash);
            self.inflight_started.remove(&hash);
            if let Some(inflight) = self.inflight_by_peer.get_mut(peer) {
                inflight.retain(|candidate| *candidate != hash);
            }
            if let Some(hints) = self.peer_hints.get_mut(&hash) {
                hints.remove(peer);
            }
            self.remove_empty_hints(hash);
            self.failed_peers
                .entry(hash)
                .or_default()
                .insert(peer.to_string());
            if !self.completed.contains(&hash) && !self.pending.contains(&hash) {
                self.pending.push_front(hash);
            }
        }
        if penalize {
            self.penalize_peer(peer, PEER_NOT_FOUND_PENALTY);
        }
    }

    pub fn assignments(
        &mut self,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
    ) -> Vec<DownloadAssignment> {
        self.assignments_limited(
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_peer,
        )
    }

    pub fn assignments_limited(
        &mut self,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
    ) -> Vec<DownloadAssignment> {
        self.assignments_filtered_limited(
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |_, _| true,
        )
    }

    pub fn assignments_filtered_limited(
        &mut self,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
        allowed: impl Fn(&str, &Hash48) -> bool,
    ) -> Vec<DownloadAssignment> {
        if self.ready_peers.is_empty() || self.pending.is_empty() || max_blocks_in_flight == 0 {
            return Vec::new();
        }

        let mut total_inflight = self
            .inflight_by_peer
            .values()
            .map(VecDeque::len)
            .sum::<usize>();
        if total_inflight >= max_blocks_in_flight {
            return Vec::new();
        }

        let mut staged: BTreeMap<String, Vec<InventoryVector>> = BTreeMap::new();
        let peers = self.ready_peers.iter().cloned().collect::<Vec<_>>();
        let mut cursor = 0usize;
        let request_limits = DownloadRequestLimits {
            per_peer: max_requests_per_peer,
            per_batch: max_requests_per_batch,
        };

        while total_inflight < max_blocks_in_flight {
            let Some(hash) = self.pending.pop_front() else {
                break;
            };
            // Prefer hinted peers when possible, but never let one peer monopolize the queue.
            // The scheduler balances by current in-flight load first, then uses hash hints and
            // round-robin rotation to keep propagation and catch-up work spread out.
            let Some(peer) = self.select_peer_for_hash_limited(
                &peers,
                cursor,
                &hash,
                request_limits,
                &staged,
                &allowed,
            ) else {
                self.pending.push_front(hash);
                break;
            };
            cursor = peers
                .iter()
                .position(|candidate| candidate == &peer)
                .unwrap_or(cursor)
                .saturating_add(1);
            self.inflight_by_peer
                .entry(peer.clone())
                .or_default()
                .push_back(hash);
            self.inflight_owner.insert(hash, peer.clone());
            self.inflight_started.insert(hash, Instant::now());
            staged.entry(peer).or_default().push(InventoryVector {
                kind: InventoryKind::Block,
                hash,
            });
            total_inflight = total_inflight.saturating_add(1);
        }

        staged
            .into_iter()
            .map(|(peer, inventory)| DownloadAssignment { peer, inventory })
            .collect()
    }

    fn select_peer_for_hash_limited(
        &self,
        peers: &[String],
        start_index: usize,
        hash: &Hash48,
        request_limits: DownloadRequestLimits,
        staged: &BTreeMap<String, Vec<InventoryVector>>,
        allowed: &impl Fn(&str, &Hash48) -> bool,
    ) -> Option<String> {
        if peers.is_empty() {
            return None;
        }

        let hinted = self.peer_hints.get(hash).filter(|hints| !hints.is_empty());
        let failed = self.failed_peers.get(hash);
        self.select_peer_from_candidates(
            peers,
            start_index,
            request_limits.per_peer,
            request_limits.per_batch,
            staged,
            |peer| {
                allowed(peer, hash)
                    && hinted.is_none_or(|hints| hints.contains(peer))
                    && failed.is_none_or(|failed| !failed.contains(peer))
            },
        )
        .or_else(|| {
            self.select_peer_from_candidates(
                peers,
                start_index,
                request_limits.per_peer,
                request_limits.per_batch,
                staged,
                |peer| allowed(peer, hash) && failed.is_none_or(|failed| !failed.contains(peer)),
            )
        })
        .or_else(|| {
            self.select_peer_from_candidates(
                peers,
                start_index,
                request_limits.per_peer,
                request_limits.per_batch,
                staged,
                |peer| allowed(peer, hash) && hinted.is_none_or(|hints| hints.contains(peer)),
            )
        })
        .or_else(|| {
            self.select_peer_from_candidates(
                peers,
                start_index,
                request_limits.per_peer,
                request_limits.per_batch,
                staged,
                |peer| allowed(peer, hash),
            )
        })
    }

    fn select_peer_from_candidates(
        &self,
        peers: &[String],
        start_index: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
        staged: &BTreeMap<String, Vec<InventoryVector>>,
        mut allowed: impl FnMut(&String) -> bool,
    ) -> Option<String> {
        peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| allowed(peer))
            .filter_map(|(index, peer)| {
                if staged
                    .get(peer)
                    .is_some_and(|inventory| inventory.len() >= max_requests_per_batch)
                {
                    return None;
                }
                let inflight = self
                    .inflight_by_peer
                    .get(peer)
                    .map(VecDeque::len)
                    .unwrap_or(0);
                let penalty = self.peer_penalty(peer);
                let capacity = self.adaptive_peer_limit(peer, max_requests_per_peer);
                let performance = self.peer_performance(peer);
                let throughput = performance.throughput_ewma_bytes_per_second.max(1);
                let load_score =
                    (inflight as u128).saturating_mul(1_000_000_000) / throughput as u128;
                (inflight < capacity).then_some((
                    penalty,
                    load_score,
                    performance.latency_ewma_ms,
                    (index + peers.len() - (start_index % peers.len())) % peers.len(),
                    peer,
                ))
            })
            .min_by_key(|(penalty, load, latency, rotation, _)| {
                (*penalty, *load, *latency, *rotation)
            })
            .map(|(_, _, _, _, peer)| peer.clone())
    }

    pub fn assignment_for_peer(
        &mut self,
        peer: &str,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
    ) -> Option<DownloadAssignment> {
        self.assignment_for_peer_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_peer,
        )
    }

    pub fn assignment_for_peer_limited(
        &mut self,
        peer: &str,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
    ) -> Option<DownloadAssignment> {
        self.assignment_for_peer_filtered_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |_, _| true,
        )
    }

    pub fn assignment_for_peer_matching_limited(
        &mut self,
        peer: &str,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
        allowed_hashes: &BTreeSet<Hash48>,
    ) -> Option<DownloadAssignment> {
        self.assignment_for_peer_filtered_limited(
            peer,
            max_blocks_in_flight,
            max_requests_per_peer,
            max_requests_per_batch,
            |_, hash| allowed_hashes.contains(hash),
        )
    }

    pub fn assignment_for_peer_filtered_limited(
        &mut self,
        peer: &str,
        max_blocks_in_flight: usize,
        max_requests_per_peer: usize,
        max_requests_per_batch: usize,
        allowed_peer_hash: impl Fn(&str, &Hash48) -> bool,
    ) -> Option<DownloadAssignment> {
        if !self.ready_peers.contains(peer)
            || self.pending.is_empty()
            || max_blocks_in_flight == 0
            || max_requests_per_peer == 0
            || max_requests_per_batch == 0
        {
            return None;
        }

        let mut total_inflight = self
            .inflight_by_peer
            .values()
            .map(VecDeque::len)
            .sum::<usize>();
        if total_inflight >= max_blocks_in_flight {
            return None;
        }
        let peer_inflight = self
            .inflight_by_peer
            .get(peer)
            .map(VecDeque::len)
            .unwrap_or(0);
        let peer_capacity = self
            .adaptive_peer_limit(peer, max_requests_per_peer)
            .saturating_sub(peer_inflight)
            .min(max_requests_per_batch);
        if peer_capacity == 0 {
            return None;
        }

        let mut inventory = Vec::new();
        let mut skipped = Vec::new();
        let scan_limit = self.pending.len();
        for _ in 0..scan_limit {
            if total_inflight >= max_blocks_in_flight || inventory.len() >= peer_capacity {
                break;
            }
            let Some(hash) = self.pending.pop_front() else {
                break;
            };
            if !allowed_peer_hash(peer, &hash) {
                skipped.push(hash);
                continue;
            }
            let hinted_to_peer =
                self.peer_hints
                    .get(&hash)
                    .filter(|hints| !hints.is_empty())
                    .is_none_or(|hints| {
                        hints.contains(peer)
                            || !self.ready_peers.iter().any(|ready| {
                                hints.contains(ready) && allowed_peer_hash(ready, &hash)
                            })
                    });
            let failed_for_peer = self
                .failed_peers
                .get(&hash)
                .is_some_and(|failed| failed.contains(peer));
            let all_ready_peers_failed = self.failed_peers.get(&hash).is_some_and(|failed| {
                let mut eligible = self
                    .ready_peers
                    .iter()
                    .filter(|ready| allowed_peer_hash(ready, &hash))
                    .peekable();
                eligible.peek().is_some() && eligible.all(|ready| failed.contains(ready))
            });
            if !hinted_to_peer || (failed_for_peer && !all_ready_peers_failed) {
                skipped.push(hash);
                continue;
            }

            self.inflight_by_peer
                .entry(peer.to_string())
                .or_default()
                .push_back(hash);
            self.inflight_owner.insert(hash, peer.to_string());
            self.inflight_started.insert(hash, Instant::now());
            inventory.push(InventoryVector {
                kind: InventoryKind::Block,
                hash,
            });
            total_inflight = total_inflight.saturating_add(1);
        }
        for hash in skipped.into_iter().rev() {
            self.pending.push_front(hash);
        }

        (!inventory.is_empty()).then_some(DownloadAssignment {
            peer: peer.to_string(),
            inventory,
        })
    }

    pub fn requeue_stale_inflight(&mut self, timeout: Duration) -> usize {
        self.requeue_stale_inflight_details(timeout).len()
    }

    pub fn requeue_stale_inflight_details(&mut self, timeout: Duration) -> Vec<StaleDownload> {
        let now = Instant::now();
        let stale = self
            .inflight_started
            .iter()
            .filter_map(|(hash, started)| {
                (now.duration_since(*started) >= timeout).then_some(*hash)
            })
            .collect::<Vec<_>>();
        let mut requeued = Vec::new();
        for hash in stale {
            self.inflight_started.remove(&hash);
            if let Some(owner) = self.inflight_owner.remove(&hash) {
                if let Some(inflight) = self.inflight_by_peer.get_mut(&owner) {
                    inflight.retain(|candidate| *candidate != hash);
                }
                if let Some(hints) = self.peer_hints.get_mut(&hash) {
                    hints.remove(&owner);
                }
                self.remove_empty_hints(hash);
                self.failed_peers
                    .entry(hash)
                    .or_default()
                    .insert(owner.clone());
                self.penalize_peer(&owner, PEER_TIMEOUT_PENALTY);
                requeued.push(StaleDownload { peer: owner, hash });
            }
            if !self.completed.contains(&hash) && !self.pending.contains(&hash) {
                self.pending.push_front(hash);
            }
        }
        requeued
    }

    pub fn requeue_stale_inflight_for_peer(
        &mut self,
        peer: &str,
        timeout: Duration,
    ) -> Vec<StaleDownload> {
        let now = Instant::now();
        let Some(inflight) = self.inflight_by_peer.get(peer) else {
            return Vec::new();
        };
        let stale = inflight
            .iter()
            .filter(|hash| {
                self.inflight_started
                    .get(hash)
                    .is_some_and(|started| now.duration_since(*started) >= timeout)
            })
            .copied()
            .collect::<Vec<_>>();
        let mut requeued = Vec::new();
        for hash in stale {
            self.inflight_started.remove(&hash);
            self.inflight_owner.remove(&hash);
            if let Some(inflight) = self.inflight_by_peer.get_mut(peer) {
                inflight.retain(|candidate| *candidate != hash);
            }
            if let Some(hints) = self.peer_hints.get_mut(&hash) {
                hints.remove(peer);
            }
            self.remove_empty_hints(hash);
            self.failed_peers
                .entry(hash)
                .or_default()
                .insert(peer.to_string());
            self.penalize_peer(peer, PEER_TIMEOUT_PENALTY);
            if !self.completed.contains(&hash) && !self.pending.contains(&hash) {
                self.pending.push_front(hash);
            }
            requeued.push(StaleDownload {
                peer: peer.to_string(),
                hash,
            });
        }
        requeued
    }

    pub fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.inflight_owner.is_empty()
    }

    pub fn total_inflight_len(&self) -> usize {
        self.inflight_owner.len()
    }

    pub fn peer_inflight_len(&self, peer: &str) -> usize {
        self.inflight_by_peer
            .get(peer)
            .map(VecDeque::len)
            .unwrap_or(0)
    }

    pub fn stats(&self) -> DownloadStats {
        DownloadStats {
            ready_peers: self.ready_peers.len(),
            pending_blocks: self.pending.len(),
            inflight_blocks: self.inflight_owner.len(),
            completed_blocks: self.completed.len(),
            penalized_peers: self
                .peer_penalties
                .values()
                .filter(|penalty| **penalty > 0)
                .count(),
        }
    }

    pub fn peer_penalty(&self, peer: &str) -> u32 {
        self.peer_penalties.get(peer).copied().unwrap_or(0)
    }

    pub fn peer_performance(&self, peer: &str) -> PeerDownloadPerformance {
        self.peer_performance.get(peer).copied().unwrap_or_default()
    }

    pub fn adaptive_peer_limit(&self, peer: &str, configured_limit: usize) -> usize {
        if configured_limit == 0 {
            return 0;
        }
        let penalty_percent = 100u32.saturating_sub(self.peer_penalty(peer).min(95));
        let mut limit = configured_limit
            .saturating_mul(penalty_percent as usize)
            .div_ceil(100)
            .max(1);
        let performance = self.peer_performance(peer);
        if performance.completed_blocks < 4 {
            return limit.min(UNPROVEN_PEER_WINDOW);
        }
        let average_block_bytes = performance
            .completed_bytes
            .checked_div(performance.completed_blocks)
            .unwrap_or(0)
            .max(1);
        // Keep roughly one bandwidth-delay window plus two RTTs in flight.
        // This fills fast/high-latency paths without allowing a slow peer to
        // reserve hundreds of blocks that other peers could deliver sooner.
        let target_millis = DOWNLOAD_WINDOW_TARGET_MILLIS
            .saturating_add(performance.latency_ewma_ms.saturating_mul(2));
        let measured_window = (performance.throughput_ewma_bytes_per_second as u128)
            .saturating_mul(target_millis as u128)
            .checked_div(1_000)
            .unwrap_or(0)
            .checked_div(average_block_bytes as u128)
            .unwrap_or(0)
            .min(usize::MAX as u128) as usize;
        limit = limit.min(measured_window.max(DOWNLOAD_WINDOW_MINIMUM.min(configured_limit)));
        limit
    }

    fn record_delivery(&mut self, peer: &str, elapsed: Duration, size_bytes: usize) {
        let elapsed_micros = elapsed.as_micros().max(1);
        let latency_ms = elapsed.as_millis().max(1).min(u64::MAX as u128) as u64;
        let throughput = (size_bytes as u128)
            .saturating_mul(1_000_000)
            .checked_div(elapsed_micros)
            .unwrap_or(0)
            .min(u64::MAX as u128) as u64;
        let performance = self.peer_performance.entry(peer.to_string()).or_default();
        performance.completed_blocks = performance.completed_blocks.saturating_add(1);
        performance.completed_bytes = performance
            .completed_bytes
            .saturating_add(size_bytes as u64);
        if performance.completed_blocks == 1 {
            performance.latency_ewma_ms = latency_ms;
            performance.throughput_ewma_bytes_per_second = throughput;
        } else {
            performance.latency_ewma_ms = ewma(performance.latency_ewma_ms, latency_ms);
            performance.throughput_ewma_bytes_per_second =
                ewma(performance.throughput_ewma_bytes_per_second, throughput);
        }
    }

    fn penalize_peer(&mut self, peer: &str, points: u32) {
        let entry = self.peer_penalties.entry(peer.to_string()).or_default();
        *entry = entry.saturating_add(points).min(PEER_PENALTY_CAP);
    }

    fn decay_peer_penalty(&mut self, peer: &str, points: u32) {
        let Some(entry) = self.peer_penalties.get_mut(peer) else {
            return;
        };
        *entry = entry.saturating_sub(points);
        if *entry == 0 {
            self.peer_penalties.remove(peer);
        }
    }

    fn remove_empty_hints(&mut self, hash: Hash48) {
        if self.peer_hints.get(&hash).is_some_and(BTreeSet::is_empty) {
            self.peer_hints.remove(&hash);
        }
    }
}

fn ewma(previous: u64, sample: u64) -> u64 {
    previous
        .saturating_mul(PERFORMANCE_EWMA_OLD_WEIGHT)
        .saturating_add(sample)
        / PERFORMANCE_EWMA_TOTAL_WEIGHT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unproven_peer_cannot_reserve_the_historical_window() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("new-peer");
        scheduler.note_headers("new-peer", (0u8..64).map(|n| [n; 48]));

        let assignment = scheduler
            .assignment_for_peer_limited("new-peer", 64, 64, 8)
            .expect("initial block probe");
        assert_eq!(assignment.inventory.len(), UNPROVEN_PEER_WINDOW);
        assert!(scheduler
            .assignment_for_peer_limited("new-peer", 64, 64, 8)
            .is_none());
        assert_eq!(scheduler.stats().pending_blocks, 64 - UNPROVEN_PEER_WINDOW);

        scheduler.note_block_received_with_size(assignment.inventory[0].hash.into_inner(), 1024);
        assert_eq!(scheduler.adaptive_peer_limit("new-peer", 64), 8);
        assert_eq!(
            scheduler
                .assignment_for_peer_limited("new-peer", 64, 64, 8)
                .expect("one refill after one delivery")
                .inventory
                .len(),
            1
        );
    }

    #[test]
    fn historical_work_waits_for_an_eligible_peer_not_the_header_source() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("limited");
        let hash = [42; 48];
        scheduler.note_headers("limited", [hash]);

        assert!(scheduler
            .assignments_filtered_limited(8, 8, 8, |_, _| false)
            .is_empty());
        assert_eq!(scheduler.stats().pending_blocks, 1);

        scheduler.note_peer_ready("archive");
        let assignments =
            scheduler.assignments_filtered_limited(8, 8, 8, |peer, _| peer == "archive");
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].peer, "archive");
        assert_eq!(assignments[0].inventory[0].hash, Hash48::from(hash));
    }

    #[test]
    fn scheduler_spreads_requests_across_ready_peers() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("left", [[1; 48], [2; 48], [3; 48], [4; 48]]);
        scheduler.note_headers("right", [[1; 48], [2; 48], [3; 48], [4; 48]]);

        let assignments = scheduler.assignments(4, 2);

        assert_eq!(assignments.len(), 2);
        assert_eq!(assignments[0].inventory.len(), 2);
        assert_eq!(assignments[1].inventory.len(), 2);
    }

    #[test]
    fn adaptive_windows_favor_measured_fast_peers() {
        let mut scheduler = BlockDownloadScheduler::default();
        for peer in ["fast", "slow"] {
            scheduler.note_peer_ready(peer);
            for sample in 0..4u8 {
                let hash = if peer == "fast" {
                    [sample.saturating_add(1); 48]
                } else {
                    [sample.saturating_add(11); 48]
                };
                scheduler.note_headers(peer, [hash]);
                scheduler
                    .assignment_for_peer(peer, 1, 1)
                    .expect("sample assignment");
                scheduler.backdate_inflight_for_peer(
                    peer,
                    if peer == "fast" {
                        Duration::from_millis(100)
                    } else {
                        Duration::from_secs(4)
                    },
                );
                scheduler.note_block_received_with_size(
                    hash,
                    if peer == "fast" {
                        8 * 1024 * 1024
                    } else {
                        64 * 1024
                    },
                );
            }
        }

        let fast_window = scheduler.adaptive_peer_limit("fast", 100);
        let slow_window = scheduler.adaptive_peer_limit("slow", 100);
        assert!(fast_window >= 16, "fast window was {fast_window}");
        assert!(slow_window <= 4, "slow window was {slow_window}");
        assert!(fast_window > slow_window);
        assert!(
            scheduler
                .peer_performance("fast")
                .throughput_ewma_bytes_per_second
                > scheduler
                    .peer_performance("slow")
                    .throughput_ewma_bytes_per_second
        );
    }

    #[test]
    fn not_found_requeues_hash_on_other_peers() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("left", [[7; 48]]);
        scheduler.note_headers("right", [[7; 48]]);

        let first = scheduler.assignments(1, 1);
        assert_eq!(first.len(), 1);
        scheduler.note_not_found(&first[0].peer, &[[7; 48]]);
        let retry = scheduler.assignments(1, 1);
        assert_eq!(retry.len(), 1);
        assert_ne!(retry[0].peer, first[0].peer);
    }

    #[test]
    fn hinted_hashes_stay_on_peers_that_advertised_them() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("left", [[1; 48], [2; 48], [3; 48], [4; 48]]);

        let assignments = scheduler.assignments(4, 4);
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].peer, "left");
        assert_eq!(
            assignments
                .iter()
                .map(|item| item.inventory.len())
                .sum::<usize>(),
            4
        );
    }

    #[test]
    fn stale_inflight_requests_are_requeued_for_retry() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[7; 48]]);

        let first = scheduler.assignments(1, 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].inventory[0].hash, Hash48::from([7; 48]));
        assert!(scheduler.is_inflight([7; 48]));
        assert!(scheduler.assignments(1, 1).is_empty());

        assert_eq!(scheduler.requeue_stale_inflight(Duration::ZERO), 1);
        assert!(!scheduler.is_inflight([7; 48]));
        let retry = scheduler
            .assignment_for_peer("left", 1, 1)
            .expect("retry assignment");
        assert_eq!(retry.peer, "left");
        assert_eq!(retry.inventory[0].hash, Hash48::from([7; 48]));
    }

    #[test]
    fn peer_delivery_progress_extends_remaining_batch_deadlines() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[1; 48], [2; 48]]);

        let first = scheduler.assignments(2, 2);
        assert_eq!(first.len(), 1);
        assert_eq!(scheduler.stats().inflight_blocks, 2);

        scheduler.backdate_inflight_for_peer("left", Duration::from_secs(30));
        scheduler.note_peer_delivery_progress("left", [1; 48]);
        scheduler.note_block_received([1; 48]);

        assert!(
            scheduler
                .requeue_stale_inflight_for_peer("left", Duration::from_secs(10))
                .is_empty(),
            "an actively serving peer should not have the tail of the same batch timed out"
        );
        assert_eq!(scheduler.stats().inflight_blocks, 1);
    }

    #[test]
    fn later_delivery_does_not_hide_an_earlier_missing_block() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[1; 48], [2; 48]]);
        assert_eq!(scheduler.assignments(2, 2)[0].inventory.len(), 2);
        scheduler.backdate_inflight_for_peer("left", Duration::from_secs(30));
        scheduler.note_peer_delivery_progress("left", [2; 48]);
        scheduler.note_block_received([2; 48]);

        let stale = scheduler.requeue_stale_inflight_for_peer("left", Duration::from_secs(10));
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].hash, Hash48::from([1; 48]));
    }

    #[test]
    fn limited_peer_does_not_prevent_retrying_exhausted_archive_peers() {
        let mut scheduler = BlockDownloadScheduler::default();
        for peer in ["archive-left", "archive-right", "limited"] {
            scheduler.note_peer_ready(peer);
        }
        let hash = [0x28; 48];
        scheduler.note_headers("archive-left", [hash]);
        assert!(scheduler
            .assignment_for_peer("archive-left", 1, 1)
            .is_some());
        scheduler.note_not_found("archive-left", &[hash]);
        scheduler.note_headers("archive-right", [hash]);
        assert!(scheduler
            .assignment_for_peer("archive-right", 1, 1)
            .is_some());
        scheduler.note_not_found("archive-right", &[hash]);

        let retry =
            scheduler.assignment_for_peer_filtered_limited("archive-left", 1, 1, 1, |peer, _| {
                peer != "limited"
            });
        assert_eq!(retry.unwrap().inventory[0].hash, Hash48::from(hash));
    }

    #[test]
    fn reconnect_allows_retry_of_a_previous_connection_failure() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("archive");
        scheduler.note_peer_ready("other");
        let hash = [0x39; 48];
        scheduler.note_headers("archive", [hash]);
        assert!(scheduler.assignment_for_peer("archive", 1, 1).is_some());
        scheduler.note_not_found("archive", &[hash]);
        assert!(scheduler.assignment_for_peer("archive", 1, 1).is_none());

        scheduler.note_peer_disconnected("archive");
        scheduler.note_peer_ready("archive");
        assert!(scheduler.assignment_for_peer("archive", 1, 1).is_some());
    }

    #[test]
    fn explicit_parent_retry_targets_the_selected_peer_after_a_prior_timeout() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("archive");
        scheduler.note_peer_ready("alternate");
        let hash = [0x4a; 48];
        scheduler.note_headers("archive", [hash]);
        assert!(scheduler.assignment_for_peer("archive", 1, 1).is_some());
        scheduler.note_not_found("archive", &[hash]);
        scheduler.note_headers("alternate", [hash]);
        assert!(scheduler.assignment_for_peer("alternate", 1, 1).is_some());

        assert!(scheduler.retry_priority_block_on_peer("archive", hash));
        let retry = scheduler
            .assignment_for_peer("archive", 1, 1)
            .expect("selected archive peer must receive explicit parent retry");
        assert_eq!(retry.peer, "archive");
        assert_eq!(retry.inventory[0].hash, Hash48::from(hash));
    }

    #[test]
    fn explicit_parent_retry_does_not_follow_stale_inventory_hints() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("first");
        scheduler.note_peer_ready("second");
        let hash = [0x4b; 48];
        scheduler.note_headers("first", [hash]);
        assert!(scheduler.assignment_for_peer("first", 1, 1).is_some());
        assert!(scheduler.retry_priority_block_on_peer("second", hash));
        assert!(scheduler.assignment_for_peer("first", 1, 1).is_none());
        let retry = scheduler.assignment_for_peer("second", 1, 1).unwrap();
        assert_eq!(retry.inventory[0].hash, Hash48::from(hash));
    }

    #[test]
    fn unsolicited_notfound_does_not_rewrite_download_state() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("owner");
        scheduler.note_peer_ready("stranger");
        let hash = [0x4c; 48];
        scheduler.note_headers("owner", [hash]);
        assert!(scheduler.assignment_for_peer("owner", 1, 1).is_some());
        scheduler.note_not_found("stranger", &[hash]);
        assert_eq!(scheduler.inflight_peer(hash), Some("owner"));
        assert_eq!(scheduler.peer_penalty("stranger"), 0);
    }

    #[test]
    fn oldest_peer_request_age_tracks_the_stalled_batch() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("slow");
        scheduler.note_headers("slow", [[1; 48], [2; 48]]);
        assert!(scheduler.assignment_for_peer("slow", 2, 2).is_some());
        scheduler.backdate_inflight_for_peer("slow", Duration::from_secs(13));
        assert!(scheduler.oldest_inflight_age_for_peer("slow") >= Some(Duration::from_secs(12)));
        scheduler.note_peer_disconnected("slow");
        assert_eq!(scheduler.oldest_inflight_age_for_peer("slow"), None);
    }

    #[test]
    fn hedged_parent_credits_the_peer_that_delivered_it() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("slow");
        scheduler.note_peer_ready("fast");
        let hash = [41; 48];
        scheduler.note_headers("slow", [hash]);
        assert!(scheduler.assignment_for_peer("slow", 1, 1).is_some());

        scheduler.note_block_received_from_peer_with_size("fast", hash, 440);

        assert!(scheduler.is_completed(hash));
        assert_eq!(scheduler.total_inflight_len(), 0);
        assert_eq!(scheduler.peer_performance("fast").completed_blocks, 1);
        assert_eq!(scheduler.peer_performance("slow").completed_blocks, 0);
    }

    #[test]
    fn completed_prune_removes_pending_and_inflight_work() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[1; 48], [2; 48], [3; 48]]);

        let first = scheduler.assignments(2, 2);
        assert_eq!(first[0].inventory.len(), 2);
        assert_eq!(scheduler.stats().pending_blocks, 1);
        assert_eq!(scheduler.stats().inflight_blocks, 2);

        let pruned = scheduler.prune_completed_where(|hash| {
            *hash == Hash48::from([1; 48]) || *hash == Hash48::from([3; 48])
        });

        assert_eq!(pruned, 2);
        assert_eq!(scheduler.stats().pending_blocks, 0);
        assert_eq!(scheduler.stats().inflight_blocks, 1);
        assert!(scheduler.is_inflight([2; 48]));
        assert!(scheduler.assignments(3, 3).is_empty());
    }

    #[test]
    fn forget_blocks_removes_pending_inflight_completed_and_hints() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("left", [[1; 48], [2; 48]]);
        scheduler.note_headers("right", [[4; 48]]);
        let assigned = scheduler.assignments(1, 1);
        assert_eq!(assigned.len(), 1);
        scheduler.note_block_received([3; 48]);

        assert_eq!(scheduler.forget_blocks([[1; 48], [2; 48], [3; 48]]), 3);

        let stats = scheduler.stats();
        assert_eq!(stats.pending_blocks, 1);
        assert_eq!(stats.inflight_blocks, 0);
        assert_eq!(stats.completed_blocks, 0);
        let remaining = scheduler.assignments(1, 1);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].inventory[0].hash.into_inner(), [4; 48]);
    }

    #[test]
    fn pending_downloads_can_be_reprioritized_by_chain_height() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("peer");
        scheduler.note_headers("peer", [[9; 48], [1; 48], [5; 48]]);

        scheduler.sort_pending_by_key(|hash| hash.into_inner()[0]);

        let assignment = scheduler
            .assignment_for_peer("peer", 3, 3)
            .expect("assignment");
        let requested = assignment
            .inventory
            .iter()
            .map(|item| item.hash.into_inner()[0])
            .collect::<Vec<_>>();
        assert_eq!(requested, vec![1, 5, 9]);
    }

    #[test]
    fn disconnect_requeues_inflight_blocks_in_original_chain_order() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[1; 48], [2; 48], [3; 48]]);

        let assignments = scheduler.assignments(3, 3);
        assert_eq!(assignments.len(), 1);
        assert_eq!(
            assignments[0]
                .inventory
                .iter()
                .map(|item| item.hash.into_inner())
                .collect::<Vec<_>>(),
            vec![[1; 48], [2; 48], [3; 48]]
        );

        scheduler.note_peer_disconnected("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("right", [[1; 48], [2; 48], [3; 48]]);

        let retry = scheduler.assignments(3, 3);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].peer, "right");
        assert_eq!(
            retry[0]
                .inventory
                .iter()
                .map(|item| item.hash.into_inner())
                .collect::<Vec<_>>(),
            vec![[1; 48], [2; 48], [3; 48]]
        );
    }

    #[test]
    fn timed_out_only_hint_does_not_strand_pending_block() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");
        scheduler.note_headers("left", [[7; 48]]);

        let first = scheduler
            .assignment_for_peer("left", 1, 1)
            .expect("left assignment");
        assert_eq!(first.inventory[0].hash, Hash48::from([7; 48]));

        let stale = scheduler.requeue_stale_inflight_for_peer("left", Duration::ZERO);
        assert_eq!(stale.len(), 1);
        scheduler.note_peer_disconnected("left");

        let retry = scheduler.assignments(1, 1);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].peer, "right");
        assert_eq!(retry[0].inventory[0].hash, Hash48::from([7; 48]));
    }

    #[test]
    fn priority_block_request_can_bootstrap_orphan_parent_download() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_peer_ready("right");

        scheduler.queue_priority_block(Some("left"), [9; 48]);
        let first = scheduler.assignments(1, 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].peer, "left");

        scheduler.note_not_found("left", &[[9; 48]]);
        let retry = scheduler.assignments(1, 1);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].peer, "right");
        assert_eq!(retry[0].inventory[0].hash, Hash48::from([9; 48]));
    }

    #[test]
    fn priority_block_can_be_reassigned_from_backlogged_peer() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("slow");
        scheduler.note_peer_ready("fast");
        scheduler.note_headers("slow", [[9; 48]]);
        scheduler.note_headers("fast", [[9; 48]]);

        let slow = scheduler
            .assignment_for_peer("slow", 1, 1)
            .expect("slow first assignment");
        assert_eq!(slow.peer, "slow");
        assert_eq!(slow.inventory[0].hash, Hash48::from([9; 48]));
        assert_eq!(scheduler.peer_inflight_len("slow"), 1);

        assert!(scheduler.reassign_priority_block(Some("fast"), [9; 48]));
        assert_eq!(scheduler.peer_inflight_len("slow"), 0);
        let fast = scheduler
            .assignment_for_peer("fast", 1, 1)
            .expect("fast reassignment");
        assert_eq!(fast.peer, "fast");
        assert_eq!(fast.inventory[0].hash, Hash48::from([9; 48]));
    }

    #[test]
    fn filtered_peer_assignment_leaves_unrelated_future_blocks_pending() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("peer");
        scheduler.note_headers("peer", [[1; 48], [2; 48], [3; 48]]);
        let allowed = BTreeSet::from([Hash48::from([2; 48])]);

        let assignment = scheduler
            .assignment_for_peer_matching_limited("peer", 3, 3, 3, &allowed)
            .expect("allowed parent assignment");

        assert_eq!(assignment.inventory.len(), 1);
        assert_eq!(assignment.inventory[0].hash, Hash48::from([2; 48]));
        let future = scheduler
            .assignment_for_peer("peer", 3, 3)
            .expect("unrelated pending blocks remain available later");
        assert_eq!(
            future
                .inventory
                .iter()
                .map(|item| item.hash)
                .collect::<Vec<_>>(),
            vec![Hash48::from([1; 48]), Hash48::from([3; 48])]
        );
    }

    #[test]
    fn scheduler_prefers_lower_penalty_peer_after_timeout() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("slow");
        scheduler.note_peer_ready("fast");
        scheduler.note_headers("slow", [[1; 48], [2; 48]]);
        scheduler.note_headers("fast", [[1; 48], [2; 48]]);

        let first = scheduler
            .assignment_for_peer("slow", 1, 1)
            .expect("slow first assignment");
        assert_eq!(first.peer, "slow");
        scheduler.requeue_stale_inflight_for_peer("slow", Duration::ZERO);
        assert!(scheduler.peer_penalty("slow") > scheduler.peer_penalty("fast"));

        let retry = scheduler.assignments(1, 1);

        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].peer, "fast");
        assert_eq!(retry[0].inventory[0].hash, Hash48::from([1; 48]));
    }

    #[test]
    fn successful_response_decays_peer_penalty_and_updates_stats() {
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("left");
        scheduler.note_headers("left", [[3; 48]]);

        let first = scheduler.assignments(1, 1);
        assert_eq!(first.len(), 1);
        scheduler.requeue_stale_inflight_for_peer("left", Duration::ZERO);
        let penalized = scheduler.peer_penalty("left");
        assert!(penalized > 0);

        let retry = scheduler
            .assignment_for_peer("left", 1, 1)
            .expect("retry assignment");
        assert_eq!(retry.inventory[0].hash, Hash48::from([3; 48]));
        scheduler.note_block_received([3; 48]);

        assert!(scheduler.peer_penalty("left") < penalized);
        assert_eq!(scheduler.stats().pending_blocks, 0);
        assert_eq!(scheduler.stats().inflight_blocks, 0);
        assert_eq!(scheduler.stats().completed_blocks, 1);
    }

    #[test]
    fn announced_block_hints_are_bounded_and_do_not_outlive_the_peer() {
        // FABLE-069: every block Inv entry used to be stored for good.
        let mut scheduler = BlockDownloadScheduler::default();
        scheduler.note_peer_ready("spammer");
        scheduler.note_peer_ready("honest");
        for n in 0..50_000u32 {
            let mut hash = [0u8; 48];
            hash[..4].copy_from_slice(&n.to_be_bytes());
            hash[47] = 1;
            scheduler.note_inventory("spammer", hash);
        }
        assert!(
            scheduler.peer_hints.len() <= MAX_ANNOUNCED_HINT_HASHES,
            "announcement hints grew to {}",
            scheduler.peer_hints.len()
        );
        // A hash both peers announced keeps the honest peer's hint.
        let mut shared = [0u8; 48];
        shared[47] = 1;
        scheduler.note_inventory("honest", shared);
        scheduler.note_peer_disconnected("spammer");
        assert_eq!(scheduler.peer_hints.len(), 1);
        assert!(scheduler.peer_hints[&Hash48::from(shared)].contains("honest"));
        // A completed block needs no hint, and a late announcement of it
        // must not bring one back.
        scheduler.note_hash_completed(Hash48::from(shared));
        scheduler.note_inventory("honest", shared);
        assert!(scheduler.peer_hints.is_empty());
    }
}

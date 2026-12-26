// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Durable, bounded evidence used by the advisory settlement-assurance policy.
//!
//! None of these records contribute consensus work or change transaction or
//! block validity. They let operators make a conservative decision using facts
//! the node has already validated at its normal trust boundaries.

use atho_core::block::BlockHeader;
use atho_core::network::Network;
use serde::{Deserialize, Serialize};

pub const SETTLEMENT_EVIDENCE_FORMAT_VERSION: u32 = 1;
pub const MAX_COMPETING_FORK_EVIDENCE: usize = 128;
pub const MAX_REJECTED_CONFLICT_EVIDENCE: usize = 512;
pub const MAX_OBSERVER_REPORTS: usize = 256;
pub const MAX_PARTIAL_WORK_RECEIPTS: usize = 512;
pub const MAX_EVIDENCE_CHAINWORK_BYTES: usize = 64;
pub const MAX_EVIDENCE_SOURCES: usize = 8;
pub const MAX_EVIDENCE_SOURCE_BYTES: usize = 96;
pub const MAX_CONFLICT_OUTPOINTS: usize = 64;
pub const MAX_OBSERVER_ID_BYTES: usize = 96;
pub const MAX_OBSERVER_KEY_BYTES: usize = 2_048;
pub const MAX_OBSERVER_SIGNATURE_BYTES: usize = 2_048;
pub const MAX_WORK_ID_BYTES: usize = 96;
pub const MAX_EVIDENCE_LIFETIME_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompetingForkStatus {
    BodyReceived,
    ContextuallyInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompetingForkEvidence {
    pub sequence: u64,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub expires_at_unix: u64,
    pub network: Network,
    pub fork_height: u64,
    pub tip_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub tip_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    pub branch_chainwork: Vec<u8>,
    pub active_suffix_chainwork: Vec<u8>,
    pub block_count: u32,
    pub source_fingerprints: Vec<String>,
    pub status: CompetingForkStatus,
}

impl CompetingForkEvidence {
    pub fn is_valid(&self) -> bool {
        self.sequence > 0
            && self.first_seen_unix <= self.last_seen_unix
            && valid_lifetime(self.last_seen_unix, self.expires_at_unix)
            && self.tip_height > self.fork_height
            && self.tip_hash != [0; 48]
            && self.previous_block_hash != [0; 48]
            && self.block_count > 0
            && self.block_count as u64 <= self.tip_height.saturating_sub(self.fork_height)
            && valid_chainwork(&self.branch_chainwork)
            && valid_chainwork(&self.active_suffix_chainwork)
            && self.source_fingerprints.len() <= MAX_EVIDENCE_SOURCES
            && self
                .source_fingerprints
                .iter()
                .all(|source| valid_identifier(source, MAX_EVIDENCE_SOURCE_BYTES))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EvidenceOutpoint {
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub output_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedConflictEvidence {
    pub sequence: u64,
    pub observed_at_unix: u64,
    pub expires_at_unix: u64,
    pub network: Network,
    #[serde(with = "serde_big_array::BigArray")]
    pub candidate_txid: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub accepted_txid: [u8; 48],
    pub shared_inputs: Vec<EvidenceOutpoint>,
    pub inputs_truncated: bool,
    pub source: String,
}

impl RejectedConflictEvidence {
    pub fn is_valid(&self) -> bool {
        self.sequence > 0
            && valid_lifetime(self.observed_at_unix, self.expires_at_unix)
            && self.candidate_txid != [0; 48]
            && self.accepted_txid != [0; 48]
            && self.candidate_txid != self.accepted_txid
            && !self.shared_inputs.is_empty()
            && self.shared_inputs.len() <= MAX_CONFLICT_OUTPOINTS
            && valid_identifier(&self.source, MAX_EVIDENCE_SOURCE_BYTES)
    }
}

/// A Falcon-signed view from an independently operated Atho observer.
///
/// `sequence` is assigned by the receiving node and is deliberately excluded
/// from the signed payload. Every other field is covered by the canonical
/// observer-report message assembled in `atho-node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverReport {
    pub sequence: u64,
    pub report_version: u16,
    pub observed_at_unix: u64,
    pub expires_at_unix: u64,
    pub network: Network,
    pub observer_id: String,
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub block_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    pub tip_height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub tip_hash: [u8; 48],
    pub chainwork: Vec<u8>,
    pub conflict_observed: bool,
    pub reorg_guard_safe: bool,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl ObserverReport {
    pub fn is_valid_shape(&self) -> bool {
        self.sequence > 0
            && self.report_version == 1
            && valid_lifetime(self.observed_at_unix, self.expires_at_unix)
            && valid_identifier(&self.observer_id, MAX_OBSERVER_ID_BYTES)
            && self.txid != [0; 48]
            && self.block_hash != [0; 48]
            && self.tip_hash != [0; 48]
            && self.tip_height >= self.block_height
            && valid_chainwork(&self.chainwork)
            && !self.public_key.is_empty()
            && self.public_key.len() <= MAX_OBSERVER_KEY_BYTES
            && !self.signature.is_empty()
            && self.signature.len() <= MAX_OBSERVER_SIGNATURE_BYTES
    }
}

/// Verifiable proof that a pool worker searched one candidate header far enough
/// to meet a declared share target. It is advisory and never adds chainwork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialWorkReceipt {
    pub sequence: u64,
    pub receipt_version: u16,
    pub observed_at_unix: u64,
    pub expires_at_unix: u64,
    pub network: Network,
    pub pool_id: String,
    pub worker_fingerprint: String,
    pub header: BlockHeader,
    #[serde(with = "serde_big_array::BigArray")]
    pub share_target: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub share_hash: [u8; 48],
}

impl PartialWorkReceipt {
    pub fn is_valid_shape(&self) -> bool {
        self.sequence > 0
            && self.receipt_version == 1
            && valid_lifetime(self.observed_at_unix, self.expires_at_unix)
            && self.network == self.header.network_id
            && valid_identifier(&self.pool_id, MAX_WORK_ID_BYTES)
            && valid_identifier(&self.worker_fingerprint, MAX_WORK_ID_BYTES)
            && self.header.height > 0
            && self.header.previous_block_hash != [0; 48]
            && self.share_target != [0; 48]
            && self.share_hash != [0; 48]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementEvidenceLedger {
    pub format_version: u32,
    pub next_sequence: u64,
    pub competing_forks: Vec<CompetingForkEvidence>,
    pub rejected_conflicts: Vec<RejectedConflictEvidence>,
    pub observer_reports: Vec<ObserverReport>,
    pub partial_work_receipts: Vec<PartialWorkReceipt>,
}

impl Default for SettlementEvidenceLedger {
    fn default() -> Self {
        Self {
            format_version: SETTLEMENT_EVIDENCE_FORMAT_VERSION,
            next_sequence: 1,
            competing_forks: Vec::new(),
            rejected_conflicts: Vec::new(),
            observer_reports: Vec::new(),
            partial_work_receipts: Vec::new(),
        }
    }
}

impl SettlementEvidenceLedger {
    pub fn is_bounded(&self) -> bool {
        self.format_version == SETTLEMENT_EVIDENCE_FORMAT_VERSION
            && self.next_sequence > 0
            && self.competing_forks.len() <= MAX_COMPETING_FORK_EVIDENCE
            && self.rejected_conflicts.len() <= MAX_REJECTED_CONFLICT_EVIDENCE
            && self.observer_reports.len() <= MAX_OBSERVER_REPORTS
            && self.partial_work_receipts.len() <= MAX_PARTIAL_WORK_RECEIPTS
            && self
                .competing_forks
                .iter()
                .all(CompetingForkEvidence::is_valid)
            && self
                .rejected_conflicts
                .iter()
                .all(RejectedConflictEvidence::is_valid)
            && self
                .observer_reports
                .iter()
                .all(ObserverReport::is_valid_shape)
            && self
                .partial_work_receipts
                .iter()
                .all(PartialWorkReceipt::is_valid_shape)
            && self.sequences_are_valid()
    }

    pub fn prune_expired(&mut self, now_unix: u64) {
        self.competing_forks
            .retain(|record| record.expires_at_unix > now_unix);
        self.rejected_conflicts
            .retain(|record| record.expires_at_unix > now_unix);
        self.observer_reports
            .retain(|record| record.expires_at_unix > now_unix);
        self.partial_work_receipts
            .retain(|record| record.expires_at_unix > now_unix);
    }

    pub fn push_competing_fork(&mut self, mut record: CompetingForkEvidence) {
        self.prune_expired(record.last_seen_unix);
        if let Some(existing) = self
            .competing_forks
            .iter_mut()
            .find(|existing| existing.tip_hash == record.tip_hash)
        {
            existing.last_seen_unix = existing.last_seen_unix.max(record.last_seen_unix);
            existing.expires_at_unix = existing.expires_at_unix.max(record.expires_at_unix);
            existing.status = record.status;
            for source in record.source_fingerprints.drain(..) {
                if existing.source_fingerprints.len() >= MAX_EVIDENCE_SOURCES {
                    break;
                }
                if !existing.source_fingerprints.contains(&source) {
                    existing.source_fingerprints.push(source);
                }
            }
            return;
        }
        self.assign_sequence(&mut record.sequence);
        self.competing_forks.push(record);
        trim_front(&mut self.competing_forks, MAX_COMPETING_FORK_EVIDENCE);
    }

    pub fn push_rejected_conflict(&mut self, mut record: RejectedConflictEvidence) {
        self.prune_expired(record.observed_at_unix);
        if let Some(existing) = self.rejected_conflicts.iter_mut().find(|existing| {
            existing.candidate_txid == record.candidate_txid
                && existing.accepted_txid == record.accepted_txid
        }) {
            existing.expires_at_unix = existing.expires_at_unix.max(record.expires_at_unix);
            return;
        }
        self.assign_sequence(&mut record.sequence);
        self.rejected_conflicts.push(record);
        trim_front(&mut self.rejected_conflicts, MAX_REJECTED_CONFLICT_EVIDENCE);
    }

    pub fn push_observer_report(&mut self, mut record: ObserverReport) {
        self.prune_expired(record.observed_at_unix);
        if self.observer_reports.iter().any(|existing| {
            existing.observer_id == record.observer_id
                && existing.txid == record.txid
                && existing.observed_at_unix >= record.observed_at_unix
        }) {
            return;
        }
        self.observer_reports.retain(|existing| {
            existing.observer_id != record.observer_id || existing.txid != record.txid
        });
        self.assign_sequence(&mut record.sequence);
        self.observer_reports.push(record);
        trim_front(&mut self.observer_reports, MAX_OBSERVER_REPORTS);
    }

    pub fn push_partial_work_receipt(&mut self, mut record: PartialWorkReceipt) {
        self.prune_expired(record.observed_at_unix);
        if self.partial_work_receipts.iter().any(|existing| {
            existing.share_hash == record.share_hash
                && existing.pool_id == record.pool_id
                && existing.worker_fingerprint == record.worker_fingerprint
        }) {
            return;
        }
        self.assign_sequence(&mut record.sequence);
        self.partial_work_receipts.push(record);
        trim_front(&mut self.partial_work_receipts, MAX_PARTIAL_WORK_RECEIPTS);
    }

    fn assign_sequence(&mut self, sequence: &mut u64) {
        *sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1).max(1);
    }

    fn sequences_are_valid(&self) -> bool {
        let mut sequences = self
            .competing_forks
            .iter()
            .map(|record| record.sequence)
            .chain(self.rejected_conflicts.iter().map(|record| record.sequence))
            .chain(self.observer_reports.iter().map(|record| record.sequence))
            .chain(
                self.partial_work_receipts
                    .iter()
                    .map(|record| record.sequence),
            )
            .collect::<Vec<_>>();
        sequences.sort_unstable();
        sequences.dedup();
        let total = self.competing_forks.len()
            + self.rejected_conflicts.len()
            + self.observer_reports.len()
            + self.partial_work_receipts.len();
        sequences.len() == total
            && sequences.iter().all(|sequence| *sequence > 0)
            && sequences
                .last()
                .is_none_or(|sequence| *sequence < self.next_sequence)
    }
}

fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-/".contains(&byte))
}

fn valid_chainwork(value: &[u8]) -> bool {
    !value.is_empty() && value.len() <= MAX_EVIDENCE_CHAINWORK_BYTES
}

fn valid_lifetime(observed_at_unix: u64, expires_at_unix: u64) -> bool {
    expires_at_unix > observed_at_unix
        && expires_at_unix.saturating_sub(observed_at_unix) <= MAX_EVIDENCE_LIFETIME_SECS
}

fn trim_front<T>(values: &mut Vec<T>, limit: usize) {
    if values.len() > limit {
        let excess = values.len() - limit;
        values.drain(..excess);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conflict(candidate: usize, accepted: usize, observed: u64) -> RejectedConflictEvidence {
        let mut candidate_txid = [0u8; 48];
        candidate_txid[..8].copy_from_slice(&(candidate as u64).to_le_bytes());
        let mut accepted_txid = [0u8; 48];
        accepted_txid[..8].copy_from_slice(&(accepted as u64).to_le_bytes());
        RejectedConflictEvidence {
            sequence: 0,
            observed_at_unix: observed,
            expires_at_unix: observed + 60,
            network: Network::Regnet,
            candidate_txid,
            accepted_txid,
            shared_inputs: vec![EvidenceOutpoint {
                txid: [9; 48],
                output_index: 0,
            }],
            inputs_truncated: false,
            source: String::from("relay"),
        }
    }

    fn observer(observed: u64, conflict_observed: bool) -> ObserverReport {
        ObserverReport {
            sequence: 0,
            report_version: 1,
            observed_at_unix: observed,
            expires_at_unix: observed + 120,
            network: Network::Regnet,
            observer_id: String::from("observer-a"),
            txid: [1; 48],
            block_height: 1,
            block_hash: [2; 48],
            tip_height: 1,
            tip_hash: [2; 48],
            chainwork: vec![3],
            conflict_observed,
            reorg_guard_safe: true,
            public_key: vec![4],
            signature: vec![5],
        }
    }

    #[test]
    fn evidence_is_bounded_and_sequences_remain_monotonic() {
        let mut ledger = SettlementEvidenceLedger::default();
        for index in 0..MAX_REJECTED_CONFLICT_EVIDENCE + 2 {
            ledger.push_rejected_conflict(conflict(index + 1, index + 2, 1));
        }
        assert_eq!(
            ledger.rejected_conflicts.len(),
            MAX_REJECTED_CONFLICT_EVIDENCE
        );
        assert!(ledger.next_sequence > MAX_REJECTED_CONFLICT_EVIDENCE as u64);
        assert!(ledger.is_bounded());
    }

    #[test]
    fn expired_evidence_is_removed_before_new_records_are_added() {
        let mut ledger = SettlementEvidenceLedger::default();
        ledger.push_rejected_conflict(conflict(1, 2, 1));
        ledger.push_rejected_conflict(conflict(3, 4, 100));
        assert_eq!(ledger.rejected_conflicts.len(), 1);
        assert_eq!(
            ledger.rejected_conflicts[0].candidate_txid[..8],
            3u64.to_le_bytes()
        );
        assert!(ledger.is_bounded());
    }

    #[test]
    fn observer_reports_cannot_roll_back_to_an_older_signed_view() {
        let mut ledger = SettlementEvidenceLedger::default();
        ledger.push_observer_report(observer(200, true));
        ledger.push_observer_report(observer(100, false));

        assert_eq!(ledger.observer_reports.len(), 1);
        assert_eq!(ledger.observer_reports[0].observed_at_unix, 200);
        assert!(ledger.observer_reports[0].conflict_observed);
        assert!(ledger.is_bounded());
    }
}

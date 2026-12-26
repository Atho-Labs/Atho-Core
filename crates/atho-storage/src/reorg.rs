// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Durable, bounded records describing accepted canonical-chain reorganizations.
use atho_core::network::Network;
use serde::{Deserialize, Serialize};

pub const REORG_HISTORY_FORMAT_VERSION: u32 = 1;
pub const MAX_REORG_HISTORY_EVENTS: usize = 128;
pub const MAX_REORG_BLOCK_RECORDS: usize = 4_096;
pub const MAX_REORG_TRANSACTION_RECORDS: usize = 4_096;
pub const MAX_REORG_TRANSACTION_DETAILS: usize = 16_384;
pub const MAX_REORG_CHAINWORK_BYTES: usize = 64;
pub const PENDING_REORG_GUARD_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgHistory {
    pub format_version: u32,
    pub events: Vec<ReorgEvent>,
}

impl Default for ReorgHistory {
    fn default() -> Self {
        Self {
            format_version: REORG_HISTORY_FORMAT_VERSION,
            events: Vec::new(),
        }
    }
}

impl ReorgHistory {
    pub fn is_bounded(&self) -> bool {
        self.events.len() <= MAX_REORG_HISTORY_EVENTS
            && self.events.windows(2).all(|window| {
                let [left, right] = window else {
                    return false;
                };
                left.sequence < right.sequence
            })
            && self.events.iter().all(|event| {
                event.sequence > 0
                    && event.old_tip.height >= event.fork_height
                    && event.depth == event.old_tip.height.saturating_sub(event.fork_height)
                    && event.new_tip.height >= event.fork_height
                    && !event.old_tip.chainwork.is_empty()
                    && event.old_tip.chainwork.len() <= MAX_REORG_CHAINWORK_BYTES
                    && !event.new_tip.chainwork.is_empty()
                    && event.new_tip.chainwork.len() <= MAX_REORG_CHAINWORK_BYTES
                    && event.disconnected_blocks.len() <= MAX_REORG_BLOCK_RECORDS
                    && event.connected_blocks.len() <= MAX_REORG_BLOCK_RECORDS
                    && event.transactions.len() <= MAX_REORG_TRANSACTION_RECORDS
                    && (event.settlement_pause_until_height.is_none() || event.depth >= 2)
                    && (event.settlement_reviewed_at_unix.is_none()
                        || event.settlement_pause_until_height.is_some())
                    && event
                        .transactions
                        .iter()
                        .map(|record| record.inputs.len().saturating_add(record.outputs.len()))
                        .fold(0usize, usize::saturating_add)
                        <= MAX_REORG_TRANSACTION_DETAILS
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgTip {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    pub chainwork: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgBlockRef {
    pub height: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
}

/// Fail-closed marker written before a canonical branch switch begins.
///
/// A completed reorg event and deletion of this marker are committed together.
/// If the process or disk fails in between, settlement remains paused after a
/// restart even though detailed transaction reconciliation may be incomplete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReorgGuard {
    pub format_version: u32,
    pub sequence: u64,
    pub observed_at_unix: u64,
    pub network: Network,
    pub depth: u64,
    pub fork_height: u64,
    pub old_tip: ReorgTip,
    pub candidate_tip: ReorgBlockRef,
    pub pause_until_height: u64,
    pub reviewed_at_unix: Option<u64>,
}

impl PendingReorgGuard {
    pub fn is_valid(&self) -> bool {
        self.format_version == PENDING_REORG_GUARD_FORMAT_VERSION
            && self.sequence > 0
            && self.depth > 0
            && self.old_tip.height >= self.fork_height
            && self.depth == self.old_tip.height.saturating_sub(self.fork_height)
            && self.candidate_tip.height >= self.fork_height
            && self.pause_until_height >= self.candidate_tip.height
            && !self.old_tip.chainwork.is_empty()
            && self.old_tip.chainwork.len() <= MAX_REORG_CHAINWORK_BYTES
    }

    pub fn settlement_paused_at(&self, _current_height: u64) -> bool {
        true
    }

    pub fn confirmations_remaining(&self, current_height: u64) -> u64 {
        self.pause_until_height.saturating_sub(current_height)
    }

    pub fn matches_event(&self, event: &ReorgEvent) -> bool {
        event.sequence == self.sequence
            && event.network == self.network
            && event.depth == self.depth
            && event.fork_height == self.fork_height
            && event.old_tip == self.old_tip
            && event.new_tip.height == self.candidate_tip.height
            && event.new_tip.block_hash == self.candidate_tip.block_hash
            && event.settlement_pause_until_height
                == (self.depth >= 2).then_some(self.pause_until_height)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReorgTransactionOutcome {
    ConfirmedOnWinningBranch,
    RestoredToMempool,
    Conflicted,
    Inactive,
    RemovedCoinbase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgTxRef {
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgInputRecord {
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_txid: [u8; 48],
    pub output_index: u32,
    pub value_atoms: Option<u64>,
    pub locking_script: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgOutputRecord {
    pub value_atoms: u64,
    pub locking_script: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgTransactionRecord {
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub original_height: u64,
    pub outcome: ReorgTransactionOutcome,
    pub replacement: Option<ReorgTxRef>,
    pub reason: Option<String>,
    pub inputs: Vec<ReorgInputRecord>,
    pub outputs: Vec<ReorgOutputRecord>,
    pub details_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgEvent {
    pub sequence: u64,
    pub observed_at_unix: u64,
    pub network: Network,
    pub depth: u64,
    pub fork_height: u64,
    pub old_tip: ReorgTip,
    pub new_tip: ReorgTip,
    pub disconnected_blocks: Vec<ReorgBlockRef>,
    pub connected_blocks: Vec<ReorgBlockRef>,
    pub block_records_truncated: bool,
    pub total_disconnected_transactions: u64,
    pub transactions: Vec<ReorgTransactionRecord>,
    pub transaction_records_truncated: bool,
    pub settlement_pause_until_height: Option<u64>,
    pub settlement_reviewed_at_unix: Option<u64>,
}

impl ReorgEvent {
    pub fn settlement_paused_at(&self, current_height: u64) -> bool {
        self.settlement_pause_until_height
            .is_some_and(|resume_height| {
                current_height < resume_height || self.settlement_reviewed_at_unix.is_none()
            })
    }

    pub fn settlement_review_required(&self) -> bool {
        self.settlement_pause_until_height.is_some() && self.settlement_reviewed_at_unix.is_none()
    }

    pub fn settlement_confirmations_remaining(&self, current_height: u64) -> u64 {
        self.settlement_pause_until_height
            .map(|resume_height| resume_height.saturating_sub(current_height))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settlement_pause_requires_review_and_recovery_height() {
        let event = ReorgEvent {
            sequence: 1,
            observed_at_unix: 1,
            network: Network::Regnet,
            depth: 2,
            fork_height: 8,
            old_tip: ReorgTip {
                height: 10,
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            new_tip: ReorgTip {
                height: 11,
                block_hash: [2; 48],
                chainwork: vec![2],
            },
            disconnected_blocks: Vec::new(),
            connected_blocks: Vec::new(),
            block_records_truncated: false,
            total_disconnected_transactions: 0,
            transactions: Vec::new(),
            transaction_records_truncated: false,
            settlement_pause_until_height: Some(31),
            settlement_reviewed_at_unix: None,
        };

        assert!(event.settlement_paused_at(30));
        assert!(event.settlement_paused_at(31));
        assert!(event.settlement_review_required());
        assert_eq!(event.settlement_confirmations_remaining(30), 1);
        assert_eq!(event.settlement_confirmations_remaining(31), 0);

        let reviewed = ReorgEvent {
            settlement_reviewed_at_unix: Some(2),
            ..event
        };
        assert!(reviewed.settlement_paused_at(30));
        assert!(!reviewed.settlement_paused_at(31));
        assert!(!reviewed.settlement_review_required());
    }

    #[test]
    fn incomplete_guard_never_reports_settlement_safe() {
        let guard = PendingReorgGuard {
            format_version: PENDING_REORG_GUARD_FORMAT_VERSION,
            sequence: 1,
            observed_at_unix: 1_700_000_000,
            network: Network::Regnet,
            depth: 2,
            fork_height: 8,
            old_tip: ReorgTip {
                height: 10,
                block_hash: [1; 48],
                chainwork: vec![1],
            },
            candidate_tip: ReorgBlockRef {
                height: 11,
                block_hash: [2; 48],
            },
            pause_until_height: 31,
            reviewed_at_unix: Some(1_700_000_001),
        };

        assert!(guard.settlement_paused_at(31));
        assert!(guard.settlement_paused_at(u64::MAX));
        assert_eq!(guard.confirmations_remaining(31), 0);
    }
}

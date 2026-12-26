// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Durable, bounded canonical-chain and mempool change feed.
use atho_core::network::Network;
use serde::{Deserialize, Serialize};

pub const CHAIN_EVENT_HISTORY_FORMAT_VERSION: u32 = 1;
pub const MAX_CHAIN_EVENTS: usize = 4_096;
pub const MAX_CHAIN_EVENT_REASON_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainEventKind {
    BlockConnected,
    BlockDisconnected,
    MempoolReset,
    MempoolTransactionAdded,
    MempoolTransactionRemoved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEvent {
    pub sequence: u64,
    pub observed_at_unix: u64,
    pub network: Network,
    pub kind: ChainEventKind,
    pub block_height: Option<u64>,
    #[serde(with = "serde_big_array::BigArray")]
    pub block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub previous_block_hash: [u8; 48],
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub reason: Option<String>,
    #[serde(with = "serde_big_array::BigArray")]
    pub related_txid: [u8; 48],
}

impl ChainEvent {
    pub fn is_valid(&self) -> bool {
        self.sequence > 0
            && self
                .reason
                .as_ref()
                .is_none_or(|reason| reason.len() <= MAX_CHAIN_EVENT_REASON_BYTES)
            && match self.kind {
                ChainEventKind::BlockConnected | ChainEventKind::BlockDisconnected => {
                    self.block_height.is_some()
                        && self.block_hash != [0; 48]
                        && self.previous_block_hash != [0; 48]
                }
                ChainEventKind::MempoolReset => {
                    self.block_height.is_none()
                        && self.block_hash == [0; 48]
                        && self.previous_block_hash == [0; 48]
                        && self.txid == [0; 48]
                }
                ChainEventKind::MempoolTransactionAdded
                | ChainEventKind::MempoolTransactionRemoved => self.txid != [0; 48],
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEventHistory {
    pub format_version: u32,
    pub next_sequence: u64,
    pub events: Vec<ChainEvent>,
}

impl Default for ChainEventHistory {
    fn default() -> Self {
        Self {
            format_version: CHAIN_EVENT_HISTORY_FORMAT_VERSION,
            next_sequence: 1,
            events: Vec::new(),
        }
    }
}

impl ChainEventHistory {
    pub fn is_bounded(&self) -> bool {
        self.format_version == CHAIN_EVENT_HISTORY_FORMAT_VERSION
            && self.next_sequence > 0
            && self.events.len() <= MAX_CHAIN_EVENTS
            && self.events.iter().all(ChainEvent::is_valid)
            && self
                .events
                .windows(2)
                .all(|window| window[0].sequence < window[1].sequence)
            && self
                .events
                .last()
                .is_none_or(|event| event.sequence < self.next_sequence)
    }

    pub fn push(&mut self, mut event: ChainEvent) {
        event.sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1).max(1);
        self.events.push(event);
        if self.events.len() > MAX_CHAIN_EVENTS {
            let excess = self.events.len() - MAX_CHAIN_EVENTS;
            self.events.drain(..excess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_history_retains_monotonic_cursor_after_eviction() {
        let mut history = ChainEventHistory::default();
        for height in 1..=MAX_CHAIN_EVENTS as u64 + 2 {
            history.push(ChainEvent {
                sequence: 0,
                observed_at_unix: height,
                network: Network::Regnet,
                kind: ChainEventKind::BlockConnected,
                block_height: Some(height),
                block_hash: [((height - 1) % 255 + 1) as u8; 48],
                previous_block_hash: [((height.saturating_sub(2)) % 255 + 1) as u8; 48],
                txid: [0; 48],
                reason: None,
                related_txid: [0; 48],
            });
        }
        assert!(history.is_bounded());
        assert_eq!(history.events.len(), MAX_CHAIN_EVENTS);
        assert_eq!(history.events.first().map(|event| event.sequence), Some(3));
        assert_eq!(history.next_sequence, MAX_CHAIN_EVENTS as u64 + 3);
    }
}

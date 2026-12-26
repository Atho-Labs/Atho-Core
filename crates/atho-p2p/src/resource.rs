// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Local peer resource accounting and bounded outbound scheduling.
//!
//! These controls are transport policy. They do not change message encoding or
//! consensus validity, and each peer receives an independent budget window.

use crate::codec::{CodecError, WireCodec};
use crate::config::P2pLimits;
use crate::protocol::{InventoryKind, MessagePayload, NetworkMessage};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceLimit {
    Bytes,
    Messages,
    Transactions,
    Headers,
    ExpensiveRequests,
    ResponseBytes,
    ResponseWork,
}

impl ResourceLimit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Messages => "messages",
            Self::Transactions => "transactions",
            Self::Headers => "headers",
            Self::ExpensiveRequests => "expensive_requests",
            Self::ResponseBytes => "response_bytes",
            Self::ResponseWork => "response_work",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceCharge {
    pub bytes: usize,
    pub messages: u32,
    pub transaction_units: u32,
    pub header_units: u32,
    pub expensive_request_units: u32,
    pub response_bytes: usize,
    pub response_work_units: u32,
}

impl ResourceCharge {
    pub fn for_message(message: &NetworkMessage, wire_bytes: usize) -> Self {
        let mut charge = Self {
            bytes: wire_bytes,
            messages: 1,
            ..Self::default()
        };
        match &message.payload {
            MessagePayload::PeerAuth(_)
            | MessagePayload::Version(_)
            | MessagePayload::Verack
            | MessagePayload::Ping { .. }
            | MessagePayload::Pong { .. }
            | MessagePayload::GetAddr
            | MessagePayload::NotFound { .. }
            | MessagePayload::EndpointObservation(_)
            | MessagePayload::EndpointChallengeResult(_) => {}
            MessagePayload::EndpointChallenge(_) => {
                charge.expensive_request_units = 1_000;
            }
            MessagePayload::EndpointAnnouncement(_) => {
                charge.expensive_request_units = 2_000;
            }
            MessagePayload::Addr { addresses } => {
                charge.expensive_request_units = saturating_u32(addresses.len().div_ceil(16));
            }
            MessagePayload::Inv { inventory } => {
                let (transactions, blocks) = inventory_units(inventory);
                charge.transaction_units = transactions;
                charge.header_units = blocks;
            }
            MessagePayload::GetData { inventory } => {
                let (transactions, blocks) = inventory_units(inventory);
                charge.transaction_units = transactions;
                charge.header_units = blocks;
                charge.expensive_request_units =
                    transactions.saturating_add(blocks.saturating_mul(8));
            }
            MessagePayload::GetHeaders(request) => {
                let locators = saturating_u32(request.locator_hashes.len()).max(1);
                charge.header_units = locators;
                charge.expensive_request_units = locators;
            }
            MessagePayload::Headers { headers } => {
                charge.header_units = saturating_u32(headers.len()).max(1);
            }
            MessagePayload::Block(block) => {
                let transactions = saturating_u32(block.transactions.len()).max(1);
                charge.transaction_units = transactions;
                charge.expensive_request_units = block
                    .transactions
                    .iter()
                    .map(transaction_validation_work_units)
                    .fold(0u32, u32::saturating_add)
                    .max(transactions.saturating_mul(2));
            }
            MessagePayload::Tx(transaction) => {
                charge.transaction_units = 1;
                charge.expensive_request_units = transaction_validation_work_units(transaction);
            }
            MessagePayload::MemPool => {
                charge.expensive_request_units = 25_000;
            }
            MessagePayload::MempoolReconcile(message) => {
                charge.transaction_units = saturating_u32(message.short_ids.len());
                charge.expensive_request_units = charge.transaction_units.max(1);
            }
            MessagePayload::CompactBlock(block) => {
                let transactions = saturating_u32(block.tx_count).max(1);
                charge.transaction_units = transactions;
                charge.expensive_request_units = transactions;
            }
            MessagePayload::GetBlockTxn(request) => {
                let transactions = saturating_u32(request.indexes.len()).max(1);
                charge.transaction_units = transactions;
                charge.expensive_request_units = transactions.saturating_mul(2);
            }
            MessagePayload::BlockTxn(response) => {
                let transactions = saturating_u32(response.transactions.len()).max(1);
                charge.transaction_units = transactions;
                charge.expensive_request_units = response
                    .transactions
                    .iter()
                    .map(transaction_validation_work_units)
                    .fold(0u32, u32::saturating_add)
                    .max(transactions.saturating_mul(2));
            }
        }
        charge
    }
}

fn inventory_units(inventory: &[crate::protocol::InventoryVector]) -> (u32, u32) {
    let mut transactions = 0u32;
    let mut blocks = 0u32;
    for item in inventory {
        match item.kind {
            InventoryKind::Transaction => transactions = transactions.saturating_add(1),
            InventoryKind::Block => blocks = blocks.saturating_add(1),
        }
    }
    (transactions, blocks)
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Approximates validation work using transaction shape rather than message
/// count alone. In particular, a 1,024-input consolidation performs orders of
/// magnitude more hashing, ownership checks, and UTXO lookups than a typical
/// transaction and must consume a proportional share of a peer's budget.
fn transaction_validation_work_units(transaction: &atho_core::transaction::Transaction) -> u32 {
    let structural = saturating_u32(
        transaction
            .inputs
            .len()
            .saturating_add(transaction.outputs.len()),
    )
    .max(16);
    // Charge actual profile/group work before signature verification. Cache
    // hits do not waive admission cost. Absent/malformed envelopes retain the
    // nonzero structural charge and fail shape validation before crypto.
    let signatures = transaction
        .witness_payload()
        .map(|witness| saturating_u32(witness.verification_units()))
        .unwrap_or(0);
    structural.max(signatures)
}

#[derive(Debug, Clone)]
pub struct PeerResourceBudget {
    window: Duration,
    window_started: Instant,
    usage: ResourceCharge,
}

impl PeerResourceBudget {
    pub fn new(limits: P2pLimits) -> Self {
        Self::new_at(limits, Instant::now())
    }

    pub fn check(
        &mut self,
        limits: P2pLimits,
        message: &NetworkMessage,
        wire_bytes: usize,
    ) -> Result<ResourceCharge, ResourceLimit> {
        self.check_at(limits, message, wire_bytes, Instant::now())
    }

    fn new_at(limits: P2pLimits, now: Instant) -> Self {
        Self {
            window: Duration::from_millis(limits.resource_window_ms.max(1)),
            window_started: now,
            usage: ResourceCharge::default(),
        }
    }

    fn check_at(
        &mut self,
        limits: P2pLimits,
        message: &NetworkMessage,
        wire_bytes: usize,
        now: Instant,
    ) -> Result<ResourceCharge, ResourceLimit> {
        self.reset_window_if_needed(now);

        let mut charge = ResourceCharge::for_message(message, wire_bytes);
        if let MessagePayload::GetData { inventory } = &message.payload {
            // FABLE-071: charge a request for the work it can cause, not for
            // the number of entries the sender chose to write. The node reads
            // only the first `max_requests_per_peer` entries and serves at
            // most `max_block_responses_per_getdata` blocks from them, so
            // 25,000 block entries cost the node no more than eight.
            let considered = &inventory[..inventory.len().min(limits.max_requests_per_peer)];
            let (transactions, blocks) = inventory_units(considered);
            let served_blocks = blocks.min(saturating_u32(limits.max_block_responses_per_getdata));
            charge.transaction_units = transactions;
            charge.header_units = blocks;
            charge.expensive_request_units =
                transactions.saturating_add(served_blocks.saturating_mul(8));
        }
        let next = ResourceCharge {
            bytes: self.usage.bytes.saturating_add(charge.bytes),
            messages: self.usage.messages.saturating_add(charge.messages),
            transaction_units: self
                .usage
                .transaction_units
                .saturating_add(charge.transaction_units),
            header_units: self.usage.header_units.saturating_add(charge.header_units),
            expensive_request_units: self
                .usage
                .expensive_request_units
                .saturating_add(charge.expensive_request_units),
            response_bytes: self.usage.response_bytes,
            response_work_units: self.usage.response_work_units,
        };

        if next.bytes > limits.max_inbound_bytes_per_window {
            return Err(ResourceLimit::Bytes);
        }
        if next.messages > limits.max_messages_per_window {
            return Err(ResourceLimit::Messages);
        }
        if next.transaction_units > limits.max_transaction_units_per_window {
            return Err(ResourceLimit::Transactions);
        }
        if next.header_units > limits.max_header_units_per_window {
            return Err(ResourceLimit::Headers);
        }
        if next.expensive_request_units > limits.max_expensive_request_units_per_window {
            return Err(ResourceLimit::ExpensiveRequests);
        }

        self.usage = next;
        Ok(charge)
    }

    pub fn check_response(
        &mut self,
        limits: P2pLimits,
        message: &NetworkMessage,
        wire_bytes: usize,
    ) -> Result<ResourceCharge, ResourceLimit> {
        self.reset_window_if_needed(Instant::now());
        let charge = ResourceCharge {
            response_bytes: wire_bytes,
            response_work_units: response_work_units(&message.payload),
            ..ResourceCharge::default()
        };
        let next_response_bytes = self
            .usage
            .response_bytes
            .saturating_add(charge.response_bytes);
        let next_response_work = self
            .usage
            .response_work_units
            .saturating_add(charge.response_work_units);
        if next_response_bytes > limits.max_outbound_response_bytes_per_window {
            return Err(ResourceLimit::ResponseBytes);
        }
        if next_response_work > limits.max_response_work_units_per_window {
            return Err(ResourceLimit::ResponseWork);
        }
        self.usage.response_bytes = next_response_bytes;
        self.usage.response_work_units = next_response_work;
        Ok(charge)
    }

    fn reset_window_if_needed(&mut self, now: Instant) {
        if now.duration_since(self.window_started) >= self.window {
            self.window_started = now;
            self.usage = ResourceCharge::default();
        }
    }

    pub fn usage(&self) -> ResourceCharge {
        self.usage
    }
}

fn response_work_units(payload: &MessagePayload) -> u32 {
    match payload {
        MessagePayload::Block(block) => block
            .transactions
            .iter()
            .map(transaction_validation_work_units)
            .fold(0u32, u32::saturating_add)
            .max(
                saturating_u32(block.transactions.len())
                    .max(1)
                    .saturating_mul(2),
            ),
        MessagePayload::Tx(transaction) => transaction_validation_work_units(transaction),
        MessagePayload::Headers { headers } => saturating_u32(headers.len()).max(1),
        MessagePayload::CompactBlock(block) => saturating_u32(block.tx_count).max(1),
        MessagePayload::BlockTxn(response) => response
            .transactions
            .iter()
            .map(transaction_validation_work_units)
            .fold(0u32, u32::saturating_add)
            .max(
                saturating_u32(response.transactions.len())
                    .max(1)
                    .saturating_mul(2),
            ),
        MessagePayload::Addr { addresses } => saturating_u32(addresses.len().div_ceil(16)).max(1),
        MessagePayload::Inv { inventory }
        | MessagePayload::GetData { inventory }
        | MessagePayload::NotFound { inventory } => saturating_u32(inventory.len()).max(1),
        _ => 1,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutboundPriority {
    Control,
    Headers,
    Block,
    Transaction,
    Address,
}

impl OutboundPriority {
    const COUNT: usize = 5;

    fn index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Headers => 1,
            Self::Block => 2,
            Self::Transaction => 3,
            Self::Address => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueAdmission {
    Queued { evicted: usize },
    Dropped,
}

#[derive(Debug)]
struct QueuedMessage {
    message: NetworkMessage,
    frame: Arc<[u8]>,
}

#[derive(Debug)]
pub struct PrioritizedOutboundQueue {
    queues: [VecDeque<QueuedMessage>; OutboundPriority::COUNT],
    messages: usize,
    bytes: usize,
    max_messages: usize,
    max_bytes: usize,
}

impl PrioritizedOutboundQueue {
    pub fn new(limits: P2pLimits) -> Self {
        Self {
            queues: std::array::from_fn(|_| VecDeque::new()),
            messages: 0,
            bytes: 0,
            max_messages: limits.max_outbound_queue_messages.max(1),
            max_bytes: limits.max_outbound_queue_bytes.max(1),
        }
    }

    pub fn enqueue(&mut self, message: NetworkMessage) -> Result<QueueAdmission, CodecError> {
        let frame = WireCodec::encode(&message)?;
        Ok(self.enqueue_encoded(message, frame))
    }

    pub fn enqueue_encoded(
        &mut self,
        message: NetworkMessage,
        frame: impl Into<Arc<[u8]>>,
    ) -> QueueAdmission {
        let frame = frame.into();
        let wire_bytes = frame.len();
        if wire_bytes > self.max_bytes {
            return QueueAdmission::Dropped;
        }
        let priority = outbound_priority(&message.payload);
        let mut evicted = 0usize;
        while self.messages >= self.max_messages
            || self.bytes.saturating_add(wire_bytes) > self.max_bytes
        {
            let Some(evicted_message) = self.evict_for(priority) else {
                return QueueAdmission::Dropped;
            };
            self.messages = self.messages.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(evicted_message.frame.len());
            evicted = evicted.saturating_add(1);
        }
        self.queues[priority.index()].push_back(QueuedMessage { message, frame });
        self.messages = self.messages.saturating_add(1);
        self.bytes = self.bytes.saturating_add(wire_bytes);
        QueueAdmission::Queued { evicted }
    }

    pub fn pop(&mut self) -> Option<(NetworkMessage, Arc<[u8]>)> {
        for queue in &mut self.queues {
            let Some(queued) = queue.pop_front() else {
                continue;
            };
            self.messages = self.messages.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(queued.frame.len());
            return Some((queued.message, queued.frame));
        }
        None
    }

    pub fn len(&self) -> usize {
        self.messages
    }

    pub fn is_empty(&self) -> bool {
        self.messages == 0
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    fn evict_for(&mut self, incoming: OutboundPriority) -> Option<QueuedMessage> {
        for index in ((incoming.index() + 1)..OutboundPriority::COUNT).rev() {
            if let Some(message) = self.queues[index].pop_back() {
                return Some(message);
            }
        }
        if incoming == OutboundPriority::Control {
            return self.queues[incoming.index()].pop_front();
        }
        None
    }
}

pub fn outbound_priority(payload: &MessagePayload) -> OutboundPriority {
    match payload {
        MessagePayload::PeerAuth(_)
        | MessagePayload::Version(_)
        | MessagePayload::Verack
        | MessagePayload::Ping { .. }
        | MessagePayload::Pong { .. } => OutboundPriority::Control,
        MessagePayload::GetAddr
        | MessagePayload::Addr { .. }
        | MessagePayload::EndpointObservation(_)
        | MessagePayload::EndpointChallenge(_)
        | MessagePayload::EndpointChallengeResult(_)
        | MessagePayload::EndpointAnnouncement(_) => OutboundPriority::Address,
        MessagePayload::Tx(_) | MessagePayload::MemPool | MessagePayload::MempoolReconcile(_) => {
            OutboundPriority::Transaction
        }
        MessagePayload::Inv { inventory } => {
            if inventory
                .iter()
                .any(|item| item.kind == InventoryKind::Block)
            {
                OutboundPriority::Block
            } else {
                OutboundPriority::Transaction
            }
        }
        MessagePayload::GetData { inventory } | MessagePayload::NotFound { inventory } => {
            if inventory
                .iter()
                .any(|item| item.kind == InventoryKind::Block)
            {
                OutboundPriority::Block
            } else {
                OutboundPriority::Transaction
            }
        }
        MessagePayload::GetHeaders(_) | MessagePayload::Headers { .. } => OutboundPriority::Headers,
        MessagePayload::Block(_)
        | MessagePayload::CompactBlock(_)
        | MessagePayload::GetBlockTxn(_)
        | MessagePayload::BlockTxn(_) => OutboundPriority::Block,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getdata_is_charged_for_what_can_be_served_not_for_its_length() {
        // FABLE-071: 25,000 block entries used to cost 200,000 work units,
        // the whole per-peer allowance, although only eight blocks are served.
        let limits = network_params(Network::Regnet).limits;
        let inventory = (0..25_000u32)
            .map(|index| {
                let mut hash = [0u8; 48];
                hash[..4].copy_from_slice(&index.to_le_bytes());
                crate::protocol::InventoryVector {
                    kind: InventoryKind::Block,
                    hash: hash.into(),
                }
            })
            .collect::<Vec<_>>();
        let message = message(MessagePayload::GetData { inventory });
        let mut budget = PeerResourceBudget::new(limits);
        let charge = budget
            .check(limits, &message, 1_000_000)
            .expect("one oversized request stays within the per-peer allowance");
        assert_eq!(
            charge.expensive_request_units,
            (limits.max_block_responses_per_getdata as u32) * 8
        );
        assert_eq!(charge.header_units, limits.max_requests_per_peer as u32);
    }
    use crate::config::network_params;
    use crate::protocol::{Hash48, InventoryVector};
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxInput, TxOutput};

    fn message(payload: MessagePayload) -> NetworkMessage {
        NetworkMessage::new(Network::Regnet, payload)
    }

    fn transaction() -> Transaction {
        Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    fn transaction_with_inputs(input_count: usize) -> Transaction {
        Transaction {
            version: 1,
            inputs: (0..input_count)
                .map(|index| TxInput {
                    previous_txid: [index as u8; 48],
                    output_index: index as u32,
                    unlocking_script: vec![1; 32],
                })
                .collect(),
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![2; 32],
            }],
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    #[test]
    fn peer_budget_rejects_only_the_exhausted_resource_class() {
        let mut limits = network_params(Network::Regnet).limits;
        limits.max_messages_per_window = 2;
        let start = Instant::now();
        let mut budget = PeerResourceBudget::new_at(limits, start);
        let ping = message(MessagePayload::Ping { nonce: 1 });

        assert!(budget.check_at(limits, &ping, 32, start).is_ok());
        assert!(budget.check_at(limits, &ping, 32, start).is_ok());
        assert_eq!(
            budget.check_at(limits, &ping, 32, start),
            Err(ResourceLimit::Messages)
        );
        assert!(budget
            .check_at(
                limits,
                &ping,
                32,
                start + Duration::from_millis(limits.resource_window_ms)
            )
            .is_ok());
    }

    #[test]
    fn transaction_inventory_is_charged_by_items() {
        let mut limits = network_params(Network::Regnet).limits;
        limits.max_transaction_units_per_window = 2;
        let mut budget = PeerResourceBudget::new(limits);
        let inventory = (0..3)
            .map(|index| InventoryVector {
                kind: InventoryKind::Transaction,
                hash: Hash48::from([index; 48]),
            })
            .collect();
        let inv = message(MessagePayload::Inv { inventory });

        assert_eq!(
            budget.check(limits, &inv, 128),
            Err(ResourceLimit::Transactions)
        );
        assert_eq!(budget.usage(), ResourceCharge::default());
    }

    #[test]
    fn response_budget_charges_actual_bytes_and_payload_work() {
        let mut byte_limits = network_params(Network::Regnet).limits;
        byte_limits.max_outbound_response_bytes_per_window = 100;
        byte_limits.max_response_work_units_per_window = u32::MAX;
        let ping = message(MessagePayload::Ping { nonce: 1 });
        let mut byte_budget = PeerResourceBudget::new(byte_limits);

        assert!(byte_budget.check_response(byte_limits, &ping, 60).is_ok());
        assert_eq!(
            byte_budget.check_response(byte_limits, &ping, 41),
            Err(ResourceLimit::ResponseBytes)
        );
        assert_eq!(byte_budget.usage().response_bytes, 60);

        let mut work_limits = network_params(Network::Regnet).limits;
        work_limits.max_outbound_response_bytes_per_window = usize::MAX;
        work_limits.max_response_work_units_per_window = 20;
        let tx = message(MessagePayload::Tx(transaction()));
        let mut work_budget = PeerResourceBudget::new(work_limits);

        assert!(work_budget.check_response(work_limits, &tx, 1).is_ok());
        assert_eq!(
            work_budget.check_response(work_limits, &tx, 1),
            Err(ResourceLimit::ResponseWork)
        );
        assert_eq!(work_budget.usage().response_work_units, 16);
    }

    #[test]
    fn aswb_peer_work_charges_hash_groups_and_unknown_shapes() {
        use atho_core::constants::*;
        use atho_core::transaction::{TxWitness, WitnessInputRef, WitnessSignerGroup};
        let mut tx = transaction_with_inputs(1);
        let mut witness = TxWitness {
            signature: vec![0; SLH_DSA_SHAKE_128S_SIGNATURE_BYTES],
            pubkey: vec![0; SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
            input_refs: vec![WitnessInputRef {
                input_index: 0,
                sig_ref_short: [0; 2],
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        };
        tx.witness = witness.canonical_bytes();
        assert_eq!(transaction_validation_work_units(&tx), 64);
        assert_eq!(response_work_units(&MessagePayload::Tx(tx.clone())), 64);
        witness.additional_signers.push(WitnessSignerGroup {
            signature: witness.signature.clone(),
            pubkey: vec![1; SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES],
            input_refs: vec![],
        });
        tx.witness = witness.canonical_bytes();
        assert_eq!(transaction_validation_work_units(&tx), 128);
        let mut limits = network_params(Network::Regnet).limits;
        limits.max_expensive_request_units_per_window = 127;
        let mut budget = PeerResourceBudget::new(limits);
        assert_eq!(
            budget.check(limits, &message(MessagePayload::Tx(tx.clone())), 10_000),
            Err(ResourceLimit::ExpensiveRequests)
        );
        assert_eq!(budget.usage(), ResourceCharge::default());
        witness.pubkey = vec![0; 33];
        tx.witness = witness.canonical_bytes();
        assert!(transaction_validation_work_units(&tx) >= 16);
        assert!(
            tx.witness_payload().is_none(),
            "unknown shape cannot reach crypto"
        );
    }

    #[test]
    fn large_input_transactions_are_charged_by_validation_work() {
        let transaction = transaction_with_inputs(1_024);
        let message = message(MessagePayload::Tx(transaction));
        let charge = ResourceCharge::for_message(&message, 114_292);

        assert_eq!(charge.transaction_units, 1);
        assert_eq!(charge.expensive_request_units, 1_025);
        assert_eq!(response_work_units(&message.payload), 1_025);

        let mut limits = network_params(Network::Regnet).limits;
        limits.max_expensive_request_units_per_window = 1_024;
        let mut budget = PeerResourceBudget::new(limits);
        assert_eq!(
            budget.check(limits, &message, 114_292),
            Err(ResourceLimit::ExpensiveRequests)
        );
    }

    #[test]
    fn outbound_queue_prioritizes_control_and_block_messages() {
        let limits = network_params(Network::Regnet).limits;
        let mut queue = PrioritizedOutboundQueue::new(limits);
        queue
            .enqueue(message(MessagePayload::Tx(transaction())))
            .expect("queue tx");
        queue
            .enqueue(message(MessagePayload::GetHeaders(
                crate::protocol::GetHeadersMessage {
                    locator_hashes: vec![Hash48::ZERO],
                    stop_hash: Hash48::ZERO,
                },
            )))
            .expect("queue headers");
        queue
            .enqueue(message(MessagePayload::Ping { nonce: 9 }))
            .expect("queue ping");

        assert!(matches!(
            queue.pop().expect("control first").0.payload,
            MessagePayload::Ping { .. }
        ));
        assert!(matches!(
            queue.pop().expect("block second").0.payload,
            MessagePayload::GetHeaders(_)
        ));
        assert!(matches!(
            queue.pop().expect("tx last").0.payload,
            MessagePayload::Tx(_)
        ));
    }

    #[test]
    fn high_priority_messages_evict_low_priority_messages_at_capacity() {
        let mut limits = network_params(Network::Regnet).limits;
        limits.max_outbound_queue_messages = 1;
        let mut queue = PrioritizedOutboundQueue::new(limits);
        assert_eq!(
            queue
                .enqueue(message(MessagePayload::Tx(transaction())))
                .expect("queue tx"),
            QueueAdmission::Queued { evicted: 0 }
        );
        assert_eq!(
            queue
                .enqueue(message(MessagePayload::Ping { nonce: 1 }))
                .expect("queue ping"),
            QueueAdmission::Queued { evicted: 1 }
        );
        assert!(matches!(
            queue.pop().expect("ping retained").0.payload,
            MessagePayload::Ping { .. }
        ));
    }

    #[test]
    fn outbound_queue_reuses_the_frame_encoded_during_admission() {
        let limits = network_params(Network::Regnet).limits;
        let mut queue = PrioritizedOutboundQueue::new(limits);
        let ping = message(MessagePayload::Ping { nonce: 42 });
        let expected = WireCodec::encode(&ping).expect("reference frame");
        queue.enqueue(ping.clone()).expect("queue ping");

        let (message, frame) = queue.pop().expect("queued frame");
        assert_eq!(message, ping);
        assert_eq!(frame.as_ref(), expected.as_slice());
    }
}

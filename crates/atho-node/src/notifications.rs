// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Bounded operator events and best-effort desktop notifications.
//!
//! Major events are persisted in a 100-entry journal for the desktop client
//! and dispatched through one bounded worker per process and network. Each
//! event reloads the current operator preference before delivery so detached
//! nodes, miners, and clients use the same settings without a restart. Event
//! producers never wait for desktop delivery.

use crate::config::{NodeConfig, NotificationConfig};
use crate::dev;
use atho_core::network::Network;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_OPERATOR_EVENTS: usize = 100;
pub const OPERATOR_EVENT_REFRESH_INTERVAL: Duration = Duration::from_secs(7);
const OPERATOR_EVENTS_FILE: &str = "operator-events.json";
const OPERATOR_EVENTS_LOCK_FILE: &str = "operator-events.lock";
const NOTIFICATION_STATUS_FILE: &str = "desktop-notification-status.json";
const NOTIFICATION_QUEUE_CAPACITY: usize = 32;
const INCOMING_TRANSACTION_EVENT_INTERVAL: Duration = Duration::from_secs(7);
const EVENT_LOCK_RETRY_ATTEMPTS: usize = 100;
const EVENT_LOCK_RETRY_DELAY: Duration = Duration::from_millis(5);
const STALE_EVENT_LOCK_AGE: Duration = Duration::from_secs(30);
const MAX_NOTIFICATION_TITLE_CHARS: usize = 80;
const MAX_NOTIFICATION_TEXT_CHARS: usize = 240;
const MAX_DETAIL_COMMAND_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorEventKind {
    Test,
    NodeStarted,
    NodeStopped,
    SyncComplete,
    SyncLost,
    PeersConnected,
    PeersLost,
    MiningStarted,
    BlockMined,
    BlockReceived,
    ChainReorg,
    IncomingTransaction,
    SentTransaction,
}

impl OperatorEventKind {
    pub fn category(self) -> OperatorEventCategory {
        match self {
            Self::Test | Self::NodeStarted | Self::NodeStopped => OperatorEventCategory::Node,
            Self::SyncComplete | Self::SyncLost => OperatorEventCategory::Sync,
            Self::PeersConnected | Self::PeersLost => OperatorEventCategory::Peers,
            Self::MiningStarted => OperatorEventCategory::Mining,
            Self::BlockMined | Self::BlockReceived | Self::ChainReorg => {
                OperatorEventCategory::Blocks
            }
            Self::IncomingTransaction | Self::SentTransaction => {
                OperatorEventCategory::Transactions
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Test => "Test",
            Self::NodeStarted => "Node started",
            Self::NodeStopped => "Node stopped",
            Self::SyncComplete => "Sync complete",
            Self::SyncLost => "Sync lost",
            Self::PeersConnected => "Peers connected",
            Self::PeersLost => "Peers lost",
            Self::MiningStarted => "Mining started",
            Self::BlockMined => "Block mined",
            Self::BlockReceived => "Block received",
            Self::ChainReorg => "Chain reorganization",
            Self::IncomingTransaction => "Transaction received",
            Self::SentTransaction => "Transaction sent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorEventCategory {
    Node,
    Sync,
    Peers,
    Mining,
    Blocks,
    Transactions,
}

impl OperatorEventCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::Node => "Node",
            Self::Sync => "Sync",
            Self::Peers => "Peers",
            Self::Mining => "Mining",
            Self::Blocks => "Blocks",
            Self::Transactions => "Transactions",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorEvent {
    pub id: String,
    pub timestamp: String,
    pub timestamp_unix_ms: u64,
    pub network: String,
    pub kind: OperatorEventKind,
    pub title: String,
    pub body: String,
    pub detail_command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotificationStatus {
    pub timestamp: String,
    pub timestamp_unix_ms: u64,
    pub network: String,
    pub event_kind: OperatorEventKind,
    pub success: bool,
    pub message: String,
}

impl OperatorEvent {
    fn new(
        network: Network,
        kind: OperatorEventKind,
        title: impl AsRef<str>,
        body: impl AsRef<str>,
        detail_command: Option<String>,
    ) -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let timestamp_unix_ms = now_unix_millis();
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self {
            id: format!("{}-{timestamp_unix_ms}-{sequence}", network.cli_arg()),
            timestamp: dev::activity_timestamp(),
            timestamp_unix_ms,
            network: network.id().to_string(),
            kind,
            title: sanitize_notification_text(title.as_ref(), MAX_NOTIFICATION_TITLE_CHARS),
            body: sanitize_notification_text(body.as_ref(), MAX_NOTIFICATION_TEXT_CHARS),
            detail_command: detail_command
                .map(|command| sanitize_notification_text(&command, MAX_DETAIL_COMMAND_CHARS)),
        }
    }
}

enum NotificationWorkerMessage {
    Deliver(OperatorEvent),
    Flush(mpsc::Sender<()>),
}

/// Lightweight handle used for lifecycle and transition notifications.
#[derive(Clone)]
pub struct DesktopNotifier {
    network: Network,
}

impl DesktopNotifier {
    pub fn new(network: Network, _config: NotificationConfig) -> Self {
        Self { network }
    }

    pub fn node_started(&self, height: u64) {
        let _ = publish_operator_event(
            self.network,
            OperatorEventKind::NodeStarted,
            "Atho node started",
            format!(
                "{} node is running at height {height}",
                self.network.cli_arg()
            ),
            Some(String::from("getblockchaininfo")),
        );
    }

    pub fn test_notification(&self) {
        let _ = publish_operator_event_inner(
            self.network,
            OperatorEventKind::Test,
            "Atho notifications",
            format!(
                "{} desktop notifications are working",
                self.network.cli_arg()
            ),
            Some(String::from("getblockchaininfo")),
            true,
        );
    }

    pub fn node_stopped(&self, height: u64) {
        let _ = publish_operator_event(
            self.network,
            OperatorEventKind::NodeStopped,
            "Atho node stopped",
            format!(
                "{} node stopped cleanly at height {height}",
                self.network.cli_arg()
            ),
            Some(String::from("getblockchaininfo")),
        );
    }

    pub fn flush(&self, timeout: Duration) {
        let Some(sender) = existing_notification_sender(self.network) else {
            return;
        };
        let (done_tx, done_rx) = mpsc::channel();
        if sender
            .try_send(NotificationWorkerMessage::Flush(done_tx))
            .is_ok()
        {
            let _ = done_rx.recv_timeout(timeout);
        }
    }
}

fn spawn_notification_worker(network: Network) -> Option<SyncSender<NotificationWorkerMessage>> {
    let (sender, receiver) = mpsc::sync_channel(NOTIFICATION_QUEUE_CAPACITY);
    let thread_name = format!("atho-notify-{}", network.domain_tag());
    thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            while let Ok(message) = receiver.recv() {
                match message {
                    NotificationWorkerMessage::Deliver(event) => {
                        match deliver_system_notification(network, &event.title, &event.body) {
                            Ok(backend) => {
                                let _ = record_delivery_status(
                                    network,
                                    &event,
                                    true,
                                    format!("Delivered through {backend}"),
                                );
                                let _ = dev::append_log(
                                    "notify",
                                    &format!(
                                        "delivered category={} event={} network={}",
                                        event.kind.category().label(),
                                        event.kind.label(),
                                        network.id()
                                    ),
                                );
                            }
                            Err(err) => {
                                let _ = record_delivery_status(
                                    network,
                                    &event,
                                    false,
                                    err.to_string(),
                                );
                                let _ = dev::append_log(
                                    "notify",
                                    &format!(
                                        "delivery failed category={} event={} network={} error={err}",
                                        event.kind.category().label(),
                                        event.kind.label(),
                                        network.id()
                                    ),
                                );
                            }
                        }
                    }
                    NotificationWorkerMessage::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        })
        .map(|_| sender)
        .map_err(|err| {
            let _ = dev::append_log(
                "notify",
                &format!("worker unavailable network={} error={err}", network.id()),
            );
        })
        .ok()
}

fn notification_senders() -> &'static Mutex<BTreeMap<String, SyncSender<NotificationWorkerMessage>>>
{
    static SENDERS: OnceLock<Mutex<BTreeMap<String, SyncSender<NotificationWorkerMessage>>>> =
        OnceLock::new();
    SENDERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn notification_sender(network: Network) -> Option<SyncSender<NotificationWorkerMessage>> {
    let key = network.id().to_string();
    let mut senders = notification_senders()
        .lock()
        .expect("desktop notification sender registry poisoned");
    if let Some(sender) = senders.get(&key) {
        return Some(sender.clone());
    }
    let sender = spawn_notification_worker(network)?;
    senders.insert(key, sender.clone());
    Some(sender)
}

fn existing_notification_sender(network: Network) -> Option<SyncSender<NotificationWorkerMessage>> {
    notification_senders()
        .lock()
        .expect("desktop notification sender registry poisoned")
        .get(network.id())
        .cloned()
}

fn notification_config_allows(config: &NotificationConfig, kind: OperatorEventKind) -> bool {
    if !config.enabled {
        return false;
    }
    if kind == OperatorEventKind::Test {
        return true;
    }
    match kind.category() {
        OperatorEventCategory::Node => config.node_events,
        OperatorEventCategory::Sync => config.sync_events,
        OperatorEventCategory::Peers => config.peer_events,
        OperatorEventCategory::Mining => config.mining_events,
        OperatorEventCategory::Blocks => config.block_events,
        OperatorEventCategory::Transactions => config.transaction_events,
    }
}

pub fn publish_operator_event(
    network: Network,
    kind: OperatorEventKind,
    title: impl AsRef<str>,
    body: impl AsRef<str>,
    detail_command: Option<String>,
) -> io::Result<Option<OperatorEvent>> {
    publish_operator_event_inner(network, kind, title, body, detail_command, false)
}

fn publish_operator_event_inner(
    network: Network,
    kind: OperatorEventKind,
    title: impl AsRef<str>,
    body: impl AsRef<str>,
    detail_command: Option<String>,
    force_delivery: bool,
) -> io::Result<Option<OperatorEvent>> {
    if event_is_rate_limited(network, kind) {
        return Ok(None);
    }

    let event = OperatorEvent::new(network, kind, title, body, detail_command);
    append_operator_event(&event)?;
    dispatch_operator_event(network, &event, force_delivery);
    Ok(Some(event))
}

fn incoming_transaction_event_times(
) -> &'static Mutex<BTreeMap<(String, OperatorEventKind), Instant>> {
    static LAST_EVENTS: OnceLock<Mutex<BTreeMap<(String, OperatorEventKind), Instant>>> =
        OnceLock::new();
    LAST_EVENTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// A test that swaps data sandboxes must not inherit another test's timer.
/// This hook is absent from production binaries; the seven-second policy stays.
#[cfg(test)]
pub(crate) fn reset_incoming_transaction_rate_limit(network: Network) {
    let _ = incoming_transaction_event_times()
        .lock()
        .expect("operator event rate limiter poisoned")
        .remove(&(
            network.id().to_string(),
            OperatorEventKind::IncomingTransaction,
        ));
}

fn event_is_rate_limited(network: Network, kind: OperatorEventKind) -> bool {
    if kind != OperatorEventKind::IncomingTransaction {
        return false;
    }
    let mut last_events = incoming_transaction_event_times()
        .lock()
        .expect("operator event rate limiter poisoned");
    let key = (network.id().to_string(), kind);
    let now = Instant::now();
    if last_events.get(&key).is_some_and(|last| {
        now.saturating_duration_since(*last) < INCOMING_TRANSACTION_EVENT_INTERVAL
    }) {
        return true;
    }
    last_events.insert(key, now);
    false
}

fn dispatch_operator_event(network: Network, event: &OperatorEvent, force_delivery: bool) {
    let config = NodeConfig::from_env(network).notifications;
    if !force_delivery && !notification_config_allows(&config, event.kind) {
        return;
    }
    let Some(sender) = notification_sender(network) else {
        let _ = record_delivery_status(
            network,
            event,
            false,
            "Desktop notification worker could not be started",
        );
        return;
    };
    match sender.try_send(NotificationWorkerMessage::Deliver(event.clone())) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            let message = "Desktop notification queue is full";
            let _ = record_delivery_status(network, event, false, message);
            let _ = dev::append_log(
                "notify",
                &format!(
                    "dropped full_queue event={} network={}",
                    event.kind.label(),
                    event.network
                ),
            );
        }
        Err(TrySendError::Disconnected(_)) => {
            notification_senders()
                .lock()
                .expect("desktop notification sender registry poisoned")
                .remove(network.id());
            let _ = record_delivery_status(
                network,
                event,
                false,
                "Desktop notification worker stopped unexpectedly",
            );
        }
    }
}

pub fn notify_mining_started(
    network: Network,
    height: u64,
    cores: usize,
    backend: &str,
) -> io::Result<Option<OperatorEvent>> {
    publish_operator_event(
        network,
        OperatorEventKind::MiningStarted,
        "Mining started",
        format!(
            "Mining {} block {height} with {cores} thread(s) using {backend}",
            network.cli_arg()
        ),
        Some(String::from("getmininginfo")),
    )
}

pub fn notify_block_mined(
    network: Network,
    height: u64,
    block_hash: [u8; 48],
    reward_atoms: u64,
) -> io::Result<Option<OperatorEvent>> {
    let hash = hex::encode(block_hash);
    publish_operator_event(
        network,
        OperatorEventKind::BlockMined,
        "Block mined",
        format!(
            "Mined {} block {height}; reward {reward_atoms} atoms; hash {}",
            network.cli_arg(),
            short_id(&hash)
        ),
        Some(format!("getblock {hash}")),
    )
}

pub fn notify_block_received(
    network: Network,
    height: u64,
    block_hash: [u8; 48],
    transaction_count: usize,
) -> io::Result<Option<OperatorEvent>> {
    let hash = hex::encode(block_hash);
    publish_operator_event(
        network,
        OperatorEventKind::BlockReceived,
        "New block received",
        format!(
            "{} block {height} accepted with {transaction_count} transaction(s); hash {}",
            network.cli_arg(),
            short_id(&hash)
        ),
        Some(format!("getblock {hash}")),
    )
}

pub fn notify_incoming_transaction(
    network: Network,
    txid: [u8; 48],
) -> io::Result<Option<OperatorEvent>> {
    let txid = hex::encode(txid);
    publish_operator_event(
        network,
        OperatorEventKind::IncomingTransaction,
        "Network transaction received",
        format!(
            "{} accepted transaction {} into the mempool",
            network.cli_arg(),
            short_id(&txid)
        ),
        Some(format!("getrawtransaction {txid}")),
    )
}

pub fn notify_sent_transaction(
    network: Network,
    txid: [u8; 48],
    fee_atoms: u64,
) -> io::Result<Option<OperatorEvent>> {
    let txid = hex::encode(txid);
    publish_operator_event(
        network,
        OperatorEventKind::SentTransaction,
        "Transaction sent",
        format!(
            "{} submitted transaction {}; fee {fee_atoms} atoms",
            network.cli_arg(),
            short_id(&txid)
        ),
        Some(format!("getrawtransaction {txid}")),
    )
}

pub fn operator_events_path() -> PathBuf {
    dev::logs_dir().join(OPERATOR_EVENTS_FILE)
}

pub fn notification_status_path() -> PathBuf {
    dev::logs_dir().join(NOTIFICATION_STATUS_FILE)
}

pub fn recent_operator_events(network: Network, limit: usize) -> io::Result<Vec<OperatorEvent>> {
    let path = operator_events_path();
    if !path.exists() || limit == 0 {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path)?;
    let events: Vec<OperatorEvent> = serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid operator event journal: {err}"),
        )
    })?;
    let limit = limit.min(MAX_OPERATOR_EVENTS);
    let mut matching = events
        .into_iter()
        .rev()
        .filter(|event| event.network == network.id())
        .take(limit)
        .collect::<Vec<_>>();
    matching.reverse();
    Ok(matching)
}

pub fn clear_operator_events(network: Network) -> io::Result<()> {
    dev::ensure_layout()?;
    let _lock = OperatorEventFileLock::acquire(&event_lock_path())?;
    let path = operator_events_path();
    let mut events = read_all_operator_events(&path)?;
    events.retain(|event| event.network != network.id());
    write_json_atomically(&path, &events)
}

pub fn latest_desktop_notification_status(
    network: Network,
) -> io::Result<Option<DesktopNotificationStatus>> {
    let path = notification_status_path();
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let statuses: BTreeMap<String, DesktopNotificationStatus> = serde_json::from_slice(&bytes)
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid desktop notification status: {err}"),
            )
        })?;
    Ok(statuses.get(network.id()).cloned())
}

fn append_operator_event(event: &OperatorEvent) -> io::Result<()> {
    dev::ensure_layout()?;
    let _lock = OperatorEventFileLock::acquire(&event_lock_path())?;
    let path = operator_events_path();
    let mut events = read_all_operator_events(&path)?;
    events.push(event.clone());
    if events.len() > MAX_OPERATOR_EVENTS {
        let remove = events.len() - MAX_OPERATOR_EVENTS;
        events.drain(..remove);
    }
    write_json_atomically(&path, &events)
}

fn read_all_operator_events(path: &Path) -> io::Result<Vec<OperatorEvent>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid operator event journal: {err}"),
        )
    })
}

fn record_delivery_status(
    network: Network,
    event: &OperatorEvent,
    success: bool,
    message: impl AsRef<str>,
) -> io::Result<()> {
    dev::ensure_layout()?;
    let _lock = OperatorEventFileLock::acquire(&event_lock_path())?;
    let path = notification_status_path();
    let mut statuses = if path.exists() {
        let bytes = fs::read(&path)?;
        if bytes.is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_slice(&bytes).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid desktop notification status: {err}"),
                )
            })?
        }
    } else {
        BTreeMap::new()
    };
    statuses.insert(
        network.id().to_string(),
        DesktopNotificationStatus {
            timestamp: dev::activity_timestamp(),
            timestamp_unix_ms: now_unix_millis(),
            network: network.id().to_string(),
            event_kind: event.kind,
            success,
            message: sanitize_notification_text(message.as_ref(), MAX_NOTIFICATION_TEXT_CHARS),
        },
    );
    write_json_atomically(&path, &statuses)
}

fn write_json_atomically<T: Serialize + ?Sized>(path: &Path, value: &T) -> io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
    }
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(first_error) if path.exists() => {
            fs::remove_file(path)?;
            fs::rename(&temporary, path).map_err(|_| first_error)
        }
        Err(err) => Err(err),
    }
}

fn event_lock_path() -> PathBuf {
    dev::logs_dir().join(OPERATOR_EVENTS_LOCK_FILE)
}

struct OperatorEventFileLock {
    path: PathBuf,
}

impl OperatorEventFileLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        for _ in 0..EVENT_LOCK_RETRY_ATTEMPTS {
            match OpenOptions::new().create_new(true).write(true).open(path) {
                Ok(mut file) => {
                    let lock = Self {
                        path: path.to_path_buf(),
                    };
                    writeln!(
                        file,
                        "pid={} unix_ms={}",
                        std::process::id(),
                        now_unix_millis()
                    )?;
                    return Ok(lock);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    if lock_file_is_stale(path) {
                        let _ = fs::remove_file(path);
                        continue;
                    }
                    thread::sleep(EVENT_LOCK_RETRY_DELAY);
                }
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "operator event journal is busy",
        ))
    }
}

impl Drop for OperatorEventFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn lock_file_is_stale(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age >= STALE_EVENT_LOCK_AGE)
}

/// Minimal status used to derive meaningful notification transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeNotificationSnapshot {
    pub height: u64,
    pub synced: bool,
    pub peer_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeNotificationTransition {
    SyncComplete { height: u64 },
    SyncLost { height: u64 },
    PeersConnected { count: usize },
    PeersLost,
}

/// Stateful transition detector that suppresses initial-state and progress noise.
#[derive(Debug, Default)]
pub struct NodeNotificationTracker {
    previous: Option<NodeNotificationSnapshot>,
}

impl NodeNotificationTracker {
    pub fn observe(&mut self, current: NodeNotificationSnapshot, notifier: &DesktopNotifier) {
        for transition in self.transitions(current) {
            let network = notifier.network;
            match transition {
                NodeNotificationTransition::SyncComplete { height } => {
                    let _ = publish_operator_event(
                        network,
                        OperatorEventKind::SyncComplete,
                        "Synchronization complete",
                        format!("{} reached height {height}", network.cli_arg()),
                        Some(String::from("getblockchaininfo")),
                    );
                }
                NodeNotificationTransition::SyncLost { height } => {
                    let _ = publish_operator_event(
                        network,
                        OperatorEventKind::SyncLost,
                        "Network synchronization lost",
                        format!(
                            "{} is no longer synchronized at height {height}",
                            network.cli_arg()
                        ),
                        Some(String::from("getblockchaininfo")),
                    );
                }
                NodeNotificationTransition::PeersConnected { count } => {
                    let _ = publish_operator_event(
                        network,
                        OperatorEventKind::PeersConnected,
                        "Peer connection established",
                        format!("{} has {count} connected peer(s)", network.cli_arg()),
                        Some(String::from("getpeerinfo")),
                    );
                }
                NodeNotificationTransition::PeersLost => {
                    let _ = publish_operator_event(
                        network,
                        OperatorEventKind::PeersLost,
                        "Disconnected from network",
                        format!("{} has no connected peers", network.cli_arg()),
                        Some(String::from("getpeerinfo")),
                    );
                }
            }
        }
    }

    fn transitions(
        &mut self,
        current: NodeNotificationSnapshot,
    ) -> Vec<NodeNotificationTransition> {
        let previous = self.previous.replace(current);
        let mut transitions = Vec::with_capacity(2);
        let Some(previous) = previous else {
            if current.synced {
                transitions.push(NodeNotificationTransition::SyncComplete {
                    height: current.height,
                });
            }
            if current.peer_count > 0 {
                transitions.push(NodeNotificationTransition::PeersConnected {
                    count: current.peer_count,
                });
            }
            return transitions;
        };
        let peers_lost = previous.peer_count > 0 && current.peer_count == 0;
        if !previous.synced && current.synced {
            transitions.push(NodeNotificationTransition::SyncComplete {
                height: current.height,
            });
        } else if previous.synced && !current.synced && !peers_lost {
            transitions.push(NodeNotificationTransition::SyncLost {
                height: current.height,
            });
        }
        if previous.peer_count == 0 && current.peer_count > 0 {
            transitions.push(NodeNotificationTransition::PeersConnected {
                count: current.peer_count,
            });
        } else if peers_lost {
            transitions.push(NodeNotificationTransition::PeersLost);
        }
        transitions
    }
}

fn sanitize_notification_text(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect()
}

fn short_id(value: &str) -> &str {
    value.get(..16).unwrap_or(value)
}

fn now_unix_millis() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn deliver_system_notification(
    network: Network,
    title: &str,
    body: &str,
) -> io::Result<&'static str> {
    let title = format!("Atho Core - {} - {title}", network.cli_arg());

    #[cfg(target_os = "linux")]
    {
        let mut command = Command::new("notify-send");
        apply_linux_desktop_session_environment(&mut command);
        let status = command
            .arg("--app-name=Atho Core")
            .arg("--urgency=normal")
            .arg("--expire-time=8000")
            .arg(&title)
            .arg(body)
            .status()?;
        status
            .success()
            .then_some("notify-send")
            .ok_or_else(|| io::Error::other(format!("notify-send exited with {status}")))
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
            ])
            .arg(&title)
            .arg(body)
            .status()?;
        status
            .success()
            .then_some("macOS Notification Center")
            .ok_or_else(|| io::Error::other(format!("osascript exited with {status}")))
    }

    #[cfg(target_os = "windows")]
    {
        const SCRIPT: &str = concat!(
            "Add-Type -AssemblyName System.Windows.Forms;",
            "$n=New-Object System.Windows.Forms.NotifyIcon;",
            "$n.Icon=[System.Drawing.SystemIcons]::Information;",
            "$n.Visible=$true;",
            "$n.BalloonTipTitle=$env:ATHO_NOTIFICATION_TITLE;",
            "$n.BalloonTipText=$env:ATHO_NOTIFICATION_BODY;",
            "$n.ShowBalloonTip(8000);",
            "Start-Sleep -Seconds 9;",
            "$n.Dispose();"
        );
        Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                SCRIPT,
            ])
            .env("ATHO_NOTIFICATION_TITLE", &title)
            .env("ATHO_NOTIFICATION_BODY", body)
            .spawn()
            .map(|_| "Windows notification center")
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (network, title, body);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "desktop notifications are unsupported on this platform",
        ))
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_desktop_session_environment(command: &mut Command) {
    let Some(uid) = linux_effective_user_id() else {
        return;
    };
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() && runtime_dir.is_dir() {
        command.env("XDG_RUNTIME_DIR", &runtime_dir);
    }
    let session_bus = runtime_dir.join("bus");
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() && session_bus.exists() {
        command.env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", session_bus.display()),
        );
    }
}

#[cfg(target_os = "linux")]
fn linux_effective_user_id() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    parse_linux_effective_user_id(&status)
}

#[cfg(target_os = "linux")]
fn parse_linux_effective_user_id(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::acquire_global_test_lock;
    use std::ffi::OsString;

    struct DataDirGuard {
        previous: Option<OsString>,
    }

    impl DataDirGuard {
        fn set(path: &Path) -> Self {
            let previous = std::env::var_os(atho_storage::path::ATHO_DATA_DIR_ENV);
            std::env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, path);
            Self { previous }
        }
    }

    impl Drop for DataDirGuard {
        fn drop(&mut self) {
            if let Some(previous) = self.previous.take() {
                std::env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, previous);
            } else {
                std::env::remove_var(atho_storage::path::ATHO_DATA_DIR_ENV);
            }
        }
    }

    fn snapshot(height: u64, synced: bool, peer_count: usize) -> NodeNotificationSnapshot {
        NodeNotificationSnapshot {
            height,
            synced,
            peer_count,
        }
    }

    #[test]
    fn tracker_reports_meaningful_initial_and_later_transitions() {
        let mut tracker = NodeNotificationTracker::default();
        assert!(tracker.transitions(snapshot(10, false, 0)).is_empty());
        assert_eq!(
            tracker.transitions(snapshot(20, true, 1)),
            vec![
                NodeNotificationTransition::SyncComplete { height: 20 },
                NodeNotificationTransition::PeersConnected { count: 1 },
            ]
        );
        assert!(tracker.transitions(snapshot(21, true, 1)).is_empty());
    }

    #[test]
    fn tracker_reports_peer_loss_and_recovery() {
        let mut tracker = NodeNotificationTracker::default();
        assert_eq!(
            tracker.transitions(snapshot(20, true, 2)),
            vec![
                NodeNotificationTransition::SyncComplete { height: 20 },
                NodeNotificationTransition::PeersConnected { count: 2 },
            ]
        );
        assert_eq!(
            tracker.transitions(snapshot(20, true, 0)),
            vec![NodeNotificationTransition::PeersLost]
        );
        assert_eq!(
            tracker.transitions(snapshot(20, true, 3)),
            vec![NodeNotificationTransition::PeersConnected { count: 3 }]
        );
    }

    #[test]
    fn tracker_reports_sync_loss_without_duplicate_disconnect() {
        let mut tracker = NodeNotificationTracker::default();
        tracker.transitions(snapshot(20, true, 2));
        assert_eq!(
            tracker.transitions(snapshot(21, false, 2)),
            vec![NodeNotificationTransition::SyncLost { height: 21 }]
        );
        assert_eq!(
            tracker.transitions(snapshot(21, true, 2)),
            vec![NodeNotificationTransition::SyncComplete { height: 21 }]
        );
        assert_eq!(
            tracker.transitions(snapshot(21, false, 0)),
            vec![NodeNotificationTransition::PeersLost]
        );
    }

    #[test]
    fn notification_text_removes_controls_and_is_bounded() {
        let raw = format!(
            "hello\nworld{}",
            "x".repeat(MAX_NOTIFICATION_TEXT_CHARS * 2)
        );
        let sanitized = sanitize_notification_text(&raw, MAX_NOTIFICATION_TEXT_CHARS);
        assert!(!sanitized.contains('\n'));
        assert_eq!(sanitized.chars().count(), MAX_NOTIFICATION_TEXT_CHARS);
    }

    #[test]
    fn isolated_test_reset_preserves_real_incoming_transaction_throttling() {
        let _lock = acquire_global_test_lock();
        reset_incoming_transaction_rate_limit(Network::Regnet);
        assert!(!event_is_rate_limited(
            Network::Regnet,
            OperatorEventKind::IncomingTransaction
        ));
        assert!(event_is_rate_limited(
            Network::Regnet,
            OperatorEventKind::IncomingTransaction
        ));
        reset_incoming_transaction_rate_limit(Network::Regnet);
        assert!(!event_is_rate_limited(
            Network::Regnet,
            OperatorEventKind::IncomingTransaction
        ));
        assert!(event_is_rate_limited(
            Network::Regnet,
            OperatorEventKind::IncomingTransaction
        ));
        reset_incoming_transaction_rate_limit(Network::Regnet);
    }

    #[test]
    fn operator_event_journal_keeps_only_100_recent_records() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-operator-events-{}-{}",
            std::process::id(),
            now_unix_millis()
        ));
        fs::create_dir_all(&root).expect("event root");
        let _data_dir = DataDirGuard::set(&root);

        for index in 0..300 {
            let event = OperatorEvent::new(
                Network::Regnet,
                OperatorEventKind::BlockReceived,
                format!("event {index}"),
                "body",
                Some(format!("getblock {index}")),
            );
            append_operator_event(&event).expect("append event");
        }

        let events =
            recent_operator_events(Network::Regnet, MAX_OPERATOR_EVENTS).expect("read events");
        assert_eq!(events.len(), MAX_OPERATOR_EVENTS);
        assert_eq!(
            events.first().map(|event| event.title.as_str()),
            Some("event 200")
        );
        assert_eq!(
            events.last().map(|event| event.title.as_str()),
            Some("event 299")
        );
        assert!(!event_lock_path().exists());
        fs::remove_dir_all(root).expect("remove event root");
    }

    #[test]
    fn clear_operator_events_removes_only_the_selected_network() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-clear-operator-events-{}-{}",
            std::process::id(),
            now_unix_millis()
        ));
        fs::create_dir_all(&root).expect("event root");
        let _data_dir = DataDirGuard::set(&root);

        append_operator_event(&OperatorEvent::new(
            Network::Regnet,
            OperatorEventKind::NodeStarted,
            "regnet",
            "body",
            None,
        ))
        .expect("append regnet event");
        append_operator_event(&OperatorEvent::new(
            Network::Testnet,
            OperatorEventKind::NodeStarted,
            "testnet",
            "body",
            None,
        ))
        .expect("append testnet event");

        clear_operator_events(Network::Regnet).expect("clear regnet events");
        assert!(recent_operator_events(Network::Regnet, 100)
            .expect("read regnet")
            .is_empty());
        assert_eq!(
            recent_operator_events(Network::Testnet, 100)
                .expect("read testnet")
                .len(),
            1
        );
        fs::remove_dir_all(root).expect("remove event root");
    }

    #[test]
    fn mined_blocks_use_the_block_delivery_category() {
        assert_eq!(
            OperatorEventKind::BlockMined.category(),
            OperatorEventCategory::Blocks
        );
        assert_eq!(
            OperatorEventKind::MiningStarted.category(),
            OperatorEventCategory::Mining
        );
    }

    #[test]
    fn delivery_status_is_persisted_per_network() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-notification-status-{}-{}",
            std::process::id(),
            now_unix_millis()
        ));
        fs::create_dir_all(&root).expect("status root");
        let _data_dir = DataDirGuard::set(&root);
        let event = OperatorEvent::new(
            Network::Regnet,
            OperatorEventKind::BlockMined,
            "Block mined",
            "body",
            None,
        );

        record_delivery_status(
            Network::Regnet,
            &event,
            true,
            "Delivered through test backend",
        )
        .expect("record delivery");
        let status = latest_desktop_notification_status(Network::Regnet)
            .expect("read delivery")
            .expect("status");
        assert!(status.success);
        assert_eq!(status.event_kind, OperatorEventKind::BlockMined);
        assert_eq!(status.message, "Delivered through test backend");
        assert!(latest_desktop_notification_status(Network::Testnet)
            .expect("read unrelated network")
            .is_none());
        fs::remove_dir_all(root).expect("remove status root");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_effective_linux_user_id() {
        assert_eq!(
            parse_linux_effective_user_id("Name:\tathod\nUid:\t1000\t1001\t1002\t1003\n"),
            Some(1001)
        );
        assert_eq!(parse_linux_effective_user_id("Name:\tathod\n"), None);
    }

    #[test]
    fn event_helpers_create_read_only_console_navigation() {
        let block = OperatorEvent::new(
            Network::Regnet,
            OperatorEventKind::BlockMined,
            "Block mined",
            "body",
            Some(format!("getblock {}", hex::encode([7u8; 48]))),
        );
        assert!(block
            .detail_command
            .as_deref()
            .is_some_and(|command| command.starts_with("getblock ")));

        let transaction = OperatorEvent::new(
            Network::Regnet,
            OperatorEventKind::SentTransaction,
            "Transaction sent",
            "body",
            Some(format!("getrawtransaction {}", hex::encode([9u8; 48]))),
        );
        assert!(transaction
            .detail_command
            .as_deref()
            .is_some_and(|command| command.starts_with("getrawtransaction ")));
    }
}

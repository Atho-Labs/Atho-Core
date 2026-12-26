// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Development-only helpers for sandbox data, logs, fixtures, and demos.
//!
//! These helpers intentionally centralize the ad hoc filesystem layout used by
//! Atho's local tooling so tests, binaries, and the Qt client all agree on
//! where to place temporary state and how to append diagnostic output.

#[cfg(any(test, feature = "devtools"))]
use crate::config::NodeConfig;
#[cfg(any(test, feature = "devtools"))]
use crate::mempool::MempoolEntry;
#[cfg(any(test, feature = "devtools"))]
use crate::miner::Miner;
#[cfg(any(test, feature = "devtools"))]
use crate::node::Node;
#[cfg(any(test, feature = "devtools"))]
use crate::validation::derive_sig_ref_short;
#[cfg(any(test, feature = "devtools"))]
use atho_core::address::public_key_digest;
use atho_core::block::Block;
#[cfg(any(test, feature = "devtools"))]
use atho_core::consensus::pow::{clamp_target, initial_target_for_network, DIFFICULTY_PROFILE};
#[cfg(any(test, feature = "devtools"))]
use atho_core::consensus::signatures::{transaction_signing_digest, AthoSignatureDomain};
#[cfg(any(test, feature = "devtools"))]
use atho_core::consensus::tx_policy::minimum_required_fee_atoms;
use atho_core::network::Network;
use atho_core::transaction::Transaction;
#[cfg(any(test, feature = "devtools"))]
use atho_core::transaction::{TxInput, TxOutput, TxWitness};
#[cfg(any(test, feature = "devtools"))]
use atho_crypto::falcon::{generate_from_seed, sign, FalconKeypair};
use atho_errors::AthoError;
#[cfg(any(test, feature = "devtools"))]
use atho_p2p::relay::RelayLoop;
use atho_storage::chainstate::Chainstate;
#[cfg(any(test, feature = "devtools"))]
use atho_storage::utxo::UtxoEntry;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::Duration;

const ACTIVITY_LOG: &str = "activity.log";
const ACTIVITY_TAIL_MAX_BYTES: u64 = 256 * 1024;
const ACTIVITY_TAIL_READ_CHUNK_BYTES: u64 = 64 * 1024;
const ACTIVITY_FOLLOW_POLL_INTERVAL: Duration = Duration::from_secs(7);
const MAX_LOG_FILE_BYTES: u64 = 256 * 1024;
const MAX_LOG_LINE_BYTES: usize = 1024;
const LOG_TRUNCATION_MARKER: &str = " [truncated]";
pub const MAX_RECENT_ACTIVITY_LINES: usize = 250;
pub const ATHO_TRACE_LOGS_ENV: &str = "ATHO_TRACE_LOGS";

/// Parsed entry from the shared development activity log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityLine {
    pub timestamp: String,
    pub component: String,
    pub line: String,
}

/// Coordinates log readers with destructive development-root mutations.
fn dev_lock() -> &'static RwLock<()> {
    static LOCK: OnceLock<RwLock<()>> = OnceLock::new();
    LOCK.get_or_init(|| RwLock::new(()))
}

type SharedLogFile = Arc<Mutex<File>>;

fn log_files() -> &'static Mutex<BTreeMap<PathBuf, SharedLogFile>> {
    static FILES: OnceLock<Mutex<BTreeMap<PathBuf, SharedLogFile>>> = OnceLock::new();
    FILES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Returns the top-level sandbox root used by Atho's development helpers.
pub fn dev_root() -> PathBuf {
    atho_storage::path::sandbox_root()
}

/// Returns the directory containing the shared activity and operator-event journals.
pub fn logs_dir() -> PathBuf {
    dev_root().join("logs")
}

/// Returns the shared, timestamped activity log path.
pub fn activity_log_path() -> PathBuf {
    logs_dir().join(ACTIVITY_LOG)
}

/// Returns the directory containing flat exported chain views.
pub fn chain_dir() -> PathBuf {
    dev_root().join("chain")
}

/// Returns the wallet sandbox directory used by local tooling.
pub fn wallet_dir() -> PathBuf {
    atho_storage::path::wallet_root()
}

/// Returns the database sandbox directory.
pub fn db_dir() -> PathBuf {
    dev_root().join("db")
}

/// Returns the audit-log directory.
pub fn audit_dir() -> PathBuf {
    dev_root().join("audit")
}

fn chain_blocks_file() -> PathBuf {
    chain_dir().join("blocks.tsv")
}

fn chain_transactions_file() -> PathBuf {
    chain_dir().join("transactions.tsv")
}

fn chain_inputs_file() -> PathBuf {
    chain_dir().join("transaction_inputs.tsv")
}

fn chain_outputs_file() -> PathBuf {
    chain_dir().join("transaction_outputs.tsv")
}

/// Ensures the expected sandbox layout exists before dev helpers write into it.
pub fn ensure_layout() -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()
}

fn ensure_layout_locked() -> std::io::Result<()> {
    ensure_layout_for(&dev_root())
}

fn ensure_layout_for(root: &Path) -> std::io::Result<()> {
    fs::create_dir_all(root.join("logs"))?;
    fs::create_dir_all(root.join("chain"))?;
    fs::create_dir_all(root.join("wallet"))?;
    fs::create_dir_all(root.join("db"))?;
    fs::create_dir_all(root.join("audit"))?;
    fs::create_dir_all(root.join("quarantine"))?;
    Ok(())
}

/// Appends one bounded record to the shared activity log.
pub fn append_log(component: &str, line: &str) -> std::io::Result<()> {
    let _guard = dev_lock().read().expect("dev lock poisoned");
    append_log_locked(component, line)
}

/// Appends verbose diagnostic detail only when explicitly enabled at process start.
pub fn append_trace_log(component: &str, line: &str) -> std::io::Result<()> {
    if !trace_logs_enabled() {
        return Ok(());
    }
    append_log(component, line)
}

pub fn trace_logs_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var(ATHO_TRACE_LOGS_ENV)
            .ok()
            .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on"))
    })
}

/// Appends a structured Atho error to the development log stream.
pub fn append_atho_error(component: &str, error: &AthoError) -> std::io::Result<()> {
    append_log(component, &error.log_line())
}

fn append_log_locked(component: &str, line: &str) -> std::io::Result<()> {
    ensure_layout_locked()?;
    let component = sanitize_log_component(component);
    let line = sanitize_log_line(line);
    let activity_path = logs_dir().join(ACTIVITY_LOG);
    append_line(
        &activity_path,
        &format!("{}|{component}|{line}", activity_timestamp()),
    )?;
    Ok(())
}

pub fn summarize_transaction(tx: &Transaction, fee_atoms: Option<u64>) -> String {
    let txid = hex::encode(tx.txid());
    let wtxid = hex::encode(tx.wtxid());
    let size_bytes = tx.full_size_bytes();
    let weight_bytes = tx.weight_bytes();
    let vsize_bytes = tx.vsize_bytes();
    let witness_bytes = tx.witness_bytes();
    let output_total_atoms = tx
        .checked_output_value_atoms()
        .map(|value| value.to_string())
        .unwrap_or_else(|| String::from("overflow"));
    let fee_text = fee_atoms
        .map(|fee| fee.to_string())
        .unwrap_or_else(|| String::from("n/a"));
    format!(
        "txid={txid} wtxid={wtxid} version={} inputs={} outputs={} lock_time={} size={} weight={} vsize={} witness_bytes={} output_total_atoms={} fee_atoms={}",
        tx.version,
        tx.inputs.len(),
        tx.outputs.len(),
        tx.lock_time,
        size_bytes,
        weight_bytes,
        vsize_bytes,
        witness_bytes,
        output_total_atoms,
        fee_text
    )
}

pub fn summarize_block(block: &Block) -> String {
    format!(
        "hash={} height={} prev={} merkle={} witness={} txs={} size={} weight={} vsize={} target={} fees_total={} fees_miner={}",
        hex::encode(block.header.block_hash()),
        block.header.height,
        hex::encode(block.header.previous_block_hash),
        hex::encode(block.header.merkle_root),
        hex::encode(block.header.witness_root),
        block.transactions.len(),
        block.size_bytes(),
        block.weight_bytes(),
        block.vsize_bytes(),
        hex::encode(block.header.difficulty_target_or_bits),
        block.fees_total_atoms,
        block.fees_miner_atoms
    )
}

fn append_line(path: &PathBuf, line: &str) -> std::io::Result<()> {
    let file = {
        let mut files = log_files().lock().expect("log file cache poisoned");
        match files.entry(path.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => Arc::clone(entry.get()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                Arc::clone(entry.insert(Arc::new(Mutex::new(
                    OpenOptions::new().create(true).append(true).open(path)?,
                ))))
            }
        }
    };
    let mut file = file.lock().expect("log file lock poisoned");
    let next_record_bytes = u64::try_from(line.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if file.metadata()?.len().saturating_add(next_record_bytes) > MAX_LOG_FILE_BYTES {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(
            file,
            "[log reset after reaching {} KiB]",
            MAX_LOG_FILE_BYTES / 1024
        )?;
    }
    writeln!(file, "{line}")?;
    Ok(())
}

fn sanitize_log_component(component: &str) -> String {
    let normalized: String = component
        .trim()
        .chars()
        .take(32)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if normalized.is_empty() {
        String::from("unknown")
    } else {
        normalized
    }
}

fn sanitize_log_line(line: &str) -> String {
    let payload_limit = MAX_LOG_LINE_BYTES.saturating_sub(LOG_TRUNCATION_MARKER.len());
    let mut sanitized = String::with_capacity(line.len().min(MAX_LOG_LINE_BYTES));
    let mut truncated = false;
    for character in line.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if sanitized.len().saturating_add(character.len_utf8()) > payload_limit {
            truncated = true;
            break;
        }
        sanitized.push(character);
    }
    if truncated {
        sanitized.push_str(LOG_TRUNCATION_MARKER);
    }
    sanitized
}

pub(crate) fn activity_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_utc_timestamp(now.as_secs(), now.subsec_millis())
}

fn format_utc_timestamp(unix_seconds: u64, millis: u32) -> String {
    let unix_seconds = i64::try_from(unix_seconds).unwrap_or(i64::MAX);
    let days = unix_seconds.div_euclid(86_400);
    let seconds_in_day = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_date_from_unix_days(days);
    let hour = seconds_in_day / 3_600;
    let minute = (seconds_in_day % 3_600) / 60;
    let second = seconds_in_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn civil_date_from_unix_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

pub fn record_block(height: u64, block: &Block) -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    append_log_locked(
        "chain",
        &format!("block accepted {}", summarize_block(block)),
    )?;
    for (index, tx) in block.transactions.iter().enumerate() {
        append_log_locked(
            "chain",
            &format!("block tx index={index} {}", summarize_transaction(tx, None)),
        )?;
    }
    append_block_row(&chain_blocks_file(), height, block)?;
    append_transaction_rows(height, block)?;
    Ok(())
}

pub fn wipe_chain_and_keys() -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    wipe_root_locked(&dev_root(), true, true)
}

pub fn wipe_root(root: &Path) -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    wipe_root_locked(root, false, false)
}

pub fn wipe_root_including_wallets(root: &Path) -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    wipe_root_locked(root, false, true)
}

/// Removes chain state for exactly one network beneath an operator data root.
///
/// Wallets, configuration, logs, audit records, and every other network are
/// deliberately preserved. Both the current direct layout and the historical
/// `db/<network>` layout are removed so a reset cannot silently reopen stale
/// chainstate.
pub fn wipe_network_root(root: &Path, network: Network) -> std::io::Result<()> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    log_files()
        .lock()
        .expect("log file cache poisoned")
        .retain(|path, _| !path.starts_with(root.join(atho_storage::path::data_dir(network))));
    let network_dir = atho_storage::path::data_dir(network);
    remove_tree(&root.join(network_dir))?;
    remove_tree(&root.join("db").join(network_dir))?;
    remove_tree(&root.join("db").join(network.id()))?;
    remove_tree(&root.join("quarantine").join(network_dir))?;
    fs::create_dir_all(root)
}

fn wipe_root_locked(
    root: &Path,
    recreate_layout: bool,
    include_wallets: bool,
) -> std::io::Result<()> {
    log_files()
        .lock()
        .expect("log file cache poisoned")
        .retain(|path, _| !path.starts_with(root));
    remove_tree(&root.join("chain"))?;
    remove_tree(&root.join("dev"))?;
    remove_tree(&root.join("db"))?;
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ] {
        remove_tree(&root.join(atho_storage::path::data_dir(network)))?;
    }
    remove_tree(&root.join("audit"))?;
    remove_tree(&root.join("logs"))?;
    remove_tree(&root.join("quarantine"))?;
    if include_wallets {
        let root_wallet_dir = root.join("wallet");
        remove_tree(&root_wallet_dir)?;
        let configured_wallet_dir = wallet_dir();
        if configured_wallet_dir != root_wallet_dir {
            remove_tree(&configured_wallet_dir)?;
        }
    }
    fs::create_dir_all(root)?;
    if recreate_layout {
        ensure_layout_for(root)?;
    }
    Ok(())
}

fn remove_tree(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_file() || path.is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }
    for _ in 0..8 {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(err)
                if err.kind() == std::io::ErrorKind::DirectoryNotEmpty
                    || err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
    fs::remove_dir_all(path)
}

pub fn export_chain(_chainstate: &Chainstate) -> std::io::Result<PathBuf> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    let path = audit_dir().join("chain.tsv");
    copy_or_init(
        &chain_blocks_file(),
        &path,
        "height\tblock_hash\tprevious_block_hash\tmerkle_root\twitness_root\ttimestamp\ttarget\tnonce\ttx_count\tsize_bytes\tweight_bytes\tvsize_bytes\tfees_total_atoms\tfees_miner_atoms",
    )?;
    Ok(path)
}

pub fn export_transactions(_chainstate: &Chainstate) -> std::io::Result<PathBuf> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    let path = audit_dir().join("transactions.tsv");
    copy_or_init(&chain_transactions_file(), &path, "height\tblock_hash\ttx_index\ttxid\twtxid\tversion\tlock_time\tinput_count\toutput_count\tsize_bytes\tweight_bytes\tvsize_bytes\twitness_bytes\toutput_value_atoms\tcanonical_bytes_hex")?;
    Ok(path)
}

pub fn export_transaction_details(_chainstate: &Chainstate) -> std::io::Result<(PathBuf, PathBuf)> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    let inputs_path = audit_dir().join("transaction_inputs.tsv");
    let outputs_path = audit_dir().join("transaction_outputs.tsv");
    copy_or_init(&chain_inputs_file(), &inputs_path, "height\tblock_hash\ttx_index\tinput_index\tprevious_txid\toutput_index\tunlocking_script_hex")?;
    copy_or_init(
        &chain_outputs_file(),
        &outputs_path,
        "height\tblock_hash\ttx_index\toutput_index\tvalue_atoms\tlocking_script_hex",
    )?;
    Ok((inputs_path, outputs_path))
}

pub fn publish_audit_exports() -> std::io::Result<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    let chain = audit_dir().join("chain.tsv");
    let txs = audit_dir().join("transactions.tsv");
    let inputs = audit_dir().join("transaction_inputs.tsv");
    let outputs = audit_dir().join("transaction_outputs.tsv");
    copy_or_init(
        &chain_blocks_file(),
        &chain,
        "height\tblock_hash\tprevious_block_hash\tmerkle_root\twitness_root\ttimestamp\ttarget\tnonce\ttx_count\tsize_bytes\tweight_bytes\tvsize_bytes\tfees_total_atoms\tfees_miner_atoms",
    )?;
    copy_or_init(&chain_transactions_file(), &txs, "height\tblock_hash\ttx_index\ttxid\twtxid\tversion\tlock_time\tinput_count\toutput_count\tsize_bytes\tweight_bytes\tvsize_bytes\twitness_bytes\toutput_value_atoms\tcanonical_bytes_hex")?;
    copy_or_init(&chain_inputs_file(), &inputs, "height\tblock_hash\ttx_index\tinput_index\tprevious_txid\toutput_index\tunlocking_script_hex")?;
    copy_or_init(
        &chain_outputs_file(),
        &outputs,
        "height\tblock_hash\ttx_index\toutput_index\tvalue_atoms\tlocking_script_hex",
    )?;
    Ok((chain, txs, inputs, outputs))
}

#[cfg(any(test, feature = "devtools"))]
pub fn mine_once(network: Network) -> std::io::Result<PathBuf> {
    let _guard = dev_lock().write().expect("dev lock poisoned");
    ensure_layout_locked()?;
    let target = initial_target_for_network(network);
    let clamped_target = clamp_target(target);
    append_log_locked(
        "p2p",
        &format!(
            "dev mine network={} target={} min={} max={} tx_alloc_bps={}",
            network.id(),
            hex::encode(clamped_target),
            hex::encode(DIFFICULTY_PROFILE.min_difficulty_target),
            hex::encode(DIFFICULTY_PROFILE.max_difficulty_target),
            DIFFICULTY_PROFILE.standard_transaction_allocation_bps
        ),
    )?;

    let mut node = Node::load_or_new(NodeConfig::new(network));
    let (seed_txid, seed_value, seed_script) = seed_utxo(network);
    node.dev_seed_chainstate(
        6,
        node.tip_hash(),
        [UtxoEntry::new(
            network,
            seed_txid,
            0,
            seed_value,
            seed_script.clone(),
            0,
            false,
        )],
    )
    .map_err(|err| std::io::Error::other(err.to_string()))?;

    let tx = signed_spend_transaction(network, seed_txid, seed_value, seed_script)?;
    let tx_fee = minimum_required_fee_atoms(network, &tx);

    let txid = node
        .admit_transaction(MempoolEntry::new(tx, tx_fee))
        .map_err(|err| std::io::Error::other(err.to_string()))?;

    let miner = Miner::new(4);
    let block = node
        .mine_and_connect_candidate_block(&miner)
        .map_err(|err| std::io::Error::other(err.to_string()))?;

    let mut relay = RelayLoop::new(network);
    relay.prime(node.blocks());
    let _ = relay.relay_transaction(&txid);
    let _ = relay.relay_block(&block.header.block_hash(), block.transactions.len());
    append_log_locked(
        "athod",
        &format!(
            "dev mine connected network={} block={} txid={}",
            network.id(),
            hex::encode(block.header.block_hash()),
            hex::encode(txid)
        ),
    )?;
    publish_audit_exports()?;
    Ok(audit_dir().join("chain.tsv"))
}

#[cfg(not(any(test, feature = "devtools")))]
pub fn mine_once(_network: Network) -> std::io::Result<PathBuf> {
    Err(std::io::Error::other(
        "dev mining requires the atho-node `devtools` feature",
    ))
}

#[cfg(any(test, feature = "devtools"))]
pub(crate) fn signed_spend_transaction(
    network: Network,
    seed_txid: [u8; 48],
    seed_value: u64,
    seed_script: Vec<u8>,
) -> std::io::Result<Transaction> {
    signed_spend_transaction_with_signer_seed(
        network,
        seed_txid,
        seed_value,
        seed_script,
        seed_txid,
    )
}

#[cfg(any(test, feature = "devtools"))]
pub(crate) fn signed_spend_transaction_with_signer_seed(
    network: Network,
    seed_txid: [u8; 48],
    seed_value: u64,
    seed_script: Vec<u8>,
    signer_seed_txid: [u8; 48],
) -> std::io::Result<Transaction> {
    let keypair = signing_keypair(network, signer_seed_txid)?;
    let mut output_atoms = seed_value;
    for _ in 0..4 {
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: seed_txid,
                output_index: 0,
                unlocking_script: seed_script.clone(),
            }],
            outputs: vec![TxOutput {
                value_atoms: output_atoms,
                locking_script: seed_script.clone(),
            }],
            lock_time: 0,
            witness: vec![],
        };
        let digest = transaction_signing_digest(network, &tx);
        let signature = sign(
            AthoSignatureDomain::Transaction,
            &keypair.secret_key,
            &digest,
        )
        .map_err(|err: atho_crypto::error::CryptoError| {
            std::io::Error::other(format!("falcon-512 rs sign failed: {err:?}"))
        })?;
        let txid = tx.txid();
        let sig_bytes = signature.0.clone();
        tx.witness = TxWitness {
            signature: sig_bytes.clone(),
            pubkey: keypair.public_key.0.clone(),
            input_refs: vec![atho_core::transaction::WitnessInputRef {
                input_index: 0,
                sig_ref_short: derive_sig_ref_short(&txid, &sig_bytes, 0),
                witness_commit_ref: [0; 16],
            }],
            additional_signers: vec![],
        }
        .canonical_bytes();
        let fee = minimum_required_fee_atoms(network, &tx);
        let corrected_output_atoms = seed_value
            .checked_sub(fee)
            .ok_or_else(|| std::io::Error::other("seed utxo too small for fee"))?;
        if corrected_output_atoms == output_atoms {
            return Ok(tx);
        }
        output_atoms = corrected_output_atoms;
    }
    Err(std::io::Error::other("failed to stabilize dev spend fee"))
}

#[cfg(any(test, feature = "devtools"))]
fn signing_keypair(network: Network, seed_txid: [u8; 48]) -> std::io::Result<FalconKeypair> {
    let mut seed = Vec::with_capacity(network.id().len() + seed_txid.len());
    seed.extend_from_slice(network.id().as_bytes());
    seed.extend_from_slice(&seed_txid);
    generate_from_seed(&seed)
        .map_err(|err| std::io::Error::other(format!("falcon-512 rs keygen failed: {err:?}")))
}

#[cfg(any(test, feature = "devtools"))]
pub(crate) fn seed_utxo(network: Network) -> ([u8; 48], u64, Vec<u8>) {
    let (txid, value_atoms) = match network {
        Network::Mainnet => ([0x11; 48], 25_000),
        Network::Testnet => ([0x22; 48], 25_000),
        Network::Regnet => ([0x33; 48], 25_000),
        Network::Prunetest => ([0x44; 48], 25_000),
    };
    let locking_script = locking_script_for_seed(network, txid);
    (txid, value_atoms, locking_script)
}

#[cfg(any(test, feature = "devtools"))]
pub(crate) fn locking_script_for_seed(network: Network, seed_txid: [u8; 48]) -> Vec<u8> {
    atho_core::address::falcon_locking_script(&public_key_digest(
        network,
        &signing_keypair(network, seed_txid)
            .expect("falcon seed keypair")
            .public_key
            .0,
    ))
    .to_vec()
}

fn copy_or_init(source: &PathBuf, target: &PathBuf, header: &str) -> std::io::Result<()> {
    if source.exists() {
        fs::copy(source, target)?;
        return Ok(());
    }
    let mut file = File::create(target)?;
    writeln!(file, "{header}")?;
    Ok(())
}

fn append_block_row(path: &PathBuf, height: u64, block: &Block) -> std::io::Result<()> {
    let exists = path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !exists {
        writeln!(
            file,
            "height\tblock_hash\tprevious_block_hash\tmerkle_root\twitness_root\ttimestamp\ttarget\tnonce\ttx_count\tsize_bytes\tweight_bytes\tvsize_bytes\tfees_total_atoms\tfees_miner_atoms"
        )?;
    }
    writeln!(
        file,
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        height,
        hex::encode(block.header.block_hash()),
        hex::encode(block.header.previous_block_hash),
        hex::encode(block.header.merkle_root),
        hex::encode(block.header.witness_root),
        block.header.timestamp,
        hex::encode(block.header.difficulty_target_or_bits),
        block.header.nonce,
        block.transactions.len(),
        block.size_bytes(),
        block.weight_bytes(),
        block.vsize_bytes(),
        block.fees_total_atoms,
        block.fees_miner_atoms
    )?;
    Ok(())
}

fn append_transaction_rows(height: u64, block: &Block) -> std::io::Result<()> {
    append_tx_rows(&chain_transactions_file(), height, block)?;
    append_input_rows(&chain_inputs_file(), height, block)?;
    append_output_rows(&chain_outputs_file(), height, block)
}

fn append_tx_rows(path: &PathBuf, height: u64, block: &Block) -> std::io::Result<()> {
    let exists = path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !exists {
        writeln!(
            file,
            "height\tblock_hash\ttx_index\ttxid\twtxid\tversion\tlock_time\tinput_count\toutput_count\tsize_bytes\tweight_bytes\tvsize_bytes\twitness_bytes\toutput_value_atoms\tcanonical_bytes_hex"
        )?;
    }
    let block_hash = hex::encode(block.header.block_hash());
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        writeln!(
            file,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            height,
            block_hash,
            tx_index,
            hex::encode(tx.txid()),
            hex::encode(tx.wtxid()),
            tx.version,
            tx.lock_time,
            tx.inputs.len(),
            tx.outputs.len(),
            tx.full_size_bytes(),
            tx.weight_bytes(),
            tx.vsize_bytes(),
            tx.witness_bytes(),
            tx.checked_output_value_atoms().unwrap_or(u64::MAX),
            hex::encode(tx.canonical_bytes())
        )?;
    }
    Ok(())
}

fn append_input_rows(path: &PathBuf, height: u64, block: &Block) -> std::io::Result<()> {
    let exists = path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !exists {
        writeln!(
            file,
            "height\tblock_hash\ttx_index\tinput_index\tprevious_txid\toutput_index\tunlocking_script_hex"
        )?;
    }
    let block_hash = hex::encode(block.header.block_hash());
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        for (input_index, input) in tx.inputs.iter().enumerate() {
            writeln!(
                file,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                height,
                block_hash,
                tx_index,
                input_index,
                hex::encode(input.previous_txid),
                input.output_index,
                hex::encode(&input.unlocking_script)
            )?;
        }
    }
    Ok(())
}

fn append_output_rows(path: &PathBuf, height: u64, block: &Block) -> std::io::Result<()> {
    let exists = path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !exists {
        writeln!(
            file,
            "height\tblock_hash\ttx_index\toutput_index\tvalue_atoms\tlocking_script_hex"
        )?;
    }
    let block_hash = hex::encode(block.header.block_hash());
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        for (output_index, output) in tx.outputs.iter().enumerate() {
            writeln!(
                file,
                "{}\t{}\t{}\t{}\t{}\t{}",
                height,
                block_hash,
                tx_index,
                output_index,
                output.value_atoms,
                hex::encode(&output.locking_script)
            )?;
        }
    }
    Ok(())
}

pub fn watch_logs() -> std::io::Result<()> {
    ensure_layout()?;
    let path = activity_log_path();
    let mut offset = 0u64;
    loop {
        if let Ok(mut file) = File::open(&path) {
            file.seek(SeekFrom::Start(offset))?;
            let mut reader = BufReader::new(file);
            let mut line = String::new();
            while reader.read_line(&mut line)? > 0 {
                print!("{}", line);
                offset += line.len() as u64;
                line.clear();
            }
        }
        thread::sleep(ACTIVITY_FOLLOW_POLL_INTERVAL);
    }
}

pub fn recent_activity_lines(limit: usize) -> std::io::Result<Vec<ActivityLine>> {
    recent_activity_lines_filtered(limit, None)
}

/// Reads a bounded tail of the activity log with an optional exact component filter.
pub fn recent_activity_lines_filtered(
    limit: usize,
    component: Option<&str>,
) -> std::io::Result<Vec<ActivityLine>> {
    ensure_layout()?;
    let path = activity_log_path();
    if !path.exists() || limit == 0 {
        return Ok(Vec::new());
    }

    let limit = limit.min(MAX_RECENT_ACTIVITY_LINES);
    let component = component.map(str::trim).filter(|value| !value.is_empty());
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let floor = file_len.saturating_sub(ACTIVITY_TAIL_MAX_BYTES);
    let mut position = file_len;
    let mut carry = Vec::<u8>::new();
    let mut lines = std::collections::VecDeque::with_capacity(limit);

    while position > floor && lines.len() < limit {
        let start = position
            .saturating_sub(ACTIVITY_TAIL_READ_CHUNK_BYTES)
            .max(floor);
        let chunk_len = usize::try_from(position - start)
            .map_err(|_| std::io::Error::other("activity tail chunk is too large"))?;
        let mut chunk = vec![0u8; chunk_len];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&carry);

        if let Some(first_newline) = chunk.iter().position(|byte| *byte == b'\n') {
            for raw in chunk[first_newline + 1..]
                .split(|byte| *byte == b'\n')
                .rev()
            {
                if lines.len() == limit {
                    break;
                }
                push_activity_line_front(raw, component, &mut lines);
            }
            carry = chunk[..first_newline].to_vec();
        } else {
            carry = chunk;
        }
        position = start;
    }

    if floor == 0 && lines.len() < limit && !carry.is_empty() {
        push_activity_line_front(&carry, component, &mut lines);
    }
    Ok(lines.into_iter().collect())
}

fn push_activity_line_front(
    raw: &[u8],
    component: Option<&str>,
    lines: &mut std::collections::VecDeque<ActivityLine>,
) {
    if raw.is_empty() {
        return;
    }
    let raw = String::from_utf8_lossy(raw);
    let raw = raw.trim_end_matches('\r');
    let Some(line) = parse_activity_line(raw) else {
        return;
    };
    if component.is_some_and(|filter| line.component != filter) {
        return;
    }
    lines.push_front(line);
}

/// Follows newly appended activity records with bounded polling overhead.
pub fn follow_activity_lines(component: Option<&str>, raw: bool) -> std::io::Result<()> {
    ensure_layout()?;
    let path = activity_log_path();
    let component = component
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let mut offset = fs::metadata(&path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    loop {
        if let Ok(mut file) = File::open(&path) {
            let len = file.metadata()?.len();
            if len < offset {
                offset = 0;
            }
            file.seek(SeekFrom::Start(offset))?;
            let mut reader = BufReader::new(file);
            let mut encoded = String::new();
            while reader.read_line(&mut encoded)? > 0 {
                offset = offset.saturating_add(encoded.len() as u64);
                let trimmed = encoded.trim_end_matches(['\r', '\n']);
                if let Some(line) = parse_activity_line(trimmed) {
                    if component
                        .as_deref()
                        .is_some_and(|filter| line.component != filter)
                    {
                        encoded.clear();
                        continue;
                    }
                    print_activity_line(&line, raw);
                }
                encoded.clear();
            }
        }
        thread::sleep(ACTIVITY_FOLLOW_POLL_INTERVAL);
    }
}

pub fn print_activity_line(line: &ActivityLine, raw: bool) {
    if raw {
        println!("{}|{}|{}", line.timestamp, line.component, line.line);
    } else {
        println!("[{}] {:<10} {}", line.timestamp, line.component, line.line);
    }
    let _ = std::io::stdout().flush();
}

fn parse_activity_line(line: &str) -> Option<ActivityLine> {
    let mut parts = line.splitn(3, '|');
    let timestamp = parts.next()?.to_string();
    let component = parts.next()?.to_string();
    let message = parts.next()?.to_string();
    Some(ActivityLine {
        timestamp,
        component,
        line: message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::acquire_global_test_lock;
    use std::ffi::OsString;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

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

    #[test]
    fn dev_layout_can_be_created_and_wiped() {
        let _lock = acquire_global_test_lock();
        ensure_layout().unwrap();
        append_log("athod", "test line").unwrap();
        wipe_chain_and_keys().unwrap();
        assert!(logs_dir().exists());
        assert!(!chain_dir().exists() || chain_dir().is_dir());
        assert!(!wallet_dir().exists() || wallet_dir().is_dir());
    }

    #[test]
    fn concurrent_log_appends_preserve_every_record() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-concurrent-log-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("log root");
        let path = Arc::new(root.join("concurrent.log"));
        let writers = 8;
        let records_per_writer = 100;
        let mut handles = Vec::with_capacity(writers);

        for writer in 0..writers {
            let path = Arc::clone(&path);
            handles.push(std::thread::spawn(move || {
                for record in 0..records_per_writer {
                    append_line(path.as_ref(), &format!("{writer}:{record}"))
                        .expect("append record");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("join log writer");
        }

        let contents = fs::read_to_string(path.as_ref()).expect("read concurrent log");
        assert_eq!(contents.lines().count(), writers * records_per_writer);
        log_files()
            .lock()
            .expect("log file cache poisoned")
            .remove(path.as_ref());
        fs::remove_dir_all(root).expect("remove log root");
    }

    #[test]
    fn log_records_are_single_line_bounded_and_path_safe() {
        assert_eq!(sanitize_log_component("../../P2P weird"), ".._.._P2P_weird");
        assert_eq!(sanitize_log_component("  "), "unknown");
        assert_eq!(sanitize_log_line("first\nsecond\r\u{0}"), "first second  ");

        let long_line = "a".repeat(MAX_LOG_LINE_BYTES + 100);
        let sanitized = sanitize_log_line(&long_line);
        assert_eq!(sanitized.len(), MAX_LOG_LINE_BYTES);
        assert!(sanitized.ends_with(LOG_TRUNCATION_MARKER));
    }

    #[test]
    fn activity_timestamps_are_utc_and_sortable() {
        assert_eq!(format_utc_timestamp(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_timestamp(1_704_067_200, 123),
            "2024-01-01T00:00:00.123Z"
        );
    }

    #[test]
    fn recent_activity_tail_is_bounded_and_filters_exact_component() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-activity-tail-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("activity root");
        let _data_dir = DataDirGuard::set(&root);

        append_log("athod", "started").expect("athod log");
        append_log("p2p", "peer one").expect("p2p log one");
        append_log("mempool", "accepted").expect("mempool log");
        append_log("p2p", "peer two").expect("p2p log two");

        let recent = recent_activity_lines(2).expect("recent lines");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].component, "mempool");
        assert_eq!(recent[1].line, "peer two");

        let p2p = recent_activity_lines_filtered(10, Some("p2p")).expect("filtered lines");
        assert_eq!(p2p.len(), 2);
        assert!(p2p.iter().all(|line| line.component == "p2p"));
        assert_eq!(p2p[0].line, "peer one");
        assert_eq!(p2p[1].line, "peer two");

        log_files()
            .lock()
            .expect("log cache")
            .retain(|path, _| !path.starts_with(&root));
        fs::remove_dir_all(root).expect("remove activity root");
    }

    #[test]
    fn recent_activity_tail_stops_after_latest_matching_chunked_records() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-activity-chunk-tail-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("activity root");
        let _data_dir = DataDirGuard::set(&root);

        let filler = "x".repeat(180);
        for index in 0..600 {
            let component = if index % 3 == 0 { "p2p" } else { "athod" };
            append_log(component, &format!("record={index} utf8=check-{filler}"))
                .expect("activity record");
        }

        let all = recent_activity_lines(1_000).expect("bounded activity tail");
        assert_eq!(all.len(), MAX_RECENT_ACTIVITY_LINES);
        assert!(all[0].line.starts_with("record=350 "));
        assert!(all[249].line.starts_with("record=599 "));

        let p2p = recent_activity_lines_filtered(3, Some("p2p")).expect("filtered tail");
        assert_eq!(p2p.len(), 3);
        assert!(p2p[0].line.starts_with("record=591 "));
        assert!(p2p[1].line.starts_with("record=594 "));
        assert!(p2p[2].line.starts_with("record=597 "));

        log_files()
            .lock()
            .expect("log cache")
            .retain(|path, _| !path.starts_with(&root));
        fs::remove_dir_all(root).expect("remove activity root");
    }

    #[test]
    fn wipe_root_recreates_an_explicit_sandbox_tree() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-dev-wipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(root.join("logs")).expect("logs");
        fs::write(root.join("logs").join("athod.log"), "temp").expect("log");
        fs::create_dir_all(root.join("db").join("nested")).expect("db");
        fs::create_dir_all(root.join("wallet")).expect("wallet");
        fs::write(root.join("wallet").join("wallet.dat"), "wallet").expect("wallet data");

        wipe_root(&root).expect("wipe");

        assert!(root.exists());
        assert!(!root.join("logs").exists());
        assert!(!root.join("chain").exists());
        assert!(root.join("wallet").exists());
        assert!(!root.join("db").exists());
        assert!(!root.join("audit").exists());
        assert!(!root.join("quarantine").exists());
        assert!(!root.join("logs").join("athod.log").exists());
    }

    #[test]
    fn wipe_root_removes_direct_network_dirs_and_legacy_dev_layout() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-dev-direct-wipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(root.join("testnet").join("blocks")).expect("testnet blocks");
        fs::write(root.join("testnet").join("data.mdb"), "db").expect("testnet db");
        fs::create_dir_all(root.join("dev").join("logs")).expect("legacy dev logs");
        fs::write(root.join("dev").join("logs").join("p2p.log"), "log").expect("legacy log");
        fs::create_dir_all(root.join("wallet")).expect("wallet dir");
        fs::write(root.join("wallet").join("wallet.dat"), "wallet").expect("wallet data");

        wipe_root(&root).expect("wipe");

        assert!(!root.join("testnet").exists());
        assert!(!root.join("dev").exists());
        assert!(!root.join("logs").exists());
        assert!(root.join("wallet").exists());
    }

    #[test]
    fn wipe_network_root_removes_only_selected_chainstate() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-dev-network-wipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        for network in ["mainnet", "testnet", "regnet"] {
            fs::create_dir_all(root.join(network).join("blocks")).expect("direct network");
            fs::write(root.join(network).join("data.mdb"), network).expect("direct db");
            fs::create_dir_all(root.join("db").join(network)).expect("legacy network");
            fs::write(root.join("db").join(network).join("data.mdb"), network).expect("legacy db");
        }
        fs::create_dir_all(root.join("db").join("atho-testnet")).expect("named legacy network");
        fs::write(
            root.join("db").join("atho-testnet").join("data.mdb"),
            "testnet",
        )
        .expect("named legacy db");
        fs::create_dir_all(root.join("quarantine").join("testnet")).expect("quarantine");
        fs::create_dir_all(root.join("wallet")).expect("wallet");
        fs::write(root.join("wallet").join("wallet.dat"), "wallet").expect("wallet data");
        fs::create_dir_all(root.join("logs")).expect("logs");
        fs::write(root.join("logs").join("activity.log"), "audit").expect("log data");

        wipe_network_root(&root, Network::Testnet).expect("testnet-only wipe");

        assert!(!root.join("testnet").exists());
        assert!(!root.join("db").join("testnet").exists());
        assert!(!root.join("db").join("atho-testnet").exists());
        assert!(!root.join("quarantine").join("testnet").exists());
        assert!(root.join("mainnet").join("data.mdb").exists());
        assert!(root.join("db").join("mainnet").join("data.mdb").exists());
        assert!(root.join("regnet").join("data.mdb").exists());
        assert!(root.join("wallet").join("wallet.dat").exists());
        assert!(root.join("logs").join("activity.log").exists());

        fs::remove_dir_all(root).expect("remove network wipe root");
    }

    #[test]
    fn wipe_root_including_wallets_removes_wallet_data_when_explicitly_requested() {
        let _lock = acquire_global_test_lock();
        let root = std::env::temp_dir().join(format!(
            "atho-dev-wallet-wipe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(root.join("wallet")).expect("wallet dir");
        fs::write(root.join("wallet").join("wallet.dat"), "wallet").expect("wallet");

        wipe_root_including_wallets(&root).expect("wipe including wallets");

        assert!(!root.join("wallet").exists());
    }

    #[test]
    fn signed_spend_transaction_is_mempool_admissible() {
        let _lock = acquire_global_test_lock();
        wipe_chain_and_keys().expect("reset sandbox");

        let mut node = Node::load_or_new(NodeConfig::new(Network::Regnet));
        let (seed_txid, seed_value, seed_script) = seed_utxo(Network::Regnet);
        node.dev_seed_chainstate(
            6,
            node.tip_hash(),
            [UtxoEntry::new(
                Network::Regnet,
                seed_txid,
                0,
                seed_value,
                seed_script.clone(),
                0,
                false,
            )],
        )
        .expect("seed utxo");

        let transaction =
            signed_spend_transaction(Network::Regnet, seed_txid, seed_value, seed_script)
                .expect("signed transaction");
        let fee_atoms = minimum_required_fee_atoms(Network::Regnet, &transaction);

        node.submit_transaction(MempoolEntry::new(transaction, fee_atoms))
            .expect("mempool admission");

        drop(node);
        wipe_chain_and_keys().expect("cleanup sandbox");
    }
}

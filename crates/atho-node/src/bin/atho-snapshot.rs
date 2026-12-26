// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Reproducible, fail-closed UTXO snapshot audit tooling.

use atho_core::consensus::rules;
use atho_core::crypto::hash::sha3_384;
use atho_core::genesis;
use atho_core::network::Network;
use atho_core::version;
use atho_storage::chainstate::{
    snapshot_utxo_commitment, ChainSnapshotBundle, SNAPSHOT_COMMITMENT_VERSION,
};
use atho_storage::path::ATHO_DATA_DIR_ENV;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_REPORT_BYTES: u64 = 1024 * 1024;
const FREEZE_COMMIT: &str = "d6ee9be7ab710bb46d5a7c445477b71b182b55f7";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotAuditReport {
    report_version: u32,
    operator: String,
    software_version: String,
    monetary_freeze_commit: String,
    network: String,
    network_consensus_id: u8,
    genesis_hash: String,
    ruleset_version: u32,
    height: u64,
    tip_hash: String,
    utxo_count: usize,
    utxo_commitment_version: u32,
    utxo_commitment: String,
    block_count: usize,
    bundle_bytes: u64,
    bundle_sha3_384: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("atho-snapshot: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("export") => export(&args[1..]),
        Some("inspect") => inspect(&args[1..]),
        Some("compare") => compare(&args[1..]),
        Some("help") | None => {
            usage();
            Ok(())
        }
        Some(other) => Err(format!(
            "unknown command '{other}' (use 'atho-snapshot help')"
        )),
    }
}

fn export(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    require_flag(&options, "archive-confirmed")?;
    let network = parse_network(required(&options, "network")?)?;
    let data_dir = required_path(&options, "data-dir")?;
    let bundle_path = required_path(&options, "out")?;
    let report_path = required_path(&options, "report")?;
    let operator = valid_operator(required(&options, "operator")?)?;
    if bundle_path.exists() || report_path.exists() {
        return Err("snapshot output or report already exists".to_string());
    }
    std::env::set_var(ATHO_DATA_DIR_ENV, &data_dir);
    let state = atho_storage::chainstate::Chainstate::try_load_or_new(network)
        .map_err(|err| format!("cannot load chainstate: {err}"))?;
    if state.height == 0 {
        return Err("refusing to audit a genesis-only chainstate".to_string());
    }
    let bundle = state
        .export_snapshot_bundle()
        .map_err(|err| format!("snapshot export failed: {err}"))?;
    let bytes = bincode::serialize(&bundle).map_err(|err| err.to_string())?;
    let report = report_for_bundle(&bundle, &bytes, operator)?;
    write_new(&bundle_path, &bytes, false)?;
    write_report(&report_path, &report)?;
    println!("snapshot={}", bundle_path.display());
    println!("report={}", report_path.display());
    print_report(&report);
    Ok(())
}

fn inspect(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    let input = required_path(&options, "input")?;
    let operator = valid_operator(required(&options, "operator")?)?;
    let bytes = fs::read(&input).map_err(|err| format!("cannot read snapshot: {err}"))?;
    let bundle: ChainSnapshotBundle = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(&bytes)
        .map_err(|_| "snapshot bundle is malformed or has trailing data".to_string())?;
    let report = report_for_bundle(&bundle, &bytes, operator)?;
    if let Some(path) = optional_path(&options, "report") {
        write_report(&path, &report)?;
        println!("report={}", path.display());
    }
    print_report(&report);
    Ok(())
}

fn compare(args: &[String]) -> Result<(), String> {
    let options = parse_options(args)?;
    let paths = options
        .get("report")
        .ok_or_else(|| "compare requires at least two --report files".to_string())?;
    if paths.len() < 2 {
        return Err("compare requires at least two --report files".to_string());
    }
    let reports = paths
        .iter()
        .map(|path| read_report(Path::new(path)))
        .collect::<Result<Vec<_>, _>>()?;
    let operators = reports
        .iter()
        .map(|report| report.operator.as_str())
        .collect::<BTreeSet<_>>();
    if operators.len() != reports.len() {
        return Err("reports must use distinct independent operator identities".to_string());
    }
    let first = &reports[0];
    for report in &reports[1..] {
        if consensus_identity(report) != consensus_identity(first) {
            return Err(format!(
                "snapshot mismatch between operators '{}' and '{}'",
                first.operator, report.operator
            ));
        }
    }
    println!("MATCHED_INDEPENDENT_REPORTS={}", reports.len());
    print_report(first);
    println!(
        "activation=not-automatic; publish an AIP and compile the audited tuple into a release"
    );
    Ok(())
}

fn report_for_bundle(
    bundle: &ChainSnapshotBundle,
    bytes: &[u8],
    operator: String,
) -> Result<SnapshotAuditReport, String> {
    let network = bundle
        .blocks
        .first()
        .map(|block| block.header.network_id)
        .ok_or_else(|| "snapshot has no genesis block".to_string())?;
    let last = bundle
        .blocks
        .last()
        .ok_or_else(|| "snapshot has no tip block".to_string())?;
    if bundle.blocks.len() as u64 != bundle.snapshot.height.saturating_add(1)
        || last.header.height != bundle.snapshot.height
        || last.header.block_hash() != bundle.snapshot.tip_hash
        || bundle.blocks[0].header.height != 0
        || bundle.blocks[0].header.block_hash() != genesis::genesis_hash(network)
        || bundle
            .blocks
            .iter()
            .any(|block| block.header.network_id != network)
    {
        return Err(
            "snapshot block history does not match its claimed network and tip".to_string(),
        );
    }
    let recomputed = snapshot_utxo_commitment(network, &bundle.snapshot, &bundle.utxos)
        .map_err(|err| format!("cannot recompute UTXO commitment: {err}"))?;
    if recomputed != bundle.utxo_commitment {
        return Err("snapshot UTXO commitment mismatch".to_string());
    }
    let mut replay = atho_storage::chainstate::Chainstate::new(network);
    replay
        .import_snapshot_bundle(bundle.clone())
        .map_err(|err| format!("snapshot failed full consensus replay: {err}"))?;
    Ok(SnapshotAuditReport {
        report_version: 1,
        operator,
        software_version: version::VERSION.to_string(),
        monetary_freeze_commit: FREEZE_COMMIT.to_string(),
        network: network.id().to_string(),
        network_consensus_id: network.consensus_id(),
        genesis_hash: hex::encode(genesis::genesis_hash(network)),
        ruleset_version: rules::ruleset_version_at_height(bundle.snapshot.height),
        height: bundle.snapshot.height,
        tip_hash: hex::encode(bundle.snapshot.tip_hash),
        utxo_count: bundle.utxos.len(),
        utxo_commitment_version: SNAPSHOT_COMMITMENT_VERSION,
        utxo_commitment: hex::encode(bundle.utxo_commitment),
        block_count: bundle.blocks.len(),
        bundle_bytes: bytes.len() as u64,
        bundle_sha3_384: hex::encode(sha3_384(bytes)),
    })
}

#[allow(clippy::type_complexity)]
fn consensus_identity(
    report: &SnapshotAuditReport,
) -> (
    &str,
    u8,
    &str,
    u32,
    u64,
    &str,
    usize,
    u32,
    &str,
    usize,
    u64,
    &str,
) {
    (
        &report.network,
        report.network_consensus_id,
        &report.genesis_hash,
        report.ruleset_version,
        report.height,
        &report.tip_hash,
        report.utxo_count,
        report.utxo_commitment_version,
        &report.utxo_commitment,
        report.block_count,
        report.bundle_bytes,
        &report.bundle_sha3_384,
    )
}

fn parse_options(args: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut index = 0;
    while index < args.len() {
        let key = args[index]
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument '{}'", args[index]))?
            .to_string();
        if key == "archive-confirmed" {
            values.entry(key).or_default().push(String::new());
            index += 1;
            continue;
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("--{key} requires a value"))?;
        values.entry(key).or_default().push(value.clone());
        index += 2;
    }
    Ok(values)
}

fn required<'a>(options: &'a BTreeMap<String, Vec<String>>, key: &str) -> Result<&'a str, String> {
    options
        .get(key)
        .and_then(|values| values.last())
        .map(String::as_str)
        .ok_or_else(|| format!("missing --{key}"))
}

fn required_path(options: &BTreeMap<String, Vec<String>>, key: &str) -> Result<PathBuf, String> {
    Ok(PathBuf::from(required(options, key)?))
}

fn optional_path(options: &BTreeMap<String, Vec<String>>, key: &str) -> Option<PathBuf> {
    options
        .get(key)
        .and_then(|values| values.last())
        .map(PathBuf::from)
}

fn require_flag(options: &BTreeMap<String, Vec<String>>, key: &str) -> Result<(), String> {
    options.contains_key(key).then_some(()).ok_or_else(|| {
        format!("export requires --{key} to confirm complete genesis-to-tip history")
    })
}

fn parse_network(value: &str) -> Result<Network, String> {
    Network::parse(value).ok_or_else(|| format!("invalid network '{value}'"))
}

fn valid_operator(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.len() < 3 || value.len() > 128 || value.chars().any(char::is_control) {
        return Err("operator identity must contain 3-128 printable characters".to_string());
    }
    Ok(value.to_string())
}

fn write_report(path: &Path, report: &SnapshotAuditReport) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(report).map_err(|err| err.to_string())?;
    write_new(path, &bytes, true)
}

fn read_report(path: &Path) -> Result<SnapshotAuditReport, String> {
    let metadata =
        fs::metadata(path).map_err(|err| format!("cannot inspect {}: {err}", path.display()))?;
    if metadata.len() > MAX_REPORT_BYTES {
        return Err(format!("report {} is too large", path.display()));
    }
    let report: SnapshotAuditReport = serde_json::from_slice(
        &fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?,
    )
    .map_err(|err| format!("invalid report {}: {err}", path.display()))?;
    if report.report_version != 1 || report.monetary_freeze_commit != FREEZE_COMMIT {
        return Err(format!(
            "report {} does not match this freeze",
            path.display()
        ));
    }
    Ok(report)
}

fn write_new(path: &Path, bytes: &[u8], read_only: bool) -> Result<(), String> {
    if path.exists() {
        return Err(format!("output already exists: {}", path.display()));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "snapshot output path must have a valid file name".to_string())?;
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).map_err(|err| err.to_string())?;
    let temporary = path.with_file_name(format!(".{file_name}.tmp-{}", hex::encode(random)));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(|err| format!("cannot create {}: {err}", temporary.display()))?;
    let result = (|| {
        file.write_all(bytes).map_err(|err| err.to_string())?;
        file.sync_all().map_err(|err| err.to_string())?;
        if read_only {
            let mut permissions = file
                .metadata()
                .map_err(|err| err.to_string())?
                .permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&temporary, permissions).map_err(|err| err.to_string())?;
        }
        fs::hard_link(&temporary, path)
            .map_err(|err| format!("cannot install {}: {err}", path.display()))?;
        fs::remove_file(&temporary).map_err(|err| err.to_string())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn print_report(report: &SnapshotAuditReport) {
    println!("operator={}", report.operator);
    println!("network={}", report.network);
    println!("height={}", report.height);
    println!("tip_hash={}", report.tip_hash);
    println!("utxo_count={}", report.utxo_count);
    println!("utxo_commitment={}", report.utxo_commitment);
    println!("bundle_sha3_384={}", report.bundle_sha3_384);
}

fn usage() {
    eprintln!("atho-snapshot export --network <network> --data-dir <dir> --out <snapshot.bin> --report <report.json> --operator <identity> --archive-confirmed");
    eprintln!("atho-snapshot inspect --input <snapshot.bin> --operator <identity> [--report <report.json>]");
    eprintln!(
        "atho-snapshot compare --report <first.json> --report <second.json> [--report <more.json>]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_storage::chainstate::Chainstate;

    #[test]
    fn independent_reports_match_only_with_distinct_operators() {
        let bundle = Chainstate::new(Network::Regnet)
            .export_snapshot_bundle()
            .unwrap();
        let bytes = bincode::serialize(&bundle).unwrap();
        let first = report_for_bundle(&bundle, &bytes, "operator-one".to_string()).unwrap();
        let second = report_for_bundle(&bundle, &bytes, "operator-two".to_string()).unwrap();
        assert_eq!(consensus_identity(&first), consensus_identity(&second));
        assert_ne!(first.operator, second.operator);
    }

    #[test]
    fn modified_utxo_commitment_is_rejected() {
        let mut bundle = Chainstate::new(Network::Regnet)
            .export_snapshot_bundle()
            .unwrap();
        bundle.utxo_commitment[0] ^= 1;
        let bytes = bincode::serialize(&bundle).unwrap();
        assert!(report_for_bundle(&bundle, &bytes, "operator-one".to_string()).is_err());
    }
}

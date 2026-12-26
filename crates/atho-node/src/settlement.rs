// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Advisory settlement assurance, observer signatures, and partial-work checks.
//!
//! This module intentionally sits outside consensus. Its strongest output is
//! "fast settlement eligible", never finality, and all missing configuration or
//! evidence fails closed.

use atho_core::consensus::pow;
use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::genesis::genesis_hash;
use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconKeypair, FalconPublicKey, FalconSignature};
use atho_storage::settlement::{
    ObserverReport, PartialWorkReceipt, SettlementEvidenceLedger, MAX_OBSERVER_ID_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const COMPETING_FORK_EVIDENCE_TTL_SECS: u64 = 10 * 60;
pub const REJECTED_CONFLICT_EVIDENCE_TTL_SECS: u64 = 24 * 60 * 60;
pub const PARTIAL_WORK_RECEIPT_TTL_SECS: u64 = 10 * 60;
pub const DEFAULT_OBSERVER_REPORT_TTL_SECS: u64 = 120;
pub const DEFAULT_MIN_PARTIAL_WORK_LEADING_ZERO_BITS: u16 = 12;
pub const MAX_TRUSTED_OBSERVERS: usize = 16;
const MAX_TRUSTED_OBSERVER_CONFIG_BYTES: usize = 64 * 1024;

pub const ATHO_SETTLEMENT_ASSURANCE_ENABLED_ENV: &str = "ATHO_SETTLEMENT_ASSURANCE_ENABLED";
pub const ATHO_SETTLEMENT_MAX_EXPOSURE_ATOMS_ENV: &str = "ATHO_SETTLEMENT_MAX_EXPOSURE_ATOMS";
pub const ATHO_SETTLEMENT_MIN_HASHRATE_HPS_ENV: &str = "ATHO_SETTLEMENT_MIN_HASHRATE_HPS";
pub const ATHO_SETTLEMENT_OBSERVERS_JSON_ENV: &str = "ATHO_SETTLEMENT_OBSERVERS_JSON";
pub const ATHO_SETTLEMENT_OBSERVER_QUORUM_ENV: &str = "ATHO_SETTLEMENT_OBSERVER_QUORUM";
pub const ATHO_SETTLEMENT_MIN_PEER_GROUPS_ENV: &str = "ATHO_SETTLEMENT_MIN_PEER_GROUPS";
pub const ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS_ENV: &str = "ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS";
pub const ATHO_SETTLEMENT_MIN_MINING_SAMPLE_BLOCKS_ENV: &str =
    "ATHO_SETTLEMENT_MIN_MINING_SAMPLE_BLOCKS";
pub const ATHO_SETTLEMENT_RECENT_REORG_BLOCKS_ENV: &str = "ATHO_SETTLEMENT_RECENT_REORG_BLOCKS";
pub const ATHO_SETTLEMENT_BASE_CONVERGENCE_SECS_ENV: &str = "ATHO_SETTLEMENT_BASE_CONVERGENCE_SECS";
pub const ATHO_SETTLEMENT_MAX_CONVERGENCE_SECS_ENV: &str = "ATHO_SETTLEMENT_MAX_CONVERGENCE_SECS";
pub const ATHO_SETTLEMENT_MIN_SHARE_BITS_ENV: &str = "ATHO_SETTLEMENT_MIN_SHARE_BITS";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedObserver {
    pub observer_id: String,
    pub network_group: String,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustedObserverConfig {
    observer_id: String,
    network_group: String,
    public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementPolicy {
    pub enabled: bool,
    pub max_exposure_atoms: u64,
    pub min_hashrate_hps: u64,
    pub observer_quorum: usize,
    pub min_peer_groups: usize,
    pub max_miner_share_bps: u64,
    pub min_mining_sample_blocks: u64,
    pub recent_reorg_blocks: u64,
    pub base_convergence_secs: u64,
    pub max_convergence_secs: u64,
    pub min_partial_work_leading_zero_bits: u16,
    pub trusted_observers: Vec<TrustedObserver>,
    pub configuration_errors: Vec<String>,
}

impl Default for SettlementPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_exposure_atoms: 0,
            min_hashrate_hps: 0,
            observer_quorum: 3,
            min_peer_groups: 3,
            max_miner_share_bps: 2_500,
            min_mining_sample_blocks: 20,
            recent_reorg_blocks: 20,
            base_convergence_secs: 15,
            max_convergence_secs: 60,
            min_partial_work_leading_zero_bits: DEFAULT_MIN_PARTIAL_WORK_LEADING_ZERO_BITS,
            trusted_observers: Vec::new(),
            configuration_errors: Vec::new(),
        }
    }
}

impl SettlementPolicy {
    pub fn from_env() -> Self {
        let base_convergence_secs =
            env_u64(ATHO_SETTLEMENT_BASE_CONVERGENCE_SECS_ENV, 15).clamp(5, 60);
        let mut max_convergence_secs =
            env_u64(ATHO_SETTLEMENT_MAX_CONVERGENCE_SECS_ENV, 60).clamp(5, 300);
        let mut configuration_errors = Vec::new();
        if max_convergence_secs < base_convergence_secs {
            configuration_errors.push(String::from(
                "max_convergence_secs_below_base_convergence_secs",
            ));
            max_convergence_secs = base_convergence_secs;
        }
        let trusted_observers = parse_trusted_observers(&mut configuration_errors);
        Self {
            enabled: env_bool(ATHO_SETTLEMENT_ASSURANCE_ENABLED_ENV, false),
            max_exposure_atoms: env_u64(ATHO_SETTLEMENT_MAX_EXPOSURE_ATOMS_ENV, 0),
            min_hashrate_hps: env_u64(ATHO_SETTLEMENT_MIN_HASHRATE_HPS_ENV, 0),
            observer_quorum: env_usize(ATHO_SETTLEMENT_OBSERVER_QUORUM_ENV, 3).clamp(1, 16),
            min_peer_groups: env_usize(ATHO_SETTLEMENT_MIN_PEER_GROUPS_ENV, 3).clamp(1, 32),
            max_miner_share_bps: env_u64(ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS_ENV, 2_500)
                .clamp(1, 10_000),
            min_mining_sample_blocks: env_u64(ATHO_SETTLEMENT_MIN_MINING_SAMPLE_BLOCKS_ENV, 20)
                .clamp(1, 10_000),
            recent_reorg_blocks: env_u64(ATHO_SETTLEMENT_RECENT_REORG_BLOCKS_ENV, 20)
                .clamp(1, 100_000),
            base_convergence_secs,
            max_convergence_secs,
            min_partial_work_leading_zero_bits: env_u64(
                ATHO_SETTLEMENT_MIN_SHARE_BITS_ENV,
                u64::from(DEFAULT_MIN_PARTIAL_WORK_LEADING_ZERO_BITS),
            )
            .min(383) as u16,
            trusted_observers,
            configuration_errors,
        }
    }

    pub fn observer(&self, observer_id: &str) -> Option<&TrustedObserver> {
        self.trusted_observers
            .iter()
            .find(|observer| observer.observer_id == observer_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettlementAssurance {
    pub network: String,
    pub txid: String,
    pub status: String,
    pub canonical: bool,
    pub confirmations: u64,
    pub wallet_confirmations_required: u64,
    pub wallet_settlement_eligible: bool,
    pub fast_settlement_enabled: bool,
    pub fast_settlement_eligible: bool,
    pub consensus_finality: bool,
    pub assessed_exposure_atoms: u64,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub evidence: SettlementEvidenceSummary,
    pub health: SettlementHealthSnapshot,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SettlementEvidenceSummary {
    pub active_competing_forks: usize,
    pub matching_rejected_conflicts: usize,
    pub agreeing_observers: usize,
    pub independent_observer_groups: usize,
    pub aligned_partial_work_pools: usize,
    pub conflicting_partial_work_receipts: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SettlementHealthSnapshot {
    pub node_safe_to_serve: bool,
    pub peer_network_groups: usize,
    pub estimated_hashrate_hps: u64,
    pub mining_sample_blocks: u64,
    pub largest_miner_share_bps: u64,
    pub tip_stable_seconds: u64,
    pub propagation_p99_ms: u64,
    pub convergence_required_seconds: u64,
    pub recent_reorg: bool,
    pub reorg_guard_active: bool,
}

pub fn observer_report_signing_message(report: &ObserverReport) -> Result<Vec<u8>, String> {
    if report.report_version != 1
        || !valid_observer_identifier(&report.observer_id)
        || report.txid == [0; 48]
        || report.block_hash == [0; 48]
        || report.tip_hash == [0; 48]
        || report.tip_height < report.block_height
        || report.chainwork.is_empty()
        || report.chainwork.len() > 64
        || report.expires_at_unix <= report.observed_at_unix
        || report
            .expires_at_unix
            .saturating_sub(report.observed_at_unix)
            > 10 * 60
    {
        return Err(String::from("invalid observer report payload"));
    }
    let mut message = Vec::with_capacity(512);
    message.extend_from_slice(b"ATHO_SETTLEMENT_OBSERVER_PAYLOAD_V1");
    message.push(report.network.consensus_id());
    message.extend_from_slice(&genesis_hash(report.network));
    append_len_prefixed(&mut message, report.observer_id.as_bytes());
    message.extend_from_slice(&report.report_version.to_le_bytes());
    message.extend_from_slice(&report.observed_at_unix.to_le_bytes());
    message.extend_from_slice(&report.expires_at_unix.to_le_bytes());
    message.extend_from_slice(&report.txid);
    message.extend_from_slice(&report.block_height.to_le_bytes());
    message.extend_from_slice(&report.block_hash);
    message.extend_from_slice(&report.tip_height.to_le_bytes());
    message.extend_from_slice(&report.tip_hash);
    append_len_prefixed(&mut message, &report.chainwork);
    message.push(u8::from(report.conflict_observed));
    message.push(u8::from(report.reorg_guard_safe));
    Ok(message)
}

pub fn sign_observer_report(
    mut report: ObserverReport,
    keypair: &FalconKeypair,
) -> Result<ObserverReport, String> {
    report.sequence = 0;
    report.public_key = keypair.public_key.as_bytes().to_vec();
    report.signature.clear();
    let message = observer_report_signing_message(&report)?;
    report.signature = falcon::sign(
        AthoSignatureDomain::SettlementObserver,
        &keypair.secret_key,
        &message,
    )
    .map_err(|err| err.to_string())?
    .as_bytes()
    .to_vec();
    Ok(report)
}

pub fn verify_observer_report(
    report: &ObserverReport,
    expected_network: Network,
    now_unix: u64,
    policy: &SettlementPolicy,
) -> Result<TrustedObserver, String> {
    if report.network != expected_network {
        return Err(String::from("observer report is for a different network"));
    }
    if report.observed_at_unix > now_unix.saturating_add(30) || report.expires_at_unix <= now_unix {
        return Err(String::from("observer report is stale or from the future"));
    }
    let observer = policy
        .observer(&report.observer_id)
        .ok_or_else(|| String::from("observer is not in the configured trust set"))?;
    if observer.public_key != report.public_key {
        return Err(String::from(
            "observer public key does not match the configured key",
        ));
    }
    let public_key =
        FalconPublicKey::from_bytes(&report.public_key).map_err(|err| err.to_string())?;
    let signature =
        FalconSignature::from_bytes(&report.signature).map_err(|err| err.to_string())?;
    let message = observer_report_signing_message(report)?;
    if !falcon::verify(
        AthoSignatureDomain::SettlementObserver,
        &public_key,
        &message,
        &signature,
    )
    .map_err(|err| err.to_string())?
    {
        return Err(String::from("observer signature verification failed"));
    }
    Ok(observer.clone())
}

pub fn verify_partial_work_receipt_shape(
    receipt: &PartialWorkReceipt,
    expected_network: Network,
    now_unix: u64,
    minimum_leading_zero_bits: u16,
) -> Result<(), String> {
    if receipt.network != expected_network || receipt.header.network_id != expected_network {
        return Err(String::from("work receipt is for a different network"));
    }
    if receipt.receipt_version != 1
        || receipt.observed_at_unix > now_unix.saturating_add(30)
        || receipt.expires_at_unix <= now_unix
        || receipt
            .expires_at_unix
            .saturating_sub(receipt.observed_at_unix)
            > PARTIAL_WORK_RECEIPT_TTL_SECS
    {
        return Err(String::from("work receipt is stale or malformed"));
    }
    if receipt.header.block_hash() != receipt.share_hash
        || !pow::meets_target(&receipt.share_hash, &receipt.share_target)
    {
        return Err(String::from(
            "work receipt does not prove the declared share",
        ));
    }
    let maximum_share_target = share_target_from_leading_zero_bits(minimum_leading_zero_bits)?;
    if receipt.share_target > maximum_share_target {
        return Err(String::from(
            "work receipt share target is below local evidence policy",
        ));
    }
    Ok(())
}

pub fn agreeing_observer_groups(
    ledger: &SettlementEvidenceLedger,
    policy: &SettlementPolicy,
    txid: [u8; 48],
    block_hash: [u8; 48],
    now_unix: u64,
    canonical_tip: impl Fn([u8; 48], u64) -> bool,
) -> (usize, usize) {
    let mut observers = BTreeSet::new();
    let mut groups = BTreeSet::new();
    for report in &ledger.observer_reports {
        if report.txid != txid
            || report.block_hash != block_hash
            || report.expires_at_unix <= now_unix
            || report.conflict_observed
            || !report.reorg_guard_safe
            || !canonical_tip(report.tip_hash, report.tip_height)
        {
            continue;
        }
        let Some(observer) = policy.observer(&report.observer_id) else {
            continue;
        };
        if observer.public_key != report.public_key
            || verify_observer_report(report, report.network, now_unix, policy).is_err()
            || !observers.insert(report.observer_id.clone())
        {
            continue;
        }
        groups.insert(observer.network_group.clone());
    }
    (observers.len(), groups.len())
}

pub fn configured_observer_groups(policy: &SettlementPolicy) -> usize {
    policy
        .trusted_observers
        .iter()
        .map(|observer| observer.network_group.as_str())
        .collect::<BTreeSet<_>>()
        .len()
}

fn parse_trusted_observers(errors: &mut Vec<String>) -> Vec<TrustedObserver> {
    let Ok(raw) = std::env::var(ATHO_SETTLEMENT_OBSERVERS_JSON_ENV) else {
        return Vec::new();
    };
    if raw.len() > MAX_TRUSTED_OBSERVER_CONFIG_BYTES {
        errors.push(String::from("observer_configuration_too_large"));
        return Vec::new();
    }
    let parsed = match serde_json::from_str::<Vec<TrustedObserverConfig>>(&raw) {
        Ok(parsed) => parsed,
        Err(_) => {
            errors.push(String::from("invalid_observer_configuration_json"));
            return Vec::new();
        }
    };
    if parsed.len() > MAX_TRUSTED_OBSERVERS {
        errors.push(String::from("too_many_trusted_observers"));
        return Vec::new();
    }
    let mut observers = Vec::new();
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for entry in parsed {
        let public_key = match hex::decode(&entry.public_key_hex) {
            Ok(public_key) if FalconPublicKey::from_bytes(&public_key).is_ok() => public_key,
            _ => {
                errors.push(String::from("invalid_observer_public_key"));
                continue;
            }
        };
        if !valid_observer_identifier(&entry.observer_id)
            || !valid_observer_identifier(&entry.network_group)
            || !ids.insert(entry.observer_id.clone())
            || !keys.insert(public_key.clone())
        {
            errors.push(String::from("duplicate_or_invalid_observer_identity"));
            continue;
        }
        observers.push(TrustedObserver {
            observer_id: entry.observer_id,
            network_group: entry.network_group,
            public_key,
        });
    }
    observers
}

fn valid_observer_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_OBSERVER_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-/".contains(&byte))
}

fn share_target_from_leading_zero_bits(bits: u16) -> Result<[u8; 48], String> {
    if bits > 383 {
        return Err(String::from(
            "share difficulty must be between 0 and 383 bits",
        ));
    }
    let mut target = [0xff; 48];
    let full = usize::from(bits / 8);
    let partial = (bits % 8) as u8;
    target[..full].fill(0);
    if partial != 0 {
        target[full] = 0xff >> partial;
    }
    Ok(target)
}

fn append_len_prefixed(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_le_bytes());
    output.extend_from_slice(value);
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key).map_or(default, |value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(network: Network, keypair: &FalconKeypair) -> ObserverReport {
        sign_observer_report(
            ObserverReport {
                sequence: 0,
                report_version: 1,
                observed_at_unix: 100,
                expires_at_unix: 220,
                network,
                observer_id: String::from("observer-a"),
                txid: [1; 48],
                block_height: 10,
                block_hash: [2; 48],
                tip_height: 10,
                tip_hash: [2; 48],
                chainwork: vec![3],
                conflict_observed: false,
                reorg_guard_safe: true,
                public_key: Vec::new(),
                signature: Vec::new(),
            },
            keypair,
        )
        .expect("sign")
    }

    #[test]
    fn observer_reports_are_network_scoped_and_tamper_evident() {
        let keypair = falcon::generate_from_seed(b"settlement-observer-test").expect("keypair");
        let signed = report(Network::Regnet, &keypair);
        let policy = SettlementPolicy {
            trusted_observers: vec![TrustedObserver {
                observer_id: String::from("observer-a"),
                network_group: String::from("operator-a"),
                public_key: keypair.public_key.as_bytes().to_vec(),
            }],
            ..SettlementPolicy::default()
        };
        assert!(verify_observer_report(&signed, Network::Regnet, 110, &policy).is_ok());
        assert!(verify_observer_report(&signed, Network::Testnet, 110, &policy).is_err());

        let mut tampered = signed;
        tampered.tip_height += 1;
        assert!(verify_observer_report(&tampered, Network::Regnet, 110, &policy).is_err());
    }

    #[test]
    fn partial_work_requires_the_declared_hash_and_minimum_difficulty() {
        let mut receipt = PartialWorkReceipt {
            sequence: 0,
            receipt_version: 1,
            observed_at_unix: 100,
            expires_at_unix: 200,
            network: Network::Regnet,
            pool_id: String::from("pool-a"),
            worker_fingerprint: String::from("worker-a"),
            header: atho_core::block::BlockHeader {
                version: 1,
                network_id: Network::Regnet,
                height: 1,
                previous_block_hash: [1; 48],
                merkle_root: [2; 48],
                witness_root: [3; 48],
                founders_hash_sha3_384:
                    atho_core::block::BlockHeader::consensus_founders_hash_sha3_384(),
                founders_hash_sha3_512:
                    atho_core::block::BlockHeader::consensus_founders_hash_sha3_512(),
                timestamp: 100,
                difficulty_target_or_bits: pow::initial_target_for_network(Network::Regnet),
                nonce: 0,
            },
            share_target: share_target_from_leading_zero_bits(12).expect("target"),
            share_hash: [0; 48],
        };
        loop {
            receipt.share_hash = receipt.header.block_hash();
            if pow::meets_target(&receipt.share_hash, &receipt.share_target) {
                break;
            }
            receipt.header.nonce = receipt.header.nonce.saturating_add(1);
        }
        assert!(verify_partial_work_receipt_shape(&receipt, Network::Regnet, 110, 12).is_ok());
        receipt.share_hash[0] ^= 0x80;
        assert!(verify_partial_work_receipt_shape(&receipt, Network::Regnet, 110, 12).is_err());
    }

    #[test]
    fn configured_groups_count_unique_operators() {
        let policy = SettlementPolicy {
            trusted_observers: vec![
                TrustedObserver {
                    observer_id: String::from("a"),
                    network_group: String::from("one"),
                    public_key: vec![1],
                },
                TrustedObserver {
                    observer_id: String::from("b"),
                    network_group: String::from("one"),
                    public_key: vec![2],
                },
                TrustedObserver {
                    observer_id: String::from("c"),
                    network_group: String::from("two"),
                    public_key: vec![3],
                },
            ],
            ..SettlementPolicy::default()
        };
        assert_eq!(configured_observer_groups(&policy), 2);
    }
}

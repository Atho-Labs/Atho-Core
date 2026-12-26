// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconKeypair, FalconPublicKey, FalconSecretKey};
use atho_node::settlement::sign_observer_report;
use atho_storage::path::database_dir;
use atho_storage::settlement::ObserverReport;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const OBSERVER_IDENTITY_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct ObserverIdentityFile {
    version: u32,
    network: Network,
    observer_id: String,
    created_at_unix: u64,
    public_key_hex: String,
    secret_key_hex: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("atho-observer: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("init") => initialize(&args[1..]),
        Some("sign") => sign(&args[1..]),
        Some("help" | "--help" | "-h") | None => {
            usage();
            Ok(())
        }
        Some(command) => Err(format!("unknown command '{command}'")),
    }
}

fn initialize(args: &[String]) -> Result<(), String> {
    let network = selected_network(args)?;
    let observer_id = required(args, "--observer-id")?.to_string();
    validate_identifier(&observer_id)?;
    let network_group = required(args, "--network-group")?.to_string();
    validate_identifier(&network_group)?;
    let path = identity_path(args, network);
    if path.exists() {
        return Err(format!("identity already exists: {}", path.display()));
    }
    let keypair = falcon::generate().map_err(|err| err.to_string())?;
    let file = ObserverIdentityFile {
        version: OBSERVER_IDENTITY_VERSION,
        network,
        observer_id: observer_id.clone(),
        created_at_unix: unix_time(),
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
        secret_key_hex: hex::encode(keypair.secret_key.as_bytes()),
    };
    save_identity(&path, &file)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "identity_path": path,
            "observer_id": observer_id,
            "network_group": network_group,
            "network": network.id(),
            "public_key_hex": file.public_key_hex,
            "trusted_observer_entry": {
                "observer_id": file.observer_id,
                "network_group": network_group,
                "public_key_hex": file.public_key_hex,
            }
        }))
        .map_err(|err| err.to_string())?
    );
    Ok(())
}

fn sign(args: &[String]) -> Result<(), String> {
    let network = selected_network(args)?;
    let path = identity_path(args, network);
    let (identity, keypair) = load_identity(&path, network)?;
    let observed_at_unix = option(args, "--observed-at")
        .map(|value| parse_u64(value, "observed-at"))
        .transpose()?
        .unwrap_or_else(unix_time);
    let ttl = option(args, "--ttl")
        .map(|value| parse_u64(value, "ttl"))
        .transpose()?
        .unwrap_or(120)
        .clamp(10, 600);
    let report = ObserverReport {
        sequence: 0,
        report_version: 1,
        observed_at_unix,
        expires_at_unix: observed_at_unix.saturating_add(ttl),
        network,
        observer_id: identity.observer_id,
        txid: parse_hash48(required(args, "--txid")?)?,
        block_height: parse_u64(required(args, "--block-height")?, "block-height")?,
        block_hash: parse_hash48(required(args, "--block-hash")?)?,
        tip_height: parse_u64(required(args, "--tip-height")?, "tip-height")?,
        tip_hash: parse_hash48(required(args, "--tip-hash")?)?,
        chainwork: parse_chainwork(required(args, "--chainwork")?)?,
        conflict_observed: flag(args, "--conflict-observed"),
        reorg_guard_safe: !flag(args, "--reorg-guard-unsafe"),
        public_key: Vec::new(),
        signature: Vec::new(),
    };
    let report = sign_observer_report(report, &keypair)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
    );
    Ok(())
}

fn load_identity(
    path: &Path,
    network: Network,
) -> Result<(ObserverIdentityFile, FalconKeypair), String> {
    #[cfg(unix)]
    {
        let mode = fs::metadata(path)
            .map_err(|err| format!("cannot inspect observer identity {}: {err}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(String::from(
                "observer identity must not be readable or writable by group or other users",
            ));
        }
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("cannot read observer identity {}: {err}", path.display()))?;
    let file = serde_json::from_str::<ObserverIdentityFile>(&raw)
        .map_err(|err| format!("invalid observer identity {}: {err}", path.display()))?;
    if file.version != OBSERVER_IDENTITY_VERSION || file.network != network {
        return Err(String::from(
            "observer identity version or network mismatch",
        ));
    }
    validate_identifier(&file.observer_id)?;
    let public_key = FalconPublicKey::from_bytes(
        &hex::decode(&file.public_key_hex).map_err(|err| err.to_string())?,
    )
    .map_err(|err| err.to_string())?;
    let secret_key = FalconSecretKey::from_bytes(
        &hex::decode(&file.secret_key_hex).map_err(|err| err.to_string())?,
    )
    .map_err(|err| err.to_string())?;
    Ok((
        file,
        FalconKeypair {
            public_key,
            secret_key,
        },
    ))
}

fn save_identity(path: &Path, file: &ObserverIdentityFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let temporary = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut output = options.open(&temporary).map_err(|err| err.to_string())?;
    output
        .write_all(&serde_json::to_vec_pretty(file).map_err(|err| err.to_string())?)
        .map_err(|err| err.to_string())?;
    output.write_all(b"\n").map_err(|err| err.to_string())?;
    output.sync_all().map_err(|err| err.to_string())?;
    fs::rename(&temporary, path).map_err(|err| err.to_string())?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| err.to_string())?;
    Ok(())
}

fn selected_network(args: &[String]) -> Result<Network, String> {
    let network = match option(args, "--network") {
        Some(value) => Network::parse(value).ok_or_else(|| format!("unknown network '{value}'"))?,
        None => Network::operator_default(),
    };
    network.operator_launch_allowed().map_err(str::to_string)?;
    Ok(network)
}

fn identity_path(args: &[String], network: Network) -> PathBuf {
    option(args, "--identity")
        .map(PathBuf::from)
        .unwrap_or_else(|| database_dir(network).join("settlement-observer-identity.json"))
}

fn parse_hash48(value: &str) -> Result<[u8; 48], String> {
    let bytes = hex::decode(value).map_err(|_| String::from("expected a 48-byte hex hash"))?;
    if bytes.len() != 48 {
        return Err(String::from("expected a 48-byte hex hash"));
    }
    let mut hash = [0u8; 48];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn parse_chainwork(value: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim_start_matches('0');
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(String::from("chainwork must be positive hex"));
    }
    let normalized = if trimmed.len().is_multiple_of(2) {
        trimmed.to_string()
    } else {
        format!("0{trimmed}")
    };
    let bytes = hex::decode(normalized).map_err(|_| String::from("chainwork must be hex"))?;
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(String::from("chainwork must contain 1-64 bytes"));
    }
    Ok(bytes)
}

fn validate_identifier(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-/".contains(&byte))
    {
        return Err(String::from("invalid observer identifier"));
    }
    Ok(())
}

fn parse_u64(value: &str, label: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("{label} must be an unsigned integer"))
}

fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == key)
        .map(|pair| pair[1].as_str())
}

fn required<'a>(args: &'a [String], key: &str) -> Result<&'a str, String> {
    option(args, key).ok_or_else(|| format!("missing {key}"))
}

fn flag(args: &[String], key: &str) -> bool {
    args.iter().any(|value| value == key)
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn usage() {
    println!(
        "{}",
        concat!(
            "atho-observer init --network NETWORK --observer-id ID --network-group GROUP ",
            "[--identity PATH]\n",
            "atho-observer sign --network NETWORK [--identity PATH] --txid HASH ",
            "--block-height N --block-hash HASH --tip-height N --tip-hash HASH ",
            "--chainwork HEX [--ttl SECS] [--conflict-observed] [--reorg-guard-unsafe]"
        )
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_network_parser_rejects_unknown_values() {
        let args = vec![String::from("--network"), String::from("not-a-network")];
        assert!(selected_network(&args).is_err());
    }

    #[test]
    fn observer_network_parser_accepts_explicit_regnet() {
        let args = vec![String::from("--network"), String::from("regnet")];
        assert_eq!(selected_network(&args).unwrap(), Network::Regnet);
    }

    #[test]
    fn observer_chainwork_parser_accepts_canonical_integer_hex() {
        assert_eq!(parse_chainwork("1").unwrap(), vec![1]);
        assert_eq!(parse_chainwork("000abc").unwrap(), vec![0x0a, 0xbc]);
        assert!(parse_chainwork("0").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn observer_identity_rejects_group_or_world_permissions() {
        let path = std::env::temp_dir().join(format!(
            "atho-observer-permissions-{}-{}.json",
            std::process::id(),
            unix_time()
        ));
        fs::write(&path, b"{}\n").expect("write fixture");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set permissions");
        let error = load_identity(&path, Network::Regnet).expect_err("permissions must fail");
        let _ = fs::remove_file(path);
        assert!(error.contains("group or other users"));
    }
}

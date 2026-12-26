// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Wallet utility for generating and inspecting Atho addresses offline.

use atho_core::address::{
    address_checksum, address_typo_check, decode_payment_address_auto,
    hashed_public_key_from_digest, slh_address_checksum_bytes, slh_commitment_from_locking_script,
    AuthorizationProfile,
};
use atho_core::constants::ADDRESS_CHECKSUM_BASE56_CHARS;
use atho_core::network::Network;
use atho_wallet::hd::WalletSeed;
use atho_wallet::mnemonic::MnemonicPhrase;
use atho_wallet::wallet::{Wallet, WalletAddress, WalletProfile};
use zeroize::{Zeroize, Zeroizing};

/// Entrypoint for the address utility binary.
fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

/// Dispatches to the selected address utility subcommand.
fn run() -> Result<(), String> {
    let args = Zeroizing::new(std::env::args().skip(1).collect::<Vec<String>>());
    match args.first().map(String::as_str) {
        Some("inspect") => inspect_address(&args[1..]),
        Some("generate") => generate_addresses(&args[1..]),
        Some("--help") | Some("-h") => {
            print_usage();
            Ok(())
        }
        _ => generate_addresses(&args),
    }
}

/// Generates receive or change addresses from a seed or mnemonic.
fn generate_addresses(args: &[String]) -> Result<(), String> {
    if matches!(
        args.first().map(String::as_str),
        Some("--help") | Some("-h")
    ) {
        print_usage();
        return Ok(());
    }
    let opts = parse_generate_options(args)?;
    let mut wallet = match (&opts.seed_hex, &opts.phrase) {
        (Some(seed_hex), None) => {
            let mut wallet = Wallet::from_seed(WalletSeed(parse_seed_hex(seed_hex)?), opts.network);
            wallet.select_profile(opts.profile);
            wallet
        }
        (None, Some(phrase)) => {
            let mnemonic = MnemonicPhrase::parse(phrase).map_err(|err| err.to_string())?;
            Wallet::from_mnemonic_with_profile(
                mnemonic,
                &opts.passphrase,
                opts.network,
                opts.profile,
            )
        }
        _ => return Err("provide exactly one of --seed-hex or --phrase".to_string()),
    };

    for index in 0..opts.count {
        let address = if opts.change {
            wallet.try_checkout_change_address_with_label(None)
        } else {
            wallet.try_checkout_receive_address_with_label(None)
        };
        print_address(index, &address.map_err(|error| error.to_string())?)?;
    }
    Ok(())
}

/// Decodes an address and prints the derived fields for inspection.
fn inspect_address(args: &[String]) -> Result<(), String> {
    let address = args
        .first()
        .ok_or_else(|| "usage: atho-address inspect <address>".to_string())?;
    let decoded = decode_payment_address_auto(address).map_err(|err| err.to_string())?;
    let prefix = address
        .chars()
        .next()
        .ok_or_else(|| "address is empty".to_string())?;
    let body = &address[1..address.len().saturating_sub(ADDRESS_CHECKSUM_BASE56_CHARS)];
    let checksum = match decoded.profile {
        AuthorizationProfile::StandardFalcon512 => address_checksum(prefix, body),
        AuthorizationProfile::HashSlhDsaShake128s => {
            let commitment = slh_commitment_from_locking_script(&decoded.locking_script)
                .ok_or_else(|| "invalid Hash locking script".to_string())?;
            slh_address_checksum_bytes(decoded.network, &commitment)
        }
    };
    println!("base56_address={address}");
    println!("network={}", decoded.network.id());
    println!("visible_prefix={prefix}");
    println!("authorization_profile={:?}", decoded.profile);
    println!("locking_script={}", hex::encode(&decoded.locking_script));
    if let Some(digest) =
        atho_core::address::payment_digest_from_locking_script(&decoded.locking_script)
    {
        println!("payment_digest={}", hex::encode(digest));
        println!(
            "hashed_public_key={}",
            hashed_public_key_from_digest(decoded.network, &digest)
        );
    }
    println!("checksum={}", hex::encode(checksum));
    println!(
        "typo_check={}",
        address_typo_check(address).map_err(|err| err.to_string())?
    );
    println!("body={body}");
    Ok(())
}

/// Prints a generated address after verifying its derived fields round-trip.
fn print_address(index: usize, address: &WalletAddress) -> Result<(), String> {
    let decoded = decode_payment_address_auto(&address.address).map_err(|err| err.to_string())?;
    if decoded.locking_script != address.locking_script {
        return Err("address locking-script verification failed".to_string());
    }
    if decoded.network != address.network {
        return Err("address network verification failed".to_string());
    }

    println!("address[{index}]");
    println!("  base56_address={}", address.address);
    println!("  network={}", address.network.id());
    println!("  visible_prefix={}", address.visible_prefix);
    println!("  authorization_profile={:?}", decoded.profile);
    println!("  path={:?}", address.path);
    println!("  hashed_public_key={}", address.hashed_public_key);
    println!("  public_key={}", hex::encode(&address.public_key));
    println!("  payment_digest={}", hex::encode(address.payment_digest));
    println!("  checksum={}", hex::encode(address.checksum));
    println!("  locking_script={}", hex::encode(&address.locking_script));
    println!(
        "  typo_check={}",
        address_typo_check(&address.address).map_err(|err| err.to_string())?
    );
    Ok(())
}

/// Parses generation flags into a typed option bundle.
fn parse_generate_options(args: &[String]) -> Result<GenerateOptions, String> {
    let mut opts = GenerateOptions {
        network: default_network(),
        phrase: None,
        passphrase: String::new(),
        seed_hex: None,
        count: 1,
        change: false,
        profile: WalletProfile::StandardFalcon512,
    };

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "mainnet" => {
                opts.network = Network::Mainnet;
                i += 1;
            }
            "testnet" => {
                opts.network = Network::Testnet;
                i += 1;
            }
            "regnet" | "regtest" => {
                opts.network = Network::Regnet;
                i += 1;
            }
            "--network" | "-n" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing network value".to_string())?;
                opts.network =
                    parse_network(value).ok_or_else(|| format!("invalid network {value}"))?;
                i += 2;
            }
            "--phrase" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing phrase value".to_string())?;
                opts.phrase = Some(value.clone());
                i += 2;
            }
            "--passphrase" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing passphrase value".to_string())?;
                opts.passphrase = value.clone();
                i += 2;
            }
            "--seed-hex" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing seed hex value".to_string())?;
                opts.seed_hex = Some(value.clone());
                i += 2;
            }
            "--count" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing count value".to_string())?;
                opts.count = value
                    .parse::<usize>()
                    .map_err(|_| "invalid count".to_string())?;
                i += 2;
            }
            "--change" => {
                opts.change = true;
                i += 1;
            }
            "--profile" | "--wallet-type" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "missing wallet profile".to_string())?;
                opts.profile = match value.trim().to_ascii_lowercase().as_str() {
                    "lattice" | "standard" | "falcon512" | "falcon-512" => {
                        WalletProfile::StandardFalcon512
                    }
                    "hash" | "slh" | "slh_dsa" | "slh-dsa-shake-128s" => {
                        WalletProfile::HashSlhDsaShake128s
                    }
                    _ => return Err("wallet profile must be standard or slh".to_string()),
                };
                i += 2;
            }
            "--receive" => {
                opts.change = false;
                i += 1;
            }
            value => {
                return Err(format!("unrecognized argument {value}"));
            }
        }
    }

    if opts.seed_hex.is_none() && opts.phrase.is_none() {
        return Err("provide --seed-hex or --phrase".to_string());
    }
    if opts.count == 0 {
        return Err("count must be at least 1".to_string());
    }

    Ok(opts)
}

fn parse_seed_hex(seed_hex: &str) -> Result<[u8; 32], String> {
    let bytes = Zeroizing::new(hex::decode(seed_hex).map_err(|err| err.to_string())?);
    if bytes.len() != 32 {
        return Err("seed hex must be exactly 32 bytes".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn parse_network(value: &str) -> Option<Network> {
    match value {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "regnet" | "regtest" => Some(Network::Regnet),
        "prunetest" | "prune-test" | "prune_test" => Some(Network::Prunetest),
        _ => None,
    }
}

fn default_network() -> Network {
    match std::env::var("ATHO_NETWORK")
        .unwrap_or_else(|_| String::from("mainnet"))
        .as_str()
    {
        "testnet" => Network::Testnet,
        "regnet" | "regtest" => Network::Regnet,
        "prunetest" | "prune-test" | "prune_test" => Network::Prunetest,
        _ => Network::Mainnet,
    }
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!(
        "  atho-address generate [mainnet|testnet|regnet|prunetest] --seed-hex <hex> [--count N] [--change]"
    );
    eprintln!(
        "  atho-address generate [mainnet|testnet|regnet|prunetest] --phrase <mnemonic> [--profile standard|slh] [--passphrase <text>] [--count N] [--change]"
    );
    eprintln!("  atho-address inspect <address>");
}

struct GenerateOptions {
    network: Network,
    phrase: Option<String>,
    passphrase: String,
    seed_hex: Option<String>,
    count: usize,
    change: bool,
    profile: WalletProfile,
}

impl std::fmt::Debug for GenerateOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GenerateOptions(<redacted>)")
    }
}

impl Drop for GenerateOptions {
    fn drop(&mut self) {
        self.phrase.zeroize();
        self.passphrase.zeroize();
        self.seed_hex.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_address_options_redact_seed_and_passphrase() {
        let seed = "39".repeat(32);
        let options = parse_generate_options(&[
            "regnet".into(),
            "--seed-hex".into(),
            seed.clone(),
            "--passphrase".into(),
            "synthetic-private-passphrase".into(),
        ])
        .unwrap();
        let rendered = format!("{options:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&seed));
        assert!(!rendered.contains("synthetic-private-passphrase"));
        assert!(std::mem::needs_drop::<GenerateOptions>());
        for bytes in [0, 1, 31, 33, 64] {
            assert!(parse_seed_hex(&"39".repeat(bytes)).is_err());
        }
        assert_eq!(parse_seed_hex(&seed).unwrap(), [0x39; 32]);
    }

    #[test]
    fn parse_network_accepts_prunetest() {
        assert_eq!(parse_network("prunetest"), Some(Network::Prunetest));
        assert_eq!(parse_network("prune-test"), Some(Network::Prunetest));
    }

    #[test]
    fn parse_generate_options_accepts_change_count_and_network() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let options = parse_generate_options(&[
            String::from("--network"),
            String::from("regnet"),
            String::from("--phrase"),
            String::from(phrase),
            String::from("--count"),
            String::from("3"),
            String::from("--change"),
        ])
        .expect("parse generate options");
        assert_eq!(options.network, Network::Regnet);
        assert_eq!(options.count, 3);
        assert!(options.change);
        assert_eq!(options.phrase.as_deref(), Some(phrase));
    }

    #[test]
    fn parse_generate_options_requires_seed_or_phrase() {
        let err = parse_generate_options(&[String::from("--network"), String::from("mainnet")])
            .expect_err("missing seed material should fail");
        assert!(err.contains("provide --seed-hex or --phrase"));
    }

    #[test]
    fn parse_generate_options_accepts_slh_profile() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let options = parse_generate_options(&[
            String::from("regnet"),
            String::from("--phrase"),
            String::from(phrase),
            String::from("--profile"),
            String::from("slh"),
        ])
        .expect("parse Hash address options");
        assert_eq!(options.profile, WalletProfile::HashSlhDsaShake128s);
    }
}

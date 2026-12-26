// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Headless wallet utility for creating, restoring, and issuing Atho addresses.

use atho_core::address::{address_typo_check, decode_payment_address};
use atho_core::constants::{
    atoms_per_atho_for_network, DECIMALS, DEFAULT_WALLET_MIN_CONFIRMATIONS, DUST_RELAY_VALUE_ATOMS,
    NORMAL_TX_VALID_AFTER_CONFIRMATIONS,
};
use atho_core::crypto::hash::sha3_256;
use atho_core::network::Network;
use atho_rpc::request::RpcRequest;
use atho_rpc::response::{MempoolSpentInput, NodeStatus, RpcResponse};
use atho_rpc::transport::RpcClient;
use atho_storage::path::rpc_cookie_path;
use atho_storage::utxo::UtxoEntry;
use atho_wallet::hardware_signer::{
    request_from_qr_frames, response_from_qr_frames, HardwareSigningRequest,
    HardwareSigningResponse,
};
use atho_wallet::hd::AddressKind;
use atho_wallet::message::verify_signed_message;
use atho_wallet::mnemonic::{MnemonicLength, MnemonicPhrase};
use atho_wallet::payment_uri::{format_atho_amount, PaymentUri};
use atho_wallet::psat::Psat;
use atho_wallet::wallet::datafile::{WalletEncryptionMode, WalletFileLock};
use atho_wallet::wallet::{
    payment_digest_policy_warning, Wallet, WalletAddress, WalletBuiltSpend, WalletProfile,
    WalletSpendBatchPlan, WalletSpendBuildError, WalletSpendRecipient, WalletSpendRequest,
    WalletSpendUtxo, WalletUnsignedSpend,
};
use getrandom::getrandom;
use std::collections::{BTreeMap, HashSet};
use std::convert::TryInto;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_HEADLESS_DISCOVERY_LIMIT: usize = 16;

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Zeroizing::new(std::env::args().skip(1).collect::<Vec<String>>());
    run_with_args(&args)
}

fn run_with_args(args: &[String]) -> Result<(), String> {
    let offline = args.iter().any(|arg| arg == "--offline");
    let filtered = Zeroizing::new(
        args.iter()
            .filter(|arg| arg.as_str() != "--offline")
            .cloned()
            .collect::<Vec<_>>(),
    );
    let args = filtered.as_slice();
    let command = args.first().map(String::as_str);
    if offline
        && matches!(
            command,
            Some(
                "balance"
                    | "getbalance"
                    | "list-utxos"
                    | "listunspent"
                    | "send"
                    | "sendtoaddress"
                    | "sendmany"
                    | "create-psat"
                    | "broadcast-psat"
            )
        )
    {
        return Err("offline mode blocks every command that can contact an RPC node".to_string());
    }
    match command {
        Some("create") => create_wallet(&args[1..]),
        Some("restore") => restore_wallet(&args[1..]),
        Some("backup") | Some("backupwallet") => transfer_encrypted_wallet(&args[1..], "backed_up"),
        Some("restore-file") | Some("restorewallet") => {
            transfer_encrypted_wallet(&args[1..], "restored")
        }
        Some("verify-backup") => verify_wallet_backup(&args[1..]),
        Some("inspect") => inspect_wallet(&args[1..]),
        Some("info") | Some("getwalletinfo") => wallet_info(&args[1..]),
        Some("select-profile") => select_profile(&args[1..]),
        Some("balance") | Some("getbalance") => wallet_balance(&args[1..]),
        Some("list") | Some("listaddresses") => list_addresses(&args[1..]),
        Some("list-utxos") | Some("listunspent") => list_utxos(&args[1..]),
        Some("show-mnemonic") | Some("dumpmnemonic") => show_mnemonic(&args[1..]),
        Some("receive") | Some("getnewaddress") => {
            issue_addresses(&args[1..], AddressCommand::Receive)
        }
        Some("change") | Some("getrawchangeaddress") => {
            issue_addresses(&args[1..], AddressCommand::Change)
        }
        Some("send") | Some("sendtoaddress") | Some("sendmany") => send_funds(&args[1..]),
        Some("create-psat") => create_psat(&args[1..]),
        Some("analyze-psat") => analyze_psat(&args[1..]),
        Some("sign-psat") => sign_psat(&args[1..], offline),
        Some("combine-psat") => combine_psat(&args[1..]),
        Some("finalize-psat") => finalize_psat(&args[1..]),
        Some("broadcast-psat") => broadcast_psat(&args[1..]),
        Some("hardware-request") => hardware_request(&args[1..]),
        Some("hardware-sign") => hardware_sign(&args[1..], offline),
        Some("hardware-apply") => hardware_apply(&args[1..]),
        Some("hardware-qr-export") => hardware_qr_export(&args[1..]),
        Some("hardware-qr-import") => hardware_qr_import(&args[1..]),
        Some("sign-message") | Some("signmessage") => sign_message(&args[1..]),
        Some("verify-message") | Some("verifymessage") => verify_message(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print_usage();
            Ok(())
        }
        Some(value) => Err(format!("unknown subcommand {value}")),
    }
}

fn create_wallet(args: &[String]) -> Result<(), String> {
    let opts = parse_create_options(args)?;
    if opts.output_path.exists() {
        return Err(format!(
            "wallet output already exists: {}",
            opts.output_path.display()
        ));
    }
    let _wallet_lock = WalletFileLock::acquire(&opts.output_path).map_err(|err| err.to_string())?;
    let password = resolve_wallet_password(&opts.password, opts.allow_plaintext, opts.network)?;
    let mut entropy = Zeroizing::new(vec![0u8; opts.mnemonic_length.entropy_bytes()]);
    getrandom(entropy.as_mut_slice()).map_err(|_| "failed to gather wallet entropy".to_string())?;
    let mnemonic = MnemonicPhrase::from_entropy(entropy.as_slice(), opts.mnemonic_length)
        .map_err(|err| err.to_string())?;
    let wallet = Wallet::from_mnemonic_with_scope_and_progress(
        mnemonic.clone(),
        &opts.passphrase,
        opts.network,
        opts.profile,
        opts.single_profile,
        |_, _| {},
    );
    save_wallet_and_report(
        &wallet,
        mnemonic.as_sentence().as_str(),
        &opts.output_path,
        &password,
        "created",
    )
}

fn restore_wallet(args: &[String]) -> Result<(), String> {
    let opts = parse_restore_options(args)?;
    if opts.output_path.exists() {
        return Err(format!(
            "wallet output already exists: {}",
            opts.output_path.display()
        ));
    }
    let _wallet_lock = WalletFileLock::acquire(&opts.output_path).map_err(|err| err.to_string())?;
    let password = resolve_wallet_password(&opts.password, opts.allow_plaintext, opts.network)?;
    let mnemonic = MnemonicPhrase::parse(&opts.phrase).map_err(|err| err.to_string())?;
    let wallet = Wallet::from_mnemonic_with_scope_and_progress(
        mnemonic.clone(),
        &opts.passphrase,
        opts.network,
        opts.profile,
        opts.single_profile,
        |_, _| {},
    );
    save_wallet_and_report(
        &wallet,
        mnemonic.as_sentence().as_str(),
        &opts.output_path,
        &password,
        "restored",
    )
}

fn transfer_encrypted_wallet(args: &[String], action: &str) -> Result<(), String> {
    let opts = parse_encrypted_file_transfer_options(args, action)?;
    let _wallet_lock = WalletFileLock::acquire(&opts.output_path).map_err(|err| err.to_string())?;
    let password = opts.password.resolve_optional()?;
    if password.is_empty() {
        return Err("encrypted wallet password is required".to_string());
    }
    let wallet =
        Wallet::restore_encrypted_datafile(&opts.source_path, &opts.output_path, &password)
            .map_err(|err| err.to_string())?;
    if !opts.output_path.is_file() {
        return Err(format!(
            "wallet transfer completed without a visible destination file: {}",
            opts.output_path.display()
        ));
    }
    let source_path = opts
        .source_path
        .canonicalize()
        .unwrap_or(opts.source_path.clone());
    let output_path = opts
        .output_path
        .canonicalize()
        .unwrap_or(opts.output_path.clone());
    let wallet_bytes = fs::metadata(&output_path)
        .map_err(|err| format!("failed to inspect saved wallet backup: {err}"))?
        .len();
    println!("wallet_{action}=true");
    println!("source_path={}", source_path.display());
    println!("wallet_path={}", output_path.display());
    println!("wallet_bytes={wallet_bytes}");
    println!("network={}", wallet.network.id());
    println!("wallet_mode={}", wallet.profile_scope_label());
    println!(
        "wallet_fingerprint={}",
        hex::encode(wallet.wallet_fingerprint())
    );
    println!("encryption=password_aes256_gcm");
    Ok(())
}

fn verify_wallet_backup(args: &[String]) -> Result<(), String> {
    let opts = parse_wallet_access_options(args, "verify-backup")?;
    let password = opts.password.resolve_optional()?;
    if password.is_empty() {
        return Err("encrypted wallet password is required".to_string());
    }
    let wallet = Wallet::verify_encrypted_datafile(&opts.wallet_path, &password)
        .map_err(|err| err.to_string())?;
    println!("backup_valid=true");
    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!(
        "wallet_fingerprint={}",
        hex::encode(wallet.wallet_fingerprint())
    );
    Ok(())
}

fn save_wallet_and_report(
    wallet: &Wallet,
    mnemonic_sentence: &str,
    output_path: &Path,
    password: &str,
    action: &str,
) -> Result<(), String> {
    let preview = wallet
        .receive_addresses(1)
        .into_iter()
        .next()
        .ok_or_else(|| "wallet did not expose a preview receive address".to_string())?;
    atho_wallet::wallet::datafile::save_new_wallet(wallet, password, output_path)
        .map_err(|err| err.to_string())?;
    println!("wallet_{action}=true");
    println!("wallet_path={}", output_path.display());
    println!("network={}", wallet.network.id());
    println!("wallet_mode={}", wallet.profile_scope_label());
    println!("encryption={}", encryption_label(password));
    println!(
        "mnemonic_word_count={}",
        mnemonic_sentence.split_whitespace().count()
    );
    println!("mnemonic={mnemonic_sentence}");
    print_single_address("preview_receive_address", &preview);
    Ok(())
}

fn inspect_wallet(args: &[String]) -> Result<(), String> {
    let wallet_path = parse_wallet_path_arg(args)?;
    let metadata = Wallet::inspect_datafile(&wallet_path).map_err(|err| err.to_string())?;
    println!("wallet_path={}", wallet_path.display());
    println!("network={}", metadata.network.id());
    println!(
        "encryption={}",
        match metadata.encryption_mode {
            WalletEncryptionMode::Plaintext => "plaintext",
            WalletEncryptionMode::PasswordAes256Gcm => "password_aes256_gcm",
        }
    );
    Ok(())
}

fn select_profile(args: &[String]) -> Result<(), String> {
    let profile = parse_wallet_profile(
        args.first()
            .ok_or("select-profile requires lattice or hash")?,
    )?;
    let opts = parse_wallet_access_options(&args[1..], "select-profile")?;
    let _lock = WalletFileLock::acquire(&opts.wallet_path).map_err(|err| err.to_string())?;
    let password = opts.password.resolve_optional()?;
    let mut wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    if !wallet.select_profile(profile) {
        return Err("this wallet is restricted to its original single profile".into());
    }
    wallet
        .save_to_datafile(&opts.wallet_path, &password)
        .map_err(|err| err.to_string())?;
    println!("active_profile={}", wallet.profile.display_name());
    Ok(())
}

fn wallet_info(args: &[String]) -> Result<(), String> {
    let opts = parse_wallet_access_options(args, "info")?;
    let password = opts.password.resolve_optional()?;
    let metadata = Wallet::inspect_datafile(&opts.wallet_path).map_err(|err| err.to_string())?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let (next_receive_index, next_change_index) = wallet.next_indices();
    println!("active_profile={}", wallet.profile.display_name());
    println!(
        "supported_profiles={}",
        if wallet.is_single_profile() {
            if wallet.profile == WalletProfile::StandardFalcon512 {
                "lattice"
            } else {
                "hash"
            }
        } else {
            "lattice,hash"
        }
    );
    let (queued_receive, queued_change) = wallet.keypool_depths();
    let (highest_reserved_receive, highest_reserved_change) = wallet.highest_reserved_indices();
    let (highest_generated_receive, highest_generated_change) = wallet.highest_generated_indices();
    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", metadata.network.id());
    println!(
        "encryption={}",
        encryption_mode_label(metadata.encryption_mode)
    );
    println!("mnemonic_present={}", wallet.mnemonic_phrase().is_some());
    println!("generated_receive_count={}", wallet.snapshot.receive_count);
    println!("generated_change_count={}", wallet.snapshot.change_count);
    println!("next_receive_index={next_receive_index}");
    println!("next_change_index={next_change_index}");
    println!("queued_receive_addresses={queued_receive}");
    println!("queued_change_addresses={queued_change}");
    println!(
        "highest_reserved_receive_index={}",
        format_optional_u32(highest_reserved_receive)
    );
    println!(
        "highest_reserved_change_index={}",
        format_optional_u32(highest_reserved_change)
    );
    println!(
        "highest_generated_receive_index={}",
        format_optional_u32(highest_generated_receive)
    );
    println!(
        "highest_generated_change_index={}",
        format_optional_u32(highest_generated_change)
    );
    if let Some(address) = wallet.receive_addresses(1).into_iter().next() {
        print_single_address("preview_receive_address", &address);
    }
    if let Some(address) = wallet.change_addresses(1).into_iter().next() {
        print_single_address("preview_change_address", &address);
    }
    Ok(())
}

fn wallet_balance(args: &[String]) -> Result<(), String> {
    let opts = parse_wallet_query_options(args, "balance")?;
    let password = opts.password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let rpc = connect_wallet_rpc(wallet.network, &opts.rpc)?;
    let scan = scan_wallet_utxos(
        &wallet,
        &rpc.client,
        &rpc.rpc_address,
        opts.discovery_limit,
        opts.min_confirmations,
    )?;
    let summary = scan.balance_summary();

    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!("rpc_address={}", rpc.rpc_address);
    println!("block_count={}", scan.status.block_count);
    println!("headers_synced={}", scan.status.headers_synced);
    println!(
        "safe_to_serve={}",
        scan.status.network_diagnostics.safe_to_serve
    );
    println!("peer_count={}", scan.status.network_diagnostics.peer_count);
    println!("discovery_limit={}", opts.discovery_limit);
    println!("tracked_address_count={}", scan.addresses.len());
    println!("owned_utxo_count={}", scan.entries.len());
    println!("spendable_utxo_count={}", summary.spendable_utxo_count);
    println!("reserved_utxo_count={}", summary.reserved_utxo_count);
    println!("min_confirmations={}", opts.min_confirmations);
    println!("total_atoms={}", summary.total_atoms);
    println!(
        "total_atho={}",
        format_atoms_decimal(wallet.network, summary.total_atoms)
    );
    println!("spendable_atoms={}", summary.spendable_atoms);
    println!(
        "spendable_atho={}",
        format_atoms_decimal(wallet.network, summary.spendable_atoms)
    );
    println!("reserved_atoms={}", summary.reserved_atoms);
    println!(
        "reserved_atho={}",
        format_atoms_decimal(wallet.network, summary.reserved_atoms)
    );
    println!("pending_atoms={}", summary.pending_atoms);
    println!(
        "pending_atho={}",
        format_atoms_decimal(wallet.network, summary.pending_atoms)
    );
    Ok(())
}

fn list_utxos(args: &[String]) -> Result<(), String> {
    let opts = parse_wallet_query_options(args, "list-utxos")?;
    let password = opts.password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let rpc = connect_wallet_rpc(wallet.network, &opts.rpc)?;
    let scan = scan_wallet_utxos(
        &wallet,
        &rpc.client,
        &rpc.rpc_address,
        opts.discovery_limit,
        opts.min_confirmations,
    )?;

    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!("rpc_address={}", rpc.rpc_address);
    println!("block_count={}", scan.status.block_count);
    println!("utxo_count={}", scan.entries.len());
    println!("min_confirmations={}", opts.min_confirmations);
    for (index, entry) in scan.entries.iter().enumerate() {
        println!("utxo[{index}]");
        println!("  txid={}", hex::encode(entry.utxo.txid));
        println!("  vout={}", entry.utxo.output_index);
        println!("  address={}", entry.address.address);
        println!(
            "  typo_check={}",
            address_typo_check(&entry.address.address).map_err(|err| err.to_string())?
        );
        println!("  value_atoms={}", entry.utxo.value_atoms);
        println!(
            "  value_atho={}",
            format_atoms_decimal(wallet.network, entry.utxo.value_atoms)
        );
        println!("  confirmations={}", entry.confirmations);
        println!("  created_height={}", entry.utxo.created_height);
        println!("  coinbase={}", entry.utxo.is_coinbase);
        println!("  reserved={}", entry.reserved);
        println!("  spendable={}", entry.spendable);
    }
    Ok(())
}

fn create_psat(args: &[String]) -> Result<(), String> {
    let opts = parse_send_options(args)?;
    let _wallet_lock =
        WalletFileLock::acquire(&opts.access.wallet_path).map_err(|err| err.to_string())?;
    let output_path = opts
        .psat_output
        .as_ref()
        .ok_or_else(|| "create-psat requires --out <transaction.psat>".to_string())?;
    let password = opts.access.password.resolve_optional()?;
    let mut wallet = Wallet::load_from_datafile(&opts.access.wallet_path, &password)
        .map_err(|err| err.to_string())?;
    let rpc = connect_wallet_rpc(wallet.network, &opts.access.rpc)?;
    let scan = scan_wallet_utxos(
        &wallet,
        &rpc.client,
        &rpc.rpc_address,
        opts.access.discovery_limit,
        opts.access.min_confirmations,
    )?;
    let recipients = build_send_recipients(wallet.network, &opts.recipients)?;
    print_send_address_checks(&opts)?;
    print_payment_policy_warnings(wallet.network, &recipients, opts.change_address.as_deref());
    if opts.input_refs.is_empty() && recipients.len() == 1 {
        let candidates = select_wallet_inputs(&scan, &[])?;
        let plan = wallet
            .plan_single_recipient_batches(
                &candidates,
                recipients[0].clone(),
                opts.include_tip_in_total,
                opts.tip_rate_atoms_per_vbyte,
            )
            .map_err(|err| format!("failed to plan PSAT spend: {err}"))?;
        if plan.chunks.len() > 1 {
            return export_wallet_spend_batch_psats(
                &mut wallet,
                &opts,
                plan,
                &password,
                scan.status.block_count,
                output_path,
                &rpc.client,
            );
        }
    }
    let preview_change = preview_change_targets(&wallet, &opts)?;
    let preview =
        auto_build_unsigned_wallet_spend(&wallet, &scan, &recipients, &opts, &preview_change)?;
    let finalized = if !preview.unsigned.change_used || opts.change_address.is_some() {
        preview
    } else {
        let final_change = finalize_change_targets(&mut wallet, &opts, true)?;
        let request = build_wallet_spend_request(
            &preview.selected,
            &recipients,
            opts.include_tip_in_total,
            opts.tip_rate_atoms_per_vbyte,
            opts.transaction_version,
            opts.lock_time,
            &final_change,
        );
        let unsigned = wallet
            .build_unsigned_payment_transaction(request)
            .map_err(|err| format!("failed to finalize unsigned transaction: {err}"))?;
        wallet
            .save_to_datafile(&opts.access.wallet_path, &password)
            .map_err(|err| format!("failed to persist reserved change address: {err}"))?;
        UnsignedSpendAttempt {
            selected: preview.selected,
            unsigned,
        }
    };
    let previous_transactions = fetch_previous_transactions(&rpc.client, &finalized.selected)?;
    let psat = Psat::from_unsigned_spend_with_prevouts(
        &wallet,
        finalized.unsigned,
        &finalized.selected,
        previous_transactions,
        scan.status.block_count,
    )
    .map_err(|err| format!("failed to create PSAT: {err}"))?;
    psat.write_read_only(output_path)
        .map_err(|err| format!("failed to write PSAT: {err}"))?;
    print_psat_summary(&psat, Some(output_path))?;
    println!("next_step=move the PSAT to an offline device and run sign-psat --offline");
    Ok(())
}

fn export_wallet_spend_batch_psats(
    wallet: &mut Wallet,
    opts: &SendOptions,
    plan: WalletSpendBatchPlan,
    password: &str,
    reference_height: u64,
    output_path: &Path,
    rpc: &RpcClient,
) -> Result<(), String> {
    let paths = (0..plan.chunks.len())
        .map(|index| numbered_psat_path(output_path, index, plan.chunks.len()))
        .collect::<Vec<_>>();
    if let Some(existing) = paths.iter().find(|path| path.exists()) {
        return Err(format!(
            "PSAT output already exists: {}",
            existing.display()
        ));
    }
    let final_needs_change = plan
        .chunks
        .last()
        .is_some_and(|chunk| chunk.change_required);
    let final_change = if final_needs_change {
        let targets = finalize_change_targets(wallet, opts, true)?;
        wallet
            .save_to_datafile(&opts.access.wallet_path, password)
            .map_err(|err| format!("failed to persist reserved change address: {err}"))?;
        targets
    } else {
        ChangeTargets::default()
    };
    let empty_change = ChangeTargets::default();
    println!("psat_batch_count={}", plan.chunks.len());
    for (index, (chunk, path)) in plan.chunks.iter().zip(&paths).enumerate() {
        let use_change = index + 1 == plan.chunks.len() && chunk.change_required;
        let request = build_wallet_spend_request(
            &chunk.selected_utxos,
            std::slice::from_ref(&chunk.recipient),
            opts.include_tip_in_total,
            opts.tip_rate_atoms_per_vbyte,
            opts.transaction_version,
            opts.lock_time.wrapping_add(index as u32),
            if use_change {
                &final_change
            } else {
                &empty_change
            },
        );
        let unsigned = wallet
            .build_unsigned_payment_transaction(request)
            .map_err(|err| format!("failed to build PSAT part {}: {err}", index + 1))?;
        let previous_transactions = fetch_previous_transactions(rpc, &chunk.selected_utxos)?;
        let psat = Psat::from_unsigned_spend_with_prevouts(
            wallet,
            unsigned,
            &chunk.selected_utxos,
            previous_transactions,
            reference_height,
        )
        .map_err(|err| format!("failed to create PSAT part {}: {err}", index + 1))?;
        psat.write_read_only(path)
            .map_err(|err| format!("failed to write PSAT part {}: {err}", index + 1))?;
        println!("psat_batch[{index}].path={}", path.display());
        println!(
            "psat_batch[{index}].requested_atoms={}",
            chunk.requested_amount_atoms
        );
        println!(
            "psat_batch[{index}].fee_atoms={}",
            psat.fee_atoms().map_err(|err| err.to_string())?
        );
    }
    println!("next_step=sign every numbered PSAT offline, then broadcast each signed part");
    Ok(())
}

fn numbered_psat_path(base: &Path, index: usize, total: usize) -> PathBuf {
    let parent = base.parent().unwrap_or_else(|| Path::new(""));
    let stem = base
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("transaction");
    let width = total.to_string().len().max(2);
    parent.join(format!(
        "{stem}-part-{part:0width$}-of-{total:0width$}.psat",
        part = index + 1
    ))
}

fn analyze_psat(args: &[String]) -> Result<(), String> {
    let input = parse_single_path_option(args, &["--input", "--psat"], "analyze-psat")?;
    let psat = Psat::read(&input).map_err(|err| err.to_string())?;
    print_psat_summary(&psat, Some(&input))
}

fn hardware_request(args: &[String]) -> Result<(), String> {
    let (input, output) = parse_input_output(args, "hardware-request")?;
    let psat = Psat::read(&input).map_err(|err| err.to_string())?;
    let request = HardwareSigningRequest::new(psat).map_err(|err| err.to_string())?;
    request.write_usb(&output).map_err(|err| err.to_string())?;
    println!("hardware_request={}", output.display());
    print_psat_summary(&request.psat, Some(&input))?;
    println!("next_step=review this transaction on the offline signer and approve its exact txid");
    Ok(())
}

fn hardware_sign(args: &[String], offline: bool) -> Result<(), String> {
    if !offline {
        return Err("hardware-sign requires --offline on the isolated signer".to_string());
    }
    let filtered = remove_named_option(args, "--approve-txid")?;
    let (wallet_path, input, output, password) = parse_psat_sign_options(&filtered)?;
    let approved = option_value(args, "--approve-txid")?
        .ok_or_else(|| "hardware-sign requires --approve-txid <reviewed txid>".to_string())?;
    let approved = parse_hash48(&approved)?;
    let wallet = Wallet::load_from_datafile(&wallet_path, &password.resolve_optional()?)
        .map_err(|err| err.to_string())?;
    let request = HardwareSigningRequest::read_usb(&input).map_err(|err| err.to_string())?;
    print_psat_summary(&request.psat, Some(&input))?;
    let response = request
        .sign(&wallet, approved)
        .map_err(|err| err.to_string())?;
    response.write_usb(&output).map_err(|err| err.to_string())?;
    println!("hardware_response={}", output.display());
    Ok(())
}

fn hardware_apply(args: &[String]) -> Result<(), String> {
    let request_path = option_value(args, "--request")?
        .map(PathBuf::from)
        .ok_or_else(|| "hardware-apply requires --request <request.ahwr>".to_string())?;
    let response_path = option_value(args, "--response")?
        .map(PathBuf::from)
        .ok_or_else(|| "hardware-apply requires --response <response.ahws>".to_string())?;
    let output = option_value(args, "--out")?
        .map(PathBuf::from)
        .ok_or_else(|| "hardware-apply requires --out <signed.psat>".to_string())?;
    let request = HardwareSigningRequest::read_usb(&request_path).map_err(|err| err.to_string())?;
    let response =
        HardwareSigningResponse::read_usb(&response_path).map_err(|err| err.to_string())?;
    let signed = response.apply(&request).map_err(|err| err.to_string())?;
    signed
        .write_read_only(&output)
        .map_err(|err| err.to_string())?;
    print_psat_summary(&signed, Some(&output))
}

fn hardware_qr_export(args: &[String]) -> Result<(), String> {
    let (input, output) = parse_input_output(args, "hardware-qr-export")?;
    let frames = if let Ok(request) = HardwareSigningRequest::read_usb(&input) {
        request.qr_frames().map_err(|err| err.to_string())?
    } else {
        HardwareSigningResponse::read_usb(&input)
            .and_then(|response| response.qr_frames())
            .map_err(|err| err.to_string())?
    };
    write_read_only_text(&output, &frames.join("\n"))?;
    println!("qr_frames={}", frames.len());
    println!("qr_text={}", output.display());
    Ok(())
}

fn hardware_qr_import(args: &[String]) -> Result<(), String> {
    let (input, output) = parse_input_output(args, "hardware-qr-import")?;
    let kind = option_value(args, "--kind")?
        .ok_or_else(|| "hardware-qr-import requires --kind request|response".to_string())?;
    let text = fs::read_to_string(&input).map_err(|err| err.to_string())?;
    let frames = text.lines().map(str::to_string).collect::<Vec<_>>();
    match kind.as_str() {
        "request" => request_from_qr_frames(&frames)
            .and_then(|request| request.write_usb(&output))
            .map_err(|err| err.to_string())?,
        "response" => response_from_qr_frames(&frames)
            .and_then(|response| response.write_usb(&output))
            .map_err(|err| err.to_string())?,
        _ => return Err("--kind must be request or response".to_string()),
    }
    println!("hardware_artifact={}", output.display());
    Ok(())
}

fn sign_psat(args: &[String], offline: bool) -> Result<(), String> {
    if !offline {
        eprintln!(
            "warning=wallet is network-enabled; Atho recommends sign-psat --offline on an isolated computer"
        );
    }
    let (wallet_path, input, output, password) = parse_psat_sign_options(args)?;
    let password = password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&wallet_path, &password).map_err(|err| err.to_string())?;
    let mut psat = Psat::read(&input).map_err(|err| err.to_string())?;
    let groups = psat
        .sign_with_wallet(&wallet)
        .map_err(|err| format!("PSAT signing failed: {err}"))?;
    psat.write_read_only(&output)
        .map_err(|err| format!("failed to write signed PSAT: {err}"))?;
    println!("signed_groups_added={groups}");
    print_psat_summary(&psat, Some(&output))
}

fn combine_psat(args: &[String]) -> Result<(), String> {
    let (inputs, output) = parse_psat_combine_options(args)?;
    let mut combined = Psat::read(&inputs[0]).map_err(|err| err.to_string())?;
    let mut added = 0usize;
    for input in &inputs[1..] {
        let other = Psat::read(input).map_err(|err| err.to_string())?;
        added = added.saturating_add(
            combined
                .combine(&other)
                .map_err(|err| format!("failed to combine {}: {err}", input.display()))?,
        );
    }
    combined
        .write_read_only(&output)
        .map_err(|err| format!("failed to write combined PSAT: {err}"))?;
    println!("signature_groups_added={added}");
    print_psat_summary(&combined, Some(&output))
}

fn finalize_psat(args: &[String]) -> Result<(), String> {
    let input = parse_single_path_option(args, &["--input", "--psat"], "finalize-psat")?;
    let psat = Psat::read(&input).map_err(|err| err.to_string())?;
    let transaction = psat
        .finalize_for_broadcast()
        .map_err(|err| format!("PSAT finalization failed: {err}"))?;
    println!("network={}", psat.network.id());
    println!("txid={}", hex::encode(transaction.txid()));
    println!("wtxid={}", hex::encode(transaction.wtxid()));
    println!(
        "fee_atoms={}",
        psat.fee_atoms().map_err(|err| err.to_string())?
    );
    println!("raw_tx_hex={}", hex::encode(transaction.full_bytes()));
    Ok(())
}

fn broadcast_psat(args: &[String]) -> Result<(), String> {
    let mut input = None;
    let mut rpc = RpcConnectionOptions::default();
    let mut index = 0usize;
    while index < args.len() {
        if consume_rpc_arg(args, &mut index, &mut rpc)? {
            continue;
        }
        match args[index].as_str() {
            "--input" | "--psat" => {
                input = Some(PathBuf::from(next_arg(args, index, "PSAT input")?));
                index += 2;
            }
            value if value.starts_with('-') => {
                return Err(format!("unrecognized argument {value}"))
            }
            value => {
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err("broadcast-psat accepts one PSAT input".to_string());
                }
                index += 1;
            }
        }
    }
    let input = input.ok_or_else(|| "broadcast-psat requires --input <signed.psat>".to_string())?;
    let psat = Psat::read(&input).map_err(|err| err.to_string())?;
    if rpc.network.is_some_and(|network| network != psat.network) {
        return Err("RPC network does not match the PSAT network".to_string());
    }
    let resolved = connect_wallet_rpc(psat.network, &rpc)?;
    let transaction = psat
        .finalize_for_broadcast()
        .map_err(|err| format!("PSAT finalization failed: {err}"))?;
    let fee_atoms = psat.fee_atoms().map_err(|err| err.to_string())?;
    let built = WalletBuiltSpend {
        transaction,
        fee_atoms,
        change_used: false,
    };
    let txid = submit_wallet_transaction(&resolved.client, &built)?;
    println!("submitted_txid={}", hex::encode(txid));
    println!("rpc_address={}", resolved.rpc_address);
    Ok(())
}

fn print_psat_summary(psat: &Psat, path: Option<&Path>) -> Result<(), String> {
    let summary = psat.summary().map_err(|err| err.to_string())?;
    if let Some(path) = path {
        println!("psat_path={}", path.display());
    }
    println!("network={}", summary.network.id());
    println!("txid={}", hex::encode(summary.txid));
    println!("inputs={}", summary.input_count);
    println!("outputs={}", summary.output_count);
    println!("input_atoms={}", summary.input_atoms);
    println!("output_atoms={}", summary.output_atoms);
    println!("fee_atoms={}", summary.fee_atoms);
    println!(
        "authenticated_prevouts={}/{}",
        summary.authenticated_input_count, summary.input_count
    );
    println!("signed_inputs={}", summary.signed_input_count);
    println!("complete={}", summary.complete);
    for (index, (address, amount)) in summary
        .output_addresses
        .iter()
        .zip(&summary.output_amounts)
        .enumerate()
    {
        println!("output[{index}].address={address}");
        println!(
            "output[{index}].typo_check={}",
            address_typo_check(address).map_err(|err| err.to_string())?
        );
        println!("output[{index}].amount_atoms={amount}");
    }
    Ok(())
}

fn send_funds(args: &[String]) -> Result<(), String> {
    let opts = parse_send_options(args)?;
    let _wallet_lock =
        WalletFileLock::acquire(&opts.access.wallet_path).map_err(|err| err.to_string())?;
    let password = opts.access.password.resolve_optional()?;
    let mut wallet = Wallet::load_from_datafile(&opts.access.wallet_path, &password)
        .map_err(|err| err.to_string())?;
    let rpc = connect_wallet_rpc(wallet.network, &opts.access.rpc)?;
    let scan = scan_wallet_utxos(
        &wallet,
        &rpc.client,
        &rpc.rpc_address,
        opts.access.discovery_limit,
        opts.access.min_confirmations,
    )?;
    let recipients = build_send_recipients(wallet.network, &opts.recipients)?;
    print_send_address_checks(&opts)?;
    print_payment_policy_warnings(wallet.network, &recipients, opts.change_address.as_deref());
    if opts.input_refs.is_empty() && recipients.len() == 1 {
        let candidates = select_wallet_inputs(&scan, &[])?;
        let plan = wallet
            .plan_single_recipient_batches(
                &candidates,
                recipients[0].clone(),
                opts.include_tip_in_total,
                opts.tip_rate_atoms_per_vbyte,
            )
            .map_err(|err| format!("failed to plan spend: {err}"))?;
        if plan.chunks.len() > 1 {
            return execute_wallet_spend_batch(&mut wallet, &rpc, &opts, plan, &password);
        }
    }
    let preview_change = preview_change_targets(&wallet, &opts)?;
    // Selection/preview must not perform expensive secret-key signing merely
    // to discard its witness when change is reserved. Dry-run still produces
    // one signed result, but never reserves or persists a change address.
    let preview_attempt =
        auto_build_unsigned_wallet_spend(&wallet, &scan, &recipients, &opts, &preview_change)?;
    let reserve_change =
        !opts.dry_run && preview_attempt.unsigned.change_used && opts.change_address.is_none();
    let final_change = if reserve_change {
        finalize_change_targets(&mut wallet, &opts, true)?
    } else {
        preview_change
    };
    let final_request = build_wallet_spend_request(
        &preview_attempt.selected,
        &recipients,
        opts.include_tip_in_total,
        opts.tip_rate_atoms_per_vbyte,
        opts.transaction_version,
        opts.lock_time,
        &final_change,
    );
    let built = wallet
        .build_signed_payment_transaction(final_request)
        .map_err(|err| format!("failed to finalize spend transaction: {err}"))?;
    if reserve_change {
        wallet
            .save_to_datafile(&opts.access.wallet_path, &password)
            .map_err(|err| format!("failed to persist wallet after reserving change: {err}"))?;
    }

    if opts.dry_run {
        print_wallet_built_spend(
            &opts.access.wallet_path,
            wallet.network,
            &rpc.rpc_address,
            "dry_run",
            &built,
        );
        return Ok(());
    }

    let submitted_txid = submit_wallet_transaction(&rpc.client, &built)?;
    print_wallet_built_spend(
        &opts.access.wallet_path,
        wallet.network,
        &rpc.rpc_address,
        "submitted",
        &built,
    );
    println!("submitted_txid={}", hex::encode(submitted_txid));
    Ok(())
}

fn execute_wallet_spend_batch(
    wallet: &mut Wallet,
    rpc: &ResolvedRpcConnection,
    opts: &SendOptions,
    plan: WalletSpendBatchPlan,
    password: &str,
) -> Result<(), String> {
    let final_needs_change = plan
        .chunks
        .last()
        .is_some_and(|chunk| chunk.change_required);
    let final_change = if final_needs_change {
        if opts.dry_run {
            preview_change_targets(wallet, opts)?
        } else {
            let targets = finalize_change_targets(wallet, opts, true)?;
            wallet
                .save_to_datafile(&opts.access.wallet_path, password)
                .map_err(|err| format!("failed to persist wallet after reserving change: {err}"))?;
            targets
        }
    } else {
        ChangeTargets::default()
    };

    eprintln!(
        "warning: payment requires {} independent transactions; partial confirmation is possible",
        plan.chunks.len()
    );
    println!("batch_count={}", plan.chunks.len());
    println!("batch_requested_atoms={}", plan.requested_amount_atoms);
    println!(
        "batch_estimated_fee_atoms={}",
        plan.estimated_total_fee_atoms
    );

    let mut built_spends = Vec::with_capacity(plan.chunks.len());
    let empty_change = ChangeTargets::default();
    let requests = plan
        .chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| {
            let change = if index + 1 == plan.chunks.len() && chunk.change_required {
                &final_change
            } else {
                &empty_change
            };
            build_wallet_spend_request(
                &chunk.selected_utxos,
                std::slice::from_ref(&chunk.recipient),
                opts.include_tip_in_total,
                opts.tip_rate_atoms_per_vbyte,
                opts.transaction_version,
                opts.lock_time,
                change,
            )
        })
        .collect::<Vec<_>>();
    let session = wallet
        .signing_session_for_requests(requests.iter(), Default::default())
        .map_err(|err| err.to_string())?;
    for (index, chunk) in plan.chunks.iter().enumerate() {
        let built = wallet
            .build_signed_payment_transaction_with_session(
                requests[index].clone(),
                &session,
                |_| {},
                |_| {},
            )
            .map_err(|err| format!("failed to build batch transaction {}: {err}", index + 1))?;
        if built.fee_atoms != chunk.estimate.estimated_fee_atoms {
            return Err("batch transaction fee differs from the reviewed plan".into());
        }
        println!("batch[{}].inputs={}", index, chunk.selected_utxos.len());
        println!(
            "batch[{}].requested_atoms={}",
            index, chunk.requested_amount_atoms
        );
        println!(
            "batch[{}].raw_bytes={}",
            index,
            built.transaction.full_size_bytes()
        );
        println!(
            "batch[{}].vbytes={}",
            index,
            built.transaction.vsize_bytes()
        );
        println!("batch[{}].fee_atoms={}", index, built.fee_atoms);
        built_spends.push(built);
    }

    session.clear_keys();
    if opts.dry_run {
        for (index, built) in built_spends.iter().enumerate() {
            print_wallet_built_spend(
                &opts.access.wallet_path,
                wallet.network,
                &rpc.rpc_address,
                &format!("dry_run_batch_{}", index + 1),
                built,
            );
        }
        return Ok(());
    }

    for (index, built) in built_spends.iter().enumerate() {
        let submitted_txid = submit_wallet_transaction(&rpc.client, built).map_err(|err| {
            format!(
                "batch transaction {} failed after {} accepted transaction(s): {err}",
                index + 1,
                index
            )
        })?;
        println!(
            "batch[{}].submitted_txid={}",
            index,
            hex::encode(submitted_txid)
        );
    }
    println!("batch_submitted=true");
    Ok(())
}

fn list_addresses(args: &[String]) -> Result<(), String> {
    let opts = parse_list_options(args)?;
    let password = opts.password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let address_book = wallet.address_book.snapshot();
    let addresses = match (opts.kind, opts.source) {
        (AddressKind::Receive, AddressListSource::Generated) => {
            wallet.generated_receive_addresses(opts.count)
        }
        (AddressKind::Receive, AddressListSource::Preview) => wallet.receive_addresses(opts.count),
        (AddressKind::Change, AddressListSource::Generated) => {
            wallet.generated_change_addresses(opts.count)
        }
        (AddressKind::Change, AddressListSource::Preview) => wallet.change_addresses(opts.count),
    };
    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!("address_kind={}", address_kind_label(opts.kind));
    println!("address_source={}", opts.source.label());
    println!("address_count={}", addresses.len());
    for (index, address) in addresses.iter().enumerate() {
        print_indexed_address(
            format!("{}_address[{index}]", opts.source.item_label(opts.kind)),
            address,
        );
        if let Some(label) = address_book
            .iter()
            .find(|record| record.path == address.path)
            .and_then(|record| record.label.as_deref())
        {
            println!("  label={label}");
        }
    }
    Ok(())
}

fn show_mnemonic(args: &[String]) -> Result<(), String> {
    let opts = parse_wallet_access_options(args, "show-mnemonic")?;
    let password = opts.password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let mnemonic = wallet
        .mnemonic_sentence()
        .ok_or_else(|| "wallet does not contain a mnemonic phrase".to_string())?;
    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!("wallet_mode={}", wallet.profile_scope_label());
    println!(
        "mnemonic_word_count={}",
        mnemonic.split_whitespace().count()
    );
    println!("mnemonic={mnemonic}");
    Ok(())
}

fn issue_addresses(args: &[String], command: AddressCommand) -> Result<(), String> {
    let opts = parse_issue_options(args)?;
    let _wallet_lock = WalletFileLock::acquire(&opts.wallet_path).map_err(|err| err.to_string())?;
    let password = opts.password.resolve_optional()?;
    let mut wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let mut addresses = Vec::with_capacity(opts.count);
    if opts.label.is_some() && opts.count != 1 {
        return Err("address labels require --count 1".to_string());
    }
    for _ in 0..opts.count {
        let address = match command {
            AddressCommand::Receive => {
                if let Some(label) = opts.label.clone() {
                    wallet.try_checkout_receive_address_with_label(Some(label))
                } else {
                    wallet.try_checkout_receive_address_with_label(None)
                }
            }
            AddressCommand::Change => {
                if let Some(label) = opts.label.clone() {
                    wallet.try_checkout_change_address_with_label(Some(label))
                } else {
                    wallet.try_checkout_change_address_with_label(None)
                }
            }
        };
        addresses.push(address.map_err(|error| error.to_string())?);
    }
    wallet
        .save_to_datafile(&opts.wallet_path, &password)
        .map_err(|err| err.to_string())?;
    println!("wallet_path={}", opts.wallet_path.display());
    println!("network={}", wallet.network.id());
    println!("issued_kind={}", command.label());
    println!("issued_count={}", addresses.len());
    if let Some(label) = opts.label.as_deref() {
        println!("issued_label={label}");
    }
    if let Some(first) = addresses.first() {
        println!("issued_primary_address={}", first.address);
        println!(
            "issued_primary_typo_check={}",
            address_typo_check(&first.address).map_err(|err| err.to_string())?
        );
        println!(
            "issued_primary_payment_digest={}",
            hex::encode(first.payment_digest)
        );
    }
    for (index, address) in addresses.iter().enumerate() {
        print_indexed_address(command.address_label(index), address);
    }
    Ok(())
}

fn sign_message(args: &[String]) -> Result<(), String> {
    let opts = parse_sign_message_options(args)?;
    if opts.password.stdin && opts.message.stdin {
        return Err(
            "cannot read both the wallet password and message from stdin in one command"
                .to_string(),
        );
    }
    let password = opts.password.resolve_optional()?;
    let wallet =
        Wallet::load_from_datafile(&opts.wallet_path, &password).map_err(|err| err.to_string())?;
    let message = opts.message.resolve("message")?;
    let destination =
        decode_payment_address(&opts.address, wallet.network).map_err(|err| err.to_string())?;
    let wallet_address = wallet
        .address_for_locking_script(&destination.locking_script)
        .ok_or_else(|| {
            "address is not present in the wallet address book; issue or restore it first"
                .to_string()
        })?;
    let proof = wallet
        .sign_message_for_address(&wallet_address, &message)
        .map_err(|err| err.to_string())?;
    let armored = proof.to_armored();
    if let Some(output_path) = &opts.output_path {
        fs::write(output_path, &armored)
            .map_err(|err| format!("failed to write signed message proof: {err}"))?;
        println!("proof_written=true");
        println!("proof_path={}", output_path.display());
        println!("address={}", proof.address);
        println!(
            "typo_check={}",
            address_typo_check(&proof.address).map_err(|err| err.to_string())?
        );
        println!("network={}", proof.network.id());
        println!("message_bytes={}", proof.message.len());
    } else {
        print!("{armored}");
    }
    Ok(())
}

fn verify_message(args: &[String]) -> Result<(), String> {
    let opts = parse_verify_message_options(args)?;
    let proof_text = opts.proof.resolve("proof")?;
    let proof = verify_signed_message(&proof_text).map_err(|err| err.to_string())?;
    println!("valid=true");
    println!("network={}", proof.network.id());
    println!("address={}", proof.address);
    println!(
        "typo_check={}",
        address_typo_check(&proof.address).map_err(|err| err.to_string())?
    );
    println!("message_bytes={}", proof.message.len());
    println!("message_hex={}", hex::encode(&proof.message));
    println!("message_text={}", escaped_text(&proof.message_text_lossy()));
    println!("public_key_hex={}", hex::encode(&proof.public_key));
    println!("signature_hex={}", hex::encode(&proof.signature));
    Ok(())
}

fn connect_wallet_rpc(
    wallet_network: Network,
    options: &RpcConnectionOptions,
) -> Result<ResolvedRpcConnection, String> {
    let network = options.network.unwrap_or(wallet_network);
    if network != wallet_network {
        return Err(format!(
            "wallet is on {} but rpc network was set to {}",
            wallet_network.id(),
            network.id()
        ));
    }

    if options.rpc_user.is_some() != options.rpc_password.is_some() {
        return Err("rpc username and password must be provided together".to_string());
    }

    let rpc_address = options
        .rpc_address
        .clone()
        .unwrap_or_else(|| format!("127.0.0.1:{}", network.rpc_port()));

    if let (Some(user), Some(password)) = (&options.rpc_user, &options.rpc_password) {
        return Ok(ResolvedRpcConnection {
            rpc_address: rpc_address.clone(),
            client: RpcClient::with_auth(rpc_address, user.clone(), password.clone()),
        });
    }

    let cookie_auth = options
        .cookie_auth
        .unwrap_or_else(|| options.cookie_path.is_some() || rpc_cookie_path(network).exists());
    if cookie_auth {
        let cookie_path = options
            .cookie_path
            .clone()
            .unwrap_or_else(|| rpc_cookie_path(network));
        let secret = fs::read_to_string(&cookie_path)
            .map_err(|err| format!("failed to read rpc cookie {}: {err}", cookie_path.display()))?;
        return Ok(ResolvedRpcConnection {
            rpc_address: rpc_address.clone(),
            client: RpcClient::with_cookie(rpc_address, secret.trim()),
        });
    }

    Ok(ResolvedRpcConnection {
        rpc_address: rpc_address.clone(),
        client: RpcClient::new(rpc_address),
    })
}

fn fetch_previous_transactions(
    client: &RpcClient,
    selected_utxos: &[WalletSpendUtxo],
) -> Result<Vec<atho_core::transaction::Transaction>, String> {
    selected_utxos
        .iter()
        .map(|utxo| {
            match client.call(&RpcRequest::GetTransaction {
                txid: utxo.previous_txid,
            }) {
                Ok(RpcResponse::Transaction(Some(transaction))) => Ok(transaction),
                Ok(RpcResponse::Transaction(None)) => Err(format!(
                    "node cannot provide authenticated prevout transaction {}",
                    hex::encode(utxo.previous_txid)
                )),
                Ok(RpcResponse::Error(err)) => Err(err.to_string()),
                Ok(other) => Err(format!(
                    "unexpected prevout response for {}: {other:?}",
                    hex::encode(utxo.previous_txid)
                )),
                Err(err) => Err(format!("prevout RPC failed: {err}")),
            }
        })
        .collect()
}

fn scan_wallet_utxos(
    wallet: &Wallet,
    client: &RpcClient,
    _rpc_address: &str,
    discovery_limit: usize,
    min_confirmations: u64,
) -> Result<WalletScan, String> {
    let status = request_node_status(client)?;
    if status.network != wallet.network {
        return Err(format!(
            "wallet is on {} but node rpc answered for {}",
            wallet.network.id(),
            status.network.id()
        ));
    }

    let utxos = match client.call(&RpcRequest::ListUtxos) {
        Ok(RpcResponse::Utxos(utxos)) => utxos,
        Ok(RpcResponse::Error(err)) => return Err(format!("utxo lookup failed: {err}")),
        Ok(other) => return Err(format!("unexpected utxo response: {other:?}")),
        Err(err) => return Err(format!("rpc utxo lookup failed: {err}")),
    };

    let reserved_inputs = match client.call(&RpcRequest::GetMempoolSpentInputs) {
        Ok(RpcResponse::MempoolSpentInputs(inputs)) => inputs
            .into_iter()
            .map(|MempoolSpentInput { txid, output_index }| (txid, output_index))
            .collect::<HashSet<_>>(),
        Ok(RpcResponse::Error(err)) => {
            return Err(format!("mempool reservation lookup failed: {err}"));
        }
        Ok(other) => {
            return Err(format!(
                "unexpected mempool reservation response: {other:?}"
            ));
        }
        Err(err) => return Err(format!("rpc mempool reservation lookup failed: {err}")),
    };

    let addresses = if discovery_limit == 0 {
        wallet.all_addresses()
    } else {
        wallet.discovery_addresses_up_to(discovery_limit)
    };
    let address_by_lock = addresses
        .iter()
        .cloned()
        .map(|address| (address.locking_script.clone(), address))
        .collect::<BTreeMap<_, _>>();

    let mut entries = utxos
        .into_iter()
        .filter_map(|utxo| {
            let address = address_by_lock.get(&utxo.locking_script)?.clone();
            let confirmations = utxo.confirmation_count(status.block_count);
            let reserved = reserved_inputs.contains(&(utxo.txid, utxo.output_index));
            let spendable = address.profile == wallet.profile
                && !reserved
                && utxo.is_spendable_at(status.block_count)
                && confirmations >= min_confirmations;
            Some(WalletOwnedUtxo {
                utxo,
                address,
                confirmations,
                reserved,
                spendable,
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| {
        right
            .utxo
            .created_height
            .cmp(&left.utxo.created_height)
            .then(right.utxo.value_atoms.cmp(&left.utxo.value_atoms))
            .then(right.utxo.txid.cmp(&left.utxo.txid))
            .then(right.utxo.output_index.cmp(&left.utxo.output_index))
    });

    Ok(WalletScan {
        status,
        addresses,
        entries,
    })
}

fn request_node_status(client: &RpcClient) -> Result<NodeStatus, String> {
    match client.call(&RpcRequest::GetNodeStatus) {
        Ok(RpcResponse::NodeStatus(status)) => Ok(status),
        Ok(RpcResponse::Error(err)) => Err(format!("node status lookup failed: {err}")),
        Ok(other) => Err(format!("unexpected node status response: {other:?}")),
        Err(err) => Err(format!("rpc node status lookup failed: {err}")),
    }
}

fn build_send_recipients(
    network: Network,
    inputs: &[SendRecipientInput],
) -> Result<Vec<WalletSpendRecipient>, String> {
    if inputs.is_empty() {
        return Err("send requires at least one recipient".to_string());
    }

    let mut recipients = Vec::with_capacity(inputs.len());
    for input in inputs {
        let destination =
            decode_payment_address(&input.address, network).map_err(|err| err.to_string())?;
        let amount_atoms = parse_atho_amount_to_atoms(network, &input.amount)?;
        if amount_atoms < DUST_RELAY_VALUE_ATOMS {
            return Err(format!(
                "recipient amount {} is below the minimum spendable output {}",
                input.amount, DUST_RELAY_VALUE_ATOMS
            ));
        }
        recipients.push(WalletSpendRecipient {
            locking_script: destination.locking_script,
            amount_atoms,
        });
    }
    Ok(recipients)
}

fn print_send_address_checks(opts: &SendOptions) -> Result<(), String> {
    for (index, recipient) in opts.recipients.iter().enumerate() {
        println!("recipient[{index}].address={}", recipient.address);
        println!(
            "recipient[{index}].typo_check={}",
            address_typo_check(&recipient.address).map_err(|err| err.to_string())?
        );
    }
    if let Some(change_address) = opts.change_address.as_deref() {
        println!("change_address={change_address}");
        println!(
            "change_address_typo_check={}",
            address_typo_check(change_address).map_err(|err| err.to_string())?
        );
    }
    Ok(())
}

fn print_payment_policy_warnings(
    network: Network,
    recipients: &[WalletSpendRecipient],
    change_address: Option<&str>,
) {
    for (index, recipient) in recipients.iter().enumerate() {
        if let Some(digest) =
            atho_core::address::payment_digest_from_locking_script(&recipient.locking_script)
        {
            if let Some(warning) = payment_digest_policy_warning(&digest) {
                eprintln!("warning: recipient {}: {warning}", index + 1);
            }
        }
    }
    let Some(change_address) = change_address else {
        return;
    };
    let Ok(destination) = decode_payment_address(change_address, network) else {
        return;
    };
    if let Some(payment_digest) =
        atho_core::address::payment_digest_from_locking_script(&destination.locking_script)
    {
        if let Some(warning) = payment_digest_policy_warning(&payment_digest) {
            eprintln!("warning: custom change: {warning}");
        }
    }
}

fn select_wallet_inputs(
    scan: &WalletScan,
    requested_inputs: &[OutpointRef],
) -> Result<Vec<WalletSpendUtxo>, String> {
    let spendable_entries = scan
        .entries
        .iter()
        .filter(|entry| entry.spendable)
        .collect::<Vec<_>>();
    if spendable_entries.is_empty() {
        return Err("no spendable wallet UTXOs are currently available".to_string());
    }

    if requested_inputs.is_empty() {
        let mut utxos = spendable_entries
            .into_iter()
            .map(WalletOwnedUtxo::to_wallet_spend_utxo)
            .collect::<Vec<_>>();
        utxos.sort_by(|left, right| {
            right
                .value_atoms
                .cmp(&left.value_atoms)
                .then(right.previous_txid.cmp(&left.previous_txid))
                .then(right.output_index.cmp(&left.output_index))
        });
        return Ok(utxos);
    }

    let spendable_map = spendable_entries
        .into_iter()
        .map(|entry| {
            (
                OutpointRef {
                    txid: entry.utxo.txid,
                    output_index: entry.utxo.output_index,
                },
                entry.to_wallet_spend_utxo(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut selected = Vec::with_capacity(requested_inputs.len());
    let mut seen = HashSet::new();
    for input_ref in requested_inputs {
        if !seen.insert(*input_ref) {
            return Err(format!(
                "duplicate selected input {}:{}",
                hex::encode(input_ref.txid),
                input_ref.output_index
            ));
        }
        let utxo = spendable_map.get(input_ref).ok_or_else(|| {
            format!(
                "selected input {}:{} is not a spendable wallet UTXO",
                hex::encode(input_ref.txid),
                input_ref.output_index
            )
        })?;
        selected.push(utxo.clone());
    }
    Ok(selected)
}

fn preview_change_targets(wallet: &Wallet, opts: &SendOptions) -> Result<ChangeTargets, String> {
    if let Some(address) = &opts.change_address {
        let destination =
            decode_payment_address(address, wallet.network).map_err(|err| err.to_string())?;
        return Ok(ChangeTargets {
            wallet_addresses: Vec::new(),
            locking_scripts: vec![destination.locking_script; opts.change_output_count],
        });
    }

    Ok(ChangeTargets {
        wallet_addresses: wallet.change_addresses(opts.change_output_count),
        locking_scripts: Vec::new(),
    })
}

fn finalize_change_targets(
    wallet: &mut Wallet,
    opts: &SendOptions,
    change_used: bool,
) -> Result<ChangeTargets, String> {
    if !change_used {
        return Ok(ChangeTargets::default());
    }
    if let Some(address) = &opts.change_address {
        let destination =
            decode_payment_address(address, wallet.network).map_err(|err| err.to_string())?;
        return Ok(ChangeTargets {
            wallet_addresses: Vec::new(),
            locking_scripts: vec![destination.locking_script; opts.change_output_count],
        });
    }

    let mut wallet_addresses = Vec::with_capacity(opts.change_output_count);
    for _ in 0..opts.change_output_count {
        wallet_addresses.push(
            wallet
                .try_checkout_change_address_with_label(None)
                .map_err(|error| error.to_string())?,
        );
    }
    Ok(ChangeTargets {
        wallet_addresses,
        locking_scripts: Vec::new(),
    })
}

fn build_wallet_spend_request(
    selected_utxos: &[WalletSpendUtxo],
    recipients: &[WalletSpendRecipient],
    include_tip_in_total: bool,
    tip_rate_atoms_per_vbyte: Option<u64>,
    transaction_version: u16,
    lock_time: u32,
    change_targets: &ChangeTargets,
) -> WalletSpendRequest {
    let primary = recipients
        .first()
        .cloned()
        .expect("wallet spend request requires at least one recipient");
    let mut request = WalletSpendRequest {
        selected_utxos: selected_utxos.to_vec(),
        recipient_digest: atho_core::address::payment_lock_identifier(&primary.locking_script)
            .unwrap_or_else(|| sha3_256(&primary.locking_script)),
        amount_atoms: primary.amount_atoms,
        recipient_outputs: recipients.to_vec(),
        include_fee_in_total: include_tip_in_total,
        fee_rate_atoms_per_vbyte: tip_rate_atoms_per_vbyte,
        transaction_version,
        lock_time,
        change_address: None,
        change_locking_script: None,
        change_locking_scripts: Vec::new(),
    };

    if !change_targets.locking_scripts.is_empty() {
        if change_targets.locking_scripts.len() == 1 {
            request.change_locking_script = change_targets.locking_scripts.first().cloned();
        } else {
            request.change_locking_scripts = change_targets.locking_scripts.clone();
        }
    } else if change_targets.wallet_addresses.len() == 1 {
        request.change_address = change_targets.wallet_addresses.first().cloned();
    } else if !change_targets.wallet_addresses.is_empty() {
        request.change_locking_scripts = change_targets
            .wallet_addresses
            .iter()
            .map(|address| address.locking_script.clone())
            .collect();
    }

    request
}

fn auto_build_unsigned_wallet_spend(
    wallet: &Wallet,
    scan: &WalletScan,
    recipients: &[WalletSpendRecipient],
    opts: &SendOptions,
    change_targets: &ChangeTargets,
) -> Result<UnsignedSpendAttempt, String> {
    let candidates = select_wallet_inputs(scan, &opts.input_refs)?;
    if candidates.is_empty() {
        return Err("no spendable wallet UTXOs are currently available".to_string());
    }

    // Apply the same bounded signer-aware ordering to ordinary headless sends.
    // Explicit coin control and multiple custom change outputs keep their
    // existing path; never add coins outside the eligible candidate set.
    if opts.input_refs.is_empty() && recipients.len() == 1 && opts.change_output_count == 1 {
        if let Ok(plan) = wallet.plan_single_recipient_batches(
            &candidates,
            recipients[0].clone(),
            opts.include_tip_in_total,
            opts.tip_rate_atoms_per_vbyte,
        ) {
            if plan.chunks.len() == 1 {
                let selected = plan.chunks[0].selected_utxos.clone();
                let request = build_wallet_spend_request(
                    &selected,
                    recipients,
                    opts.include_tip_in_total,
                    opts.tip_rate_atoms_per_vbyte,
                    opts.transaction_version,
                    opts.lock_time,
                    change_targets,
                );
                if let Ok(unsigned) = wallet.build_unsigned_payment_transaction(request) {
                    return Ok(UnsignedSpendAttempt { selected, unsigned });
                }
            }
        }
    }

    let attempts = if opts.input_refs.is_empty() {
        1..=candidates.len()
    } else {
        candidates.len()..=candidates.len()
    };
    for count in attempts {
        let selected = candidates[..count].to_vec();
        let request = build_wallet_spend_request(
            &selected,
            recipients,
            opts.include_tip_in_total,
            opts.tip_rate_atoms_per_vbyte,
            opts.transaction_version,
            opts.lock_time,
            change_targets,
        );
        match wallet.build_unsigned_payment_transaction(request) {
            Ok(unsigned) => return Ok(UnsignedSpendAttempt { selected, unsigned }),
            Err(WalletSpendBuildError::InsufficientFunds) if opts.input_refs.is_empty() => continue,
            Err(err) => return Err(format!("failed to build unsigned transaction: {err}")),
        }
    }

    Err("insufficient spendable funds for the requested transaction".to_string())
}

fn submit_wallet_transaction(
    client: &RpcClient,
    built: &WalletBuiltSpend,
) -> Result<[u8; 48], String> {
    match client.call(&RpcRequest::SubmitTransaction {
        transaction: built.transaction.clone(),
        fee_atoms: built.fee_atoms,
    }) {
        Ok(RpcResponse::TransactionSubmitted(txid)) => Ok(txid),
        Ok(RpcResponse::Error(err)) => Err(format!("transaction submission failed: {err}")),
        Ok(other) => Err(format!(
            "unexpected transaction submission response: {other:?}"
        )),
        Err(err) => Err(format!("rpc transaction submission failed: {err}")),
    }
}

fn print_wallet_built_spend(
    wallet_path: &Path,
    network: Network,
    rpc_address: &str,
    result: &str,
    built: &WalletBuiltSpend,
) {
    let txid = built.transaction.txid();
    println!("wallet_path={}", wallet_path.display());
    println!("network={}", network.id());
    println!("rpc_address={rpc_address}");
    println!("result={result}");
    println!("txid={}", hex::encode(txid));
    println!("inputs={}", built.transaction.inputs.len());
    println!("outputs={}", built.transaction.outputs.len());
    println!("change_used={}", built.change_used);
    println!("fee_atoms={}", built.fee_atoms);
    println!(
        "fee_atho={}",
        format_atoms_decimal(network, built.fee_atoms)
    );
    println!("raw_bytes={}", built.transaction.full_size_bytes());
    println!("vbytes={}", built.transaction.vsize_bytes());
    println!("raw_tx_hex={}", hex::encode(built.transaction.full_bytes()));
}

fn parse_wallet_query_options(
    args: &[String],
    command_name: &str,
) -> Result<WalletQueryOptions, String> {
    let mut wallet_path = None;
    let mut password = PasswordSource::default();
    let mut rpc = RpcConnectionOptions::default();
    let mut discovery_limit = DEFAULT_HEADLESS_DISCOVERY_LIMIT;
    let mut min_confirmations = DEFAULT_WALLET_MIN_CONFIRMATIONS;
    let mut index = 0usize;
    while index < args.len() {
        if consume_wallet_password_arg(args, &mut index, &mut password)? {
            continue;
        }
        if consume_rpc_arg(args, &mut index, &mut rpc)? {
            continue;
        }
        match args[index].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, index, "wallet path")?));
                index += 2;
            }
            "--discovery-limit" => {
                discovery_limit =
                    parse_discovery_limit(&next_arg(args, index, "discovery limit")?)?;
                index += 2;
            }
            "--min-confirmations" => {
                min_confirmations =
                    parse_min_confirmations(&next_arg(args, index, "minimum confirmations")?)?;
                index += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }

    Ok(WalletQueryOptions {
        wallet_path: wallet_path.ok_or_else(|| format!("{command_name} requires --wallet PATH"))?,
        password,
        rpc,
        discovery_limit,
        min_confirmations,
    })
}

fn parse_send_options(args: &[String]) -> Result<SendOptions, String> {
    let mut wallet_path = None;
    let mut password = PasswordSource::default();
    let mut rpc = RpcConnectionOptions::default();
    let mut discovery_limit = DEFAULT_HEADLESS_DISCOVERY_LIMIT;
    let mut min_confirmations = DEFAULT_WALLET_MIN_CONFIRMATIONS;
    let mut recipients = Vec::new();
    let mut single_address = None;
    let mut single_amount = None;
    let mut positionals = Vec::new();
    let mut include_tip_in_total = false;
    let mut tip_rate_atoms_per_vbyte = None;
    let mut input_refs = Vec::new();
    let mut change_address = None;
    let mut change_output_count = 1usize;
    let mut dry_run = false;
    let mut transaction_version = 1u16;
    let mut lock_time = 0u32;
    let mut psat_output = None;
    let mut index = 0usize;
    while index < args.len() {
        if consume_wallet_password_arg(args, &mut index, &mut password)? {
            continue;
        }
        if consume_rpc_arg(args, &mut index, &mut rpc)? {
            continue;
        }
        match args[index].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, index, "wallet path")?));
                index += 2;
            }
            "--discovery-limit" => {
                discovery_limit =
                    parse_discovery_limit(&next_arg(args, index, "discovery limit")?)?;
                index += 2;
            }
            "--min-confirmations" => {
                min_confirmations =
                    parse_min_confirmations(&next_arg(args, index, "minimum confirmations")?)?;
                index += 2;
            }
            "--address" | "--to" => {
                single_address = Some(next_arg(args, index, "recipient address")?);
                index += 2;
            }
            "--amount" => {
                single_amount = Some(next_arg(args, index, "recipient amount")?);
                index += 2;
            }
            "--recipient" => {
                recipients.push(parse_send_recipient_spec(&next_arg(
                    args,
                    index,
                    "recipient spec",
                )?)?);
                index += 2;
            }
            "--uri" => {
                recipients.push(parse_payment_uri_recipient(&next_arg(
                    args,
                    index,
                    "payment URI",
                )?)?);
                index += 2;
            }
            "--input" => {
                input_refs.push(parse_outpoint_ref(&next_arg(
                    args,
                    index,
                    "selected input",
                )?)?);
                index += 2;
            }
            "--include-tip-in-total" | "--subtract-tip-from-amount" => {
                include_tip_in_total = true;
                index += 1;
            }
            "--tip-rate" | "--fee-rate" => {
                tip_rate_atoms_per_vbyte = Some(parse_u64_value(
                    &next_arg(args, index, "tip rate")?,
                    "tip rate",
                )?);
                index += 2;
            }
            "--change-address" => {
                change_address = Some(next_arg(args, index, "change address")?);
                index += 2;
            }
            "--change-outputs" => {
                change_output_count = parse_positive_usize(
                    &next_arg(args, index, "change output count")?,
                    "change output count",
                )?;
                index += 2;
            }
            "--dry-run" => {
                dry_run = true;
                index += 1;
            }
            "--tx-version" => {
                transaction_version = parse_u16_value(
                    &next_arg(args, index, "transaction version")?,
                    "transaction version",
                )?;
                index += 2;
            }
            "--lock-time" => {
                lock_time = parse_u32_value(&next_arg(args, index, "lock time")?, "lock time")?;
                index += 2;
            }
            "--out" | "--psat-out" => {
                psat_output = Some(PathBuf::from(next_arg(args, index, "PSAT output path")?));
                index += 2;
            }
            value if value.starts_with('-') => {
                return Err(format!("unrecognized argument {value}"))
            }
            value => {
                positionals.push(value.to_string());
                index += 1;
            }
        }
    }

    if let (Some(address), Some(amount)) = (single_address.clone(), single_amount.clone()) {
        recipients.push(SendRecipientInput { address, amount });
    } else if single_address.is_some() || single_amount.is_some() {
        return Err("send requires both --address and --amount together".to_string());
    }

    if positionals.len() == 1 && positionals[0].to_ascii_lowercase().starts_with("atho:") {
        recipients.push(parse_payment_uri_recipient(&positionals[0])?);
    } else if !positionals.is_empty() {
        if positionals.len() != 2 {
            return Err(
                "send positional usage is: atho-wallet send --wallet <path> <address> <amount>"
                    .to_string(),
            );
        }
        recipients.push(SendRecipientInput {
            address: positionals[0].clone(),
            amount: positionals[1].clone(),
        });
    }

    if recipients.is_empty() {
        return Err("send requires a recipient address and amount".to_string());
    }

    Ok(SendOptions {
        access: WalletQueryOptions {
            wallet_path: wallet_path.ok_or_else(|| "send requires --wallet PATH".to_string())?,
            password,
            rpc,
            discovery_limit,
            min_confirmations,
        },
        recipients,
        include_tip_in_total,
        tip_rate_atoms_per_vbyte,
        input_refs,
        change_address,
        change_output_count,
        dry_run,
        transaction_version,
        lock_time,
        psat_output,
    })
}

fn parse_single_path_option(
    args: &[String],
    names: &[&str],
    command: &str,
) -> Result<PathBuf, String> {
    let mut path = None;
    let mut index = 0usize;
    while index < args.len() {
        if names.contains(&args[index].as_str()) {
            if path.is_some() {
                return Err(format!("{command} accepts one input file"));
            }
            path = Some(PathBuf::from(next_arg(args, index, "PSAT input")?));
            index += 2;
        } else if args[index].starts_with('-') {
            return Err(format!("unrecognized argument {}", args[index]));
        } else {
            if path.replace(PathBuf::from(&args[index])).is_some() {
                return Err(format!("{command} accepts one input file"));
            }
            index += 1;
        }
    }
    path.ok_or_else(|| format!("{command} requires --input <transaction.psat>"))
}

fn parse_input_output(args: &[String], command: &str) -> Result<(PathBuf, PathBuf), String> {
    let input = option_value(args, "--input")?
        .map(PathBuf::from)
        .ok_or_else(|| format!("{command} requires --input <path>"))?;
    let output = option_value(args, "--out")?
        .map(PathBuf::from)
        .ok_or_else(|| format!("{command} requires --out <path>"))?;
    Ok((input, output))
}

fn option_value(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut found = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            if found.is_some() {
                return Err(format!("{name} may be supplied only once"));
            }
            found = Some(next_arg(args, index, name)?);
            index += 2;
        } else {
            index += 1;
        }
    }
    Ok(found)
}

fn remove_named_option(args: &[String], name: &str) -> Result<Vec<String>, String> {
    let mut filtered = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            let _ = next_arg(args, index, name)?;
            index += 2;
        } else {
            filtered.push(args[index].clone());
            index += 1;
        }
    }
    Ok(filtered)
}

fn parse_hash48(value: &str) -> Result<[u8; 48], String> {
    let bytes = hex::decode(value).map_err(|_| "transaction ID must be hexadecimal".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "transaction ID must contain exactly 48 bytes".to_string())
}

fn write_read_only_text(path: &Path, text: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|err| err.to_string())?;
    file.write_all(text.as_bytes())
        .map_err(|err| err.to_string())?;
    file.sync_all().map_err(|err| err.to_string())?;
    let mut permissions = file
        .metadata()
        .map_err(|err| err.to_string())?
        .permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).map_err(|err| err.to_string())
}

fn parse_psat_sign_options(
    args: &[String],
) -> Result<(PathBuf, PathBuf, PathBuf, PasswordSource), String> {
    let mut wallet = None;
    let mut input = None;
    let mut output = None;
    let mut password = PasswordSource::default();
    let mut index = 0usize;
    while index < args.len() {
        if consume_wallet_password_arg(args, &mut index, &mut password)? {
            continue;
        }
        match args[index].as_str() {
            "--wallet" | "--path" => {
                wallet = Some(PathBuf::from(next_arg(args, index, "wallet path")?));
                index += 2;
            }
            "--input" | "--psat" => {
                input = Some(PathBuf::from(next_arg(args, index, "PSAT input")?));
                index += 2;
            }
            "--out" => {
                output = Some(PathBuf::from(next_arg(args, index, "signed PSAT output")?));
                index += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok((
        wallet.ok_or_else(|| "sign-psat requires --wallet <wallet.datafile>".to_string())?,
        input.ok_or_else(|| "sign-psat requires --input <unsigned.psat>".to_string())?,
        output.ok_or_else(|| "sign-psat requires --out <signed.psat>".to_string())?,
        password,
    ))
}

fn parse_psat_combine_options(args: &[String]) -> Result<(Vec<PathBuf>, PathBuf), String> {
    let mut inputs = Vec::new();
    let mut output = None;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" | "--psat" => {
                inputs.push(PathBuf::from(next_arg(args, index, "PSAT input")?));
                index += 2;
            }
            "--out" => {
                output = Some(PathBuf::from(next_arg(
                    args,
                    index,
                    "combined PSAT output",
                )?));
                index += 2;
            }
            value if value.starts_with('-') => {
                return Err(format!("unrecognized argument {value}"))
            }
            value => {
                inputs.push(PathBuf::from(value));
                index += 1;
            }
        }
    }
    if inputs.len() < 2 {
        return Err("combine-psat requires at least two input files".to_string());
    }
    Ok((
        inputs,
        output.ok_or_else(|| "combine-psat requires --out <combined.psat>".to_string())?,
    ))
}

fn parse_payment_uri_recipient(value: &str) -> Result<SendRecipientInput, String> {
    let request = PaymentUri::parse(value).map_err(|err| err.to_string())?;
    let amount_atoms = request
        .amount_atoms
        .ok_or_else(|| String::from("payment URI does not include an amount"))?;
    Ok(SendRecipientInput {
        address: request.address,
        amount: format_atho_amount(amount_atoms),
    })
}

fn parse_send_recipient_spec(value: &str) -> Result<SendRecipientInput, String> {
    for separator in ['=', ':'] {
        if let Some((address, amount)) = value.split_once(separator) {
            if address.trim().is_empty() || amount.trim().is_empty() {
                break;
            }
            return Ok(SendRecipientInput {
                address: address.trim().to_string(),
                amount: amount.trim().to_string(),
            });
        }
    }
    Err("recipient spec must look like <address>=<amount> or <address>:<amount>".to_string())
}

fn consume_rpc_arg(
    args: &[String],
    index: &mut usize,
    rpc: &mut RpcConnectionOptions,
) -> Result<bool, String> {
    match args[*index].as_str() {
        "--network" | "-n" => {
            rpc.network = Some(
                parse_network(&next_arg(args, *index, "network value")?)
                    .ok_or_else(|| "invalid network value".to_string())?,
            );
            *index += 2;
            Ok(true)
        }
        "--rpc-url" => {
            rpc.rpc_address = Some(normalize_rpc_address(&next_arg(
                args,
                *index,
                "rpc address",
            )?)?);
            *index += 2;
            Ok(true)
        }
        "--rpcuser" | "--rpc-user" => {
            rpc.rpc_user = Some(next_arg(args, *index, "rpc username")?);
            *index += 2;
            Ok(true)
        }
        "--rpcpassword" | "--rpc-password" => {
            rpc.rpc_password = Some(next_arg(args, *index, "rpc password")?);
            *index += 2;
            Ok(true)
        }
        "--cookie-auth" => {
            rpc.cookie_auth = Some(true);
            *index += 1;
            Ok(true)
        }
        "--no-cookie-auth" => {
            rpc.cookie_auth = Some(false);
            *index += 1;
            Ok(true)
        }
        "--cookie-file" => {
            rpc.cookie_path = Some(PathBuf::from(next_arg(args, *index, "cookie file path")?));
            *index += 2;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn normalize_rpc_address(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err("rpc address cannot be empty".to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_min_confirmations(value: &str) -> Result<u64, String> {
    let parsed = parse_u64_value(value, "minimum confirmations")?;
    Ok(parsed.max(NORMAL_TX_VALID_AFTER_CONFIRMATIONS))
}

fn parse_discovery_limit(value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| "invalid discovery limit".to_string())
}

fn parse_u64_value(value: &str, label: &str) -> Result<u64, String> {
    value.parse::<u64>().map_err(|_| format!("invalid {label}"))
}

fn parse_u32_value(value: &str, label: &str) -> Result<u32, String> {
    value.parse::<u32>().map_err(|_| format!("invalid {label}"))
}

fn parse_u16_value(value: &str, label: &str) -> Result<u16, String> {
    value.parse::<u16>().map_err(|_| format!("invalid {label}"))
}

fn parse_outpoint_ref(value: &str) -> Result<OutpointRef, String> {
    let (txid_hex, output_index_text) = value
        .split_once(':')
        .ok_or_else(|| "selected input must look like <txid>:<vout>".to_string())?;
    let txid_bytes =
        hex::decode(txid_hex).map_err(|_| "selected input txid must be hex".to_string())?;
    let txid: [u8; 48] = txid_bytes
        .try_into()
        .map_err(|_| "selected input txid must be 48 bytes".to_string())?;
    let output_index = parse_u32_value(output_index_text, "selected input vout")?;
    Ok(OutpointRef { txid, output_index })
}

fn parse_atho_amount_to_atoms(network: Network, value: &str) -> Result<u64, String> {
    let normalized: String = value
        .trim()
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ',')
        .collect();
    if normalized.is_empty() {
        return Err("amount is required".to_string());
    }
    if normalized.starts_with('-') {
        return Err("amount must be greater than zero".to_string());
    }
    let normalized = normalized.strip_prefix('+').unwrap_or(&normalized);
    let mut parts = normalized.split('.');
    let whole_text = parts.next().unwrap_or_default();
    let fractional_text = parts.next();
    if parts.next().is_some() {
        return Err("amount may contain only one decimal point".to_string());
    }
    if !whole_text.is_empty() && !whole_text.chars().all(|ch| ch.is_ascii_digit()) {
        return Err("amount contains invalid characters".to_string());
    }
    let fractional_text = fractional_text.unwrap_or("");
    if !fractional_text.chars().all(|ch| ch.is_ascii_digit()) {
        return Err("amount contains invalid fractional digits".to_string());
    }
    if fractional_text.len() > DECIMALS {
        return Err(format!(
            "amount may include at most {DECIMALS} decimal places"
        ));
    }
    let factor = atoms_per_atho_for_network(network);
    let whole = if whole_text.is_empty() {
        0
    } else {
        whole_text
            .parse::<u64>()
            .map_err(|_| "amount is too large".to_string())?
    };
    let whole_atoms = whole
        .checked_mul(factor)
        .ok_or_else(|| "amount is too large".to_string())?;
    let mut fractional_digits = fractional_text.to_string();
    while fractional_digits.len() < DECIMALS {
        fractional_digits.push('0');
    }
    let fractional_atoms = if fractional_digits.is_empty() {
        0
    } else {
        fractional_digits
            .parse::<u64>()
            .map_err(|_| "amount is too large".to_string())?
    };
    let atoms = whole_atoms
        .checked_add(fractional_atoms)
        .ok_or_else(|| "amount is too large".to_string())?;
    if atoms == 0 {
        return Err("amount must be greater than zero".to_string());
    }
    Ok(atoms)
}

fn format_atoms_decimal(network: Network, atoms: u64) -> String {
    let scale = atoms_per_atho_for_network(network);
    let whole = atoms / scale;
    let fractional = atoms % scale;
    format!("{whole}.{fractional:0DECIMALS$}")
}

fn print_indexed_address(label: String, address: &WalletAddress) {
    println!("{label}");
    println!("  base56_address={}", address.address);
    println!("  network={}", address.network.id());
    println!("  path={:?}", address.path);
    println!("  payment_digest={}", hex::encode(address.payment_digest));
    println!(
        "  typo_check={}",
        address_typo_check(&address.address).expect("wallet generated a valid address")
    );
}

fn print_single_address(label: &str, address: &WalletAddress) {
    println!("{label}={}", address.address);
    println!("{label}_path={:?}", address.path);
    println!(
        "{label}_payment_digest={}",
        hex::encode(address.payment_digest)
    );
    println!(
        "{label}_typo_check={}",
        address_typo_check(&address.address).expect("wallet generated a valid address")
    );
}

fn resolve_wallet_password(
    source: &PasswordSource,
    allow_plaintext: bool,
    network: Network,
) -> Result<Zeroizing<String>, String> {
    let password = source.resolve_optional()?;
    if password.is_empty()
        && allow_plaintext
        && network != Network::Regnet
        && !cfg!(debug_assertions)
    {
        return Err(String::from(
            "plaintext wallet creation is restricted to regnet or developer builds",
        ));
    }
    if password.is_empty() && !allow_plaintext {
        return Err(
            "wallet password required; pass --wallet-password/--wallet-password-env/--wallet-password-stdin or explicitly allow plaintext with --allow-plaintext"
                .to_string(),
        );
    }
    Ok(password)
}

fn parse_create_options(args: &[String]) -> Result<CreateOptions, String> {
    let mut single_profile = false;
    let mut network = default_network();
    let mut output_path = None;
    let mut mnemonic_length = MnemonicLength::Words24;
    let mut profile = WalletProfile::StandardFalcon512;
    let mut passphrase = String::new();
    let mut password = PasswordSource::default();
    let mut allow_plaintext = false;
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "mainnet" | "testnet" | "regnet" | "regtest" | "prunetest" | "prune-test"
            | "prune_test" => {
                network = parse_network(&args[i])
                    .ok_or_else(|| format!("invalid network {}", args[i]))?;
                i += 1;
            }
            "--network" | "-n" => {
                network = parse_network(&next_arg(args, i, "network value")?)
                    .ok_or_else(|| "invalid network value".to_string())?;
                i += 2;
            }
            "--out" | "--wallet" => {
                output_path = Some(PathBuf::from(next_arg(args, i, "wallet output path")?));
                i += 2;
            }
            "--single-profile" => {
                single_profile = true;
                i += 1;
            }
            "--words" => {
                mnemonic_length =
                    parse_mnemonic_length(&next_arg(args, i, "mnemonic word count")?)?;
                i += 2;
            }
            "--profile" | "--wallet-type" => {
                profile = parse_wallet_profile(&next_arg(args, i, "wallet profile")?)?;
                i += 2;
            }
            "--passphrase" => {
                passphrase = next_arg(args, i, "passphrase value")?;
                i += 2;
            }
            "--allow-plaintext" => {
                allow_plaintext = true;
                i += 1;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(CreateOptions {
        single_profile,
        network,
        profile,
        output_path: output_path.ok_or_else(|| "create requires --out PATH".to_string())?,
        mnemonic_length,
        passphrase,
        password,
        allow_plaintext,
    })
}

fn parse_restore_options(args: &[String]) -> Result<RestoreOptions, String> {
    let mut single_profile = false;
    let mut network = default_network();
    let mut output_path = None;
    let mut phrase = None;
    let mut profile = WalletProfile::StandardFalcon512;
    let mut passphrase = String::new();
    let mut password = PasswordSource::default();
    let mut allow_plaintext = false;
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "mainnet" | "testnet" | "regnet" | "regtest" | "prunetest" | "prune-test"
            | "prune_test" => {
                network = parse_network(&args[i])
                    .ok_or_else(|| format!("invalid network {}", args[i]))?;
                i += 1;
            }
            "--network" | "-n" => {
                network = parse_network(&next_arg(args, i, "network value")?)
                    .ok_or_else(|| "invalid network value".to_string())?;
                i += 2;
            }
            "--out" | "--wallet" => {
                output_path = Some(PathBuf::from(next_arg(args, i, "wallet output path")?));
                i += 2;
            }
            "--single-profile" => {
                single_profile = true;
                i += 1;
            }
            "--phrase" => {
                phrase = Some(next_arg(args, i, "mnemonic phrase")?);
                i += 2;
            }
            "--profile" | "--wallet-type" => {
                profile = parse_wallet_profile(&next_arg(args, i, "wallet profile")?)?;
                i += 2;
            }
            "--passphrase" => {
                passphrase = next_arg(args, i, "passphrase value")?;
                i += 2;
            }
            "--allow-plaintext" => {
                allow_plaintext = true;
                i += 1;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(RestoreOptions {
        single_profile,
        network,
        profile,
        output_path: output_path.ok_or_else(|| "restore requires --out PATH".to_string())?,
        phrase: phrase.ok_or_else(|| "restore requires --phrase \"<mnemonic>\"".to_string())?,
        passphrase,
        password,
        allow_plaintext,
    })
}

fn parse_wallet_access_options(
    args: &[String],
    command_name: &str,
) -> Result<WalletAccessOptions, String> {
    let mut wallet_path = None;
    let mut password = PasswordSource::default();
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, i, "wallet path")?));
                i += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(WalletAccessOptions {
        wallet_path: wallet_path.ok_or_else(|| format!("{command_name} requires --wallet PATH"))?,
        password,
    })
}

fn parse_encrypted_file_transfer_options(
    args: &[String],
    command_name: &str,
) -> Result<EncryptedFileTransferOptions, String> {
    let mut source_path = None;
    let mut output_path = None;
    let mut password = PasswordSource::default();
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "--wallet" | "--source" | "--backup" => {
                source_path = Some(PathBuf::from(next_arg(args, i, "source wallet path")?));
                i += 2;
            }
            "--out" | "--destination" => {
                output_path = Some(PathBuf::from(next_arg(args, i, "destination path")?));
                i += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(EncryptedFileTransferOptions {
        source_path: source_path
            .ok_or_else(|| format!("{command_name} requires --wallet/--source PATH"))?,
        output_path: output_path.ok_or_else(|| format!("{command_name} requires --out PATH"))?,
        password,
    })
}

fn parse_list_options(args: &[String]) -> Result<ListOptions, String> {
    let mut wallet_path = None;
    let mut kind = AddressKind::Receive;
    let mut source = AddressListSource::Preview;
    let mut count = 10usize;
    let mut password = PasswordSource::default();
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, i, "wallet path")?));
                i += 2;
            }
            "--kind" => {
                kind = parse_address_kind(&next_arg(args, i, "address kind")?)?;
                i += 2;
            }
            "--source" => {
                source = AddressListSource::parse(&next_arg(args, i, "address source")?)?;
                i += 2;
            }
            "--preview" => {
                source = AddressListSource::Preview;
                i += 1;
            }
            "--generated" => {
                source = AddressListSource::Generated;
                i += 1;
            }
            "--count" => {
                count =
                    parse_positive_usize(&next_arg(args, i, "address count")?, "address count")?;
                i += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(ListOptions {
        wallet_path: wallet_path.ok_or_else(|| "list requires --wallet PATH".to_string())?,
        kind,
        source,
        count,
        password,
    })
}

fn parse_issue_options(args: &[String]) -> Result<IssueOptions, String> {
    let mut wallet_path = None;
    let mut count = 1usize;
    let mut password = PasswordSource::default();
    let mut label = None;
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, i, "wallet path")?));
                i += 2;
            }
            "--count" => {
                count =
                    parse_positive_usize(&next_arg(args, i, "address count")?, "address count")?;
                i += 2;
            }
            "--label" => {
                label = Some(next_arg(args, i, "label value")?);
                i += 2;
            }
            value => return Err(format!("unrecognized argument {value}")),
        }
    }
    Ok(IssueOptions {
        wallet_path: wallet_path.ok_or_else(|| "command requires --wallet PATH".to_string())?,
        count,
        password,
        label,
    })
}

fn parse_sign_message_options(args: &[String]) -> Result<SignMessageOptions, String> {
    let mut wallet_path = None;
    let mut password = PasswordSource::default();
    let mut address = None;
    let mut message = TextSource::default();
    let mut output_path = None;
    let mut positionals = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if consume_wallet_password_arg(args, &mut i, &mut password)? {
            continue;
        }
        match args[i].as_str() {
            "--wallet" | "--path" => {
                wallet_path = Some(PathBuf::from(next_arg(args, i, "wallet path")?));
                i += 2;
            }
            "--address" => {
                address = Some(next_arg(args, i, "address value")?);
                i += 2;
            }
            "--message" => {
                message.direct = Some(next_arg(args, i, "message text")?);
                i += 2;
            }
            "--message-file" => {
                message.file_path = Some(PathBuf::from(next_arg(args, i, "message file path")?));
                i += 2;
            }
            "--message-stdin" => {
                message.stdin = true;
                i += 1;
            }
            "--out" => {
                output_path = Some(PathBuf::from(next_arg(args, i, "proof output path")?));
                i += 2;
            }
            value if value.starts_with('-') => {
                return Err(format!("unrecognized argument {value}"))
            }
            value => {
                positionals.push(value.to_string());
                i += 1;
            }
        }
    }

    let mut positional_iter = positionals.into_iter();
    if address.is_none() {
        address = positional_iter.next();
    }
    if message.source_count() == 0 {
        if let Some(value) = positional_iter.next() {
            let mut combined = vec![value];
            combined.extend(positional_iter);
            message.direct = Some(combined.join(" "));
        }
    } else if positional_iter.next().is_some() {
        return Err("sign-message received unexpected extra positional arguments".to_string());
    }

    Ok(SignMessageOptions {
        wallet_path: wallet_path
            .ok_or_else(|| "sign-message requires --wallet PATH".to_string())?,
        password,
        address: address.ok_or_else(|| "sign-message requires an address".to_string())?,
        message,
        output_path,
    })
}

fn parse_verify_message_options(args: &[String]) -> Result<VerifyMessageOptions, String> {
    let mut proof = TextSource::default();
    let mut positionals = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--proof" => {
                proof.direct = Some(next_arg(args, i, "proof text")?);
                i += 2;
            }
            "--proof-file" => {
                proof.file_path = Some(PathBuf::from(next_arg(args, i, "proof file path")?));
                i += 2;
            }
            "--proof-stdin" => {
                proof.stdin = true;
                i += 1;
            }
            value if value.starts_with('-') => {
                return Err(format!("unrecognized argument {value}"))
            }
            value => {
                positionals.push(value.to_string());
                i += 1;
            }
        }
    }
    if proof.source_count() == 0 && !positionals.is_empty() {
        proof.direct = Some(positionals.join(" "));
    } else if proof.source_count() > 0 && !positionals.is_empty() {
        return Err("verify-message received unexpected extra positional arguments".to_string());
    }
    Ok(VerifyMessageOptions { proof })
}

fn parse_wallet_path_arg(args: &[String]) -> Result<PathBuf, String> {
    if args.len() == 1 {
        return Ok(PathBuf::from(&args[0]));
    }
    if args.len() == 2 && matches!(args[0].as_str(), "--wallet" | "--path") {
        return Ok(PathBuf::from(&args[1]));
    }
    Err("usage: atho-wallet inspect <path> or atho-wallet inspect --wallet <path>".to_string())
}

fn next_arg(args: &[String], index: usize, label: &str) -> Result<String, String> {
    args.get(index + 1)
        .cloned()
        .ok_or_else(|| format!("missing {label}"))
}

fn consume_wallet_password_arg(
    args: &[String],
    index: &mut usize,
    password: &mut PasswordSource,
) -> Result<bool, String> {
    match args[*index].as_str() {
        "--wallet-password" => {
            password.direct = Some(next_arg(args, *index, "wallet password value")?);
            *index += 2;
            Ok(true)
        }
        "--wallet-password-env" => {
            password.env_var = Some(next_arg(args, *index, "wallet password env var")?);
            *index += 2;
            Ok(true)
        }
        "--wallet-password-stdin" => {
            password.stdin = true;
            *index += 1;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_positive_usize(value: &str, label: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("invalid {label}"))?;
    if parsed == 0 {
        return Err(format!("{label} must be at least 1"));
    }
    Ok(parsed)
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

fn parse_mnemonic_length(value: &str) -> Result<MnemonicLength, String> {
    match value {
        "12" => Ok(MnemonicLength::Words12),
        "24" => Ok(MnemonicLength::Words24),
        "48" => Ok(MnemonicLength::Words48),
        _ => Err("mnemonic word count must be 12, 24, or 48".to_string()),
    }
}

fn parse_wallet_profile(value: &str) -> Result<WalletProfile, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "lattice" | "standard" | "falcon512" | "falcon-512" => Ok(WalletProfile::StandardFalcon512),
        "hash" | "slh" | "slh_dsa" | "slh-dsa-shake-128s" => Ok(WalletProfile::HashSlhDsaShake128s),
        _ => Err("wallet profile must be lattice or hash".to_string()),
    }
}

fn parse_address_kind(value: &str) -> Result<AddressKind, String> {
    match value {
        "receive" => Ok(AddressKind::Receive),
        "change" => Ok(AddressKind::Change),
        _ => Err("address kind must be receive or change".to_string()),
    }
}

fn default_network() -> Network {
    std::env::var("ATHO_NETWORK")
        .ok()
        .and_then(|raw| parse_network(&raw))
        .unwrap_or(Network::Mainnet)
}

fn encryption_label(password: &str) -> &'static str {
    if password.is_empty() {
        "plaintext"
    } else {
        "password_aes256_gcm"
    }
}

fn encryption_mode_label(mode: WalletEncryptionMode) -> &'static str {
    match mode {
        WalletEncryptionMode::Plaintext => "plaintext",
        WalletEncryptionMode::PasswordAes256Gcm => "password_aes256_gcm",
    }
}

fn address_kind_label(kind: AddressKind) -> &'static str {
    match kind {
        AddressKind::Receive => "receive",
        AddressKind::Change => "change",
    }
}

fn format_optional_u32(value: Option<u32>) -> String {
    value
        .map(|number| number.to_string())
        .unwrap_or_else(|| "none".to_string())
}

fn escaped_text(value: &str) -> String {
    value.escape_debug().to_string()
}

fn print_usage() {
    eprintln!("usage:");
    eprintln!("  create/restore default to both profiles; add --single-profile --profile lattice|hash to restrict the wallet. Record this mode with the recovery phrase. The phrase itself does not encode the mode.");
    eprintln!(
        "  atho-wallet create [mainnet|testnet|regnet|prunetest] --out <path> [--profile lattice|hash] [--words 12|24|48] [--passphrase <text>] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin] [--allow-plaintext (regnet/developer builds only)]"
    );
    eprintln!(
        "  atho-wallet restore [mainnet|testnet|regnet|prunetest] --out <path> --phrase <mnemonic> [--profile lattice|hash] [--passphrase <text>] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin] [--allow-plaintext (regnet/developer builds only)]"
    );
    eprintln!(
        "  atho-wallet backup|backupwallet --wallet <path> --out <backup-path> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet restore-file|restorewallet --backup <path> --out <wallet-path> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet verify-backup --wallet <path> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!("  atho-wallet inspect <path>");
    eprintln!("  atho-wallet select-profile lattice|hash --wallet <path> [--wallet-password-env VAR|--wallet-password-stdin]");
    eprintln!(
        "  atho-wallet info|getwalletinfo --wallet <path> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet balance|getbalance --wallet <path> [--network <mainnet|testnet|regnet|prunetest>] [--rpc-url <host:port>] [--cookie-auth|--no-cookie-auth] [--cookie-file <path>] [--rpcuser USER --rpcpassword PASSWORD] [--discovery-limit N] [--min-confirmations N] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet list|listaddresses --wallet <path> [--kind receive|change] [--source preview|generated|--preview|--generated] [--count N] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet list-utxos|listunspent --wallet <path> [--network <mainnet|testnet|regnet|prunetest>] [--rpc-url <host:port>] [--cookie-auth|--no-cookie-auth] [--cookie-file <path>] [--rpcuser USER --rpcpassword PASSWORD] [--discovery-limit N] [--min-confirmations N] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet show-mnemonic|dumpmnemonic --wallet <path> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet receive|getnewaddress --wallet <path> [--count N] [--label <text>] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet change|getrawchangeaddress --wallet <path> [--count N] [--label <text>] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet send|sendtoaddress|sendmany --wallet <path> [--network <mainnet|testnet|regnet|prunetest>] [--rpc-url <host:port>] [--cookie-auth|--no-cookie-auth] [--cookie-file <path>] [--rpcuser USER --rpcpassword PASSWORD] (--address <BASE56_ADDRESS> --amount <ATHO>|--uri <ATHO_URI>|--recipient <BASE56_ADDRESS=ATHO>...) [--input <txid:vout> ...] [--tip-rate N] [--include-tip-in-total] [--change-address <BASE56_ADDRESS>] [--change-outputs N] [--min-confirmations N] [--discovery-limit N] [--dry-run] [--tx-version N] [--lock-time N] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "       Every send pays max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte); --tip-rate only adds optional priority."
    );
    eprintln!(
        "  atho-wallet create-psat --wallet <path> (--address <BASE56_ADDRESS> --amount <ATHO>|--uri <ATHO_URI>|--recipient <BASE56_ADDRESS=ATHO>...) --out <unsigned.psat> [send and RPC options]"
    );
    eprintln!("  atho-wallet analyze-psat [--offline] --input <transaction.psat>");
    eprintln!(
        "  atho-wallet sign-psat [--offline] --wallet <path> --input <unsigned.psat> --out <signed.psat> [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet combine-psat --offline --input <first.psat> --input <second.psat> [--input ...] --out <combined.psat>"
    );
    eprintln!("  atho-wallet finalize-psat --offline --input <signed.psat>");
    eprintln!(
        "  atho-wallet broadcast-psat --input <signed.psat> [--rpc-url <host:port>] [RPC authentication options]"
    );
    eprintln!("  atho-wallet hardware-request --input <unsigned.psat> --out <request.ahwr>");
    eprintln!(
        "  atho-wallet hardware-sign --offline --wallet <path> --input <request.ahwr> --out <response.ahws> --approve-txid <reviewed-txid> [wallet password options]"
    );
    eprintln!(
        "  atho-wallet hardware-apply --request <request.ahwr> --response <response.ahws> --out <signed.psat>"
    );
    eprintln!(
        "  atho-wallet hardware-qr-export --input <request.ahwr|response.ahws> --out <frames.txt>"
    );
    eprintln!(
        "  atho-wallet hardware-qr-import --kind <request|response> --input <frames.txt> --out <artifact>"
    );
    eprintln!(
        "       Offline workflow: create online, inspect and sign on the offline device, then broadcast the signed PSAT online."
    );
    eprintln!(
        "  atho-wallet sign-message|signmessage --wallet <path> --address <BASE56_ADDRESS> (--message <text>|--message-file <path>|--message-stdin) [--out <path>] [--wallet-password <text>|--wallet-password-env VAR|--wallet-password-stdin]"
    );
    eprintln!(
        "  atho-wallet verify-message|verifymessage (--proof <text>|--proof-file <path>|--proof-stdin)"
    );
}

#[derive(Clone, Default, PartialEq, Eq)]
struct PasswordSource {
    direct: Option<String>,
    env_var: Option<String>,
    stdin: bool,
}

impl std::fmt::Debug for PasswordSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordSource(<redacted>)")
    }
}

impl Drop for PasswordSource {
    fn drop(&mut self) {
        self.direct.zeroize();
    }
}

impl PasswordSource {
    fn resolve_optional(&self) -> Result<Zeroizing<String>, String> {
        let mut sources = 0usize;
        if self.direct.is_some() {
            sources += 1;
        }
        if self.env_var.is_some() {
            sources += 1;
        }
        if self.stdin {
            sources += 1;
        }
        if sources > 1 {
            return Err(
                "choose only one of --wallet-password, --wallet-password-env, or --wallet-password-stdin"
                    .to_string(),
            );
        }
        if let Some(value) = &self.direct {
            return Ok(Zeroizing::new(value.clone()));
        }
        if let Some(env_var) = &self.env_var {
            return std::env::var(env_var)
                .map(Zeroizing::new)
                .map_err(|_| format!("wallet password env var {env_var} is not set"));
        }
        if self.stdin {
            let mut input = Zeroizing::new(String::new());
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|err| format!("failed to read wallet password from stdin: {err}"))?;
            while input.ends_with('\n') || input.ends_with('\r') {
                input.pop();
            }
            return Ok(input);
        }
        Ok(Zeroizing::new(String::new()))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TextSource {
    direct: Option<String>,
    file_path: Option<PathBuf>,
    stdin: bool,
}

impl TextSource {
    fn source_count(&self) -> usize {
        let mut count = 0usize;
        if self.direct.is_some() {
            count += 1;
        }
        if self.file_path.is_some() {
            count += 1;
        }
        if self.stdin {
            count += 1;
        }
        count
    }

    fn resolve(&self, label: &str) -> Result<String, String> {
        match self.source_count() {
            0 => Err(format!("{label} source is required")),
            1 => {
                if let Some(value) = &self.direct {
                    return Ok(value.clone());
                }
                if let Some(path) = &self.file_path {
                    return fs::read_to_string(path).map_err(|err| {
                        format!("failed to read {label} file {}: {err}", path.display())
                    });
                }
                let mut input = String::new();
                io::stdin()
                    .read_to_string(&mut input)
                    .map_err(|err| format!("failed to read {label} from stdin: {err}"))?;
                Ok(input)
            }
            _ => Err(format!(
                "choose only one {label} source: direct text, file path, or stdin"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressCommand {
    Receive,
    Change,
}

impl AddressCommand {
    fn label(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Change => "change",
        }
    }

    fn address_label(self, index: usize) -> String {
        format!("{}_address[{index}]", self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressListSource {
    Preview,
    Generated,
}

impl AddressListSource {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "preview" => Ok(Self::Preview),
            "generated" => Ok(Self::Generated),
            _ => Err("address source must be preview or generated".to_string()),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Generated => "generated",
        }
    }

    fn item_label(self, kind: AddressKind) -> &'static str {
        match (self, kind) {
            (Self::Preview, AddressKind::Receive) => "preview_receive",
            (Self::Preview, AddressKind::Change) => "preview_change",
            (Self::Generated, AddressKind::Receive) => "generated_receive",
            (Self::Generated, AddressKind::Change) => "generated_change",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct CreateOptions {
    single_profile: bool,
    network: Network,
    profile: WalletProfile,
    output_path: PathBuf,
    mnemonic_length: MnemonicLength,
    passphrase: String,
    password: PasswordSource,
    allow_plaintext: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct RestoreOptions {
    single_profile: bool,
    network: Network,
    profile: WalletProfile,
    output_path: PathBuf,
    phrase: String,
    passphrase: String,
    password: PasswordSource,
    allow_plaintext: bool,
}

impl Drop for CreateOptions {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

impl Drop for RestoreOptions {
    fn drop(&mut self) {
        self.phrase.zeroize();
        self.passphrase.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WalletAccessOptions {
    wallet_path: PathBuf,
    password: PasswordSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EncryptedFileTransferOptions {
    source_path: PathBuf,
    output_path: PathBuf,
    password: PasswordSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListOptions {
    wallet_path: PathBuf,
    kind: AddressKind,
    source: AddressListSource,
    count: usize,
    password: PasswordSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IssueOptions {
    wallet_path: PathBuf,
    count: usize,
    password: PasswordSource,
    label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignMessageOptions {
    wallet_path: PathBuf,
    password: PasswordSource,
    address: String,
    message: TextSource,
    output_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifyMessageOptions {
    proof: TextSource,
}

#[derive(Clone, PartialEq, Eq, Default)]
struct RpcConnectionOptions {
    network: Option<Network>,
    rpc_address: Option<String>,
    rpc_user: Option<String>,
    rpc_password: Option<String>,
    cookie_auth: Option<bool>,
    cookie_path: Option<PathBuf>,
}

macro_rules! redacted_options_debug {
    ($($options:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $options {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($options), "(<redacted>)"))
            }
        }
    )+};
}
redacted_options_debug!(CreateOptions, RestoreOptions, RpcConnectionOptions);

#[derive(Debug, Clone, PartialEq, Eq)]
struct WalletQueryOptions {
    wallet_path: PathBuf,
    password: PasswordSource,
    rpc: RpcConnectionOptions,
    discovery_limit: usize,
    min_confirmations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SendRecipientInput {
    address: String,
    amount: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SendOptions {
    access: WalletQueryOptions,
    recipients: Vec<SendRecipientInput>,
    include_tip_in_total: bool,
    tip_rate_atoms_per_vbyte: Option<u64>,
    input_refs: Vec<OutpointRef>,
    change_address: Option<String>,
    change_output_count: usize,
    dry_run: bool,
    transaction_version: u16,
    lock_time: u32,
    psat_output: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct ResolvedRpcConnection {
    rpc_address: String,
    client: RpcClient,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Copy, Hash)]
struct OutpointRef {
    txid: [u8; 48],
    output_index: u32,
}

#[derive(Debug, Clone)]
struct WalletOwnedUtxo {
    utxo: UtxoEntry,
    address: WalletAddress,
    confirmations: u64,
    reserved: bool,
    spendable: bool,
}

impl WalletOwnedUtxo {
    fn to_wallet_spend_utxo(&self) -> WalletSpendUtxo {
        WalletSpendUtxo {
            previous_txid: self.utxo.txid,
            output_index: self.utxo.output_index,
            value_atoms: self.utxo.value_atoms,
            locking_script: self.utxo.locking_script.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct WalletScan {
    status: NodeStatus,
    addresses: Vec<WalletAddress>,
    entries: Vec<WalletOwnedUtxo>,
}

impl WalletScan {
    fn balance_summary(&self) -> WalletBalanceSummary {
        let mut summary = WalletBalanceSummary::default();
        for entry in &self.entries {
            summary.total_atoms = summary.total_atoms.saturating_add(entry.utxo.value_atoms);
            if entry.reserved {
                summary.reserved_atoms = summary
                    .reserved_atoms
                    .saturating_add(entry.utxo.value_atoms);
                summary.reserved_utxo_count += 1;
            }
            if entry.spendable {
                summary.spendable_atoms = summary
                    .spendable_atoms
                    .saturating_add(entry.utxo.value_atoms);
                summary.spendable_utxo_count += 1;
            } else if !entry.reserved {
                summary.pending_atoms =
                    summary.pending_atoms.saturating_add(entry.utxo.value_atoms);
            }
        }
        summary
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct WalletBalanceSummary {
    total_atoms: u64,
    spendable_atoms: u64,
    reserved_atoms: u64,
    pending_atoms: u64,
    spendable_utxo_count: usize,
    reserved_utxo_count: usize,
}

#[derive(Debug, Clone, Default)]
struct ChangeTargets {
    wallet_addresses: Vec<WalletAddress>,
    locking_scripts: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct UnsignedSpendAttempt {
    selected: Vec<WalletSpendUtxo>,
    unsigned: WalletUnsignedSpend,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_secret_sources_are_redacted_in_nested_option_debug() {
        let secret = "cli-audit-secret-do-not-log";
        let mut source = PasswordSource::default();
        source.direct = Some(secret.into());
        let options = WalletAccessOptions {
            wallet_path: PathBuf::from("wallet.datafile"),
            password: source,
        };
        let rendered = format!("{options:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(secret));
        let rpc = RpcConnectionOptions {
            rpc_password: Some(secret.into()),
            ..Default::default()
        };
        assert!(!format!("{rpc:?}").contains(secret));
        let create = parse_create_options(&[
            "--out".into(),
            "unused.datafile".into(),
            "--passphrase".into(),
            secret.into(),
        ])
        .unwrap();
        assert!(!format!("{create:?}").contains(secret));
        let restore = RestoreOptions {
            single_profile: false,
            network: Network::Testnet,
            profile: WalletProfile::StandardFalcon512,
            output_path: PathBuf::from("unused.datafile"),
            phrase: secret.into(),
            passphrase: secret.into(),
            password: PasswordSource::default(),
            allow_plaintext: false,
        };
        assert!(!format!("{restore:?}").contains(secret));
    }

    #[test]
    fn single_profile_create_and_restore_flags_are_explicit_and_symmetric() {
        for profile in ["lattice", "hash"] {
            let create = parse_create_options(&[
                "--out".into(),
                "unused.datafile".into(),
                "--single-profile".into(),
                "--profile".into(),
                profile.into(),
            ])
            .unwrap();
            let restore = parse_restore_options(&[
                "--out".into(),
                "unused.datafile".into(),
                "--phrase".into(),
                "not evaluated by option parsing".into(),
                "--single-profile".into(),
                "--profile".into(),
                profile.into(),
            ])
            .unwrap();
            assert!(create.single_profile && restore.single_profile);
            assert_eq!(create.profile, restore.profile);
        }
        assert!(
            !parse_create_options(&["--out".into(), "unused.datafile".into()])
                .unwrap()
                .single_profile
        );
        assert!(
            !parse_restore_options(&[
                "--out".into(),
                "unused.datafile".into(),
                "--phrase".into(),
                "unused".into()
            ])
            .unwrap()
            .single_profile
        );
    }
    use atho_core::address::encode_base56_address;
    use atho_core::transaction::Transaction;
    use atho_node::config::NodeConfig;
    use atho_node::miner::Miner;
    use atho_node::service::NodeService;
    use atho_rpc::response::NetworkDiagnostics;
    use atho_rpc::transport::{read_message, write_message};
    use atho_storage::path::ATHO_DATA_DIR_ENV;
    use atho_wallet::wallet::WalletDatafileMetadata;
    use std::ffi::OsString;
    use std::fs;
    use std::io::BufReader;
    use std::io::ErrorKind;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn temp_wallet_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "atho-wallet-cli-{label}-{}-{nanos}.datafile",
            std::process::id()
        ))
    }

    fn temp_proof_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "atho-wallet-cli-{label}-{}-{nanos}.proof",
            std::process::id()
        ))
    }

    #[test]
    fn headless_backup_authenticates_and_writes_exact_encrypted_copy() {
        let source = temp_wallet_path("backup-source");
        let destination = source.with_extension("backup");
        let duplicate_destination = source.with_extension("duplicate.backup");
        let plaintext_source = source.with_extension("plaintext.datafile");
        let plaintext_destination = source.with_extension("plaintext.backup");
        let password = "headless-backup-password";
        let wallet = Wallet::from_mnemonic(
            MnemonicPhrase::from_entropy(&[0x32; 32], MnemonicLength::Words24)
                .expect("test phrase"),
            "",
            Network::Regnet,
        );
        wallet
            .save_to_datafile(&source, password)
            .expect("save encrypted source");

        run_with_args(&[
            String::from("backupwallet"),
            String::from("--wallet"),
            source.display().to_string(),
            String::from("--out"),
            destination.display().to_string(),
            String::from("--wallet-password"),
            String::from(password),
        ])
        .expect("headless encrypted backup");

        assert!(destination.is_file());
        assert_eq!(
            fs::read(&source).expect("read source"),
            fs::read(&destination).expect("read backup")
        );
        let restored = Wallet::verify_encrypted_datafile(&destination, password)
            .expect("verify encrypted backup");
        assert_eq!(restored.wallet_fingerprint(), wallet.wallet_fingerprint());

        fs::copy(&destination, &duplicate_destination).expect("seed existing destination");
        let duplicate_error = run_with_args(&[
            String::from("backupwallet"),
            String::from("--wallet"),
            source.display().to_string(),
            String::from("--out"),
            duplicate_destination.display().to_string(),
            String::from("--wallet-password"),
            String::from(password),
        ])
        .expect_err("backup must not overwrite an existing destination");
        assert!(duplicate_error.contains("exists") || duplicate_error.contains("open"));

        wallet
            .save_to_datafile(&plaintext_source, "")
            .expect("save plaintext source");
        let plaintext_error = run_with_args(&[
            String::from("backupwallet"),
            String::from("--wallet"),
            plaintext_source.display().to_string(),
            String::from("--out"),
            plaintext_destination.display().to_string(),
            String::from("--wallet-password"),
            String::from(password),
        ])
        .expect_err("plaintext wallet must not be accepted as an encrypted backup");
        let plaintext_error_lower = plaintext_error.to_ascii_lowercase();
        assert!(
            plaintext_error_lower.contains("plaintext")
                || plaintext_error_lower.contains("encrypt"),
            "unexpected plaintext rejection: {plaintext_error}"
        );
        assert!(!plaintext_destination.exists());

        for path in [
            source,
            destination,
            duplicate_destination,
            plaintext_source,
            plaintext_destination,
        ] {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn headless_offline_psat_workflow_signs_and_finalizes() {
        let wallet_path = temp_wallet_path("psat-wallet");
        let unsigned_path = wallet_path.with_extension("unsigned.psat");
        let signed_path = wallet_path.with_extension("signed.psat");
        let phrase = MnemonicPhrase::from_entropy(&[0x33; 32], MnemonicLength::Words24)
            .expect("test phrase");
        let mut wallet = Wallet::from_mnemonic(phrase, "", Network::Regnet);
        let funded = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        wallet
            .save_to_datafile(&wallet_path, "")
            .expect("save test wallet");
        let previous = atho_core::transaction::Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![
                atho_core::transaction::TxOutput {
                    value_atoms: 0,
                    locking_script: vec![0; 32],
                },
                atho_core::transaction::TxOutput {
                    value_atoms: 2_000_000,
                    locking_script: funded.locking_script.clone(),
                },
            ],
            lock_time: 0,
            witness: Vec::new(),
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 1,
            value_atoms: 2_000_000,
            locking_script: funded.locking_script.clone(),
        }];
        let unsigned = wallet
            .build_unsigned_payment_transaction(WalletSpendRequest {
                selected_utxos: selected.clone(),
                recipient_digest: [0x72; 32],
                amount_atoms: 250_000,
                recipient_outputs: Vec::new(),
                include_fee_in_total: false,
                fee_rate_atoms_per_vbyte: Some(0),
                transaction_version: 1,
                lock_time: 0,
                change_address: Some(change),
                change_locking_script: None,
                change_locking_scripts: Vec::new(),
            })
            .expect("build unsigned spend");
        Psat::from_unsigned_spend_with_prevouts(&wallet, unsigned, &selected, vec![previous], 0)
            .expect("create PSAT")
            .write_read_only(&unsigned_path)
            .expect("write unsigned PSAT");

        run_with_args(&[
            String::from("sign-psat"),
            String::from("--offline"),
            String::from("--wallet"),
            wallet_path.display().to_string(),
            String::from("--input"),
            unsigned_path.display().to_string(),
            String::from("--out"),
            signed_path.display().to_string(),
        ])
        .expect("headless offline sign");
        run_with_args(&[
            String::from("analyze-psat"),
            String::from("--offline"),
            String::from("--input"),
            signed_path.display().to_string(),
        ])
        .expect("headless offline analyze");
        run_with_args(&[
            String::from("finalize-psat"),
            String::from("--offline"),
            String::from("--input"),
            signed_path.display().to_string(),
        ])
        .expect("headless offline finalization");

        let signed = Psat::read(&signed_path).expect("read signed PSAT");
        assert!(signed.is_complete());
        let transaction = signed.finalize().expect("finalize signed PSAT");
        atho_storage::validation::verify_transaction_signature(&transaction, Network::Regnet)
            .expect("consensus-valid offline signature");

        let _ = fs::remove_file(wallet_path);
        let _ = fs::remove_file(unsigned_path);
        let _ = fs::remove_file(signed_path);
    }

    fn temp_node_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "atho-wallet-cli-{label}-node-{}-{nanos}",
            std::process::id()
        ))
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set_path(key: &'static str, value: &Path) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(previous) = self.previous.take() {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    fn load_metadata(path: &Path) -> WalletDatafileMetadata {
        Wallet::inspect_datafile(path).expect("inspect wallet datafile")
    }

    fn mock_node_status(network: Network, block_count: u64) -> NodeStatus {
        NodeStatus {
            network,
            block_count,
            blockchain_size_bytes: 0,
            wallet_scan_result_pagination: true,
            tip_hash: [9; 48],
            tip_timestamp: 0,
            estimated_hashrate_hps: 0,
            mempool_count: 0,
            mempool_total_fee_atoms: 0,
            mempool_fingerprint: [0; 32],
            running: true,
            headers_synced: true,
            sync_best_height: block_count,
            timestamp_status: Default::default(),
            network_diagnostics: NetworkDiagnostics {
                safe_to_serve: true,
                peer_count: 3,
                ..NetworkDiagnostics::default()
            },
            network_privacy: Default::default(),
        }
    }

    #[allow(clippy::type_complexity)]
    fn spawn_wallet_rpc_server(
        network: Network,
        block_count: u64,
        utxos: Vec<UtxoEntry>,
        expected_connections: usize,
    ) -> (
        String,
        Arc<Mutex<Vec<RpcRequest>>>,
        Arc<Mutex<Option<(Transaction, u64)>>>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc test listener");
        let address = listener.local_addr().expect("listener addr").to_string();
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let submitted = Arc::new(Mutex::new(None));
        let requests_clone = Arc::clone(&requests);
        let submitted_clone = Arc::clone(&submitted);
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while requests_clone.lock().expect("requests len").len() < expected_connections {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            panic!(
                                "timed out waiting for rpc requests: received {} expected {}",
                                requests_clone.lock().expect("requests len").len(),
                                expected_connections
                            );
                        }
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    Err(err) => panic!("accept failed: {err}"),
                };
                let reader_stream = stream.try_clone().expect("clone stream");
                let mut reader = BufReader::new(reader_stream);
                let request = read_message::<_, RpcRequest>(&mut reader).expect("read request");
                let request = match request {
                    RpcRequest::Authenticated { request, .. } => *request,
                    other => other,
                };
                requests_clone
                    .lock()
                    .expect("requests lock")
                    .push(request.clone());
                let response = match request {
                    RpcRequest::GetNodeStatus => {
                        RpcResponse::NodeStatus(mock_node_status(network, block_count))
                    }
                    RpcRequest::ListUtxos => RpcResponse::Utxos(utxos.clone()),
                    RpcRequest::GetMempoolSpentInputs => {
                        RpcResponse::MempoolSpentInputs(Vec::new())
                    }
                    RpcRequest::SubmitTransaction {
                        transaction,
                        fee_atoms,
                    } => {
                        *submitted_clone.lock().expect("submit lock") =
                            Some((transaction.clone(), fee_atoms));
                        RpcResponse::TransactionSubmitted(transaction.txid())
                    }
                    other => panic!("unexpected rpc request {other:?}"),
                };
                write_message(&mut stream, &response).expect("write response");
            }
        });
        (address, requests, submitted, handle)
    }

    fn spawn_live_wallet_rpc_server(
        service: NodeService,
    ) -> (
        String,
        Arc<Mutex<NodeService>>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live rpc test listener");
        let address = listener.local_addr().expect("listener addr").to_string();
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");
        let shared = Arc::new(Mutex::new(service));
        let shared_clone = Arc::clone(&shared);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || loop {
            if stop_clone.load(Ordering::Acquire) {
                break;
            }
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(err) => panic!("accept failed: {err}"),
            };
            let reader_stream = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(reader_stream);
            let request = read_message::<_, RpcRequest>(&mut reader).expect("read request");
            let response = shared_clone
                .lock()
                .expect("service lock")
                .handle_mut(request);
            write_message(&mut stream, &response).expect("write response");
        });
        (address, shared, stop, handle)
    }

    #[test]
    fn create_requires_password_without_plaintext_override() {
        let path = temp_wallet_path("password-required");
        let args = vec![
            String::from("create"),
            String::from("regnet"),
            String::from("--out"),
            path.display().to_string(),
        ];
        let err = run_with_args(&args).expect_err("create should reject plaintext by default");
        assert!(err.contains("wallet password required"));
        assert!(!path.exists());
    }

    #[test]
    fn create_with_password_writes_encrypted_datafile_metadata() {
        let path = temp_wallet_path("encrypted");
        let create_args = vec![
            String::from("create"),
            String::from("testnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--wallet-password"),
            String::from("secret"),
        ];
        run_with_args(&create_args).expect("create wallet");

        let metadata = load_metadata(&path);
        assert_eq!(metadata.network, Network::Testnet);
        assert_eq!(
            metadata.encryption_mode,
            WalletEncryptionMode::PasswordAes256Gcm
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn create_receive_and_change_persist_headless_wallet_state() {
        let path = temp_wallet_path("round-trip");
        let create_args = vec![
            String::from("create"),
            String::from("prunetest"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--allow-plaintext"),
        ];
        run_with_args(&create_args).expect("create wallet");

        let metadata = load_metadata(&path);
        assert_eq!(metadata.network, Network::Prunetest);
        assert_eq!(metadata.encryption_mode, WalletEncryptionMode::Plaintext);

        let receive_args = vec![
            String::from("receive"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--count"),
            String::from("2"),
        ];
        run_with_args(&receive_args).expect("issue receive addresses");

        let change_args = vec![
            String::from("change"),
            String::from("--wallet"),
            path.display().to_string(),
        ];
        run_with_args(&change_args).expect("issue change address");

        let wallet = Wallet::load_from_datafile(&path, "").expect("reload wallet");
        assert_eq!(wallet.highest_generated_indices(), (Some(1), Some(0)));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn restore_accepts_plaintext_when_explicitly_allowed() {
        let path = temp_wallet_path("restore-plaintext");
        let phrase = MnemonicPhrase::from_entropy(&[7u8; 16], MnemonicLength::Words12)
            .expect("mnemonic")
            .as_sentence();
        let args = vec![
            String::from("restore"),
            String::from("regnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--phrase"),
            phrase.clone(),
            String::from("--allow-plaintext"),
        ];
        run_with_args(&args).expect("restore plaintext wallet");
        let metadata = load_metadata(&path);
        assert_eq!(metadata.network, Network::Regnet);
        assert_eq!(metadata.encryption_mode, WalletEncryptionMode::Plaintext);
        let wallet = Wallet::load_from_datafile(&path, "").expect("load plaintext wallet");
        assert_eq!(wallet.mnemonic_sentence().as_deref(), Some(phrase.as_str()));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn bitcoin_style_aliases_and_wallet_info_work() {
        let path = temp_wallet_path("aliases");
        let create_args = vec![
            String::from("create"),
            String::from("testnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--allow-plaintext"),
        ];
        run_with_args(&create_args).expect("create wallet");

        let new_receive_args = vec![
            String::from("getnewaddress"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--label"),
            String::from("primary"),
        ];
        run_with_args(&new_receive_args).expect("issue receive alias");

        let new_change_args = vec![
            String::from("getrawchangeaddress"),
            String::from("--wallet"),
            path.display().to_string(),
        ];
        run_with_args(&new_change_args).expect("issue change alias");

        let info_args = vec![
            String::from("getwalletinfo"),
            String::from("--wallet"),
            path.display().to_string(),
        ];
        run_with_args(&info_args).expect("wallet info alias");

        let list_args = vec![
            String::from("listaddresses"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--generated"),
            String::from("--kind"),
            String::from("receive"),
            String::from("--count"),
            String::from("1"),
        ];
        run_with_args(&list_args).expect("list addresses alias");

        let wallet = Wallet::load_from_datafile(&path, "").expect("load wallet");
        assert_eq!(wallet.highest_generated_indices(), (Some(0), Some(0)));
        assert_eq!(
            wallet
                .address_book
                .last()
                .expect("address book entry")
                .path
                .kind,
            AddressKind::Change
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn message_signing_and_verification_work_headlessly() {
        let path = temp_wallet_path("messages");
        let proof_path = temp_proof_path("messages");
        let create_args = vec![
            String::from("create"),
            String::from("regnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--allow-plaintext"),
        ];
        run_with_args(&create_args).expect("create wallet");

        let receive_args = vec![
            String::from("receive"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--label"),
            String::from("signer"),
        ];
        run_with_args(&receive_args).expect("issue receive address");

        let info_args = vec![
            String::from("info"),
            String::from("--wallet"),
            path.display().to_string(),
        ];
        run_with_args(&info_args).expect("wallet info");

        let mnemonic_args = vec![
            String::from("show-mnemonic"),
            String::from("--wallet"),
            path.display().to_string(),
        ];
        run_with_args(&mnemonic_args).expect("show mnemonic");

        let wallet = Wallet::load_from_datafile(&path, "").expect("load wallet");
        let address = wallet
            .generated_receive_addresses(1)
            .into_iter()
            .next()
            .expect("generated receive address")
            .address;

        let sign_args = vec![
            String::from("sign-message"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--address"),
            address,
            String::from("--message"),
            String::from("Atho headless signing test"),
            String::from("--out"),
            proof_path.display().to_string(),
        ];
        run_with_args(&sign_args).expect("sign message");
        assert!(proof_path.exists());

        let verify_args = vec![
            String::from("verify-message"),
            String::from("--proof-file"),
            proof_path.display().to_string(),
        ];
        run_with_args(&verify_args).expect("verify message");

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(proof_path);
    }

    #[test]
    fn parse_send_options_accepts_multi_recipient_and_manual_inputs() {
        let args = vec![
            String::from("--wallet"),
            String::from("/tmp/demo.datafile"),
            String::from("--recipient"),
            String::from("RdemoAddress=1.500000"),
            String::from("--recipient"),
            String::from("RsecondAddress:2.000000"),
            String::from("--input"),
            format!("{}:0", hex::encode([7u8; 48])),
            String::from("--tip-rate"),
            String::from("0"),
            String::from("--change-outputs"),
            String::from("2"),
            String::from("--dry-run"),
        ];
        let parsed = parse_send_options(&args).expect("parse send options");
        assert_eq!(parsed.recipients.len(), 2);
        assert_eq!(parsed.input_refs.len(), 1);
        assert_eq!(parsed.change_output_count, 2);
        assert!(parsed.dry_run);
        assert_eq!(parsed.tip_rate_atoms_per_vbyte, Some(0));
    }

    #[test]
    fn send_broadcasts_from_headless_wallet() {
        let path = temp_wallet_path("real-send");
        run_with_args(&[
            String::from("create"),
            String::from("regnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--allow-plaintext"),
        ])
        .expect("create wallet");
        run_with_args(&[
            String::from("receive"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--count"),
            String::from("2"),
        ])
        .expect("issue receive addresses");

        let wallet = Wallet::load_from_datafile(&path, "").expect("load wallet");
        let generated_addresses = wallet.generated_receive_addresses(2);
        let funding_address = generated_addresses
            .first()
            .cloned()
            .expect("generated receive address");
        let recipient_digest = generated_addresses
            .get(1)
            .cloned()
            .expect("second generated address");
        let unit = atoms_per_atho_for_network(Network::Regnet);
        let utxos = vec![UtxoEntry::new(
            Network::Regnet,
            [4; 48],
            1,
            5 * unit,
            funding_address.locking_script.clone(),
            195,
            false,
        )];
        let (rpc_address, requests, submitted, handle) =
            spawn_wallet_rpc_server(Network::Regnet, 200, utxos, 4);

        run_with_args(&[
            String::from("send"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--rpc-url"),
            rpc_address,
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
            String::from("--tip-rate"),
            String::from("100"),
            String::from("--change-address"),
            funding_address.address.clone(),
            String::from("--address"),
            recipient_digest.address.clone(),
            String::from("--amount"),
            String::from("1.250000"),
        ])
        .expect("send and broadcast");

        handle.join().expect("rpc server join");
        assert_eq!(requests.lock().expect("requests").len(), 4);
        let submitted = submitted.lock().expect("submitted");
        let (transaction, fee_atoms) = submitted.as_ref().expect("submitted tx");
        let recipient_atoms = unit + unit / 4;
        assert!(*fee_atoms > 0);
        assert_eq!(transaction.inputs.len(), 1);
        assert!(transaction.outputs.len() >= 2);
        assert!(transaction.outputs.iter().any(|output| {
            output.locking_script == recipient_digest.locking_script.clone()
                && output.value_atoms == recipient_atoms
        }));

        let reloaded = Wallet::load_from_datafile(&path, "").expect("reload wallet");
        assert_eq!(reloaded.highest_generated_indices(), (Some(1), None));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn headless_wallet_send_round_trips_against_live_regnet_node_service() {
        let root = temp_node_root("live-send");
        fs::create_dir_all(&root).expect("root");
        let _data_dir = EnvVarGuard::set_path(ATHO_DATA_DIR_ENV, &root);

        let path = temp_wallet_path("live-send");
        run_with_args(&[
            String::from("create"),
            String::from("regnet"),
            String::from("--out"),
            path.display().to_string(),
            String::from("--allow-plaintext"),
        ])
        .expect("create wallet");
        run_with_args(&[
            String::from("receive"),
            String::from("--wallet"),
            path.display().to_string(),
        ])
        .expect("issue funding address");
        run_with_args(&[
            String::from("change"),
            String::from("--wallet"),
            path.display().to_string(),
        ])
        .expect("issue change address");

        let wallet = Wallet::load_from_datafile(&path, "").expect("load wallet");
        let funding_address = wallet
            .generated_receive_addresses(1)
            .into_iter()
            .next()
            .expect("funding address");
        let change_address = wallet
            .generated_change_addresses(1)
            .into_iter()
            .next()
            .expect("change address");
        let recipient_digest = [0x91; 32];
        let recipient_address = encode_base56_address(Network::Regnet, &recipient_digest);
        let unit = atoms_per_atho_for_network(Network::Regnet);
        let setup_miner = Miner::new(1);

        let mut service = NodeService::new(NodeConfig::new(Network::Regnet));
        service.start();
        service.sandbox_with_node_mut(|node| {
            for _ in 0..5 {
                let block =
                    setup_miner.solve_block(node.build_candidate_block().expect("setup block"));
                node.connect_block(&block).expect("connect setup block");
            }
            node.dev_seed_chainstate(
                node.height(),
                node.tip_hash(),
                [UtxoEntry::new(
                    Network::Regnet,
                    [0x44; 48],
                    0,
                    5 * unit,
                    funding_address.locking_script.clone(),
                    0,
                    false,
                )],
            )
            .expect("seed wallet utxo");
            node.dev_persist_seeded_chainstate()
                .expect("persist seeded wallet utxo");
            assert!(node.utxo_entries().any(|entry| {
                entry.locking_script == funding_address.locking_script.clone()
                    && entry.value_atoms == 5 * unit
            }));
        });

        let (rpc_address, shared_service, stop, handle) = spawn_live_wallet_rpc_server(service);
        let client = RpcClient::new(rpc_address.clone());

        let wallet_before = Wallet::load_from_datafile(&path, "").expect("reload wallet");
        assert_eq!(wallet_before.all_addresses().len(), 2);
        assert_eq!(
            wallet_before
                .address_for_payment_digest(&funding_address.payment_digest)
                .expect("funding address in address book")
                .address,
            funding_address.address
        );
        let rpc_utxos = match client.call(&RpcRequest::ListUtxos) {
            Ok(RpcResponse::Utxos(utxos)) => utxos,
            Ok(other) => panic!("unexpected utxo response before scan: {other:?}"),
            Err(err) => panic!("live rpc utxo lookup failed before scan: {err}"),
        };
        assert!(rpc_utxos.iter().any(|utxo| {
            utxo.locking_script == funding_address.locking_script.clone()
                && utxo.value_atoms == 5 * unit
        }));
        let scan_before = scan_wallet_utxos(
            &wallet_before,
            &client,
            &rpc_address,
            0,
            DEFAULT_WALLET_MIN_CONFIRMATIONS,
        )
        .expect("scan funded wallet");
        let summary_before = scan_before.balance_summary();
        assert_eq!(summary_before.total_atoms, 5 * unit);
        assert_eq!(summary_before.spendable_atoms, 5 * unit);
        assert_eq!(scan_before.entries.len(), 1);

        run_with_args(&[
            String::from("getbalance"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-url"),
            rpc_address.clone(),
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
        ])
        .expect("headless balance query");
        run_with_args(&[
            String::from("listunspent"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-url"),
            rpc_address.clone(),
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
        ])
        .expect("headless utxo query");

        run_with_args(&[
            String::from("send"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-url"),
            rpc_address.clone(),
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
            String::from("--tip-rate"),
            String::from("0"),
            String::from("--change-address"),
            change_address.address.clone(),
            String::from("--address"),
            recipient_address.clone(),
            String::from("--amount"),
            String::from("1.250000"),
        ])
        .expect("send through live regnet node service");

        let mut submitted_fee_atoms = 0u64;
        let recipient_atoms = unit + unit / 4;
        shared_service
            .lock()
            .expect("service lock")
            .sandbox_with_node_mut(|node| {
                assert_eq!(node.mempool_len(), 1);
                let tx = node
                    .mempool_transactions()
                    .into_iter()
                    .next()
                    .expect("mempool transaction");
                submitted_fee_atoms =
                    5 * unit - tx.checked_output_value_atoms().expect("mempool tx outputs");
                assert!(tx.outputs.iter().any(|output| {
                    output.locking_script
                        == atho_core::address::falcon_locking_script(&recipient_digest)
                        && output.value_atoms == recipient_atoms
                }));
                let block = Miner::new(1)
                    .solve_block(node.build_candidate_block().expect("candidate block"));
                node.connect_block(&block).expect("connect mined block");
                for _ in 0..5 {
                    let extra_block = Miner::new(1)
                        .solve_block(node.build_candidate_block().expect("follow-up block"));
                    node.connect_block(&extra_block)
                        .expect("connect follow-up block");
                }
                assert_eq!(node.mempool_len(), 0);
                assert_eq!(node.height(), 11);
            });

        let status = request_node_status(&client).expect("node status after block");
        assert_eq!(status.network, Network::Regnet);
        assert_eq!(status.block_count, 11);

        let wallet_after = Wallet::load_from_datafile(&path, "").expect("reload wallet after send");
        let scan_after = scan_wallet_utxos(
            &wallet_after,
            &client,
            &rpc_address,
            0,
            DEFAULT_WALLET_MIN_CONFIRMATIONS,
        )
        .expect("scan changed wallet");
        let summary_after = scan_after.balance_summary();
        assert_eq!(
            summary_after.total_atoms,
            5 * unit - recipient_atoms - submitted_fee_atoms
        );
        assert_eq!(
            summary_after.spendable_atoms,
            5 * unit - recipient_atoms - submitted_fee_atoms
        );
        assert_eq!(scan_after.entries.len(), 1);
        assert_eq!(
            scan_after.entries[0].address.address,
            change_address.address
        );

        run_with_args(&[
            String::from("getbalance"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-url"),
            rpc_address.clone(),
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
        ])
        .expect("post-confirm balance query");
        run_with_args(&[
            String::from("listunspent"),
            String::from("--wallet"),
            path.display().to_string(),
            String::from("--network"),
            String::from("regnet"),
            String::from("--rpc-url"),
            rpc_address,
            String::from("--no-cookie-auth"),
            String::from("--discovery-limit"),
            String::from("0"),
        ])
        .expect("post-confirm utxo query");

        shared_service.lock().expect("service lock").stop();
        stop.store(true, Ordering::Release);
        handle.join().expect("rpc server join");

        let _ = fs::remove_file(path);
        let _ = fs::remove_dir_all(root);
    }
}

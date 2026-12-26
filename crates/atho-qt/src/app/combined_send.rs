// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! A payment may span profiles, but every transaction remains homogeneous.
use super::*;

fn checked_sum(mut values: impl Iterator<Item = u64>) -> Result<u64, String> {
    values.try_fold(0u64, |sum, value| {
        sum.checked_add(value)
            .ok_or("Payment amount overflow".into())
    })
}

fn normalized_plan(
    wallet: &Wallet,
    inputs: &[WalletSpendUtxo],
    recipient: &WalletSpendRecipient,
    amount: u64,
    inclusive: bool,
    rate: Option<u64>,
) -> Result<WalletSpendBatchPlan, String> {
    let mut plan = wallet
        .plan_single_recipient_batches(
            inputs,
            WalletSpendRecipient {
                locking_script: recipient.locking_script.clone(),
                amount_atoms: amount,
            },
            inclusive,
            rate,
        )
        .map_err(|e| e.to_string())?;
    for chunk in &mut plan.chunks {
        let input = checked_sum(chunk.selected_utxos.iter().map(|u| u.value_atoms))?;
        let recipient_amount = if inclusive {
            chunk
                .requested_amount_atoms
                .checked_sub(chunk.estimate.estimated_fee_atoms)
                .ok_or("Amount cannot cover its fee")?
        } else {
            chunk.requested_amount_atoms
        };
        if recipient_amount < DUST_RELAY_VALUE_ATOMS {
            return Err("A payment part would be below the minimum output after fees".into());
        }
        if !chunk.change_required {
            let fee = input
                .checked_sub(recipient_amount)
                .ok_or("Invalid payment part")?;
            // Inclusive review subtracts the total fee from the total budget.
            // A dust remainder must therefore be counted in the part's budget.
            if inclusive {
                chunk.requested_amount_atoms = input;
                chunk.recipient.amount_atoms = input;
            }
            chunk.estimate.estimated_fee_atoms = fee;
        }
    }
    plan.requested_amount_atoms =
        checked_sum(plan.chunks.iter().map(|c| c.requested_amount_atoms))?;
    if plan.requested_amount_atoms != amount {
        return Err("Payment partition would exceed the reviewed budget".into());
    }
    plan.estimated_total_fee_atoms =
        checked_sum(plan.chunks.iter().map(|c| c.estimate.estimated_fee_atoms))?;
    Ok(plan)
}

fn minimum_budget(
    wallet: &Wallet,
    inputs: &[WalletSpendUtxo],
    recipient: &WalletSpendRecipient,
    inclusive: bool,
    rate: Option<u64>,
) -> Option<u64> {
    let mut amount = DUST_RELAY_VALUE_ATOMS;
    for _ in 0..64 {
        if normalized_plan(wallet, inputs, recipient, amount, inclusive, rate).is_ok() {
            return Some(amount);
        }
        if !inclusive {
            return None;
        }
        let plan = wallet
            .plan_single_recipient_batches(
                inputs,
                WalletSpendRecipient {
                    locking_script: recipient.locking_script.clone(),
                    amount_atoms: amount,
                },
                true,
                rate,
            )
            .ok()?;
        let next = plan
            .estimated_total_fee_atoms
            .checked_add(DUST_RELAY_VALUE_ATOMS.checked_mul(plan.chunks.len() as u64)?)?;
        if next <= amount {
            // A tiny profile can be spendable only as an exact sweep: it has
            // enough for a payment, but not for both payment and change.
            let total = checked_sum(inputs.iter().map(|u| u.value_atoms)).ok()?;
            return normalized_plan(wallet, inputs, recipient, total, inclusive, rate)
                .ok()
                .map(|_| total);
        }
        amount = next;
    }
    None
}

pub(super) fn plan_combined(
    wallet: &Wallet,
    candidates: &[SpendableWalletUtxo],
    recipient: WalletSpendRecipient,
    inclusive: bool,
    rate: Option<u64>,
) -> Result<WalletSpendBatchPlan, String> {
    let mut seen = HashSet::new();
    if candidates
        .iter()
        .any(|candidate| !seen.insert((candidate.utxo.txid, candidate.utxo.output_index)))
    {
        return Err("Duplicate wallet outpoint in payment candidates".into());
    }
    let mut sources = Vec::new();
    for profile in [
        WalletProfile::StandardFalcon512,
        WalletProfile::HashSlhDsaShake128s,
    ] {
        let Some(branch) = wallet.branch(profile) else {
            continue;
        };
        let inputs = candidates
            .iter()
            .filter(|c| c.address.profile == profile)
            .map(|c| WalletSpendUtxo {
                previous_txid: c.utxo.txid,
                output_index: c.utxo.output_index,
                value_atoms: c.utxo.value_atoms,
                locking_script: c.utxo.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        if !inputs.is_empty() {
            sources.push((branch, inputs));
        }
    }
    let mut options = Vec::new();
    for (branch, inputs) in &sources {
        if let Ok(plan) = normalized_plan(
            branch,
            inputs,
            &recipient,
            recipient.amount_atoms,
            inclusive,
            rate,
        ) {
            options.push(plan);
        }
    }
    if sources.len() == 2 {
        for order in [[0usize, 1usize], [1, 0]] {
            let (first, first_inputs) = &sources[order[0]];
            let (last, last_inputs) = &sources[order[1]];
            let capacity = |branch: &Wallet, inputs: &[WalletSpendUtxo]| -> Option<u64> {
                let total = checked_sum(inputs.iter().map(|u| u.value_atoms)).ok()?;
                let sweep = normalized_plan(branch, inputs, &recipient, total, true, rate).ok()?;
                if inclusive {
                    Some(total)
                } else {
                    total.checked_sub(sweep.estimated_total_fee_atoms)
                }
            };
            let (Some(first_cap), Some(last_cap), Some(first_min), Some(last_min)) = (
                capacity(first, first_inputs),
                capacity(last, last_inputs),
                minimum_budget(first, first_inputs, &recipient, inclusive, rate),
                minimum_budget(last, last_inputs, &recipient, inclusive, rate),
            ) else {
                continue;
            };
            let low = first_min.max(recipient.amount_atoms.saturating_sub(last_cap));
            let Some(high) = recipient
                .amount_atoms
                .checked_sub(last_min)
                .map(|v| v.min(first_cap))
            else {
                continue;
            };
            if low > high {
                continue;
            }
            let mut allocations = vec![high, low, low + (high - low) / 2];
            allocations.sort_unstable();
            allocations.dedup();
            for allocation in allocations {
                let Ok(mut a) =
                    normalized_plan(first, first_inputs, &recipient, allocation, inclusive, rate)
                else {
                    continue;
                };
                let Ok(b) = normalized_plan(
                    last,
                    last_inputs,
                    &recipient,
                    recipient.amount_atoms - allocation,
                    inclusive,
                    rate,
                ) else {
                    continue;
                };
                a.chunks.extend(b.chunks);
                a.requested_amount_atoms = recipient.amount_atoms;
                a.total_input_atoms = a
                    .total_input_atoms
                    .checked_add(b.total_input_atoms)
                    .ok_or("Payment amount overflow")?;
                a.estimated_total_fee_atoms = a
                    .estimated_total_fee_atoms
                    .checked_add(b.estimated_total_fee_atoms)
                    .ok_or("Payment fee overflow")?;
                options.push(a);
            }
        }
    }
    options.into_iter().min_by_key(|plan| (plan.estimated_total_fee_atoms, plan.chunks.iter().map(|c| c.estimate.signer_group_count).sum::<usize>(), plan.chunks.len(), plan.chunks.iter().filter(|c| c.change_required).count(), plan.total_input_atoms)).ok_or_else(|| "The available coins cannot cover this payment and its fees with valid minimum-size outputs. Try Max (fees included), a smaller amount, or Advanced coin control.".into())
}

pub(super) fn chunk_profile(
    chunk: &atho_wallet::wallet::WalletSpendBatchChunk,
) -> Result<WalletProfile, String> {
    let profile = chunk
        .selected_utxos
        .first()
        .and_then(|u| {
            atho_core::address::authorization_profile_from_locking_script(&u.locking_script)
        })
        .ok_or("Payment part has no valid inputs")?;
    let profile = [
        WalletProfile::StandardFalcon512,
        WalletProfile::HashSlhDsaShake128s,
    ]
    .into_iter()
    .find(|p| p.authorization_profile() == profile)
    .ok_or("Unsupported payment profile")?;
    if chunk.selected_utxos.iter().any(|u| {
        atho_core::address::authorization_profile_from_locking_script(&u.locking_script)
            != Some(profile.authorization_profile())
    }) {
        return Err("Mixed profiles in one transaction are not permitted".into());
    }
    Ok(profile)
}

pub(super) fn max_budget(
    wallet: &Wallet,
    candidates: &[SpendableWalletUtxo],
    script: Vec<u8>,
) -> Result<u64, String> {
    let mut total = 0u64;
    for profile in [
        WalletProfile::StandardFalcon512,
        WalletProfile::HashSlhDsaShake128s,
    ] {
        let Some(branch) = wallet.branch(profile) else {
            continue;
        };
        let inputs = candidates
            .iter()
            .filter(|c| c.address.profile == profile)
            .map(|c| WalletSpendUtxo {
                previous_txid: c.utxo.txid,
                output_index: c.utxo.output_index,
                value_atoms: c.utxo.value_atoms,
                locking_script: c.utxo.locking_script.clone(),
            })
            .collect::<Vec<_>>();
        let sum = checked_sum(inputs.iter().map(|u| u.value_atoms))?;
        if normalized_plan(
            branch,
            &inputs,
            &WalletSpendRecipient {
                locking_script: script.clone(),
                amount_atoms: sum,
            },
            sum,
            true,
            None,
        )
        .is_ok()
        {
            total = total.checked_add(sum).ok_or("Amount overflow")?;
        }
    }
    if total == 0 {
        return Err("No available profile can cover its transaction fee and minimum output".into());
    }
    Ok(total)
}

impl DesktopApp {
    pub(super) fn batch_change_previews(
        &self,
        plan: &WalletSpendBatchPlan,
    ) -> Result<Vec<Option<WalletAddress>>, String> {
        let wallet = self.wallet_ref().ok_or("Unlock the wallet first")?;
        let mut used = [0usize; 2];
        plan.chunks
            .iter()
            .map(|chunk| {
                if !chunk.change_required || self.send_change_mode == SendChangeMode::Custom {
                    return Ok(None);
                }
                let profile = chunk_profile(chunk)?;
                let index = usize::from(profile == WalletProfile::HashSlhDsaShake128s);
                used[index] += 1;
                wallet
                    .branch(profile)
                    .ok_or("Payment profile unavailable")?
                    .change_addresses(used[index])
                    .last()
                    .cloned()
                    .map(Some)
                    .ok_or("Cannot preview wallet change".into())
            })
            .collect()
    }

    pub(super) fn reserve_batch_changes(
        &mut self,
        plan: &WalletSpendBatchPlan,
    ) -> Result<Vec<Option<WalletAddress>>, String> {
        let original = self.wallet_ref().ok_or("Unlock the wallet first")?.profile;
        let mut addresses = Vec::new();
        for chunk in &plan.chunks {
            let profile = chunk_profile(chunk)?;
            if self.wallet_ref().and_then(|w| w.branch(profile)).is_none() {
                return Err("Payment profile unavailable".into());
            }
            if chunk.change_required && self.send_change_mode != SendChangeMode::Custom {
                let wallet = self.wallet_mut().ok_or("Unlock the wallet first")?;
                wallet.select_profile(profile);
                let address = wallet.try_checkout_change_address_with_label(None);
                wallet.select_profile(original);
                addresses.push(Some(address.map_err(|error| error.to_string())?));
            } else {
                addresses.push(None);
            }
        }
        self.wallet_mut()
            .ok_or("Unlock the wallet first")?
            .select_profile(original);
        if addresses.iter().any(Option::is_some) {
            for address in addresses.iter().flatten() {
                self.append_generated_address(address.clone());
            }
            self.persist_loaded_wallet_state()?;
        }
        Ok(addresses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Wallet, Vec<SpendableWalletUtxo>, WalletSpendRecipient) {
        let mut wallet =
            Wallet::from_seed(atho_wallet::hd::WalletSeed([0xc7; 32]), Network::Regnet);
        let a = wallet.checkout_receive_address();
        wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
        let b = wallet.checkout_receive_address();
        wallet.select_profile(WalletProfile::StandardFalcon512);
        let candidates = [a, b]
            .into_iter()
            .enumerate()
            .map(|(i, address)| SpendableWalletUtxo {
                utxo: UtxoEntry::new(
                    Network::Regnet,
                    [i as u8 + 1; 48],
                    0,
                    1_000_000,
                    address.locking_script.clone(),
                    1,
                    false,
                ),
                address,
            })
            .collect();
        (
            wallet,
            candidates,
            WalletSpendRecipient {
                locking_script: atho_core::address::falcon_locking_script(&[0x78; 32]).to_vec(),
                amount_atoms: 1_500_000,
            },
        )
    }

    #[test]
    fn combined_send_max_and_partial_have_valid_signatures_exact_fees_and_change() {
        let (mut wallet, candidates, mut recipient) = fixture();
        assert_eq!(
            max_budget(&wallet, &candidates, recipient.locking_script.clone()).unwrap(),
            2_000_000
        );
        for (inclusive, rate) in [(false, 0), (true, 0), (false, 3), (true, 3)] {
            recipient.amount_atoms = if inclusive { 2_000_000 } else { 1_500_000 };
            let plan = plan_combined(
                &wallet,
                &candidates,
                recipient.clone(),
                inclusive,
                Some(rate),
            )
            .unwrap();
            assert_eq!(plan.chunks.len(), 2);
            let mut paid = 0u64;
            let mut fees = 0u64;
            let mut seen = HashSet::new();
            for chunk in &plan.chunks {
                let profile = chunk_profile(chunk).unwrap();
                wallet.select_profile(profile);
                let change_address = chunk
                    .change_required
                    .then(|| wallet.checkout_change_address());
                let request = WalletSpendRequest {
                    selected_utxos: chunk.selected_utxos.clone(),
                    recipient_digest: [0x78; 32],
                    amount_atoms: chunk.requested_amount_atoms,
                    recipient_outputs: vec![chunk.recipient.clone()],
                    include_fee_in_total: inclusive,
                    fee_rate_atoms_per_vbyte: Some(rate),
                    transaction_version: 1,
                    lock_time: 0,
                    change_address,
                    change_locking_script: None,
                    change_locking_scripts: Vec::new(),
                };
                let unsigned = wallet
                    .build_unsigned_payment_transaction(request.clone())
                    .unwrap();
                assert_eq!(unsigned.fee_atoms, chunk.estimate.estimated_fee_atoms);
                let built = wallet.build_signed_payment_transaction(request).unwrap();
                atho_storage::validation::validate_transaction_with_context(
                    &built.transaction,
                    built.fee_atoms,
                    Network::Regnet,
                    1000,
                    |txid, index| {
                        candidates
                            .iter()
                            .find(|c| c.utxo.txid == *txid && c.utxo.output_index == index)
                            .map(|c| c.utxo.clone())
                    },
                )
                .unwrap();
                assert_eq!(built.fee_atoms, chunk.estimate.estimated_fee_atoms);
                for input in &built.transaction.inputs {
                    assert!(seen.insert((input.previous_txid, input.output_index)));
                }
                for output in &built.transaction.outputs {
                    assert!(output.value_atoms >= DUST_RELAY_VALUE_ATOMS);
                    if output.locking_script == recipient.locking_script {
                        paid += output.value_atoms;
                    } else {
                        assert_eq!(
                            atho_core::address::authorization_profile_from_locking_script(
                                &output.locking_script
                            ),
                            Some(profile.authorization_profile())
                        );
                    }
                }
                fees += built.fee_atoms;
            }
            assert_eq!(fees, plan.estimated_total_fee_atoms);
            assert_eq!(
                paid,
                recipient.amount_atoms - if inclusive { fees } else { 0 }
            );
            if inclusive {
                assert!(plan.chunks.iter().all(|c| !c.change_required));
            }
        }
    }

    #[test]
    fn combined_send_partition_handles_dust_and_rejects_duplicate_or_unfunded_payment() {
        let (wallet, mut candidates, mut recipient) = fixture();
        recipient.amount_atoms = 1_000_001;
        let plan = plan_combined(&wallet, &candidates, recipient.clone(), false, None).unwrap();
        assert_eq!(
            plan.chunks
                .iter()
                .map(|c| c.requested_amount_atoms)
                .sum::<u64>(),
            recipient.amount_atoms
        );
        assert!(plan
            .chunks
            .iter()
            .all(|c| c.recipient.amount_atoms >= DUST_RELAY_VALUE_ATOMS));
        recipient.amount_atoms = 2_000_000;
        assert!(plan_combined(&wallet, &candidates, recipient.clone(), false, None).is_err());
        candidates[1].utxo.txid = candidates[0].utxo.txid;
        assert!(plan_combined(&wallet, &candidates, recipient, true, None)
            .unwrap_err()
            .contains("Duplicate"));
        candidates[1].utxo.txid = [2; 48];
        for c in &mut candidates {
            let branch = wallet.branch(c.address.profile).unwrap();
            let input = WalletSpendUtxo {
                previous_txid: c.utxo.txid,
                output_index: 0,
                value_atoms: c.utxo.value_atoms,
                locking_script: c.utxo.locking_script.clone(),
            };
            let fee = branch
                .estimate_spend_size(&[input], 1, 0, None)
                .unwrap()
                .estimated_fee_atoms;
            c.utxo.value_atoms = fee + 2 * DUST_RELAY_VALUE_ATOMS - 1;
        }
        let amount = candidates.iter().map(|c| c.utxo.value_atoms).sum();
        let plan = plan_combined(
            &wallet,
            &candidates,
            WalletSpendRecipient {
                locking_script: atho_core::address::falcon_locking_script(&[0x78; 32]).to_vec(),
                amount_atoms: amount,
            },
            true,
            None,
        )
        .unwrap();
        assert_eq!(plan.chunks.len(), 2);
        assert!(plan.chunks.iter().all(|c| !c.change_required));
    }

    #[test]
    fn combined_send_offline_parts_sign_with_one_dual_profile_wallet() {
        let (wallet, mut candidates, mut recipient) = fixture();
        let previous = candidates
            .iter_mut()
            .enumerate()
            .map(|(index, c)| {
                let tx = atho_core::transaction::Transaction {
                    version: 1,
                    inputs: Vec::new(),
                    outputs: vec![atho_core::transaction::TxOutput {
                        value_atoms: c.utxo.value_atoms,
                        locking_script: c.utxo.locking_script.clone(),
                    }],
                    lock_time: index as u32,
                    witness: Vec::new(),
                };
                c.utxo.txid = tx.txid();
                tx
            })
            .collect::<Vec<_>>();
        recipient.amount_atoms = 2_000_000;
        let plan = plan_combined(&wallet, &candidates, recipient, true, Some(0)).unwrap();
        for chunk in &plan.chunks {
            let branch = wallet.branch(chunk_profile(chunk).unwrap()).unwrap();
            let unsigned = branch
                .build_unsigned_payment_transaction(WalletSpendRequest {
                    selected_utxos: chunk.selected_utxos.clone(),
                    recipient_digest: [0x78; 32],
                    amount_atoms: chunk.requested_amount_atoms,
                    recipient_outputs: vec![chunk.recipient.clone()],
                    include_fee_in_total: true,
                    fee_rate_atoms_per_vbyte: Some(0),
                    transaction_version: 1,
                    lock_time: 0,
                    change_address: None,
                    change_locking_script: None,
                    change_locking_scripts: Vec::new(),
                })
                .unwrap();
            let prevouts = chunk
                .selected_utxos
                .iter()
                .map(|input| {
                    previous
                        .iter()
                        .find(|tx| tx.txid() == input.previous_txid)
                        .unwrap()
                        .clone()
                })
                .collect();
            let mut psat = Psat::from_unsigned_spend_with_prevouts(
                branch,
                unsigned,
                &chunk.selected_utxos,
                prevouts,
                1000,
            )
            .unwrap();
            assert!(psat.sign_with_wallet(&wallet).unwrap() > 0);
            let tx = psat.finalize_for_broadcast().unwrap();
            atho_storage::validation::verify_transaction_signature(&tx, Network::Regnet).unwrap();
        }
    }
}

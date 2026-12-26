// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Deterministic HD derivation for Atho wallet seeds.
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AddressKind {
    Receive,
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DerivationPath {
    pub account: u32,
    pub kind: AddressKind,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("wallet address range exhausted; no fresh address was reserved")]
pub struct AddressExhausted;

#[derive(Clone, PartialEq, Eq, Zeroize)]
#[zeroize(drop)]
pub struct WalletSeed(pub [u8; 32]);

#[derive(Clone, PartialEq, Eq, Zeroize)]
#[zeroize(drop)]
pub struct HashWalletSeed(pub [u8; 64]);

impl fmt::Debug for WalletSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletSeed(<redacted>)")
    }
}

impl fmt::Debug for HashWalletSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashWalletSeed(<redacted>)")
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize)]
#[zeroize(drop)]
enum HdSeed {
    Standard(WalletSeed),
    Hash(HashWalletSeed),
}

impl fmt::Debug for HdSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HdSeed(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct HdWallet {
    seed: HdSeed,
    next_receive_index: u32,
    next_change_index: u32,
}

impl HdWallet {
    pub fn new(seed: WalletSeed) -> Self {
        Self {
            seed: HdSeed::Standard(seed),
            next_receive_index: 0,
            next_change_index: 0,
        }
    }

    pub fn new_slh(seed: HashWalletSeed) -> Self {
        Self {
            seed: HdSeed::Hash(seed),
            next_receive_index: 0,
            next_change_index: 0,
        }
    }

    pub fn seed(&self) -> &[u8] {
        match &self.seed {
            HdSeed::Standard(seed) => &seed.0,
            HdSeed::Hash(seed) => &seed.0,
        }
    }

    pub fn standard_seed(&self) -> Option<&[u8; 32]> {
        match &self.seed {
            HdSeed::Standard(seed) => Some(&seed.0),
            HdSeed::Hash(_) => None,
        }
    }

    pub fn slh_seed(&self) -> Option<&[u8; 64]> {
        match &self.seed {
            HdSeed::Standard(_) => None,
            HdSeed::Hash(seed) => Some(&seed.0),
        }
    }

    pub fn counters(&self) -> (u32, u32) {
        (self.next_receive_index, self.next_change_index)
    }

    pub fn with_counters(
        seed: WalletSeed,
        next_receive_index: u32,
        next_change_index: u32,
    ) -> Self {
        Self {
            seed: HdSeed::Standard(seed),
            next_receive_index,
            next_change_index,
        }
    }

    pub fn with_slh_counters(
        seed: HashWalletSeed,
        next_receive_index: u32,
        next_change_index: u32,
    ) -> Self {
        Self {
            seed: HdSeed::Hash(seed),
            next_receive_index,
            next_change_index,
        }
    }

    /// Compatibility convenience API. Interactive callers should use
    /// [`Self::try_next_path`] and display its error.
    ///
    /// # Panics
    /// Panics on exhaustion rather than issuing a previously allocated path.
    pub fn next_path(&mut self, kind: AddressKind) -> DerivationPath {
        self.try_next_path(kind)
            .expect("wallet address range exhausted")
    }

    /// Reserves a unique path without wrapping or repeating the final index.
    /// MAX is the persisted exhaustion sentinel; existing MAX paths remain
    /// derivable for recovery but are never newly issued.
    pub fn try_next_path(&mut self, kind: AddressKind) -> Result<DerivationPath, AddressExhausted> {
        let counter = match kind {
            AddressKind::Receive => &mut self.next_receive_index,
            AddressKind::Change => &mut self.next_change_index,
        };
        let next = counter.checked_add(1).ok_or(AddressExhausted)?;
        let index = *counter;
        *counter = next;
        Ok(DerivationPath {
            account: 0,
            kind,
            index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustion_never_repeats_paths_or_advances_the_other_branch() {
        for hash in [false, true] {
            let mut wallet = if hash {
                HdWallet::with_slh_counters(HashWalletSeed([8; 64]), u32::MAX - 1, 0)
            } else {
                HdWallet::with_counters(WalletSeed([8; 32]), u32::MAX - 1, 0)
            };
            assert_eq!(
                wallet.try_next_path(AddressKind::Receive).unwrap().index,
                u32::MAX - 1
            );
            for _ in 0..3 {
                assert_eq!(
                    wallet.try_next_path(AddressKind::Receive),
                    Err(AddressExhausted)
                );
                assert_eq!(wallet.counters(), (u32::MAX, 0));
            }
            assert_eq!(wallet.try_next_path(AddressKind::Change).unwrap().index, 0);
        }
    }

    #[test]
    fn hd_wallet_tracks_independent_paths() {
        let seed = WalletSeed([7; 32]);
        let mut wallet = HdWallet::new(seed);

        let receive0 = wallet.next_path(AddressKind::Receive);
        let receive1 = wallet.next_path(AddressKind::Receive);
        let change0 = wallet.next_path(AddressKind::Change);

        assert_eq!(receive0.index, 0);
        assert_eq!(receive1.index, 1);
        assert_eq!(change0.index, 0);
        assert_eq!(wallet.seed(), &[7; 32]);
    }

    #[test]
    fn wallet_seed_debug_is_redacted() {
        let rendered = format!("{:?}", WalletSeed([0x41; 32]));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("WalletSeed(["));
    }
}

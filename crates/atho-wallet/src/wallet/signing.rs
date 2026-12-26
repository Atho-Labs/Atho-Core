//! Operation-scoped payment control. Never serialize this state or its keys.
use super::{Wallet, WalletKeypair, WalletSpendBuildError};
use crate::hd::DerivationPath;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

/// Cancellation and first broadcast compete for one atomic boundary.
#[derive(Debug, Clone, Default)]
pub struct PaymentControl(Arc<AtomicU8>);
impl PaymentControl {
    pub fn cancel(&self) -> bool {
        self.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire) == 1
    }
    pub fn can_cancel(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
    pub fn begin_broadcast(&self) -> bool {
        self.0
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    pub(crate) fn check(&self) -> Result<(), WalletSpendBuildError> {
        match self.0.load(Ordering::Acquire) {
            0 => Ok(()),
            1 => Err(WalletSpendBuildError::Cancelled),
            _ => Err(WalletSpendBuildError::SigningFailed(
                "Signing session is sealed for broadcast".into(),
            )),
        }
    }
}

/// Aggregate worker durations, not wall-clock timings; no identifiers/secrets.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalletSigningProgress {
    pub completed: usize,
    pub total: usize,
    pub derivation_time: Duration,
    pub signing_time: Duration,
    pub derived_keys: usize,
    pub reused_keys: usize,
}

type KeyId = ([u8; 32], u8, DerivationPath);
/// One authorized send only. Drop/clear before broadcast. Only paths repeated
/// across parts qualify; at most 32 keys are retained, with wiping key Drop.
pub struct WalletSigningSession {
    pub control: PaymentControl,
    reusable: BTreeSet<KeyId>,
    keys: Mutex<BTreeMap<KeyId, Arc<WalletKeypair>>>,
}

pub(crate) struct SigningAttempt<'a> {
    session: &'a WalletSigningSession,
    successful: bool,
}
impl SigningAttempt<'_> {
    pub(crate) fn finish(&mut self, successful: bool) {
        self.successful = successful;
    }
}
impl Drop for SigningAttempt<'_> {
    fn drop(&mut self) {
        if !self.successful {
            self.session.clear_keys();
        }
    }
}
impl std::fmt::Debug for WalletSigningSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletSigningSession(<redacted>)")
    }
}
impl Default for WalletSigningSession {
    fn default() -> Self {
        Self::new(PaymentControl::default(), BTreeSet::new())
    }
}
impl WalletSigningSession {
    pub(crate) fn attempt(&self) -> SigningAttempt<'_> {
        SigningAttempt {
            session: self,
            successful: false,
        }
    }
    pub(crate) fn new(control: PaymentControl, reusable: BTreeSet<KeyId>) -> Self {
        Self {
            control,
            reusable: reusable.into_iter().take(32).collect(),
            keys: Mutex::new(BTreeMap::new()),
        }
    }
    pub fn clear_keys(&self) {
        self.keys.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
    pub(crate) fn key_id(wallet: &Wallet, path: DerivationPath) -> KeyId {
        (
            wallet.wallet_fingerprint(),
            wallet.profile.authorization_profile().id(),
            path,
        )
    }
    pub(crate) fn key(
        &self,
        wallet: &Wallet,
        path: DerivationPath,
    ) -> Result<(Arc<WalletKeypair>, bool), WalletSpendBuildError> {
        self.control.check()?;
        let id = Self::key_id(wallet, path);
        if !self.reusable.contains(&id) {
            return Ok((Arc::new(wallet.keypair_for_path(path)), false));
        }
        if let Some(key) = self
            .keys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
        {
            return Ok((key, true));
        }
        // Do not hold a global cache lock during expensive derivation. GUI
        // parts are prepared sequentially; simultaneous API calls may do
        // harmless duplicate derivation, with the discarded key wiped on drop.
        let key = Arc::new(wallet.keypair_for_path(path));
        self.control.check()?;
        let mut keys = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        Ok((keys.entry(id).or_insert(key).clone(), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_and_broadcast_have_exactly_one_winner() {
        for _ in 0..128 {
            let control = PaymentControl::default();
            let other = control.clone();
            let thread = std::thread::spawn(move || other.cancel());
            let broadcast = control.begin_broadcast();
            let cancelled = thread.join().unwrap();
            assert_ne!(broadcast, cancelled);
            assert!(!control.can_cancel());
            assert_eq!(control.is_cancelled(), cancelled);
            assert!(!control.begin_broadcast());
            assert!(!control.cancel());
        }
    }

    #[test]
    fn operation_cache_eligibility_is_bounded_and_debug_redacted() {
        let reusable = (0..128)
            .map(|index| {
                (
                    [0x72; 32],
                    1,
                    DerivationPath {
                        account: 0,
                        kind: crate::hd::AddressKind::Receive,
                        index,
                    },
                )
            })
            .collect();
        let session = WalletSigningSession::new(PaymentControl::default(), reusable);
        assert_eq!(session.reusable.len(), 32);
        assert_eq!(format!("{session:?}"), "WalletSigningSession(<redacted>)");
        assert!(session.keys.lock().unwrap().is_empty());
    }

    #[test]
    fn operation_cache_ids_separate_wallet_network_profile_and_path() {
        use crate::hd::{AddressKind, HashWalletSeed, WalletSeed};
        use atho_core::network::Network;
        let wallet = Wallet::from_seed(WalletSeed([1; 32]), Network::Regnet);
        let other = Wallet::from_seed(WalletSeed([2; 32]), Network::Regnet);
        let mainnet = Wallet::from_seed(WalletSeed([1; 32]), Network::Mainnet);
        let hash = Wallet::from_slh_seed(HashWalletSeed([1; 64]), Network::Regnet);
        let path = DerivationPath {
            account: 0,
            kind: AddressKind::Receive,
            index: 0,
        };
        let id = WalletSigningSession::key_id(&wallet, path);
        assert_ne!(id, WalletSigningSession::key_id(&other, path));
        assert_ne!(id, WalletSigningSession::key_id(&mainnet, path));
        assert_ne!(id, WalletSigningSession::key_id(&hash, path));
        assert_ne!(
            id,
            WalletSigningSession::key_id(&wallet, DerivationPath { index: 1, ..path })
        );
    }
}

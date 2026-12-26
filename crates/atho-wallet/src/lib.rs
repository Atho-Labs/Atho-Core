// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho wallet key management, address derivation, and encrypted persistence.
//!
//! The wallet crate is responsible for deterministic seed handling, HD address
//! generation, keypool management, and safe import/export flows.
//!
//! WALLET SECURITY: Secret-bearing types in this crate must never be logged,
//! serialized into unsafe debug output, or returned through public RPCs.
#![forbid(unsafe_code)]

pub mod address_book;
#[cfg(feature = "native")]
mod bounded_io;
#[cfg(feature = "native")]
pub mod hardware_signer;
pub mod hd;
pub mod keypool;
pub mod message;
pub mod mnemonic;
pub mod payment_uri;
#[cfg(feature = "native")]
pub mod psat;
pub mod snapshot;
pub mod wallet;

// Browser workers are already isolated from the UI thread. Keep the canonical
// derivation and builder paths sequential there; do not require SharedArrayBuffer
// or initialize a native Rayon worker pool in a wasm32-unknown-unknown runtime.
#[cfg(target_arch = "wasm32")]
pub(crate) mod browser_iter {
    pub trait IntoParallelIterator: IntoIterator + Sized {
        fn into_par_iter(self) -> Self::IntoIter {
            self.into_iter()
        }
    }
    impl<T: IntoIterator> IntoParallelIterator for T {}
}

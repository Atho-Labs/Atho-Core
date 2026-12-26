// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho cryptographic backends and secret-handling primitives.
//!
//! Production supports Falcon-512 and SLH-DSA-SHAKE-128s authorization with
//! SHA3-384 for hashing. This crate keeps those implementations and their
//! secret-bearing wrappers isolated from higher-level runtime code.
#![deny(unsafe_code)]

mod entropy;
pub mod error;
pub mod falcon;
pub mod profiles;
pub mod secret;
pub mod slh_dsa;

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Independent Atho endpoint crawler and DNS seed service.
//!
//! The seeder is deliberately outside the node runtime. It discovers candidate
//! addresses through Atho's existing `getaddr` protocol, proves that candidates
//! accept inbound Atho connections, and publishes only recently verified IPs.
//! DNS answers are bootstrap hints; nodes still authenticate and validate every
//! connection themselves.
#![forbid(unsafe_code)]

pub mod database;
pub mod dns;
pub mod probe;

pub use database::{
    is_publishable_ip, network_group, HealthPolicy, NodeRecord, ProbeFailure, ProbeResult,
    SeederDatabase,
};
pub use dns::{DnsConfig, DnsServer};
pub use probe::{EndpointProbe, ProbeConfig};

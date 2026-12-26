// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use crate::database::{now_unix, HealthPolicy, SeederDatabase};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const DNS_HEADER_BYTES: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const MAX_DNS_PACKET_BYTES: usize = 1_232;
const MAX_QUERIES_PER_IP_PER_MINUTE: u32 = 120;
const MAX_RATE_LIMIT_SOURCES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub bind: SocketAddr,
    pub zone: String,
    pub ttl_secs: u32,
    pub max_answers: usize,
}

impl DnsConfig {
    pub fn validate(&mut self) -> Result<(), String> {
        self.zone = self.zone.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.zone.is_empty()
            || self.zone.len() > 253
            || self
                .zone
                .split('.')
                .any(|label| label.is_empty() || label.len() > 63)
        {
            return Err(String::from("DNS seed zone is invalid"));
        }
        self.ttl_secs = self.ttl_secs.clamp(60, 3_600);
        self.max_answers = self.max_answers.clamp(1, 16);
        Ok(())
    }
}

pub struct DnsServer {
    config: DnsConfig,
    database: Arc<RwLock<SeederDatabase>>,
    health: HealthPolicy,
    rotation: AtomicUsize,
}

impl DnsServer {
    pub fn new(
        mut config: DnsConfig,
        database: Arc<RwLock<SeederDatabase>>,
        health: HealthPolicy,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            database,
            health,
            rotation: AtomicUsize::new(0),
        })
    }

    pub fn serve(&self) -> Result<(), String> {
        let socket = self.bind_socket()?;
        self.serve_on(socket)
    }

    pub fn bind_socket(&self) -> Result<UdpSocket, String> {
        UdpSocket::bind(self.config.bind)
            .map_err(|err| format!("cannot bind DNS socket {}: {err}", self.config.bind))
    }

    pub fn serve_on(&self, socket: UdpSocket) -> Result<(), String> {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .map_err(|err| err.to_string())?;
        let mut packet = [0u8; MAX_DNS_PACKET_BYTES];
        let mut limits = QueryRateLimits::default();
        loop {
            let (length, source) = match socket.recv_from(&mut packet) {
                Ok(value) => value,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(err) => return Err(format!("DNS receive failed: {err}")),
            };
            let now = now_unix();
            if !limits.allow(source.ip(), now) {
                continue;
            }
            if let Some(response) = self.answer_packet(&packet[..length], now) {
                let _ = socket.send_to(&response, source);
            }
        }
    }

    pub fn answer_packet(&self, request: &[u8], now: u64) -> Option<Vec<u8>> {
        let query = parse_query(request)?;
        let name_matches = query.name.eq_ignore_ascii_case(&self.config.zone);
        let family_v6 = match query.query_type {
            TYPE_A => false,
            TYPE_AAAA => true,
            _ => {
                return Some(build_response(
                    request,
                    &query,
                    &[],
                    self.config.ttl_secs,
                    0,
                ))
            }
        };
        if !name_matches || query.query_class != CLASS_IN {
            return Some(build_response(
                request,
                &query,
                &[],
                self.config.ttl_secs,
                3,
            ));
        }
        let rotation = self.rotation.fetch_add(1, Ordering::Relaxed);
        let endpoints = self.database.read().ok()?.healthy_endpoints(
            family_v6,
            now,
            &self.health,
            self.config.max_answers,
            rotation,
        );
        Some(build_response(
            request,
            &query,
            &endpoints,
            self.config.ttl_secs,
            0,
        ))
    }
}

#[derive(Debug, Clone)]
struct DnsQuery {
    question_end: usize,
    name: String,
    query_type: u16,
    query_class: u16,
    recursion_desired: bool,
}

fn parse_query(packet: &[u8]) -> Option<DnsQuery> {
    if packet.len() < DNS_HEADER_BYTES
        || u16::from_be_bytes([packet[4], packet[5]]) != 1
        || packet[2] & 0x80 != 0
        || packet[2] & 0x78 != 0
    {
        return None;
    }
    let recursion_desired = packet[2] & 1 != 0;
    let mut cursor = DNS_HEADER_BYTES;
    let mut labels = Vec::new();
    let mut total_name_bytes = 0usize;
    loop {
        let length = *packet.get(cursor)? as usize;
        cursor += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        total_name_bytes = total_name_bytes.saturating_add(length + 1);
        if total_name_bytes > 254 || cursor.saturating_add(length) > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[cursor..cursor + length]).ok()?;
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        cursor += length;
    }
    if cursor.saturating_add(4) > packet.len() {
        return None;
    }
    let query_type = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
    let query_class = u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]);
    cursor += 4;
    Some(DnsQuery {
        question_end: cursor,
        name: labels.join("."),
        query_type,
        query_class,
        recursion_desired,
    })
}

fn build_response(
    request: &[u8],
    query: &DnsQuery,
    endpoints: &[SocketAddr],
    ttl_secs: u32,
    response_code: u8,
) -> Vec<u8> {
    let mut response = vec![0u8; DNS_HEADER_BYTES];
    response[0..2].copy_from_slice(&request[0..2]);
    response[2] = 0x84 | u8::from(query.recursion_desired);
    response[3] = response_code & 0x0f;
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..8].copy_from_slice(&(endpoints.len() as u16).to_be_bytes());
    response.extend_from_slice(&request[DNS_HEADER_BYTES..query.question_end]);
    for endpoint in endpoints {
        response.extend_from_slice(&[0xc0, 0x0c]);
        let (record_type, rdata) = match endpoint.ip() {
            IpAddr::V4(ip) => (TYPE_A, ip.octets().to_vec()),
            IpAddr::V6(ip) => (TYPE_AAAA, ip.octets().to_vec()),
        };
        response.extend_from_slice(&record_type.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl_secs.to_be_bytes());
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);
    }
    response
}

struct QueryRateLimits {
    entries: BTreeMap<IpAddr, (u64, u32)>,
    last_cleanup_unix: u64,
}

impl Default for QueryRateLimits {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            last_cleanup_unix: now_unix(),
        }
    }
}

impl QueryRateLimits {
    fn allow(&mut self, source: IpAddr, now: u64) -> bool {
        if now.saturating_sub(self.last_cleanup_unix) >= 60 {
            self.entries
                .retain(|_, (window, _)| now.saturating_sub(*window) < 60);
            self.last_cleanup_unix = now;
        }
        if self.entries.len() >= MAX_RATE_LIMIT_SOURCES && !self.entries.contains_key(&source) {
            return false;
        }
        let entry = self.entries.entry(source).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60 {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_QUERIES_PER_IP_PER_MINUTE {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::{ProbeResult, SeederDatabase};
    use atho_core::network::Network;
    use atho_p2p::protocol::{NODE_NETWORK, NODE_PQC_TRANSPORT, NODE_WITNESS};

    fn query(name: &str, query_type: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&query_type.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    fn server() -> DnsServer {
        let endpoint: SocketAddr = "8.8.8.8:9100".parse().unwrap();
        let mut database = SeederDatabase::new(Network::Testnet);
        for attempted_at_unix in [1_000, 1_100] {
            database.record_success(ProbeResult {
                endpoint,
                attempted_at_unix,
                latency_ms: 10,
                services: NODE_NETWORK | NODE_WITNESS | NODE_PQC_TRANSPORT,
                protocol_version: 1,
                best_height: 100,
                node_identity: String::from("node"),
                discovered: Vec::new(),
            });
        }
        DnsServer::new(
            DnsConfig {
                bind: "127.0.0.1:5353".parse().unwrap(),
                zone: String::from("seed.test.atho.io"),
                ttl_secs: 300,
                max_answers: 8,
            },
            Arc::new(RwLock::new(database)),
            HealthPolicy::for_network(Network::Testnet),
        )
        .unwrap()
    }

    #[test]
    fn a_query_returns_only_healthy_ipv4_address() {
        let response = server()
            .answer_packet(&query("seed.test.atho.io", TYPE_A), 1_101)
            .unwrap();
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert!(response.ends_with(&[8, 8, 8, 8]));
    }

    #[test]
    fn unknown_zone_is_nxdomain() {
        let response = server()
            .answer_packet(&query("wrong.test.atho.io", TYPE_A), 1_101)
            .unwrap();
        assert_eq!(response[3] & 0x0f, 3);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }
}

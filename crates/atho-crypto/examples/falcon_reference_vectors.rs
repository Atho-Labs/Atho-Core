// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Generates and verifies the cross-implementation Atho Falcon vector corpus.
//!
//! `emit` produces private test input for the pinned C oracle. `verify` consumes
//! the public corpus emitted by that oracle. None of the keys in this tool are
//! used outside tests.

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::crypto::hash::sha3_384;
use atho_crypto::falcon;
use fn_dsa::{CryptoRng, DomainContext, RngCore, SigningKey, SigningKey512, HASH_ID_SHA3_384};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const DOMAINS: [AthoSignatureDomain; 8] = [
    AthoSignatureDomain::Transaction,
    AthoSignatureDomain::Message,
    AthoSignatureDomain::Block,
    AthoSignatureDomain::WalletLocal,
    AthoSignatureDomain::Package,
    AthoSignatureDomain::NodeIdentity,
    AthoSignatureDomain::SettlementObserver,
    AthoSignatureDomain::TestDev,
];
const NETWORKS: [&str; 2] = ["mainnet", "testnet"];
const EXPECTED_VECTORS: usize = NETWORKS.len() * DOMAINS.len();

#[derive(Zeroize, ZeroizeOnDrop)]
struct VectorRng {
    seed: [u8; 48],
    block: [u8; 48],
    offset: usize,
    counter: u64,
}

impl VectorRng {
    fn new(profile: &str, network: &str, domain: AthoSignatureDomain) -> Self {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"ATHO_FALCON_REFERENCE_SIGNATURE_RNG_V1");
        preimage.push(0);
        preimage.extend_from_slice(profile.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(network.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(domain.label().as_bytes());
        Self {
            seed: sha3_384(&preimage),
            block: [0; 48],
            offset: 48,
            counter: 0,
        }
    }

    fn refill(&mut self) {
        let mut preimage = [0u8; 56];
        preimage[..48].copy_from_slice(&self.seed);
        preimage[48..].copy_from_slice(&self.counter.to_le_bytes());
        self.block = sha3_384(&preimage);
        self.offset = 0;
        self.counter = self.counter.wrapping_add(1);
    }
}

impl CryptoRng for VectorRng {}

impl RngCore for VectorRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let mut written = 0;
        while written < destination.len() {
            if self.offset == self.block.len() {
                self.refill();
            }
            let count = (self.block.len() - self.offset).min(destination.len() - written);
            destination[written..written + count]
                .copy_from_slice(&self.block[self.offset..self.offset + count]);
            self.offset += count;
            written += count;
        }
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(destination);
        Ok(())
    }
}

fn vector_message(profile: &str, network: &str, domain: AthoSignatureDomain) -> [u8; 48] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"ATHO_FALCON_REFERENCE_MESSAGE_V1");
    preimage.push(0);
    preimage.extend_from_slice(profile.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(network.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(domain.label().as_bytes());
    sha3_384(&preimage)
}

fn deterministic_signature_512(
    secret_key: &[u8],
    network: &str,
    domain: AthoSignatureDomain,
    message: &[u8],
) -> Vec<u8> {
    let mut key = SigningKey512::decode(secret_key).expect("generated Falcon-512 key decodes");
    let mut signature = vec![0; falcon::FALCON_512_SIGNATURE_BYTES];
    key.sign(
        &mut VectorRng::new("falcon512", network, domain),
        &DomainContext(domain.label().as_bytes()),
        &HASH_ID_SHA3_384,
        message,
        &mut signature,
    );
    signature
}

fn emit() -> Result<(), Box<dyn Error>> {
    let standard = falcon::generate_from_seed(b"ATHO_C_REFERENCE_FALCON512_KEYGEN_V1")?;
    for network in NETWORKS {
        for domain in DOMAINS {
            let message = vector_message("falcon512", network, domain);
            let signature = deterministic_signature_512(
                standard.secret_key.as_bytes(),
                network,
                domain,
                &message,
            );
            println!(
                "falcon512\t{network}\t{}\t{}\t{}\t{}\t{}",
                domain.label(),
                hex::encode(message),
                hex::encode(standard.secret_key.as_bytes()),
                hex::encode(standard.public_key.as_bytes()),
                hex::encode(signature),
            );
        }
    }
    Ok(())
}

fn parse_domain(label: &str) -> Option<AthoSignatureDomain> {
    DOMAINS.into_iter().find(|domain| domain.label() == label)
}

fn verify_corpus(path: &Path) -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    let mut observed = BTreeSet::new();
    for (line_number, raw) in text.lines().enumerate() {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = raw.split('\t').collect();
        if fields.len() != 7 {
            return Err(format!("invalid vector field count on line {}", line_number + 1).into());
        }
        let profile = fields[0];
        if profile != "falcon512" || parse_domain(fields[2]).is_none() {
            continue;
        }
        let network = fields[1];
        let domain = parse_domain(fields[2])
            .ok_or_else(|| format!("unknown domain on line {}", line_number + 1))?;
        if !NETWORKS.contains(&network) {
            return Err(format!("unknown network on line {}", line_number + 1).into());
        }
        let message = hex::decode(fields[3])?;
        let public_key = hex::decode(fields[4])?;
        let rust_signature = hex::decode(fields[5])?;
        let c_signature = hex::decode(fields[6])?;
        if message != vector_message(profile, network, domain) {
            return Err(format!("message derivation mismatch on line {}", line_number + 1).into());
        }
        let verify = |candidate: &[u8], candidate_message: &[u8]| match profile {
            "falcon512" => falcon::verify_bytes(domain, &public_key, candidate_message, candidate),
            _ => Err(atho_crypto::error::CryptoError::OperationFailed),
        };
        if !verify(&rust_signature, &message)? || !verify(&c_signature, &message)? {
            return Err(format!("valid signature rejected on line {}", line_number + 1).into());
        }
        let other_network = if network == "mainnet" {
            "testnet"
        } else {
            "mainnet"
        };
        let other_message = vector_message(profile, other_network, domain);
        if verify(&rust_signature, &other_message)? || verify(&c_signature, &other_message)? {
            return Err(
                format!("cross-network replay accepted on line {}", line_number + 1).into(),
            );
        }
        let mut malformed = c_signature.clone();
        malformed[0] ^= 1;
        if verify(&malformed, &message)? {
            return Err(format!("malformed signature accepted on line {}", line_number + 1).into());
        }
        observed.insert((
            profile.to_string(),
            network.to_string(),
            fields[2].to_string(),
        ));
    }
    if observed.len() != EXPECTED_VECTORS {
        return Err(format!(
            "expected {EXPECTED_VECTORS} unique profile/network/domain vectors, found {}",
            observed.len()
        )
        .into());
    }
    println!(
        "verified {EXPECTED_VECTORS} frozen Atho Falcon vectors from the independent C oracle"
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("emit") if args.next().is_none() => emit(),
        Some("verify") => {
            let path = args.next().ok_or("verify requires a corpus path")?;
            if args.next().is_some() {
                return Err("unexpected trailing arguments".into());
            }
            verify_corpus(Path::new(&path))
        }
        _ => Err("usage: falcon_reference_vectors <emit|verify CORPUS>".into()),
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Frozen bidirectional vectors produced by the separately implemented C
//! oracle. Regenerate them only through `scripts/verify_falcon_c_reference.sh`.

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::crypto::hash::sha3_384;
use atho_crypto::falcon;
use std::collections::BTreeSet;

const CORPUS: &str = include_str!("../../../tests/vectors/atho_falcon_reference_v1.tsv");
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

fn parse_domain(label: &str) -> AthoSignatureDomain {
    DOMAINS
        .into_iter()
        .find(|domain| domain.label() == label)
        .expect("vector domain must be recognized")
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

#[test]
fn frozen_c_and_rust_signatures_verify_for_every_profile_network_and_domain() {
    let mut observed = BTreeSet::new();
    for raw in CORPUS.lines() {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = raw.split('\t').collect();
        assert_eq!(fields.len(), 7);
        // Keep the original corpus intact; only the retained launch profile and
        // its unchanged domains are part of this regression assertion.
        if fields[0] != "falcon512" || !DOMAINS.iter().any(|domain| domain.label() == fields[2]) {
            continue;
        }
        let profile = fields[0];
        let network = fields[1];
        let domain = parse_domain(fields[2]);
        let message = hex::decode(fields[3]).unwrap();
        let public_key = hex::decode(fields[4]).unwrap();
        let signatures = [
            hex::decode(fields[5]).unwrap(),
            hex::decode(fields[6]).unwrap(),
        ];
        assert_eq!(message, vector_message(profile, network, domain));
        let other_network = if network == "mainnet" {
            "testnet"
        } else {
            "mainnet"
        };
        let other_message = vector_message(profile, other_network, domain);
        for signature in signatures {
            let valid = match profile {
                "falcon512" => falcon::verify_bytes(domain, &public_key, &message, &signature),
                _ => panic!("unknown vector profile"),
            }
            .unwrap();
            assert!(valid);
            let cross_network = match profile {
                "falcon512" => {
                    falcon::verify_bytes(domain, &public_key, &other_message, &signature)
                }
                _ => unreachable!(),
            }
            .unwrap();
            assert!(!cross_network);
        }
        observed.insert((profile, network, fields[2]));
    }
    assert_eq!(observed.len(), 16);
}

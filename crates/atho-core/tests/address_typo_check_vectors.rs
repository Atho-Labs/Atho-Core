// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::address::typo_check;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Vector {
    network: String,
    network_id: u8,
    genesis_hash: String,
    payload: String,
    expected: String,
}

#[test]
fn shared_address_typo_check_vectors_match_core() {
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("fixtures/address_typo_check_vectors.json"))
            .expect("valid shared typo-check vectors");
    assert_eq!(vectors.len(), 10);

    let mut mismatches = Vec::new();
    for vector in vectors {
        let genesis: [u8; 48] = hex::decode(&vector.genesis_hash)
            .expect("hex genesis")
            .try_into()
            .expect("48-byte genesis");
        let payload: [u8; 32] = hex::decode(&vector.payload)
            .expect("hex payload")
            .try_into()
            .expect("32-byte payload");
        let actual = typo_check(vector.network_id, &genesis, &payload);
        if actual != vector.expected {
            mismatches.push(format!(
                "{} expected {}, got {}",
                vector.network, vector.expected, actual
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn broad_payload_sample_is_canonical_and_deterministic() {
    let genesis = [0x5au8; 48];
    for value in 0u32..10_000 {
        let mut payload = [0u8; 32];
        payload[..4].copy_from_slice(&value.to_be_bytes());
        let first = typo_check(9, &genesis, &payload);
        let second = typo_check(9, &genesis, &payload);
        assert_eq!(first, second);
        let bytes = first.as_bytes();
        assert_eq!(bytes.len(), 17);
        assert!(bytes[..2].iter().all(u8::is_ascii_uppercase));
        assert_eq!([bytes[2], bytes[7], bytes[12]], [b'-'; 3]);
        assert!(bytes[3..7].iter().all(u8::is_ascii_digit));
        assert!(bytes[8..12].iter().all(u8::is_ascii_digit));
        assert!(bytes[13..17].iter().all(u8::is_ascii_digit));
    }
}

#![no_main]
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_crypto::falcon;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Fixtures {
    standard_public_key: Vec<u8>,
    standard_signature: Vec<u8>,
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let standard = falcon::generate_from_seed(b"atho-fuzz-falcon512-v1").unwrap();
        let standard_signature = falcon::sign(
            AthoSignatureDomain::TestDev,
            &standard.secret_key,
            b"atho-falcon-fuzz-message-v1",
        )
        .unwrap();
        Fixtures {
            standard_public_key: standard.public_key.as_bytes().to_vec(),
            standard_signature: standard_signature.as_bytes().to_vec(),
        }
    })
}

fn mutate_and_reject(data: &[u8], public_key: &[u8], signature: &[u8]) {
    let mut public_key = public_key.to_vec();
    let mut signature = signature.to_vec();
    let mut message = b"atho-falcon-fuzz-message-v1".to_vec();
    let mode = data.get(1).copied().unwrap_or(0) % 4;
    let domain = if mode == 3 {
        AthoSignatureDomain::Package
    } else {
        AthoSignatureDomain::TestDev
    };
    match mode {
        0 => {
            let index = usize::from(data.get(2).copied().unwrap_or(0)) % public_key.len();
            public_key[index] ^= 1 << (data.get(3).copied().unwrap_or(0) & 7);
        }
        1 => {
            let index = usize::from(data.get(2).copied().unwrap_or(0)) % signature.len();
            signature[index] ^= 1 << (data.get(3).copied().unwrap_or(0) & 7);
        }
        2 => {
            let index = usize::from(data.get(2).copied().unwrap_or(0)) % message.len();
            message[index] ^= 1 << (data.get(3).copied().unwrap_or(0) & 7);
        }
        _ => {}
    }
    let accepted = falcon::verify_bytes(domain, &public_key, &message, &signature).unwrap_or(false);
    assert!(!accepted, "mutated Falcon material unexpectedly verified");
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixtures();
    // Falcon-512 is the supported Falcon profile; Falcon-1024 was retired.
    match data.first().copied().unwrap_or(0) % 2 {
        0 => mutate_and_reject(
            data,
            &fixture.standard_public_key,
            &fixture.standard_signature,
        ),
        _ => {
            let split = data.len().min(falcon::FALCON_512_PUBLIC_KEY_BYTES);
            let (public_key, remainder) = data.split_at(split);
            let signature_len = remainder.len().min(falcon::FALCON_512_SIGNATURE_BYTES);
            let (signature, message) = remainder.split_at(signature_len);
            let _ =
                falcon::verify_bytes(AthoSignatureDomain::TestDev, public_key, message, signature);
        }
    }
});

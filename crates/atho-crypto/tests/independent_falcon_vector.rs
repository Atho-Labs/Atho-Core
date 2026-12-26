// SPDX-License-Identifier: Apache-2.0

//! Frozen Atho-domain Falcon vector exercised through the upstream FN-DSA API
//! and through Atho's consensus wrapper. This is an independent *call path*,
//! not a second cryptographic implementation. The upstream KATs and this
//! vector cover useful cases but share the same Falcon backend.

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_core::crypto::hash::sha3_384;
use atho_crypto::falcon::{generate_from_seed, verify_bytes};
use fn_dsa::{
    CryptoRng, DomainContext, RngCore, SigningKey, SigningKey512, VerifyingKey, VerifyingKey512,
    HASH_ID_SHA3_384,
};

struct VectorRng {
    counter: u64,
    buffer: [u8; 48],
    offset: usize,
}

impl VectorRng {
    fn new() -> Self {
        Self {
            counter: 0,
            buffer: [0; 48],
            offset: 48,
        }
    }
}

impl CryptoRng for VectorRng {}

impl RngCore for VectorRng {
    fn next_u32(&mut self) -> u32 {
        let mut out = [0; 4];
        self.fill_bytes(&mut out);
        u32::from_le_bytes(out)
    }

    fn next_u64(&mut self) -> u64 {
        let mut out = [0; 8];
        self.fill_bytes(&mut out);
        u64::from_le_bytes(out)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.offset == self.buffer.len() {
                let mut seed = b"ATHO_FALCON_TEST_VECTOR_V1".to_vec();
                seed.extend_from_slice(&self.counter.to_le_bytes());
                self.buffer = sha3_384(&seed);
                self.counter += 1;
                self.offset = 0;
            }
            *byte = self.buffer[self.offset];
            self.offset += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn digest_hex(bytes: &[u8]) -> String {
    sha3_384(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn atho_falcon_domain_matches_frozen_upstream_signer_vector() {
    let keypair = generate_from_seed(b"atho-independent-consensus-falcon-vector-v1").unwrap();
    let public_key = keypair.public_key.as_bytes();
    let message = b"independent-consensus-falcon-vector-v1";
    let context = DomainContext(b"ATHO_TX_SIGN_V1");
    let mut signing_key = SigningKey512::decode(keypair.secret_key.as_bytes()).unwrap();
    let verifying_key = VerifyingKey512::decode(public_key).unwrap();
    let mut signature = vec![0u8; 666];
    signing_key.sign(
        &mut VectorRng::new(),
        &context,
        &HASH_ID_SHA3_384,
        message,
        &mut signature,
    );

    assert_eq!(digest_hex(public_key), "d42d298be5bdffe12a14a8d36fbdedfa34291eb091d95095daecba17822aa1f046977cb0a304e2cf6c3f5310a3d1c808");
    assert_eq!(digest_hex(&signature), "fcfc43d45be8eba33f08bf060c5e34ac41a0710db1580db4e928b8bdf8d0cb12e1ba7338b94e61baacb244940032ea23");
    assert!(verifying_key.verify(&signature, &context, &HASH_ID_SHA3_384, message));
    assert!(verify_bytes(
        AthoSignatureDomain::Transaction,
        public_key,
        message,
        &signature
    )
    .unwrap());
    assert!(!verify_bytes(
        AthoSignatureDomain::Message,
        public_key,
        message,
        &signature
    )
    .unwrap());
    assert!(!verify_bytes(
        AthoSignatureDomain::Transaction,
        public_key,
        b"changed",
        &signature
    )
    .unwrap());
    signature[0] ^= 1;
    assert!(!verify_bytes(
        AthoSignatureDomain::Transaction,
        public_key,
        message,
        &signature
    )
    .unwrap());
}

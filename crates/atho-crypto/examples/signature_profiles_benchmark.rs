// SPDX-License-Identifier: Apache-2.0
//! Short, uncached primitive comparison; not a network TPS or side-channel test.
use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_crypto::{falcon, slh_dsa};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn median(mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2].as_secs_f64() * 1000.0
}

fn main() {
    println!("software={} profile={} sign_samples=3 verify_samples=32 units=milliseconds verification_cache=none", atho_core::version::VERSION, atho_core::version::BUILD_PROFILE);
    let digest = [0x37; 48];
    let start = Instant::now();
    let key = falcon::generate_from_seed(&[0x19; 48]).unwrap();
    let keygen = start.elapsed();
    let mut times = Vec::new();
    for _ in 0..3 {
        let start = Instant::now();
        black_box(
            falcon::sign(AthoSignatureDomain::Transaction, &key.secret_key, &digest).unwrap(),
        );
        times.push(start.elapsed());
    }
    let signature =
        falcon::sign(AthoSignatureDomain::Transaction, &key.secret_key, &digest).unwrap();
    let mut verify_times = Vec::new();
    for _ in 0..32 {
        let start = Instant::now();
        assert!(falcon::verify_bytes(
            AthoSignatureDomain::Transaction,
            black_box(key.public_key.as_bytes()),
            &digest,
            black_box(signature.as_bytes())
        )
        .unwrap());
        verify_times.push(start.elapsed());
    }
    println!("Lattice pk=897 sk=1281 signature=666 keygen_ms={:.6} sign_median_ms={:.6} verify_median_ms={:.6}", keygen.as_secs_f64()*1000.0, median(times), median(verify_times));
    let start = Instant::now();
    let key = slh_dsa::generate_from_seed(&[0x29; 48]).unwrap();
    let keygen = start.elapsed();
    let mut times = Vec::new();
    for _ in 0..3 {
        let start = Instant::now();
        black_box(
            slh_dsa::sign(
                AthoSignatureDomain::TransactionHash,
                &key.secret_key,
                &digest,
            )
            .unwrap(),
        );
        times.push(start.elapsed());
    }
    let signature = slh_dsa::sign(
        AthoSignatureDomain::TransactionHash,
        &key.secret_key,
        &digest,
    )
    .unwrap();
    let mut verify_times = Vec::new();
    for _ in 0..32 {
        let start = Instant::now();
        assert!(slh_dsa::verify_bytes(
            AthoSignatureDomain::TransactionHash,
            black_box(key.public_key.as_bytes()),
            &digest,
            black_box(signature.as_bytes())
        )
        .unwrap());
        verify_times.push(start.elapsed());
    }
    println!("Hash pk=32 sk=64 signature=7856 keygen_ms={:.6} sign_median_ms={:.6} verify_median_ms={:.6}", keygen.as_secs_f64()*1000.0, median(times), median(verify_times));
}

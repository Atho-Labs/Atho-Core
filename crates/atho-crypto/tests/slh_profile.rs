// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_crypto::slh_dsa::*;

#[test]
fn shake128s_keygen_sign_verify_and_mutation() {
    let start = std::time::Instant::now();
    let key = generate_from_seed(&[7; 48]).unwrap();
    let keygen = start.elapsed();
    let restored = generate_from_seed(&[7; 48]).unwrap();
    assert_eq!(key, restored);
    assert_eq!(key.public_key.as_bytes().len(), 32);
    assert_eq!(key.secret_key.as_bytes().len(), 64);
    let start = std::time::Instant::now();
    let signature = sign(
        AthoSignatureDomain::TransactionHash,
        &key.secret_key,
        b"test Atho domain digest",
    )
    .unwrap();
    let signing = start.elapsed();
    assert_eq!(signature.as_bytes().len(), 7_856);
    let start = std::time::Instant::now();
    for _ in 0..20 {
        assert!(verify_bytes(
            AthoSignatureDomain::TransactionHash,
            key.public_key.as_bytes(),
            b"test Atho domain digest",
            signature.as_bytes()
        )
        .unwrap());
    }
    let verification = start.elapsed() / 20;
    assert!(!verify_bytes(
        AthoSignatureDomain::Message,
        key.public_key.as_bytes(),
        b"test Atho domain digest",
        signature.as_bytes()
    )
    .unwrap());
    assert!(!verify_bytes(
        AthoSignatureDomain::TransactionHash,
        key.public_key.as_bytes(),
        b"modified",
        signature.as_bytes()
    )
    .unwrap());
    let mut corrupted = signature.0.clone();
    corrupted[128] ^= 1;
    assert!(!verify_bytes(
        AthoSignatureDomain::TransactionHash,
        key.public_key.as_bytes(),
        b"test Atho domain digest",
        &corrupted
    )
    .unwrap());
    assert!(verify_bytes(
        AthoSignatureDomain::TransactionHash,
        &[0; 31],
        b"x",
        signature.as_bytes()
    )
    .is_err());
    assert!(verify_bytes(
        AthoSignatureDomain::TransactionHash,
        key.public_key.as_bytes(),
        b"x",
        &corrupted[..7855]
    )
    .is_err());
    assert!(generate_from_seed(&[0; 47]).is_err());
    let mut corrupted_secret = zeroize::Zeroizing::new(key.secret_key.as_bytes().to_vec());
    corrupted_secret[63] ^= 1;
    assert!(SlhDsaShake128sSecretKey::from_bytes(&corrupted_secret).is_err());
    let mut wrong_key = key.public_key.0.clone();
    wrong_key[31] ^= 1;
    assert!(!verify_bytes(
        AthoSignatureDomain::TransactionHash,
        &wrong_key,
        b"test Atho domain digest",
        signature.as_bytes()
    )
    .unwrap());
    for offset in [0, 15, 16, 127, 1024, 4096, 7855] {
        let mut modified = signature.0.clone();
        modified[offset] ^= 1;
        assert!(
            !verify_bytes(
                AthoSignatureDomain::TransactionHash,
                key.public_key.as_bytes(),
                b"test Atho domain digest",
                &modified
            )
            .unwrap(),
            "offset {offset}"
        );
    }
    assert!(format!("{:?}", key.secret_key).contains("redacted"));
    println!(
        "SLH SHAKE128s: keygen={keygen:?}, signing={signing:?}, uncached verify={verification:?}"
    );
}

// SPDX-License-Identifier: Apache-2.0

use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_crypto::{falcon, slh_dsa};

#[test]
fn selected_backend_completes_both_profiles() {
    let standard = falcon::generate_from_seed(b"atho-backend-standard").unwrap();
    let standard_signature = falcon::sign(
        AthoSignatureDomain::TestDev,
        &standard.secret_key,
        b"backend-path-standard",
    )
    .unwrap();
    assert!(falcon::verify(
        AthoSignatureDomain::TestDev,
        &standard.public_key,
        b"backend-path-standard",
        &standard_signature,
    )
    .unwrap());

    let slh = slh_dsa::generate_from_seed(&[0x51; 48]).unwrap();
    let slh_signature = slh_dsa::sign(
        AthoSignatureDomain::TestDev,
        &slh.secret_key,
        b"backend-path-slh",
    )
    .unwrap();
    assert!(slh_dsa::verify(
        AthoSignatureDomain::TestDev,
        &slh.public_key,
        b"backend-path-slh",
        &slh_signature,
    )
    .unwrap());
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn release_runner_executes_avx2_when_required() {
    if std::env::var_os("ATHO_REQUIRE_AVX2").is_some() {
        assert!(
            fn_dsa_comm::has_avx2(),
            "ATHO_REQUIRE_AVX2 was set but runtime AVX2 detection failed"
        );
    }
}

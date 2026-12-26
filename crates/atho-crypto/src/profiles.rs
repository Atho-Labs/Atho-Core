// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
//! Transaction verification dispatch selected by the canonical UTXO profile.
use crate::{error::CryptoError, falcon, slh_dsa};
use atho_core::{address::AuthorizationProfile, consensus::signatures::AthoSignatureDomain};

pub fn verify_transaction(
    profile: AuthorizationProfile,
    public_key: &[u8],
    digest: &[u8; 48],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    if public_key.len() != profile.public_key_bytes()
        || signature.len() != profile.signature_bytes()
    {
        return Err(CryptoError::InvalidKeyLength);
    }
    match profile {
        AuthorizationProfile::StandardFalcon512 => falcon::verify_bytes(
            AthoSignatureDomain::Transaction,
            public_key,
            digest,
            signature,
        ),
        AuthorizationProfile::HashSlhDsaShake128s => slh_dsa::verify_bytes(
            AthoSignatureDomain::TransactionHash,
            public_key,
            digest,
            signature,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_profile_dispatchers_reject_tampered_digests_keys_and_signatures() {
        let digest = [0xa1; 48];
        for profile in [
            AuthorizationProfile::StandardFalcon512,
            AuthorizationProfile::HashSlhDsaShake128s,
        ] {
            let (public_key, signature) = match profile {
                AuthorizationProfile::StandardFalcon512 => {
                    let key = falcon::generate_from_seed(b"profile-dispatch-adversarial").unwrap();
                    let sig =
                        falcon::sign(AthoSignatureDomain::Transaction, &key.secret_key, &digest)
                            .unwrap();
                    (key.public_key.0, sig.0)
                }
                AuthorizationProfile::HashSlhDsaShake128s => {
                    let key = slh_dsa::generate_from_seed(&[0xa2; 48]).unwrap();
                    let sig = slh_dsa::sign(
                        AthoSignatureDomain::TransactionHash,
                        &key.secret_key,
                        &digest,
                    )
                    .unwrap();
                    (key.public_key.0, sig.0)
                }
            };
            assert_eq!(
                verify_transaction(profile, &public_key, &digest, &signature),
                Ok(true)
            );
            for sample in 0..16 {
                let mut changed_signature = signature.clone();
                let index = sample * (signature.len() - 1) / 15;
                changed_signature[index] ^= 1 << (sample % 8);
                assert_ne!(
                    verify_transaction(profile, &public_key, &digest, &changed_signature),
                    Ok(true)
                );
                let mut changed_digest = digest;
                changed_digest[sample * 3] ^= 1;
                assert_ne!(
                    verify_transaction(profile, &public_key, &changed_digest, &signature),
                    Ok(true)
                );
                let mut changed_key = public_key.clone();
                let index = sample * (public_key.len() - 1) / 15;
                changed_key[index] ^= 1;
                assert_ne!(
                    verify_transaction(profile, &changed_key, &digest, &signature),
                    Ok(true)
                );
            }
            assert!(verify_transaction(
                profile,
                &public_key[..public_key.len() - 1],
                &digest,
                &signature
            )
            .is_err());
            assert!(verify_transaction(
                profile,
                &public_key,
                &digest,
                &signature[..signature.len() - 1]
            )
            .is_err());
        }
    }
}

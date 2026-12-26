// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Pure FIPS 205 SLH-DSA-SHAKE-128s. No HashSLH layer or external signer.
use crate::{error::CryptoError, secret::SecretBytes};
use atho_core::consensus::signatures::AthoSignatureDomain;
use fips205::{
    slh_dsa_shake_128s::{PrivateKey, PublicKey, KG},
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

pub const SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES: usize = 32;
pub const SLH_DSA_SHAKE_128S_SECRET_KEY_BYTES: usize = 64;
pub const SLH_DSA_SHAKE_128S_SIGNATURE_BYTES: usize = 7_856;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhDsaShake128sPublicKey(pub Vec<u8>);
#[derive(PartialEq, Eq)]
pub struct SlhDsaShake128sSecretKey(pub SecretBytes);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhDsaShake128sSignature(pub Vec<u8>);
#[derive(Debug, PartialEq, Eq)]
pub struct SlhDsaShake128sKeypair {
    pub public_key: SlhDsaShake128sPublicKey,
    pub secret_key: SlhDsaShake128sSecretKey,
}
impl std::fmt::Debug for SlhDsaShake128sSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsaShake128sSecretKey(<redacted>)")
    }
}
impl SlhDsaShake128sPublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        PublicKey::try_from_bytes(key).map_err(|_| CryptoError::OperationFailed)?;
        Ok(Self(bytes.to_vec()))
    }
}
impl SlhDsaShake128sSecretKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0 .0
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key =
            Zeroizing::new(<[u8; 64]>::try_from(bytes).map_err(|_| CryptoError::InvalidKeyLength)?);
        PrivateKey::try_from_bytes(*key).map_err(|_| CryptoError::OperationFailed)?;
        Ok(Self(SecretBytes(bytes.to_vec())))
    }
}
impl SlhDsaShake128sSignature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SLH_DSA_SHAKE_128S_SIGNATURE_BYTES {
            return Err(CryptoError::OperationFailed);
        }
        Ok(Self(bytes.to_vec()))
    }
}

/// Deterministic key generation consumes exactly the three FIPS 205 seeds.
pub fn generate_from_seed(seed: &[u8]) -> Result<SlhDsaShake128sKeypair, CryptoError> {
    let material =
        Zeroizing::new(<[u8; 48]>::try_from(seed).map_err(|_| CryptoError::InvalidKeyLength)?);
    let a = Zeroizing::new(<[u8; 16]>::try_from(&material[..16]).expect("fixed seed"));
    let b = Zeroizing::new(<[u8; 16]>::try_from(&material[16..32]).expect("fixed seed"));
    let c = Zeroizing::new(<[u8; 16]>::try_from(&material[32..]).expect("fixed seed"));
    let (pk, sk) = KG::keygen_from_seed(&a, &b, &c);
    let secret = Zeroizing::new(sk.into_bytes());
    Ok(SlhDsaShake128sKeypair {
        public_key: SlhDsaShake128sPublicKey(pk.into_bytes().to_vec()),
        secret_key: SlhDsaShake128sSecretKey(SecretBytes(secret.to_vec())),
    })
}

/// Draw entropy before entering the signing operation, then propagate failures.
/// The finite buffer supplies precisely the FIPS 205 16-byte randomizer.
struct SigningEntropy {
    bytes: Zeroizing<[u8; 16]>,
    offset: usize,
}
impl CryptoRng for SigningEntropy {}
impl RngCore for SigningEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("SLH signing consumes exactly 16 random bytes");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        let end = self
            .offset
            .checked_add(dest.len())
            .filter(|end| *end <= 16)
            .ok_or_else(|| {
                rand_core::Error::from(
                    std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
                )
            })?;
        dest.copy_from_slice(&self.bytes[self.offset..end]);
        self.offset = end;
        Ok(())
    }
}
pub fn sign(
    domain: AthoSignatureDomain,
    sk: &SlhDsaShake128sSecretKey,
    message: &[u8],
) -> Result<SlhDsaShake128sSignature, CryptoError> {
    let mut entropy = SigningEntropy {
        bytes: Zeroizing::new([0; 16]),
        offset: 0,
    };
    crate::entropy::fill(entropy.bytes.as_mut()).map_err(|_| CryptoError::OperationFailed)?;
    let mut encoded = Zeroizing::new(
        <[u8; 64]>::try_from(sk.as_bytes()).map_err(|_| CryptoError::InvalidKeyLength)?,
    );
    let key = PrivateKey::try_from_bytes(*encoded).map_err(|_| CryptoError::OperationFailed)?;
    encoded.zeroize();
    let signature = key
        .try_sign_with_rng(&mut entropy, message, context(domain), true)
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(SlhDsaShake128sSignature(signature.to_vec()))
}
fn context(domain: AthoSignatureDomain) -> &'static [u8] {
    // Transaction messages already contain the dedicated Atho SLH domain.
    if domain == AthoSignatureDomain::TransactionHash {
        b""
    } else {
        domain.label().as_bytes()
    }
}
pub fn verify_bytes(
    domain: AthoSignatureDomain,
    pk: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    let pk = PublicKey::try_from_bytes(pk.try_into().map_err(|_| CryptoError::InvalidKeyLength)?)
        .map_err(|_| CryptoError::OperationFailed)?;
    let signature: &[u8; 7_856] = signature
        .try_into()
        .map_err(|_| CryptoError::OperationFailed)?;
    Ok(pk.verify(message, signature, context(domain)))
}

pub fn verify(
    domain: AthoSignatureDomain,
    pk: &SlhDsaShake128sPublicKey,
    message: &[u8],
    signature: &SlhDsaShake128sSignature,
) -> Result<bool, CryptoError> {
    verify_bytes(domain, pk.as_bytes(), message, signature.as_bytes())
}

#[cfg(test)]
mod entropy_tests {
    use super::*;

    #[test]
    fn signing_entropy_exhaustion_is_atomic_and_never_repeats_bytes() {
        let mut entropy = SigningEntropy {
            bytes: Zeroizing::new(std::array::from_fn(|index| index as u8)),
            offset: 0,
        };
        let mut first = [0; 7];
        entropy.try_fill_bytes(&mut first).unwrap();
        assert_eq!(first, [0, 1, 2, 3, 4, 5, 6]);
        let mut oversized = [0xa5; 10];
        assert!(entropy.try_fill_bytes(&mut oversized).is_err());
        assert_eq!(entropy.offset, 7);
        assert_eq!(oversized, [0xa5; 10]);
        let mut remaining = [0; 9];
        entropy.try_fill_bytes(&mut remaining).unwrap();
        assert_eq!(remaining, [7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert!(entropy.try_fill_bytes(&mut [0]).is_err());
        entropy.try_fill_bytes(&mut []).unwrap();
    }
}

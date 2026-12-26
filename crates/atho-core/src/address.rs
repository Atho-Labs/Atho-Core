// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho address encoding, decoding, and hashed-public-key helpers.
//!
//! Atho addresses encode a 33-byte typed lock (profile plus 32-byte commitment)
//! in exactly 53 characters, with a visible network prefix and checksum.
//! Internal hashed public keys use separate
//! network-tagged string forms.
//!
//! SECURITY: Network-specific prefixes prevent users and wallets from confusing
//! mainnet, testnet, regnet, and prunetest destinations.
use crate::{constants::*, crypto::hash::sha3_256, genesis::genesis_hash, network::Network};

/// Domain separator for the non-consensus address typo check.
pub const ATHO_TYPO_CHECK_DOMAIN: &[u8] = b"ATHO_TYPO_CHECK_V1";
pub const ATHO_SLH_ADDRESS_DOMAIN: &[u8] = b"ATHO_SLH_ADDR_V1";
pub const ATHO_SLH_CHECKSUM_DOMAIN: &[u8] = b"ATHO_SLH_ADDRESS_CHECKSUM_V1";
pub const ATHO_SLH_TYPO_CHECK_DOMAIN: &[u8] = b"ATHO_SLH_TYPO_CHECK_V1";
/// Number of ASCII characters in the compact payment-URI representation.
pub const TYPO_CHECK_MACHINE_CHARS: usize = 14;
/// Number of ASCII characters in the grouped human-readable representation.
pub const TYPO_CHECK_DISPLAY_CHARS: usize = 17;
const TYPO_CHECK_DIGIT_MODULUS: u64 = 1_000_000_000_000;
const TYPO_CHECK_40_BIT_MASK: u64 = (1u64 << 40) - 1;

// The supported 33-byte tagged payloads fit exactly 46 fixed-width digits.
const ADDRESS_BODY_MAX_BASE56_CHARS: usize = 46;
/// Maximum canonical length of a visible Atho address, including checksum.
pub const ADDRESS_MAX_BASE56_CHARS: usize =
    1 + ADDRESS_BODY_MAX_BASE56_CHARS + ADDRESS_CHECKSUM_BASE56_CHARS;
// Despite its historical name, Atho's frozen alphabet contains 54 symbols.
// Both profiles use the same width and network prefix.
const SLH_ADDRESS_BODY_BASE56_CHARS: usize = ADDRESS_BODY_MAX_BASE56_CHARS;
pub const SLH_ADDRESS_BASE56_CHARS: usize =
    1 + SLH_ADDRESS_BODY_BASE56_CHARS + ADDRESS_CHECKSUM_BASE56_CHARS;

/// Authorization algorithm committed to by a canonical payment lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationProfile {
    StandardFalcon512,
    HashSlhDsaShake128s,
}

impl AuthorizationProfile {
    pub const fn id(self) -> u8 {
        match self {
            Self::StandardFalcon512 => FALCON_LOCK_TAG,
            Self::HashSlhDsaShake128s => SLH_LOCK_TAG,
        }
    }
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::StandardFalcon512 => FALCON_512_PUBLIC_KEY_BYTES,
            Self::HashSlhDsaShake128s => SLH_DSA_SHAKE_128S_PUBLIC_KEY_BYTES,
        }
    }
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::StandardFalcon512 => FALCON_512_SIGNATURE_BYTES,
            Self::HashSlhDsaShake128s => SLH_DSA_SHAKE_128S_SIGNATURE_BYTES,
        }
    }
    pub fn locking_script(self, network: Network, public_key: &[u8]) -> [u8; PAYMENT_LOCK_BYTES] {
        match self {
            Self::StandardFalcon512 => {
                falcon_locking_script(&public_key_digest(network, public_key))
            }
            Self::HashSlhDsaShake128s => {
                slh_locking_script(&slh_public_key_commitment(network, public_key))
            }
        }
    }
}

pub fn falcon_locking_script(digest: &[u8; 32]) -> [u8; PAYMENT_LOCK_BYTES] {
    let mut lock = [0; PAYMENT_LOCK_BYTES];
    lock[0] = FALCON_LOCK_TAG;
    lock[1..].copy_from_slice(digest);
    lock
}

pub fn encode_payment_lock(network: Network, lock: &[u8]) -> Option<String> {
    authorization_profile_from_locking_script(lock)?;
    let body = base56_encode_fixed_bytes(lock, ADDRESS_BODY_MAX_BASE56_CHARS);
    let prefix = network.visible_prefix();
    Some(format!(
        "{prefix}{body}{}",
        base56_encode_fixed_bytes(
            &address_checksum(prefix, &body),
            ADDRESS_CHECKSUM_BASE56_CHARS
        )
    ))
}

/// Fully decoded destination. The locking script is the authoritative
/// ownership type; visible prefixes are only checked encodings of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPaymentAddress {
    pub network: Network,
    pub profile: AuthorizationProfile,
    pub locking_script: Vec<u8>,
}

fn base56_value(c: char) -> Option<u8> {
    BASE56_ALPHABET
        .chars()
        .position(|ch| ch == c)
        .map(|v| v as u8)
}

fn base56_encode_bytes(data: &[u8]) -> String {
    let base = BASE56_ALPHABET.len() as u32;
    if data.is_empty() {
        return BASE56_ALPHABET.chars().next().unwrap_or('2').to_string();
    }

    let mut digits = vec![0u8];
    for &byte in data {
        let mut carry = byte as u32;
        for digit in &mut digits {
            let value = (*digit as u32) * 256 + carry;
            *digit = (value % base) as u8;
            carry = value / base;
        }
        while carry > 0 {
            digits.push((carry % base) as u8);
            carry /= base;
        }
    }

    let mut out = String::with_capacity(digits.len());
    for digit in digits.iter().rev() {
        out.push(BASE56_ALPHABET.as_bytes()[*digit as usize] as char);
    }
    out
}

fn base56_encode_fixed_bytes(data: &[u8], width: usize) -> String {
    let encoded = base56_encode_bytes(data);
    if encoded.len() >= width {
        encoded
    } else {
        let mut out = String::with_capacity(width);
        for _ in 0..(width - encoded.len()) {
            out.push(BASE56_ALPHABET.chars().next().unwrap_or('2'));
        }
        out.push_str(&encoded);
        out
    }
}

fn base56_decode_to_bytes(
    s: &str,
    expected_len: usize,
) -> Result<Vec<u8>, crate::error::AddressError> {
    let base = BASE56_ALPHABET.len() as u32;
    if s.is_empty() {
        return Err(crate::error::AddressError::InvalidAlphabet);
    }

    let mut bytes = vec![0u8];
    for ch in s.chars() {
        let value = base56_value(ch).ok_or(crate::error::AddressError::InvalidAlphabet)? as u32;
        let mut carry = value;
        for byte in bytes.iter_mut().rev() {
            let acc = (*byte as u32) * base + carry;
            *byte = (acc & 0xFF) as u8;
            carry = acc >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xFF) as u8);
            carry >>= 8;
        }
    }

    if bytes.len() > expected_len {
        return Err(crate::error::AddressError::InvalidChecksum);
    }
    if bytes.len() < expected_len {
        let mut padded = vec![0u8; expected_len - bytes.len()];
        padded.extend_from_slice(&bytes);
        return Ok(padded);
    }
    Ok(bytes)
}

/// Computes the visible-address checksum for a base56 body.
pub fn address_checksum(prefix: char, body: &str) -> [u8; ADDRESS_CHECKSUM_BYTES] {
    let mut data = Vec::with_capacity(1 + body.len());
    data.push(prefix as u8);
    data.extend_from_slice(body.as_bytes());
    let digest = sha3_256(&data);
    digest[..ADDRESS_CHECKSUM_BYTES]
        .try_into()
        .expect("fixed length")
}

/// Derives a role-separated digest from a public key.
///
/// SECURITY: The `role` domain separator prevents the same public key bytes
/// from being reused across incompatible address-like namespaces.
pub fn role_digest_from_pubkey(
    network: Network,
    public_key: &[u8],
    role: &str,
) -> [u8; ADDRESS_DIGEST_BYTES] {
    let mut preimage = Vec::with_capacity(
        1 + ADDRESS_ROLE_DOMAIN.len() + 1 + network.domain_tag().len() + 1 + public_key.len(),
    );
    preimage.extend_from_slice(role.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(network.domain_tag().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(public_key);
    sha3_256(&preimage)
}

/// Returns the 32-byte payment digest used in Atho locking scripts.
pub fn public_key_digest(network: Network, public_key: &[u8]) -> [u8; ADDRESS_DIGEST_BYTES] {
    role_digest_from_pubkey(network, public_key, ADDRESS_ROLE_DOMAIN)
}

/// Derives the domain- and network-separated 32-byte Hash commitment.
pub fn slh_public_key_commitment(
    network: Network,
    public_key: &[u8],
) -> [u8; SLH_COMMITMENT_BYTES] {
    let mut preimage = Vec::with_capacity(
        ATHO_SLH_ADDRESS_DOMAIN.len() + 1 + network.domain_tag().len() + 1 + public_key.len(),
    );
    preimage.extend_from_slice(ATHO_SLH_ADDRESS_DOMAIN);
    preimage.push(0);
    preimage.extend_from_slice(network.domain_tag().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(public_key);
    sha3_256(&preimage)
}

pub fn slh_locking_script(commitment: &[u8; SLH_COMMITMENT_BYTES]) -> [u8; SLH_LOCK_BYTES] {
    let mut lock = [0u8; SLH_LOCK_BYTES];
    lock[0] = SLH_LOCK_TAG;
    lock[1..].copy_from_slice(commitment);
    lock
}

pub fn slh_commitment_from_locking_script(
    locking_script: &[u8],
) -> Option<[u8; SLH_COMMITMENT_BYTES]> {
    if locking_script.len() != SLH_LOCK_BYTES || locking_script[0] != SLH_LOCK_TAG {
        return None;
    }
    locking_script[1..].try_into().ok()
}

pub fn authorization_profile_from_locking_script(
    locking_script: &[u8],
) -> Option<AuthorizationProfile> {
    if payment_digest_from_locking_script(locking_script).is_some() {
        Some(AuthorizationProfile::StandardFalcon512)
    } else if slh_commitment_from_locking_script(locking_script).is_some() {
        Some(AuthorizationProfile::HashSlhDsaShake128s)
    } else {
        None
    }
}

/// Formats an internal hashed-public-key string from a payment digest.
pub fn hashed_public_key_from_digest(
    network: Network,
    digest: &[u8; ADDRESS_DIGEST_BYTES],
) -> String {
    format!("{}{}", network.internal_hpk_prefix(), hex::encode(digest))
}

/// Parsed address components derived from a wallet or public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressParts {
    pub network: Network,
    pub visible_prefix: char,
    pub base56_address: String,
    pub hashed_public_key: String,
    pub payment_digest: [u8; ADDRESS_DIGEST_BYTES],
    pub checksum: [u8; ADDRESS_CHECKSUM_BYTES],
}

/// Builds both visible and internal Atho address forms from a public key.
pub fn address_parts_from_public_key(network: Network, public_key: &[u8]) -> AddressParts {
    let payment_digest = public_key_digest(network, public_key);
    let visible_prefix = network.visible_prefix();
    let body = base56_encode_fixed_bytes(
        &falcon_locking_script(&payment_digest),
        ADDRESS_BODY_MAX_BASE56_CHARS,
    );
    let checksum = address_checksum(visible_prefix, &body);
    let checksum_body = base56_encode_fixed_bytes(&checksum, ADDRESS_CHECKSUM_BASE56_CHARS);
    let mut base56_address = String::with_capacity(1 + body.len() + checksum_body.len());
    base56_address.push(visible_prefix);
    base56_address.push_str(&body);
    base56_address.push_str(&checksum_body);
    AddressParts {
        network,
        visible_prefix,
        base56_address,
        hashed_public_key: hashed_public_key_from_digest(network, &payment_digest),
        payment_digest,
        checksum,
    }
}

/// Decodes one canonical Atho payment lock into its 32-byte digest form.
///
/// CONSENSUS: Spendable Atho outputs are identified by a fixed-width payment
/// digest. Alternate lock lengths are not canonical payment locks.
pub fn payment_digest_from_locking_script(
    locking_script: &[u8],
) -> Option<[u8; ADDRESS_DIGEST_BYTES]> {
    if locking_script.len() != PAYMENT_LOCK_BYTES || locking_script[0] != FALCON_LOCK_TAG {
        return None;
    }
    locking_script[1..].try_into().ok()
}

/// Returns `true` when the locking script is the canonical Atho payment lock.
pub fn is_canonical_payment_locking_script(locking_script: &[u8]) -> bool {
    authorization_profile_from_locking_script(locking_script).is_some()
}

/// Compact wallet/RPC lookup identifier. Authorization always compares all 33 bytes.
pub fn payment_lock_identifier(lock: &[u8]) -> Option<[u8; 32]> {
    authorization_profile_from_locking_script(lock)?;
    Some(payment_digest_from_locking_script(lock).unwrap_or_else(|| sha3_256(lock)))
}

/// Decodes an internal hashed-public-key string into raw digest bytes.
pub fn internal_hpk_bytes(network: Network, internal_hpk: &str) -> Option<Vec<u8>> {
    let prefix = network.internal_hpk_prefix();
    let body = internal_hpk.strip_prefix(prefix)?;
    if body.len() != ADDRESS_DIGEST_BYTES * 2 {
        return None;
    }
    hex::decode(body).ok()
}

/// Builds the visible base56 address for a public key.
pub fn address_from_public_key(network: Network, public_key: &[u8]) -> String {
    address_parts_from_public_key(network, public_key).base56_address
}

/// Returns `true` when the character is valid in Atho base56 strings.
pub fn is_base56_char(c: char) -> bool {
    BASE56_ALPHABET.contains(c)
}

/// Returns `true` when the character can begin a visible Atho address.
pub fn is_visible_prefix(c: char) -> bool {
    matches!(c, 'A' | 'T' | 'R' | 'P')
}

/// Encodes a payment digest into a visible Atho base56 address.
pub fn encode_base56_address(network: Network, digest: &[u8; ADDRESS_DIGEST_BYTES]) -> String {
    let prefix = network.visible_prefix();
    let body = base56_encode_fixed_bytes(
        &falcon_locking_script(digest),
        ADDRESS_BODY_MAX_BASE56_CHARS,
    );
    let checksum = address_checksum(prefix, &body);
    let checksum_body = base56_encode_fixed_bytes(&checksum, ADDRESS_CHECKSUM_BASE56_CHARS);
    let mut out = String::with_capacity(1 + body.len() + checksum_body.len());
    out.push(prefix);
    out.push_str(&body);
    out.push_str(&checksum_body);
    out
}

fn slh_visible_prefix(network: Network) -> char {
    network.visible_prefix()
}

fn slh_address_checksum(
    network: Network,
    prefix: char,
    body: &str,
) -> [u8; ADDRESS_CHECKSUM_BYTES] {
    let _ = network;
    address_checksum(prefix, body)
}

/// Returns the four raw checksum bytes encoded at the end of a canonical
/// Hash address. Wallet metadata uses these bytes for parity with Standard
/// address records; the address string remains the authoritative encoding.
pub fn slh_address_checksum_bytes(
    network: Network,
    commitment: &[u8; SLH_COMMITMENT_BYTES],
) -> [u8; ADDRESS_CHECKSUM_BYTES] {
    let payload = slh_locking_script(commitment);
    let body = base56_encode_fixed_bytes(&payload, SLH_ADDRESS_BODY_BASE56_CHARS);
    slh_address_checksum(network, slh_visible_prefix(network), &body)
}

pub fn encode_slh_address(network: Network, commitment: &[u8; SLH_COMMITMENT_BYTES]) -> String {
    let mut payload = [0u8; SLH_LOCK_BYTES];
    payload[0] = SLH_LOCK_TAG;
    payload[1..].copy_from_slice(commitment);
    let body = base56_encode_fixed_bytes(&payload, SLH_ADDRESS_BODY_BASE56_CHARS);
    debug_assert_eq!(body.len(), SLH_ADDRESS_BODY_BASE56_CHARS);
    let prefix = slh_visible_prefix(network);
    let checksum = slh_address_checksum(network, prefix, &body);
    format!(
        "{prefix}{body}{}",
        base56_encode_fixed_bytes(&checksum, ADDRESS_CHECKSUM_BASE56_CHARS)
    )
}

pub fn slh_address_from_public_key(network: Network, public_key: &[u8]) -> String {
    encode_slh_address(network, &slh_public_key_commitment(network, public_key))
}

/// Decodes Standard or Hash addresses against an explicit network context.
/// Standard decoding remains available through [`decode_base56_address`].
pub fn decode_payment_address(
    address: &str,
    expected_network: Network,
) -> Result<DecodedPaymentAddress, crate::error::AddressError> {
    if !address.is_ascii() {
        return Err(crate::error::AddressError::InvalidAlphabet);
    }
    if address.len() != SLH_ADDRESS_BASE56_CHARS {
        return Err(crate::error::AddressError::InvalidChecksum);
    }
    let prefix = address
        .chars()
        .next()
        .ok_or(crate::error::AddressError::InvalidPrefix)?;
    if prefix != slh_visible_prefix(expected_network) {
        return Err(crate::error::AddressError::InvalidPrefix);
    }
    let body = &address[1..address.len() - ADDRESS_CHECKSUM_BASE56_CHARS];
    let supplied = &address[address.len() - ADDRESS_CHECKSUM_BASE56_CHARS..];
    let expected = base56_encode_fixed_bytes(
        &slh_address_checksum(expected_network, prefix, body),
        ADDRESS_CHECKSUM_BASE56_CHARS,
    );
    if supplied != expected {
        return Err(crate::error::AddressError::InvalidChecksum);
    }
    let payload = base56_decode_to_bytes(body, SLH_LOCK_BYTES)?;
    let profile = authorization_profile_from_locking_script(&payload)
        .ok_or(crate::error::AddressError::InvalidChecksum)?;
    if base56_encode_fixed_bytes(&payload, SLH_ADDRESS_BODY_BASE56_CHARS) != body {
        return Err(crate::error::AddressError::InvalidChecksum);
    }
    Ok(DecodedPaymentAddress {
        network: expected_network,
        profile,
        locking_script: payload,
    })
}

/// Decodes an address without caller context. The network-bound Hash checksum
/// disambiguates the shared non-mainnet `N` prefix.
pub fn decode_payment_address_auto(
    address: &str,
) -> Result<DecodedPaymentAddress, crate::error::AddressError> {
    let network = match address.as_bytes().first() {
        Some(b'A') => Network::Mainnet,
        Some(b'T') => Network::Testnet,
        Some(b'R') => Network::Regnet,
        Some(b'P') => Network::Prunetest,
        _ => return Err(crate::error::AddressError::InvalidPrefix),
    };
    decode_payment_address(address, network)
}

/// Decodes and validates a visible Atho address.
///
/// SECURITY: The checksum and visible prefix checks reject wrong-network or
/// malformed addresses before wallet or RPC code accepts them.
pub fn decode_base56_address(
    address: &str,
) -> Result<([u8; ADDRESS_DIGEST_BYTES], Network), crate::error::AddressError> {
    let decoded = decode_payment_address_auto(address)?;
    let digest = payment_digest_from_locking_script(&decoded.locking_script)
        .ok_or(crate::error::AddressError::InvalidChecksum)?;
    Ok((digest, decoded.network))
}

/// Computes the display-only typo check from canonical address components.
///
/// This value is deliberately separate from the native Base56 checksum and is
/// not serialized into transactions, wallet files, or consensus data.
pub fn typo_check(
    network_id: u8,
    network_genesis_hash: &[u8; 48],
    address_payload: &[u8; ADDRESS_DIGEST_BYTES],
) -> String {
    let mut preimage = Vec::with_capacity(
        ATHO_TYPO_CHECK_DOMAIN.len() + 1 + network_genesis_hash.len() + address_payload.len(),
    );
    preimage.extend_from_slice(ATHO_TYPO_CHECK_DOMAIN);
    preimage.push(network_id);
    preimage.extend_from_slice(network_genesis_hash);
    preimage.extend_from_slice(address_payload);
    typo_check_from_hash(sha3_256(&preimage))
}

/// Descriptive alias for [`typo_check`] used by callers with decoded parts.
pub fn address_typo_check_from_parts(
    network_id: u8,
    network_genesis_hash: &[u8; 48],
    address_payload: &[u8; ADDRESS_DIGEST_BYTES],
) -> String {
    typo_check(network_id, network_genesis_hash, address_payload)
}

fn typo_check_from_hash(mut hash: [u8; 32]) -> String {
    let mut letters = [0u8; 2];
    let mut hash_index = 0usize;
    for letter in &mut letters {
        loop {
            if hash_index == hash.len() {
                hash = sha3_256(&hash);
                hash_index = 0;
            }
            let candidate = hash[hash_index];
            hash_index += 1;
            if candidate < 234 {
                *letter = b'A' + candidate % 26;
                break;
            }
            hash = sha3_256(&hash);
            hash_index = 0;
        }
    }

    let digits = loop {
        let first_eight: [u8; 8] = hash[..8].try_into().expect("SHA3-256 is 32 bytes");
        let candidate = u64::from_be_bytes(first_eight) & TYPO_CHECK_40_BIT_MASK;
        if candidate < TYPO_CHECK_DIGIT_MODULUS {
            break candidate;
        }
        hash = sha3_256(&hash);
    };
    format_typo_check(letters, digits)
}

fn format_typo_check(letters: [u8; 2], digits: u64) -> String {
    debug_assert!(digits < TYPO_CHECK_DIGIT_MODULUS);
    format!(
        "{}{}-{digits:04}-{middle:04}-{last:04}",
        letters[0] as char,
        letters[1] as char,
        digits = digits / 100_000_000,
        middle = (digits / 10_000) % 10_000,
        last = digits % 10_000,
    )
}

/// Computes the display-only typo check for a decoded address payload.
pub fn address_typo_check_for_digest(
    network: Network,
    address_payload: &[u8; ADDRESS_DIGEST_BYTES],
) -> String {
    address_typo_check_from_parts(
        network.consensus_id(),
        &genesis_hash(network),
        address_payload,
    )
}

/// Validates the native address checksum, then computes its display typo check.
pub fn address_typo_check(address: &str) -> Result<String, crate::error::AddressError> {
    let decoded = decode_payment_address_auto(address)?;
    match decoded.profile {
        AuthorizationProfile::StandardFalcon512 => {
            let digest = payment_digest_from_locking_script(&decoded.locking_script)
                .ok_or(crate::error::AddressError::InvalidChecksum)?;
            Ok(address_typo_check_for_digest(decoded.network, &digest))
        }
        AuthorizationProfile::HashSlhDsaShake128s => Ok(slh_address_typo_check(
            decoded.network,
            &decoded.locking_script,
        )),
    }
}

pub fn slh_address_typo_check(network: Network, typed_lock: &[u8]) -> String {
    let mut preimage =
        Vec::with_capacity(ATHO_SLH_TYPO_CHECK_DOMAIN.len() + 1 + 1 + 48 + 1 + typed_lock.len());
    preimage.extend_from_slice(ATHO_SLH_TYPO_CHECK_DOMAIN);
    preimage.push(0);
    preimage.push(network.consensus_id());
    preimage.extend_from_slice(&genesis_hash(network));
    preimage.push(slh_visible_prefix(network) as u8);
    preimage.extend_from_slice(typed_lock);
    // Identical unbiased formatting for both algorithms. Separate hash domains
    // retain profile binding, without a profile-specific visual marker.
    typo_check_from_hash(sha3_256(&preimage))
}

/// Converts a canonical display typo check into the compact URI form.
pub fn address_typo_check_machine(display: &str) -> Option<String> {
    let bytes = display.as_bytes();
    let standard = bytes.len() == TYPO_CHECK_DISPLAY_CHARS
        && bytes[..2].iter().all(u8::is_ascii_uppercase)
        && bytes[2] == b'-'
        && bytes[7] == b'-'
        && bytes[12] == b'-'
        && bytes[3..7].iter().all(u8::is_ascii_digit)
        && bytes[8..12].iter().all(u8::is_ascii_digit)
        && bytes[13..17].iter().all(u8::is_ascii_digit);
    if !standard {
        return None;
    }
    Some(
        display
            .chars()
            .filter(|character| *character != '-')
            .collect(),
    )
}

/// Returns whether a value is the strict compact typo-check representation.
pub fn is_address_typo_check_machine(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == TYPO_CHECK_MACHINE_CHARS
        && bytes[..2].iter().all(u8::is_ascii_uppercase)
        && bytes[2..].iter().all(u8::is_ascii_digit)
}

/// Converts a strict compact URI typo check into its grouped display form.
pub fn address_typo_check_display(machine: &str) -> Option<String> {
    if !is_address_typo_check_machine(machine) {
        return None;
    }
    let letters = 2;
    Some(format!(
        "{}-{}-{}-{}",
        &machine[..letters],
        &machine[letters..letters + 4],
        &machine[letters + 4..letters + 8],
        &machine[letters + 8..letters + 12]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_fixed_size() {
        let sum = address_checksum('A', "123456");
        assert_eq!(sum.len(), 4);
    }

    #[test]
    fn visible_prefix_and_alphabet_rules_hold() {
        assert!(is_visible_prefix('A'));
        assert!(is_visible_prefix('T'));
        assert!(is_visible_prefix('R'));
        assert!(is_visible_prefix('P'));
        assert!(is_base56_char('2'));
        assert!(!is_base56_char('0'));
    }

    #[test]
    fn base56_address_round_trips() {
        let digest = [7u8; ADDRESS_DIGEST_BYTES];
        let address = encode_base56_address(Network::Mainnet, &digest);
        let (decoded, network) = decode_base56_address(&address).unwrap();
        assert_eq!(decoded, digest);
        assert_eq!(network, Network::Mainnet);
    }

    #[test]
    fn slh_addresses_round_trip_with_common_network_prefixes() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let commitment = slh_public_key_commitment(network, b"slh-test-public-key");
            let address = encode_slh_address(network, &commitment);
            assert_eq!(address.len(), SLH_ADDRESS_BASE56_CHARS);
            assert!(address.starts_with(network.visible_prefix()));
            let decoded = decode_payment_address(&address, network).unwrap();
            assert_eq!(decoded.profile, AuthorizationProfile::HashSlhDsaShake128s);
            assert_eq!(decoded.locking_script, slh_locking_script(&commitment));
        }
    }

    #[test]
    fn non_mainnet_slh_addresses_are_not_cross_network_replayable() {
        let commitment = slh_public_key_commitment(Network::Testnet, b"slh-test-public-key");
        let address = encode_slh_address(Network::Testnet, &commitment);
        assert!(address.starts_with('T'));
        assert!(decode_payment_address(&address, Network::Regnet).is_err());
        assert!(decode_payment_address(&address, Network::Prunetest).is_err());
        assert!(decode_payment_address(&address, Network::Mainnet).is_err());
    }

    #[test]
    fn slh_checksum_rejects_body_suffix_and_visible_prefix_mutations() {
        let commitment = slh_public_key_commitment(Network::Mainnet, b"slh-checksum-vector");
        let address = encode_slh_address(Network::Mainnet, &commitment);
        let checksum = slh_address_checksum_bytes(Network::Mainnet, &commitment);
        assert_ne!(checksum, [0; ADDRESS_CHECKSUM_BYTES]);

        for index in [0, 1, address.len() - 1] {
            let mut mutated = address.as_bytes().to_vec();
            mutated[index] = if mutated[index] == b'2' { b'3' } else { b'2' };
            let mutated = String::from_utf8(mutated).unwrap();
            assert!(decode_payment_address_auto(&mutated).is_err());
        }
    }

    #[test]
    fn both_profiles_use_identical_typo_check_formats_on_every_network() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            let commitment = slh_public_key_commitment(network, b"slh-typo-check-key");
            let address = encode_slh_address(network, &commitment);
            let decoded = decode_payment_address_auto(&address).unwrap();
            assert_eq!(decoded.network, network);
            let display = address_typo_check(&address).unwrap();
            assert_eq!(display.len(), TYPO_CHECK_DISPLAY_CHARS);
            let machine = address_typo_check_machine(&display).unwrap();
            assert_eq!(machine.len(), TYPO_CHECK_MACHINE_CHARS);
            let lattice = encode_base56_address(network, &commitment);
            let lattice_check = address_typo_check(&lattice).unwrap();
            assert_eq!(lattice.len(), address.len());
            assert_eq!(lattice_check.len(), display.len());
            assert_ne!(lattice_check, display);
            assert!(address_typo_check_machine("ABC-1234-5678-9012").is_none());
            assert!(!is_address_typo_check_machine("ABC123456789012"));
            assert_eq!(
                address_typo_check_display(&machine).as_deref(),
                Some(display.as_str())
            );
        }
    }

    #[test]
    fn standard_decoder_and_encoding_are_unchanged_by_slh_support() {
        let digest = [0x42; ADDRESS_DIGEST_BYTES];
        let address = encode_base56_address(Network::Mainnet, &digest);
        assert!(address.starts_with('A'));
        assert_eq!(
            decode_base56_address(&address).unwrap(),
            (digest, Network::Mainnet)
        );
        let decoded = decode_payment_address(&address, Network::Mainnet).unwrap();
        assert_eq!(decoded.profile, AuthorizationProfile::StandardFalcon512);
        assert_eq!(decoded.locking_script, falcon_locking_script(&digest));
    }

    #[test]
    fn base56_addresses_have_one_canonical_text_encoding() {
        let digest = [7u8; ADDRESS_DIGEST_BYTES];
        let canonical = encode_base56_address(Network::Mainnet, &digest);
        let body_end = canonical.len() - ADDRESS_CHECKSUM_BASE56_CHARS;
        let aliased_body = format!("2{}", &canonical[1..body_end]);
        let checksum = address_checksum('A', &aliased_body);
        let aliased_checksum = base56_encode_fixed_bytes(&checksum, ADDRESS_CHECKSUM_BASE56_CHARS);
        let alias = format!("A{aliased_body}{aliased_checksum}");

        assert_ne!(alias, canonical);
        assert_eq!(
            decode_base56_address(&alias),
            Err(crate::error::AddressError::InvalidChecksum)
        );
    }

    #[test]
    fn base56_address_length_is_bounded_before_decoding() {
        let oversized = format!(
            "A{}{}",
            "2".repeat(ADDRESS_BODY_MAX_BASE56_CHARS + 1),
            "2".repeat(ADDRESS_CHECKSUM_BASE56_CHARS)
        );
        assert_eq!(oversized.len(), ADDRESS_MAX_BASE56_CHARS + 1);
        assert_eq!(
            decode_base56_address(&oversized),
            Err(crate::error::AddressError::InvalidChecksum)
        );

        let largest = encode_base56_address(Network::Mainnet, &[u8::MAX; ADDRESS_DIGEST_BYTES]);
        assert!(largest.len() <= ADDRESS_MAX_BASE56_CHARS);
        assert!(decode_base56_address(&largest).is_ok());
    }

    #[test]
    fn every_single_character_address_mutation_is_rejected() {
        let canonical = encode_base56_address(Network::Mainnet, &[0x5a; ADDRESS_DIGEST_BYTES]);
        for index in 0..canonical.len() {
            let mut mutated = canonical.as_bytes().to_vec();
            let replacement = if index == 0 {
                b'T'
            } else {
                BASE56_ALPHABET
                    .bytes()
                    .find(|candidate| *candidate != mutated[index])
                    .expect("base56 has more than one character")
            };
            mutated[index] = replacement;
            let mutated = String::from_utf8(mutated).expect("base56 is ASCII");
            assert!(
                decode_base56_address(&mutated).is_err(),
                "mutation at character {index} unexpectedly decoded"
            );
        }
    }

    #[test]
    fn every_adjacent_transposition_is_rejected() {
        let canonical = encode_base56_address(Network::Mainnet, &[0xa5; ADDRESS_DIGEST_BYTES]);
        for index in 0..canonical.len() - 1 {
            let mut mutated = canonical.as_bytes().to_vec();
            if mutated[index] == mutated[index + 1] {
                continue;
            }
            mutated.swap(index, index + 1);
            let mutated = String::from_utf8(mutated).expect("base56 is ASCII");
            assert!(
                decode_base56_address(&mutated).is_err(),
                "transposition at character {index} unexpectedly decoded"
            );
        }
    }

    #[test]
    fn unicode_address_input_fails_without_panicking() {
        let err = decode_base56_address("RA\0\0ЊFIA\0\0").unwrap_err();
        assert_eq!(err, crate::error::AddressError::InvalidAlphabet);
    }

    #[test]
    fn address_parts_include_internal_hpk_and_base56() {
        let parts = address_parts_from_public_key(Network::Testnet, &[42u8; 32]);
        assert_eq!(parts.network, Network::Testnet);
        assert!(parts.base56_address.starts_with('T'));
        assert!(parts
            .hashed_public_key
            .starts_with(Network::Testnet.internal_hpk_prefix()));
        assert_eq!(
            parts.hashed_public_key,
            hashed_public_key_from_digest(Network::Testnet, &parts.payment_digest)
        );
        assert_eq!(
            parts.hashed_public_key.len(),
            Network::Testnet.internal_hpk_prefix().len() + ADDRESS_DIGEST_BYTES * 2
        );
    }

    #[test]
    fn regnet_addresses_round_trip_as_regnet() {
        let digest = [7u8; ADDRESS_DIGEST_BYTES];
        let address = encode_base56_address(Network::Regnet, &digest);
        let (_, network) = decode_base56_address(&address).unwrap();
        assert_eq!(network, Network::Regnet);
    }

    #[test]
    fn prunetest_addresses_round_trip_as_prunetest() {
        let digest = [9u8; ADDRESS_DIGEST_BYTES];
        let address = encode_base56_address(Network::Prunetest, &digest);
        let (_, network) = decode_base56_address(&address).unwrap();
        assert_eq!(network, Network::Prunetest);
    }

    #[test]
    fn internal_hpk_decodes_to_raw_bytes() {
        let encoded =
            hashed_public_key_from_digest(Network::Mainnet, &[0xab; ADDRESS_DIGEST_BYTES]);
        let decoded = internal_hpk_bytes(Network::Mainnet, &encoded).unwrap();
        assert_eq!(decoded.len(), ADDRESS_DIGEST_BYTES);
        assert!(decoded.iter().all(|byte| *byte == 0xab));
    }

    #[test]
    fn internal_hpk_rejects_wrong_width_even_if_hex() {
        let encoded = format!(
            "{}{}",
            Network::Mainnet.internal_hpk_prefix(),
            "ab".repeat(crate::constants::SHA3_384_HASH_BITS / 8)
        );
        assert!(internal_hpk_bytes(Network::Mainnet, &encoded).is_none());
    }

    #[test]
    fn typo_check_has_canonical_display_and_machine_forms() {
        let digest = [0u8; ADDRESS_DIGEST_BYTES];
        let display = address_typo_check_for_digest(Network::Mainnet, &digest);
        assert_eq!(display.len(), TYPO_CHECK_DISPLAY_CHARS);
        let machine = address_typo_check_machine(&display).expect("canonical display check");
        assert_eq!(machine.len(), TYPO_CHECK_MACHINE_CHARS);
        assert!(is_address_typo_check_machine(&machine));
        assert!(!is_address_typo_check_machine(&display));
        assert!(!is_address_typo_check_machine("aa123456789012"));
        assert!(!is_address_typo_check_machine("AA-1234-5678-9012"));
        assert_eq!(
            address_typo_check_display(&machine).as_deref(),
            Some(display.as_str())
        );
        assert_eq!(format_typo_check(*b"AA", 0), "AA-0000-0000-0000");
    }

    #[test]
    fn typo_check_preserves_leading_zeroes() {
        let (_, check) = (0u16..=u16::MAX)
            .find_map(|value| {
                let mut digest = [0u8; ADDRESS_DIGEST_BYTES];
                digest[..2].copy_from_slice(&value.to_be_bytes());
                let check = address_typo_check_for_digest(Network::Regnet, &digest);
                (check.as_bytes()[3] == b'0').then_some((value, check))
            })
            .expect("a leading-zero vector exists in the bounded search");
        assert_eq!(check.len(), TYPO_CHECK_DISPLAY_CHARS);
        assert_eq!(check.as_bytes()[3], b'0');
    }

    #[test]
    fn typo_check_validates_native_address_before_computing() {
        let address = encode_base56_address(Network::Regnet, &[0x44; ADDRESS_DIGEST_BYTES]);
        assert_eq!(
            address_typo_check(&address).unwrap(),
            address_typo_check_for_digest(Network::Regnet, &[0x44; ADDRESS_DIGEST_BYTES])
        );
        let mut corrupted = address.into_bytes();
        let last = corrupted.len() - 1;
        corrupted[last] = if corrupted[last] == b'2' { b'3' } else { b'2' };
        assert!(address_typo_check(std::str::from_utf8(&corrupted).unwrap()).is_err());
    }

    #[test]
    fn typo_check_separates_network_and_genesis_identity() {
        let digest = [0x7bu8; ADDRESS_DIGEST_BYTES];
        let mainnet = address_typo_check_for_digest(Network::Mainnet, &digest);
        let testnet = address_typo_check_for_digest(Network::Testnet, &digest);
        assert_ne!(mainnet, testnet);

        let genesis = [0x22u8; 48];
        let other_genesis = [0x23u8; 48];
        assert_ne!(
            address_typo_check_from_parts(1, &genesis, &digest),
            address_typo_check_from_parts(1, &other_genesis, &digest)
        );
    }

    #[test]
    fn typo_check_is_deterministic() {
        let digest = [0x3cu8; ADDRESS_DIGEST_BYTES];
        let expected = address_typo_check_for_digest(Network::Testnet, &digest);
        for _ in 0..1_000 {
            assert_eq!(
                address_typo_check_for_digest(Network::Testnet, &digest),
                expected
            );
        }
    }

    #[test]
    fn typo_check_rejection_sampling_paths_terminate_canonically() {
        let letter_rejection = typo_check_from_hash([u8::MAX; 32]);
        assert_eq!(letter_rejection.len(), TYPO_CHECK_DISPLAY_CHARS);
        assert!(address_typo_check_machine(&letter_rejection).is_some());

        let mut digit_rejection = [0u8; 32];
        digit_rejection[3..8].fill(u8::MAX);
        let digit_rejection = typo_check_from_hash(digit_rejection);
        assert_eq!(digit_rejection.len(), TYPO_CHECK_DISPLAY_CHARS);
        assert!(address_typo_check_machine(&digit_rejection).is_some());
    }

    #[test]
    fn typo_check_vectors_are_stable() {
        let vectors = [
            (
                Network::Mainnet,
                [0x00; ADDRESS_DIGEST_BYTES],
                "NV-8847-9410-7701",
            ),
            (
                Network::Mainnet,
                [0xff; ADDRESS_DIGEST_BYTES],
                "ZG-8883-6545-4412",
            ),
            (
                Network::Testnet,
                [0x00; ADDRESS_DIGEST_BYTES],
                "WS-1378-8634-3178",
            ),
            (
                Network::Testnet,
                [0x42; ADDRESS_DIGEST_BYTES],
                "RD-9844-9845-9600",
            ),
            (
                Network::Regnet,
                [0x00; ADDRESS_DIGEST_BYTES],
                "LN-6254-6821-6041",
            ),
            (
                Network::Regnet,
                [0xa5; ADDRESS_DIGEST_BYTES],
                "YX-1115-5525-2002",
            ),
            (
                Network::Prunetest,
                [0x00; ADDRESS_DIGEST_BYTES],
                "CY-8714-3058-1424",
            ),
            (
                Network::Prunetest,
                [0x5a; ADDRESS_DIGEST_BYTES],
                "UI-5359-4060-4769",
            ),
            (
                Network::Mainnet,
                [0x11; ADDRESS_DIGEST_BYTES],
                "YA-1201-3714-9581",
            ),
            (
                Network::Regnet,
                [0x7f; ADDRESS_DIGEST_BYTES],
                "BA-4674-7128-1075",
            ),
        ];
        for (network, digest, expected) in vectors {
            assert_eq!(address_typo_check_for_digest(network, &digest), expected);
        }
    }
}

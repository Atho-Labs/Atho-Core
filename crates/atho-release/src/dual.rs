// SPDX-License-Identifier: Apache-2.0
// Dedicated dual-profile release keys; no wallet/node/consensus changes.
use super::*;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use atho_crypto::slh_dsa::{self, SlhDsaShake128sSecretKey};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const PUBLIC_SCHEMA: &str = "atho.release.dual-public.v1";
const SECRET_SCHEMA: &str = "atho.release.dual-encrypted.v1";
const SIGNATURE_SCHEMA: &str = "atho.release.dual-signature.v1";
const KEY_DOMAIN: &[u8] = b"ATHO_RELEASE_DUAL_KEY_V1";
const ROUNDS: u32 = 600_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Public {
    schema: String,
    domain: String,
    lattice_public_key_hex: String,
    hash_public_key_hex: String,
    fingerprint_sha3_384: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Secrets {
    public: Public,
    lattice_secret_key_hex: String,
    hash_secret_key_hex: String,
}
impl Drop for Secrets {
    fn drop(&mut self) {
        self.lattice_secret_key_hex.zeroize();
        self.hash_secret_key_hex.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Encrypted {
    schema: String,
    domain: String,
    kdf: String,
    iterations: u32,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signatures {
    schema: String,
    domain: String,
    manifest_sha3_384: String,
    public_key_fingerprint_sha3_384: String,
    lattice_signature_hex: String,
    hash_signature_hex: String,
}

pub(super) fn run(command: &str, args: &[String]) -> Result<(), String> {
    let allowed: &[&str] = match command {
        "dual-keygen" => &["--secret-key", "--public-key", "--self-test"],
        "dual-sign" => &["--secret-key", "--manifest", "--signature"],
        _ => &[
            "--public-key",
            "--manifest",
            "--signature",
            "--expected-fingerprint",
        ],
    };
    let opts = parse_options(args, allowed)?;
    if opts
        .get("--self-test")
        .is_some_and(|value| value != "current-binary")
    {
        return Err("unsupported key-generation self-test".into());
    }
    match command {
        "dual-keygen" => keygen(
            &required_path(&opts, "--secret-key")?,
            &required_path(&opts, "--public-key")?,
        ),
        "dual-sign" => sign(
            &required_path(&opts, "--secret-key")?,
            &required_path(&opts, "--manifest")?,
            &required_path(&opts, "--signature")?,
        ),
        _ => {
            let expected = opts
                .get("--expected-fingerprint")
                .ok_or("missing --expected-fingerprint")?;
            let public: Public = read_json(&required_path(&opts, "--public-key")?, false)?;
            validate_public(&public, Some(expected))?;
            let manifest = read_regular_file(
                &required_path(&opts, "--manifest")?,
                Some(MAX_MANIFEST_BYTES),
            )?;
            let signatures: Signatures = read_json(&required_path(&opts, "--signature")?, false)?;
            verify(&public, &manifest, &signatures)?;
            println!("Both release signatures verified (Falcon-512 and SLH-DSA-SHAKE-128s)");
            Ok(())
        }
    }
}

fn password() -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = Zeroizing::new(read_limited_release_input(
        std::io::stdin().lock(),
        Some(4096),
    )?);
    if bytes.len() < 12 {
        return Err("release-key passphrase must contain at least 12 bytes".into());
    }
    Ok(bytes)
}

fn fingerprint(lattice: &[u8], hash: &[u8]) -> String {
    hex::encode(sha3_384_chunks([KEY_DOMAIN, lattice, hash]))
}

fn validate_public(public: &Public, expected: Option<&str>) -> Result<(Vec<u8>, Vec<u8>), String> {
    if public.schema != PUBLIC_SCHEMA || public.domain != ATHO_PACKAGE_SIG_V1 {
        return Err("dual release public-key schema/domain mismatch".into());
    }
    let lattice = decode_exact_hex(
        &public.lattice_public_key_hex,
        FALCON_512_PUBLIC_KEY_BYTES,
        "Lattice public key",
    )?;
    let hash = decode_exact_hex(&public.hash_public_key_hex, 32, "Hash public key")?;
    FalconPublicKey::from_bytes(&lattice).map_err(|_| "invalid Lattice public key")?;
    slh_dsa::SlhDsaShake128sPublicKey::from_bytes(&hash).map_err(|_| "invalid Hash public key")?;
    let actual = fingerprint(&lattice, &hash);
    if public.fingerprint_sha3_384 != actual || expected.is_some_and(|pin| pin != actual) {
        return Err("dual release public-key fingerprint mismatch".into());
    }
    Ok((lattice, hash))
}

fn aad(envelope: &Encrypted) -> Vec<u8> {
    // Fixed schema and lengths avoid ambiguous field concatenation.
    format!(
        "{}|{}|{}|{}|{}|{}",
        envelope.schema,
        envelope.domain,
        envelope.kdf,
        envelope.iterations,
        envelope.salt_hex,
        envelope.nonce_hex
    )
    .into_bytes()
}

fn encryption_key(passphrase: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2_hmac::<Sha256>(passphrase, salt, ROUNDS, key.as_mut());
    key
}

fn encrypt(bytes: &[u8], passphrase: &[u8]) -> Result<Encrypted, String> {
    let mut salt = [0; 16];
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut salt).map_err(|_| "OS entropy unavailable")?;
    getrandom::getrandom(&mut nonce).map_err(|_| "OS entropy unavailable")?;
    let key = encryption_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| "invalid encryption key")?;
    let mut envelope = Encrypted {
        schema: SECRET_SCHEMA.into(),
        domain: ATHO_PACKAGE_SIG_V1.into(),
        kdf: "PBKDF2-HMAC-SHA256/AES-256-GCM".into(),
        iterations: ROUNDS,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: String::new(),
    };
    envelope.ciphertext_hex = hex::encode(
        cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: bytes,
                    aad: &aad(&envelope),
                },
            )
            .map_err(|_| "key encryption failed")?,
    );
    Ok(envelope)
}

fn decrypt(envelope: &Encrypted, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if envelope.schema != SECRET_SCHEMA
        || envelope.domain != ATHO_PACKAGE_SIG_V1
        || envelope.kdf != "PBKDF2-HMAC-SHA256/AES-256-GCM"
        || envelope.iterations != ROUNDS
    {
        return Err("unsupported encrypted release-key format".into());
    }
    let salt = decode_exact_hex(&envelope.salt_hex, 16, "salt")?;
    let nonce = decode_exact_hex(&envelope.nonce_hex, 12, "nonce")?;
    let ciphertext = hex::decode(&envelope.ciphertext_hex).map_err(|_| "invalid ciphertext")?;
    let key = encryption_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| "invalid encryption key")?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad(envelope),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "release-key authentication failed".into())
}

fn keygen(secret_path: &Path, public_path: &Path) -> Result<(), String> {
    ensure_distinct_paths(secret_path, public_path)?;
    ensure_output_absent(secret_path)?;
    ensure_output_absent(public_path)?;
    let passphrase = password()?;
    let lattice = falcon::generate().map_err(|_| "Lattice key generation failed")?;
    let mut seed = Zeroizing::new([0; 48]);
    getrandom::getrandom(seed.as_mut()).map_err(|_| "OS entropy unavailable")?;
    let hash =
        slh_dsa::generate_from_seed(seed.as_ref()).map_err(|_| "Hash key generation failed")?;
    let public = Public {
        schema: PUBLIC_SCHEMA.into(),
        domain: ATHO_PACKAGE_SIG_V1.into(),
        lattice_public_key_hex: hex::encode(lattice.public_key.as_bytes()),
        hash_public_key_hex: hex::encode(hash.public_key.as_bytes()),
        fingerprint_sha3_384: fingerprint(
            lattice.public_key.as_bytes(),
            hash.public_key.as_bytes(),
        ),
    };
    let secrets = Secrets {
        public,
        lattice_secret_key_hex: hex::encode(lattice.secret_key.as_bytes()),
        hash_secret_key_hex: hex::encode(hash.secret_key.as_bytes()),
    };
    let encoded =
        Zeroizing::new(serde_json::to_vec(&secrets).map_err(|_| "cannot encode release keys")?);
    let envelope = encrypt(&encoded, &passphrase)?;
    // Exercise the encrypted representation and real signing/verification code in
    // memory before either final key file is created. No plaintext test files.
    let envelope_bytes = serde_json::to_vec(&envelope)
        .map_err(|_| "cannot encode encrypted release-key envelope")?;
    let stored: Encrypted = serde_json::from_slice(&envelope_bytes)
        .map_err(|_| "cannot decode encrypted release-key envelope")?;
    let recovered = decrypt(&stored, &passphrase)?;
    let restored: Secrets = serde_json::from_slice(&recovered)
        .map_err(|_| "generated release-key round trip failed")?;
    self_test(&restored)?;
    write_json_new(public_path, &secrets.public, false)?;
    if let Err(error) = write_json_new(secret_path, &envelope, true) {
        let _ = fs::remove_file(public_path);
        return Err(error);
    }
    if let Err(error) = lock_key_file(secret_path).and_then(|()| lock_key_file(public_path)) {
        let _ = fs::remove_file(secret_path);
        let _ = fs::remove_file(public_path);
        return Err(error);
    }
    println!("Checksum signing self-test passed for both profiles; key files are read-only");
    println!("Encrypted private keys: {}", secret_path.display());
    println!("Public keys: {}", public_path.display());
    println!("Generated dedicated encrypted dual-profile release keys");
    println!(
        "fingerprint_sha3_384={}",
        secrets.public.fingerprint_sha3_384
    );
    Ok(())
}

fn sign(secret_path: &Path, manifest_path: &Path, signature_path: &Path) -> Result<(), String> {
    ensure_output_absent(signature_path)?;
    require_private_permissions(secret_path)?;
    let envelope: Encrypted = read_json(secret_path, true)?;
    let passphrase = password()?;
    let encoded = decrypt(&envelope, &passphrase)?;
    // Never echo serde errors from secret-bearing input.
    let secrets: Secrets =
        serde_json::from_slice(&encoded).map_err(|_| "invalid decrypted release-key file")?;
    let manifest = read_regular_file(manifest_path, Some(MAX_MANIFEST_BYTES))?;
    let signatures = sign_memory(&secrets, &manifest)?;
    verify(&secrets.public, &manifest, &signatures)?;
    write_json_new(signature_path, &signatures, false)?;
    println!("Signed and self-verified both release signatures");
    Ok(())
}

fn lock_key_file(path: &Path) -> Result<(), String> {
    let file = fs::File::open(path).map_err(|_| "cannot open generated key file")?;
    let mut permissions = file
        .metadata()
        .map_err(|_| "cannot inspect key permissions")?
        .permissions();
    #[cfg(unix)]
    permissions.set_mode(0o400);
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    file.set_permissions(permissions)
        .map_err(|_| "cannot make key file read-only")?;
    file.sync_all()
        .map_err(|_| "cannot sync key permissions".into())
}

fn self_test(secrets: &Secrets) -> Result<(), String> {
    use sha2::Digest;
    use std::io::Read;
    let executable = std::env::current_exe().map_err(|_| "cannot locate current signer binary")?;
    let mut file = fs::File::open(&executable).map_err(|_| "cannot read current signer binary")?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| "cannot checksum current signer binary")?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        size += count as u64;
    }
    let checksum = hex::encode(digest.finalize());
    let manifest = serde_json::to_vec(&serde_json::json!({
        "purpose": "atho.release.keygen-self-test.v1",
        "algorithm": "sha256",
        "files": [{"path": "atho-release", "size_bytes": size, "sha256": checksum}],
    }))
    .map_err(|_| "cannot encode key-generation checksum test")?;
    let mut signatures = sign_memory(secrets, &manifest)?;
    verify(&secrets.public, &manifest, &signatures)?;
    let mut changed = manifest.clone();
    changed.push(b' ');
    if verify(&secrets.public, &changed, &signatures).is_ok() {
        return Err("checksum self-test accepted modified manifest".into());
    }
    let original = signatures.lattice_signature_hex.clone();
    signatures.lattice_signature_hex.replace_range(..2, "ff");
    if signatures.lattice_signature_hex == original {
        signatures.lattice_signature_hex.replace_range(..2, "00");
    }
    if verify(&secrets.public, &manifest, &signatures).is_ok() {
        return Err("checksum self-test accepted modified Lattice signature".into());
    }
    signatures.lattice_signature_hex = original;
    let original = signatures.hash_signature_hex.clone();
    signatures.hash_signature_hex.replace_range(..2, "ff");
    if signatures.hash_signature_hex == original {
        signatures.hash_signature_hex.replace_range(..2, "00");
    }
    if verify(&secrets.public, &manifest, &signatures).is_ok() {
        return Err("checksum self-test accepted modified Hash signature".into());
    }
    println!("Self-tested signer SHA-256: {checksum}");
    Ok(())
}

fn sign_memory(secrets: &Secrets, manifest: &[u8]) -> Result<Signatures, String> {
    validate_public(&secrets.public, None)?;
    let lattice_bytes = Zeroizing::new(decode_exact_hex(
        &secrets.lattice_secret_key_hex,
        FALCON_512_SECRET_KEY_BYTES,
        "Lattice secret key",
    )?);
    let hash_bytes = Zeroizing::new(decode_exact_hex(
        &secrets.hash_secret_key_hex,
        64,
        "Hash secret key",
    )?);
    let lattice =
        FalconSecretKey::from_bytes(&lattice_bytes).map_err(|_| "invalid Lattice secret key")?;
    let hash =
        SlhDsaShake128sSecretKey::from_bytes(&hash_bytes).map_err(|_| "invalid Hash secret key")?;
    let signatures = Signatures {
        schema: SIGNATURE_SCHEMA.into(),
        domain: ATHO_PACKAGE_SIG_V1.into(),
        manifest_sha3_384: hex::encode(sha3_384(manifest)),
        public_key_fingerprint_sha3_384: secrets.public.fingerprint_sha3_384.clone(),
        lattice_signature_hex: hex::encode(
            falcon::sign(AthoSignatureDomain::Package, &lattice, manifest)
                .map_err(|_| "Lattice signing failed")?
                .as_bytes(),
        ),
        hash_signature_hex: hex::encode(
            slh_dsa::sign(AthoSignatureDomain::Package, &hash, manifest)
                .map_err(|_| "Hash signing failed")?
                .as_bytes(),
        ),
    };
    Ok(signatures)
}

fn verify(public: &Public, manifest: &[u8], signatures: &Signatures) -> Result<(), String> {
    let (lattice, hash) = validate_public(public, None)?;
    if signatures.schema != SIGNATURE_SCHEMA
        || signatures.domain != ATHO_PACKAGE_SIG_V1
        || signatures.manifest_sha3_384 != hex::encode(sha3_384(manifest))
        || signatures.public_key_fingerprint_sha3_384 != public.fingerprint_sha3_384
    {
        return Err("dual release signature metadata mismatch".into());
    }
    let lattice_signature = decode_exact_hex(
        &signatures.lattice_signature_hex,
        FALCON_512_SIGNATURE_BYTES,
        "Lattice signature",
    )?;
    let hash_signature = decode_exact_hex(&signatures.hash_signature_hex, 7856, "Hash signature")?;
    let lattice =
        FalconPublicKey::from_bytes(&lattice).map_err(|_| "invalid Lattice public key")?;
    let lattice_signature =
        FalconSignature::from_bytes(&lattice_signature).map_err(|_| "invalid Lattice signature")?;
    if !falcon::verify(
        AthoSignatureDomain::Package,
        &lattice,
        manifest,
        &lattice_signature,
    )
    .map_err(|_| "Lattice verification failed")?
        || !slh_dsa::verify_bytes(
            AthoSignatureDomain::Package,
            &hash,
            manifest,
            &hash_signature,
        )
        .map_err(|_| "Hash verification failed")?
    {
        return Err("dual release signature verification failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_keys_reject_wrong_password_metadata_and_ciphertext() {
        let password = b"temporary-test-passphrase";
        let mut envelope = encrypt(b"temporary test secret", password).unwrap();
        assert_eq!(
            &*decrypt(&envelope, password).unwrap(),
            b"temporary test secret"
        );
        assert!(decrypt(&envelope, b"incorrect-password").is_err());
        envelope.iterations -= 1;
        assert!(decrypt(&envelope, password).is_err());
        envelope.iterations = ROUNDS;
        let mut ciphertext = hex::decode(&envelope.ciphertext_hex).unwrap();
        ciphertext[0] ^= 1;
        envelope.ciphertext_hex = hex::encode(ciphertext);
        assert!(decrypt(&envelope, password).is_err());
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Offline-oriented Falcon and dual-profile release-manifest signing utility.
//!
//! This binary intentionally delegates all signing and verification to the
//! existing `atho-crypto` signature implementations. Legacy Falcon commands
//! remain compatible; `dual` adds encrypted keys and mandatory paired signatures. Release
//! manifests use the frozen `ATHO_PACKAGE_SIG_V1` domain and are never signed
//! with wallet, miner, or node-identity keys.
#![forbid(unsafe_code)]

use atho_core::consensus::signatures::{AthoSignatureDomain, ATHO_PACKAGE_SIG_V1};
use atho_core::crypto::hash::{sha3_384, sha3_384_chunks};
use atho_crypto::falcon::{
    self, FalconPublicKey, FalconSecretKey, FalconSignature, FALCON_512_PUBLIC_KEY_BYTES,
    FALCON_512_SECRET_KEY_BYTES, FALCON_512_SIGNATURE_BYTES,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

mod dual;

const SECRET_KEY_SCHEMA: &str = "atho.release.falcon-secret-key.v1";
const PUBLIC_KEY_SCHEMA: &str = "atho.release.falcon-public-key.v1";
const SIGNATURE_SCHEMA: &str = "atho.release.falcon-signature.v1";
const ALGORITHM: &str = "Falcon-512/FN-DSA";
const FINGERPRINT_DOMAIN: &[u8] = b"ATHO_RELEASE_FALCON_KEY_FINGERPRINT_V1";
const MAX_METADATA_BYTES: u64 = 128 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretKeyFile {
    schema: String,
    algorithm: String,
    domain: String,
    public_key_hex: String,
    secret_key_hex: String,
}

impl Drop for SecretKeyFile {
    fn drop(&mut self) {
        self.secret_key_hex.zeroize();
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    schema: String,
    algorithm: String,
    domain: String,
    fingerprint_sha3_384: String,
    public_key_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureFile {
    schema: String,
    algorithm: String,
    domain: String,
    manifest_sha3_384: String,
    public_key_fingerprint_sha3_384: String,
    signature_hex: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("atho-release: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let Some(command) = args.first().map(String::as_str) else {
        usage();
        return Ok(());
    };
    if matches!(command, "help" | "--help" | "-h") {
        usage();
        return Ok(());
    }

    match command {
        "dual-keygen" | "dual-sign" | "dual-verify" => dual::run(command, &args[1..]),
        "keygen" => {
            let options = parse_options(&args[1..], &["--secret-key", "--public-key"])?;
            generate_keypair(
                required_path(&options, "--secret-key")?,
                required_path(&options, "--public-key")?,
            )
        }
        "sign" => {
            let options =
                parse_options(&args[1..], &["--secret-key", "--manifest", "--signature"])?;
            sign_manifest(
                required_path(&options, "--secret-key")?,
                required_path(&options, "--manifest")?,
                required_path(&options, "--signature")?,
            )
        }
        "verify" => {
            let options = parse_options(
                &args[1..],
                &[
                    "--public-key",
                    "--manifest",
                    "--signature",
                    "--expected-fingerprint",
                ],
            )?;
            verify_manifest(
                required_path(&options, "--public-key")?,
                required_path(&options, "--manifest")?,
                required_path(&options, "--signature")?,
                options.get("--expected-fingerprint").map(String::as_str),
            )
        }
        value => Err(format!("unknown command '{value}'")),
    }
}

fn generate_keypair(secret_path: PathBuf, public_path: PathBuf) -> Result<(), String> {
    ensure_distinct_paths(&secret_path, &public_path)?;
    ensure_output_absent(&secret_path)?;
    ensure_output_absent(&public_path)?;

    let keypair = falcon::generate().map_err(|error| error.to_string())?;
    let fingerprint = public_key_fingerprint(keypair.public_key.as_bytes());
    let public_file = PublicKeyFile {
        schema: PUBLIC_KEY_SCHEMA.to_string(),
        algorithm: ALGORITHM.to_string(),
        domain: ATHO_PACKAGE_SIG_V1.to_string(),
        fingerprint_sha3_384: fingerprint.clone(),
        public_key_hex: hex::encode(keypair.public_key.as_bytes()),
    };
    let secret_file = SecretKeyFile {
        schema: SECRET_KEY_SCHEMA.to_string(),
        algorithm: ALGORITHM.to_string(),
        domain: ATHO_PACKAGE_SIG_V1.to_string(),
        public_key_hex: public_file.public_key_hex.clone(),
        secret_key_hex: hex::encode(keypair.secret_key.as_bytes()),
    };

    write_json_new(&public_path, &public_file, false)?;
    if let Err(error) = write_json_new(&secret_path, &secret_file, true) {
        let _ = fs::remove_file(&public_path);
        return Err(error);
    }
    println!("generated Falcon release key");
    println!("public_key={}", public_path.display());
    println!("secret_key={}", secret_path.display());
    println!("fingerprint_sha3_384={fingerprint}");
    Ok(())
}

fn sign_manifest(
    secret_path: PathBuf,
    manifest_path: PathBuf,
    signature_path: PathBuf,
) -> Result<(), String> {
    ensure_output_absent(&signature_path)?;
    let manifest = read_regular_file(&manifest_path, Some(MAX_MANIFEST_BYTES))?;
    let (public_key, secret_key) = load_secret_key(&secret_path)?;
    let signature = falcon::sign(AthoSignatureDomain::Package, &secret_key, &manifest)
        .map_err(|error| error.to_string())?;
    let verified = falcon::verify(
        AthoSignatureDomain::Package,
        &public_key,
        &manifest,
        &signature,
    )
    .map_err(|error| error.to_string())?;
    if !verified {
        return Err(String::from(
            "release secret file contains a mismatched public and secret key",
        ));
    }

    let fingerprint = public_key_fingerprint(public_key.as_bytes());
    let signature_file = SignatureFile {
        schema: SIGNATURE_SCHEMA.to_string(),
        algorithm: ALGORITHM.to_string(),
        domain: ATHO_PACKAGE_SIG_V1.to_string(),
        manifest_sha3_384: hex::encode(sha3_384(&manifest)),
        public_key_fingerprint_sha3_384: fingerprint.clone(),
        signature_hex: hex::encode(signature.as_bytes()),
    };
    write_json_new(&signature_path, &signature_file, false)?;
    println!("signed manifest={}", manifest_path.display());
    println!("signature={}", signature_path.display());
    println!("fingerprint_sha3_384={fingerprint}");
    Ok(())
}

fn verify_manifest(
    public_path: PathBuf,
    manifest_path: PathBuf,
    signature_path: PathBuf,
    expected_fingerprint: Option<&str>,
) -> Result<(), String> {
    let public_key = load_public_key(&public_path)?;
    let signature_file: SignatureFile = read_json(&signature_path, false)?;
    validate_signature_metadata(&signature_file)?;
    let signature_bytes = decode_exact_hex(
        &signature_file.signature_hex,
        FALCON_512_SIGNATURE_BYTES,
        "signature",
    )?;
    let signature = FalconSignature::from_bytes(&signature_bytes)
        .map_err(|_| String::from("invalid Falcon signature encoding"))?;
    let fingerprint = public_key_fingerprint(public_key.as_bytes());
    if signature_file.public_key_fingerprint_sha3_384 != fingerprint {
        return Err(String::from(
            "signature fingerprint does not match the supplied release public key",
        ));
    }
    if let Some(expected) = expected_fingerprint {
        let normalized = normalize_fingerprint(expected)?;
        if normalized != fingerprint {
            return Err(format!(
                "release public-key fingerprint mismatch: expected {normalized}, got {fingerprint}"
            ));
        }
    }

    let manifest = read_regular_file(&manifest_path, Some(MAX_MANIFEST_BYTES))?;
    let manifest_digest = hex::encode(sha3_384(&manifest));
    if signature_file.manifest_sha3_384 != manifest_digest {
        return Err(String::from(
            "manifest digest does not match the detached signature metadata",
        ));
    }
    let verified = falcon::verify(
        AthoSignatureDomain::Package,
        &public_key,
        &manifest,
        &signature,
    )
    .map_err(|error| error.to_string())?;
    if !verified {
        return Err(String::from(
            "Falcon manifest signature verification failed",
        ));
    }

    println!("Falcon manifest signature verified");
    println!("fingerprint_sha3_384={fingerprint}");
    Ok(())
}

fn load_secret_key(path: &Path) -> Result<(FalconPublicKey, FalconSecretKey), String> {
    require_private_permissions(path)?;
    let encoded = Zeroizing::new(read_regular_file(path, Some(MAX_METADATA_BYTES))?);
    let file: SecretKeyFile = serde_json::from_slice(&encoded)
        .map_err(|error| format!("invalid JSON in {}: {error}", path.display()))?;
    if file.schema != SECRET_KEY_SCHEMA
        || file.algorithm != ALGORITHM
        || file.domain != ATHO_PACKAGE_SIG_V1
    {
        return Err(String::from(
            "release secret-key schema, algorithm, or domain mismatch",
        ));
    }
    let public_bytes = decode_exact_hex(
        &file.public_key_hex,
        FALCON_512_PUBLIC_KEY_BYTES,
        "public key",
    )?;
    let secret_bytes = Zeroizing::new(decode_exact_hex(
        &file.secret_key_hex,
        FALCON_512_SECRET_KEY_BYTES,
        "secret key",
    )?);
    let public_key = FalconPublicKey::from_bytes(&public_bytes)
        .map_err(|_| String::from("invalid Falcon public key"))?;
    let secret_key = FalconSecretKey::from_bytes(secret_bytes.as_slice())
        .map_err(|_| String::from("invalid Falcon secret key"))?;
    Ok((public_key, secret_key))
}

fn load_public_key(path: &Path) -> Result<FalconPublicKey, String> {
    let file: PublicKeyFile = read_json(path, false)?;
    if file.schema != PUBLIC_KEY_SCHEMA
        || file.algorithm != ALGORITHM
        || file.domain != ATHO_PACKAGE_SIG_V1
    {
        return Err(String::from(
            "release public-key schema, algorithm, or domain mismatch",
        ));
    }
    let public_bytes = decode_exact_hex(
        &file.public_key_hex,
        FALCON_512_PUBLIC_KEY_BYTES,
        "public key",
    )?;
    let public_key = FalconPublicKey::from_bytes(&public_bytes)
        .map_err(|_| String::from("invalid Falcon public key"))?;
    let fingerprint = public_key_fingerprint(public_key.as_bytes());
    if file.fingerprint_sha3_384 != fingerprint {
        return Err(String::from(
            "release public-key file contains an invalid fingerprint",
        ));
    }
    Ok(public_key)
}

fn validate_signature_metadata(file: &SignatureFile) -> Result<(), String> {
    if file.schema != SIGNATURE_SCHEMA
        || file.algorithm != ALGORITHM
        || file.domain != ATHO_PACKAGE_SIG_V1
    {
        return Err(String::from(
            "release signature schema, algorithm, or domain mismatch",
        ));
    }
    normalize_digest(&file.manifest_sha3_384, "manifest SHA3-384 digest")?;
    normalize_fingerprint(&file.public_key_fingerprint_sha3_384)?;
    Ok(())
}

fn public_key_fingerprint(public_key: &[u8]) -> String {
    hex::encode(sha3_384_chunks([FINGERPRINT_DOMAIN, public_key]))
}

fn normalize_fingerprint(value: &str) -> Result<String, String> {
    normalize_digest(value, "release public-key fingerprint")
}

fn normalize_digest(value: &str, label: &str) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != 96 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly 48 bytes of hexadecimal"));
    }
    Ok(normalized)
}

fn decode_exact_hex(value: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, String> {
    let decoded = hex::decode(value).map_err(|_| format!("{label} is not valid hexadecimal"))?;
    if decoded.len() != expected_len {
        return Err(format!(
            "{label} has {} bytes, expected {expected_len}",
            decoded.len()
        ));
    }
    Ok(decoded)
}

fn read_json<T: DeserializeOwned>(path: &Path, require_private: bool) -> Result<T, String> {
    if require_private {
        require_private_permissions(path)?;
    }
    // Private-key JSON is secret too, including on deserialization failure.
    let bytes = Zeroizing::new(read_regular_file(path, Some(MAX_METADATA_BYTES))?);
    // Serde type errors can quote offending string values, including secrets.
    serde_json::from_slice(&bytes).map_err(|_| format!("invalid JSON in {}", path.display()))
}

fn read_regular_file(path: &Path, max_bytes: Option<u64>) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{} is not a regular non-symlink file",
            path.display()
        ));
    }
    if max_bytes.is_some_and(|limit| metadata.len() > limit) {
        return Err(format!(
            "{} exceeds the metadata size limit",
            path.display()
        ));
    }
    let file =
        fs::File::open(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !opened.is_file() {
        return Err("release input is not a regular file".into());
    }
    read_limited_release_input(file, max_bytes)
}

fn read_limited_release_input(
    reader: impl Read,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(max_bytes.map_or(u64::MAX, |limit| limit.saturating_add(1)))
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if max_bytes.is_some_and(|limit| bytes.len() as u64 > limit) {
        return Err("release input exceeds size limit".into());
    }
    Ok(std::mem::take(&mut *bytes))
}

#[cfg(unix)]
fn require_private_permissions(path: &Path) -> Result<(), String> {
    let mode = fs::metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} must not be accessible by group or other users; run chmod 600 '{}'",
            path.display(),
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_private_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn write_json_new<T: Serialize>(path: &Path, value: &T, private: bool) -> Result<(), String> {
    ensure_output_absent(path)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let mut bytes =
        Zeroizing::new(serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?);
    bytes.push(b'\n');
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(if private { 0o600 } else { 0o644 });
    let mut output = options
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    if let Err(error) = output.write_all(&bytes).and_then(|_| output.sync_all()) {
        drop(output);
        let _ = fs::remove_file(path);
        return Err(format!("cannot write {}: {error}", path.display()));
    }
    #[cfg(unix)]
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if private { 0o600 } else { 0o644 }),
    )
    .map_err(|error| format!("cannot set permissions on {}: {error}", path.display()))?;
    Ok(())
}

fn ensure_output_absent(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing file: {}",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_distinct_paths(left: &Path, right: &Path) -> Result<(), String> {
    let left = absolute_path(left)?;
    let right = absolute_path(right)?;
    if left == right {
        return Err(String::from(
            "secret-key and public-key paths must be different",
        ));
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .map_err(|error| error.to_string())
    }
}

fn required_path(options: &BTreeMap<String, String>, name: &str) -> Result<PathBuf, String> {
    options
        .get(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing required option {name}"))
}

fn parse_options(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let allowed = allowed.iter().copied().collect::<BTreeSet<_>>();
    let mut parsed = BTreeMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let key = args[index].as_str();
        if !allowed.contains(key) {
            return Err(format!("unknown option '{key}'"));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        if parsed.insert(key.to_string(), value.clone()).is_some() {
            return Err(format!("duplicate option '{key}'"));
        }
        index += 2;
    }
    Ok(parsed)
}

fn usage() {
    println!("Dual-profile workflow: python3 scripts/release.py --help");
    println!(
        "Atho Falcon release-manifest signer\n\
         \n\
         Usage:\n\
           atho-release keygen --secret-key FILE --public-key FILE\n\
           atho-release sign --secret-key FILE --manifest FILE --signature FILE\n\
           atho-release verify --public-key FILE --manifest FILE --signature FILE [--expected-fingerprint SHA3_384_HEX]\n\
         \n\
         Signing uses Falcon-512/FN-DSA with domain ATHO_PACKAGE_SIG_V1."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_signer_input_limit_bounds_growing_streams() {
        assert_eq!(
            read_limited_release_input(&b"1234"[..], Some(4)).unwrap(),
            b"1234"
        );
        assert!(read_limited_release_input(&b"12345"[..], Some(4)).is_err());
        assert!(read_limited_release_input(std::io::repeat(0), Some(4)).is_err());
    }

    #[test]
    fn fingerprint_is_domain_separated_and_stable() {
        let keypair = falcon::generate_from_seed(b"atho-release-fingerprint-test").unwrap();
        let fingerprint = public_key_fingerprint(keypair.public_key.as_bytes());
        assert_eq!(fingerprint.len(), 96);
        assert_eq!(
            fingerprint,
            public_key_fingerprint(keypair.public_key.as_bytes())
        );
        assert_ne!(
            fingerprint,
            hex::encode(sha3_384(keypair.public_key.as_bytes()))
        );
    }

    #[test]
    fn package_signature_round_trip_rejects_changed_manifest() {
        let keypair = falcon::generate_from_seed(b"atho-release-signature-test").unwrap();
        let manifest = b"{\"schema\":\"atho.release.checksums.v1\"}\n";
        let signature =
            falcon::sign(AthoSignatureDomain::Package, &keypair.secret_key, manifest).unwrap();
        assert!(falcon::verify(
            AthoSignatureDomain::Package,
            &keypair.public_key,
            manifest,
            &signature,
        )
        .unwrap());
        assert!(!falcon::verify(
            AthoSignatureDomain::Package,
            &keypair.public_key,
            b"changed",
            &signature,
        )
        .unwrap());
    }

    #[test]
    fn option_parser_rejects_duplicates_and_unknowns() {
        assert!(parse_options(
            &[
                "--manifest".into(),
                "a".into(),
                "--manifest".into(),
                "b".into()
            ],
            &["--manifest"]
        )
        .is_err());
        assert!(parse_options(&["--other".into(), "a".into()], &["--manifest"]).is_err());
    }
}

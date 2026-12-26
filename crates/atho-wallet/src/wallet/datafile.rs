// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Encrypted wallet `.datafile` persistence.
use super::{PersistedWalletState, Wallet, WalletProfile};
use crate::hd::{AddressKind, DerivationPath};
use crate::mnemonic::MnemonicPhrase;
use crate::snapshot::WalletSnapshot;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use atho_core::network::Network;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, WALLET_INVALID_HEADER, WALLET_INVALID_PASSWORD, WALLET_IO,
    WALLET_RANDOMNESS_FAILURE, WALLET_SERIALIZATION, WALLET_UNSUPPORTED_ENCRYPTION_MODE,
    WALLET_UNSUPPORTED_VERSION,
};
use fs2::FileExt;
use getrandom::getrandom;
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

// New identity is essential: prelaunch ATHOWLT1 files also used version 1.
const MAGIC: &[u8; 8] = b"ATHOWLV1";
const LEGACY_MAGIC: &[u8; 8] = b"ATHOWLT1";
const VERSION: u16 = 1;
const LEGACY_VERSION: u16 = 1;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const PASSWORD_ITERATIONS: u32 = 600_000;
pub const MAX_WALLET_DATAFILE_BYTES: u64 = 64 * 1024 * 1024;
const AAD_PREFIX: &[u8] = b"atho-wallet-datafile";
const RECOVERY_SUFFIX: &str = ".recovery";
// Inside the authenticated ciphertext. Old readers fail on the invalid leading
// profile discriminant instead of silently dropping the single-profile scope.
const SCOPED_PAYLOAD_MAGIC: &[u8; 8] = b"ATSCOP01";
const DEFAULT_PASSWORD_SCHEME: &str = "atho-wallet-password-v1";

/// Exact V1 payload retained solely for authenticated, one-way migration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LegacyPersistedWalletState {
    wallet_seed: [u8; 32],
    mnemonic: Option<MnemonicPhrase>,
    next_receive_index: u32,
    next_change_index: u32,
    restore_gap_limit: u32,
    snapshot: WalletSnapshot,
    address_book: Vec<crate::address_book::AddressRecord>,
    receive_queue: Vec<DerivationPath>,
    change_queue: Vec<DerivationPath>,
}

impl std::fmt::Debug for LegacyPersistedWalletState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LegacyPersistedWalletState(<redacted>)")
    }
}

impl From<LegacyPersistedWalletState> for PersistedWalletState {
    fn from(state: LegacyPersistedWalletState) -> Self {
        Self {
            restricted_profile: None,
            profile: WalletProfile::StandardFalcon512,
            wallet_seed: state.wallet_seed,
            slh_wallet_seed: None,
            mnemonic: state.mnemonic,
            next_receive_index: state.next_receive_index,
            next_change_index: state.next_change_index,
            restore_gap_limit: state.restore_gap_limit,
            snapshot: state.snapshot,
            address_book: state.address_book,
            receive_queue: state.receive_queue,
            change_queue: state.change_queue,
            alternate: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletEncryptionMode {
    Plaintext = 0,
    PasswordAes256Gcm = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletDatafileMetadata {
    pub format_version: u16,
    pub network: Network,
    pub encryption_mode: WalletEncryptionMode,
    pub kdf: WalletKdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletKdf {
    None,
    Pbkdf2Sha256 { iterations: u32 },
}

#[derive(Debug, Error)]
pub enum WalletDatafileError {
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("serialization error")]
    Encode(#[from] bincode::Error),
    #[error("invalid datafile header")]
    InvalidHeader,
    #[error("unsupported wallet datafile version")]
    UnsupportedVersion,
    #[error("unsupported encryption mode")]
    UnsupportedEncryptionMode,
    #[error("randomness failure")]
    RandomnessFailure,
    #[error("password rejected or data corrupted")]
    InvalidPassword,
    #[error("wallet datafile exceeds the supported size limit")]
    FileTooLarge,
    #[error("plaintext wallet files are disabled for this production network")]
    PlaintextDisabled,
    #[error("wallet destination already exists")]
    DestinationExists,
    #[error("wallet is already open for writing in another process")]
    WalletInUse,
}

impl AthoErrorMeta for WalletDatafileError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::Io(_) => &WALLET_IO,
            Self::Encode(_) => &WALLET_SERIALIZATION,
            Self::InvalidHeader => &WALLET_INVALID_HEADER,
            Self::UnsupportedVersion => &WALLET_UNSUPPORTED_VERSION,
            Self::UnsupportedEncryptionMode => &WALLET_UNSUPPORTED_ENCRYPTION_MODE,
            Self::RandomnessFailure => &WALLET_RANDOMNESS_FAILURE,
            Self::InvalidPassword => &WALLET_INVALID_PASSWORD,
            Self::FileTooLarge | Self::DestinationExists | Self::WalletInUse => &WALLET_IO,
            Self::PlaintextDisabled => &WALLET_UNSUPPORTED_ENCRYPTION_MODE,
        }
    }

    fn source_module(&self) -> &'static str {
        "atho-wallet::datafile"
    }

    fn safe_details(&self) -> Option<String> {
        match self {
            Self::Io(error) => Some(error.to_string()),
            Self::Encode(error) => Some(error.to_string()),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct WalletFileLock {
    file: File,
    path: PathBuf,
}

impl WalletFileLock {
    pub fn acquire(wallet_path: &Path) -> Result<Self, WalletDatafileError> {
        if let Some(parent) = wallet_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let path = wallet_lock_path(wallet_path);
        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options.open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "wallet lock must be a regular file",
            )
            .into());
        }
        #[cfg(unix)]
        {
            if metadata.nlink() != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "wallet lock must not have aliases",
                )
                .into());
            }
            // Operate on the opened inode, never a path that can be swapped
            // for a symlink between opening and permission hardening.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Self { file, path }),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
            {
                Err(WalletDatafileError::WalletInUse)
            }
            Err(error) => Err(WalletDatafileError::Io(error)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WalletFileLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn wallet_lock_path(wallet_path: &Path) -> PathBuf {
    let file_name = wallet_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wallet.datafile");
    wallet_path.with_file_name(format!(".{file_name}.lock"))
}

#[derive(Clone)]
pub struct WalletDataFile {
    legacy_format: bool,
    pub format_version: u16,
    pub network: Network,
    pub encryption_mode: WalletEncryptionMode,
    pub salt: [u8; SALT_BYTES],
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for WalletDataFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Plaintext development wallets use this field for the raw payload.
        f.debug_struct("WalletDataFile")
            .field("format_version", &self.format_version)
            .field("network", &self.network)
            .field("encryption_mode", &self.encryption_mode)
            .field("payload", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl WalletDataFile {
    pub fn save(wallet: &Wallet, password: &str, path: &Path) -> Result<(), WalletDatafileError> {
        save_impl(wallet, password, path, PASSWORD_ITERATIONS)
    }

    #[doc(hidden)]
    pub fn save_with_iterations(
        wallet: &Wallet,
        password: &str,
        path: &Path,
        iterations: u32,
    ) -> Result<(), WalletDatafileError> {
        save_impl(wallet, password, path, iterations)
    }

    pub fn load(path: &Path, password: &str) -> Result<Wallet, WalletDatafileError> {
        load_impl(path, password, PASSWORD_ITERATIONS)
    }

    #[doc(hidden)]
    pub fn load_with_iterations(
        path: &Path,
        password: &str,
        iterations: u32,
    ) -> Result<Wallet, WalletDatafileError> {
        load_impl(path, password, iterations)
    }

    pub fn load_with_progress<F>(
        path: &Path,
        password: &str,
        progress: F,
    ) -> Result<Wallet, WalletDatafileError>
    where
        F: FnMut(usize, usize),
    {
        load_impl_with_progress(path, password, PASSWORD_ITERATIONS, progress)
    }

    pub fn inspect(path: &Path) -> Result<WalletDatafileMetadata, WalletDatafileError> {
        let (bytes, _) = read_bounded_with_recovery(path)?;
        let file = WalletDataFile::from_bytes(&bytes)?;
        Ok(WalletDatafileMetadata {
            format_version: file.format_version,
            network: file.network,
            encryption_mode: file.encryption_mode,
            kdf: match file.encryption_mode {
                WalletEncryptionMode::Plaintext => WalletKdf::None,
                WalletEncryptionMode::PasswordAes256Gcm => WalletKdf::Pbkdf2Sha256 {
                    iterations: PASSWORD_ITERATIONS,
                },
            },
        })
    }

    pub fn restore_encrypted(
        source: &Path,
        destination: &Path,
        password: &str,
    ) -> Result<Wallet, WalletDatafileError> {
        let bytes = read_bounded(source)?;
        let file = WalletDataFile::from_bytes(&bytes)?;
        if file.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
            return Err(WalletDatafileError::PlaintextDisabled);
        }
        let wallet = wallet_from_file(file, password, PASSWORD_ITERATIONS, |_, _| {})?;
        atomic_write_new(destination, &bytes)?;
        Ok(wallet)
    }

    pub fn verify_encrypted(path: &Path, password: &str) -> Result<Wallet, WalletDatafileError> {
        let (bytes, _) = read_bounded_with_recovery(path)?;
        let file = WalletDataFile::from_bytes(&bytes)?;
        if file.encryption_mode != WalletEncryptionMode::PasswordAes256Gcm {
            return Err(WalletDatafileError::PlaintextDisabled);
        }
        wallet_from_file(file, password, PASSWORD_ITERATIONS, |_, _| {})
    }

    fn to_bytes(&self) -> Result<Vec<u8>, WalletDatafileError> {
        let mut out = Vec::new();
        out.extend_from_slice(if self.legacy_format {
            LEGACY_MAGIC
        } else {
            MAGIC
        });
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.push(network_datafile_tag(self.network));
        out.push(self.encryption_mode as u8);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        let len =
            u32::try_from(self.ciphertext.len()).map_err(|_| WalletDatafileError::InvalidHeader)?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, WalletDatafileError> {
        let min_len = MAGIC.len() + 2 + 1 + 1 + SALT_BYTES + NONCE_BYTES + 4;
        if bytes.len() < min_len {
            return Err(WalletDatafileError::InvalidHeader);
        }
        let legacy_format = match &bytes[..MAGIC.len()] {
            magic if magic == MAGIC => false,
            magic if magic == LEGACY_MAGIC => true,
            _ => return Err(WalletDatafileError::InvalidHeader),
        };
        let version = u16::from_le_bytes(bytes[8..10].try_into().expect("slice length"));
        if (!legacy_format && version != VERSION) || (legacy_format && !matches!(version, 1..=3)) {
            return Err(WalletDatafileError::UnsupportedVersion);
        }

        let network =
            network_from_datafile_tag(bytes[10]).ok_or(WalletDatafileError::InvalidHeader)?;

        let encryption_mode = match bytes[11] {
            0 => WalletEncryptionMode::Plaintext,
            1 => WalletEncryptionMode::PasswordAes256Gcm,
            _ => return Err(WalletDatafileError::InvalidHeader),
        };

        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&bytes[12..12 + SALT_BYTES]);

        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(&bytes[12 + SALT_BYTES..12 + SALT_BYTES + NONCE_BYTES]);

        let payload_len_start = 12 + SALT_BYTES + NONCE_BYTES;
        let payload_len = u32::from_le_bytes(
            bytes[payload_len_start..payload_len_start + 4]
                .try_into()
                .expect("slice length"),
        ) as usize;
        let payload_start = payload_len_start + 4;
        let payload_end = payload_start
            .checked_add(payload_len)
            .ok_or(WalletDatafileError::InvalidHeader)?;
        if payload_end != bytes.len() {
            return Err(WalletDatafileError::InvalidHeader);
        }

        Ok(Self {
            legacy_format,
            format_version: version,
            network,
            encryption_mode,
            salt,
            nonce,
            ciphertext: bytes[payload_start..payload_end].to_vec(),
        })
    }
}

/// Returns the adjacent recovery copy maintained for a wallet datafile.
pub fn wallet_recovery_path(wallet_path: &Path) -> PathBuf {
    let file_name = wallet_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wallet.datafile");
    wallet_path.with_file_name(format!("{file_name}{RECOVERY_SUFFIX}"))
}

fn network_datafile_tag(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regnet => 2,
        Network::Prunetest => 3,
    }
}

fn network_from_datafile_tag(tag: u8) -> Option<Network> {
    match tag {
        0 => Some(Network::Mainnet),
        1 => Some(Network::Testnet),
        2 => Some(Network::Regnet),
        3 => Some(Network::Prunetest),
        _ => None,
    }
}

fn save_impl(
    wallet: &Wallet,
    password: &str,
    path: &Path,
    iterations: u32,
) -> Result<(), WalletDatafileError> {
    save_impl_with_policy(wallet, password, path, iterations, false)
}

/// Create/phrase recovery must never replace an existing primary or orphaned
/// recovery copy. Normal saves deliberately retain replace-in-place semantics.
pub fn save_new_wallet(
    wallet: &Wallet,
    password: &str,
    path: &Path,
) -> Result<(), WalletDatafileError> {
    save_new_wallet_with_iterations(wallet, password, path, PASSWORD_ITERATIONS)
}

#[doc(hidden)]
pub fn save_new_wallet_with_iterations(
    wallet: &Wallet,
    password: &str,
    path: &Path,
    iterations: u32,
) -> Result<(), WalletDatafileError> {
    save_impl_with_policy(wallet, password, path, iterations, true)
}

fn save_impl_with_policy(
    wallet: &Wallet,
    password: &str,
    path: &Path,
    iterations: u32,
    create_only: bool,
) -> Result<(), WalletDatafileError> {
    if create_only {
        ensure_new_wallet_destination(path)?;
    }
    if password.is_empty() && !plaintext_wallet_allowed(wallet.network) {
        return Err(WalletDatafileError::PlaintextDisabled);
    }
    let state = wallet.capture_state();
    // An empty passphrase is functionally "no encryption". Persist that case honestly and avoid
    // paying a large PBKDF2 startup cost for wallets the user intentionally left unencrypted.
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_BYTES];
    let (encryption_mode, ciphertext) = if password.is_empty() {
        (WalletEncryptionMode::Plaintext, serialize_state(&state)?)
    } else {
        getrandom(&mut salt).map_err(|_| WalletDatafileError::RandomnessFailure)?;
        getrandom(&mut nonce).map_err(|_| WalletDatafileError::RandomnessFailure)?;
        (
            WalletEncryptionMode::PasswordAes256Gcm,
            encrypt_state(
                password,
                &salt,
                &nonce,
                &state,
                iterations,
                VERSION,
                wallet.network,
                WalletEncryptionMode::PasswordAes256Gcm,
            )?,
        )
    };
    let file = WalletDataFile {
        legacy_format: false,
        format_version: VERSION,
        network: wallet.network,
        encryption_mode,
        salt,
        nonce,
        ciphertext,
    };
    if create_only {
        atomic_write_new(path, &file.to_bytes()?)?;
    } else {
        atomic_write(path, &file.to_bytes()?)?;
    }
    Ok(())
}

fn plaintext_wallet_allowed(network: Network) -> bool {
    network == Network::Regnet || cfg!(debug_assertions)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, WalletDatafileError> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_WALLET_DATAFILE_BYTES {
        return Err(WalletDatafileError::FileTooLarge);
    }
    read_with_limit(file, MAX_WALLET_DATAFILE_BYTES)
}

fn read_with_limit(reader: impl Read, limit: u64) -> Result<Vec<u8>, WalletDatafileError> {
    // Metadata alone is insufficient: the file can grow while being read.
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(WalletDatafileError::FileTooLarge);
    }
    Ok(bytes)
}

fn read_bounded_with_recovery(path: &Path) -> Result<(Vec<u8>, bool), WalletDatafileError> {
    match read_bounded(path) {
        Ok(bytes) => Ok((bytes, false)),
        Err(WalletDatafileError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            read_bounded(&wallet_recovery_path(path)).map(|bytes| (bytes, true))
        }
        Err(error) => Err(error),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), WalletDatafileError> {
    // Commit the recovery copy first and require success. Otherwise a password
    // change can report success while silently leaving an old-password copy
    // beside the primary. If primary publication then fails, report the error:
    // the old primary is retained and the authenticated recovery may be newer.
    atomic_replace(&wallet_recovery_path(path), bytes)?;
    atomic_replace(path, bytes)
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), WalletDatafileError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wallet.datafile");
    let mut random = [0u8; 8];
    getrandom(&mut random).map_err(|_| WalletDatafileError::RandomnessFailure)?;
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", hex::encode(random)));
    let result: Result<(), WalletDatafileError> = (|| {
        {
            let mut file = create_private_file(&tmp_path)?;
            restrict_owner_only_permissions(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        restrict_owner_only_permissions(path)?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn atomic_write_new(path: &Path, bytes: &[u8]) -> Result<(), WalletDatafileError> {
    ensure_new_wallet_destination(path)?;
    atomic_create_new(path, bytes)?;
    // A racing or orphaned backup must not be overwritten by a new wallet.
    let _ = atomic_create_new(&wallet_recovery_path(path), bytes);
    Ok(())
}

fn ensure_new_wallet_destination(path: &Path) -> Result<(), WalletDatafileError> {
    for candidate in [path.to_path_buf(), wallet_recovery_path(path)] {
        match fs::symlink_metadata(candidate) {
            Ok(_) => return Err(WalletDatafileError::DestinationExists),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn atomic_create_new(path: &Path, bytes: &[u8]) -> Result<(), WalletDatafileError> {
    if path.exists() {
        return Err(WalletDatafileError::DestinationExists);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("wallet.datafile");
    let mut random = [0u8; 8];
    getrandom(&mut random).map_err(|_| WalletDatafileError::RandomnessFailure)?;
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", hex::encode(random)));
    let result: Result<(), WalletDatafileError> = (|| {
        {
            let mut file = create_private_file(&tmp_path)?;
            restrict_owner_only_permissions(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::hard_link(&tmp_path, path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                WalletDatafileError::DestinationExists
            } else {
                WalletDatafileError::Io(error)
            }
        })?;
        restrict_owner_only_permissions(path)?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp_path);
    result?;
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, WalletDatafileError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    Ok(options.open(path)?)
}

fn restrict_owner_only_permissions(path: &Path) -> Result<(), WalletDatafileError> {
    #[cfg(unix)]
    {
        let permissions = std::fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

fn load_impl(path: &Path, password: &str, iterations: u32) -> Result<Wallet, WalletDatafileError> {
    load_impl_with_progress(path, password, iterations, |_, _| {})
}

fn load_impl_with_progress<F>(
    path: &Path,
    password: &str,
    iterations: u32,
    progress: F,
) -> Result<Wallet, WalletDatafileError>
where
    F: FnMut(usize, usize),
{
    let (bytes, recovered) = read_bounded_with_recovery(path)?;
    let file = WalletDataFile::from_bytes(&bytes)?;
    let wallet = wallet_from_file(file, password, iterations, progress)?;
    if recovered {
        // Authentication completed before restoring the missing primary.
        // A different writer may have created a primary during authentication.
        // Never replace that file or return a wallet that no longer matches it.
        // Keep the recovery copy in place if publication fails for another I/O
        // reason, preserving the existing best-effort recovery behavior.
        if matches!(
            atomic_create_new(path, &bytes),
            Err(WalletDatafileError::DestinationExists)
        ) {
            return Err(WalletDatafileError::DestinationExists);
        }
    }
    Ok(wallet)
}

fn wallet_from_file<F>(
    file: WalletDataFile,
    password: &str,
    iterations: u32,
    progress: F,
) -> Result<Wallet, WalletDatafileError>
where
    F: FnMut(usize, usize),
{
    let state = match file.encryption_mode {
        WalletEncryptionMode::Plaintext => {
            // Plaintext has no password authenticator. Never silently accept a
            // supplied password and imply that it authenticated this file.
            if !password.is_empty() {
                return Err(WalletDatafileError::InvalidPassword);
            }
            if !plaintext_wallet_allowed(file.network) {
                return Err(WalletDatafileError::PlaintextDisabled);
            }
            deserialize_state(file.format_version, &file.ciphertext, file.legacy_format)?
        }
        WalletEncryptionMode::PasswordAes256Gcm => decrypt_state(
            password,
            &file.salt,
            &file.nonce,
            &file.ciphertext,
            iterations,
            file.format_version,
            file.network,
            file.encryption_mode,
            file.legacy_format,
        )?,
    };
    Ok(Wallet::from_state_with_progress(
        file.network,
        None,
        state,
        progress,
    ))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_state(
    password: &str,
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    state: &PersistedWalletState,
    iterations: u32,
    version: u16,
    network: Network,
    encryption_mode: WalletEncryptionMode,
) -> Result<Vec<u8>, WalletDatafileError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let password = Zeroizing::new(password.as_bytes().to_vec());
    pbkdf2_hmac::<Sha256>(&password, salt, iterations, key.as_mut());
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("key length");
    let payload = Zeroizing::new(serialize_state(state)?);
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: payload.as_slice(),
                aad: &build_aad(version, network, encryption_mode, false),
            },
        )
        .map_err(|_| WalletDatafileError::InvalidPassword)
}

#[allow(clippy::too_many_arguments)]
fn decrypt_state(
    password: &str,
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
    iterations: u32,
    version: u16,
    network: Network,
    encryption_mode: WalletEncryptionMode,
    legacy_format: bool,
) -> Result<PersistedWalletState, WalletDatafileError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let password = Zeroizing::new(password.as_bytes().to_vec());
    pbkdf2_hmac::<Sha256>(&password, salt, iterations, key.as_mut());
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("key length");
    let payload = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &build_aad(version, network, encryption_mode, legacy_format),
                },
            )
            .map_err(|_| WalletDatafileError::InvalidPassword)?,
    );
    deserialize_state(version, payload.as_slice(), legacy_format)
}

fn serialize_state(state: &PersistedWalletState) -> Result<Vec<u8>, WalletDatafileError> {
    let body = Zeroizing::new(bincode::serialize(state)?);
    if let Some(profile) = state.restricted_profile {
        if profile != state.profile || state.alternate.is_some() {
            return Err(WalletDatafileError::InvalidHeader);
        }
        let mut payload = SCOPED_PAYLOAD_MAGIC.to_vec();
        payload.push(match profile {
            WalletProfile::StandardFalcon512 => 0,
            WalletProfile::HashSlhDsaShake128s => 1,
        });
        payload.extend_from_slice(&body);
        Ok(payload)
    } else {
        Ok(body.to_vec())
    }
}

fn deserialize_state(
    version: u16,
    payload: &[u8],
    legacy_format: bool,
) -> Result<PersistedWalletState, WalletDatafileError> {
    let (payload, restricted_profile) =
        if !legacy_format && payload.starts_with(SCOPED_PAYLOAD_MAGIC) {
            let profile = match payload.get(8) {
                Some(0) => WalletProfile::StandardFalcon512,
                Some(1) => WalletProfile::HashSlhDsaShake128s,
                _ => return Err(WalletDatafileError::InvalidHeader),
            };
            (&payload[9..], Some(profile))
        } else {
            (payload, None)
        };
    let mut state: PersistedWalletState = match (legacy_format, version) {
        (true, LEGACY_VERSION) => {
            Ok(bincode::deserialize::<LegacyPersistedWalletState>(payload)?.into())
        }
        (true, 2) => {
            let state: PrelaunchV2State = bincode::deserialize(payload)?;
            // V2 discriminant 1 was the retired profile. Never reinterpret its
            // secret material or receiving reservations as SLH keys.
            if state.profile != WalletProfile::StandardFalcon512 {
                return Err(WalletDatafileError::UnsupportedVersion);
            }
            Ok(PersistedWalletState {
                restricted_profile: None,
                profile: state.profile,
                wallet_seed: state.wallet_seed,
                slh_wallet_seed: None,
                mnemonic: state.mnemonic,
                next_receive_index: state.next_receive_index,
                next_change_index: state.next_change_index,
                restore_gap_limit: state.restore_gap_limit,
                snapshot: state.snapshot,
                address_book: state.address_book,
                receive_queue: state.receive_queue,
                change_queue: state.change_queue,
                alternate: None,
            })
        }
        (false, VERSION) | (true, 3) => Ok(bincode::deserialize(payload)?),
        _ => Err(WalletDatafileError::UnsupportedVersion),
    }?;
    if restricted_profile
        .is_some_and(|profile| profile != state.profile || state.alternate.is_some())
    {
        return Err(WalletDatafileError::InvalidHeader);
    }
    state.restricted_profile = restricted_profile;
    validate_branch(&state)?;
    if let Some(encoded) = &state.alternate {
        let other: PersistedWalletState = bincode::deserialize(encoded)?;
        if other.alternate.is_some()
            || other.profile == state.profile
            || other.wallet_seed != state.wallet_seed
        {
            return Err(WalletDatafileError::InvalidHeader);
        }
        validate_branch(&other)?;
    }
    Ok(state)
}

fn validate_branch(state: &PersistedWalletState) -> Result<(), WalletDatafileError> {
    match state.profile {
        WalletProfile::StandardFalcon512 => {}
        WalletProfile::HashSlhDsaShake128s
            if state
                .slh_wallet_seed
                .as_ref()
                .is_some_and(|seed| seed.len() == 64) => {}
        WalletProfile::HashSlhDsaShake128s => return Err(WalletDatafileError::InvalidHeader),
    }
    // Queued paths are unissued reservations. They must be canonical, ordered,
    // below the allocator counter and disjoint from already-issued addresses.
    let mut seen = std::collections::BTreeSet::new();
    for record in &state.address_book {
        let counter = match record.path.kind {
            AddressKind::Receive => state.next_receive_index,
            AddressKind::Change => state.next_change_index,
        };
        if record.path.account != 0 || record.path.index >= counter || !seen.insert(record.path) {
            return Err(WalletDatafileError::InvalidHeader);
        }
    }
    for (queue, kind, counter) in [
        (
            &state.receive_queue,
            AddressKind::Receive,
            state.next_receive_index,
        ),
        (
            &state.change_queue,
            AddressKind::Change,
            state.next_change_index,
        ),
    ] {
        let mut previous = None;
        for path in queue {
            if path.account != 0
                || path.kind != kind
                || path.index >= counter
                || previous.is_some_and(|index| path.index <= index)
                || !seen.insert(*path)
            {
                return Err(WalletDatafileError::InvalidHeader);
            }
            previous = Some(path.index);
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct PrelaunchV2State {
    profile: WalletProfile,
    wallet_seed: [u8; 32],
    _retired_seed: Option<Vec<u8>>,
    mnemonic: Option<MnemonicPhrase>,
    next_receive_index: u32,
    next_change_index: u32,
    restore_gap_limit: u32,
    snapshot: WalletSnapshot,
    address_book: Vec<crate::address_book::AddressRecord>,
    receive_queue: Vec<DerivationPath>,
    change_queue: Vec<DerivationPath>,
}

fn build_aad(
    version: u16,
    network: Network,
    encryption_mode: WalletEncryptionMode,
    legacy_format: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + DEFAULT_PASSWORD_SCHEME.len() + 2);
    aad.extend_from_slice(AAD_PREFIX);
    if !legacy_format {
        // Authenticate the namespace as well as version/network/mode. Merely
        // swapping a legacy header onto a Launch V1 ciphertext must fail.
        aad.extend_from_slice(MAGIC);
    }
    aad.extend_from_slice(DEFAULT_PASSWORD_SCHEME.as_bytes());
    aad.extend_from_slice(&version.to_le_bytes());
    aad.push(network_datafile_tag(network));
    aad.push(encryption_mode as u8);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::HashWalletSeed;
    use crate::mnemonic::{MnemonicLength, MnemonicPhrase};
    use crate::wallet::WALLET_DATAFILE_NAME;
    use atho_errors::AthoErrorMeta;
    use std::env;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const TEST_ITERATIONS: u32 = 10_000;

    #[test]
    fn persisted_wallet_debug_never_prints_seed_or_plaintext_payload() {
        let wallet = Wallet::from_seed(crate::hd::WalletSeed([73; 32]), Network::Regnet);
        let state = wallet.capture_state();
        let rendered = format!("{state:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("73, 73"));
        let file = WalletDataFile {
            legacy_format: false,
            format_version: VERSION,
            network: Network::Regnet,
            encryption_mode: WalletEncryptionMode::Plaintext,
            salt: [0; SALT_BYTES],
            nonce: [0; NONCE_BYTES],
            ciphertext: vec![73; 64],
        };
        let rendered = format!("{file:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("73, 73"));
    }

    #[test]
    fn persisted_reservations_cannot_reissue_or_alias_an_address() {
        for hash in [false, true] {
            let wallet = if hash {
                Wallet::from_slh_seed(HashWalletSeed([9; 64]), Network::Regnet)
            } else {
                Wallet::from_seed(crate::hd::WalletSeed([9; 32]), Network::Regnet)
            };
            let original = wallet.capture_state();
            assert!(validate_branch(&original).is_ok());
            for mutation in 0..6 {
                let mut state = original.clone();
                match mutation {
                    0 => state.receive_queue[1] = state.receive_queue[0],
                    1 => state.receive_queue[0].kind = AddressKind::Change,
                    2 => state.receive_queue[0].account = 1,
                    3 => state.next_receive_index = 0,
                    4 => state.receive_queue.swap(0, 1),
                    _ => state.address_book.push(crate::address_book::AddressRecord {
                        network: Network::Regnet,
                        path: state.receive_queue[0],
                        label: None,
                    }),
                }
                assert!(
                    validate_branch(&state).is_err(),
                    "mutation {mutation}, hash {hash}"
                );
            }
        }
    }

    #[test]
    fn wallet_read_limit_applies_to_actual_bytes_not_only_metadata() {
        assert_eq!(read_with_limit(&b"1234"[..], 4).unwrap(), b"1234");
        assert!(matches!(
            read_with_limit(&b"12345"[..], 4),
            Err(WalletDatafileError::FileTooLarge)
        ));
        assert!(read_with_limit(&b""[..], 0).unwrap().is_empty());
        assert!(matches!(
            read_with_limit(std::io::repeat(0), 4),
            Err(WalletDatafileError::FileTooLarge)
        ));
    }

    #[test]
    fn creation_and_phrase_recovery_never_replace_existing_or_orphaned_wallets() {
        let path = env::temp_dir().join(format!(
            "atho-create-only-{}-{}.datafile",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let original = Wallet::from_seed(crate::hd::WalletSeed([0x39; 32]), Network::Regnet);
        save_impl_with_policy(&original, "password", &path, TEST_ITERATIONS, true).unwrap();
        let bytes = fs::read(&path).unwrap();
        let recovery = wallet_recovery_path(&path);
        let backup = fs::read(&recovery).unwrap();
        assert_eq!(bytes, backup);
        assert!(matches!(
            save_impl_with_policy(&original, "different", &path, TEST_ITERATIONS, true),
            Err(WalletDatafileError::DestinationExists)
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read(&recovery).unwrap(), backup);
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            save_impl_with_policy(&original, "different", &path, TEST_ITERATIONS, true),
            Err(WalletDatafileError::DestinationExists)
        ));
        assert!(!path.exists());
        assert_eq!(fs::read(&recovery).unwrap(), backup);
        assert!(matches!(
            atomic_write_new(&path, b"new primary"),
            Err(WalletDatafileError::DestinationExists)
        ));
        assert!(!path.exists());
        assert_eq!(fs::read(&recovery).unwrap(), backup);
        fs::remove_file(&recovery).unwrap();
    }

    #[test]
    fn scoped_phrase_recovery_matches_addresses_for_all_networks_and_lengths() {
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Regnet,
            Network::Prunetest,
        ] {
            for length in [
                MnemonicLength::Words12,
                MnemonicLength::Words24,
                MnemonicLength::Words48,
            ] {
                for profile in [
                    WalletProfile::StandardFalcon512,
                    WalletProfile::HashSlhDsaShake128s,
                ] {
                    let phrase =
                        MnemonicPhrase::from_entropy(&vec![0x42; length.entropy_bytes()], length)
                            .unwrap();
                    let mut original = Wallet::from_mnemonic_with_scope_and_progress(
                        phrase.clone(),
                        "exact seed passphrase",
                        network,
                        profile,
                        true,
                        |_, _| {},
                    );
                    let receive = original.checkout_receive_address();
                    let change = original.checkout_change_address();
                    let mut restored = Wallet::from_mnemonic_with_scope_and_progress(
                        phrase.clone(),
                        "exact seed passphrase",
                        network,
                        profile,
                        true,
                        |_, _| {},
                    );
                    assert_eq!(restored.checkout_receive_address(), receive);
                    assert_eq!(restored.checkout_change_address(), change);
                    assert_eq!(restored.mnemonic_phrase(), Some(&phrase));
                    assert!(restored.is_single_profile());
                    let other = if profile == WalletProfile::StandardFalcon512 {
                        WalletProfile::HashSlhDsaShake128s
                    } else {
                        WalletProfile::StandardFalcon512
                    };
                    assert!(!restored.select_profile(other));
                    assert!(restored.branch(other).is_none());
                    // Recovery's safe fallback must find the same addresses in
                    // a dual wallet without changing any HD domain or path.
                    let mut both = Wallet::from_mnemonic_with_profile(
                        phrase,
                        "exact seed passphrase",
                        network,
                        profile,
                    );
                    assert_eq!(both.checkout_receive_address(), receive);
                    assert_eq!(both.checkout_change_address(), change);
                    assert!(both.select_profile(other));
                }
            }
        }
    }

    #[test]
    fn scoped_encrypted_files_preserve_scope_counters_and_reject_tampering() {
        for profile in [
            WalletProfile::StandardFalcon512,
            WalletProfile::HashSlhDsaShake128s,
        ] {
            let phrase =
                MnemonicPhrase::from_entropy(&[0x33; 16], MnemonicLength::Words12).unwrap();
            let mut original = Wallet::from_mnemonic_with_scope_and_progress(
                phrase,
                "",
                Network::Regnet,
                profile,
                true,
                |_, _| {},
            );
            original.checkout_receive_address();
            original.checkout_change_address();
            let path = env::temp_dir().join(format!(
                "atho-scoped-{}-{}.datafile",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            save_impl(&original, "file password", &path, TEST_ITERATIONS).unwrap();
            let file = WalletDataFile::from_bytes(&fs::read(&path).unwrap()).unwrap();
            assert!(
                wallet_from_file(file.clone(), "wrong password", TEST_ITERATIONS, |_, _| {})
                    .is_err()
            );
            let mut loaded =
                wallet_from_file(file.clone(), "file password", TEST_ITERATIONS, |_, _| {})
                    .unwrap();
            assert_eq!(loaded.capture_state(), original.capture_state());
            assert_eq!(
                loaded.checkout_receive_address(),
                original.checkout_receive_address()
            );
            assert_eq!(
                loaded.checkout_change_address(),
                original.checkout_change_address()
            );
            assert!(loaded.is_single_profile());
            let other = if profile == WalletProfile::StandardFalcon512 {
                WalletProfile::HashSlhDsaShake128s
            } else {
                WalletProfile::StandardFalcon512
            };
            assert!(!loaded.select_profile(other));
            let mut corrupted = file;
            corrupted.ciphertext[0] ^= 1;
            assert!(
                wallet_from_file(corrupted, "file password", TEST_ITERATIONS, |_, _| {}).is_err()
            );
            fs::remove_file(&path).unwrap();
            fs::remove_file(wallet_recovery_path(&path)).unwrap();
        }
    }

    #[test]
    fn scoped_payload_rejects_unknown_mismatched_nested_and_truncated_scope() {
        let mut state = wallet().capture_state();
        // Existing dual payloads stay byte-compatible and unrestricted.
        let old = bincode::serialize(&state).unwrap();
        assert_eq!(serialize_state(&state).unwrap(), old);
        assert!(deserialize_state(VERSION, &old, false)
            .unwrap()
            .restricted_profile
            .is_none());
        state.alternate = None;
        state.restricted_profile = Some(state.profile);
        let payload = serialize_state(&state).unwrap();
        assert!(
            bincode::deserialize::<PersistedWalletState>(&payload).is_err(),
            "older readers must fail closed"
        );
        for length in 0..9 {
            assert!(deserialize_state(VERSION, &payload[..length], false).is_err());
        }
        for tag in [1, 2, 255] {
            let mut invalid = payload.clone();
            invalid[8] = tag;
            assert!(deserialize_state(VERSION, &invalid, false).is_err());
        }
        state.alternate = Some(old.into());
        assert!(serialize_state(&state).is_err());
    }

    fn wallet() -> Wallet {
        wallet_for_network(Network::Mainnet)
    }

    fn wallet_for_network(network: Network) -> Wallet {
        let mnemonic = MnemonicPhrase::from_entropy(&[0u8; 32], MnemonicLength::Words24).unwrap();
        let mut wallet = Wallet::from_mnemonic(mnemonic, "", network);
        wallet.checkout_receive_address();
        wallet.checkout_change_address();
        wallet
    }

    #[test]
    fn datafile_name_is_stable() {
        assert_eq!(WALLET_DATAFILE_NAME, ".datafile");
    }

    #[test]
    fn wallet_file_lock_rejects_a_second_writer_and_releases_on_drop() {
        let path = env::temp_dir().join(format!(
            "atho-wallet-lock-{}.datafile",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let first = WalletFileLock::acquire(&path).expect("first writer lock");
        assert!(matches!(
            WalletFileLock::acquire(&path),
            Err(WalletDatafileError::WalletInUse)
        ));
        let lock_path = first.path().to_path_buf();
        drop(first);
        WalletFileLock::acquire(&path).expect("lock released");
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn save_and_load_wallet_datafile_round_trips_state() {
        let dir = env::temp_dir();
        let path = dir.join("atho-wallet-roundtrip.datafile");
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let loaded = load_impl(&path, "password", TEST_ITERATIONS).unwrap();
        assert_eq!(loaded.network, Network::Mainnet);
        assert_eq!(loaded.snapshot.receive_count, wallet.snapshot.receive_count);
        assert_eq!(loaded.snapshot.change_count, wallet.snapshot.change_count);
        assert_eq!(loaded.address_book.len(), wallet.address_book.len());
        assert_eq!(loaded.mnemonic_sentence(), wallet.mnemonic_sentence());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(wallet_recovery_path(&path));
    }

    #[test]
    fn slh_launch_v1_datafile_round_trips_profile_seed_and_address() {
        let path = env::temp_dir().join("atho-slh-wallet-roundtrip.datafile");
        let mut wallet = Wallet::from_slh_seed(HashWalletSeed([0x73; 64]), Network::Regnet);
        let expected = wallet.checkout_receive_address();
        save_impl(&wallet, "slh-password", &path, TEST_ITERATIONS).unwrap();
        let encoded = fs::read(&path).unwrap();
        assert_eq!(&encoded[..8], MAGIC);
        assert_eq!(&encoded[8..10], &1u16.to_le_bytes());

        let loaded = load_impl(&path, "slh-password", TEST_ITERATIONS).unwrap();
        assert_eq!(loaded.profile, WalletProfile::HashSlhDsaShake128s);
        assert_eq!(loaded.address_for_path(expected.path), expected);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(wallet_recovery_path(&path));
    }

    #[test]
    fn legacy_v1_payload_migrates_to_standard_profile() {
        let state = wallet().capture_state();
        let legacy = LegacyPersistedWalletState {
            wallet_seed: state.wallet_seed,
            mnemonic: state.mnemonic,
            next_receive_index: state.next_receive_index,
            next_change_index: state.next_change_index,
            restore_gap_limit: state.restore_gap_limit,
            snapshot: state.snapshot,
            address_book: state.address_book,
            receive_queue: state.receive_queue,
            change_queue: state.change_queue,
        };
        let payload = bincode::serialize(&legacy).unwrap();
        let migrated = deserialize_state(LEGACY_VERSION, &payload, true).unwrap();
        assert_eq!(migrated.profile, WalletProfile::StandardFalcon512);
        assert_eq!(migrated.wallet_seed, legacy.wallet_seed);
        assert!(migrated.slh_wallet_seed.is_none());
    }

    #[test]
    fn legacy_dual_wallet_migrates_both_branches_and_cannot_be_header_relabelled() {
        let mut original = Wallet::from_seed(crate::hd::WalletSeed([0x71; 32]), Network::Regnet);
        original.select_profile(WalletProfile::HashSlhDsaShake128s);
        original.checkout_receive_address();
        let state = original.capture_state();
        let mode = WalletEncryptionMode::PasswordAes256Gcm;
        let salt = [0x32; SALT_BYTES];
        let nonce = [0x42; NONCE_BYTES];
        let mut key = Zeroizing::new([0; 32]);
        pbkdf2_hmac::<Sha256>(b"test-password", &salt, TEST_ITERATIONS, key.as_mut());
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).unwrap();
        let payload = Zeroizing::new(bincode::serialize(&state).unwrap());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &payload,
                    aad: &build_aad(3, Network::Regnet, mode, true),
                },
            )
            .unwrap();
        let legacy = WalletDataFile {
            legacy_format: true,
            format_version: 3,
            network: Network::Regnet,
            encryption_mode: mode,
            salt,
            nonce,
            ciphertext,
        };
        let bytes = legacy.to_bytes().unwrap();
        let loaded = wallet_from_file(
            WalletDataFile::from_bytes(&bytes).unwrap(),
            "test-password",
            TEST_ITERATIONS,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(loaded.capture_state(), state);
        assert!(loaded.branch(WalletProfile::StandardFalcon512).is_some());
        assert!(loaded.branch(WalletProfile::HashSlhDsaShake128s).is_some());
        let mut relabelled = bytes;
        relabelled[..8].copy_from_slice(MAGIC);
        relabelled[8..10].copy_from_slice(&VERSION.to_le_bytes());
        assert!(matches!(
            wallet_from_file(
                WalletDataFile::from_bytes(&relabelled).unwrap(),
                "test-password",
                TEST_ITERATIONS,
                |_, _| {}
            ),
            Err(WalletDatafileError::InvalidPassword)
        ));
        assert_ne!(
            build_aad(1, Network::Regnet, mode, false),
            build_aad(1, Network::Regnet, mode, true)
        );
    }

    #[test]
    fn prelaunch_v2_falcon_migrates_but_retired_profile_never_becomes_hash() {
        let state =
            Wallet::from_seed(crate::hd::WalletSeed([0x5a; 32]), Network::Regnet).capture_state();
        let mut old = PrelaunchV2State {
            profile: state.profile,
            wallet_seed: state.wallet_seed,
            _retired_seed: None,
            mnemonic: None,
            next_receive_index: state.next_receive_index,
            next_change_index: state.next_change_index,
            restore_gap_limit: state.restore_gap_limit,
            snapshot: state.snapshot,
            address_book: state.address_book,
            receive_queue: state.receive_queue,
            change_queue: state.change_queue,
        };
        let migrated = deserialize_state(2, &bincode::serialize(&old).unwrap(), true).unwrap();
        assert_eq!(migrated.wallet_seed, old.wallet_seed);
        assert!(migrated.alternate.is_none());
        old.profile = WalletProfile::HashSlhDsaShake128s;
        old._retired_seed = Some(vec![0x55; 64]);
        assert!(matches!(
            deserialize_state(2, &bincode::serialize(&old).unwrap(), true),
            Err(WalletDatafileError::UnsupportedVersion)
        ));
    }

    #[test]
    fn nested_or_inconsistent_launch_v1_branches_are_rejected_without_recursion() {
        let mut wallet = Wallet::from_seed(crate::hd::WalletSeed([0x5a; 32]), Network::Regnet);
        wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
        let mut state = wallet.capture_state();
        let mut other: PersistedWalletState =
            bincode::deserialize(state.alternate.as_ref().unwrap()).unwrap();
        other.alternate = Some(vec![].into());
        state.alternate = Some(bincode::serialize(&other).unwrap().into());
        assert!(matches!(
            deserialize_state(VERSION, &bincode::serialize(&state).unwrap(), false),
            Err(WalletDatafileError::InvalidHeader)
        ));
        other.alternate = None;
        other.wallet_seed[0] ^= 1;
        state.alternate = Some(bincode::serialize(&other).unwrap().into());
        assert!(matches!(
            deserialize_state(VERSION, &bincode::serialize(&state).unwrap(), false),
            Err(WalletDatafileError::InvalidHeader)
        ));
    }

    #[test]
    fn missing_primary_wallet_is_restored_from_authenticated_recovery_copy() {
        let path = env::temp_dir().join(format!(
            "atho-wallet-recovery-{}.datafile",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let recovery_path = wallet_recovery_path(&path);
        assert_eq!(fs::read(&path).unwrap(), fs::read(&recovery_path).unwrap());

        fs::remove_file(&path).unwrap();
        let metadata = WalletDataFile::inspect(&path).expect("inspect recovery copy");
        assert_eq!(metadata.network, Network::Mainnet);
        let restored = load_impl(&path, "password", TEST_ITERATIONS).expect("restore wallet");

        assert_eq!(restored.wallet_fingerprint(), wallet.wallet_fingerprint());
        assert!(path.exists(), "authenticated load must restore the primary");
        assert_eq!(fs::read(&path).unwrap(), fs::read(&recovery_path).unwrap());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(recovery_path);
    }

    #[test]
    fn unauthenticated_recovery_copy_does_not_restore_primary() {
        let path = env::temp_dir().join(format!(
            "atho-wallet-recovery-auth-{}.datafile",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        save_impl(&wallet(), "correct-password", &path, TEST_ITERATIONS).unwrap();
        let recovery_path = wallet_recovery_path(&path);
        fs::remove_file(&path).unwrap();

        assert!(load_impl(&path, "wrong-password", TEST_ITERATIONS).is_err());
        assert!(!path.exists());
        assert!(recovery_path.exists());

        let _ = fs::remove_file(recovery_path);
    }

    #[test]
    fn plaintext_cannot_authenticate_a_supplied_password() {
        let wallet = Wallet::from_seed(crate::hd::WalletSeed([0x67; 32]), Network::Regnet);
        let file = WalletDataFile {
            legacy_format: false,
            format_version: VERSION,
            network: Network::Regnet,
            encryption_mode: WalletEncryptionMode::Plaintext,
            salt: [0; SALT_BYTES],
            nonce: [0; NONCE_BYTES],
            ciphertext: serialize_state(&wallet.capture_state()).unwrap(),
        };
        assert!(matches!(
            wallet_from_file(file, "must-not-be-ignored", TEST_ITERATIONS, |_, _| {}),
            Err(WalletDatafileError::InvalidPassword)
        ));
    }

    #[test]
    fn production_password_entry_points_authenticate_at_the_real_kdf_cost() {
        let path = env::temp_dir().join(format!(
            "atho-production-encryption-{}-{}.datafile",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let wallet = Wallet::from_seed(crate::hd::WalletSeed([0x69; 32]), Network::Mainnet);
        WalletDataFile::save(&wallet, "test-only-strong-password", &path).unwrap();
        let metadata = WalletDataFile::inspect(&path).unwrap();
        assert_eq!(
            metadata.encryption_mode,
            WalletEncryptionMode::PasswordAes256Gcm
        );
        assert_eq!(
            metadata.kdf,
            WalletKdf::Pbkdf2Sha256 {
                iterations: 600_000
            }
        );
        let restored = WalletDataFile::load(&path, "test-only-strong-password").unwrap();
        assert_eq!(
            restored.capture_state().wallet_seed,
            wallet.capture_state().wallet_seed
        );
        assert!(matches!(
            WalletDataFile::load(&path, "wrong-password"),
            Err(WalletDatafileError::InvalidPassword)
        ));
        assert_eq!(
            fs::read(&path).unwrap(),
            fs::read(wallet_recovery_path(&path)).unwrap()
        );
        fs::remove_file(wallet_recovery_path(&path)).unwrap();
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn password_rotation_updates_recovery_or_leaves_primary_unchanged() {
        let path = env::temp_dir().join(format!(
            "atho-password-rotation-{}-{}.datafile",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let wallet = wallet();
        save_impl(&wallet, "old-password", &path, TEST_ITERATIONS).unwrap();
        let recovery = wallet_recovery_path(&path);
        save_impl(&wallet, "new-password", &path, TEST_ITERATIONS).unwrap();
        assert_eq!(fs::read(&path).unwrap(), fs::read(&recovery).unwrap());
        for file in [&path, &recovery] {
            assert!(load_impl(file, "old-password", TEST_ITERATIONS).is_err());
            assert!(load_impl(file, "new-password", TEST_ITERATIONS).is_ok());
        }
        let original = fs::read(&path).unwrap();
        fs::remove_file(&recovery).unwrap();
        // A deterministic recovery-publication failure, without relying on
        // Unix permission semantics (tests may run as a privileged user).
        fs::create_dir(&recovery).unwrap();
        assert!(save_impl(&wallet, "third-password", &path, TEST_ITERATIONS).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_dir(&recovery).unwrap();
        fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn wallet_lock_rejects_symlinks_and_hardlink_aliases_without_chmod() {
        let dir = env::temp_dir().join(format!(
            "atho-lock-alias-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let victim = dir.join("unrelated-file");
        fs::write(&victim, b"must not be modified").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let wallet = dir.join("wallet.datafile");
        let lock = wallet_lock_path(&wallet);
        std::os::unix::fs::symlink(&victim, &lock).unwrap();
        assert!(WalletFileLock::acquire(&wallet).is_err());
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::remove_file(&lock).unwrap();
        fs::hard_link(&victim, &lock).unwrap();
        assert!(WalletFileLock::acquire(&wallet).is_err());
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read(&victim).unwrap(), b"must not be modified");
        fs::remove_file(&lock).unwrap();
        fs::remove_file(&victim).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn authenticated_recovery_never_overwrites_a_racing_primary() {
        let path = env::temp_dir().join(format!(
            "atho-recovery-race-{}-{}.datafile",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let recovery = wallet_recovery_path(&path);
        let backup = fs::read(&recovery).unwrap();
        fs::remove_file(&path).unwrap();
        let mut raced = false;
        let result = load_impl_with_progress(&path, "password", TEST_ITERATIONS, |_, _| {
            if !raced {
                atomic_create_new(&path, b"another writer's primary").unwrap();
                raced = true;
            }
        });
        assert!(raced, "must exercise the authentication/publication race");
        assert!(matches!(
            result,
            Err(WalletDatafileError::DestinationExists)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"another writer's primary");
        assert_eq!(fs::read(&recovery).unwrap(), backup);
        fs::remove_file(&path).unwrap();
        fs::remove_file(&recovery).unwrap();
    }

    #[test]
    fn encrypted_payload_authenticates_password_salt_nonce_header_and_every_ciphertext_byte() {
        let wallet = Wallet::from_seed(crate::hd::WalletSeed([0x68; 32]), Network::Regnet);
        let mut state = wallet.capture_state();
        // Exercise every ciphertext byte with a minimal valid state rather
        // than quadratically rehashing thousands of reserved address paths.
        // Reservation/counter integrity has its own adversarial tests above.
        state.receive_queue.clear();
        state.change_queue.clear();
        let salt = [0x31; SALT_BYTES];
        let nonce = [0x32; NONCE_BYTES];
        let mode = WalletEncryptionMode::PasswordAes256Gcm;
        // A small KDF count keeps this exhaustive byte-mutation regression fast;
        // public save/load entry points still use PASSWORD_ITERATIONS (600,000).
        let ciphertext = encrypt_state(
            "password",
            &salt,
            &nonce,
            &state,
            1,
            VERSION,
            Network::Regnet,
            mode,
        )
        .unwrap();
        let check = |password,
                     salt: &[u8; SALT_BYTES],
                     nonce: &[u8; NONCE_BYTES],
                     bytes: &[u8],
                     network| {
            decrypt_state(
                password, salt, nonce, bytes, 1, VERSION, network, mode, false,
            )
        };
        assert!(check("password", &salt, &nonce, &ciphertext, Network::Regnet).is_ok());
        assert!(matches!(
            check("wrong", &salt, &nonce, &ciphertext, Network::Regnet),
            Err(WalletDatafileError::InvalidPassword)
        ));
        let mut changed_salt = salt;
        changed_salt[0] ^= 1;
        assert!(check(
            "password",
            &changed_salt,
            &nonce,
            &ciphertext,
            Network::Regnet
        )
        .is_err());
        let mut changed_nonce = nonce;
        changed_nonce[0] ^= 1;
        assert!(check(
            "password",
            &salt,
            &changed_nonce,
            &ciphertext,
            Network::Regnet
        )
        .is_err());
        assert!(check("password", &salt, &nonce, &ciphertext, Network::Mainnet).is_err());
        for index in 0..ciphertext.len() {
            let mut changed = ciphertext.clone();
            changed[index] ^= 1;
            assert!(
                matches!(
                    check("password", &salt, &nonce, &changed, Network::Regnet),
                    Err(WalletDatafileError::InvalidPassword)
                ),
                "byte {index}"
            );
        }
        for length in [0, 1, 15, ciphertext.len() - 1] {
            assert!(check(
                "password",
                &salt,
                &nonce,
                &ciphertext[..length],
                Network::Regnet
            )
            .is_err());
        }
        let mut extended = ciphertext;
        extended.push(0);
        assert!(check("password", &salt, &nonce, &extended, Network::Regnet).is_err());
    }

    #[test]
    fn wrong_password_is_rejected() {
        let dir = env::temp_dir();
        let path = dir.join("atho-wallet-wrong-password.datafile");
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let err = load_impl(&path, "wrong", TEST_ITERATIONS).unwrap_err();
        assert!(matches!(err, WalletDatafileError::InvalidPassword));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn encrypted_v1_header_network_is_authenticated() {
        let path = env::temp_dir().join("atho-wallet-authenticated-network.datafile");
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[10] = network_datafile_tag(Network::Testnet);
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            load_impl(&path, "password", TEST_ITERATIONS),
            Err(WalletDatafileError::InvalidPassword)
        ));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn prelaunch_wallet_magic_is_rejected() {
        let path = env::temp_dir().join("atho-wallet-prelaunch.datafile");
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[..MAGIC.len()].copy_from_slice(b"ATHODF01");
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            load_impl(&path, "password", TEST_ITERATIONS),
            Err(WalletDatafileError::InvalidHeader)
        ));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn encrypted_backup_restore_authenticates_and_does_not_overwrite() {
        let dir = env::temp_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let source = dir.join(format!("atho-wallet-restore-source-{nonce}.datafile"));
        let destination = dir.join(format!("atho-wallet-restore-destination-{nonce}.datafile"));
        let wallet = wallet();
        save_impl(&wallet, "password", &source, TEST_ITERATIONS).unwrap();

        let bytes = read_bounded(&source).unwrap();
        let file = WalletDataFile::from_bytes(&bytes).unwrap();
        let restored = wallet_from_file(file, "password", TEST_ITERATIONS, |_, _| {}).unwrap();
        atomic_write_new(&destination, &bytes).unwrap();
        assert_eq!(restored.wallet_fingerprint(), wallet.wallet_fingerprint());
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        assert!(matches!(
            atomic_write_new(&destination, b"replacement"),
            Err(WalletDatafileError::DestinationExists)
        ));

        let _ = fs::remove_file(&source);
        let _ = fs::remove_file(&destination);
        let _ = fs::remove_file(wallet_recovery_path(&source));
        let _ = fs::remove_file(wallet_recovery_path(&destination));
    }

    #[test]
    fn datafile_rejects_trailing_bytes() {
        let path = env::temp_dir().join("atho-wallet-trailing-bytes.datafile");
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(0);
        assert!(matches!(
            WalletDataFile::from_bytes(&bytes),
            Err(WalletDatafileError::InvalidHeader)
        ));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn empty_password_wallet_uses_plaintext_mode() {
        let dir = env::temp_dir();
        let path = dir.join("atho-wallet-plaintext.datafile");
        let wallet = wallet_for_network(Network::Regnet);
        save_impl(&wallet, "", &path, TEST_ITERATIONS).unwrap();

        let metadata = WalletDataFile::inspect(&path).unwrap();
        assert_eq!(metadata.network, Network::Regnet);
        assert_eq!(metadata.encryption_mode, WalletEncryptionMode::Plaintext);

        let loaded = load_impl(&path, "", TEST_ITERATIONS).unwrap();
        assert_eq!(loaded.mnemonic_sentence(), wallet.mnemonic_sentence());
        assert_eq!(loaded.snapshot, wallet.snapshot);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn prunetest_wallet_datafile_round_trips_network_tag() {
        let dir = env::temp_dir();
        let path = dir.join("atho-wallet-prunetest.datafile");
        let mnemonic = MnemonicPhrase::from_entropy(&[9u8; 32], MnemonicLength::Words24).unwrap();
        let wallet = Wallet::from_mnemonic(mnemonic, "", Network::Prunetest);
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();

        let metadata = WalletDataFile::inspect(&path).unwrap();
        assert_eq!(metadata.network, Network::Prunetest);

        let loaded = load_impl(&path, "password", TEST_ITERATIONS).unwrap();
        assert_eq!(loaded.network, Network::Prunetest);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn plaintext_wallet_load_reports_timing() {
        let dir = env::temp_dir();
        let path = dir.join("atho-wallet-plaintext-timing.datafile");
        let wallet = wallet_for_network(Network::Regnet);

        let save_started = Instant::now();
        save_impl(&wallet, "", &path, TEST_ITERATIONS).unwrap();
        let save_elapsed = save_started.elapsed();

        let load_started = Instant::now();
        let loaded = load_impl(&path, "", TEST_ITERATIONS).unwrap();
        let load_elapsed = load_started.elapsed();

        eprintln!(
            "wallet_datafile_timings plaintext_save_ms={} plaintext_load_ms={}",
            save_elapsed.as_millis(),
            load_elapsed.as_millis()
        );

        assert_eq!(loaded.snapshot, wallet.snapshot);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn wallet_errors_stay_sanitized_and_coded() {
        let error = WalletDatafileError::InvalidPassword.to_atho_error();
        assert_eq!(error.code().as_str(), "ATHO-WALLET-011");
        assert!(!error.to_string().contains("hunter2"));
    }

    #[cfg(unix)]
    #[test]
    fn wallet_datafile_permissions_are_owner_only() {
        let path = env::temp_dir().join(format!(
            "atho-wallet-perms-{}-{}.datafile",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let wallet = wallet();
        save_impl(&wallet, "password", &path, TEST_ITERATIONS).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_file(&path);
    }
}

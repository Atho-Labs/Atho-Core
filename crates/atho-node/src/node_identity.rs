// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Local P2P node identity persistence and peer identity continuity.
//!
//! These identities are not wallet keys and not consensus keys. They only let a
//! peer prove continuity for an encrypted P2P connection.

use atho_core::network::Network;
use atho_crypto::falcon::{self, FalconKeypair, FalconPublicKey, FalconSecretKey};
use atho_crypto::secret::SecretBytes;
use atho_p2p::external_address::{sign_endpoint_announcement, EndpointAnnouncement};
use atho_p2p::node_identity::{node_identity_id_hex, sign_peer_auth, TransportAuthRole};
use atho_p2p::protocol::PeerAuthMessage;
use atho_storage::path::database_dir;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const NODE_IDENTITY_FILE_VERSION: u32 = 1;
const PEER_IDENTITY_BOOK_VERSION: u32 = 1;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NodeIdentityFile {
    version: u32,
    network: Network,
    created_at_unix: u64,
    public_key_hex: String,
    secret_key_hex: String,
}

impl fmt::Debug for NodeIdentityFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeIdentityFile(<redacted>)")
    }
}

impl Drop for NodeIdentityFile {
    fn drop(&mut self) {
        // Transfer the String's allocation without copying; SecretBytes wipes
        // it on drop, including deserialization/validation error paths.
        let _secret = SecretBytes(std::mem::take(&mut self.secret_key_hex).into_bytes());
    }
}

pub(crate) struct NodeIdentity {
    network: Network,
    created_at_unix: u64,
    path: Option<PathBuf>,
    public_key: FalconPublicKey,
    secret_key: FalconSecretKey,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("network", &self.network)
            .field("created_at_unix", &self.created_at_unix)
            .field("path", &self.path)
            .field("id", &self.id_hex())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalNodeIdentityInfo {
    pub(crate) id_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) path: String,
    pub(crate) created_at_unix: u64,
    pub(crate) secret_exportable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PeerIdentityRecord {
    pub(crate) remote_addr: String,
    pub(crate) node_id_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) first_seen_unix: u64,
    pub(crate) last_seen_unix: u64,
    pub(crate) identity_change_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PeerIdentityBook {
    version: u32,
    network: Network,
    records: BTreeMap<String, PeerIdentityRecord>,
}

impl NodeIdentity {
    pub(crate) fn load_or_create(network: Network) -> Result<Self, String> {
        let path = node_identity_path(network);
        if path.exists() {
            return Self::load(network, path);
        }
        let keypair = falcon::generate().map_err(|err| err.to_string())?;
        Self::from_keypair(network, Some(path), keypair, now_unix()).and_then(|identity| {
            identity.save()?;
            Ok(identity)
        })
    }

    pub(crate) fn generate_ephemeral(network: Network) -> Result<Self, String> {
        let keypair = falcon::generate().map_err(|err| err.to_string())?;
        Self::from_keypair(network, None, keypair, now_unix())
    }

    pub(crate) fn info(&self) -> LocalNodeIdentityInfo {
        LocalNodeIdentityInfo {
            id_hex: self.id_hex(),
            public_key_hex: hex::encode(self.public_key.as_bytes()),
            path: self
                .path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("(ephemeral in-memory identity)")),
            created_at_unix: self.created_at_unix,
            secret_exportable: false,
        }
    }

    pub(crate) fn sign_peer_auth(
        &self,
        role: TransportAuthRole,
        transcript_hash: [u8; 32],
    ) -> Result<PeerAuthMessage, String> {
        sign_peer_auth(
            self.network,
            role,
            transcript_hash,
            &self.public_key,
            &self.secret_key,
            atho_p2p::node_identity::default_transport_features(),
        )
        .map_err(|err| err.to_string())
    }

    pub(crate) fn id_hex(&self) -> String {
        node_identity_id_hex(self.network, self.public_key.as_bytes())
    }

    pub(crate) fn sign_endpoint_announcement(
        &self,
        endpoint: String,
        sequence_number: u64,
        created_at: u64,
        expires_at: u64,
    ) -> Result<EndpointAnnouncement, String> {
        sign_endpoint_announcement(
            self.network,
            endpoint,
            sequence_number,
            created_at,
            expires_at,
            &self.public_key,
            &self.secret_key,
        )
    }

    fn from_keypair(
        network: Network,
        path: Option<PathBuf>,
        keypair: FalconKeypair,
        created_at_unix: u64,
    ) -> Result<Self, String> {
        let identity = Self {
            network,
            created_at_unix,
            path,
            public_key: keypair.public_key,
            secret_key: keypair.secret_key,
        };
        identity.self_check()?;
        Ok(identity)
    }

    fn load(network: Network, path: PathBuf) -> Result<Self, String> {
        let mut raw = SecretBytes(Vec::new());
        File::open(&path)
            .and_then(|file| file.take(65_537).read_to_end(&mut raw.0))
            .map_err(|err| format!("failed to read node identity {}: {err}", path.display()))?;
        if raw.0.len() > 65_536 {
            return Err("node identity file exceeds supported size".into());
        }
        let file: NodeIdentityFile = serde_json::from_slice(&raw.0)
            .map_err(|_| format!("failed to parse node identity {}", path.display()))?;
        if file.version != NODE_IDENTITY_FILE_VERSION || file.network != network {
            return Err(format!(
                "node identity {} is for {:?} version {}, expected {:?} version {}",
                path.display(),
                file.network,
                file.version,
                network,
                NODE_IDENTITY_FILE_VERSION
            ));
        }
        let public_key_bytes = hex::decode(&file.public_key_hex)
            .map_err(|err| format!("invalid node identity public key hex: {err}"))?;
        let secret_key_bytes = SecretBytes(
            hex::decode(&file.secret_key_hex)
                .map_err(|_| "invalid node identity secret key hex")?,
        );
        let identity = Self {
            network,
            created_at_unix: file.created_at_unix,
            path: Some(path),
            public_key: FalconPublicKey::from_bytes(&public_key_bytes)
                .map_err(|err| err.to_string())?,
            secret_key: FalconSecretKey::from_bytes(&secret_key_bytes.0)
                .map_err(|err| err.to_string())?,
        };
        identity.self_check()?;
        Ok(identity)
    }

    fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let Some(parent) = path.parent() else {
            return Err(format!(
                "node identity path has no parent: {}",
                path.display()
            ));
        };
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create node identity dir {}: {err}",
                parent.display()
            )
        })?;
        let file = NodeIdentityFile {
            version: NODE_IDENTITY_FILE_VERSION,
            network: self.network,
            created_at_unix: self.created_at_unix,
            public_key_hex: hex::encode(self.public_key.as_bytes()),
            secret_key_hex: hex::encode(self.secret_key.as_bytes()),
        };
        let mut bytes = SecretBytes(
            serde_json::to_vec_pretty(&file).map_err(|_| "failed to serialize node identity")?,
        );
        bytes.0.push(b'\n');
        crate::runtime::atomic_write_owner_only(path, &bytes.0)
            .map_err(|err| format!("failed to install node identity {}: {err}", path.display()))
    }

    fn self_check(&self) -> Result<(), String> {
        let auth = self.sign_peer_auth(TransportAuthRole::Initiator, [0x5a; 32])?;
        atho_p2p::node_identity::verify_peer_auth(
            self.network,
            TransportAuthRole::Initiator,
            [0x5a; 32],
            &auth,
        )
        .map_err(|err| err.to_string())
    }
}

pub(crate) fn node_identity_path(network: Network) -> PathBuf {
    database_dir(network).join("node-identity.json")
}

pub(crate) fn peer_identity_book_path(network: Network) -> PathBuf {
    database_dir(network).join("peer-identities.json")
}

pub(crate) fn load_peer_identity_records(network: Network) -> BTreeMap<String, PeerIdentityRecord> {
    let path = peer_identity_book_path(network);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    match serde_json::from_str::<PeerIdentityBook>(&raw) {
        Ok(book) if book.version == PEER_IDENTITY_BOOK_VERSION && book.network == network => {
            book.records
        }
        _ => BTreeMap::new(),
    }
}

pub(crate) fn save_peer_identity_records(
    network: Network,
    records: &BTreeMap<String, PeerIdentityRecord>,
) -> Result<(), String> {
    let path = peer_identity_book_path(network);
    let Some(parent) = path.parent() else {
        return Err(format!(
            "peer identity path has no parent: {}",
            path.display()
        ));
    };
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create peer identity dir {}: {err}",
            parent.display()
        )
    })?;
    let book = PeerIdentityBook {
        version: PEER_IDENTITY_BOOK_VERSION,
        network,
        records: records.clone(),
    };
    let mut bytes = serde_json::to_vec_pretty(&book).map_err(|err| err.to_string())?;
    bytes.push(b'\n');
    crate::runtime::atomic_write_owner_only(&path, &bytes).map_err(|err| {
        format!(
            "failed to install peer identity book {}: {err}",
            path.display()
        )
    })
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_file_debug_is_redacted() {
        let file = NodeIdentityFile {
            version: 1,
            network: Network::Regnet,
            created_at_unix: 1,
            public_key_hex: "public".into(),
            secret_key_hex: "private-node-key-sentinel".into(),
        };
        let rendered = format!("{file:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("private-node-key-sentinel"));
    }

    #[cfg(unix)]
    #[test]
    fn identity_persistence_round_trips_without_following_old_temporary_links() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "atho-identity-alias-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("node-identity.json");
        let victim = dir.join("unrelated");
        fs::write(&victim, b"must stay unchanged").unwrap();
        let alias = path.with_extension("json.tmp");
        symlink(&victim, &alias).unwrap();
        let identity = NodeIdentity::from_keypair(
            Network::Regnet,
            Some(path.clone()),
            falcon::generate_from_seed(b"identity-private-publication-regression").unwrap(),
            1,
        )
        .unwrap();
        identity.save().unwrap();
        let restored = NodeIdentity::load(Network::Regnet, path.clone()).unwrap();
        assert_eq!(identity.id_hex(), restored.id_hex());
        assert_eq!(fs::read(&victim).unwrap(), b"must stay unchanged");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(NodeIdentity::load(Network::Testnet, path.clone()).is_err());
        fs::write(&path, vec![0; 65_537]).unwrap();
        assert!(NodeIdentity::load(Network::Regnet, path.clone())
            .unwrap_err()
            .contains("supported size"));
        fs::remove_file(path).unwrap();
        fs::remove_file(alias).unwrap();
        fs::remove_file(victim).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}

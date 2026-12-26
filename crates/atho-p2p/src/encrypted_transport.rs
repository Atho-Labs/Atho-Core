// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! PQC-hybrid encrypted transport for Atho P2P frames.
//!
//! This module encrypts the existing Atho wire frames. It intentionally does not
//! change `NetworkMessage` semantics, consensus validation, or relay policy.
use atho_core::network::Network;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use getrandom::getrandom;
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    EncapsulationKey768, MlKem768,
};
use sha3::{Digest, Sha3_256};
use std::array::TryFromSliceError;
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

pub const ENCRYPTED_TRANSPORT_VERSION: u8 = 1;
pub const X25519_PUBLIC_KEY_BYTES: usize = 32;
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1_184;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1_088;
pub const HANDSHAKE_RANDOM_BYTES: usize = 16;
pub const CLIENT_HELLO_BYTES: usize =
    X25519_PUBLIC_KEY_BYTES + MLKEM768_PUBLIC_KEY_BYTES + HANDSHAKE_RANDOM_BYTES + 1;
pub const SERVER_HELLO_BYTES: usize =
    X25519_PUBLIC_KEY_BYTES + MLKEM768_CIPHERTEXT_BYTES + HANDSHAKE_RANDOM_BYTES + 1;
pub const ENCRYPTED_RECORD_HEADER_BYTES: usize = 4;
pub const DEFAULT_REKEY_AFTER_RECORDS: u64 = 1_000_000;
pub const DEFAULT_REKEY_AFTER_BYTES: u64 = 1_073_741_824;

const AEAD_TAG_BYTES: usize = 16;
const RECORD_PLAINTEXT_LEN_BYTES: usize = 4;
const MAX_RECORD_PADDING_BYTES: usize = 31;
const PROTOCOL_LABEL: &[u8] = b"atho-p2p-pqc-hybrid-transport-v1";
const RECORD_AAD_LABEL: &[u8] = b"atho-p2p-pqc-record-v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EncryptedTransportError {
    #[error("encrypted transport handshake message has invalid length")]
    InvalidHandshakeLength,
    #[error("encrypted transport version is unsupported")]
    UnsupportedVersion,
    #[error("encrypted transport ML-KEM key material is invalid")]
    InvalidKemKey,
    #[error("encrypted transport X25519 exchange is non-contributory")]
    InvalidDhKey,
    #[error("encrypted transport record exceeded the allowed size")]
    RecordTooLarge,
    #[error("encrypted transport record is too short")]
    RecordTooShort,
    #[error("encrypted transport record length is invalid")]
    InvalidRecordLength,
    #[error("encrypted transport record authentication failed")]
    AuthenticationFailed,
    #[error("encrypted transport nonce space is exhausted")]
    NonceExhausted,
    #[error("encrypted transport randomness failed")]
    RandomnessFailed,
    #[error("encrypted transport key derivation failed")]
    KeyDerivationFailed,
}

impl From<TryFromSliceError> for EncryptedTransportError {
    fn from(_: TryFromSliceError) -> Self {
        Self::InvalidKemKey
    }
}

pub struct ClientHandshakeState {
    x25519_secret: EphemeralSecret,
    mlkem_decapsulation_key: ml_kem::DecapsulationKey768,
    client_hello: Vec<u8>,
}

pub struct EncryptedTransport {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_len_mask_key: [u8; 32],
    recv_len_mask_key: [u8; 32],
    send_nonce_prefix: [u8; 4],
    recv_nonce_prefix: [u8; 4],
    send_secret: [u8; 32],
    recv_secret: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
    send_records_since_rekey: u64,
    recv_records_since_rekey: u64,
    send_bytes_since_rekey: u64,
    recv_bytes_since_rekey: u64,
    send_rekey_generation: u64,
    recv_rekey_generation: u64,
    transcript_hash: [u8; 32],
    max_plaintext_bytes: usize,
    rekey_after_records: u64,
    rekey_after_bytes: u64,
}

impl EncryptedTransport {
    pub fn start_client_handshake(
    ) -> Result<(ClientHandshakeState, Vec<u8>), EncryptedTransportError> {
        let x25519_secret = EphemeralSecret::random();
        let x25519_public = PublicKey::from(&x25519_secret);
        let (mlkem_decapsulation_key, mlkem_encapsulation_key) = MlKem768::generate_keypair();
        let mlkem_public = mlkem_encapsulation_key.to_bytes();
        let mut client_random = [0u8; HANDSHAKE_RANDOM_BYTES];
        fill_random(&mut client_random)?;

        let mut client_hello = Vec::with_capacity(CLIENT_HELLO_BYTES);
        client_hello.extend_from_slice(x25519_public.as_bytes());
        client_hello.extend_from_slice(mlkem_public.as_slice());
        client_hello.extend_from_slice(&client_random);
        client_hello.push(ENCRYPTED_TRANSPORT_VERSION);
        debug_assert_eq!(client_hello.len(), CLIENT_HELLO_BYTES);

        Ok((
            ClientHandshakeState {
                x25519_secret,
                mlkem_decapsulation_key,
                client_hello: client_hello.clone(),
            },
            client_hello,
        ))
    }

    pub fn accept_client_handshake(
        network: Network,
        client_hello: &[u8],
        max_plaintext_bytes: usize,
    ) -> Result<(Self, Vec<u8>), EncryptedTransportError> {
        let client = ClientHello::parse(client_hello)?;
        let client_x25519_public = PublicKey::from(client.x25519_public);
        let client_mlkem_public_bytes =
            ml_kem::kem::Key::<EncapsulationKey768>::try_from(client.mlkem_public)?;
        let client_mlkem_public = EncapsulationKey768::new(&client_mlkem_public_bytes)
            .map_err(|_| EncryptedTransportError::InvalidKemKey)?;

        let server_x25519_secret = EphemeralSecret::random();
        let server_x25519_public = PublicKey::from(&server_x25519_secret);
        let x25519_shared = server_x25519_secret.diffie_hellman(&client_x25519_public);
        if !x25519_shared.was_contributory() {
            return Err(EncryptedTransportError::InvalidDhKey);
        }
        let (mlkem_ciphertext, mlkem_shared) = client_mlkem_public.encapsulate();

        let mut server_random = [0u8; HANDSHAKE_RANDOM_BYTES];
        fill_random(&mut server_random)?;
        let mut server_hello = Vec::with_capacity(SERVER_HELLO_BYTES);
        server_hello.extend_from_slice(server_x25519_public.as_bytes());
        server_hello.extend_from_slice(mlkem_ciphertext.as_slice());
        server_hello.extend_from_slice(&server_random);
        server_hello.push(ENCRYPTED_TRANSPORT_VERSION);
        debug_assert_eq!(server_hello.len(), SERVER_HELLO_BYTES);

        let transport = Self::derive(
            network,
            TransportRole::Responder,
            client_hello,
            &server_hello,
            x25519_shared.as_bytes(),
            mlkem_shared.as_slice(),
            max_plaintext_bytes,
        )?;
        Ok((transport, server_hello))
    }

    pub fn finish_client_handshake(
        network: Network,
        state: ClientHandshakeState,
        server_hello: &[u8],
        max_plaintext_bytes: usize,
    ) -> Result<Self, EncryptedTransportError> {
        let server = ServerHello::parse(server_hello)?;
        let server_x25519_public = PublicKey::from(server.x25519_public);
        let x25519_shared = state.x25519_secret.diffie_hellman(&server_x25519_public);
        if !x25519_shared.was_contributory() {
            return Err(EncryptedTransportError::InvalidDhKey);
        }
        let mlkem_ciphertext =
            ml_kem::kem::Ciphertext::<MlKem768>::try_from(server.mlkem_ciphertext)?;
        let mlkem_shared = state.mlkem_decapsulation_key.decapsulate(&mlkem_ciphertext);

        Self::derive(
            network,
            TransportRole::Initiator,
            &state.client_hello,
            server_hello,
            x25519_shared.as_bytes(),
            mlkem_shared.as_slice(),
            max_plaintext_bytes,
        )
    }

    pub fn encrypt_frame(
        &mut self,
        plaintext_frame: &[u8],
    ) -> Result<Vec<u8>, EncryptedTransportError> {
        self.maybe_rekey_send_direction()?;
        if plaintext_frame.len() > self.max_plaintext_bytes {
            return Err(EncryptedTransportError::RecordTooLarge);
        }
        let counter = self.send_counter;
        let padding_len = random_padding_len(plaintext_frame.len())?;
        let mut record_plaintext =
            Vec::with_capacity(RECORD_PLAINTEXT_LEN_BYTES + plaintext_frame.len() + padding_len);
        record_plaintext.extend_from_slice(&(plaintext_frame.len() as u32).to_le_bytes());
        record_plaintext.extend_from_slice(plaintext_frame);
        record_plaintext.resize(record_plaintext.len() + padding_len, 0);

        let nonce = record_nonce(self.send_nonce_prefix, counter);
        let aad = record_aad(counter);
        let ciphertext = self
            .send_cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &record_plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| EncryptedTransportError::AuthenticationFailed)?;
        record_plaintext.zeroize();
        let encrypted_len = ciphertext.len();
        if encrypted_len > self.max_encrypted_record_bytes() {
            return Err(EncryptedTransportError::RecordTooLarge);
        }

        let masked_len = mask_record_len(encrypted_len, &self.send_len_mask_key, counter)?;
        let mut out = Vec::with_capacity(ENCRYPTED_RECORD_HEADER_BYTES + encrypted_len);
        out.extend_from_slice(&masked_len.to_le_bytes());
        out.extend_from_slice(&ciphertext);
        self.send_counter = next_counter(counter)?;
        self.send_records_since_rekey = self.send_records_since_rekey.saturating_add(1);
        self.send_bytes_since_rekey = self.send_bytes_since_rekey.saturating_add(out.len() as u64);
        Ok(out)
    }

    pub fn encrypted_record_len_from_header(
        &mut self,
        header: [u8; ENCRYPTED_RECORD_HEADER_BYTES],
    ) -> Result<usize, EncryptedTransportError> {
        self.maybe_rekey_recv_direction()?;
        let masked = u32::from_le_bytes(header);
        let counter = self.recv_counter;
        let mask = length_mask(&self.recv_len_mask_key, counter);
        let encrypted_len = (masked ^ mask) as usize;
        let min_len = RECORD_PLAINTEXT_LEN_BYTES + AEAD_TAG_BYTES;
        if encrypted_len < min_len || encrypted_len > self.max_encrypted_record_bytes() {
            return Err(EncryptedTransportError::InvalidRecordLength);
        }
        Ok(encrypted_len)
    }

    pub fn decrypt_record(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EncryptedTransportError> {
        let counter = self.recv_counter;
        if ciphertext.len() < RECORD_PLAINTEXT_LEN_BYTES + AEAD_TAG_BYTES {
            return Err(EncryptedTransportError::RecordTooShort);
        }
        if ciphertext.len() > self.max_encrypted_record_bytes() {
            return Err(EncryptedTransportError::RecordTooLarge);
        }
        let nonce = record_nonce(self.recv_nonce_prefix, counter);
        let aad = record_aad(counter);
        let mut plaintext = self
            .recv_cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| EncryptedTransportError::AuthenticationFailed)?;
        if plaintext.len() < RECORD_PLAINTEXT_LEN_BYTES {
            plaintext.zeroize();
            return Err(EncryptedTransportError::RecordTooShort);
        }

        let frame_len = u32::from_le_bytes(
            plaintext[..RECORD_PLAINTEXT_LEN_BYTES]
                .try_into()
                .expect("record length slice"),
        ) as usize;
        let payload_len = plaintext.len().saturating_sub(RECORD_PLAINTEXT_LEN_BYTES);
        if frame_len > payload_len
            || frame_len > self.max_plaintext_bytes
            || payload_len.saturating_sub(frame_len) > MAX_RECORD_PADDING_BYTES
        {
            plaintext.zeroize();
            return Err(EncryptedTransportError::InvalidRecordLength);
        }
        let frame =
            plaintext[RECORD_PLAINTEXT_LEN_BYTES..RECORD_PLAINTEXT_LEN_BYTES + frame_len].to_vec();
        plaintext.zeroize();
        self.recv_counter = next_counter(counter)?;
        self.recv_records_since_rekey = self.recv_records_since_rekey.saturating_add(1);
        self.recv_bytes_since_rekey = self.recv_bytes_since_rekey.saturating_add(
            ciphertext
                .len()
                .saturating_add(ENCRYPTED_RECORD_HEADER_BYTES) as u64,
        );
        Ok(frame)
    }

    pub fn max_encrypted_record_bytes(&self) -> usize {
        RECORD_PLAINTEXT_LEN_BYTES
            .saturating_add(self.max_plaintext_bytes)
            .saturating_add(MAX_RECORD_PADDING_BYTES)
            .saturating_add(AEAD_TAG_BYTES)
    }

    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }

    pub fn rekey_after_records(&self) -> u64 {
        self.rekey_after_records
    }

    pub fn rekey_after_bytes(&self) -> u64 {
        self.rekey_after_bytes
    }

    fn derive(
        network: Network,
        role: TransportRole,
        client_hello: &[u8],
        server_hello: &[u8],
        x25519_shared: &[u8; 32],
        mlkem_shared: &[u8],
        max_plaintext_bytes: usize,
    ) -> Result<Self, EncryptedTransportError> {
        let transcript = handshake_transcript(network, client_hello, server_hello);
        let mut input_key_material =
            Zeroizing::new(Vec::with_capacity(x25519_shared.len() + mlkem_shared.len()));
        input_key_material.extend_from_slice(x25519_shared);
        input_key_material.extend_from_slice(mlkem_shared);
        let hkdf = Hkdf::<Sha3_256>::new(Some(&transcript), &input_key_material);
        input_key_material.zeroize();

        let c2s_key = Zeroizing::new(expand32(&hkdf, b"c2s key")?);
        let s2c_key = Zeroizing::new(expand32(&hkdf, b"s2c key")?);
        let c2s_len_key = Zeroizing::new(expand32(&hkdf, b"c2s length mask")?);
        let s2c_len_key = Zeroizing::new(expand32(&hkdf, b"s2c length mask")?);
        let c2s_nonce_prefix = expand4(&hkdf, b"c2s nonce prefix")?;
        let s2c_nonce_prefix = expand4(&hkdf, b"s2c nonce prefix")?;
        let c2s_secret = Zeroizing::new(expand32(&hkdf, b"c2s rekey secret")?);
        let s2c_secret = Zeroizing::new(expand32(&hkdf, b"s2c rekey secret")?);

        let c2s_cipher = ChaCha20Poly1305::new(Key::from_slice(c2s_key.as_ref()));
        let s2c_cipher = ChaCha20Poly1305::new(Key::from_slice(s2c_key.as_ref()));
        let transport = match role {
            TransportRole::Initiator => Self {
                send_cipher: c2s_cipher,
                recv_cipher: s2c_cipher,
                send_len_mask_key: *c2s_len_key,
                recv_len_mask_key: *s2c_len_key,
                send_nonce_prefix: c2s_nonce_prefix,
                recv_nonce_prefix: s2c_nonce_prefix,
                send_secret: *c2s_secret,
                recv_secret: *s2c_secret,
                send_counter: 0,
                recv_counter: 0,
                send_records_since_rekey: 0,
                recv_records_since_rekey: 0,
                send_bytes_since_rekey: 0,
                recv_bytes_since_rekey: 0,
                send_rekey_generation: 0,
                recv_rekey_generation: 0,
                transcript_hash: transcript,
                max_plaintext_bytes,
                rekey_after_records: DEFAULT_REKEY_AFTER_RECORDS,
                rekey_after_bytes: DEFAULT_REKEY_AFTER_BYTES,
            },
            TransportRole::Responder => Self {
                send_cipher: s2c_cipher,
                recv_cipher: c2s_cipher,
                send_len_mask_key: *s2c_len_key,
                recv_len_mask_key: *c2s_len_key,
                send_nonce_prefix: s2c_nonce_prefix,
                recv_nonce_prefix: c2s_nonce_prefix,
                send_secret: *s2c_secret,
                recv_secret: *c2s_secret,
                send_counter: 0,
                recv_counter: 0,
                send_records_since_rekey: 0,
                recv_records_since_rekey: 0,
                send_bytes_since_rekey: 0,
                recv_bytes_since_rekey: 0,
                send_rekey_generation: 0,
                recv_rekey_generation: 0,
                transcript_hash: transcript,
                max_plaintext_bytes,
                rekey_after_records: DEFAULT_REKEY_AFTER_RECORDS,
                rekey_after_bytes: DEFAULT_REKEY_AFTER_BYTES,
            },
        };
        Ok(transport)
    }

    fn maybe_rekey_send_direction(&mut self) -> Result<(), EncryptedTransportError> {
        if !rekey_due(
            self.send_records_since_rekey,
            self.send_bytes_since_rekey,
            self.rekey_after_records,
            self.rekey_after_bytes,
        ) {
            return Ok(());
        }
        let generation = next_counter(self.send_rekey_generation)?;
        let mut material = rekey_material(&self.send_secret, self.transcript_hash, generation)?;
        self.send_secret.zeroize();
        self.send_len_mask_key.zeroize();
        self.send_secret = material.secret;
        self.send_len_mask_key = material.length_mask_key;
        self.send_nonce_prefix = material.nonce_prefix;
        self.send_cipher = ChaCha20Poly1305::new(Key::from_slice(&material.aead_key));
        material.aead_key.zeroize();
        self.send_rekey_generation = generation;
        self.send_records_since_rekey = 0;
        self.send_bytes_since_rekey = 0;
        Ok(())
    }

    fn maybe_rekey_recv_direction(&mut self) -> Result<(), EncryptedTransportError> {
        if !rekey_due(
            self.recv_records_since_rekey,
            self.recv_bytes_since_rekey,
            self.rekey_after_records,
            self.rekey_after_bytes,
        ) {
            return Ok(());
        }
        let generation = next_counter(self.recv_rekey_generation)?;
        let mut material = rekey_material(&self.recv_secret, self.transcript_hash, generation)?;
        self.recv_secret.zeroize();
        self.recv_len_mask_key.zeroize();
        self.recv_secret = material.secret;
        self.recv_len_mask_key = material.length_mask_key;
        self.recv_nonce_prefix = material.nonce_prefix;
        self.recv_cipher = ChaCha20Poly1305::new(Key::from_slice(&material.aead_key));
        material.aead_key.zeroize();
        self.recv_rekey_generation = generation;
        self.recv_records_since_rekey = 0;
        self.recv_bytes_since_rekey = 0;
        Ok(())
    }

    #[cfg(test)]
    fn set_rekey_thresholds_for_tests(&mut self, records: u64, bytes: u64) {
        self.rekey_after_records = records;
        self.rekey_after_bytes = bytes;
    }
}

impl Drop for EncryptedTransport {
    fn drop(&mut self) {
        self.send_len_mask_key.zeroize();
        self.recv_len_mask_key.zeroize();
        self.send_secret.zeroize();
        self.recv_secret.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportRole {
    Initiator,
    Responder,
}

struct ClientHello<'a> {
    x25519_public: [u8; X25519_PUBLIC_KEY_BYTES],
    mlkem_public: &'a [u8],
}

impl<'a> ClientHello<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, EncryptedTransportError> {
        if bytes.len() != CLIENT_HELLO_BYTES {
            return Err(EncryptedTransportError::InvalidHandshakeLength);
        }
        if bytes[CLIENT_HELLO_BYTES - 1] != ENCRYPTED_TRANSPORT_VERSION {
            return Err(EncryptedTransportError::UnsupportedVersion);
        }
        let x25519_public = bytes[..X25519_PUBLIC_KEY_BYTES]
            .try_into()
            .expect("x25519 public key slice");
        let mlkem_start = X25519_PUBLIC_KEY_BYTES;
        let mlkem_end = mlkem_start + MLKEM768_PUBLIC_KEY_BYTES;
        Ok(Self {
            x25519_public,
            mlkem_public: &bytes[mlkem_start..mlkem_end],
        })
    }
}

struct ServerHello<'a> {
    x25519_public: [u8; X25519_PUBLIC_KEY_BYTES],
    mlkem_ciphertext: &'a [u8],
}

impl<'a> ServerHello<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, EncryptedTransportError> {
        if bytes.len() != SERVER_HELLO_BYTES {
            return Err(EncryptedTransportError::InvalidHandshakeLength);
        }
        if bytes[SERVER_HELLO_BYTES - 1] != ENCRYPTED_TRANSPORT_VERSION {
            return Err(EncryptedTransportError::UnsupportedVersion);
        }
        let x25519_public = bytes[..X25519_PUBLIC_KEY_BYTES]
            .try_into()
            .expect("x25519 public key slice");
        let kem_start = X25519_PUBLIC_KEY_BYTES;
        let kem_end = kem_start + MLKEM768_CIPHERTEXT_BYTES;
        Ok(Self {
            x25519_public,
            mlkem_ciphertext: &bytes[kem_start..kem_end],
        })
    }
}

fn fill_random(bytes: &mut [u8]) -> Result<(), EncryptedTransportError> {
    getrandom(bytes).map_err(|_| EncryptedTransportError::RandomnessFailed)
}

fn random_padding_len(frame_len: usize) -> Result<usize, EncryptedTransportError> {
    let max = if frame_len < 256 {
        MAX_RECORD_PADDING_BYTES
    } else if frame_len < 4_096 {
        15
    } else {
        0
    };
    if max == 0 {
        return Ok(0);
    }
    let mut byte = [0u8; 1];
    fill_random(&mut byte)?;
    Ok((byte[0] as usize) % (max + 1))
}

fn handshake_transcript(network: Network, client_hello: &[u8], server_hello: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(PROTOCOL_LABEL);
    hasher.update(network.id().as_bytes());
    hasher.update(network.p2p_magic());
    hasher.update((client_hello.len() as u16).to_be_bytes());
    hasher.update(client_hello);
    hasher.update((server_hello.len() as u16).to_be_bytes());
    hasher.update(server_hello);
    hasher.finalize().into()
}

fn expand32(hkdf: &Hkdf<Sha3_256>, label: &[u8]) -> Result<[u8; 32], EncryptedTransportError> {
    let mut out = [0u8; 32];
    hkdf.expand(label, &mut out)
        .map_err(|_| EncryptedTransportError::KeyDerivationFailed)?;
    Ok(out)
}

fn expand4(hkdf: &Hkdf<Sha3_256>, label: &[u8]) -> Result<[u8; 4], EncryptedTransportError> {
    let mut out = [0u8; 4];
    hkdf.expand(label, &mut out)
        .map_err(|_| EncryptedTransportError::KeyDerivationFailed)?;
    Ok(out)
}

fn record_nonce(prefix: [u8; 4], counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&prefix);
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn record_aad(counter: u64) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..RECORD_AAD_LABEL.len()].copy_from_slice(RECORD_AAD_LABEL);
    aad[24..].copy_from_slice(&counter.to_be_bytes());
    aad
}

fn length_mask(key: &[u8; 32], counter: u64) -> u32 {
    let mut hasher = Sha3_256::new();
    hasher.update(b"atho-p2p-length-mask-v1");
    hasher.update(key);
    hasher.update(counter.to_be_bytes());
    let digest = hasher.finalize();
    u32::from_le_bytes(digest[..4].try_into().expect("length mask slice"))
}

fn mask_record_len(
    len: usize,
    key: &[u8; 32],
    counter: u64,
) -> Result<u32, EncryptedTransportError> {
    let len = u32::try_from(len).map_err(|_| EncryptedTransportError::RecordTooLarge)?;
    Ok(len ^ length_mask(key, counter))
}

fn next_counter(counter: u64) -> Result<u64, EncryptedTransportError> {
    counter
        .checked_add(1)
        .ok_or(EncryptedTransportError::NonceExhausted)
}

fn rekey_due(records: u64, bytes: u64, record_threshold: u64, byte_threshold: u64) -> bool {
    (record_threshold > 0 && records >= record_threshold)
        || (byte_threshold > 0 && bytes >= byte_threshold)
}

#[derive(Zeroize)]
#[zeroize(drop)]
struct RekeyMaterial {
    aead_key: [u8; 32],
    length_mask_key: [u8; 32],
    nonce_prefix: [u8; 4],
    secret: [u8; 32],
}

fn rekey_material(
    current_secret: &[u8; 32],
    transcript_hash: [u8; 32],
    generation: u64,
) -> Result<RekeyMaterial, EncryptedTransportError> {
    let hkdf = Hkdf::<Sha3_256>::new(Some(&transcript_hash), current_secret);
    let generation = generation.to_be_bytes();
    Ok(RekeyMaterial {
        aead_key: expand32_with_generation(&hkdf, b"rekey aead key", generation)?,
        length_mask_key: expand32_with_generation(&hkdf, b"rekey length mask", generation)?,
        nonce_prefix: expand4_with_generation(&hkdf, b"rekey nonce prefix", generation)?,
        secret: expand32_with_generation(&hkdf, b"rekey next secret", generation)?,
    })
}

fn expand32_with_generation(
    hkdf: &Hkdf<Sha3_256>,
    label: &[u8],
    generation: [u8; 8],
) -> Result<[u8; 32], EncryptedTransportError> {
    let mut info = Vec::with_capacity(label.len() + generation.len());
    info.extend_from_slice(label);
    info.extend_from_slice(&generation);
    expand32(hkdf, &info)
}

fn expand4_with_generation(
    hkdf: &Hkdf<Sha3_256>,
    label: &[u8],
    generation: [u8; 8],
) -> Result<[u8; 4], EncryptedTransportError> {
    let mut info = Vec::with_capacity(label.len() + generation.len());
    info.extend_from_slice(label);
    info.extend_from_slice(&generation);
    expand4(hkdf, &info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::WireCodec;
    use crate::protocol::{MessagePayload, NetworkMessage};

    #[test]
    fn rekey_temporaries_implement_wiping_for_every_secret_field() {
        fn assert_zeroize<T: Zeroize>() {}
        assert_zeroize::<RekeyMaterial>();
        assert!(std::mem::needs_drop::<RekeyMaterial>());
        let mut material = RekeyMaterial {
            aead_key: [0x11; 32],
            length_mask_key: [0x22; 32],
            nonce_prefix: [0x33; 4],
            secret: [0x44; 32],
        };
        material.zeroize();
        assert_eq!(material.aead_key, [0; 32]);
        assert_eq!(material.length_mask_key, [0; 32]);
        assert_eq!(material.nonce_prefix, [0; 4]);
        assert_eq!(material.secret, [0; 32]);
    }

    fn pair(
        network: Network,
        max_plaintext_bytes: usize,
    ) -> (EncryptedTransport, EncryptedTransport) {
        let (client_state, client_hello) =
            EncryptedTransport::start_client_handshake().expect("client hello");
        let (server, server_hello) = EncryptedTransport::accept_client_handshake(
            network,
            &client_hello,
            max_plaintext_bytes,
        )
        .expect("server hello");
        let client = EncryptedTransport::finish_client_handshake(
            network,
            client_state,
            &server_hello,
            max_plaintext_bytes,
        )
        .expect("client finish");
        (client, server)
    }

    #[test]
    fn hybrid_handshake_round_trips_frames_both_directions() {
        let (mut client, mut server) = pair(Network::Regnet, 16 * 1024);
        let ping = WireCodec::encode(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Ping { nonce: 7 },
        ))
        .expect("encode ping");

        let encrypted = client.encrypt_frame(&ping).expect("encrypt ping");
        let header: [u8; ENCRYPTED_RECORD_HEADER_BYTES] = encrypted[..4].try_into().unwrap();
        let len = server
            .encrypted_record_len_from_header(header)
            .expect("decode len");
        assert_eq!(len, encrypted.len() - ENCRYPTED_RECORD_HEADER_BYTES);
        let decrypted = server
            .decrypt_record(&encrypted[4..])
            .expect("decrypt ping");
        assert_eq!(decrypted, ping);

        let pong = WireCodec::encode(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Pong { nonce: 7 },
        ))
        .expect("encode pong");
        let encrypted = server.encrypt_frame(&pong).expect("encrypt pong");
        let header: [u8; ENCRYPTED_RECORD_HEADER_BYTES] = encrypted[..4].try_into().unwrap();
        let len = client
            .encrypted_record_len_from_header(header)
            .expect("decode len");
        assert_eq!(len, encrypted.len() - ENCRYPTED_RECORD_HEADER_BYTES);
        assert_eq!(client.decrypt_record(&encrypted[4..]).unwrap(), pong);
    }

    #[test]
    fn hybrid_responder_rejects_low_order_x25519_inputs() {
        for first_byte in [0, 1] {
            let (_, mut hello) = EncryptedTransport::start_client_handshake().unwrap();
            hello[..X25519_PUBLIC_KEY_BYTES].fill(0);
            hello[0] = first_byte;
            assert!(matches!(
                EncryptedTransport::accept_client_handshake(Network::Regnet, &hello, 16 * 1024),
                Err(EncryptedTransportError::InvalidDhKey)
            ));
        }
    }

    #[test]
    fn hybrid_initiator_rejects_low_order_x25519_inputs() {
        for first_byte in [0, 1] {
            let (state, hello) = EncryptedTransport::start_client_handshake().unwrap();
            let (_, mut response) =
                EncryptedTransport::accept_client_handshake(Network::Regnet, &hello, 16 * 1024)
                    .unwrap();
            response[..X25519_PUBLIC_KEY_BYTES].fill(0);
            response[0] = first_byte;
            assert!(matches!(
                EncryptedTransport::finish_client_handshake(
                    Network::Regnet,
                    state,
                    &response,
                    16 * 1024
                ),
                Err(EncryptedTransportError::InvalidDhKey)
            ));
        }
    }

    #[test]
    fn handshake_records_do_not_start_with_network_magic_or_plain_frame_header() {
        let (_state, client_hello) =
            EncryptedTransport::start_client_handshake().expect("client hello");
        assert_eq!(client_hello.len(), CLIENT_HELLO_BYTES);
        assert_ne!(&client_hello[..4], &Network::Regnet.p2p_magic());
        assert_ne!(&client_hello[..4], b"atho");
    }

    #[test]
    fn malformed_handshake_version_is_rejected() {
        let (_state, mut client_hello) =
            EncryptedTransport::start_client_handshake().expect("client hello");
        client_hello[CLIENT_HELLO_BYTES - 1] = ENCRYPTED_TRANSPORT_VERSION + 1;
        assert!(matches!(
            EncryptedTransport::accept_client_handshake(Network::Regnet, &client_hello, 1024),
            Err(EncryptedTransportError::UnsupportedVersion)
        ));
    }

    #[test]
    fn tampered_record_fails_authentication() {
        let (mut client, mut server) = pair(Network::Regnet, 16 * 1024);
        let frame = WireCodec::encode(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Ping { nonce: 1 },
        ))
        .expect("encode");
        let mut encrypted = client.encrypt_frame(&frame).expect("encrypt");
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0x01;
        assert!(matches!(
            server.decrypt_record(&encrypted[ENCRYPTED_RECORD_HEADER_BYTES..]),
            Err(EncryptedTransportError::AuthenticationFailed)
        ));
    }

    #[test]
    fn network_transcript_mismatch_prevents_record_decryption() {
        let (client_state, client_hello) =
            EncryptedTransport::start_client_handshake().expect("client hello");
        let (mut server, server_hello) =
            EncryptedTransport::accept_client_handshake(Network::Regnet, &client_hello, 4096)
                .expect("server hello");
        let mut client = EncryptedTransport::finish_client_handshake(
            Network::Testnet,
            client_state,
            &server_hello,
            4096,
        )
        .expect("client finish with wrong network");
        let frame = WireCodec::encode(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Ping { nonce: 99 },
        ))
        .expect("encode");
        let encrypted = client.encrypt_frame(&frame).expect("encrypt");
        assert!(
            server
                .encrypted_record_len_from_header(encrypted[..4].try_into().unwrap())
                .is_err()
                || matches!(
                    server.decrypt_record(&encrypted[4..]),
                    Err(EncryptedTransportError::AuthenticationFailed)
                        | Err(EncryptedTransportError::InvalidRecordLength)
                )
        );
    }

    #[test]
    fn record_size_is_bounded_before_decrypt_allocation() {
        let (mut client, _server) = pair(Network::Regnet, 64);
        let mut header = [0u8; ENCRYPTED_RECORD_HEADER_BYTES];
        let too_large = client.max_encrypted_record_bytes() + 1;
        let masked = mask_record_len(too_large, &client.recv_len_mask_key, client.recv_counter)
            .expect("mask");
        header.copy_from_slice(&masked.to_le_bytes());
        assert!(matches!(
            client.encrypted_record_len_from_header(header),
            Err(EncryptedTransportError::InvalidRecordLength)
        ));
    }

    #[test]
    fn oversized_plaintext_frame_is_rejected_before_encryption() {
        let (mut client, _server) = pair(Network::Regnet, 64);
        assert!(matches!(
            client.encrypt_frame(&[0u8; 65]),
            Err(EncryptedTransportError::RecordTooLarge)
        ));
    }

    #[test]
    fn deterministic_directional_rekey_preserves_frame_delivery() {
        let (mut client, mut server) = pair(Network::Regnet, 16 * 1024);
        client.set_rekey_thresholds_for_tests(1, 0);
        server.set_rekey_thresholds_for_tests(1, 0);
        let frame = WireCodec::encode(&NetworkMessage::new(
            Network::Regnet,
            MessagePayload::Ping { nonce: 11 },
        ))
        .expect("encode");

        let first = client.encrypt_frame(&frame).expect("encrypt first");
        let first_len = server
            .encrypted_record_len_from_header(first[..4].try_into().unwrap())
            .expect("first len");
        assert_eq!(first_len, first.len() - ENCRYPTED_RECORD_HEADER_BYTES);
        assert_eq!(server.decrypt_record(&first[4..]).unwrap(), frame);

        let second = client.encrypt_frame(&frame).expect("encrypt after rekey");
        let second_len = server
            .encrypted_record_len_from_header(second[..4].try_into().unwrap())
            .expect("second len");
        assert_eq!(second_len, second.len() - ENCRYPTED_RECORD_HEADER_BYTES);
        assert_eq!(server.decrypt_record(&second[4..]).unwrap(), frame);
        assert_eq!(client.send_rekey_generation, 1);
        assert_eq!(server.recv_rekey_generation, 1);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Narrow USB/file and segmented-QR protocol for either offline signature profile.

use crate::psat::{Psat, PsatError, PsatSignatureGroup, MAX_PSAT_FILE_BYTES};
use crate::wallet::Wallet;
use atho_core::crypto::hash::sha3_256;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use thiserror::Error;

const REQUEST_MAGIC: [u8; 8] = *b"ATHOHWRQ";
const RESPONSE_MAGIC: [u8; 8] = *b"ATHOHWRS";
const PROTOCOL_VERSION: u32 = 1;
const CHECKSUM_BYTES: usize = 32;
const QR_CHUNK_BYTES: usize = 320;
const MAX_QR_FRAMES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSigningRequest {
    pub protocol_version: u32,
    pub request_id: [u8; 32],
    pub psat: Psat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSigningResponse {
    pub protocol_version: u32,
    pub request_id: [u8; 32],
    #[serde(with = "serde_big_array::BigArray")]
    pub txid: [u8; 48],
    pub signatures: Vec<PsatSignatureGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum QrPayload {
    Request(HardwareSigningRequest),
    Response(HardwareSigningResponse),
}

#[derive(Debug, Error)]
pub enum HardwareSignerError {
    #[error("hardware-signer artifact is malformed, truncated, or has trailing data")]
    Malformed,
    #[error("hardware-signer artifact exceeds the supported size")]
    TooLarge,
    #[error("hardware-signer output already exists")]
    OutputExists,
    #[error("hardware-signer response does not match this request or transaction")]
    ResponseMismatch,
    #[error("approval transaction ID does not match the transaction shown for review")]
    ApprovalMismatch,
    #[error("PSAT failed validation: {0}")]
    Psat(#[from] PsatError),
    #[error("hardware-signer I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

impl HardwareSigningRequest {
    pub fn new(psat: Psat) -> Result<Self, HardwareSignerError> {
        psat.validate()?;
        psat.require_authenticated_prevouts()?;
        let request_id = request_id(&psat)?;
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            psat,
        })
    }

    pub fn sign(
        &self,
        wallet: &Wallet,
        approved_txid: [u8; 48],
    ) -> Result<HardwareSigningResponse, HardwareSignerError> {
        self.validate()?;
        if self.psat.unsigned_transaction.txid() != approved_txid {
            return Err(HardwareSignerError::ApprovalMismatch);
        }
        let mut signed = self.psat.clone();
        signed.sign_with_wallet(wallet)?;
        Ok(HardwareSigningResponse {
            protocol_version: PROTOCOL_VERSION,
            request_id: self.request_id,
            txid: approved_txid,
            signatures: signed.signatures,
        })
    }

    pub fn validate(&self) -> Result<(), HardwareSignerError> {
        self.psat.validate()?;
        self.psat.require_authenticated_prevouts()?;
        if self.protocol_version != PROTOCOL_VERSION || self.request_id != request_id(&self.psat)? {
            return Err(HardwareSignerError::Malformed);
        }
        Ok(())
    }

    pub fn write_usb(&self, path: &Path) -> Result<(), HardwareSignerError> {
        self.validate()?;
        write_artifact(path, REQUEST_MAGIC, self)
    }

    pub fn read_usb(path: &Path) -> Result<Self, HardwareSignerError> {
        let request: Self = read_artifact(path, REQUEST_MAGIC)?;
        request.validate()?;
        Ok(request)
    }

    pub fn qr_frames(&self) -> Result<Vec<String>, HardwareSignerError> {
        self.validate()?;
        encode_qr_payload(&QrPayload::Request(self.clone()))
    }
}

impl HardwareSigningResponse {
    pub fn apply(&self, request: &HardwareSigningRequest) -> Result<Psat, HardwareSignerError> {
        request.validate()?;
        if self.protocol_version != PROTOCOL_VERSION
            || self.request_id != request.request_id
            || self.txid != request.psat.unsigned_transaction.txid()
        {
            return Err(HardwareSignerError::ResponseMismatch);
        }
        let mut signed = request.psat.clone();
        let incoming = Psat {
            signatures: self.signatures.clone(),
            ..request.psat.clone()
        };
        signed
            .combine(&incoming)
            .map_err(|_| HardwareSignerError::ResponseMismatch)?;
        Ok(signed)
    }

    pub fn write_usb(&self, path: &Path) -> Result<(), HardwareSignerError> {
        write_artifact(path, RESPONSE_MAGIC, self)
    }

    pub fn read_usb(path: &Path) -> Result<Self, HardwareSignerError> {
        read_artifact(path, RESPONSE_MAGIC)
    }

    pub fn qr_frames(&self) -> Result<Vec<String>, HardwareSignerError> {
        encode_qr_payload(&QrPayload::Response(self.clone()))
    }
}

pub fn request_from_qr_frames(
    frames: &[String],
) -> Result<HardwareSigningRequest, HardwareSignerError> {
    match decode_qr_payload(frames)? {
        QrPayload::Request(request) => {
            request.validate()?;
            Ok(request)
        }
        QrPayload::Response(_) => Err(HardwareSignerError::Malformed),
    }
}

pub fn response_from_qr_frames(
    frames: &[String],
) -> Result<HardwareSigningResponse, HardwareSignerError> {
    match decode_qr_payload(frames)? {
        QrPayload::Response(response) => Ok(response),
        QrPayload::Request(_) => Err(HardwareSignerError::Malformed),
    }
}

fn request_id(psat: &Psat) -> Result<[u8; 32], HardwareSignerError> {
    let bytes = bincode::DefaultOptions::new()
        .with_limit(MAX_PSAT_FILE_BYTES as u64)
        .serialize(psat)
        .map_err(|_| HardwareSignerError::Malformed)?;
    let mut preimage = b"ATHO_HARDWARE_SIGNING_REQUEST_V1".to_vec();
    preimage.extend_from_slice(&bytes);
    Ok(sha3_256(&preimage))
}

fn write_artifact<T: Serialize>(
    path: &Path,
    magic: [u8; 8],
    value: &T,
) -> Result<(), HardwareSignerError> {
    if path.exists() {
        return Err(HardwareSignerError::OutputExists);
    }
    let payload = bincode::DefaultOptions::new()
        .with_limit(MAX_PSAT_FILE_BYTES as u64)
        .serialize(value)
        .map_err(|_| HardwareSignerError::Malformed)?;
    if payload.len() + magic.len() + CHECKSUM_BYTES > MAX_PSAT_FILE_BYTES {
        return Err(HardwareSignerError::TooLarge);
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(HardwareSignerError::Malformed)?;
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).map_err(|err| std::io::Error::other(err.to_string()))?;
    let temporary = path.with_file_name(format!(".{name}.tmp-{}", hex::encode(random)));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&magic)?;
        file.write_all(&payload)?;
        file.write_all(&sha3_256(&payload))?;
        file.sync_all()?;
        set_owner_read_only(&temporary)?;
        fs::hard_link(&temporary, path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                HardwareSignerError::OutputExists
            } else {
                HardwareSignerError::Io(err)
            }
        })?;
        fs::remove_file(&temporary)?;
        sync_parent_directory(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn set_owner_read_only(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions)
    }
}

fn sync_parent_directory(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn read_artifact<T: for<'de> Deserialize<'de>>(
    path: &Path,
    magic: [u8; 8],
) -> Result<T, HardwareSignerError> {
    let bytes =
        crate::bounded_io::read_file(path, MAX_PSAT_FILE_BYTES).map_err(|error| match error {
            crate::bounded_io::BoundedReadError::TooLarge => HardwareSignerError::TooLarge,
            crate::bounded_io::BoundedReadError::Io(error) => HardwareSignerError::Io(error),
        })?;
    if bytes.len() < magic.len() + CHECKSUM_BYTES || bytes[..magic.len()] != magic {
        return Err(HardwareSignerError::Malformed);
    }
    let checksum_offset = bytes.len() - CHECKSUM_BYTES;
    let payload = &bytes[magic.len()..checksum_offset];
    if sha3_256(payload) != bytes[checksum_offset..] {
        return Err(HardwareSignerError::Malformed);
    }
    bincode::DefaultOptions::new()
        .with_limit(MAX_PSAT_FILE_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(payload)
        .map_err(|_| HardwareSignerError::Malformed)
}

fn encode_qr_payload(value: &QrPayload) -> Result<Vec<String>, HardwareSignerError> {
    let bytes = bincode::DefaultOptions::new()
        .with_limit(MAX_PSAT_FILE_BYTES as u64)
        .serialize(value)
        .map_err(|_| HardwareSignerError::Malformed)?;
    let total = bytes.len().div_ceil(QR_CHUNK_BYTES);
    if total == 0 || total > MAX_QR_FRAMES {
        return Err(HardwareSignerError::TooLarge);
    }
    Ok(bytes
        .chunks(QR_CHUNK_BYTES)
        .enumerate()
        .map(|(index, chunk)| {
            format!(
                "ATHOHWQR1:{}/{total}:{}:{}",
                index + 1,
                hex::encode(chunk),
                hex::encode(sha3_256(chunk))
            )
        })
        .collect())
}

fn decode_qr_payload(frames: &[String]) -> Result<QrPayload, HardwareSignerError> {
    if frames.is_empty() || frames.len() > MAX_QR_FRAMES {
        return Err(HardwareSignerError::Malformed);
    }
    let mut ordered = vec![None; frames.len()];
    for frame in frames {
        // Bound hex decoding and delimiter allocation before touching hostile
        // camera/clipboard input. A chunk is at most 320 bytes, not arbitrary hex.
        let fields = frame.trim().splitn(5, ':').collect::<Vec<_>>();
        if fields.len() != 4 || fields[0] != "ATHOHWQR1" {
            return Err(HardwareSignerError::Malformed);
        }
        if fields[2].len() > QR_CHUNK_BYTES * 2 || fields[3].len() > CHECKSUM_BYTES * 2 {
            return Err(HardwareSignerError::TooLarge);
        }
        let (index, total) = fields[1]
            .split_once('/')
            .ok_or(HardwareSignerError::Malformed)?;
        let index = index
            .parse::<usize>()
            .map_err(|_| HardwareSignerError::Malformed)?;
        let total = total
            .parse::<usize>()
            .map_err(|_| HardwareSignerError::Malformed)?;
        if total != frames.len() || index == 0 || index > total {
            return Err(HardwareSignerError::Malformed);
        }
        let chunk = hex::decode(fields[2]).map_err(|_| HardwareSignerError::Malformed)?;
        let checksum = hex::decode(fields[3]).map_err(|_| HardwareSignerError::Malformed)?;
        if chunk.len() > QR_CHUNK_BYTES || checksum.as_slice() != sha3_256(&chunk) {
            return Err(HardwareSignerError::Malformed);
        }
        if ordered[index - 1].replace(chunk).is_some() {
            return Err(HardwareSignerError::Malformed);
        }
    }
    let bytes = ordered.into_iter().flatten().flatten().collect::<Vec<_>>();
    bincode::DefaultOptions::new()
        .with_limit(MAX_PSAT_FILE_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(&bytes)
        .map_err(|_| HardwareSignerError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mnemonic::{MnemonicLength, MnemonicPhrase};
    use crate::wallet::{WalletSpendRequest, WalletSpendUtxo};
    use atho_core::network::Network;
    use atho_core::transaction::{Transaction, TxOutput};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn qr_import_rejects_oversized_hex_before_decoding() {
        for (chunk, checksum) in [
            ("ff".repeat(QR_CHUNK_BYTES + 1), "00".repeat(CHECKSUM_BYTES)),
            ("00".into(), "00".repeat(CHECKSUM_BYTES + 1)),
        ] {
            assert!(matches!(
                decode_qr_payload(&[format!("ATHOHWQR1:1/1:{chunk}:{checksum}")]),
                Err(HardwareSignerError::TooLarge)
            ));
        }
        assert!(matches!(
            decode_qr_payload(&["ATHOHWQR1:1/1:00:00:extra".into()]),
            Err(HardwareSignerError::Malformed)
        ));
    }

    fn temp_path(label: &str, extension: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "atho-hardware-{label}-{}-{nanos}.{extension}",
            std::process::id()
        ))
    }

    #[test]
    fn usb_protocol_authenticates_review_and_response() {
        let phrase = MnemonicPhrase::from_entropy(&[0x35; 32], MnemonicLength::Words24).unwrap();
        let mut wallet = Wallet::from_mnemonic(phrase, "", Network::Regnet);
        let funded = wallet.checkout_receive_address();
        let change = wallet.checkout_change_address();
        let previous = Transaction {
            version: 1,
            inputs: Vec::new(),
            outputs: vec![TxOutput {
                value_atoms: 1_000_000,
                locking_script: funded.locking_script.clone(),
            }],
            lock_time: 0,
            witness: Vec::new(),
        };
        let selected = vec![WalletSpendUtxo {
            previous_txid: previous.txid(),
            output_index: 0,
            value_atoms: 1_000_000,
            locking_script: funded.locking_script.clone(),
        }];
        let unsigned = wallet
            .build_unsigned_payment_transaction(WalletSpendRequest {
                selected_utxos: selected.clone(),
                recipient_digest: [0x55; 32],
                amount_atoms: 100_000,
                recipient_outputs: Vec::new(),
                include_fee_in_total: false,
                fee_rate_atoms_per_vbyte: None,
                transaction_version: 1,
                lock_time: 0,
                change_address: Some(change),
                change_locking_script: None,
                change_locking_scripts: Vec::new(),
            })
            .unwrap();
        let psat = Psat::from_unsigned_spend_with_prevouts(
            &wallet,
            unsigned,
            &selected,
            vec![previous],
            0,
        )
        .unwrap();
        let request = HardwareSigningRequest::new(psat).unwrap();
        let frames = request.qr_frames().unwrap();
        let mut reordered_frames = frames.clone();
        reordered_frames.reverse();
        let decoded = request_from_qr_frames(&reordered_frames).unwrap();
        assert_eq!(decoded, request);

        let mut duplicate_frames = frames.clone();
        duplicate_frames[1] = duplicate_frames[0].clone();
        assert!(matches!(
            request_from_qr_frames(&duplicate_frames),
            Err(HardwareSignerError::Malformed)
        ));
        let mut missing_frame = frames.clone();
        missing_frame.pop();
        assert!(matches!(
            request_from_qr_frames(&missing_frame),
            Err(HardwareSignerError::Malformed)
        ));
        let mut altered_frame = frames.clone();
        altered_frame[0].push('0');
        assert!(matches!(
            request_from_qr_frames(&altered_frame),
            Err(HardwareSignerError::TooLarge)
        ));

        let request_path = temp_path("request", "ahwr");
        request.write_usb(&request_path).unwrap();
        assert_eq!(
            HardwareSigningRequest::read_usb(&request_path).unwrap(),
            request
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&request_path).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }

        let txid = decoded.psat.unsigned_transaction.txid();
        let mut wrong_txid = txid;
        wrong_txid[0] ^= 1;
        assert!(matches!(
            decoded.sign(&wallet, wrong_txid),
            Err(HardwareSignerError::ApprovalMismatch)
        ));
        let response = decoded.sign(&wallet, txid).unwrap();
        let response_path = temp_path("response", "ahws");
        response.write_usb(&response_path).unwrap();
        assert!(matches!(
            response.write_usb(&response_path),
            Err(HardwareSignerError::OutputExists)
        ));
        assert_eq!(
            HardwareSigningResponse::read_usb(&response_path).unwrap(),
            response
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&response_path).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        let response_frames = response.qr_frames().unwrap();
        assert_eq!(response_from_qr_frames(&response_frames).unwrap(), response);

        let signed = response.apply(&decoded).unwrap();
        assert!(signed.is_complete());
        assert!(signed.finalize().is_ok());

        let mut invalid_signature = response.clone();
        invalid_signature.signatures[0].signature[0] ^= 1;
        assert!(matches!(
            invalid_signature.apply(&decoded),
            Err(HardwareSignerError::ResponseMismatch)
        ));

        let mut mismatched = response;
        mismatched.txid[0] ^= 1;
        assert!(matches!(
            mismatched.apply(&decoded),
            Err(HardwareSignerError::ResponseMismatch)
        ));

        fs::remove_file(request_path).unwrap();
        fs::remove_file(response_path).unwrap();
    }
}

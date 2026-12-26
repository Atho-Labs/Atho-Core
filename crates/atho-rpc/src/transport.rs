// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Length-delimited RPC transport framing.
use crate::request::RpcRequest;
use crate::response::RpcResponse;
use atho_core::constants::MAX_BLOCK_SERIALIZED_BYTES;
use atho_errors::{
    AthoErrorDescriptor, AthoErrorMeta, RPC_EMPTY_RESPONSE, RPC_MESSAGE_TOO_LARGE,
    RPC_SERIALIZATION, RPC_TRANSPORT_IO,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json;
#[cfg(test)]
use std::io::BufReader;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use thiserror::Error;

// Internal RPC must be able to move full block templates and submitted blocks
// without tripping a transport limit under heavy mempool load. Keep the cap
// bounded while allowing JSON's worst-case four bytes per binary byte (255,)
// plus structural fields and the response envelope. Canonical block/transaction
// limits are still enforced by validation, not by this transport allowance.
const MAX_RPC_MESSAGE_BYTES: usize = MAX_BLOCK_SERIALIZED_BYTES * 4 + (4 << 20);
const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_IO_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Error)]
pub enum RpcTransportError {
    #[error("rpc transport io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("rpc transport serialization error: {0}")]
    Serialization(String),
    #[error("rpc transport returned an empty response")]
    EmptyResponse,
    #[error("rpc transport message exceeded the allowed size")]
    MessageTooLarge,
}

impl RpcTransportError {
    pub fn is_peer_disconnect(&self) -> bool {
        matches!(
            self,
            Self::Io(error)
                if matches!(
                    error.kind(),
                    ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::NotConnected
                )
        )
    }
}

impl AthoErrorMeta for RpcTransportError {
    fn descriptor(&self) -> &'static AthoErrorDescriptor {
        match self {
            Self::Io(_) => &RPC_TRANSPORT_IO,
            Self::Serialization(_) => &RPC_SERIALIZATION,
            Self::EmptyResponse => &RPC_EMPTY_RESPONSE,
            Self::MessageTooLarge => &RPC_MESSAGE_TOO_LARGE,
        }
    }

    fn source_module(&self) -> &'static str {
        "atho-rpc::transport"
    }

    fn safe_details(&self) -> Option<String> {
        match self {
            Self::Io(error) => Some(error.to_string()),
            Self::Serialization(error) => Some(error.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RpcClient {
    address: String,
    auth: Option<RpcClientAuth>,
}

#[derive(Clone)]
enum RpcClientAuth {
    Password { username: String, password: String },
    Cookie { secret: String },
}

impl std::fmt::Debug for RpcClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { .. } => f.write_str("Password([REDACTED])"),
            Self::Cookie { .. } => f.write_str("Cookie([REDACTED])"),
        }
    }
}

impl RpcClient {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            auth: None,
        }
    }

    pub fn with_auth(
        address: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            address: address.into(),
            auth: Some(RpcClientAuth::Password {
                username: username.into(),
                password: password.into(),
            }),
        }
    }

    pub fn with_cookie(address: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            auth: Some(RpcClientAuth::Cookie {
                secret: secret.into(),
            }),
        }
    }

    pub fn call(&self, request: &RpcRequest) -> Result<RpcResponse, RpcTransportError> {
        let mut stream = connect_stream(&self.address)?;
        match &self.auth {
            Some(RpcClientAuth::Password { username, password }) => {
                let authenticated =
                    RpcRequest::authenticated(username.clone(), password.clone(), request.clone());
                write_message_with_timeout(&mut stream, &authenticated, RPC_IO_TIMEOUT)?;
            }
            Some(RpcClientAuth::Cookie { secret }) => {
                let authenticated = RpcRequest::authenticated(
                    String::from(atho_node_compat::rpc_cookie_user()),
                    secret.clone(),
                    request.clone(),
                );
                write_message_with_timeout(&mut stream, &authenticated, RPC_IO_TIMEOUT)?;
            }
            None => write_message_with_timeout(&mut stream, request, RPC_IO_TIMEOUT)?,
        }
        let response: RpcResponse = read_message_with_timeout(&mut stream, RPC_IO_TIMEOUT)?;
        Ok(response)
    }
}

mod atho_node_compat {
    pub fn rpc_cookie_user() -> &'static str {
        "__cookie__"
    }
}

pub fn write_message<W, T>(writer: &mut W, message: &T) -> Result<(), RpcTransportError>
where
    W: Write,
    T: Serialize,
{
    let encoded = serde_json::to_vec(message)
        .map_err(|err| RpcTransportError::Serialization(err.to_string()))?;
    if encoded.len() > MAX_RPC_MESSAGE_BYTES {
        return Err(RpcTransportError::MessageTooLarge);
    }
    let payload_len =
        u32::try_from(encoded.len()).map_err(|_| RpcTransportError::MessageTooLarge)?;
    writer.write_all(&payload_len.to_le_bytes())?;
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

pub fn read_message<R, T>(reader: &mut R) -> Result<T, RpcTransportError>
where
    R: Read,
    T: DeserializeOwned,
{
    let mut length_prefix = [0u8; 4];
    match reader.read_exact(&mut length_prefix) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
            return Err(RpcTransportError::EmptyResponse)
        }
        Err(err) => return Err(err.into()),
    }
    let payload_len = u32::from_le_bytes(length_prefix) as usize;
    if payload_len == 0 {
        return Err(RpcTransportError::EmptyResponse);
    }
    if payload_len > MAX_RPC_MESSAGE_BYTES {
        return Err(RpcTransportError::MessageTooLarge);
    }
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map_err(|err| RpcTransportError::Serialization(err.to_string()))
}

pub fn write_message_with_timeout<T>(
    stream: &mut TcpStream,
    message: &T,
    timeout: Duration,
) -> Result<(), RpcTransportError>
where
    T: Serialize,
{
    let encoded = serde_json::to_vec(message)
        .map_err(|err| RpcTransportError::Serialization(err.to_string()))?;
    if encoded.len() > MAX_RPC_MESSAGE_BYTES {
        return Err(RpcTransportError::MessageTooLarge);
    }
    let payload_len =
        u32::try_from(encoded.len()).map_err(|_| RpcTransportError::MessageTooLarge)?;
    stream.set_write_timeout(Some(RPC_IO_POLL_INTERVAL))?;
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    write_all_until(stream, &payload_len.to_le_bytes(), deadline)?;
    write_all_until(stream, &encoded, deadline)?;
    stream.flush()?;
    Ok(())
}

pub fn read_message_with_timeout<T>(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<T, RpcTransportError>
where
    T: DeserializeOwned,
{
    stream.set_read_timeout(Some(RPC_IO_POLL_INTERVAL))?;
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    let mut length_prefix = [0u8; 4];
    match read_exact_until(stream, &mut length_prefix, deadline) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
            return Err(RpcTransportError::EmptyResponse)
        }
        Err(err) => return Err(err.into()),
    }
    let payload_len = u32::from_le_bytes(length_prefix) as usize;
    if payload_len == 0 {
        return Err(RpcTransportError::EmptyResponse);
    }
    if payload_len > MAX_RPC_MESSAGE_BYTES {
        return Err(RpcTransportError::MessageTooLarge);
    }
    let mut payload = vec![0u8; payload_len];
    read_exact_until(stream, &mut payload, deadline)?;
    serde_json::from_slice(&payload)
        .map_err(|err| RpcTransportError::Serialization(err.to_string()))
}

fn read_exact_until(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "rpc frame exceeded absolute delivery deadline",
            ));
        }
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "rpc peer closed mid-frame",
                ))
            }
            Ok(read) => offset = offset.saturating_add(read),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut TcpStream,
    buffer: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "rpc frame exceeded absolute delivery deadline",
            ));
        }
        match stream.write(&buffer[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "rpc peer stopped accepting frame bytes",
                ))
            }
            Ok(written) => offset = offset.saturating_add(written),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn connect_stream(address: &str) -> Result<TcpStream, RpcTransportError> {
    let mut last_error = None;
    for socket_addr in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&socket_addr, RPC_CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                stream.set_read_timeout(Some(RPC_IO_POLL_INTERVAL))?;
                stream.set_write_timeout(Some(RPC_IO_POLL_INTERVAL))?;
                return Ok(stream);
            }
            Err(err) => last_error = Some(err),
        }
    }

    match last_error {
        Some(err) => Err(err.into()),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rpc address did not resolve to any socket address",
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_debug_redacts_authentication_secrets() {
        let password = RpcClient::with_auth("127.0.0.1:9010", "operator", "do-not-print-password");
        let formatted = format!("{password:?}");
        assert!(!formatted.contains("do-not-print-password"));
        let cookie = RpcClientAuth::Cookie {
            secret: "do-not-print-cookie".into(),
        };
        assert!(!format!("{cookie:?}").contains("do-not-print-cookie"));
    }
    use serde::Deserialize;
    use serde::Serialize;
    use std::net::TcpListener;
    use std::thread;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestMessage {
        value: String,
    }

    #[test]
    fn read_message_parses_length_prefixed_json_frames() {
        let mut payload = Vec::new();
        write_message(
            &mut payload,
            &TestMessage {
                value: String::from("atho"),
            },
        )
        .expect("encode");
        let mut reader = BufReader::new(&payload[..]);
        let message: TestMessage = read_message(&mut reader).expect("decode");
        assert_eq!(
            message,
            TestMessage {
                value: String::from("atho")
            }
        );
    }

    #[test]
    fn read_message_rejects_oversized_frames() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&((MAX_RPC_MESSAGE_BYTES + 1) as u32).to_le_bytes());
        let mut reader = BufReader::new(&payload[..]);
        let err = read_message::<_, TestMessage>(&mut reader).unwrap_err();
        assert!(matches!(err, RpcTransportError::MessageTooLarge));
    }

    #[test]
    fn maximum_raw_block_bytes_fit_json_transport() {
        // JSON encodes each byte as up to three decimal digits plus a comma.
        // This is a transport-expansion test, not a consensus-valid block.
        let bytes = vec![255u8; MAX_BLOCK_SERIALIZED_BYTES];
        let mut frame = Vec::new();
        write_message(&mut frame, &bytes).expect("full raw block JSON fits");
        let decoded: Vec<u8> = read_message(&mut &frame[..]).expect("round trip");
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn read_message_rejects_invalid_json_payloads() {
        let payload = [4u8, 0, 0, 0, 1, 2, 3, 4];
        let mut reader = BufReader::new(&payload[..]);
        let err = read_message::<_, TestMessage>(&mut reader).unwrap_err();
        assert!(matches!(err, RpcTransportError::Serialization(_)));
    }

    #[test]
    fn transport_accepts_messages_larger_than_one_mebibyte() {
        let message = TestMessage {
            value: "a".repeat((1 << 20) + 128),
        };
        let mut payload = Vec::new();
        write_message(&mut payload, &message).expect("encode large payload");
        let mut reader = BufReader::new(&payload[..]);
        let decoded: TestMessage = read_message(&mut reader).expect("decode large payload");
        assert_eq!(decoded, message);
    }

    #[test]
    fn socket_read_deadline_stops_byte_drip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let mut frame = Vec::new();
        write_message(
            &mut frame,
            &TestMessage {
                value: "slow frame".repeat(32),
            },
        )
        .expect("frame");
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect");
            for byte in frame {
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut stream, _) = listener.accept().expect("accept");

        let error =
            read_message_with_timeout::<TestMessage>(&mut stream, Duration::from_millis(70))
                .expect_err("absolute read deadline");
        assert!(matches!(
            error,
            RpcTransportError::Io(ref error) if error.kind() == ErrorKind::TimedOut
        ));
        drop(stream);
        sender.join().expect("sender");
    }

    #[test]
    fn peer_disconnect_classification_excludes_operational_timeouts() {
        let broken_pipe = RpcTransportError::Io(std::io::Error::from(ErrorKind::BrokenPipe));
        let reset = RpcTransportError::Io(std::io::Error::from(ErrorKind::ConnectionReset));
        let timeout = RpcTransportError::Io(std::io::Error::from(ErrorKind::TimedOut));

        assert!(broken_pipe.is_peer_disconnect());
        assert!(reset.is_peer_disconnect());
        assert!(!timeout.is_peer_disconnect());
        assert!(!RpcTransportError::MessageTooLarge.is_peer_disconnect());
    }
}

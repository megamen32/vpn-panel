//! Bounded pre-authentication Telegram witness through a candidate proxy.
//!
//! The codec is pure. Socket and clock access remain in the adapter below.
//! Only the two reviewed literal DCs are contacted; no auth key, login or
//! message is created. Both connections share one absolute deadline.

use crate::{classify_io_error, socks5_connect, ProbeError};
use bez_domain::ErrorClass;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TARGETS: [&str; 2] = ["149.154.167.51", "91.108.56.130"];
const MAX_FRAME: usize = 4096;
const MAX_CONNECT_HEADER: usize = 8192;
const MAX_TIMEOUT_MS: u64 = 10_000;
const REQ_PQ_MULTI: u32 = 0xbe7e8ef1;
const RES_PQ: u32 = 0x05162463;
const VECTOR: u32 = 0x1cb5c415;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyProtocol {
    Socks5,
    HttpConnect,
}

fn protocol_error() -> ProbeError {
    ProbeError::Failed(ErrorClass::Protocol)
}

/// Encode an unencrypted abridged req_pq_multi. Entropy and time are inputs.
fn encode_request(nonce: &[u8; 16], message_id: u64) -> [u8; 42] {
    let mut request = [0; 42];
    request[0] = 0xef;
    request[1] = 10;
    request[10..18].copy_from_slice(&(message_id & !3).to_le_bytes());
    request[18..22].copy_from_slice(&20_u32.to_le_bytes());
    request[22..26].copy_from_slice(&REQ_PQ_MULTI.to_le_bytes());
    request[26..].copy_from_slice(nonce);
    request
}

/// Validate the length before allocating a response buffer.
fn decode_frame_length(prefix: &[u8]) -> Result<usize, ProbeError> {
    let words = match prefix {
        [first @ 1..=126] => usize::from(*first),
        [127, a, b, c] => usize::from(*a) | (usize::from(*b) << 8) | (usize::from(*c) << 16),
        _ => return Err(protocol_error()),
    };
    let bytes = words.checked_mul(4).ok_or_else(protocol_error)?;
    if !(20..=MAX_FRAME).contains(&bytes) {
        return Err(protocol_error());
    }
    Ok(bytes)
}

/// Validate the complete unencrypted envelope and all resPQ TL fields.
fn validate_response(payload: &[u8], nonce: &[u8; 16]) -> Result<(), ProbeError> {
    if !(20..=MAX_FRAME).contains(&payload.len()) {
        return Err(protocol_error());
    }
    let auth_key_id = u64::from_le_bytes(payload[..8].try_into().unwrap());
    let message_id = u64::from_le_bytes(payload[8..16].try_into().unwrap());
    let size = u32::from_le_bytes(payload[16..20].try_into().unwrap()) as usize;
    if auth_key_id != 0 || message_id % 2 != 1 || size != payload.len() - 20 || size % 4 != 0 {
        return Err(protocol_error());
    }
    let body = &payload[20..];
    if body.len() < 48 || u32::from_le_bytes(body[..4].try_into().unwrap()) != RES_PQ {
        return Err(protocol_error());
    }
    let nonce_difference = body[4..20]
        .iter()
        .zip(nonce)
        .fold(0_u8, |difference, (actual, expected)| {
            difference | (actual ^ expected)
        });
    if nonce_difference != 0 {
        return Err(protocol_error());
    }
    let pq_size = usize::from(body[36]);
    if !(1..=8).contains(&pq_size) {
        return Err(protocol_error());
    }
    let vector_at = 36 + ((1 + pq_size + 3) / 4) * 4;
    if vector_at + 8 > body.len() {
        return Err(protocol_error());
    }
    let constructor = u32::from_le_bytes(body[vector_at..vector_at + 4].try_into().unwrap());
    let count = u32::from_le_bytes(body[vector_at + 4..vector_at + 8].try_into().unwrap()) as usize;
    if constructor != VECTOR
        || !(1..=64).contains(&count)
        || vector_at + 8 + count * 8 != body.len()
    {
        return Err(protocol_error());
    }
    Ok(())
}

fn valid_connect_header(header: &[u8]) -> bool {
    if header.len() > MAX_CONNECT_HEADER || !header.ends_with(b"\r\n\r\n") {
        return false;
    }
    let Some(line_end) = header.windows(2).position(|bytes| bytes == b"\r\n") else {
        return false;
    };
    let mut fields = header[..line_end].split(|byte| *byte == b' ');
    matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) && fields.next() == Some(b"200")
}

fn fresh_request() -> Result<([u8; 42], [u8; 16]), ProbeError> {
    let mut nonce = [0; 16];
    // aws-lc is already the workspace's rustls default provider. Use the
    // configured provider when one exists without changing global TLS state.
    let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider())
        });
    provider
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| ProbeError::Unavailable)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProbeError::Unavailable)?;
    let message_id = ((timestamp.as_nanos() << 32) / 1_000_000_000) as u64;
    Ok((encode_request(&nonce, message_id), nonce))
}

async fn connect_http(mut stream: TcpStream, target: &str) -> Result<TcpStream, ProbeError> {
    let request = format!("CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(classify_io_error)?;
    let mut header = Vec::with_capacity(256);
    // Read exactly through the header. A buffered read must not discard bytes
    // belonging to the tunneled protocol when returning the stream.
    while header.len() < MAX_CONNECT_HEADER {
        let byte = stream.read_u8().await.map_err(classify_io_error)?;
        header.push(byte);
        if header.ends_with(b"\r\n\r\n") {
            return if valid_connect_header(&header) {
                Ok(stream)
            } else {
                Err(protocol_error())
            };
        }
    }
    Err(protocol_error())
}

async fn probe_target(
    endpoint: SocketAddr,
    protocol: ProxyProtocol,
    password: Option<&str>,
    target: &str,
) -> Result<(), ProbeError> {
    let stream = TcpStream::connect(endpoint)
        .await
        .map_err(classify_io_error)?;
    let mut stream = match protocol {
        ProxyProtocol::Socks5 => socks5_connect(stream, target, 443, password).await?,
        ProxyProtocol::HttpConnect => connect_http(stream, target).await?,
    };
    let (request, nonce) = fresh_request()?;
    stream
        .write_all(&request)
        .await
        .map_err(classify_io_error)?;
    let first = stream.read_u8().await.map_err(classify_io_error)?;
    let length = if first == 127 {
        let mut prefix = [127, 0, 0, 0];
        stream
            .read_exact(&mut prefix[1..])
            .await
            .map_err(classify_io_error)?;
        decode_frame_length(&prefix)?
    } else {
        decode_frame_length(&[first])?
    };
    let mut payload = vec![0; length];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(classify_io_error)?;
    validate_response(&payload, &nonce)
}

/// Probe both reviewed DCs through exactly this candidate endpoint.
///
/// The maximum of two sockets, CONNECT negotiation, request writes and full
/// response validation are covered by one absolute monotonic deadline. A
/// failure cancels the other probe and closes both sockets. This function
/// returns evidence only; it never changes a route or restarts a service.
pub async fn probe_proxy(
    endpoint: SocketAddr,
    protocol: ProxyProtocol,
    timeout_ms: u64,
) -> Result<u32, ProbeError> {
    probe_closed_proxy(endpoint, protocol, None, timeout_ms).await
}
/// The same through a SOCKS proxy that may ask for a password.
pub(crate) async fn probe_closed_proxy(
    endpoint: SocketAddr,
    protocol: ProxyProtocol,
    password: Option<&str>,
    timeout_ms: u64,
) -> Result<u32, ProbeError> {
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(protocol_error());
    }
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms);
    tokio::time::timeout_at(deadline, async {
        tokio::try_join!(
            probe_target(endpoint, protocol, password, TARGETS[0]),
            probe_target(endpoint, protocol, password, TARGETS[1]),
        )?;
        Ok::<(), ProbeError>(())
    })
    .await
    .map_err(|_| ProbeError::Timeout)??;
    Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(nonce: &[u8; 16]) -> Vec<u8> {
        let mut body = RES_PQ.to_le_bytes().to_vec();
        body.extend_from_slice(nonce);
        body.extend_from_slice(&[0x73; 16]);
        body.extend_from_slice(&[8, 0x17, 0xed, 0x48, 0x94, 0x1a, 0x08, 0xf9, 0x81, 0, 0, 0]);
        body.extend_from_slice(&VECTOR.to_le_bytes());
        body.extend_from_slice(&1_u32.to_le_bytes());
        body.extend_from_slice(&1234567_u64.to_le_bytes());
        let mut payload = 0_u64.to_le_bytes().to_vec();
        payload.extend_from_slice(&1_u64.to_le_bytes());
        payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
        payload.extend_from_slice(&body);
        payload
    }

    #[test]
    fn pure_codec_requires_complete_matching_res_pq() {
        let nonce = [0x42; 16];
        let request = encode_request(&nonce, 123);
        assert_eq!(&request[..2], &[0xef, 10]);
        assert_eq!(&request[2..10], &[0; 8]);
        assert_eq!(u64::from_le_bytes(request[10..18].try_into().unwrap()), 120);
        assert_eq!(&request[26..], &nonce);
        let valid = response(&nonce);
        assert_eq!(validate_response(&valid, &nonce), Ok(()));
        assert!(validate_response(&valid, &[0; 16]).is_err());
        for len in 0..valid.len() {
            assert!(validate_response(&valid[..len], &nonce).is_err());
        }
        // Every independent envelope/TL condition is enforced.
        for (index, replacement) in [(0, 1), (8, 2), (16, 0), (20, 0), (56, 0), (68, 0), (72, 0)] {
            let mut malformed = valid.clone();
            malformed[index] = replacement;
            assert!(
                validate_response(&malformed, &nonce).is_err(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn frame_length_is_bounded_before_allocation() {
        assert_eq!(decode_frame_length(&[21]), Ok(84));
        assert_eq!(decode_frame_length(&[127, 21, 0, 0]), Ok(84));
        assert_eq!(decode_frame_length(&[127, 0, 4, 0]), Ok(4096));
        for prefix in [
            vec![],
            vec![0],
            vec![128],
            vec![127],
            vec![4],
            vec![127, 1, 4, 0],
            vec![127, 255, 255, 127],
        ] {
            assert!(decode_frame_length(&prefix).is_err());
        }
    }

    #[test]
    fn http_connect_requires_exact_success_status_and_complete_header() {
        assert!(valid_connect_header(
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        ));
        assert!(valid_connect_header(b"HTTP/1.0 200 OK\r\n\r\n"));
        for header in [
            b"HTTP/1.1 2000 Bad\r\n\r\n".as_slice(),
            b"HTTP/1.1 407 Proxy auth\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n",
        ] {
            assert!(!valid_connect_header(header));
        }
    }
}

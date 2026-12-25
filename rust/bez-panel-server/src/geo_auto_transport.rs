//! Fixed loopback GeoAuto status HTTP transport. No arbitrary URL, redirects or proxies.
use crate::geo_auto_status::{self, Failure, Snapshot};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};
const MAX_HEADER: usize = 8192;
const MAX_BODY: usize = 1024 * 1024;
const MAX_WIRE: usize = MAX_BODY + MAX_HEADER + 131072;
const MAX_CHUNKS: usize = 4096;
const OWNER_PORT: u16 = 21181;
pub(crate) const DEADLINE: Duration = Duration::from_millis(1500);
fn find(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes.windows(needle.len()).position(|v| v == needle)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Framing {
    Length(usize),
    Chunked,
    Eof,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Header {
    status: u16,
    framing: Framing,
    end: usize,
}
fn parse_header(bytes: &[u8]) -> Result<Option<Header>, Failure> {
    let Some(mark) = find(bytes, b"\r\n\r\n") else {
        return if bytes.len() > MAX_HEADER {
            Err(Failure::InvalidResponse)
        } else {
            Ok(None)
        };
    };
    let end = mark + 4;
    if end > MAX_HEADER {
        return Err(Failure::InvalidResponse);
    }
    let source = std::str::from_utf8(&bytes[..mark]).map_err(|_| Failure::InvalidResponse)?;
    let mut lines = source.split("\r\n");
    let line = lines.next().ok_or(Failure::InvalidResponse)?;
    let mut parts = line.split_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(Failure::InvalidResponse);
    }
    let status = parts
        .next()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|v| (100..=599).contains(v))
        .ok_or(Failure::InvalidResponse)?;
    if !(200..300).contains(&status) {
        return Ok(Some(Header {
            status,
            framing: Framing::Eof,
            end,
        }));
    }
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Failure::InvalidResponse)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(Failure::InvalidResponse);
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Failure::InvalidResponse);
            }
            length = Some(
                value
                    .parse::<usize>()
                    .ok()
                    .filter(|v| *v <= MAX_BODY)
                    .ok_or(Failure::InvalidResponse)?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(Failure::InvalidResponse);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err(Failure::InvalidResponse);
        }
    }
    if chunked && length.is_some() {
        return Err(Failure::InvalidResponse);
    }
    Ok(Some(Header {
        status,
        framing: if chunked {
            Framing::Chunked
        } else if let Some(n) = length {
            Framing::Length(n)
        } else {
            Framing::Eof
        },
        end,
    }))
}
fn chunk_body(source: &[u8], eof: bool) -> Result<Option<Vec<u8>>, Failure> {
    let mut at = 0usize;
    let mut out = Vec::new();
    let mut chunks = 0;
    loop {
        let rest = &source[at..];
        let Some(line) = find(rest, b"\r\n") else {
            return if rest.len() > 128 || eof {
                Err(Failure::InvalidResponse)
            } else {
                Ok(None)
            };
        };
        if line > 128 {
            return Err(Failure::InvalidResponse);
        }
        let size = std::str::from_utf8(&rest[..line])
            .map_err(|_| Failure::InvalidResponse)?
            .split(';')
            .next()
            .ok_or(Failure::InvalidResponse)?;
        if size.is_empty() || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Failure::InvalidResponse);
        }
        let n = usize::from_str_radix(size, 16).map_err(|_| Failure::InvalidResponse)?;
        at += line + 2;
        if n == 0 {
            let trailer = &source[at..];
            if trailer.starts_with(b"\r\n") {
                return if trailer.len() == 2 {
                    Ok(Some(out))
                } else {
                    Err(Failure::InvalidResponse)
                };
            }
            if let Some(end) = find(trailer, b"\r\n\r\n") {
                return if end + 4 == trailer.len() && end <= MAX_HEADER {
                    Ok(Some(out))
                } else {
                    Err(Failure::InvalidResponse)
                };
            }
            return if trailer.len() > MAX_HEADER || eof {
                Err(Failure::InvalidResponse)
            } else {
                Ok(None)
            };
        }
        chunks += 1;
        if chunks > MAX_CHUNKS || n > MAX_BODY.saturating_sub(out.len()) {
            return Err(Failure::InvalidResponse);
        }
        let end = at
            .checked_add(n)
            .and_then(|i| i.checked_add(2))
            .ok_or(Failure::InvalidResponse)?;
        if end > source.len() {
            return if eof {
                Err(Failure::InvalidResponse)
            } else {
                Ok(None)
            };
        }
        if &source[end - 2..end] != b"\r\n" {
            return Err(Failure::InvalidResponse);
        }
        out.extend_from_slice(&source[at..end - 2]);
        at = end;
    }
}
fn parse_body(header: Header, bytes: &[u8], eof: bool) -> Result<Option<Vec<u8>>, Failure> {
    if !(200..300).contains(&header.status) {
        return Err(Failure::Http(Some(header.status)));
    }
    let body = &bytes[header.end..];
    match header.framing {
        Framing::Length(n) if body.len() == n => Ok(Some(body.to_vec())),
        Framing::Length(n) if body.len() > n || eof => Err(Failure::InvalidResponse),
        Framing::Length(_) => Ok(None),
        Framing::Chunked => chunk_body(body, eof),
        Framing::Eof if body.len() > MAX_BODY => Err(Failure::InvalidResponse),
        Framing::Eof if eof => Ok(Some(body.to_vec())),
        Framing::Eof => Ok(None),
    }
}
fn remaining(deadline: Instant) -> Result<Duration, Failure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Failure::Timeout)
}
fn io_failure(error: io::Error, body: bool) -> Failure {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Failure::Timeout
    } else if body {
        Failure::InvalidResponse
    } else {
        Failure::Unreachable
    }
}
pub(crate) fn request_json_from(
    addr: SocketAddrV4,
    request: &[u8],
    timeout: Duration,
) -> Result<serde_json::Value, Failure> {
    if *addr.ip() != Ipv4Addr::LOCALHOST {
        return Err(Failure::Unreachable);
    }
    let deadline = Instant::now() + timeout;
    let mut tcp = TcpStream::connect_timeout(&SocketAddr::V4(addr), remaining(deadline)?)
        .map_err(|e| io_failure(e, false))?;
    if request.is_empty() || request.len() > 32768 {
        return Err(Failure::InvalidResponse);
    }
    let mut written = 0;
    while written < request.len() {
        tcp.set_write_timeout(Some(remaining(deadline)?))
            .map_err(|e| io_failure(e, false))?;
        let n = tcp
            .write(&request[written..])
            .map_err(|e| io_failure(e, false))?;
        if n == 0 {
            return Err(Failure::Unreachable);
        }
        written += n;
    }
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    let mut header = None;
    loop {
        tcp.set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| io_failure(e, header.is_some()))?;
        let n = tcp
            .read(&mut buffer)
            .map_err(|e| io_failure(e, header.is_some()))?;
        if bytes.len().saturating_add(n) > MAX_WIRE {
            return Err(Failure::InvalidResponse);
        }
        bytes.extend_from_slice(&buffer[..n]);
        if header.is_none() {
            header = parse_header(&bytes)?
        }
        if let Some(h) = header {
            if let Some(body) = parse_body(h, &bytes, n == 0)? {
                // One bounded body only; no source IDs survive the strict DTO.
                let json: serde_json::Value =
                    serde_json::from_slice(&body).map_err(|_| Failure::InvalidResponse)?;
                remaining(deadline)?;
                return Ok(json);
            }
        } else if n == 0 {
            return Err(Failure::Unreachable);
        }
        if n == 0 {
            return Err(Failure::InvalidResponse);
        }
    }
}
pub(crate) fn fetch_from(addr: SocketAddrV4, timeout: Duration) -> Result<Snapshot, Failure> {
    let request=format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",addr.port());
    let json = request_json_from(addr, request.as_bytes(), timeout)?;
    geo_auto_status::parse(&json).ok_or(Failure::InvalidResponse)
}
pub(crate) fn fetch_owner(timeout: Duration) -> Result<Snapshot, Failure> {
    fetch_from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, OWNER_PORT), timeout)
}

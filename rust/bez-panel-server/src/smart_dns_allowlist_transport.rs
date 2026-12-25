//! Same-host HTTP client for the existing Go allow-list owner. No shadow data or retries.
use crate::{
    geo_auto_status::Failure, geo_auto_transport::request_json_from,
    smart_dns_allowlist_contract::Command,
};
use serde_json::Value;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};
pub(crate) const OWNER_BASE: &str = "http://127.0.0.1:8053";
pub(crate) const DEADLINE: Duration = Duration::from_secs(8);
fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 4096 && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
fn request_bytes(addr: SocketAddrV4, token: &str, cmd: &Command) -> Result<Vec<u8>, Failure> {
    if *addr.ip() != Ipv4Addr::LOCALHOST || !valid_token(token) {
        return Err(Failure::InvalidResponse);
    }
    let (method, path, body) = cmd.wire();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    if path.len() > 16 * 1024 || body.len() > 16 * 1024 || path.bytes().any(|b| b <= 32 || b >= 127)
    {
        return Err(Failure::InvalidResponse);
    }
    let mut headers=format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Edge-Auth-Token: {token}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",addr.port());
    if method == "POST" {
        headers.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ))
    }
    headers.push_str("\r\n");
    headers.push_str(&body);
    Ok(headers.into_bytes())
}
fn send_to(
    addr: SocketAddrV4,
    token: &str,
    cmd: &Command,
    deadline: Duration,
) -> Result<Value, Failure> {
    let start = Instant::now();
    let bytes = request_bytes(addr, token, cmd)?;
    let remain = deadline
        .checked_sub(start.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(Failure::Timeout)?;
    request_json_from(addr, &bytes, remain)
}
#[derive(Clone)]
pub(crate) struct AllowlistOwner {
    token: Option<Arc<str>>,
}
impl AllowlistOwner {
    pub(crate) fn from_environment() -> io::Result<Self> {
        let bad = || io::Error::other("invalid local SmartDNS allow-list owner configuration");
        let raw = match std::env::var("SMART_DNS_URL") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => String::new(),
            Err(_) => return Err(bad()),
        };
        let base = if raw.is_empty() {
            OWNER_BASE
        } else {
            raw.strip_suffix('/').unwrap_or(&raw)
        };
        if base != OWNER_BASE {
            return Err(bad());
        }
        let token = match std::env::var("SMART_DNS_TOKEN") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => String::new(),
            Err(_) => return Err(bad()),
        };
        if token.is_empty() {
            return Ok(Self { token: None });
        }
        if !valid_token(&token) {
            return Err(bad());
        }
        Ok(Self {
            token: Some(Arc::from(token)),
        })
    }
    pub(crate) fn is_configured(&self) -> bool {
        self.token.is_some()
    }
    pub(crate) async fn request(&self, command: Command) -> Result<(Command, Value), Failure> {
        let token = self.token.clone().ok_or(Failure::Unreachable)?;
        let start = Instant::now();
        let task = tokio::task::spawn_blocking(move || {
            let remain = DEADLINE
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or(Failure::Timeout)?;
            let value = send_to(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8053),
                &token,
                &command,
                remain,
            )?;
            Ok((command, value))
        });
        match tokio::time::timeout(DEADLINE, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(Failure::Unreachable),
            Err(_) => Err(Failure::Timeout),
        }
    }
}
#[cfg(test)]
#[path = "smart_dns_allowlist_transport_tests.rs"]
mod tests;

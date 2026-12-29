//! Probe contracts. Executors are adapters; scheduling remains bounded in the runtime.

use async_trait::async_trait;
use bez_domain::{CandidateId, ErrorClass, NetworkContext, ProbeKind, ProbeObservation};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;

pub mod telegram_mtproto;
pub mod xray_config;

pub use bez_core::probe_plan as macos_plan;
pub use bez_core::probe_plan::ProbeSpec;
pub use macos_plan::{auto_groups, MacosProbeConfig};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeRequest {
    pub spec: ProbeSpec,
    pub network: NetworkContext,
    pub generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ProbeError {
    #[error("incomplete HTTP body")]
    IncompleteBody,
    #[error("probe timed out")]
    Timeout,
    #[error("probe failed: {0:?}")]
    Failed(ErrorClass),
    #[error("probe adapter unavailable")]
    Unavailable,
}

impl ProbeError {
    pub fn error_class(&self) -> ErrorClass {
        match self {
            Self::IncompleteBody => ErrorClass::Protocol,
            Self::Timeout => ErrorClass::Timeout,
            Self::Failed(class) => *class,
            Self::Unavailable => ErrorClass::Unknown,
        }
    }
}

#[async_trait]
pub trait ProbeExecutor: Send + Sync {
    async fn execute(&self, request: ProbeRequest) -> Result<ProbeObservation, ProbeError>;
}

/// Where the client leaves the password of the engine's proxies for the
/// programs it starts. Only Android has one.
pub const PASSWORD: &str = "BEZ_PROXY_PASSWORD";

/// A real bounded probe adapter for the local Xray SOCKS inputs.
///
/// The map is supplied by the owning runtime because candidate names and
/// inbound ports are deployment data. The adapter owns only outbound probe
/// sockets. It never writes Xray configuration or changes a route.
#[derive(Clone)]
pub struct SocksProbeExecutor {
    endpoints: Arc<BTreeMap<CandidateId, SocketAddr>>,
    xray_config: Option<std::path::PathBuf>,
    password: Option<Arc<str>>,
    tls: TlsConnector,
}

impl SocksProbeExecutor {
    pub fn from_env() -> Result<Self, ProbeError> {
        if let Some(path) = std::env::var_os("BEZ_XRAY_CONFIG") {
            return Self::from_xray_config(path.into());
        }
        let raw = std::env::var("BEZ_SOCKS_ENDPOINTS").map_err(|_| ProbeError::Unavailable)?;
        let values: BTreeMap<String, String> =
            serde_json::from_str(&raw).map_err(|_| ProbeError::Failed(ErrorClass::Protocol))?;
        let endpoints = values
            .into_iter()
            .map(|(candidate, address)| {
                address
                    .parse::<SocketAddr>()
                    .map(|socket| (candidate, socket))
                    .map_err(|_| ProbeError::Failed(ErrorClass::Protocol))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Self::new(endpoints)
    }

    pub fn from_xray_config(path: std::path::PathBuf) -> Result<Self, ProbeError> {
        let mut executor = Self::new(xray_config::read_probe_map(&path)?)?;
        executor.xray_config = Some(path);
        Ok(executor)
    }

    pub fn candidate_ids(&self) -> Vec<CandidateId> {
        self.endpoints.keys().cloned().collect()
    }

    pub fn new(endpoints: BTreeMap<CandidateId, SocketAddr>) -> Result<Self, ProbeError> {
        if endpoints.is_empty() {
            return Err(ProbeError::Unavailable);
        }
        let mut roots = RootCertStore::empty();
        roots.extend(TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            endpoints: Arc::new(endpoints),
            xray_config: None,
            password: std::env::var(PASSWORD).ok().map(Arc::from),
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    /// HTTP headers and a bounded response sample through the candidate's dedicated SOCKS lane.
    /// The caller receives the status so denial responses cannot become healthy.
    pub async fn probe_http(
        &self,
        candidate: &str,
        target: &str,
        timeout_ms: u64,
    ) -> Result<(u16, u32), ProbeError> {
        let target_url =
            Url::parse(target).map_err(|_| ProbeError::Failed(ErrorClass::Protocol))?;
        if !matches!(target_url.scheme(), "http" | "https")
            || target_url.host_str().is_none()
            || !target_url.username().is_empty()
            || target_url.password().is_some()
            || !(1..=30_000).contains(&timeout_ms)
        {
            return Err(ProbeError::Failed(ErrorClass::Protocol));
        }
        let request = ProbeRequest {
            spec: ProbeSpec {
                candidate: candidate.to_owned(),
                kind: ProbeKind::Http,
                target: target.to_owned(),
                timeout_ms,
                network_fingerprint: "diagnostic".to_owned(),
            },
            network: NetworkContext {
                kind: bez_domain::NetworkKind::Unknown,
                interface: String::new(),
                fingerprint: "diagnostic".to_owned(),
                mtu: None,
                ipv6: false,
            },
            generation: 0,
        };
        tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            self.http_request(&request),
        )
        .await
        .map_err(|_| ProbeError::Timeout)?
    }

    fn candidate_endpoint(&self, candidate: &str) -> Result<SocketAddr, ProbeError> {
        // Xray allocates new canary ports whenever its config is rebuilt.
        // Resolve the actual route before every probe instead of retaining a
        // potentially stale address which may now belong to another listener.
        if let Some(path) = &self.xray_config {
            xray_config::read_probe_map(path)?.get(candidate).copied()
        } else {
            self.endpoints.get(candidate).copied()
        }
        .ok_or(ProbeError::Unavailable)
    }

    /// Both reviewed Telegram DCs through one candidate, under one deadline.
    pub async fn probe_telegram(
        &self,
        candidate: &str,
        timeout_ms: u64,
    ) -> Result<u32, ProbeError> {
        telegram_mtproto::probe_closed_proxy(
            self.candidate_endpoint(candidate)?,
            telegram_mtproto::ProxyProtocol::Socks5,
            self.password.as_deref(),
            timeout_ms,
        )
        .await
    }

    async fn connect_target(&self, candidate: &str, target: &Url) -> Result<TcpStream, ProbeError> {
        let proxy = self.candidate_endpoint(candidate)?;
        let stream = TcpStream::connect(proxy).await.map_err(classify_io_error)?;
        let host = target
            .host_str()
            .ok_or(ProbeError::Failed(ErrorClass::Protocol))?;
        let port = target
            .port_or_known_default()
            .ok_or(ProbeError::Failed(ErrorClass::Protocol))?;
        socks5_connect(stream, host, port, self.password.as_deref()).await
    }

    async fn http_request(&self, request: &ProbeRequest) -> Result<(u16, u32), ProbeError> {
        let target = Url::parse(&request.spec.target)
            .map_err(|_| ProbeError::Failed(ErrorClass::Protocol))?;
        let started = std::time::Instant::now();
        let stream = self
            .connect_target(&request.spec.candidate, &target)
            .await?;
        let host = target
            .host_str()
            .ok_or(ProbeError::Failed(ErrorClass::Protocol))?;
        let path = &target[url::Position::BeforePath..url::Position::AfterQuery];
        let request_bytes = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bez-rust-probe/1\r\nConnection: close\r\n\r\n"
        );
        let response = if target.scheme() == "https" {
            let server_name = ServerName::try_from(host.to_owned())
                .map_err(|_| ProbeError::Failed(ErrorClass::TlsHandshake))?;
            let mut tls = self
                .tls
                .connect(server_name, stream)
                .await
                .map_err(|_| ProbeError::Failed(ErrorClass::TlsHandshake))?;
            write_and_read_status(&mut tls, request_bytes.as_bytes()).await?
        } else {
            let mut plain = stream;
            write_and_read_status(&mut plain, request_bytes.as_bytes()).await?
        };
        Ok((
            response,
            started.elapsed().as_millis().min(u32::MAX as u128) as u32,
        ))
    }
}

#[async_trait]
impl ProbeExecutor for SocksProbeExecutor {
    async fn execute(&self, request: ProbeRequest) -> Result<ProbeObservation, ProbeError> {
        let started = std::time::Instant::now();
        let ok = match request.spec.kind {
            ProbeKind::Tcp => {
                let target = Url::parse(&request.spec.target)
                    .map_err(|_| ProbeError::Failed(ErrorClass::Protocol))?;
                let _ = self
                    .connect_target(&request.spec.candidate, &target)
                    .await?;
                true
            }
            ProbeKind::Tls | ProbeKind::Http | ProbeKind::CodexUpload => {
                let (status, _) = self.http_request(&request).await?;
                matches!(status, 200..=499)
            }
            ProbeKind::TelegramMtproto => {
                if request.spec.target != "telegram" {
                    return Err(ProbeError::Failed(ErrorClass::Protocol));
                }
                self.probe_telegram(&request.spec.candidate, request.spec.timeout_ms)
                    .await?;
                true
            }
        };
        Ok(ProbeObservation {
            candidate: request.spec.candidate,
            network_fingerprint: request.spec.network_fingerprint,
            kind: request.spec.kind,
            round_id: 0,
            round_total: 0,
            ok,
            latency_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
            error: None,
            observed_at_ms: 0,
            generation: request.generation,
        })
    }
}

/// The name and the password as a SOCKS server wants them.
fn socks5_account(user: &str, password: &str) -> Option<Vec<u8>> {
    let field = |text: &str| Some([&[u8::try_from(text.len()).ok()?], text.as_bytes()].concat());
    Some([vec![1], field(user)?, field(password)?].concat())
}
/// Sends the words and accepts only this answer.
async fn socks5_say(
    stream: &mut TcpStream,
    words: &[u8],
    expected: [u8; 2],
) -> Result<(), ProbeError> {
    stream.write_all(words).await.map_err(classify_io_error)?;
    let mut answer = [0_u8; 2];
    stream
        .read_exact(&mut answer)
        .await
        .map_err(classify_io_error)?;
    (answer == expected)
        .then_some(())
        .ok_or(ProbeError::Failed(ErrorClass::Protocol))
}
async fn socks5_connect(
    mut stream: TcpStream,
    host: &str,
    port: u16,
    password: Option<&str>,
) -> Result<TcpStream, ProbeError> {
    if let Some(password) = password {
        let account = socks5_account(bez_core::policy::own_entrances::USER, password)
            .ok_or(ProbeError::Failed(ErrorClass::Protocol))?;
        socks5_say(&mut stream, &[5, 1, 2], [5, 2]).await?;
        socks5_say(&mut stream, &account, [1, 0]).await?;
    } else {
        socks5_say(&mut stream, &[5, 1, 0], [5, 0]).await?;
    }
    let host_bytes = host.as_bytes();
    if host_bytes.len() > u8::MAX as usize {
        return Err(ProbeError::Failed(ErrorClass::Protocol));
    }
    let mut connect = vec![5, 1, 0, 3, host_bytes.len() as u8];
    connect.extend_from_slice(host_bytes);
    connect.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&connect)
        .await
        .map_err(classify_io_error)?;
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(classify_io_error)?;
    if header[1] != 0 {
        return Err(ProbeError::Failed(ErrorClass::ConnectionRefused));
    }
    let address_len = match header[3] {
        1 => 4,
        3 => {
            let mut length = [0_u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .map_err(classify_io_error)?;
            length[0] as usize
        }
        4 => 16,
        _ => return Err(ProbeError::Failed(ErrorClass::Protocol)),
    };
    let mut remainder = vec![0_u8; address_len + 2];
    stream
        .read_exact(&mut remainder)
        .await
        .map_err(classify_io_error)?;
    Ok(stream)
}

async fn write_and_read_status<S>(stream: &mut S, request: &[u8]) -> Result<u16, ProbeError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    stream.write_all(request).await.map_err(classify_io_error)?;
    use tokio::io::{AsyncBufReadExt, BufReader};
    // Keep service checks bounded even when the target is a large landing page.
    const BODY_LIMIT: u64 = 32 * 1024;
    let protocol = || ProbeError::Failed(ErrorClass::Protocol);
    let mut input = BufReader::new(stream).take(16 * 1024);
    let mut line = Vec::new();
    input
        .read_until(b'\n', &mut line)
        .await
        .map_err(classify_io_error)?;
    let status = std::str::from_utf8(&line)
        .ok()
        .and_then(|s| s.split_ascii_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (200..600).contains(s))
        .ok_or(ProbeError::Failed(ErrorClass::HttpStatus))?;
    let mut length = None;
    let mut chunked = false;
    loop {
        line.clear();
        input
            .read_until(b'\n', &mut line)
            .await
            .map_err(classify_io_error)?;
        if line == b"\r\n" {
            break;
        }
        if !line.ends_with(b"\r\n") {
            return Err(protocol());
        }
        if let Some(i) = line.iter().position(|b| *b == b':') {
            let (name, value) = (&line[..i], &line[i + 1..]);
            if name.eq_ignore_ascii_case(b"content-length") {
                length = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| protocol())?
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| protocol())?,
                );
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                chunked = value.windows(7).any(|s| s.eq_ignore_ascii_case(b"chunked"));
            }
        }
    }
    if status == 204 || status == 304 {
        return Ok(status);
    }
    let mut body = input.into_inner().take(BODY_LIMIT + 8192);
    let mut remaining = BODY_LIMIT;
    while remaining > 0 {
        let size = if chunked {
            line.clear();
            body.read_until(b'\n', &mut line)
                .await
                .map_err(classify_io_error)?;
            if !line.ends_with(b"\n") {
                return Err(ProbeError::IncompleteBody);
            }
            let raw = line.strip_suffix(b"\r\n").ok_or_else(protocol)?;
            let hex = raw.split(|b| *b == b';').next().ok_or_else(protocol)?;
            let n = u64::from_str_radix(std::str::from_utf8(hex).map_err(|_| protocol())?, 16)
                .map_err(|_| protocol())?;
            if n == 0 {
                break;
            }
            n
        } else {
            length.unwrap_or(BODY_LIMIT)
        };
        let expected = size.min(remaining);
        let got = tokio::io::copy(&mut (&mut body).take(expected), &mut tokio::io::sink())
            .await
            .map_err(classify_io_error)?;
        if got < expected && (chunked || length.is_some()) {
            return Err(ProbeError::IncompleteBody);
        }
        if !chunked || got == remaining {
            break;
        }
        remaining -= got;
        let mut end = [0; 2];
        body.read_exact(&mut end)
            .await
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::UnexpectedEof => ProbeError::IncompleteBody,
                _ => classify_io_error(error),
            })?;
        if end != *b"\r\n" {
            return Err(protocol());
        }
    }
    Ok(status)
}

fn classify_io_error(error: std::io::Error) -> ProbeError {
    if error.kind() == std::io::ErrorKind::TimedOut {
        ProbeError::Timeout
    } else if error.kind() == std::io::ErrorKind::ConnectionRefused {
        ProbeError::Failed(ErrorClass::ConnectionRefused)
    } else {
        ProbeError::Failed(ErrorClass::Unknown)
    }
}

pub fn candidate_probe_specs(
    candidate: &CandidateId,
    network: &NetworkContext,
    kinds: &[ProbeKind],
) -> Vec<ProbeSpec> {
    kinds
        .iter()
        .copied()
        .map(|kind| ProbeSpec {
            candidate: candidate.clone(),
            kind,
            target: match kind {
                ProbeKind::Tcp | ProbeKind::Tls => "https://api.openai.com/".into(),
                ProbeKind::Http => "https://api.openai.com/v1/models".into(),
                ProbeKind::CodexUpload => "https://chatgpt.com/backend-api/codex/responses".into(),
                ProbeKind::TelegramMtproto => "telegram".into(),
            },
            timeout_ms: match kind {
                ProbeKind::CodexUpload => 10_000,
                ProbeKind::TelegramMtproto => 8_000,
                _ => 4_000,
            },
            network_fingerprint: network.fingerprint.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::net::TcpListener;

    #[test]
    fn probe_plan_is_bounded_by_requested_kinds() {
        let network = NetworkContext {
            kind: bez_domain::NetworkKind::Cellular4g,
            interface: "wwan0".into(),
            fingerprint: "4g".into(),
            mtu: Some(1420),
            ipv6: false,
        };
        let specs = candidate_probe_specs(
            &"us-a".to_string(),
            &network,
            &[ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::CodexUpload],
        );
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[2].timeout_ms, 10_000);
    }

    #[tokio::test]
    async fn socks_executor_performs_real_tcp_probe_without_route_changes() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock socks");
        let address = listener.local_addr().expect("mock address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept socks client");
            let mut greeting = [0_u8; 3];
            stream
                .read_exact(&mut greeting)
                .await
                .expect("read greeting");
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.expect("write method");

            let mut header = [0_u8; 5];
            stream
                .read_exact(&mut header)
                .await
                .expect("read connect header");
            assert_eq!(header[..4], [5, 1, 0, 3]);
            let mut host = vec![0_u8; header[4] as usize + 2];
            stream
                .read_exact(&mut host)
                .await
                .expect("read connect target");
            assert_eq!(&host[..header[4] as usize], b"example.com");
            assert_eq!(&host[header[4] as usize..], &[1, 187]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .expect("write connect response");
        });

        let mut endpoints = BTreeMap::new();
        endpoints.insert("candidate-a".to_owned(), address);
        let executor = SocksProbeExecutor::new(endpoints).expect("executor");
        let network = NetworkContext {
            kind: bez_domain::NetworkKind::Wired,
            interface: "lo".into(),
            fingerprint: "test-network".into(),
            mtu: None,
            ipv6: false,
        };
        let request = ProbeRequest {
            spec: ProbeSpec {
                candidate: "candidate-a".into(),
                kind: ProbeKind::Tcp,
                target: "https://example.com".into(),
                timeout_ms: 1000,
                network_fingerprint: network.fingerprint.clone(),
            },
            network,
            generation: 3,
        };
        let observation = executor.execute(request).await.expect("tcp probe");
        assert!(observation.ok);
        assert_eq!(observation.generation, 3);
        server.await.expect("mock socks server");
    }

    #[tokio::test]
    async fn a_closed_proxy_gets_the_name_and_the_password() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0_u8; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            stream.write_all(&[5, 2]).await.unwrap();
            let mut account = [0_u8; 12];
            stream.read_exact(&mut account).await.unwrap();
            assert_eq!(&account, b"\x01\x03bez\x06secret");
            stream.write_all(&[1, 0]).await.unwrap();
            let mut request = [0_u8; 16];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(address).await.unwrap();
        socks5_connect(stream, "a.example", 443, Some("secret"))
            .await
            .unwrap();
        server.await.unwrap();
    }
}

#[cfg(test)]
mod desktop_diagnostic_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn diagnostic_http_has_a_real_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let executor = SocksProbeExecutor::new(BTreeMap::from([(
            "candidate".into(),
            listener.local_addr().unwrap(),
        )]))
        .unwrap();
        let result = executor
            .probe_http("candidate", "https://example.com/", 20)
            .await;
        assert_eq!(result, Err(ProbeError::Timeout));
    }

    #[tokio::test]
    async fn incomplete_reply_does_not_pass_as_a_healthy_route() {
        for (data, error) in [
            (
                &b"HTTP/1.1 200 OK\r\n"[..],
                ProbeError::Failed(ErrorClass::Protocol),
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabc",
                ProbeError::IncompleteBody,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                ProbeError::IncompleteBody,
            ),
        ] {
            let (mut client, mut peer) = tokio::io::duplex(128);
            peer.write_all(data).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(
                write_and_read_status(&mut client, b"GET / HTTP/1.1\r\n\r\n").await,
                Err(error)
            );
        }
    }

    #[tokio::test]
    async fn payload_progress_is_required_but_large_downloads_are_bounded() {
        for data in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ] {
            let (mut client, mut peer) = tokio::io::duplex(128);
            peer.write_all(data).await.unwrap();
            assert_eq!(
                write_and_read_status(&mut client, b"GET / HTTP/1.1\r\n\r\n").await,
                Ok(200)
            );
        }
        let (mut client, mut peer) = tokio::io::duplex(65536);
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 119823\r\n\r\n")
            .await
            .unwrap();
        peer.write_all(&[0; 15269]).await.unwrap();
        let reply = write_and_read_status(&mut client, b"GET / HTTP/1.1\r\n\r\n");
        tokio::pin!(reply);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut reply)
                .await
                .is_err()
        );
        peer.write_all(&[0; 32768 - 15269]).await.unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), reply)
                .await
                .unwrap(),
            Ok(200)
        );
    }

    #[tokio::test]
    async fn diagnostic_http_preserves_rejection_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let executor = SocksProbeExecutor::new(BTreeMap::from([(
            "candidate".into(),
            listener.local_addr().unwrap(),
        )]))
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            let mut hello = [0_u8; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0_u8; 5];
            stream.read_exact(&mut request).await.unwrap();
            let mut destination = vec![0; request[4] as usize + 2];
            stream.read_exact(&mut destination).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let mut body = [0_u8; 512];
            assert!(stream.read(&mut body).await.unwrap() > 0);
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let (status, elapsed) = executor
            .probe_http("candidate", "http://example.com/", 1000)
            .await
            .unwrap();
        assert_eq!(status, 403);
        assert!(elapsed >= 100, "SOCKS and target delay must both count");
        server.await.unwrap();
    }
}

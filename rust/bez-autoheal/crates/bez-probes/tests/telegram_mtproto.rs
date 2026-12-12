use bez_domain::{ErrorClass, NetworkContext, NetworkKind, ProbeKind};
use bez_probes::{ProbeError, ProbeExecutor, ProbeRequest, ProbeSpec, SocksProbeExecutor};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy)]
enum Mode {
    Valid,
    TcpOnly,
    WrongNonce,
    Oversized,
    Malformed,
    Partial,
    StallHandshake,
}

#[derive(Clone, Debug)]
struct Seen {
    host: String,
    port: u16,
    nonce: [u8; 16],
}

async fn serve_socks(mut stream: TcpStream, mode: Mode, seen: Arc<Mutex<Vec<Seen>>>) {
    let mut greeting = [0; 3];
    if stream.read_exact(&mut greeting).await.is_err() {
        return;
    }
    assert_eq!(greeting, [5, 1, 0]);
    if matches!(mode, Mode::StallHandshake) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        return;
    }
    if stream.write_all(&[5, 0]).await.is_err() {
        return;
    }
    let mut header = [0; 5];
    if stream.read_exact(&mut header).await.is_err() {
        return;
    }
    assert_eq!(header[..4], [5, 1, 0, 3]);
    let mut target = vec![0; header[4] as usize + 2];
    if stream.read_exact(&mut target).await.is_err() {
        return;
    }
    let host = String::from_utf8(target[..header[4] as usize].to_vec()).unwrap();
    let port = u16::from_be_bytes(target[header[4] as usize..].try_into().unwrap());
    assert!(matches!(host.as_str(), "149.154.167.51" | "91.108.56.130"));
    assert_eq!(port, 443);
    if stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .is_err()
    {
        return;
    }
    respond(stream, mode, seen, host, port).await;
}

async fn respond(
    mut stream: TcpStream,
    mode: Mode,
    seen: Arc<Mutex<Vec<Seen>>>,
    host: String,
    port: u16,
) {
    let mut request = [0; 42];
    if stream.read_exact(&mut request).await.is_err() {
        return;
    }
    assert_eq!(&request[..2], &[0xef, 10]);
    assert_eq!(&request[2..10], &[0; 8]);
    assert_eq!(
        u64::from_le_bytes(request[10..18].try_into().unwrap()) % 4,
        0
    );
    assert_eq!(&request[18..22], &20_u32.to_le_bytes());
    assert_eq!(&request[22..26], &0xbe7e8ef1_u32.to_le_bytes());
    let nonce: [u8; 16] = request[26..42].try_into().unwrap();
    seen.lock().unwrap().push(Seen { host, port, nonce });
    if matches!(mode, Mode::TcpOnly) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        return;
    }
    if matches!(mode, Mode::Oversized) {
        let _ = stream.write_all(&[0x7f, 0xff, 0xff, 0x7f]).await;
        return;
    }
    if matches!(mode, Mode::Malformed) {
        let _ = stream.write_all(&[0]).await;
        return;
    }
    let mut returned_nonce = nonce;
    if matches!(mode, Mode::WrongNonce) {
        returned_nonce[0] ^= 1;
    }
    let mut body = 0x05162463_u32.to_le_bytes().to_vec();
    body.extend_from_slice(&returned_nonce);
    body.extend_from_slice(&[0x73; 16]);
    body.extend_from_slice(&[8, 0x17, 0xed, 0x48, 0x94, 0x1a, 0x08, 0xf9, 0x81, 0, 0, 0]);
    body.extend_from_slice(&0x1cb5c415_u32.to_le_bytes());
    body.extend_from_slice(&1_u32.to_le_bytes());
    body.extend_from_slice(&1234567_u64.to_le_bytes());
    let mut payload = 0_u64.to_le_bytes().to_vec();
    payload.extend_from_slice(&1_u64.to_le_bytes());
    payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
    payload.extend_from_slice(&body);
    let mut frame = vec![(payload.len() / 4) as u8];
    frame.extend_from_slice(&payload);
    if matches!(mode, Mode::Partial) {
        let _ = stream.write_all(&frame[..12]).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    } else {
        let _ = stream.write_all(&frame).await;
    }
}

fn request(timeout_ms: u64) -> ProbeRequest {
    let network = NetworkContext {
        kind: NetworkKind::Wired,
        interface: "lo".into(),
        fingerprint: "telegram-fixture".into(),
        mtu: None,
        ipv6: false,
    };
    ProbeRequest {
        spec: ProbeSpec {
            candidate: "candidate".into(),
            kind: ProbeKind::TelegramMtproto,
            target: "telegram".into(),
            timeout_ms,
            network_fingerprint: network.fingerprint.clone(),
        },
        network,
        generation: 7,
    }
}

async fn fixture(
    mode: Mode,
) -> (
    SocksProbeExecutor,
    Arc<Mutex<Vec<Seen>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let server = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            clients.spawn(serve_socks(stream, mode, recorded.clone()));
        }
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
    });
    let executor =
        SocksProbeExecutor::new(BTreeMap::from([("candidate".into(), endpoint)])).unwrap();
    (executor, seen, server)
}

#[tokio::test]
async fn telegram_stub_must_validate_both_fixed_dcs_through_candidate_socks() {
    let (executor, seen, server) = fixture(Mode::Valid).await;
    let observation = executor.execute(request(1000)).await;
    server.abort();
    let observation = observation.expect("real MTProto witness through candidate");
    assert!(observation.ok);
    assert_eq!(observation.kind, ProbeKind::TelegramMtproto);
    assert_eq!(observation.generation, 7);
    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    let mut hosts: Vec<_> = recorded.iter().map(|value| value.host.as_str()).collect();
    hosts.sort_unstable();
    assert_eq!(hosts, vec!["149.154.167.51", "91.108.56.130"]);
    assert!(recorded.iter().all(|value| value.port == 443));
    assert_ne!(recorded[0].nonce, recorded[1].nonce);
}

#[tokio::test]
async fn tcp_acceptance_is_not_mtproto_health_and_deadline_is_shared() {
    let (executor, _, server) = fixture(Mode::TcpOnly).await;
    let started = Instant::now();
    let result = executor.execute(request(80)).await;
    server.abort();
    assert_eq!(result, Err(ProbeError::Timeout));
    assert!(started.elapsed() < Duration::from_millis(240));
}

#[tokio::test]
async fn invalid_nonce_malformed_and_oversized_frames_fail_closed() {
    for mode in [Mode::WrongNonce, Mode::Malformed, Mode::Oversized] {
        let (executor, _, server) = fixture(mode).await;
        let result = executor.execute(request(1000)).await;
        server.abort();
        assert_eq!(result, Err(ProbeError::Failed(ErrorClass::Protocol)));
    }
}

#[tokio::test]
async fn partial_frame_and_socks_handshake_share_the_same_absolute_deadline() {
    for mode in [Mode::Partial, Mode::StallHandshake] {
        let (executor, _, server) = fixture(mode).await;
        let started = Instant::now();
        let result = executor.execute(request(80)).await;
        server.abort();
        assert_eq!(result, Err(ProbeError::Timeout));
        assert!(started.elapsed() < Duration::from_millis(240));
    }
}

#[tokio::test]
async fn unsupported_target_and_invalid_deadlines_fail_before_network() {
    let (executor, seen, server) = fixture(Mode::Valid).await;
    for limit in [0, 10_001, u64::MAX] {
        let result = executor.execute(request(limit)).await;
        assert_eq!(result, Err(ProbeError::Failed(ErrorClass::Protocol)));
    }
    let mut arbitrary = request(100);
    arbitrary.spec.target = "https://example.com".into();
    assert_eq!(
        executor.execute(arbitrary).await,
        Err(ProbeError::Failed(ErrorClass::Protocol))
    );
    assert!(seen.lock().unwrap().is_empty());
    server.abort();
}

use bez_probes::telegram_mtproto::{probe_proxy, ProxyProtocol};

#[derive(Clone, Copy)]
enum HttpMode {
    Witness(Mode),
    AuthRequired,
    OversizedHeader,
    SlowHeader,
    OneBadDc,
}

async fn http_fixture(
    mode: HttpMode,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<Seen>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let server = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let seen = recorded.clone();
            clients.spawn(async move {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") && header.len() < 512 {
                    let Ok(byte) = stream.read_u8().await else {
                        return;
                    };
                    header.push(byte);
                }
                let header = String::from_utf8(header).unwrap();
                let target = header.split_whitespace().nth(1).unwrap();
                let host = target.strip_suffix(":443").unwrap().to_owned();
                assert!(matches!(host.as_str(), "149.154.167.51" | "91.108.56.130"));
                assert!(header.starts_with(&format!("CONNECT {host}:443 HTTP/1.1\r\n")));
                assert!(header.contains(&format!("Host: {host}:443\r\n")));
                match mode {
                    HttpMode::AuthRequired => {
                        let _ = stream.write_all(b"HTTP/1.1 407 Proxy auth\r\n\r\n").await;
                    }
                    HttpMode::OversizedHeader => {
                        let mut data = b"HTTP/1.1 200 OK\r\nLong: ".to_vec();
                        data.extend(vec![b'x'; 8192]);
                        let _ = stream.write_all(&data).await;
                    }
                    HttpMode::SlowHeader => {
                        for byte in b"HTTP/1.1 200 OK\r\n\r\n" {
                            if stream.write_all(&[*byte]).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                    HttpMode::Witness(witness) => {
                        if stream
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        respond(stream, witness, seen, host, 443).await;
                    }
                    HttpMode::OneBadDc => {
                        if stream
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let witness = if host == "91.108.56.130" {
                            Mode::WrongNonce
                        } else {
                            Mode::Valid
                        };
                        respond(stream, witness, seen, host, 443).await;
                    }
                }
            });
        }
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
    });
    (endpoint, seen, server)
}

#[tokio::test]
async fn http_connect_adapter_checks_two_dcs_and_uses_fresh_nonces_without_tls_setup() {
    let (endpoint, seen, server) = http_fixture(HttpMode::Witness(Mode::Valid)).await;
    let result = probe_proxy(endpoint, ProxyProtocol::HttpConnect, 1000).await;
    server.abort();
    assert!(result.is_ok(), "{result:?}");
    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_ne!(recorded[0].host, recorded[1].host);
    assert_ne!(recorded[0].nonce, recorded[1].nonce);
}

#[tokio::test]
async fn one_healthy_dc_does_not_hide_failure_of_the_other() {
    let (endpoint, _, server) = http_fixture(HttpMode::OneBadDc).await;
    let result = probe_proxy(endpoint, ProxyProtocol::HttpConnect, 1000).await;
    server.abort();
    assert_eq!(result, Err(ProbeError::Failed(ErrorClass::Protocol)));
}

#[tokio::test]
async fn http_acceptance_and_bad_connect_headers_cannot_report_healthy() {
    for mode in [HttpMode::AuthRequired, HttpMode::OversizedHeader] {
        let (endpoint, seen, server) = http_fixture(mode).await;
        let result = probe_proxy(endpoint, ProxyProtocol::HttpConnect, 1000).await;
        server.abort();
        assert_eq!(result, Err(ProbeError::Failed(ErrorClass::Protocol)));
        assert!(seen.lock().unwrap().is_empty());
    }
    let (endpoint, _, server) = http_fixture(HttpMode::Witness(Mode::TcpOnly)).await;
    let result = probe_proxy(endpoint, ProxyProtocol::HttpConnect, 80).await;
    server.abort();
    assert_eq!(result, Err(ProbeError::Timeout));
}

#[tokio::test]
async fn http_drip_header_cannot_extend_the_single_deadline() {
    let (endpoint, seen, server) = http_fixture(HttpMode::SlowHeader).await;
    let started = Instant::now();
    let result = probe_proxy(endpoint, ProxyProtocol::HttpConnect, 80).await;
    server.abort();
    assert_eq!(result, Err(ProbeError::Timeout));
    assert!(started.elapsed() < Duration::from_millis(240));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn direct_adapter_rejects_unbounded_timeouts() {
    let endpoint = "127.0.0.1:1".parse().unwrap();
    for protocol in [ProxyProtocol::Socks5, ProxyProtocol::HttpConnect] {
        for limit in [0, 10_001, u64::MAX] {
            assert_eq!(
                probe_proxy(endpoint, protocol, limit).await,
                Err(ProbeError::Failed(ErrorClass::Protocol))
            );
        }
    }
}

use crate::geo_auto_status::{display, Failure};
use crate::geo_auto_transport::fetch_from;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::thread;
use std::time::{Duration, Instant};
fn fixture(response: Vec<u8>, delay: Duration) -> (SocketAddrV4, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 512];
        while !request.windows(4).any(|s| s == b"\r\n\r\n") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
            assert!(request.len() < 4096)
        }
        let req = String::from_utf8(request).unwrap();
        assert!(req.starts_with("GET /status HTTP/1.1\r\n"));
        assert!(req.contains("Accept: application/json\r\n"));
        assert!(req.contains("Connection: close\r\n"));
        assert!(req.contains(&format!("Host: 127.0.0.1:{}\r\n", addr.port())));
        thread::sleep(delay);
        let _ = stream.write_all(&response);
    });
    (addr, handle)
}
fn body() -> Vec<u8> {
    let source: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/geo-auto-status-oracle.json"
    ))
    .unwrap();
    serde_json::to_vec(&source["cases"][0]["input"]).unwrap()
}
fn response(header: &str, body: &[u8]) -> Vec<u8> {
    let mut r = header.as_bytes().to_vec();
    r.extend_from_slice(body);
    r
}
#[test]
fn real_loopback_fixed_get_length_chunked_and_eof() {
    let body = body();
    let length = response(
        &format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()),
        &body,
    );
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for part in body.chunks(31) {
        chunked.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n")
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let eof = response("HTTP/1.0 200 OK\r\n\r\n", &body);
    for output in [length, chunked, eof] {
        let (addr, server) = fixture(output, Duration::ZERO);
        let result = fetch_from(addr, Duration::from_secs(1)).unwrap();
        server.join().unwrap();
        let dto = display(Ok(&result), 1700000000.0, |_| "fixture clock".into()).to_string();
        assert!(!dto.contains("private-") && !dto.contains("DO_NOT_LEAK"));
        assert!(dto.contains("Маршрут готов"));
    }
}
#[test]
fn bounded_failures_no_redirect_and_total_deadline() {
    for (wire, expected) in [
        (
            "HTTP/1.1 404 Not Found\r\nContent-Length: 999999999\r\n\r\n",
            Failure::Http(Some(404)),
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/\r\n\r\n",
            Failure::Http(Some(302)),
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            Failure::InvalidResponse,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{}",
            Failure::InvalidResponse,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            Failure::InvalidResponse,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
            Failure::InvalidResponse,
        ),
    ] {
        let (addr, server) = fixture(wire.as_bytes().to_vec(), Duration::ZERO);
        assert!(matches!(fetch_from(addr,Duration::from_secs(1)),Err(e) if e==expected));
        server.join().unwrap();
    }
    let (addr, server) = fixture(Vec::new(), Duration::from_millis(100));
    let start = Instant::now();
    assert!(matches!(
        fetch_from(addr, Duration::from_millis(25)),
        Err(Failure::Timeout)
    ));
    assert!(start.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    drop(listener);
    assert!(matches!(
        fetch_from(addr, Duration::from_secs(1)),
        Err(Failure::Unreachable)
    ));
    assert!(matches!(
        fetch_from(
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 21181),
            Duration::from_secs(1)
        ),
        Err(Failure::Unreachable)
    ));
}

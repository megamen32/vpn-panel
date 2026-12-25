use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
fn peer(response: &'static [u8]) -> (SocketAddrV4, thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = match l.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    let job = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            b.extend_from_slice(&buf[..n]);
            if let Some(at) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr = std::str::from_utf8(&b[..at]).unwrap();
                let len = hdr
                    .split("\r\n")
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .map(|n| n.parse::<usize>().unwrap())
                    .unwrap_or(0);
                if b.len() == at + 4 + len {
                    break;
                }
            }
        }
        s.write_all(response).unwrap();
        b
    });
    (addr, job)
}
#[test]
fn actual_owned_http_fixture_wire_and_receipts() {
    let cmd = crate::smart_dns_allowlist_contract::plan_add(
        &serde_json::json!({"ip":"192.0.2.1"}),
        "fixture",
    )
    .unwrap();
    let(a,j)=peer(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"ok\":true,\"ip\":\"192.0.2.1\",\"until\":0}");
    let result = send_to(a, "fixture-synthetic", &cmd, Duration::from_secs(1));
    let request = String::from_utf8(j.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /edge-allowlist HTTP/1.1\r\n"));
    assert!(request.contains("X-Edge-Auth-Token: fixture-synthetic\r\n"));
    assert!(request.contains("\"source\":\"panel:fixture\""));
    // Actual framing must be strict. Deliberately wrong length above is rejected.
    assert!(result.is_err());
    let(a,j)=peer(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/must-not-follow\r\nContent-Length: 0\r\n\r\n");
    assert!(send_to(a, "fixture-synthetic", &cmd, Duration::from_secs(1)).is_err());
    j.join().unwrap();
    assert!(request_bytes(a, "bad\r\nInjected: yes", &cmd).is_err());
    assert!(send_to(
        SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 1), 8053),
        "fixture-synthetic",
        &cmd,
        Duration::from_millis(10)
    )
    .is_err());
}
#[test]
fn actual_receipt_success_chunked_or_length() {
    let cmd = crate::smart_dns_allowlist_contract::Command::List;
    let body = b"{\"ok\":true,\"now\":100,\"ttlMs\":1,\"allowed\":[]}";
    let bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body).unwrap()
    )
    .into_bytes();
    let (a, j) = peer(Box::leak(bytes.into_boxed_slice()));
    assert_eq!(
        send_to(a, "fixture-synthetic", &cmd, Duration::from_secs(1)).unwrap()["ok"],
        true
    );
    j.join().unwrap();
}

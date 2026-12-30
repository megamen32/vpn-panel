use super::*;
use bez_platform::adapters::macos_xray::SmartSlots;

/// The daemon itself, when a test has started this program again for it.
#[test]
fn daemon() {
    if std::env::var_os("BEZ_DNS_TEST_PORT").is_some() {
        super::super::execute(&["serve".into()]).unwrap();
    }
}

fn start(config: &serde_json::Value, upstream: u16) -> (std::process::Child, SocketAddr) {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let name = module_path!().split_once("::").unwrap().1;
    let mut worker = Command::new(std::env::current_exe().unwrap())
        .args([&format!("{name}::daemon"), "--exact", "--nocapture"])
        .env("BEZ_DNS_TEST_PORT", upstream.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = worker.stdin.take().unwrap();
    input.write_all(config.to_string().as_bytes()).unwrap();
    drop(input);
    let addr = BufReader::new(worker.stdout.take().unwrap())
        .lines()
        .find_map(|line| line.unwrap().parse().ok())
        .unwrap();
    (worker, addr)
}

#[test]
fn daemon_loopback() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("dns-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let routes = dir.join("routes");
    let listener = UnixListener::bind(&routes).unwrap();
    let snapshot = dir.join("slots");
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04site\x07chatgpt\x03com\0\0\x01\0\x01";
    let mut direct = *query;
    direct[18] = b'b';
    let adapter = std::thread::spawn(move || {
        for ok in [false, true, true] {
            let mut stream = listener.accept().unwrap().0;
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            assert_eq!(line, "198.18.0.1/32\n");
            stream
                .write_all(if ok { b"OK\n" } else { b"NO\n" })
                .unwrap();
        }
    });
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    let fixture = std::thread::spawn(move || {
        let mut peer = BufReader::new(upstream.accept().unwrap().0);
        let mut line = String::new();
        peer.read_line(&mut line).unwrap();
        assert!(line.starts_with("POST /dns-query "));
        while line != "\r\n" {
            line.clear();
            assert!(peer.read_line(&mut line).unwrap() > 0);
        }
        let mut reply = *query;
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(reply, direct);
        reply[2] = 0x81;
        reply[3] = 0x80;
        write!(peer.get_mut(),"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",reply.len()).unwrap();
        peer.get_mut().write_all(&reply).unwrap();
    });
    for first in [true, false] {
        let config = serde_json::json!({"port":0,"snapshot":snapshot,"routes":routes,"policy":{"rules":[["proxy",["chatgpt.com"],[]]]}});
        let (mut worker, addr) = start(&config, port);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0; 512];
        if first {
            udp.send_to(b"bad", addr).unwrap();
            let mut tcp = TcpStream::connect(addr).unwrap();
            tcp.write_all(&[&[0, query.len() as u8][..], query].concat())
                .unwrap();
            assert_eq!(tcp.read(&mut buf).unwrap(), 0);
            assert!(!snapshot.exists());
            udp.send_to(&direct, addr).unwrap();
            assert_eq!(udp.recv(&mut buf).unwrap(), direct.len());
            udp.send_to(query, addr).unwrap();
            let n = udp.recv(&mut buf).unwrap();
            assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        }
        let mut tcp = TcpStream::connect(addr).unwrap();
        udp.send_to(query, addr).unwrap();
        tcp.write_all(&[&[0, query.len() as u8][..], query].concat())
            .unwrap();
        tcp.read_exact(&mut buf[..2]).unwrap();
        let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        tcp.read_exact(&mut buf[..n]).unwrap();
        assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(&buf[n - 4..n], &[198, 18, 0, 1]);
        worker.kill().unwrap();
        worker.wait().unwrap();
        let slots =
            SmartSlots::new(&config["policy"], &fs::read_to_string(&snapshot).unwrap()).unwrap();
        assert_eq!(
            slots.destination([198, 18, 0, 1].into()).unwrap(),
            "site.chatgpt.com"
        );
    }
    fixture.join().unwrap();
    adapter.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

/// A browser start asks hundreds of names at once. The answers of the slow
/// upstream come together, over kept connections, and a name from the rules
/// does not wait for them.
#[test]
fn many_questions_do_not_hold_up_local_answers() {
    use std::io::{BufRead, BufReader};
    use std::sync::atomic::{AtomicUsize, Ordering};
    const QUESTIONS: u8 = 200;
    let dir = std::env::temp_dir().join(format!("dns-many-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    thread::spawn(move || {
        for peer in upstream.incoming() {
            counted.fetch_add(1, Ordering::Relaxed);
            thread::spawn(move || {
                let mut peer = BufReader::new(peer.unwrap());
                loop {
                    let (mut line, mut size) = (String::new(), 0);
                    while line != "\r\n" {
                        line.clear();
                        if peer.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                            size = value.trim().parse().unwrap();
                        }
                    }
                    let mut reply = vec![0; size];
                    peer.read_exact(&mut reply).unwrap();
                    reply[2] = 0x81;
                    thread::sleep(Duration::from_millis(90));
                    write!(peer.get_mut(),"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {size}\r\n\r\n").unwrap();
                    peer.get_mut().write_all(&reply).unwrap();
                }
            });
        }
    });
    let config = serde_json::json!({"port":0,"snapshot":dir.join("slots"),"routes":dir.join("routes"),"policy":{"rules":[]}});
    let (mut worker, addr) = start(&config, port);
    let many = UdpSocket::bind("127.0.0.1:0").unwrap();
    many.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut question = *b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x04site\x07example\x03org\0\0\x01\0\x01";
    let begin = Instant::now();
    for i in 0..QUESTIONS {
        question[1] = i;
        many.send_to(&question, addr).unwrap();
    }
    let local = UdpSocket::bind("127.0.0.1:0").unwrap();
    local
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let probe = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x0dbez-smart-dns\x07invalid\0\0\x01\0\x01";
    let mut buf = [0; 512];
    local.send_to(probe, addr).unwrap();
    let n = local.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[127, 0, 0, 1]);
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < QUESTIONS as usize {
        let n = many.recv(&mut buf).unwrap();
        assert_eq!(n, question.len());
        answered.insert(buf[1]);
    }
    // One at a time they would need 18 seconds.
    assert!(begin.elapsed() < Duration::from_secs(4));
    assert!(connections.load(Ordering::Relaxed) <= WORKERS);
    worker.kill().unwrap();
    worker.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

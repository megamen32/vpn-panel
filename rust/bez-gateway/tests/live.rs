//! The whole supervisor with a real Xray and a made-up panel. Needs root for
//! port 53, so it runs only when asked:
//! BEZ_TEST_XRAY=/path/to/xray cargo test --test live -- --ignored
use bez_gateway::dns;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const LAN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn server(tag: &str, address: &str) -> Value {
    json!({"tag":tag,"protocol":"vless",
        "settings":{"vnext":[{"address":address,"port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":tag,"publicKey":"xSl1cUKxLqGLNFWmLLK8K0kUuGvIgzvCPTvWcHJ6nTk","shortId":"00","fingerprint":"chrome"}}})
}
fn policy(sites: &[&str]) -> Value {
    json!([{"routing":{"balancers":[{"tag":"de","selector":["de-x"]}],
        "rules":[{"domain":sites,"balancerTag":"de"}]}}])
}
fn panel(servers: Value, policy: Value) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            reader.read_line(&mut line).unwrap();
            let mut header = String::from("-");
            while !header.trim().is_empty() {
                header.clear();
                reader.read_line(&mut header).unwrap();
            }
            let body = if line.contains("xray-json") {
                &servers
            } else {
                &policy
            }
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}
fn ask(host: &str) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    socket.connect((LAN, 53)).ok()?;
    socket.send(&dns::question(9, host)).ok()?;
    let mut buffer = [0; 1500];
    let size = socket.recv(&mut buffer).ok()?;
    dns::address(9, &buffer[..size])
}
fn within(seconds: u64, check: impl Fn() -> bool) -> bool {
    let begun = Instant::now();
    while begun.elapsed() < Duration::from_secs(seconds) {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}
fn child_of(parent: u32) -> Option<u32> {
    let path = format!("/proc/{parent}/task/{parent}/children");
    std::fs::read_to_string(path)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[test]
#[ignore = "needs root and BEZ_TEST_XRAY"]
fn takes_an_update_and_survives_a_crash_and_a_hang() {
    let xray = std::env::var("BEZ_TEST_XRAY").expect("BEZ_TEST_XRAY");
    let home = std::env::temp_dir().join(format!("bez-gateway-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(xray, home.join("xray")).unwrap();
    let servers =
        json!({"outbounds":[server("full-de-relay","192.0.2.1"),server("us-reality","192.0.2.2")]});
    let port = panel(
        servers.clone(),
        policy(&["domain:chat.test", "domain:new.test"]),
    );
    let save =
        |name: &str, value: Value| std::fs::write(home.join(name), value.to_string()).unwrap();
    save(
        "settings.json",
        json!({"subscription":format!("http://127.0.0.1:{port}/sub/t")}),
    );
    save(
        "stored.json",
        json!({"servers":servers,"policy":policy(&["domain:chat.test"]),"chosen":[],"resolver":null}),
    );

    let gateway = Command::new(env!("CARGO_BIN_EXE_bez-gateway"))
        .arg("run")
        .env("BEZ_HOME", &home)
        .env("BEZ_LAN", LAN.to_string())
        .env("no_proxy", "127.0.0.1")
        .spawn()
        .unwrap();
    let gateway = Running(gateway);
    let keeper = gateway.0.id();
    let served = || ask("a.chat.test") == Some(LAN);
    assert!(within(20, served), "did not start");
    assert_ne!(ask("new.test"), Some(LAN));
    assert!(within(40, || ask("new.test") == Some(LAN)), "no update");
    // Let the check of the fresh configuration finish: it has its own patience.
    std::thread::sleep(Duration::from_secs(4));
    for signal in [libc::SIGKILL, libc::SIGSTOP] {
        let old = child_of(keeper).unwrap();
        unsafe { libc::kill(old as i32, signal) };
        let replaced = || child_of(keeper).is_some_and(|new| new != old) && served();
        assert!(within(40, replaced), "signal {signal}");
    }
    let engine = child_of(keeper).unwrap();
    drop(gateway);
    let gone = || !std::path::Path::new(&format!("/proc/{engine}/exe")).exists();
    assert!(within(5, gone), "Xray outlived its keeper");
    let _ = std::fs::remove_dir_all(&home);
}

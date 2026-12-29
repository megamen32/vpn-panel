//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='unshare -Urnpf --kill-child timeout 15' cargo test -p bez-platform --test smart_tun -- --ignored
use bez_platform::adapters::macos_xray::prepare_smart_tun;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Command, Stdio},
    time::Duration,
};

#[test]
#[ignore = "run inside unshare -Urn with Xray"]
fn packets() {
    let ip = |args: &str| {
        assert!(Command::new("ip")
            .args(args.split_whitespace())
            .status()
            .unwrap()
            .success())
    };
    assert_eq!(
        std::fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .count(),
        3
    );
    ip("link set lo up");
    ip("link add eth0 type dummy");
    ip("link set eth0 up");
    let mut source = json!({"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":12080,"protocol":"socks"}],"outbounds":[],"routing":{"balancers":[{"tag":"bez-egress-guard-claude","selector":["sticky"]},{"tag":"bez-user-claude","selector":["direct"]}],"rules":[{"type":"field","network":"udp","domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"},{"type":"field","network":"tcp","domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"},{"type":"field","domain":["domain:claude.ai"],"balancerTag":"bez-user-claude"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}});
    let mut no_guard = source.clone();
    no_guard["routing"]["rules"][1] = json!({"type":"field","network":"tcp","domain":["domain:claude.ai"],"outboundTag":"bez-egress-block"});
    assert!(prepare_smart_tun(
        &serde_json::to_vec(&no_guard).unwrap(),
        "eth0",
        &json!(["8.8.4.4"]),
        &[]
    )
    .is_err());
    let mut invalid_guard = source.clone();
    invalid_guard["routing"]["balancers"] = json!([]);
    assert!(prepare_smart_tun(
        &serde_json::to_vec(&invalid_guard).unwrap(),
        "eth0",
        &json!(["8.8.4.4"]),
        &[]
    )
    .is_err());
    let mut ordinary_only = source.clone();
    ordinary_only["routing"]["rules"][1]["balancerTag"] = json!("bez-user-claude");
    ordinary_only["routing"]["balancers"] =
        json!([{"tag":"bez-user-claude","selector":["sticky"]}]);
    assert!(prepare_smart_tun(
        &serde_json::to_vec(&ordinary_only).unwrap(),
        "eth0",
        &json!(["8.8.4.4"]),
        &[]
    )
    .is_err());
    let sinks=["direct","sticky"].map(|tag|{
 let tcp=TcpListener::bind("127.0.0.1:0").unwrap(); let addr=tcp.local_addr().unwrap();let udp=UdpSocket::bind(addr).unwrap();udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
 source["outbounds"].as_array_mut().unwrap().push(json!({"tag":tag,"protocol":"freedom","settings":{"redirect":addr.to_string()},"streamSettings":{"sockopt":{"interface":"lo"}}}));(tcp,udp)});
    let input = serde_json::to_vec(&source).unwrap();
    assert!(prepare_smart_tun(
        &input,
        "eth0",
        &json!(["8.8.4.4"]),
        &["8.8.4.4".parse().unwrap()]
    )
    .is_err());
    assert_eq!(
        prepare_smart_tun(&input, "eth0", &json!([]), &[])
            .unwrap()
            .2,
        ["203.0.113.1/32"]
    );
    for (current, old) in [
        ("8.8.4.4", "1.1.1.1"),
        ("1.1.1.1", "8.8.4.4"),
        ("8.8.4.4", "1.1.1.1"),
    ] {
        let (bytes, _, routes) = prepare_smart_tun(&input, "eth0", &json!([current]), &[]).unwrap();
        let mut config: Value = serde_json::from_slice(&bytes).unwrap();
        let snapshot = std::env::current_exe()
            .unwrap()
            .with_extension(format!("slots-{}", std::process::id()));
        let bridge = bez_platform::adapters::macos_xray::forward::bind(
            &mut config,
            &json!({"rules":[["proxy",["claude.ai"],[]]]}),
            snapshot.clone(),
        )
        .unwrap();
        let worker = std::thread::spawn(move || {
            for _ in 0..5 {
                bridge.accept_once().unwrap();
            }
        });
        config["inbounds"][1]["settings"]["name"] = json!("tun7");
        // Model the selected-name resolver separately from the transport under test.
        config["dns"] =
            json!({"hosts":{"claude.ai":"203.0.113.1","connectivitycheck.gstatic.com":"8.8.8.8"}});
        config["inbounds"].as_array_mut().unwrap().push(json!({"tag":"fixture-dns","protocol":"dokodemo-door","listen":"127.0.0.1","port":12053,"settings":{"network":"udp","address":"127.0.0.1","port":53}}));
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag":"resolver","protocol":"dns"}));
        config["routing"]["rules"].as_array_mut().unwrap().insert(
            0,
            json!({"type":"field","inboundTag":["fixture-dns"],"outboundTag":"resolver"}),
        );
        let mut child = Command::new("xray")
            .args(["run", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .unwrap();
        for _ in 0..100 {
            if std::fs::read_to_string("/proc/net/dev")
                .unwrap()
                .contains("tun7:")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        ip("addr add 172.31.255.245/32 dev tun7");
        for route in routes {
            ip(&format!("route add {route} dev tun7"));
        }
        let resolve = |name: &str| {
            let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                query.push(label.len() as u8);
                query.extend(label.as_bytes());
            }
            query.extend([0, 0, 1, 0, 1]);
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.send_to(&query, "127.0.0.1:12053").unwrap();
            let mut buf = [0; 512];
            let n = s.recv(&mut buf).unwrap();
            assert_eq!(&buf[6..8], &[0, 1]);
            std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&buf[n - 4..n]).unwrap()).to_string()
        };
        let selected = resolve("claude.ai");
        std::fs::write(&snapshot, r#"["nested.site.claude.ai","stale.example"]"#).unwrap();
        for slot in [1, 2, 3] {
            ip(&format!("route add 198.18.0.{slot}/32 dev tun7"));
        }
        for slot in [2, 3] {
            let mut client = TcpStream::connect(format!("198.18.0.{slot}:443")).unwrap();
            client.write_all(b"opaque").unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            match client.read(&mut [0]) {
                Ok(0) => (),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(selected, "203.0.113.1");
        let ordinary = resolve("connectivitycheck.gstatic.com");
        assert_eq!(ordinary, "8.8.8.8");
        for host in [old, "10.77.0.10", &ordinary] {
            assert!(UdpSocket::bind("0.0.0.0:0")
                .unwrap()
                .connect((host, 3478))
                .is_err());
        }
        for (host, port, target) in [
            (current, 443, 1),
            (current, 3478, 0),
            (selected.as_str(), 80, 1),
            ("198.18.0.1", 443, 1),
        ] {
            let mut stream = TcpStream::connect((host, port)).unwrap();
            stream
                .write_all(if port == 80 {
                    b"GET / HTTP/1.1\r\nHost: claude.ai\r\n\r\n"
                } else {
                    b"opaque media payload"
                })
                .unwrap();
            let mut buf = [0; 1];
            sinks[target]
                .0
                .accept()
                .unwrap()
                .0
                .read_exact(&mut buf)
                .unwrap();
            assert_eq!(buf[0], if port == 80 { b'G' } else { b'o' });
        }
        // Real TLS ClientHello on the shared address, including the SNI extension.
        let mut tls = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                "203.0.113.1:443",
                "-servername",
                "claude.ai",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut header = [0; 3];
        sinks[1]
            .0
            .accept()
            .unwrap()
            .0
            .read_exact(&mut header)
            .unwrap();
        assert_eq!(header[..2], [22, 3]);
        tls.kill().unwrap();
        tls.wait().unwrap();
        for (port, target) in [(3478, 1), (443, 0)] {
            let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
            udp.send_to(b"ice", (current, port)).unwrap();
            let mut buf = [0; 3];
            sinks[target].1.recv_from(&mut buf).unwrap();
            assert_eq!(&buf, b"ice");
        }
        worker.join().unwrap();
        std::fs::remove_file(snapshot).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

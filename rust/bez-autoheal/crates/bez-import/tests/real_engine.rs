//! Opens a page through a server of every protocol with the real engine, from
//! the text of a subscription to the bytes of the page. The servers are the
//! same engine on this computer, so no provider and no internet are involved.
//!
//! `BEZ_XRAY=/path/to/xray BEZ_SING_BOX=/path/to/sing-box cargo test -p bez-import --test real_engine -- --ignored`
use base64::Engine as _;
use serde_json::{json, Value};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ID: &str = "5f6f3c43-0f38-4a16-9e8b-2ad0a6b0c001";
const PAGE: &str = "page opened through the tunnel";

struct Engine(Child);
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An imported server may not be on this very computer's loopback, so the
/// test uses the address of its network card. Nothing is sent by `connect`.
fn own_address() -> IpAddr {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.1:9").unwrap();
    socket.local_addr().unwrap().ip()
}

fn output(xray: &Path, arguments: &[&str]) -> String {
    let result = Command::new(xray).args(arguments).output().unwrap();
    String::from_utf8(result.stdout).unwrap() + &String::from_utf8_lossy(&result.stderr)
}

fn start(engine: &Path, folder: &Path, name: &str, config: &Value) -> Engine {
    let file = folder.join(name);
    std::fs::write(&file, config.to_string()).unwrap();
    let log = std::fs::File::create(folder.join(format!("{name}.log"))).unwrap();
    Engine(
        Command::new(engine)
            .args(["run", "-c"])
            .arg(&file)
            .env("SSL_CERT_FILE", folder.join("ca.pem"))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    )
}

/// Xray 26.12 trusts its own list of authorities, and the one of this test is
/// known to the system alone.
fn trusting(mut outbound: Value) -> Value {
    if let Some(tls) = outbound["streamSettings"].get_mut("tlsSettings") {
        tls["useSystemCA"] = json!(true);
    }
    outbound
}

fn wait_for(port: u16) {
    let until = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < until, "port {port} did not open");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn site() -> SocketAddr {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let address = SocketAddr::new(own_address(), listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 1024]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                PAGE.len()
            );
        }
    });
    address
}

/// The page as a program sees it through the local SOCKS port.
fn open(socks: u16, site: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks))?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.write_all(&[5, 1, 0])?;
    stream.read_exact(&mut [0; 2])?;
    let IpAddr::V4(ip) = site.ip() else {
        panic!("the test needs an IPv4 address")
    };
    let request = [5, 1, 0, 1]
        .into_iter()
        .chain(ip.octets())
        .chain(site.port().to_be_bytes())
        .collect::<Vec<u8>>();
    stream.write_all(&request)?;
    stream.read_exact(&mut [0; 10])?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n")?;
    // Some protocols keep the tunnel open after the page, as browsers expect,
    // so the end of the page counts and not the end of the connection.
    let mut page = Vec::new();
    let mut part = [0; 1024];
    while !page.ends_with(PAGE.as_bytes()) {
        match stream.read(&mut part)? {
            0 => break,
            length => page.extend(&part[..length]),
        }
    }
    Ok(String::from_utf8_lossy(&page).into_owned())
}

/// A provider's link and the server that has to understand it.
struct Case {
    name: &'static str,
    port: u16,
    link: String,
    server: Value,
}

#[test]
#[ignore = "needs the engines in BEZ_XRAY and BEZ_SING_BOX"]
fn a_server_of_every_protocol_opens_a_page() {
    let xray = PathBuf::from(std::env::var_os("BEZ_XRAY").expect("BEZ_XRAY names the engine"));
    let sing_box = PathBuf::from(std::env::var_os("BEZ_SING_BOX").expect("BEZ_SING_BOX"));
    let folder = std::env::temp_dir().join(format!("bez-real-engine-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let certificate: Value = serde_json::from_str(&output(
        &xray,
        &["tls", "cert", "-ca", "-domain=bez.test", "-json"],
    ))
    .unwrap();
    let pem = certificate["certificate"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(folder.join("ca.pem"), pem).unwrap();
    let keys = output(&xray, &["x25519"]);
    let key = |name: &str| {
        keys.lines()
            .find(|line| line.starts_with(name))
            .and_then(|line| line.rsplit(": ").next())
            .unwrap()
            .to_owned()
    };
    // A pair for the encryption of VLESS itself: the server's and the client's.
    let pair = output(&xray, &["vlessenc"]);
    let half = |name: &str| {
        pair.lines()
            .find_map(|line| line.trim().strip_prefix(&format!("\"{name}\": \"")))
            .and_then(|rest| rest.split('"').next())
            .unwrap()
            .to_owned()
    };
    let address = own_address();
    let decoy = free_port();
    let encoded = |text: String| base64::engine::general_purpose::STANDARD.encode(text);
    let shadow_key = encoded("0123456789abcdef".into());

    let tls = json!({"certificates": [certificate]});
    let vless = json!({"clients": [{"id": ID}], "decryption": "none"});
    let vless_over = |network: &str, options: &str, value: Value| {
        json!({"protocol": "vless", "settings": vless, "streamSettings": {
            "network": network, "security": "tls", "tlsSettings": tls, options: value
        }})
    };
    let case = |name: &'static str, link: &dyn Fn(u16) -> String, server: Value| {
        let port = free_port();
        Case {
            name,
            port,
            link: link(port),
            server,
        }
    };
    let over_tls = |port: u16, more: &str| {
        format!("vless://{ID}@{address}:{port}?security=tls&sni=bez.test&host=bez.test&{more}#x")
    };
    let cases = [
        case(
            "VLESS TCP",
            &|port| format!("vless://{ID}@{address}:{port}?type=tcp#x"),
            json!({"protocol": "vless", "settings": vless}),
        ),
        case(
            "VLESS with its own encryption",
            &|port| {
                format!(
                    "vless://{ID}@{address}:{port}?type=tcp&encryption={}&flow=xtls-rprx-vision#x",
                    half("encryption")
                )
            },
            json!({"protocol": "vless", "settings": {
                "clients": [{"id": ID, "flow": "xtls-rprx-vision"}],
                "decryption": half("decryption")}}),
        ),
        case(
            "VLESS WebSocket",
            &|port| over_tls(port, "type=ws&path=%2Fws"),
            vless_over("ws", "wsSettings", json!({"path": "/ws"})),
        ),
        case(
            "VLESS HTTPUpgrade",
            &|port| over_tls(port, "type=httpupgrade&path=%2Fup"),
            vless_over("httpupgrade", "httpupgradeSettings", json!({"path": "/up"})),
        ),
        case(
            "VLESS XHTTP",
            &|port| over_tls(port, "type=xhttp&path=%2Fx&alpn=h2"),
            vless_over("xhttp", "xhttpSettings", json!({"path": "/x"})),
        ),
        case(
            "VLESS gRPC",
            &|port| over_tls(port, "type=grpc&serviceName=svc"),
            vless_over("grpc", "grpcSettings", json!({"serviceName": "svc"})),
        ),
        case(
            "VLESS Reality",
            &|port| {
                format!(
                    "vless://{ID}@{address}:{port}?type=tcp&security=reality&pbk={}&sid=ab12\
                     &sni=bez.test&fp=chrome&flow=xtls-rprx-vision#x",
                    key("Password")
                )
            },
            json!({"protocol": "vless",
                "settings": {"clients": [{"id": ID, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "target": format!("127.0.0.1:{decoy}"), "serverNames": ["bez.test"],
                    "privateKey": key("PrivateKey"), "shortIds": ["ab12"]}}}),
        ),
        case(
            "VMess",
            &|port| {
                let entry = json!({"v": "2", "ps": "x", "add": address.to_string(),
                    "port": port.to_string(), "id": ID, "aid": "0", "scy": "auto", "net": "tcp",
                    "type": "none", "tls": ""});
                format!("vmess://{}", encoded(entry.to_string()))
            },
            json!({"protocol": "vmess", "settings": {"clients": [{"id": ID}]}}),
        ),
        case(
            "Trojan",
            &|port| format!("trojan://secret@{address}:{port}?sni=bez.test#x"),
            json!({"protocol": "trojan", "settings": {"clients": [{"password": "secret"}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls}}),
        ),
        case(
            "Shadowsocks",
            &|port| {
                let login = encoded("aes-256-gcm:secret".into());
                format!("ss://{login}@{address}:{port}#x")
            },
            json!({"protocol": "shadowsocks", "settings": {
                "method": "aes-256-gcm", "password": "secret", "network": "tcp"}}),
        ),
        case(
            "Shadowsocks 2022",
            &|port| {
                let login = encoded(format!("2022-blake3-aes-128-gcm:{shadow_key}"));
                format!("ss://{login}@{address}:{port}#x")
            },
            json!({"protocol": "shadowsocks", "settings": {
                "method": "2022-blake3-aes-128-gcm", "password": shadow_key, "network": "tcp"}}),
        ),
        case(
            "Hysteria2",
            &|port| format!("hy2://secret@{address}:{port}?sni=bez.test#x"),
            json!({"protocol": "hysteria",
                "settings": {"version": 2, "clients": [{"auth": "secret"}]},
                "streamSettings": {"network": "hysteria", "security": "tls",
                    "hysteriaSettings": {"version": 2, "auth": "secret"},
                    "tlsSettings": {"certificates": [certificate], "alpn": ["h3"]}}}),
        ),
    ];
    // Only sing-box speaks TUIC, on both ends.
    let tuic = case(
        "TUIC",
        &|port| {
            format!(
                "tuic://{ID}:secret@{address}:{port}?sni=bez.test&alpn=h3&congestion_control=bbr#x"
            )
        },
        json!({"type": "tuic", "users": [{"uuid": ID, "password": "secret"}],
            "congestion_control": "bbr", "tls": {"enabled": true, "alpn": ["h3"],
                "certificate": certificate["certificate"], "key": certificate["key"]}}),
    );
    let mut inbound = tuic.server.clone();
    inbound["listen"] = json!("0.0.0.0");
    inbound["listen_port"] = json!(tuic.port);
    let _tuic_server = start(
        &sing_box,
        &folder,
        "tuic-server.json",
        &json!({"inbounds": [inbound], "outbounds": [{"type": "direct"}]}),
    );

    let inbounds = cases
        .iter()
        .map(|case| {
            let mut inbound = case.server.clone();
            inbound["tag"] = json!(case.name);
            inbound["listen"] = json!("0.0.0.0");
            inbound["port"] = json!(case.port);
            inbound
        })
        // Reality shows strangers the site it hides behind.
        .chain(
            [json!({"tag": "decoy", "listen": "127.0.0.1", "port": decoy,
            "protocol": "vless", "settings": vless, "streamSettings": {
                "network": "tcp", "security": "tls", "tlsSettings": tls}})],
        )
        .collect::<Vec<_>>();
    // The page is in a private network, which the engine closes by default.
    let _servers = start(
        &xray,
        &folder,
        "servers.json",
        &json!({"log": {"loglevel": "info"}, "inbounds": inbounds, "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}),
    );

    let cases = cases.into_iter().chain([tuic]).collect::<Vec<_>>();
    let list = cases
        .iter()
        .map(|case| case.link.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let found = bez_import::read(&encoded(list)).unwrap();
    assert_eq!(found.skipped, []);
    assert_eq!(found.servers.len(), cases.len());
    let outbounds = found
        .servers
        .iter()
        .map(|server| trusting(bez_import::outbound(server).unwrap()))
        .collect::<Vec<_>>();
    let entries = cases.iter().map(|_| free_port()).collect::<Vec<_>>();
    let inbounds = entries
        .iter()
        .enumerate()
        .map(|(index, port)| {
            json!({"tag": format!("in-{index}"), "listen": "127.0.0.1", "port": port,
                "protocol": "socks"})
        })
        .collect::<Vec<_>>();
    let rules = outbounds
        .iter()
        .enumerate()
        .map(|(index, outbound)| {
            json!({"type": "field", "inboundTag": [format!("in-{index}")],
                "outboundTag": outbound["tag"]})
        })
        .collect::<Vec<_>>();
    wait_for(decoy);
    let client = json!({"log": {"loglevel": "info"}, "inbounds": inbounds,
        "outbounds": outbounds, "routing": {"rules": rules}});
    let beyond = bez_domain::second_engine::config(&client, None).unwrap();
    let _beyond = start(&sing_box, &folder, "beyond.json", &beyond);
    wait_for(bez_domain::second_engine::PORT);
    let _client = start(
        &xray,
        &folder,
        "client.json",
        &bez_domain::xray_settings::for_engine(client),
    );
    entries.iter().copied().for_each(wait_for);

    let site = site();
    let failed = cases
        .iter()
        .zip(&entries)
        .filter_map(|(case, port)| match open(*port, site) {
            Ok(page) if page.ends_with(PAGE) => None,
            other => Some(format!("{}: {other:?}", case.name)),
        })
        .collect::<Vec<_>>();
    assert!(
        failed.is_empty(),
        "{failed:#?}\nlogs are in {}",
        folder.display()
    );
    std::fs::remove_dir_all(folder).unwrap();
}

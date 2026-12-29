//! Servers as outbounds of the two engines. `None` means that this engine
//! cannot carry the server, so the caller picks the other one or says so.
use crate::{Login, Security, Server, Transport};
use serde_json::{json, Map, Value};

const IMPORTED: &str = "import-";

/// Everything but the name: two entries with one identity are one server.
pub fn identity(server: &Server) -> String {
    let encryption = server
        .encryption
        .as_ref()
        .map(|value| format!("|{value}"))
        .unwrap_or_default();
    format!(
        "{}:{}|{:?}|{:?}|{:?}{encryption}",
        server.address.to_ascii_lowercase(),
        server.port,
        server.login,
        server.transport,
        server.security
    )
}

/// Stays the same between downloads while the server itself does not change,
/// so the person's own pick and the health history survive a refresh.
pub fn tag(server: &Server) -> String {
    format!("{IMPORTED}{}", fingerprint(&identity(server)))
}

/// Whether the server came from a subscription of another VPN.
pub fn is_imported(tag: &str) -> bool {
    tag.starts_with(IMPORTED)
}

/// FNV-1a: short, stable between versions and enough to tell entries apart.
pub(crate) fn fingerprint(text: &str) -> String {
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

fn object(pairs: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Object(
        pairs
            .into_iter()
            .filter(|(_, value)| match value {
                Value::Null => false,
                Value::String(text) => !text.is_empty(),
                Value::Array(items) => !items.is_empty(),
                _ => true,
            })
            .map(|(name, value)| (name.to_owned(), value))
            .collect::<Map<_, _>>(),
    )
}

/// The server as the client uses it: by the main engine, or through sing-box
/// where the main engine cannot.
pub fn outbound(server: &Server) -> Option<Value> {
    xray_outbound(server).or_else(|| {
        let mark = fingerprint(&identity(server));
        bez_domain::second_engine::door(&tag(server), &mark, sing_box_outbound(server)?)
    })
}

pub fn xray_outbound(server: &Server) -> Option<Value> {
    let vnext = |user: Value| {
        json!({"vnext": [{
            "address": server.address, "port": server.port, "users": [user]
        }]})
    };
    let (protocol, settings) = match &server.login {
        Login::Vless { id, flow } => (
            "vless",
            vnext(object([
                ("id", json!(id)),
                (
                    "encryption",
                    json!(server.encryption.as_deref().unwrap_or("none")),
                ),
                ("flow", json!(flow)),
            ])),
        ),
        Login::Vmess { id, cipher } => ("vmess", vnext(json!({"id": id, "security": cipher}))),
        Login::Trojan { password } => (
            "trojan",
            json!({"servers": [{
                "address": server.address, "port": server.port, "password": password
            }]}),
        ),
        Login::Shadowsocks { method, password } => (
            "shadowsocks",
            json!({"servers": [{
                "address": server.address, "port": server.port,
                "method": method, "password": password
            }]}),
        ),
        Login::Hysteria2 { .. } => (
            "hysteria",
            json!({"version": 2, "address": server.address, "port": server.port}),
        ),
        Login::Tuic { .. } => return None,
    };
    Some(json!({
        "tag": tag(server),
        "protocol": protocol,
        "settings": settings,
        "streamSettings": xray_stream(server),
    }))
}

fn xray_stream(server: &Server) -> Value {
    let (network, options) = match (&server.login, &server.transport) {
        (Login::Hysteria2 { password, .. }, _) => (
            "hysteria",
            Some(("hysteriaSettings", json!({"version": 2, "auth": password}))),
        ),
        (_, Transport::Tcp) => ("tcp", None),
        (_, Transport::WebSocket { path, host }) => (
            "ws",
            Some((
                "wsSettings",
                object([("path", json!(path)), ("host", json!(host))]),
            )),
        ),
        (_, Transport::HttpUpgrade { path, host }) => (
            "httpupgrade",
            Some((
                "httpupgradeSettings",
                object([("path", json!(path)), ("host", json!(host))]),
            )),
        ),
        (_, Transport::Xhttp { path, host, mode }) => (
            "xhttp",
            Some((
                "xhttpSettings",
                object([
                    ("path", json!(path)),
                    ("host", json!(host)),
                    ("mode", json!(mode)),
                ]),
            )),
        ),
        (_, Transport::Grpc { service }) => (
            "grpc",
            Some(("grpcSettings", json!({"serviceName": service}))),
        ),
    };
    let (security, secured) = match &server.security {
        Security::None => ("none", None),
        Security::Tls {
            name,
            alpn,
            fingerprint,
        } => (
            "tls",
            Some((
                "tlsSettings",
                object([
                    ("serverName", json!(name)),
                    ("alpn", json!(alpn)),
                    // A browser fingerprint makes no sense over QUIC.
                    (
                        "fingerprint",
                        match server.login {
                            Login::Hysteria2 { .. } => Value::Null,
                            _ => json!(fingerprint),
                        },
                    ),
                ]),
            )),
        ),
        Security::Reality {
            name,
            key,
            short_id,
            spider,
            fingerprint,
        } => (
            "reality",
            Some((
                "realitySettings",
                object([
                    ("serverName", json!(name)),
                    ("publicKey", json!(key)),
                    ("shortId", json!(short_id)),
                    ("spiderX", json!(spider)),
                    ("fingerprint", json!(fingerprint)),
                ]),
            )),
        ),
    };
    let mask = match &server.login {
        Login::Hysteria2 {
            obfs: Some(password),
            ..
        } => Some((
            "finalmask",
            json!({"udp": [{"type": "salamander", "settings": {"password": password}}]}),
        )),
        _ => None,
    };
    object(
        [
            Some(("network", json!(network))),
            Some(("security", json!(security))),
            options,
            secured,
            mask,
        ]
        .into_iter()
        .flatten(),
    )
}

pub fn sing_box_outbound(server: &Server) -> Option<Value> {
    if server.encryption.is_some() {
        return None;
    }
    let (kind, login) = match &server.login {
        Login::Vless { id, flow } => (
            "vless",
            vec![
                ("uuid", json!(id)),
                ("flow", json!(flow)),
                ("packet_encoding", json!("xudp")),
            ],
        ),
        Login::Vmess { id, cipher } => (
            "vmess",
            vec![("uuid", json!(id)), ("security", json!(cipher))],
        ),
        Login::Trojan { password } => ("trojan", vec![("password", json!(password))]),
        Login::Shadowsocks { method, password } => (
            "shadowsocks",
            vec![("method", json!(method)), ("password", json!(password))],
        ),
        Login::Hysteria2 { password, obfs } => (
            "hysteria2",
            vec![
                ("password", json!(password)),
                (
                    "obfs",
                    obfs.as_ref().map_or(
                        Value::Null,
                        |password| json!({"type": "salamander", "password": password}),
                    ),
                ),
            ],
        ),
        Login::Tuic {
            id,
            password,
            congestion,
        } => (
            "tuic",
            vec![
                ("uuid", json!(id)),
                ("password", json!(password)),
                ("congestion_control", json!(congestion)),
            ],
        ),
    };
    let transport = match &server.transport {
        Transport::Tcp => Value::Null,
        Transport::WebSocket { path, host } => object([
            ("type", json!("ws")),
            ("path", json!(path)),
            (
                "headers",
                match host.as_str() {
                    "" => Value::Null,
                    host => json!({"Host": host}),
                },
            ),
        ]),
        Transport::HttpUpgrade { path, host } => object([
            ("type", json!("httpupgrade")),
            ("path", json!(path)),
            ("host", json!(host)),
        ]),
        Transport::Grpc { service } => {
            object([("type", json!("grpc")), ("service_name", json!(service))])
        }
        Transport::Xhttp { .. } => return None,
    };
    let quic = matches!(server.login, Login::Hysteria2 { .. } | Login::Tuic { .. });
    let browser = |fingerprint: &str| {
        if quic {
            Value::Null
        } else {
            json!({"enabled": true, "fingerprint": fingerprint})
        }
    };
    let tls = match &server.security {
        Security::None => Value::Null,
        Security::Tls {
            name,
            alpn,
            fingerprint,
        } => object([
            ("enabled", json!(true)),
            ("server_name", json!(name)),
            ("alpn", json!(alpn)),
            ("utls", browser(fingerprint)),
        ]),
        Security::Reality {
            name,
            key,
            short_id,
            fingerprint,
            ..
        } => object([
            ("enabled", json!(true)),
            ("server_name", json!(name)),
            ("utls", browser(fingerprint)),
            (
                "reality",
                json!({"enabled": true, "public_key": key, "short_id": short_id}),
            ),
        ]),
    };
    Some(object(
        [
            ("type", json!(kind)),
            ("tag", json!(tag(server))),
            ("server", json!(server.address)),
            ("server_port", json!(server.port)),
        ]
        .into_iter()
        .chain(login)
        .chain([("transport", transport), ("tls", tls)]),
    ))
}

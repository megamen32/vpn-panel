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

/// The server as the engine uses it.
pub fn outbound(server: &Server) -> Value {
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
    };
    json!({
        "tag": tag(server),
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream(server),
    })
}

fn stream(server: &Server) -> Value {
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

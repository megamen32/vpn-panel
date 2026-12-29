//! One set of names for the settings that every format spells differently.
//! Each format fills these fields, and only this file gives them a meaning.
use crate::{Login, Security, Server, Skipped, Transport};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Fields(BTreeMap<&'static str, String>);

impl Fields {
    pub fn set(mut self, name: &'static str, value: impl Into<String>) -> Self {
        let value = value.into();
        if !value.is_empty() {
            self.0.insert(name, value);
        }
        self
    }
    pub fn get(&self, name: &str) -> &str {
        self.0.get(name).map_or("", String::as_str)
    }
    fn or<'a>(&'a self, name: &str, other: &'a str) -> &'a str {
        match self.get(name) {
            "" => other,
            value => value,
        }
    }
}

pub fn skipped(name: &str, reason: impl Into<String>) -> Skipped {
    Skipped {
        name: crate::clean_name(name).unwrap_or_else(|| "Без имени".into()),
        reason: reason.into(),
    }
}

/// Names: `name`, `address`, `port`, `protocol`, the login fields, `network`,
/// `path`, `host`, `service`, `mode`, `header`, `security`, `sni`, `alpn`,
/// `fingerprint`, `key`, `short_id`, `spider`, `insecure`.
pub fn server(fields: &Fields) -> Result<Server, Skipped> {
    let skip = |reason: String| skipped(fields.get("name"), reason);
    let login = login(fields).map_err(skip)?;
    let port = fields
        .get("port")
        .trim()
        .parse::<u16>()
        .map_err(|_| skip("неверный порт".into()))?;
    let own_transport = matches!(login, Login::Hysteria2 { .. } | Login::Tuic { .. });
    let transport = if own_transport {
        Transport::Tcp
    } else {
        transport(fields).map_err(skip)?
    };
    let security = security(fields, &login, &transport).map_err(skip)?;
    let asked_insecure = matches!(fields.get("insecure"), "1" | "true" | "True" | "TRUE");
    Ok(Server {
        name: fields.get("name").into(),
        address: fields.get("address").trim().trim_matches(['[', ']']).into(),
        port,
        login,
        transport,
        note: (asked_insecure && security != Security::None)
            .then_some("провайдер просит не проверять сертификат, BezVPN всё равно проверяет"),
        encryption: encryption(fields).map_err(skip)?,
        security,
    })
}

/// The encryption of VLESS itself, `mlkem768x25519plus.<look>.<handshake>.<keys>`.
/// The engine checks the keys, here only the shape is known.
fn encryption(fields: &Fields) -> Result<Option<String>, String> {
    match (fields.get("protocol"), fields.or("encryption", "none")) {
        ("vless", "none") => Ok(None),
        ("vless", value)
            if value.starts_with("mlkem768x25519plus.")
                && value.len() <= 8192
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) =>
        {
            Ok(Some(value.to_owned()))
        }
        ("vless", _) => Err("шифрование VLESS этого вида пока не поддерживается".into()),
        _ => Ok(None),
    }
}

fn login(fields: &Fields) -> Result<Login, String> {
    let text = |name: &str| fields.get(name).to_owned();
    match fields.get("protocol") {
        "vless" => Ok(Login::Vless {
            id: text("id"),
            flow: match fields.get("flow") {
                // The suffix only changes how UDP 443 is blocked.
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => "xtls-rprx-vision".into(),
                "" => String::new(),
                other => return Err(format!("режим {other} не поддерживается")),
            },
        }),
        "vmess" => match fields.or("alter_id", "0") {
            "0" => Ok(Login::Vmess {
                id: text("id"),
                cipher: match fields.or("cipher", "auto") {
                    cipher @ ("auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero") => {
                        cipher.into()
                    }
                    other => return Err(format!("шифр {other} не поддерживается")),
                },
            }),
            _ => Err("старый вид VMess (alterId) больше не поддерживается".into()),
        },
        "trojan" => Ok(Login::Trojan {
            password: text("password"),
        }),
        "shadowsocks" if !fields.get("plugin").is_empty() => Err(format!(
            "плагин Shadowsocks {} не поддерживается",
            fields.get("plugin")
        )),
        "shadowsocks" => match fields.get("cipher").to_lowercase().as_str() {
            method @ ("aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305") => Ok(Login::Shadowsocks {
                method: method.into(),
                password: text("password"),
            }),
            "chacha20-poly1305" => Ok(Login::Shadowsocks {
                method: "chacha20-ietf-poly1305".into(),
                password: text("password"),
            }),
            other => Err(format!("устаревший шифр {other} не поддерживается")),
        },
        "hysteria2" => match fields.or("obfs", "none") {
            "none" => Ok(Login::Hysteria2 {
                password: text("password"),
                obfs: None,
            }),
            "salamander" => Ok(Login::Hysteria2 {
                password: text("password"),
                obfs: Some(text("obfs_password")),
            }),
            other => Err(format!("маскировка {other} не поддерживается")),
        },
        "tuic" => Ok(Login::Tuic {
            id: text("id"),
            password: text("password"),
            congestion: match fields.or("congestion", "cubic") {
                kind @ ("cubic" | "new_reno" | "bbr") => kind.into(),
                other => return Err(format!("режим {other} не поддерживается")),
            },
        }),
        "" => Err("неизвестный вид записи".into()),
        other => Err(format!("протокол {other} не поддерживается")),
    }
}

fn transport(fields: &Fields) -> Result<Transport, String> {
    let path = || match fields.get("path") {
        path if path.starts_with('/') => path.to_owned(),
        path => format!("/{path}"),
    };
    // Several hosts are allowed by some clients, one is enough.
    let host = || {
        fields
            .get("host")
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    match fields.or("network", "tcp") {
        "tcp" | "raw" if matches!(fields.or("header", "none"), "none") => Ok(Transport::Tcp),
        "tcp" | "raw" => Err("маскировка TCP под HTTP не поддерживается".into()),
        "ws" | "websocket" => Ok(Transport::WebSocket {
            path: path(),
            host: host(),
        }),
        "httpupgrade" => Ok(Transport::HttpUpgrade {
            path: path(),
            host: host(),
        }),
        "xhttp" | "splithttp" => Ok(Transport::Xhttp {
            path: path(),
            host: host(),
            mode: match fields.or("mode", "auto") {
                mode @ ("auto" | "packet-up" | "stream-up" | "stream-one") => mode.into(),
                other => return Err(format!("режим XHTTP {other} не поддерживается")),
            },
        }),
        "grpc" => Ok(Transport::Grpc {
            service: fields.get("service").into(),
        }),
        other => Err(format!("транспорт {other} не поддерживается")),
    }
}

fn security(fields: &Fields, login: &Login, transport: &Transport) -> Result<Security, String> {
    let always_tls = matches!(login, Login::Hysteria2 { .. } | Login::Tuic { .. });
    let default = match login {
        _ if always_tls => "tls",
        Login::Trojan { .. } => "tls",
        _ => "none",
    };
    let host = fields.get("host").split(',').next().unwrap_or_default();
    let name = match (fields.get("sni"), host) {
        ("", "") => fields.get("address"),
        ("", host) => host,
        (sni, _) => sni,
    };
    // A browser offers HTTP/2 first, and an upgrade to a WebSocket fails there.
    let default_alpn = match transport {
        Transport::WebSocket { .. } | Transport::HttpUpgrade { .. } => "http/1.1",
        _ => "",
    };
    let fingerprint = fields.or("fingerprint", "chrome").to_owned();
    match fields.or("security", default) {
        "none" if always_tls => Err("без TLS этот протокол не работает".into()),
        "none" => Ok(Security::None),
        "tls" => Ok(Security::Tls {
            name: name.into(),
            alpn: fields
                .or("alpn", default_alpn)
                .split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect(),
            fingerprint,
        }),
        "reality" if fields.get("key").is_empty() => Err("нет ключа Reality".into()),
        "reality" => Ok(Security::Reality {
            name: name.into(),
            key: fields.get("key").into(),
            short_id: fields.get("short_id").into(),
            spider: fields.get("spider").into(),
            fingerprint,
        }),
        other => Err(format!("защита {other} не поддерживается")),
    }
}

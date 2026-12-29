//! Reads the subscription of another VPN into servers BezVPN can use.
//!
//! Pure: the caller downloads the text and stores the result. Nothing from the
//! text reaches the engine as is. Every server is taken apart into known
//! fields and built again, so a subscription cannot add rules, files or other
//! settings to the client.
pub mod answer;
mod clash;
mod fields;
mod json;
mod link;
mod render;
pub mod sources;
mod yaml;

use base64::Engine as _;
use std::collections::BTreeSet;

pub use render::{is_imported, outbound, sing_box_outbound, tag, xray_outbound};

const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_SERVERS: usize = 2_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Login {
    Vless {
        id: String,
        flow: String,
    },
    Vmess {
        id: String,
        cipher: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Hysteria2 {
        password: String,
        obfs: Option<String>,
    },
    Tuic {
        id: String,
        password: String,
        congestion: String,
    },
}

impl Login {
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::Vless { .. } => "VLESS",
            Self::Vmess { .. } => "VMess",
            Self::Trojan { .. } => "Trojan",
            Self::Shadowsocks { .. } => "Shadowsocks",
            Self::Hysteria2 { .. } => "Hysteria2",
            Self::Tuic { .. } => "TUIC",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    WebSocket {
        path: String,
        host: String,
    },
    HttpUpgrade {
        path: String,
        host: String,
    },
    Xhttp {
        path: String,
        host: String,
        mode: String,
    },
    Grpc {
        service: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Security {
    None,
    Tls {
        name: String,
        alpn: Vec<String>,
        fingerprint: String,
    },
    Reality {
        name: String,
        key: String,
        short_id: String,
        spider: String,
        fingerprint: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Server {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub login: Login,
    pub transport: Transport,
    pub security: Security,
    /// Of VLESS itself, on top of or instead of TLS.
    pub encryption: Option<String>,
    /// Something the person should know although the server is taken.
    pub note: Option<&'static str>,
}

/// One entry that is not taken, with the reason shown to the person.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Skipped {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Imported {
    pub servers: Vec<Server>,
    pub skipped: Vec<Skipped>,
}

type Entry = Result<Server, Skipped>;

/// Accepts a list of links, the same list in base64, Clash, sing-box and Xray.
pub fn read(text: &str) -> Result<Imported, String> {
    if text.len() > MAX_TEXT {
        return Err("Подписка больше 4 МБ, такие BezVPN не читает".into());
    }
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("Подписка пустая".into());
    }
    let entries = entries(text)
        .or_else(|| unwrapped(text).and_then(|inner| entries(inner.trim())))
        .ok_or("Это не похоже на подписку: серверов внутри нет")?;
    let mut seen = BTreeSet::new();
    let imported = entries
        .into_iter()
        .take(MAX_SERVERS)
        .map(|entry| entry.and_then(checked))
        .fold(Imported::default(), |mut all, entry| {
            match entry {
                // Lists often repeat one server under several names.
                Ok(server) if seen.insert(render::identity(&server)) => all.servers.push(server),
                Ok(_) => {}
                Err(skipped) => all.skipped.push(skipped),
            }
            all
        });
    Ok(imported)
}

fn entries(text: &str) -> Option<Vec<Entry>> {
    links(text).or_else(|| {
        // JSON is tried first only for speed: any profile may come as YAML too.
        let profile = serde_json::from_str(text)
            .ok()
            .or_else(|| yaml::read(text))?;
        let found = clash::entries(&profile)
            .into_iter()
            .chain(json::entries(&profile))
            .collect::<Vec<_>>();
        (!found.is_empty()).then_some(found)
    })
}
fn links(text: &str) -> Option<Vec<Entry>> {
    let found = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .filter_map(link::entry)
        .collect::<Vec<_>>();
    (!found.is_empty()).then_some(found)
}
fn unwrapped(text: &str) -> Option<String> {
    let compact = text.split_whitespace().collect::<String>();
    decode_base64(&compact)
}
/// Providers mix both alphabets and often drop the padding.
fn decode_base64(text: &str) -> Option<String> {
    let text = text
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(text)
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn checked(server: Server) -> Entry {
    let name = clean_name(&server.name)
        .unwrap_or_else(|| format!("{} {}", server.login.protocol(), server.address));
    let skip = |reason: &str| {
        Err(Skipped {
            name: name.clone(),
            reason: reason.into(),
        })
    };
    // Providers put notices like "3 days left" into the list as fake servers.
    let local = server
        .address
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    if local || server.address == "localhost" {
        return skip("это сообщение провайдера, а не сервер");
    }
    if !valid_address(&server.address) || server.port == 0 {
        return skip("неверный адрес сервера");
    }
    let secret = match &server.login {
        Login::Vless { id, .. } | Login::Vmess { id, .. } => id,
        Login::Tuic { id, .. } => id,
        Login::Trojan { password }
        | Login::Shadowsocks { password, .. }
        | Login::Hysteria2 { password, .. } => password,
    };
    if secret.is_empty() {
        return skip("в записи нет ключа доступа");
    }
    Ok(Server { name, ..server })
}
fn valid_address(address: &str) -> bool {
    address.parse::<std::net::IpAddr>().is_ok()
        || (address.len() <= 253
            && address.contains('.')
            && address.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
            }))
}
fn clean_name(name: &str) -> Option<String> {
    let name = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let name = name.trim().chars().take(80).collect::<String>();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests;

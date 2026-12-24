//! Pure model for active Bez tunnels and observed relay connections.
//!
//! Platform adapters own collecting `ifconfig`, `lsof`, endpoint health, and
//! path data. This module only parses supplied text and builds immutable
//! snapshots from typed inputs.

use serde::{Deserialize, Serialize};
use std::fmt;

pub const DEFAULT_BEZ_PATTERNS: [&str; 4] = ["xray", "sing-box", "bez-vpn", "native-xray"];

/// Raw platform output supplied by an adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TunnelObservationInput {
    pub ifconfig: String,
    pub lsof: String,
    pub bez_patterns: Vec<String>,
}

impl TunnelObservationInput {
    pub fn new(ifconfig: impl Into<String>, lsof: impl Into<String>) -> Self {
        Self {
            ifconfig: ifconfig.into(),
            lsof: lsof.into(),
            bez_patterns: DEFAULT_BEZ_PATTERNS
                .iter()
                .map(|pattern| (*pattern).to_owned())
                .collect(),
        }
    }
}

/// One active `utunN` interface and the process observed to own it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveTunnelObservation {
    #[serde(rename = "interfaceName")]
    pub interface_name: String,
    pub address: String,
    pub owner: String,
    pub pid: Option<i32>,
    #[serde(rename = "bezOwned")]
    pub bez_owned: bool,
}

fn interface_name(line: &str) -> Option<String> {
    let (name, _) = line.split_once(':')?;
    let suffix = name.strip_prefix("utun")?;
    if suffix.is_empty() || !suffix.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    Some(name.to_owned())
}

fn ipv4_address(line: &str) -> Option<&str> {
    if !line.chars().next().is_some_and(char::is_whitespace) {
        return None;
    }
    let mut fields = line.split_whitespace();
    if fields.next() != Some("inet") {
        return None;
    }
    let address = fields.next()?;
    let valid = address.split('.').count() == 4
        && address.split('.').all(|part| {
            !part.is_empty() && part.chars().all(|character| character.is_ascii_digit())
        });
    valid.then_some(address)
}

fn utun_token(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|token| {
        let token = token
            .trim_matches(|character: char| !character.is_ascii_alphanumeric() && character != '_');
        let suffix = token.strip_prefix("utun")?;
        if suffix.is_empty() || !suffix.chars().all(|character| character.is_ascii_digit()) {
            return None;
        }
        Some(token.to_owned())
    })
}

fn add_or_replace<T>(items: &mut Vec<(String, T)>, key: String, value: T) {
    if let Some((_, current)) = items.iter_mut().find(|(item_key, _)| *item_key == key) {
        *current = value;
    } else {
        items.push((key, value));
    }
}

/// Parse the legacy `ifconfig` and `lsof` output without invoking either tool.
/// Invalid or unrelated lines are ignored, matching the TypeScript parser.
pub fn parse_active_tunnels(input: &TunnelObservationInput) -> Vec<ActiveTunnelObservation> {
    let mut addresses = Vec::new();
    let mut current_interface = None;
    for line in input.ifconfig.lines() {
        if let Some(interface) = interface_name(line) {
            current_interface = Some(interface);
            continue;
        }
        if let Some(address) = ipv4_address(line) {
            if let Some(interface) = current_interface.as_ref() {
                add_or_replace(&mut addresses, interface.clone(), address.to_owned());
            }
        }
    }

    let mut owners = Vec::new();
    for line in input.lsof.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields.first() == Some(&"COMMAND") {
            continue;
        }
        let interface = match utun_token(line) {
            Some(interface) => interface,
            None => continue,
        };
        let pid = fields[1].parse::<i32>().ok();
        add_or_replace(&mut owners, interface, (fields[0].to_owned(), pid));
    }

    addresses
        .into_iter()
        .map(|(interface_name, address)| {
            let (owner, pid) = owners
                .iter()
                .find(|(interface, _)| interface == &interface_name)
                .map(|(_, process)| process.clone())
                .unwrap_or_else(|| ("unknown".to_owned(), None));
            let owner_lower = owner.to_ascii_lowercase();
            let bez_owned = input
                .bez_patterns
                .iter()
                .any(|pattern| owner_lower.contains(pattern));
            ActiveTunnelObservation {
                interface_name,
                address,
                owner,
                pid,
                bez_owned,
            }
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayPathInput {
    pub title: String,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayPath {
    pub title: String,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TunnelModelError {
    EmptyField {
        entity: &'static str,
        field: &'static str,
    },
    EmptyPath {
        field: &'static str,
    },
    InvalidPort {
        field: &'static str,
    },
    DuplicateConnection {
        endpoint_id: String,
    },
}

impl fmt::Display for TunnelModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField { entity, field } => {
                write!(formatter, "{entity} has an empty {field}")
            }
            Self::EmptyPath { field } => write!(formatter, "relay path has an empty {field}"),
            Self::InvalidPort { field } => write!(formatter, "connection has an invalid {field}"),
            Self::DuplicateConnection { endpoint_id } => {
                write!(formatter, "connection {endpoint_id} is duplicated")
            }
        }
    }
}

impl std::error::Error for TunnelModelError {}

impl RelayPath {
    pub fn from_input(input: RelayPathInput) -> Result<Self, TunnelModelError> {
        if input.title.trim().is_empty() {
            return Err(TunnelModelError::EmptyPath { field: "title" });
        }
        if input.steps.iter().any(|step| step.trim().is_empty()) {
            return Err(TunnelModelError::EmptyPath { field: "step" });
        }
        Ok(Self {
            title: input.title,
            steps: input.steps,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteConnectionInput {
    pub label: String,
    pub code: String,
    pub ms: f64,
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteConnection {
    pub label: String,
    pub code: String,
    pub ms: f64,
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSnapshotInput {
    #[serde(rename = "endpointId")]
    pub endpoint_id: String,
    pub label: String,
    pub address: String,
    pub port: Option<u16>,
    pub kind: String,
    pub enabled: bool,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<f64>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    #[serde(rename = "exitIp")]
    pub exit_ip: Option<String>,
    pub sites: Vec<SiteConnectionInput>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    #[serde(rename = "endpointId")]
    pub endpoint_id: String,
    pub label: String,
    pub address: String,
    pub port: Option<u16>,
    pub kind: String,
    pub enabled: bool,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<f64>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    #[serde(rename = "exitIp")]
    pub exit_ip: Option<String>,
    pub sites: Vec<SiteConnection>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
}

impl ConnectionSnapshot {
    pub fn from_input(input: ConnectionSnapshotInput) -> Result<Self, TunnelModelError> {
        for (field, value) in [
            ("endpoint_id", input.endpoint_id.as_str()),
            ("label", input.label.as_str()),
            ("address", input.address.as_str()),
            ("kind", input.kind.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(TunnelModelError::EmptyField {
                    entity: "connection",
                    field,
                });
            }
        }
        if input.port == Some(0) {
            return Err(TunnelModelError::InvalidPort { field: "port" });
        }
        Ok(Self {
            endpoint_id: input.endpoint_id,
            label: input.label,
            address: input.address,
            port: input.port,
            kind: input.kind,
            enabled: input.enabled,
            latency_ms: input.latency_ms,
            speed_mbps: input.speed_mbps,
            exit_ip: input.exit_ip,
            sites: input
                .sites
                .into_iter()
                .map(|site| SiteConnection {
                    label: site.label,
                    code: site.code,
                    ms: site.ms,
                    ok: site.ok,
                })
                .collect(),
            checked_at: input.checked_at,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TunnelModelInput {
    pub observations: TunnelObservationInput,
    pub relay_paths: Vec<RelayPathInput>,
    pub connections: Vec<ConnectionSnapshotInput>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TunnelModel {
    pub active_tunnels: Vec<ActiveTunnelObservation>,
    pub relay_paths: Vec<RelayPath>,
    pub connections: Vec<ConnectionSnapshot>,
}

/// Build the complete P18 snapshot from adapter-provided facts.
pub fn tunnel_model(input: TunnelModelInput) -> Result<TunnelModel, TunnelModelError> {
    let relay_paths = input
        .relay_paths
        .into_iter()
        .map(RelayPath::from_input)
        .collect::<Result<Vec<_>, _>>()?;
    let mut connections = Vec::with_capacity(input.connections.len());
    for connection in input.connections {
        let snapshot = ConnectionSnapshot::from_input(connection)?;
        if connections
            .iter()
            .any(|current: &ConnectionSnapshot| current.endpoint_id == snapshot.endpoint_id)
        {
            return Err(TunnelModelError::DuplicateConnection {
                endpoint_id: snapshot.endpoint_id,
            });
        }
        connections.push(snapshot);
    }
    Ok(TunnelModel {
        active_tunnels: parse_active_tunnels(&input.observations),
        relay_paths,
        connections,
    })
}

/// The four static traffic paths currently shown by the legacy network map.
pub fn legacy_relay_paths() -> Vec<RelayPath> {
    [
        RelayPathInput {
            title: "Прямой интернет (мимо панели)".to_owned(),
            steps: vec![
                "Устройство спрашивает DNS роутера, тот отдаёт настоящий адрес.".to_owned(),
                "Устройство идёт напрямую на сайт со своего IP.".to_owned(),
                "DPI провайдера читает домен в TLS-рукопожатии и может оборвать соединение.".to_owned(),
                "На этом пути деск на роутере и чинит: Discord работает, YouTube и Meta — нет.".to_owned(),
            ],
        },
        RelayPathInput {
            title: "Панельный домен (фейк-IP)".to_owned(),
            steps: vec![
                "Устройство спрашивает DNS роутера, а тот — настроенный Smart DNS.".to_owned(),
                "Smart DNS отдаёт 203.0.113.1 вместо настоящего адреса: домен есть в политике панели.".to_owned(),
                "Устройство идёт на фейковый адрес, а роутер переадресует TLS на настроенный edge.".to_owned(),
                "sing-box на HAOS достаёт из рукопожатия настоящий SNI и выбирает выход: свой IP или VPS.".to_owned(),
                "Дальше трафик идёт через домашний канал, где стоит DPI провайдера, и выходит на VPS.".to_owned(),
                "Наружу уходит не SNI сайта, а SNI туннеля (Reality) — прочитать youtube.com провайдер не может.".to_owned(),
                "YouTube всё равно не проходит (0/12): раз домен не читается, причина не в чтении домена, а в выборе выхода.".to_owned(),
            ],
        },
        RelayPathInput {
            title: "VPS (выход наружу)".to_owned(),
            steps: vec![
                "sing-box на HAOS выбирает выход по SNI: прямой маршрут или один из VPS флота.".to_owned(),
                "VPS — это удалённые серверы: США (vusa), Германия (vpn2), Финляндия.".to_owned(),
                "VPS доставляет запрос настоящему сайту, поэтому провайдер не видит ни домена, ни адреса.".to_owned(),
                "Выход выбирается по замеру скорости между de, us и fi, а не жёстко по домену.".to_owned(),
                "Поэтому YouTube может не идти даже там, где домен провайдеру не виден.".to_owned(),
            ],
        },
        RelayPathInput {
            title: "Деск DPI (область)".to_owned(),
            steps: vec![
                "В очередь nfqws на роутере попадают только адреса из области.".to_owned(),
                "Рукопожатие рассинхронизируется, DPI не может связать запрос с доменом и пропускает его.".to_owned(),
                "Сайт отвечает нормально, IP остаётся домашним.".to_owned(),
                "Работает на прямом пути (мимо панели): Discord в норме, YouTube и Meta — нет.".to_owned(),
                "Область измерена, а не угадана: в ней только то, что деск действительно чинит.".to_owned(),
            ],
        },
    ]
    .into_iter()
    .map(|path| RelayPath {
        title: path.title,
        steps: path.steps,
    })
    .collect()
}

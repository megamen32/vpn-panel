//! Native desktop HTTP owner and the shared dashboard.
//!
//! Typed actions run through the native platform boundary. The HTTP owner keeps
//! session protection, readback, consent and bounded background work independent
//! of whether the Xray engine is currently running.

mod details;
mod legacy;
mod native;
mod operations;
mod policy;
mod quick;
mod report;
mod scheduler;
mod sources;
mod support;
mod tailscale;
mod tray_status;

use std::fmt::{self, Write as _};
use std::sync::Arc;

use bez_domain::{Command, State};
#[cfg(test)]
use bez_platform::adapters::macos_live::DesktopSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};

pub const DEFAULT_WEB_PORT: u16 = 28_110;
pub const DEFAULT_HTTP_PROXY_PORT: u16 = 28_109;
pub const DEFAULT_SOCKS_PROXY_PORT: u16 = 28_108;

fn runtime_release_version() -> String {
    option_env!("BEZ_RELEASE_VERSION")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusCode {
    Ok,
    Accepted,
    BadRequest,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    Conflict,
    ServiceUnavailable,
}

impl StatusCode {
    pub const fn number(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Accepted => 202,
            Self::BadRequest => 400,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Conflict => 409,
            Self::ServiceUnavailable => 503,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Html,
    Json,
    Pac,
}

impl ContentType {
    pub const fn value(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
            Self::Pac => "application/x-ns-proxy-autoconfig; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebResponse {
    pub status: StatusCode,
    pub content_type: ContentType,
    pub body: String,
    pub no_store: bool,
}

impl WebResponse {
    pub fn new(status: StatusCode, content_type: ContentType, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            no_store: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRequest {
    pub method: HttpMethod,
    pub host: String,
    pub target: String,
    pub csrf_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    pub path: String,
    pub query: QueryParameters,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryParameters(Vec<(String, String)>);

impl QueryParameters {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn refresh(&self) -> bool {
        self.get("refresh") == Some("1")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebError {
    InvalidTarget,
    InvalidHost,
    CsrfRequired,
    UnknownRoute,
    MethodNotAllowed,
    InvalidInput(&'static str),
    InvalidJson,
    UnsupportedAction,
    BodyTooLarge,
}

impl fmt::Display for WebError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidTarget => "invalid request target",
            Self::InvalidHost => "invalid request host",
            Self::CsrfRequired => "CSRF token is required",
            Self::UnknownRoute => "unknown route",
            Self::MethodNotAllowed => "method not allowed",
            Self::InvalidInput(message) => message,
            Self::InvalidJson => "invalid JSON body",
            Self::UnsupportedAction => "action is not supported by the common runtime",
            Self::BodyTooLarge => "request body is too large",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for WebError {}

pub fn parse_target(target: &str) -> Result<RequestTarget, WebError> {
    if target.is_empty() || target.contains('#') {
        return Err(WebError::InvalidTarget);
    }
    let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    if !path.starts_with('/') {
        return Err(WebError::InvalidTarget);
    }
    let query = raw_query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            (key.to_owned(), value.to_owned())
        })
        .collect();
    Ok(RequestTarget {
        path: path.to_owned(),
        query: QueryParameters(query),
    })
}

pub fn authorize_request(
    request: &WebRequest,
    expected_csrf: &str,
) -> Result<RequestTarget, WebError> {
    let host = request.host.split(':').next().unwrap_or_default();
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err(WebError::InvalidHost);
    }
    if request.method == HttpMethod::Post && request.csrf_token.as_deref() != Some(expected_csrf) {
        return Err(WebError::CsrfRequired);
    }
    parse_target(&request.target)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetRoute {
    Dashboard,
    NetworkServices,
    SmartDnsHealth,
    Status,
    CliUpdate,
    RouteHistoryTrend,
    Diagnostics,
    HostsPreview,
    Update,
    AutoHeal,
    Policy,
    SiteRules,
    SiteGroups,
    Sources,
    XrayPolicy,
    ServerPolicy,
    Vpn,
    Pac,
}

impl GetRoute {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Dashboard => "/",
            Self::NetworkServices => "/api/network-services",
            Self::SmartDnsHealth => "/api/smart-dns-health",
            Self::Status => "/api/status",
            Self::CliUpdate => "/api/cli-update",
            Self::RouteHistoryTrend => "/api/route-history/trend",
            Self::Diagnostics => "/api/diagnostics",
            Self::HostsPreview => "/api/hosts-preview",
            Self::Update => "/api/update",
            Self::AutoHeal => "/api/auto-heal",
            Self::Policy => "/api/policy",
            Self::SiteRules => "/api/site-rules",
            Self::SiteGroups => "/api/site-groups",
            Self::Sources => "/api/sources",
            Self::XrayPolicy => "/api/xray-policy",
            Self::ServerPolicy => "/api/server-policy",
            Self::Vpn => "/api/vpn",
            Self::Pac => "/proxy.pac",
        }
    }

    fn from_path(path: &str) -> Option<Self> {
        [
            Self::Dashboard,
            Self::NetworkServices,
            Self::SmartDnsHealth,
            Self::Status,
            Self::CliUpdate,
            Self::RouteHistoryTrend,
            Self::Diagnostics,
            Self::HostsPreview,
            Self::Update,
            Self::AutoHeal,
            Self::Policy,
            Self::SiteRules,
            Self::SiteGroups,
            Self::Sources,
            Self::XrayPolicy,
            Self::ServerPolicy,
            Self::Vpn,
            Self::Pac,
        ]
        .into_iter()
        .find(|route| route.path() == path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostRoute {
    ExitCountry,
    SiteRule,
    SiteGroups,
    Sources,
    ConnectionCompare,
    SmartDnsHealth,
    NetworkServices,
    QuickSetup,
    Profile,
    Connection,
    Endpoint,
    DiagnosticsRun,
    Update,
    CliUpdate,
    AutoHeal,
    AutoHealRun,
    Policy,
    Off,
    ProxyMode,
    Vpn,
    Hosts,
}

impl PostRoute {
    pub const fn path(self) -> &'static str {
        match self {
            Self::ExitCountry => "/api/exit-country",
            Self::SiteRule => "/api/site-rule",
            Self::SiteGroups => "/api/site-groups",
            Self::Sources => "/api/sources",
            Self::ConnectionCompare => "/api/connection-compare",
            Self::SmartDnsHealth => "/api/smart-dns-health",
            Self::NetworkServices => "/api/network-services",
            Self::QuickSetup => "/api/quick-setup",
            Self::Profile => "/api/profile",
            Self::Connection => "/api/connection",
            Self::Endpoint => "/api/endpoint",
            Self::DiagnosticsRun => "/api/diagnostics/run",
            Self::Update => "/api/update",
            Self::CliUpdate => "/api/cli-update",
            Self::AutoHeal => "/api/auto-heal",
            Self::AutoHealRun => "/api/auto-heal/run",
            Self::Policy => "/api/policy",
            Self::Off => "/api/off",
            Self::ProxyMode => "/api/proxy-mode",
            Self::Vpn => "/api/vpn",
            Self::Hosts => "/api/hosts",
        }
    }

    fn from_path(path: &str) -> Option<Self> {
        [
            Self::ExitCountry,
            Self::SiteRule,
            Self::SiteGroups,
            Self::Sources,
            Self::ConnectionCompare,
            Self::SmartDnsHealth,
            Self::NetworkServices,
            Self::QuickSetup,
            Self::Profile,
            Self::Connection,
            Self::Endpoint,
            Self::DiagnosticsRun,
            Self::Update,
            Self::CliUpdate,
            Self::AutoHeal,
            Self::AutoHealRun,
            Self::Policy,
            Self::Off,
            Self::ProxyMode,
            Self::Vpn,
            Self::Hosts,
        ]
        .into_iter()
        .find(|route| route.path() == path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutedRequest {
    Get {
        route: GetRoute,
        target: RequestTarget,
    },
    Post {
        route: PostRoute,
        target: RequestTarget,
    },
}

pub fn route_request(request: &WebRequest, expected_csrf: &str) -> Result<RoutedRequest, WebError> {
    let target = authorize_request(request, expected_csrf)?;
    match request.method {
        HttpMethod::Get => GetRoute::from_path(&target.path)
            .map(|route| RoutedRequest::Get { route, target })
            .ok_or(WebError::UnknownRoute),
        HttpMethod::Post => PostRoute::from_path(&target.path)
            .map(|route| RoutedRequest::Post { route, target })
            .ok_or(WebError::UnknownRoute),
        HttpMethod::Unsupported => Err(WebError::MethodNotAllowed),
    }
}

pub fn render_error(error: &WebError) -> WebResponse {
    let (status, message) = match error {
        WebError::InvalidTarget => (StatusCode::BadRequest, "Некорректный запрос"),
        WebError::InvalidHost => (StatusCode::Forbidden, "Недопустимый Host"),
        WebError::CsrfRequired => (StatusCode::Forbidden, "Команда отклонена"),
        WebError::UnknownRoute => (StatusCode::NotFound, "Не найдено"),
        WebError::MethodNotAllowed => (StatusCode::MethodNotAllowed, "Метод не поддерживается"),
        WebError::InvalidInput(message) => (StatusCode::BadRequest, *message),
        WebError::InvalidJson => (StatusCode::BadRequest, "Некорректное тело запроса"),
        WebError::UnsupportedAction => (StatusCode::BadRequest, "Действие не поддерживается"),
        WebError::BodyTooLarge => (StatusCode::BadRequest, "Тело запроса слишком большое"),
    };
    WebResponse::new(
        status,
        ContentType::Json,
        format!("{{\"error\":\"{}\"}}", escape_json(message)),
    )
}

const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// The common HTTP runtime owns transport and request checks. Platform effects
/// remain behind the command channel and are never reported as successful here.
pub struct WebServer {
    listener: TcpListener,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: String,
}

impl WebServer {
    pub async fn bind(
        address: impl tokio::net::ToSocketAddrs,
        state: Arc<RwLock<State>>,
        commands: mpsc::Sender<Command>,
        csrf_token: impl Into<String>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(address).await?,
            state,
            commands,
            csrf_token: csrf_token.into(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self, mut shutdown: oneshot::Receiver<()>) -> std::io::Result<()> {
        let background = if self.local_addr()?.port() == DEFAULT_WEB_PORT {
            Some(tokio::spawn(scheduler::run(
                Arc::clone(&self.state),
                self.csrf_token.clone(),
            )))
        } else {
            None
        };
        let fresh_sources = (self.local_addr()?.port() == DEFAULT_WEB_PORT)
            .then(|| tokio::spawn(sources::keep_fresh()));
        let support_worker = if self.local_addr()?.port() == DEFAULT_WEB_PORT {
            Some(tokio::spawn(support::run(
                Arc::clone(&self.state),
                self.csrf_token.clone(),
            )))
        } else {
            None
        };
        let result = loop {
            tokio::select! {
                result = self.listener.accept() => {
                    let (stream, _) = match result {
                        Ok(connection) => connection,
                        Err(error) => break Err(error),
                    };
                    let state = Arc::clone(&self.state);
                    let commands = self.commands.clone();
                    let csrf_token = self.csrf_token.clone();
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, state, commands, &csrf_token).await;
                    });
                }
                _ = &mut shutdown => break Ok(()),
            }
        };
        if let Some(background) = background {
            background.abort();
            let _ = background.await;
        }
        if let Some(worker) = fresh_sources {
            worker.abort();
            let _ = worker.await;
        }
        if let Some(worker) = support_worker {
            worker.abort();
            let _ = worker.await;
        }
        result
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
) -> std::io::Result<()> {
    let request = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_http_request(&mut stream),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request timed out"))??;
    let response = match request {
        Ok(request) => handle_http_request(request, state, commands, csrf_token).await,
        Err(error) => render_error(&error),
    };
    write_http_response(&mut stream, response).await
}

#[derive(Debug)]
struct RawHttpRequest {
    local_port: u16,
    method: HttpMethod,
    target: String,
    host: String,
    origin: Option<String>,
    csrf_token: Option<String>,
    bez_csrf: Option<String>,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<Result<RawHttpRequest, WebError>> {
    let mut buffer = Vec::with_capacity(4096);
    let header_end = loop {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Err(WebError::InvalidTarget));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_REQUEST_BYTES {
            return Ok(Err(WebError::BodyTooLarge));
        }
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header_text = std::str::from_utf8(&buffer[..header_end - 4])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid headers"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut request_parts = request_line.split_whitespace();
    let method = match request_parts.next() {
        Some("GET") => HttpMethod::Get,
        Some("POST") => HttpMethod::Post,
        _ => HttpMethod::Unsupported,
    };
    let target = request_parts.next().unwrap_or_default().to_owned();
    let mut host = None;
    let mut origin = None;
    let mut csrf_token = None;
    let mut bez_csrf = None;
    let mut content_length = 0_usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(value.trim().to_owned()),
            "origin" => origin = Some(value.trim().to_owned()),
            "x-csrf-token" => csrf_token = Some(value.trim().to_owned()),
            "x-bez-csrf" => bez_csrf = Some(value.trim().to_owned()),
            "content-length" => {
                content_length = value.trim().parse().map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid content length")
                })?;
            }
            _ => {}
        }
    }
    if content_length > MAX_REQUEST_BYTES {
        return Ok(Err(WebError::BodyTooLarge));
    }
    while buffer.len() < header_end + content_length {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Err(WebError::InvalidTarget));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let host = host.unwrap_or_default();
    Ok(Ok(RawHttpRequest {
        local_port: stream.local_addr()?.port(),
        method,
        target,
        host,
        origin,
        csrf_token,
        bez_csrf,
        body: buffer[header_end..header_end + content_length].to_vec(),
    }))
}

fn request_path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

fn is_v1_path(target: &str) -> bool {
    request_path(target).starts_with("/api/v1/")
}

fn v1_host_allowed(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn v1_origin_allowed(origin: Option<&str>, port: u16) -> bool {
    origin.is_none()
        || origin.is_some_and(|origin| {
            origin == format!("http://127.0.0.1:{port}")
                || origin == format!("http://localhost:{port}")
        })
}

fn v1_contract() -> serde_json::Value {
    let mut contract: serde_json::Value =
        serde_json::from_str(include_str!("web/assets/contract.json"))
            .expect("generated desktop contract must be valid JSON");
    contract["clientVersion"] = serde_json::json!(runtime_release_version());
    contract["sourceCommit"] =
        serde_json::json!(option_env!("BEZ_SOURCE_COMMIT").unwrap_or("unknown"));
    contract["runtimeEngine"] = serde_json::json!("rust");
    contract
}

/// The application icon as an address that needs no second request.
fn icon_address() -> String {
    include_str!("../../../assets/icon/app-small.svg")
        .chars()
        .fold(
            String::from("data:image/svg+xml,"),
            |mut address, letter| {
                if letter.is_ascii_alphanumeric() || "-_.~/:=,;() ".contains(letter) {
                    address.push(letter);
                } else {
                    let mut bytes = [0; 4];
                    for byte in letter.encode_utf8(&mut bytes).bytes() {
                        let _ = write!(address, "%{byte:02X}");
                    }
                }
                address
            },
        )
}

/// The single Bez web page. `/advanced` is kept as an alias so old bookmarks
/// and tray builds that still link there open the same page.
fn interactive_page(csrf_token: &str) -> WebResponse {
    let token = serde_json::to_string(csrf_token)
        .expect("string serializes")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    WebResponse::new(
        StatusCode::Ok,
        ContentType::Html,
        include_str!("web/assets/advanced.html")
            .replace("\"__BEZ_CSRF__\"", &token)
            .replace("__BEZ_ICON__", &icon_address()),
    )
}

fn v1_capability_actions(state: &State) -> Vec<&'static str> {
    if state.observe_only {
        Vec::new()
    } else {
        vec!["endpoint"]
    }
}

fn v1_menu(state: &State) -> serde_json::Value {
    let actions = v1_capability_actions(state);
    let selected = state.selector.selected.as_deref();
    let candidates = state
        .candidates
        .values()
        .filter_map(|candidate| {
            if !actions.contains(&"endpoint") {
                return None;
            }
            Some(serde_json::json!({
                "id": candidate.id,
                "kind": "action",
                "label": candidate.id,
                "enabled": candidate.eligible,
                "checked": selected == Some(candidate.id.as_str()),
                "payload": {"action": "endpoint", "value": candidate.id}
            }))
        })
        .collect::<Vec<_>>();
    serde_json::json!([
        {"id":"status","kind":"status","label":"" ,"enabled":false,"checked":false},
        {"id":"endpoint","kind":"submenu","label":"Выход","enabled":true,"checked":false,"children":candidates}
    ])
}

/// Shared HTTP contract with a concrete platform state; it must never mistake
/// an autoheal probe lease for an OS-level system VPN or Global proxy.
#[cfg(test)]
fn v1_with_desktop_snapshot(
    mut payload: serde_json::Value,
    snapshot: &DesktopSnapshot,
) -> serde_json::Value {
    let connection = snapshot.observed_connection();
    let selected = snapshot.selected_endpoint.as_str();
    let strategy = bez_domain::auto_route::endpoint_strategy_name(selected);
    payload["running"] = serde_json::json!(snapshot.socks_listening);
    payload["connection"] = serde_json::json!(connection);
    payload["connectionStatus"] = serde_json::json!(match connection {
        "local" => "Local · proxy только для приложений",
        "off" => "Bez: локальный proxy не работает",
        _ => "Системный режим требует проверки состояния macOS",
    });
    payload["statusLabel"] = payload["connectionStatus"].clone();
    payload["routing"]["mode"] = serde_json::json!(snapshot.profile);
    payload["endpoint"]["selected"] = serde_json::json!(selected);
    // The Rust observer cannot yet read the independently selected
    // main/AI Xray balancers: show null rather than a bootstrap candidate.
    payload["endpoint"]["active"] = serde_json::Value::Null;
    payload["endpoint"]["statusLabel"] = serde_json::json!(format!(
        "Выход: {selected}; активный маршрут не подтверждён"
    ));
    payload["endpoint"]["strategy"] = serde_json::json!(strategy);
    payload["proxy"]["http"] = serde_json::json!(snapshot.http_port);
    payload["proxy"]["socks"] = serde_json::json!(snapshot.socks_port);
    payload["proxyManaged"] = serde_json::json!(false);
    payload["smartDns"]["configured"] = serde_json::json!(snapshot.smart_dns_configured);
    payload["smartDns"]["running"] = serde_json::json!(false);
    payload["smartDns"]["state"] = serde_json::json!(if snapshot.smart_dns_configured {
        "configured-unverified"
    } else {
        "off"
    });
    payload
}

fn v1_state(state: &State, csrf_token: &str) -> serde_json::Value {
    let selected = state.selector.selected.clone();
    let candidates = state
        .candidates
        .values()
        .map(|candidate| {
            serde_json::json!({
                "id": candidate.id,
                "label": candidate.id,
                "eligible": candidate.eligible,
                "healthy": candidate.eligible,
                "latencyMs": serde_json::Value::Null
            })
        })
        .collect::<Vec<_>>();
    let actions = v1_capability_actions(state);
    let connection = if state.active.is_some() { "vpn" } else { "off" };
    let status_key = if state.active.is_some() {
        "ready"
    } else if state.pending_switch.is_some() {
        "degraded"
    } else {
        "off"
    };
    serde_json::json!({
        "schema": "bez.desktop.state.v1",
        "platform": std::env::consts::OS,
        "contractVersion": 1,
        "clientVersion": runtime_release_version(),
        "running": true,
        "connection": connection,
        "transport": serde_json::Value::Null,
        "connectionStatus": if connection == "vpn" { "VPN · системный туннель" } else { "Без подключения" },
        "routing": {"mode": "smart", "default": "direct"},
        "endpoint": {
            "selected": selected,
            "active": state.active.as_ref().map(|lease| lease.candidate.clone()),
            "statusLabel": endpoint_status_label(state),
            "candidates": candidates,
            "strategy": "leastping"
        },
        "capabilities": {
            "actions": actions,
            "profiles": [],
            "connections": [],
            "transports": []
        },
        "update": {"state": "idle", "current": runtime_release_version(), "automatic": false},
        "network": {"kind": format!("{:?}", state.network.kind).to_lowercase(), "interface": state.network.interface, "label": ""},
        "hosts": {"targets": [], "groups": []},
        "activeTunnels": [],
        "proxy": {"http": DEFAULT_HTTP_PROXY_PORT, "socks": DEFAULT_SOCKS_PROXY_PORT},
        "proxyManaged": false,
        "proxyDiagnostics": {"status": "unknown", "pac": "unknown", "conflict": false},
        "wsl": {"enabled": false, "status": "unsupported", "canRestore": false, "restartRequired": false},
        "support": {"telemetryEnabled": false, "supportEnabled": false, "consentUntil": serde_json::Value::Null, "lastAction": serde_json::Value::Null},
        "smartDns": {"configured": false, "running": false, "perService": false, "state": "unknown", "lastError": serde_json::Value::Null},
        "menu": v1_menu(state),
        "csrfToken": csrf_token,
        "statusLabel": match status_key { "ready" => "Bez: подключено", "degraded" => "Bez: проверьте соединение", _ => "Bez: выключено" }
    })
}

static NATIVE_ACTION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Another VPN that carries the ordinary traffic of the computer.
fn other_vpn(payload: &serde_json::Value) -> Option<String> {
    let network = &payload["network"];
    let route = network["observedRouteInterface"].as_str()?;
    let tunnel = ["utun", "ipsec", "ppp", "tun", "wg"]
        .iter()
        .any(|name| route.starts_with(name));
    let ours = payload["connection"] == "vpn";
    (tunnel && !ours && network["interface"].as_str() != Some(route))
        .then(crate::native_cli::other_vpn_name)
}
/// Expects a state as the running system reported it, before any projection.
fn add_main_status(payload: &mut serde_json::Value) {
    if let Some(name) = other_vpn(payload) {
        payload["network"]["otherVpn"] = serde_json::json!(name);
    }
    payload["mainStatus"] = crate::native_cli::main_status(payload);
}
pub(crate) fn current_network_context() -> serde_json::Value {
    operations::access_network()
}

fn native_desktop_available() -> bool {
    crate::native_cli::available()
}

fn native_supports(arguments: &[String]) -> bool {
    crate::runtime_cli::supports(arguments) || crate::native_cli::supports(arguments)
}

fn merge_object(target: &mut serde_json::Value, source: serde_json::Value) {
    match (target.as_object_mut(), source) {
        (Some(target), serde_json::Value::Object(source)) => {
            for (key, value) in source {
                if let Some(previous) = target.get_mut(&key) {
                    merge_object(previous, value);
                } else {
                    target.insert(key, value);
                }
            }
        }
        (_, source) => *target = source,
    }
}

async fn desktop_state(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Result<serde_json::Value, WebResponse> {
    let runtime = state.read().await.clone();
    let mut payload = v1_state(&runtime, csrf_token);
    if native_desktop_available() {
        let snapshot = tokio::task::spawn_blocking(|| {
            let mut snapshot = crate::native_cli::snapshot()?;
            operations::enrich_measurements(&mut snapshot);
            let registration = if cfg!(any(target_os = "macos", target_os = "linux")) {
                crate::native_cli::browser_registration(&["status".into()])
                    .ok()
                    .and_then(|output| serde_json::from_str::<serde_json::Value>(&output).ok())
            } else {
                None
            };
            let healing = if cfg!(target_os = "macos") {
                crate::native_cli::execute_guarded(&["heal".into(), "status".into()], || true)
                    .ok()
                    .and_then(|output| serde_json::from_str::<serde_json::Value>(&output).ok())
            } else {
                None
            };
            snapshot["browserRecovery"] = native::browser_recovery_state(
                std::env::consts::OS,
                registration.as_ref(),
                healing.as_ref(),
            );
            if let Ok(update) = crate::runtime_cli::update_status() {
                snapshot["update"] = serde_json::json!({
                    "state": update["state"], "current": update["currentVersion"],
                    "automatic": update["autoUpdateEnabled"], "latest": update["latestVersion"],
                    "label": update["error"].as_str().unwrap_or(""),
                    "error": update["error"],
                });
            }
            Ok::<_, crate::native_cli::Error>(snapshot)
        })
        .await
        .map_err(|_| {
            native_failure(
                "native_state_unavailable",
                "Не удалось прочитать состояние клиента",
            )
        })?
        .map_err(|_| {
            native_failure(
                "native_state_unavailable",
                "Не удалось прочитать состояние клиента",
            )
        })?;
        // Probe state never substitutes for OS readback. The platform supplies
        // connection, profile, selection and live proxy ownership.
        payload["endpoint"]["active"] = serde_json::Value::Null;
        payload["endpoint"]["candidates"] = serde_json::json!([]);
        merge_object(&mut payload, snapshot);
        payload["routing"]["default"] = v1_contract()["profiles"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["id"] == payload["routing"]["mode"])
            })
            .and_then(|item| item.get("default"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        payload["support"] = support::view(payload["telemetry"]["enabled"] == true);
        if payload["transition"]["active"] == true || payload["transition"]["stage"] == "failed" {
            payload["statusLabel"] = payload["transition"]["statusLabel"].clone();
        }
        let selection_label = match payload["endpoint"]["selected"].as_str() {
            Some("auto" | "auto-leastping") => "Авто: задержка",
            Some("auto-maxspeed") => "Авто: скорость",
            Some("auto-balanced") => "Авто",
            Some("" | "unknown") | None => "Не выбран",
            Some(value) => value,
        }
        .to_owned();
        payload["endpoint"]["selectionLabel"] = serde_json::json!(selection_label);
        let endpoint = payload["endpoint"]["active"]
            .as_str()
            .unwrap_or(&selection_label);
        let display = payload["endpoint"]["candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["id"].as_str() == Some(endpoint))
            .and_then(|row| row["label"].as_str())
            .unwrap_or(endpoint);
        payload["endpoint"]["statusLabel"] = serde_json::json!(format!("Выход: {display}"));
        add_main_status(&mut payload);
        if payload["transition"]["active"] != true && payload["transition"]["stage"] != "failed" {
            payload["statusLabel"] = payload["mainStatus"]["title"].clone();
            payload["connectionStatus"] = payload["mainStatus"]["detail"].clone();
        }
        native::capabilities(&mut payload, native_supports);
        payload["autoHeal"] = scheduler::payload();
        payload["detailsUrl"] = serde_json::json!("/#advanced");
        payload["menu"] = native::menu(&v1_contract(), &payload);
    }
    let observed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    payload["configRevision"] = serde_json::json!(operations::config_revision());
    payload["trayStatus"] = tray_status::project(
        &payload,
        observed_at,
        &crate::native_cli::traffic_snapshot(),
    );
    payload["clientVersion"] = serde_json::json!(runtime_release_version());
    payload["sourceCommit"] =
        serde_json::json!(option_env!("BEZ_SOURCE_COMMIT").unwrap_or("unknown"));
    payload["runtimeEngine"] = serde_json::json!("rust");
    Ok(payload)
}

fn native_failure(code: &str, message: &str) -> WebResponse {
    WebResponse::new(
        StatusCode::ServiceUnavailable,
        ContentType::Json,
        serde_json::json!({"ok":false,"error":message,"code":code}).to_string(),
    )
}

async fn native_command(arguments: Vec<String>) -> Result<String, WebResponse> {
    native_command_guarded(arguments, None).await
}

async fn native_command_guarded(
    arguments: Vec<String>,
    consent_key: Option<String>,
) -> Result<String, WebResponse> {
    if consent_key
        .as_ref()
        .is_some_and(|key| !support::still_active(key))
    {
        return Err(WebResponse::new(StatusCode::Forbidden,ContentType::Json,
            "{\"ok\":false,\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь истекло или отозвано\"}"));
    }
    if !native_supports(&arguments) {
        return Err(unsupported_action_response());
    }
    tokio::task::spawn_blocking(move || {
        if consent_key.as_ref().is_some_and(|key| !support::still_active(key)) {
            return Err("support_consent_expired".into());
        }
        if crate::runtime_cli::supports(&arguments) {
            if consent_key.is_some() { return Err("support_action_unavailable".into()); }
            crate::runtime_cli::execute(&arguments)
        } else {
            crate::native_cli::execute_guarded(&arguments, || consent_key.as_ref().is_none_or(|key| support::still_active(key)))
        }
    })
    .await
    .map_err(|_| {
        native_failure(
            "native_command_failed",
            "Операция клиента завершилась с ошибкой",
        )
    })?
    .map_err(|error| {
        let message = error.to_string();
        if message == "support_consent_expired" {
            return WebResponse::new(StatusCode::Forbidden,ContentType::Json,
                "{\"ok\":false,\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь истекло или отозвано\"}");
        }
        for confirmation in ["profile-cache", "hosts-unverified"] {
            if message == format!("confirmation_required:{confirmation}") {
                return WebResponse::new(
                    StatusCode::Conflict,
                    ContentType::Json,
                    serde_json::json!({
                        "ok":false,"code":"confirmation_required","confirmation":confirmation,
                        "error":v1_contract()["confirmations"][confirmation]["message"],
                        "message":v1_contract()["confirmations"][confirmation]["message"],
                    })
                    .to_string(),
                );
            }
        }
        if message == "policy_conflict" {
            return WebResponse::new(StatusCode::Conflict, ContentType::Json,
                "{\"error\":\"Правила изменились; обновите список и повторите изменение\",\"code\":\"policy_conflict\"}");
        }
        native_failure("native_command_failed", &message)
    })
}

fn json_output(output: &str) -> serde_json::Value {
    serde_json::from_str(output).unwrap_or_else(|_| serde_json::json!({"detail":output.trim()}))
}

async fn perform_desktop_action(
    payload: serde_json::Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> WebResponse {
    perform_desktop_action_guarded(payload, state, csrf_token, None).await
}

async fn perform_desktop_action_guarded(
    payload: serde_json::Value,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
    consent_key: Option<String>,
) -> WebResponse {
    let _guard = match NATIVE_ACTION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => return WebResponse::new(StatusCode::Conflict, ContentType::Json,
            "{\"ok\":false,\"code\":\"operation_busy\",\"error\":\"Другая операция Bez ещё выполняется\"}"),
    };
    let before = match desktop_state(Arc::clone(&state), csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    if let Err(code) = native::validate_action(&payload, &before, &v1_contract()) {
        return action_error_response(code);
    }
    if payload["action"] == "check" {
        if consent_key
            .as_ref()
            .is_some_and(|key| !support::still_active(key))
        {
            return WebResponse::new(
                StatusCode::Forbidden,
                ContentType::Json,
                "{\"code\":\"support_consent_expired\",\"error\":\"Согласие на помощь отозвано\"}",
            );
        }
        let response = operations::run_diagnostics(
            "/api/diagnostics/run",
            &serde_json::json!({}),
            state,
            csrf_token,
        )
        .await;
        if response.status != StatusCode::Ok {
            return response;
        }
        let mut result = json_output(&response.body);
        result["operation"] =
            json_output(&legacy::diagnostics("/api/diagnostics?network=current").body);
        return WebResponse::new(StatusCode::Ok, ContentType::Json, result.to_string());
    }
    let mut arguments = match native::arguments(&payload) {
        Ok(arguments) => arguments,
        Err(code) => return action_error_response(code),
    };
    if payload["confirmation"] == "hosts-unverified" {
        arguments.push("--accept-unverified".into());
    }
    if payload["action"] == "check" {
        arguments.push("--json".into());
    }
    let queued_upgrade = payload["action"] == "upgrade";
    if queued_upgrade {
        arguments = vec!["auto-update".into(), "now".into()];
    }
    let configuration_update = payload["action"] == "update";
    if configuration_update {
        operations::update_state("running", None);
    }
    let output = match native_command_guarded(arguments, consent_key).await {
        Ok(output) => {
            if configuration_update {
                operations::update_state("done", None);
            }
            output
        }
        Err(response) => {
            if configuration_update {
                operations::update_state("error", json_output(&response.body)["error"].as_str());
            }
            return response;
        }
    };
    let after = match desktop_state(state, csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let result = json_output(&output);
    if queued_upgrade {
        return WebResponse::new(
            StatusCode::Accepted,
            ContentType::Json,
            serde_json::json!({
                "accepted":true,"operation":"upgrade","message":output.trim(),"state":after
            })
            .to_string(),
        );
    }
    WebResponse::new(StatusCode::Ok, ContentType::Json, serde_json::json!({
        "ok":result["ok"].as_bool().unwrap_or(true), "message":result["message"].as_str().or(result["detail"].as_str()).unwrap_or("Операция выполнена"),
        "result":result, "state":after, "checks":result.get("checks"),
        "operation":if configuration_update{json_output(&operations::read_state_json("update-state.json").body)}else{serde_json::Value::Null},
    }).to_string())
}

async fn legacy_status(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Result<serde_json::Value, WebResponse> {
    let state = desktop_state(state, csrf_token).await?;
    tokio::task::spawn_blocking(move || legacy::status(state))
        .await
        .map_err(|_| {
            native_failure(
                "state_unavailable",
                "Не удалось прочитать подробное состояние",
            )
        })
}

async fn native_json_read(arguments: &[&str]) -> WebResponse {
    match native_command(arguments.iter().map(|value| (*value).to_owned()).collect()).await {
        Ok(output) => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            json_output(&output).to_string(),
        ),
        Err(response) => response,
    }
}

async fn handle_native_legacy(
    request: &RawHttpRequest,
    state: Arc<RwLock<State>>,
    csrf_token: &str,
) -> Option<WebResponse> {
    let path = request_path(&request.target);
    if !native_desktop_available() {
        return None;
    }
    if !v1_host_allowed(&request.host, request.local_port)
        || !v1_origin_allowed(request.origin.as_deref(), request.local_port)
    {
        return Some(render_error(&WebError::InvalidHost));
    }
    if request.method == HttpMethod::Post
        && request
            .bez_csrf
            .as_deref()
            .or(request.csrf_token.as_deref())
            != Some(csrf_token)
    {
        return Some(WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Сессия Bez обновилась\",\"code\":\"csrf_mismatch\"}",
        ));
    }
    if request.method == HttpMethod::Get {
        let response = match path {
            "/api/status" => match legacy_status(state, csrf_token).await {
                Ok(snapshot) => {
                    WebResponse::new(StatusCode::Ok, ContentType::Json, snapshot.to_string())
                }
                Err(response) => response,
            },
            "/api/network-services" => native_json_read(&["network-services"]).await,
            "/api/smart-dns-health" => native_json_read(&["smart-dns-health", "get"]).await,
            "/api/cli-update" => native_json_read(&["auto-update", "status"]).await,
            "/api/vpn" => match legacy_status(state, csrf_token).await {
                Ok(value) => {
                    WebResponse::new(StatusCode::Ok, ContentType::Json, value["vpn"].to_string())
                }
                Err(response) => response,
            },
            "/api/xray-policy" => details::xray_policy(),
            "/api/server-policy" => {
                details::server_policy(
                    request
                        .target
                        .split_once('?')
                        .is_some_and(|(_, q)| q.split('&').any(|p| p == "refresh=1")),
                )
                .await
            }
            "/api/hosts-preview" => operations::hosts_preview(),
            "/api/diagnostics" => legacy::diagnostics(&request.target),
            "/api/route-history/trend" => legacy::trend(&request.target),
            "/api/policy" => operations::read_state_json("custom-policy.json"),
            "/api/site-rules" | "/api/site-groups" => policy::read().await,
            "/api/sources" => sources::read().await,
            "/api/tailscale-smart" => tailscale::read().await,
            "/api/egress" => tailscale::egress().await,
            "/api/auto-heal" => WebResponse::new(
                StatusCode::Ok,
                ContentType::Json,
                scheduler::payload().to_string(),
            ),
            "/api/update" => operations::read_state_json("update-state.json"),
            "/api/report" => match desktop_state(state, csrf_token).await {
                Ok(snapshot) => report::read(snapshot).await,
                Err(response) => response,
            },
            "/api/support-settings" => match desktop_state(state, csrf_token).await {
                Ok(snapshot) => WebResponse::new(
                    StatusCode::Ok,
                    ContentType::Json,
                    serde_json::json!({"support":snapshot["support"]}).to_string(),
                ),
                Err(response) => response,
            },
            "/proxy.pac" => operations::pac(),
            _ => return None,
        };
        return Some(response);
    }
    if request.method != HttpMethod::Post {
        return None;
    }
    let payload: serde_json::Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => return Some(render_error(&WebError::InvalidJson)),
    };
    let action = match path {
        "/api/profile" => Some(
            serde_json::json!({"action":"profile","value":match payload["profile"].as_str() {
                Some("all")=>"full",Some("ru")=>"except-ru",Some(value)=>value,None=>"",
            }}),
        ),
        "/api/connection" => {
            Some(serde_json::json!({"action":"connection","value":payload["mode"]}))
        }
        "/api/off" => Some(serde_json::json!({"action":"off"})),
        "/api/endpoint" => Some(if payload["endpoint"] == "auto" {
            serde_json::json!({"action":match payload["strategy"].as_str(){Some("maxspeed")=>"endpoint-auto-speed",Some("balanced")=>"endpoint-auto-balanced",_=>"endpoint-auto-ping"}})
        } else {
            serde_json::json!({"action":"endpoint","value":payload["endpoint"]})
        }),
        "/api/update" => Some(serde_json::json!({"action":"update"})),
        "/api/hosts" => {
            if payload["target"] == "refresh" {
                Some(serde_json::json!({"action":"hosts-target","value":"sync"}))
            } else {
                Some(serde_json::json!({"action":"hosts-target","value":payload["target"]}))
            }
        }
        "/api/cli-update" => Some(match payload["action"].as_str() {
            Some("enable") => serde_json::json!({"action":"auto-update","value":true}),
            Some("disable") => serde_json::json!({"action":"auto-update","value":false}),
            Some("install") => serde_json::json!({"action":"upgrade"}),
            _ => return Some(native_json_read(&["auto-update", "check"]).await),
        }),
        _ => None,
    };
    if let Some(mut action) = action {
        if let Some(confirmation) = payload.get("confirmation") {
            action["confirmation"] = confirmation.clone();
        }
        return Some(perform_desktop_action(action, state, csrf_token).await);
    }
    if path == "/api/sources" {
        return Some(sources::apply(&payload).await);
    }
    if path == "/api/tailscale-smart" {
        return Some(tailscale::apply(&payload).await);
    }
    if path == "/api/connection-compare" {
        if !payload.as_object().is_some_and(|object| object.is_empty()) {
            return Some(action_error_response("invalid_value"));
        }
        return Some(details::connection_compare().await);
    }
    if matches!(
        path,
        "/api/quick-setup" | "/api/diagnostics/run" | "/api/auto-heal/run"
    ) {
        return Some(operations::run_diagnostics(path, &payload, state, csrf_token).await);
    }
    if matches!(path, "/api/site-rule" | "/api/site-groups" | "/api/policy") {
        let response = policy::apply(path, &payload).await;
        if path == "/api/policy" && response.status == StatusCode::Ok {
            let mut result = json_output(&response.body);
            match legacy_status(state, csrf_token).await {
                Ok(value) => result["status"] = value,
                Err(response) => return Some(response),
            }
            return Some(WebResponse::new(
                StatusCode::Ok,
                ContentType::Json,
                result.to_string(),
            ));
        }
        return Some(response);
    }
    if path == "/api/auto-heal" {
        return Some(scheduler::configure(&payload));
    }
    if path == "/api/support-settings" && payload.get("supportEnabled").is_some() {
        return Some(support::configure(&payload).await);
    }
    let arguments = match path {
        "/api/support-settings" => {
            let object = match payload.as_object() {
                Some(value) => value,
                None => return Some(render_error(&WebError::InvalidJson)),
            };
            if object.len() != 1 || !payload["telemetryEnabled"].is_boolean() {
                return Some(unsupported_action_response());
            }
            vec![
                "telemetry".to_owned(),
                if payload["telemetryEnabled"] == true {
                    "on"
                } else {
                    "off"
                }
                .to_owned(),
            ]
        }
        "/api/smart-dns-health" => {
            vec!["smart-dns-health".into(), "set".into(), payload.to_string()]
        }
        "/api/network-services" => {
            if payload["action"] == "authorize" {
                if payload.as_object().is_none_or(|object| object.len() != 1) {
                    return Some(action_error_response("invalid_value"));
                }
                vec!["setup-privileges".into()]
            } else {
                vec!["network-services".into(), payload.to_string()]
            }
        }
        "/api/proxy-mode" => vec![
            "proxy-mode".into(),
            payload["mode"].as_str().unwrap_or("").into(),
        ],
        // Only where the system asks for the confirmation in its own window.
        "/api/vpn" if payload["setup"] == true => {
            if !crate::native_cli::vpn_offer().setup_here {
                return Some(action_error_response("invalid_value"));
            }
            vec!["vpn".into(), "setup".into()]
        }
        "/api/vpn" if payload["killSwitch"].is_boolean() => {
            let value = if payload["killSwitch"] == true {
                "on"
            } else {
                "off"
            };
            vec!["vpn".into(), "kill-switch".into(), value.into()]
        }
        "/api/vpn" => {
            if !payload["enabled"].is_boolean() {
                return Some(action_error_response("invalid_value"));
            }
            if payload["enabled"] == true {
                let backend = payload["backend"].as_str().unwrap_or("auto");
                if !matches!(backend, "auto" | "xray" | "sing-box") {
                    return Some(action_error_response("invalid_value"));
                }
                vec!["vpn".into(), "on".into(), backend.into()]
            } else {
                vec!["vpn".into(), "off".into()]
            }
        }
        "/api/exit-country" => vec![
            "exit-country".into(),
            payload["profile"].as_str().unwrap_or("").into(),
            payload["main"].as_str().unwrap_or("").into(),
            payload["ai"].to_string(),
        ],
        _ => return None,
    };
    let _guard =
        match NATIVE_ACTION_LOCK.try_lock() {
            Ok(guard) => guard,
            Err(_) => return Some(WebResponse::new(
                StatusCode::Conflict,
                ContentType::Json,
                "{\"error\":\"Другая операция Bez ещё выполняется\",\"code\":\"operation_busy\"}",
            )),
        };
    let output = match native_command(arguments).await {
        Ok(output) => output,
        Err(response) => return Some(response),
    };
    if path == "/api/network-services" && payload["action"] == "authorize" {
        return Some(native_json_read(&["network-services"]).await);
    }
    if matches!(path, "/api/network-services" | "/api/smart-dns-health") {
        return Some(WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            json_output(&output).to_string(),
        ));
    }
    if path == "/api/support-settings" {
        support::settings_changed();
    }
    let snapshot = match desktop_state(state, csrf_token).await {
        Ok(snapshot) => snapshot,
        Err(response) => return Some(response),
    };
    let status = legacy::status(snapshot.clone());
    if path == "/api/exit-country" {
        return Some(WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            status["exitCountry"].to_string(),
        ));
    }
    Some(WebResponse::new(
        StatusCode::Ok,
        ContentType::Json,
        serde_json::json!({
            "ok":true,"message":output.trim(),"support":snapshot["support"],"state":snapshot,"status":status,
        })
        .to_string(),
    ))
}

fn endpoint_status_label(state: &State) -> String {
    state
        .active
        .as_ref()
        .map(|lease| lease.candidate.as_str())
        .or(state.selector.selected.as_deref())
        .map(|candidate| format!("Выход: {candidate}"))
        .unwrap_or_else(|| "Выход пока не выбран".into())
}

async fn handle_v1_request(
    request: RawHttpRequest,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
) -> WebResponse {
    if request.method == HttpMethod::Unsupported {
        return render_error(&WebError::MethodNotAllowed);
    }
    if !v1_host_allowed(&request.host, request.local_port) {
        return render_error(&WebError::InvalidHost);
    }
    if !v1_origin_allowed(request.origin.as_deref(), request.local_port) {
        return WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Недопустимый Origin\",\"code\":\"invalid_origin\"}",
        );
    }
    if request.method == HttpMethod::Post && request.bez_csrf.as_deref() != Some(csrf_token) {
        return WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"error\":\"Сессия Bez обновилась\",\"code\":\"csrf_mismatch\"}",
        );
    }
    let path = request_path(&request.target);
    match (request.method, path) {
        (HttpMethod::Get, "/api/v1/contract") => {
            WebResponse::new(StatusCode::Ok, ContentType::Json, v1_contract().to_string())
        }
        (HttpMethod::Get, "/api/v1/state") => match desktop_state(Arc::clone(&state), csrf_token)
            .await
        {
            Ok(payload) => WebResponse::new(StatusCode::Ok, ContentType::Json, payload.to_string()),
            Err(response) => response,
        },
        (HttpMethod::Get, "/api/v1/session") => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            serde_json::json!({"csrfToken": csrf_token}).to_string(),
        ),
        (HttpMethod::Post, "/api/v1/actions") => {
            let payload: serde_json::Value = match serde_json::from_slice(&request.body) {
                Ok(value) => value,
                Err(_) => return render_error(&WebError::InvalidJson),
            };
            if native_desktop_available() {
                return perform_desktop_action(payload, state, csrf_token).await;
            }
            let snapshot = state.read().await;
            let candidate = match validate_v1_action(&payload, &snapshot) {
                Ok(candidate) => candidate,
                Err(code) => return action_error_response(code),
            };
            if !snapshot
                .candidates
                .get(&candidate)
                .map(|candidate| candidate.eligible)
                .unwrap_or(false)
            {
                return render_error(&WebError::InvalidInput("endpoint is not eligible"));
            }
            drop(snapshot);
            match commands.send(Command::ManualSwitch { candidate }).await {
                Ok(()) => WebResponse::new(
                    StatusCode::Accepted,
                    ContentType::Json,
                    "{\"accepted\":true,\"operation\":\"endpoint\"}",
                ),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"command channel unavailable\"}",
                ),
            }
        }
        _ => render_error(&WebError::MethodNotAllowed),
    }
}

fn validate_v1_action(payload: &serde_json::Value, state: &State) -> Result<String, &'static str> {
    let object = payload.as_object().ok_or("invalid_action")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "action" | "value" | "enabled" | "transport" | "confirmation"
        )
    }) {
        return Err("invalid_action");
    }
    let action = object
        .get("action")
        .and_then(serde_json::Value::as_str)
        .ok_or("unknown_action")?;
    let known = [
        "profile",
        "connection",
        "endpoint",
        "endpoint-auto-ping",
        "endpoint-auto-speed",
        "endpoint-auto-balanced",
        "update",
        "upgrade",
        "auto-update",
        "check",
        "route-check",
        "hosts-target",
        "wsl-integration",
        "hosts-group",
        "stop-active-tunnel",
        "stop-all-bez-tunnels",
        "off",
    ];
    if !known.contains(&action) {
        return Err("unknown_action");
    }
    if !v1_capability_actions(state).contains(&action) {
        return Err("unsupported_action");
    }
    if state.observe_only {
        return Err("unsupported_action");
    }
    if object
        .keys()
        .any(|key| matches!(key.as_str(), "enabled" | "transport" | "confirmation"))
    {
        return Err("invalid_action");
    }
    let candidate = object
        .get("value")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or("invalid_value")?;
    Ok(candidate.to_owned())
}

fn action_error_response(code: &str) -> WebResponse {
    if code == "unsupported_action" {
        return unsupported_action_response();
    }
    let message = match code {
        "unknown_action" => "Действие неизвестно",
        "invalid_value" => "Значение действия некорректно",
        _ => "Некорректное действие",
    };
    WebResponse::new(
        StatusCode::BadRequest,
        ContentType::Json,
        format!("{{\"error\":\"{}\",\"code\":\"{}\"}}", message, code),
    )
}

fn unsupported_action_response() -> WebResponse {
    WebResponse::new(
        StatusCode::BadRequest,
        ContentType::Json,
        "{\"error\":\"Действие не поддерживается\",\"code\":\"unsupported_action\"}",
    )
}

async fn handle_http_request(
    request: RawHttpRequest,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
) -> WebResponse {
    if request.method == HttpMethod::Unsupported {
        return render_error(&WebError::MethodNotAllowed);
    }
    if is_v1_path(&request.target) {
        return handle_v1_request(request, state, commands, csrf_token).await;
    }
    if request.method == HttpMethod::Get
        && matches!(request_path(&request.target), "/" | "/advanced")
    {
        if !v1_host_allowed(&request.host, request.local_port)
            || !v1_origin_allowed(request.origin.as_deref(), request.local_port)
        {
            return render_error(&WebError::InvalidHost);
        }
        return interactive_page(csrf_token);
    }
    if let Some(response) = handle_native_legacy(&request, Arc::clone(&state), csrf_token).await {
        return response;
    }
    let web_request = WebRequest {
        method: request.method,
        host: request.host,
        target: request.target,
        csrf_token: request.csrf_token,
    };
    let routed = match route_request(&web_request, csrf_token) {
        Ok(routed) => routed,
        Err(error) => return render_error(&error),
    };
    match routed {
        RoutedRequest::Get {
            route: GetRoute::Status,
            ..
        } => {
            let snapshot = state.read().await.clone();
            match serde_json::to_string(&snapshot) {
                Ok(body) => WebResponse::new(StatusCode::Ok, ContentType::Json, body),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"state unavailable\"}",
                ),
            }
        }
        RoutedRequest::Post { route, .. } => match parse_action(route, &request.body) {
            Ok(command) => match commands.send(command).await {
                Ok(()) => WebResponse::new(
                    StatusCode::Accepted,
                    ContentType::Json,
                    "{\"accepted\":true}",
                ),
                Err(_) => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"command channel unavailable\"}",
                ),
            },
            Err(error) => render_error(&error),
        },
        RoutedRequest::Get { route, .. } => {
            let view = DashboardViewModel {
                version: env!("CARGO_PKG_VERSION").into(),
                connection: "runtime".into(),
                profile: "shared".into(),
                endpoint: "unknown".into(),
                endpoints: Vec::new(),
                notice: None,
            };
            let pac = PacViewModel {
                direct_domains: Vec::new(),
                proxy_domains: Vec::new(),
                blocked_domains: Vec::new(),
                http_port: DEFAULT_HTTP_PROXY_PORT,
                socks_port: DEFAULT_SOCKS_PROXY_PORT,
            };
            render_get(route, &view, None, &pac)
        }
    }
}

fn parse_action(route: PostRoute, body: &[u8]) -> Result<Command, WebError> {
    if route != PostRoute::Endpoint {
        return Err(WebError::UnsupportedAction);
    }
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| WebError::InvalidJson)?;
    let candidate = value
        .get("endpoint")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(WebError::InvalidInput("endpoint is required"))?;
    Ok(Command::ManualSwitch {
        candidate: candidate.to_owned(),
    })
}

async fn write_http_response(stream: &mut TcpStream, response: WebResponse) -> std::io::Result<()> {
    let cache = if response.no_store {
        "no-store"
    } else {
        "no-cache"
    };
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\nConnection: close\r\n\r\n",
        response.status.number(), response.content_type.value(), response.body.len(), cache
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(response.body.as_bytes()).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionMode {
    Off,
    Vpn,
    Local,
    Global,
    Http,
    Socks,
    SmartDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingProfile {
    Smart,
    Full,
    All,
    Custom,
    Ru,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionScope {
    Local,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoStrategy {
    LeastPing,
    MaxSpeed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnBackend {
    Xray,
    SingBox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMode {
    Http,
    Socks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostsTarget {
    Vpn2,
    Vusa,
    Fin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCountry {
    Auto,
    De,
    Fi,
    Us,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiCountry {
    Auto,
    Us,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AiCountryInput {
    pub country: AiCountry,
    pub max_latency_ms: u32,
    pub min_speed_mbps: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExitCountryInput {
    pub profile: RoutingProfile,
    pub main: ExitCountry,
    pub ai: Option<AiCountryInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInput {
    pub profile: RoutingProfile,
    pub scope: Option<ConnectionScope>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInput {
    pub mode: ConnectionMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInput {
    pub endpoint: String,
    pub strategy: Option<AutoStrategy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsRunInput {
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartDnsHealthInput {
    pub mode: String,
    pub timeout_seconds: u8,
    pub attempts: u8,
    pub retry_delay_seconds: u8,
    pub interval_seconds: u16,
    pub grace_seconds: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAction {
    Authorize,
    Proxy,
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Http,
    Socks,
    Off,
    Auto,
    Custom,
    Smart,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkServiceInput {
    pub action: NetworkAction,
    pub id: Option<String>,
    pub mode: Option<NetworkMode>,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickSetupInput {
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliUpdateInput {
    pub action: CliUpdateAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliUpdateAction {
    Install,
    Check,
    Enable,
    Disable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoHealInput {
    pub enabled: Option<bool>,
    pub interval_seconds: Option<u32>,
    pub speed_limit_mib_per_hour: Option<u64>,
}

impl AutoHealInput {
    pub fn validate(&self) -> Result<(), WebError> {
        if self.enabled.is_none()
            && self.interval_seconds.is_none()
            && self.speed_limit_mib_per_hour.is_none()
        {
            return Err(WebError::InvalidInput("auto-heal input is empty"));
        }
        if self
            .interval_seconds
            .is_some_and(|value| !(10..=3_600).contains(&value))
        {
            return Err(WebError::InvalidInput(
                "auto-heal interval must be 10..=3600",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyInput {
    pub block: Vec<String>,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    pub apply: bool,
    pub scope: ConnectionScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnInput {
    pub enabled: bool,
    pub backend: Option<VpnBackend>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsInput {
    pub target: HostsTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRuleAction {
    Check,
    Proxy,
    Direct,
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteGroupsAction {
    SyncPolicy,
    ImportPolicy,
    ResetPolicy,
    Save,
    Delete,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteGroupInput {
    pub id: Option<String>,
    pub enabled: bool,
    pub routing_tag: Option<String>,
    pub name: String,
    pub domains: Vec<String>,
    pub country: String,
    pub strategy: AutoStrategy,
    pub max_latency_ms: Option<f64>,
    pub min_speed_mbps: Option<f64>,
    pub check: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortableSitePolicy {
    pub schema: u8,
    pub sites: Vec<SiteRuleInput>,
    pub groups: Vec<SiteGroupInput>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteGroupsInput {
    pub action: SiteGroupsAction,
    pub revision: String,
    pub id: Option<String>,
    pub group: Option<SiteGroupInput>,
    pub policy: Option<PortableSitePolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRuleInput {
    pub address: String,
    pub action: SiteRuleAction,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PostInput {
    ExitCountry(ExitCountryInput),
    SiteRule(SiteRuleInput),
    SiteGroups(Box<SiteGroupsInput>),
    ConnectionCompare,
    SmartDnsHealth(SmartDnsHealthInput),
    NetworkServices(NetworkServiceInput),
    QuickSetup(QuickSetupInput),
    Profile(ProfileInput),
    Connection(ConnectionInput),
    Endpoint(EndpointInput),
    DiagnosticsRun(DiagnosticsRunInput),
    Update,
    CliUpdate(CliUpdateInput),
    AutoHeal(AutoHealInput),
    AutoHealRun,
    Policy(PolicyInput),
    Off,
    ProxyMode(ProxyMode),
    Vpn(VpnInput),
    Hosts(HostsInput),
}

impl PostInput {
    pub const fn route(&self) -> PostRoute {
        match self {
            Self::ExitCountry(_) => PostRoute::ExitCountry,
            Self::SiteRule(_) => PostRoute::SiteRule,
            Self::SiteGroups(_) => PostRoute::SiteGroups,
            Self::ConnectionCompare => PostRoute::ConnectionCompare,
            Self::SmartDnsHealth(_) => PostRoute::SmartDnsHealth,
            Self::NetworkServices(_) => PostRoute::NetworkServices,
            Self::QuickSetup(_) => PostRoute::QuickSetup,
            Self::Profile(_) => PostRoute::Profile,
            Self::Connection(_) => PostRoute::Connection,
            Self::Endpoint(_) => PostRoute::Endpoint,
            Self::DiagnosticsRun(_) => PostRoute::DiagnosticsRun,
            Self::Update => PostRoute::Update,
            Self::CliUpdate(_) => PostRoute::CliUpdate,
            Self::AutoHeal(_) => PostRoute::AutoHeal,
            Self::AutoHealRun => PostRoute::AutoHealRun,
            Self::Policy(_) => PostRoute::Policy,
            Self::Off => PostRoute::Off,
            Self::ProxyMode(_) => PostRoute::ProxyMode,
            Self::Vpn(_) => PostRoute::Vpn,
            Self::Hosts(_) => PostRoute::Hosts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointViewModel {
    pub tag: String,
    pub transport: String,
    pub healthy: bool,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardViewModel {
    pub version: String,
    pub connection: String,
    pub profile: String,
    pub endpoint: String,
    pub endpoints: Vec<EndpointViewModel>,
    pub notice: Option<String>,
}

/// Convert the platform dashboard snapshot into the web renderer's legacy
/// response model without performing I/O or choosing a route.
pub fn dashboard_view_model(
    view: &bez_platform::ui::dashboard::DashboardView,
) -> DashboardViewModel {
    let endpoint = view
        .endpoint
        .primary
        .clone()
        .unwrap_or_else(|| "не определён".to_owned());
    let endpoints = view
        .endpoint
        .candidates
        .iter()
        .map(|candidate| EndpointViewModel {
            tag: candidate.tag.clone(),
            transport: candidate
                .transport
                .as_ref()
                .map(|transport| format!("{} · {}", transport.network, transport.security))
                .unwrap_or_else(|| "неизвестный транспорт".to_owned()),
            healthy: candidate.reachable.unwrap_or(false),
            latency_ms: candidate.latency_ms.and_then(|latency| {
                (latency.is_finite() && latency >= 0.0)
                    .then(|| latency.round().min(u32::MAX as f64) as u32)
            }),
        })
        .collect();
    DashboardViewModel {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        connection: view.connection.status.clone(),
        profile: view.profile_label.clone(),
        endpoint,
        endpoints,
        notice: (!view.running).then(|| "Без CLI сейчас выключен".to_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacViewModel {
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub http_port: u16,
    pub socks_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiJsonView<'a> {
    pub route: GetRoute,
    pub body: &'a str,
    pub status: StatusCode,
}

pub fn render_get(
    route: GetRoute,
    view: &DashboardViewModel,
    api: Option<ApiJsonView<'_>>,
    pac: &PacViewModel,
) -> WebResponse {
    match route {
        GetRoute::Dashboard => {
            WebResponse::new(StatusCode::Ok, ContentType::Html, render_dashboard(view))
        }
        GetRoute::Pac => WebResponse::new(StatusCode::Ok, ContentType::Pac, render_pac(pac)),
        api_route => {
            let supplied = api.filter(|payload| payload.route == api_route);
            match supplied {
                Some(payload) => WebResponse::new(payload.status, ContentType::Json, payload.body),
                None => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"view data unavailable\"}",
                ),
            }
        }
    }
}

pub fn render_dashboard(view: &DashboardViewModel) -> String {
    let mut html = String::new();
    html.push_str("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str("<title>Bez VPN</title><style>");
    html.push_str("body{margin:0;background:#10121a;color:#eef0f6;font:14px system-ui,sans-serif}");
    html.push_str("main{max-width:980px;margin:auto;padding:32px}section{margin:18px 0;padding:22px;border:1px solid #303645;border-radius:16px;background:#191c27}");
    html.push_str("a{color:#d0c4ff}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #303645;text-align:left}.ok{color:#b5e9a1}.bad{color:#ffb6b9}.muted{color:#a5aec0}");
    html.push_str("</style></head><body><main><header><h1>Bez VPN</h1><p class=\"muted\">");
    let _ = write!(
        html,
        "Версия {} · <a href=\"/proxy.pac\">PAC</a>",
        escape_html(&view.version)
    );
    html.push_str("</p></header><section><h2>Подключение</h2><p>");
    let _ = write!(
        html,
        "Режим <strong>{}</strong> · профиль <strong>{}</strong> · маршрут <strong>{}</strong>",
        escape_html(&view.connection),
        escape_html(&view.profile),
        escape_html(&view.endpoint)
    );
    html.push_str("</p>");
    if let Some(notice) = &view.notice {
        let _ = write!(html, "<p class=\"muted\">{}</p>", escape_html(notice));
    }
    html.push_str("</section><section><h2>Endpoint</h2><table><thead><tr><th>Endpoint</th><th>Транспорт</th><th>Состояние</th><th>Задержка</th></tr></thead><tbody>");
    for endpoint in &view.endpoints {
        let state = if endpoint.healthy {
            "<span class=\"ok\">доступен</span>"
        } else {
            "<span class=\"bad\">ошибка</span>"
        };
        let latency = endpoint
            .latency_ms
            .map_or_else(|| "—".to_owned(), |value| format!("{value} мс"));
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&endpoint.tag),
            escape_html(&endpoint.transport),
            state,
            latency
        );
    }
    html.push_str("</tbody></table></section><nav aria-label=\"API\"><a href=\"/api/status\">Статус</a> · <a href=\"/api/diagnostics\">Диагностика</a> · <a href=\"/api/policy\">Правила</a></nav></main></body></html>");
    html
}

pub fn render_pac(view: &PacViewModel) -> String {
    let direct = render_js_array(&view.direct_domains);
    let proxy = render_js_array(&view.proxy_domains);
    let blocked = render_js_array(&view.blocked_domains);
    format!(
        "var bezDirect={direct};\nvar bezProxy={proxy};\nvar bezBlocked={blocked};\nfunction bezMatch(host, values) {{ for (var i=0;i<values.length;i++) {{ var value=values[i]; if (value.charAt(0)==='=' ? host===value.slice(1) : (host===value || dnsDomainIs(host,'.'+value))) return true; }} return false; }}\nfunction FindProxyForURL(url, host) {{ host=host.toLowerCase().replace(/\\.$/,''); if (bezMatch(host, bezDirect)) return 'DIRECT'; if (bezMatch(host, bezBlocked)) return 'PROXY 127.0.0.1:9'; if (bezMatch(host, bezProxy)) return 'PROXY 127.0.0.1:{http}; SOCKS5 127.0.0.1:{socks}'; if (isPlainHostName(host) || shExpMatch(host,'127.*') || shExpMatch(host,'10.*') || shExpMatch(host,'192.168.*')) return 'DIRECT'; return 'DIRECT'; }}\n",
        http = view.http_port,
        socks = view.socks_port,
    )
}

fn render_js_array(values: &[String]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push('"');
        for character in value.chars() {
            match character {
                '\\' => result.push_str("\\\\"),
                '"' => result.push_str("\\\""),
                '\n' => result.push_str("\\n"),
                '\r' => result.push_str("\\r"),
                _ => result.push(character),
            }
        }
        result.push('"');
    }
    result.push(']');
    result
}

fn escape_json(value: &str) -> String {
    let mut result = String::new();
    for character in value.chars() {
        match character {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            _ => result.push(character),
        }
    }
    result
}

fn escape_html(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            _ => character.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::{CandidateState, NetworkContext, NetworkKind, SelectorState};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(target_os = "linux")]
    use tokio::time::{sleep, Duration};

    #[test]
    fn keeps_legacy_get_routes_and_query() {
        let request = WebRequest {
            method: HttpMethod::Get,
            host: "localhost".into(),
            target: "/api/server-policy?refresh=1".into(),
            csrf_token: None,
        };
        let routed = route_request(&request, "csrf").expect("route");
        match routed {
            RoutedRequest::Get { route, target } => {
                assert_eq!(route, GetRoute::ServerPolicy);
                assert!(target.query.refresh());
            }
            RoutedRequest::Post { .. } => panic!("expected GET"),
        }
    }

    #[test]
    fn protects_post_routes_with_host_and_csrf_contract() {
        let request = WebRequest {
            method: HttpMethod::Post,
            host: "127.0.0.1".into(),
            target: "/api/connection".into(),
            csrf_token: Some("csrf".into()),
        };
        assert!(matches!(
            route_request(&request, "csrf"),
            Ok(RoutedRequest::Post {
                route: PostRoute::Connection,
                ..
            })
        ));
        let mut bad = request;
        bad.csrf_token = None;
        assert_eq!(route_request(&bad, "csrf"), Err(WebError::CsrfRequired));
        let response = render_error(&WebError::CsrfRequired);
        assert_eq!(response.status, StatusCode::Forbidden);
        assert!(response.body.contains("Команда отклонена"));
    }

    #[test]
    fn renders_view_models_without_exposing_markup() {
        let view = DashboardViewModel {
            version: "1.0\"<".into(),
            connection: "smart-dns".into(),
            profile: "smart".into(),
            endpoint: "de".into(),
            endpoints: vec![EndpointViewModel {
                tag: "edge<&".into(),
                transport: "xhttp".into(),
                healthy: true,
                latency_ms: Some(12),
            }],
            notice: None,
        };
        let html = render_dashboard(&view);
        assert!(html.contains("1.0&quot;&lt;"));
        assert!(html.contains("edge&lt;&amp;"));
        assert!(!html.contains("edge<&"));
    }

    #[test]
    fn renders_pac_with_typed_ports_and_escaped_domains() {
        let pac = PacViewModel {
            direct_domains: vec!["example.org".into()],
            proxy_domains: vec!["proxy.example.org".into()],
            blocked_domains: vec!["bad\"host".into()],
            http_port: 28109,
            socks_port: 28108,
        };
        let rendered = render_pac(&pac);
        assert!(rendered.contains("127.0.0.1:28109"));
        assert!(rendered.contains("bad\\\"host"));
    }

    fn test_state() -> State {
        State::new(
            NetworkContext {
                kind: NetworkKind::Unknown,
                interface: "test".into(),
                fingerprint: "test".into(),
                mtu: None,
                ipv6: false,
            },
            SelectorState {
                capabilities: Vec::new(),
                selected: Some("initial".into()),
                generation: 1,
                pending_generation: None,
            },
            false,
        )
    }

    #[test]
    fn v1_contract_matches_shared_metadata_shape() {
        let contract = v1_contract();
        assert_eq!(contract["schema"], "bez.desktop.contract.v1");
        assert_eq!(contract["hostsGroups"][0]["id"], "all");
        assert_eq!(contract["hostActions"]["sync"], "Синхронизировать hosts");
        assert_eq!(
            contract["statusLabels"]["degraded"],
            "Bez: проверьте соединение"
        );
        assert_eq!(
            contract["confirmationUi"]["proceed"],
            "Продолжить всё равно"
        );
        assert_eq!(
            contract["confirmations"]["hosts-unverified"]["action"],
            "hosts-target"
        );
        assert!(contract["profiles"][2]["aliases"]
            .as_array()
            .expect("profile aliases")
            .iter()
            .any(|alias| alias == "accept-rule"));
        for action in [
            "profile",
            "connection",
            "endpoint",
            "endpoint-auto-ping",
            "endpoint-auto-speed",
            "endpoint-auto-balanced",
            "update",
            "upgrade",
            "auto-update",
            "check",
            "route-check",
            "hosts-target",
            "wsl-integration",
            "hosts-group",
            "stop-active-tunnel",
            "stop-all-bez-tunnels",
            "off",
        ] {
            assert!(
                contract["actions"].get(action).is_some(),
                "missing {action}"
            );
        }
        assert_eq!(contract["menu"][0]["id"], "status");
        assert_eq!(contract["menu"][9]["id"], "hosts");
    }

    #[test]
    fn real_desktop_state_overrides_probe_lease_without_fabricating_vpn() {
        let state = test_state();
        let desktop = DesktopSnapshot {
            profile: "smart".into(),
            selected_endpoint: "auto-maxspeed".into(),
            proxy_mode: "socks".into(),
            http_port: 28109,
            socks_port: 28108,
            socks_listening: true,
            smart_dns_configured: false,
            global_proxy_requested: false,
            vpn_configured: false,
        };
        let payload = v1_with_desktop_snapshot(v1_state(&state, "csrf"), &desktop);
        assert_eq!(payload["connection"], "local");
        assert_eq!(payload["running"], true);
        assert_eq!(payload["endpoint"]["selected"], "auto-maxspeed");
        assert!(payload["endpoint"]["active"].is_null());
        assert_eq!(payload["endpoint"]["strategy"], "maxspeed");
        assert_eq!(payload["smartDns"]["running"], false);
        assert_eq!(payload["proxy"]["socks"], 28108);
        let mut uncertain = desktop.clone();
        uncertain.global_proxy_requested = true;
        let payload = v1_with_desktop_snapshot(v1_state(&state, "csrf"), &uncertain);
        assert_eq!(payload["connection"], "unknown");
    }

    #[test]
    fn v1_state_contains_cross_platform_placeholders_and_capability_menu() {
        let state = test_state();
        let rendered = v1_state(&state, "csrf");
        assert_eq!(
            rendered["capabilities"]["actions"],
            serde_json::json!(["endpoint"])
        );
        assert!(rendered["menu"].is_array());
        assert!(rendered["proxyDiagnostics"].is_object());
        assert!(rendered["support"].is_object());
        assert_eq!(rendered["wsl"]["status"], "unsupported");
        assert_eq!(rendered["smartDns"]["state"], "unknown");
        assert_eq!(rendered["network"]["label"], "");
        assert_eq!(rendered["csrfToken"], "csrf");
        assert_eq!(rendered["endpoint"]["statusLabel"], "Выход: initial");
        assert_eq!(rendered["capabilities"]["profiles"], serde_json::json!([]));
        assert_eq!(
            rendered["capabilities"]["connections"],
            serde_json::json!([])
        );
        assert_eq!(
            rendered["capabilities"]["transports"],
            serde_json::json!([])
        );
    }

    #[test]
    fn release_version_is_compiled_with_the_runtime() {
        assert_eq!(
            runtime_release_version(),
            option_env!("BEZ_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn v1_action_validation_matches_dispatch_boundary() {
        let state = test_state();
        assert_eq!(
            validate_v1_action(&serde_json::json!(null), &state),
            Err("invalid_action")
        );
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"endpoint", "value":"candidate", "extra":true}),
                &state
            ),
            Err("invalid_action")
        );
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"does-not-exist", "value":"candidate"}),
                &state
            ),
            Err("unknown_action")
        );
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"profile", "value":"smart"}),
                &state
            ),
            Err("unsupported_action")
        );

        let mut eligible = CandidateState::new("candidate");
        eligible.eligible = true;
        let mut state = state;
        state.candidates.insert("candidate".into(), eligible);
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"endpoint", "value":"candidate", "enabled":true}),
                &state
            ),
            Err("invalid_action")
        );
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"endpoint", "value":""}),
                &state
            ),
            Err("invalid_value")
        );
        assert_eq!(
            validate_v1_action(
                &serde_json::json!({"action":"endpoint", "value":"candidate"}),
                &state
            ),
            Ok("candidate".into())
        );
    }

    #[test]
    fn unsupported_action_is_typed_and_never_applied() {
        let response = unsupported_action_response();
        assert_eq!(response.status, StatusCode::BadRequest);
        assert!(response.body.contains("\"code\":\"unsupported_action\""));
        assert!(!response.body.contains("accepted"));
    }

    #[cfg(target_os = "linux")]
    async fn request(address: std::net::SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        let request = request.replace("127.0.0.1:28110", &format!("127.0.0.1:{}", address.port()));
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        String::from_utf8(response).expect("utf8")
    }

    #[cfg(target_os = "linux")]
    async fn post_json(
        address: std::net::SocketAddr,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> String {
        let mut raw_request = format!(
            "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            raw_request.push_str(&format!("{name}: {value}\r\n"));
        }
        raw_request.push_str("\r\n");
        raw_request.push_str(body);
        request(address, &raw_request).await
    }

    #[tokio::test]
    async fn serves_one_interactive_page_at_both_paths() {
        let mut bodies = Vec::new();
        for target in ["/", "/advanced"] {
            let (commands, _) = mpsc::channel(1);
            let state = Arc::new(RwLock::new(test_state()));
            let response = handle_http_request(
                RawHttpRequest {
                    local_port: DEFAULT_WEB_PORT,
                    method: HttpMethod::Get,
                    target: target.into(),
                    host: "127.0.0.1:28110".into(),
                    origin: None,
                    csrf_token: None,
                    bez_csrf: None,
                    body: Vec::new(),
                },
                state,
                commands,
                "safe-token",
            )
            .await;
            assert_eq!(response.status, StatusCode::Ok);
            assert!(
                response.body.contains("/api/v1/state"),
                "page must refresh real state"
            );
            assert!(
                response.body.contains("/api/v1/actions"),
                "page must dispatch user actions"
            );
            for id in ["transition-steps", "wsl-section", "fact-pac", "site-groups"] {
                assert!(response.body.contains(id), "page must keep {id}");
            }
            assert!(response.body.contains("safe-token"));
            assert!(!response.body.contains("__BEZ_CSRF__"));
            assert!(response
                .body
                .contains("href=\"data:image/svg+xml,%3Csvg xmlns=%22http://"));
            bodies.push(response.body);
        }
        assert_eq!(bodies[0], bodies[1], "there is one web page, not two");
    }

    // On macOS and Windows the installed client answers these requests instead of
    // the controller, so there is nothing to look at there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn serves_state_and_dispatches_one_typed_action() {
        let (commands, mut received) = mpsc::channel(1);
        let state = Arc::new(RwLock::new(test_state()));
        let server = WebServer::bind("127.0.0.1:0", state, commands, "csrf")
            .await
            .expect("bind");
        let address = server.local_addr().expect("local address");
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(server.run(signal));
        sleep(Duration::from_millis(5)).await;

        let status = request(
            address,
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status.starts_with("HTTP/1.1 200"));
        assert!(status.contains("\"interface\":\"test\""));

        let bad_host = request(
            address,
            "GET /api/status HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_host.starts_with("HTTP/1.1 403"));

        let missing_csrf = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"endpoint\":\"candidate\"}",
        )
        .await;
        assert!(missing_csrf.starts_with("HTTP/1.1 403"));

        let accepted = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nX-CSRF-Token: csrf\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"endpoint\":\"candidate\"}",
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 202"));
        assert_eq!(
            received.recv().await,
            Some(Command::ManualSwitch {
                candidate: "candidate".into()
            })
        );

        let invalid = request(
            address,
            "POST /api/endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\nX-CSRF-Token: csrf\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(invalid.starts_with("HTTP/1.1 400"));

        let _ = shutdown.send(());
        task.await.expect("server task").expect("server result");
    }

    // On macOS and Windows the installed client answers these requests instead of
    // the controller, so there is nothing to look at there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn serves_v1_contract_state_session_and_guarded_action() {
        let (commands, mut received) = mpsc::channel(1);
        let state = Arc::new(RwLock::new(test_state()));
        let mut candidate = CandidateState::new("candidate");
        candidate.eligible = true;
        state
            .write()
            .await
            .candidates
            .insert("candidate".into(), candidate);
        let server = WebServer::bind("127.0.0.1:0", Arc::clone(&state), commands, "csrf")
            .await
            .expect("bind");
        let address = server.local_addr().expect("local address");
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(server.run(signal));
        sleep(Duration::from_millis(5)).await;

        let contract = request(
            address,
            "GET /api/v1/contract HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(contract.starts_with("HTTP/1.1 200"));
        assert!(contract.contains("bez.desktop.contract.v1"));

        let state_response = request(
            address,
            "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(state_response.starts_with("HTTP/1.1 200"));
        assert!(state_response.contains("bez.desktop.state.v1"));

        let session = request(
            address,
            "GET /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(session.starts_with("HTTP/1.1 200"));
        assert!(session.contains("csrfToken"));

        let bad_origin = request(
            address,
            "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1:28110\r\nOrigin: http://evil.test:28110\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_origin.starts_with("HTTP/1.1 403"));

        let bad_host = request(
            address,
            "GET /api/v1/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_host.starts_with("HTTP/1.1 403"));

        let wrong_method = post_json(
            address,
            "/api/v1/contract",
            &[("Origin", "http://127.0.0.1:28110"), ("X-Bez-CSRF", "csrf")],
            "{}",
        )
        .await;
        assert!(wrong_method.starts_with("HTTP/1.1 405"));

        let missing_csrf =
            post_json(address, "/api/v1/actions", &[], "{\"action\":\"endpoint\"}").await;
        assert!(missing_csrf.starts_with("HTTP/1.1 403"));

        let accepted = post_json(
            address,
            "/api/v1/actions",
            &[("Origin", "http://127.0.0.1:28110"), ("X-Bez-CSRF", "csrf")],
            "{\"action\":\"endpoint\",\"value\":\"candidate\"}",
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 202"));
        assert_eq!(
            received.recv().await,
            Some(Command::ManualSwitch {
                candidate: "candidate".into()
            })
        );

        let _ = shutdown.send(());
        task.await.expect("server task").expect("server result");
    }
}

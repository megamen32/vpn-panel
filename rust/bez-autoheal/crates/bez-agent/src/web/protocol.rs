//! What a request to the page may be: its address, its kind and who may send it.
//! Pure: nothing here reads the network or the system.
use super::*;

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
    SharedPolicy,
    Following,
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
            Self::SharedPolicy => "/api/shared-policy",
            Self::Following => "/api/following",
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
            Self::SharedPolicy,
            Self::Following,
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
    SharedPolicy,
    Following,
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
            Self::SharedPolicy => "/api/shared-policy",
            Self::Following => "/api/following",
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
            Self::SharedPolicy,
            Self::Following,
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

//! Pure wire protocol for the legacy macOS Bez API.
//!
//! This module deliberately stops at the HTTP boundary.  It parses paths,
//! query values, headers, and JSON bodies into typed commands and describes
//! typed responses.  Authentication, persistence, generated subscriptions,
//! and file serving remain owned by the caller.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

pub const INSTALL_BOOTSTRAP_PATH: &str = "/install/bez";
pub const INSTALL_VERSION_PATH: &str = "/install/bez/version";
pub const MAC_HOSTS_PATH: &str = "/install/mac-hosts.sh";
pub const LEGACY_INSTALLER_PATH: &str = "/install/macos.sh";
pub const LEGACY_INSTALLER_ALIAS_PATH: &str = "/install/masha-macos.sh";
pub const CLIENT_XRAY_CONFIG_PATH: &str = "/api/user/client-xray-config";
pub const LEGACY_XRAY_CONFIG_PATH: &str = "/api/user/macos-xray-config";
pub const ENDPOINT_HEALTH_PATH: &str = "/api/user/bez-endpoint-health";
pub const CLIENT_POLICY_PATH: &str = "/api/user/client-policy";
pub const LEGACY_POLICY_PATH: &str = "/api/user/macos-policy";
pub const PUBLIC_GEO_PREFIX: &str = "/geo/";
pub const CLIENT_GEO_PREFIX: &str = "/api/user/client-geo/";
pub const MACOS_INSTALL_GRANT_PREFIX: &str = "bezmac1.";

/// The method set used by the macOS API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// A bearer credential is intentionally not serializable.  It belongs in an
/// HTTP header and must never accidentally become a JSON body or URL value.
#[derive(Clone, Eq, PartialEq)]
pub struct BearerToken(String);

impl BearerToken {
    pub fn new(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        if value.is_empty() {
            return Err(ApiError::Unauthorized);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken(REDACTED)")
    }
}

/// A token supplied through the legacy query-string installer contract.
#[derive(Clone, Eq, PartialEq)]
pub struct ClientToken(String);

impl ClientToken {
    pub fn new(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        if value.is_empty() {
            return Err(ApiError::TokenRequired);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ClientToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientToken(REDACTED)")
    }
}

/// Parse the old `Authorization: Bearer <token>` header without performing
/// authentication.  The database-backed validity check remains an adapter
/// concern.
pub fn parse_bearer_header(value: &str) -> Result<BearerToken, ApiError> {
    let separator = value
        .find(|character: char| character.is_whitespace())
        .ok_or(ApiError::Unauthorized)?;
    let (scheme, remainder) = value.split_at(separator);
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(ApiError::Unauthorized);
    }
    BearerToken::new(remainder.trim_start_matches(|character: char| character.is_whitespace()))
}

/// A request after the transport has separated the HTTP header values.
/// `authorization` contains the parsed header credential, never the raw
/// header text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub authorization: Option<BearerToken>,
    pub body: Option<Value>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientConfigMode {
    Smart,
    All,
    Ru,
}

impl ClientConfigMode {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "smart" => Ok(Self::Smart),
            "all" => Ok(Self::All),
            "ru" => Ok(Self::Ru),
            _ => Err(ApiError::InvalidMode),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointStrategy {
    Leastping,
    Maxspeed,
    Balanced,
}

/// The exact asset names accepted by both legacy geo endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GeoAsset {
    #[serde(rename = "geoip.dat")]
    GeoIp,
    #[serde(rename = "geosite.dat")]
    GeoSite,
    #[serde(rename = "ru-domains.json")]
    RuDomains,
    #[serde(rename = "singbox-ru-domains.json")]
    SingboxRuDomains,
    #[serde(rename = "singbox-ru-ips.json")]
    SingboxRuIps,
}

impl GeoAsset {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "geoip.dat" => Ok(Self::GeoIp),
            "geosite.dat" => Ok(Self::GeoSite),
            "ru-domains.json" => Ok(Self::RuDomains),
            "singbox-ru-domains.json" => Ok(Self::SingboxRuDomains),
            "singbox-ru-ips.json" => Ok(Self::SingboxRuIps),
            _ => Err(ApiError::UnknownGeoAsset),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip.dat",
            Self::GeoSite => "geosite.dat",
            Self::RuDomains => "ru-domains.json",
            Self::SingboxRuDomains => "singbox-ru-domains.json",
            Self::SingboxRuIps => "singbox-ru-ips.json",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MacosApiRoute {
    InstallBootstrap,
    InstallVersion,
    MacHosts,
    LegacyInstaller,
    ClientXrayConfig { legacy: bool },
    EndpointHealth,
    ClientPolicy { legacy: bool },
    PublicGeo { asset: GeoAsset },
    ClientGeo { asset: GeoAsset },
}

impl MacosApiRoute {
    pub fn parse(method: HttpMethod, path: &str) -> Result<Self, ApiError> {
        let route = match path {
            INSTALL_BOOTSTRAP_PATH => Self::InstallBootstrap,
            INSTALL_VERSION_PATH => Self::InstallVersion,
            MAC_HOSTS_PATH => Self::MacHosts,
            LEGACY_INSTALLER_PATH | LEGACY_INSTALLER_ALIAS_PATH => Self::LegacyInstaller,
            CLIENT_XRAY_CONFIG_PATH => Self::ClientXrayConfig { legacy: false },
            LEGACY_XRAY_CONFIG_PATH => Self::ClientXrayConfig { legacy: true },
            ENDPOINT_HEALTH_PATH => Self::EndpointHealth,
            CLIENT_POLICY_PATH => Self::ClientPolicy { legacy: false },
            LEGACY_POLICY_PATH => Self::ClientPolicy { legacy: true },
            _ if path.starts_with(PUBLIC_GEO_PREFIX) => Self::PublicGeo {
                asset: GeoAsset::parse(&path[PUBLIC_GEO_PREFIX.len()..])?,
            },
            _ if path.starts_with(CLIENT_GEO_PREFIX) => Self::ClientGeo {
                asset: GeoAsset::parse(&path[CLIENT_GEO_PREFIX.len()..])?,
            },
            _ => return Err(ApiError::NotFound),
        };

        if method_allowed(&route, method) {
            Ok(route)
        } else {
            Err(ApiError::MethodNotAllowed)
        }
    }
}

fn method_allowed(route: &MacosApiRoute, method: HttpMethod) -> bool {
    match route {
        MacosApiRoute::EndpointHealth => method == HttpMethod::Post,
        _ => method == HttpMethod::Get,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallBootstrapInput {
    pub query_token: Option<ClientToken>,
    pub query_token_present: bool,
    pub bearer_token: Option<BearerToken>,
}

impl InstallBootstrapInput {
    /// Mirrors `clientTokenFromRequest`: a non-empty query token wins over
    /// the bearer header, while an absent token is left for the handler to
    /// reject with its normal 401 response.
    pub fn supplied_token(&self) -> Option<ClientToken> {
        self.query_token.clone().or_else(|| {
            self.bearer_token
                .as_ref()
                .map(|token| ClientToken(token.as_str().to_owned()))
        })
    }

    /// Install grants are redeemable only when the token came from the
    /// bearer header and the query parameter was absent.
    pub fn can_redeem_install_grant(&self) -> bool {
        !self.query_token_present
            && self
                .bearer_token
                .as_ref()
                .is_some_and(|token| token.as_str().starts_with(MACOS_INSTALL_GRANT_PREFIX))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallVersionInput {
    pub query_token: Option<ClientToken>,
    pub bearer_token: Option<BearerToken>,
}

impl InstallVersionInput {
    pub fn supplied_token(&self) -> Option<ClientToken> {
        self.query_token.clone().or_else(|| {
            self.bearer_token
                .as_ref()
                .map(|token| ClientToken(token.as_str().to_owned()))
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyInstallerInput {
    pub token: ClientToken,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientXrayConfigInput {
    pub authorization: BearerToken,
    pub mode: ClientConfigMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoAssetInput {
    pub authorization: Option<BearerToken>,
    pub asset: GeoAsset,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientPolicyInput {
    pub authorization: BearerToken,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallationId(String);

impl InstallationId {
    pub fn parse(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        if is_uuid(&value) {
            Ok(Self(value))
        } else {
            Err(ApiError::InvalidEndpointReport)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EndpointName(String);

impl EndpointName {
    pub fn parse(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= 96
            && value
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if valid {
            Ok(Self(value))
        } else {
            Err(ApiError::InvalidEndpointReport)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckedAt(String);

impl CheckedAt {
    pub fn parse(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        if value.is_empty() {
            Err(ApiError::InvalidEndpointReport)
        } else {
            Ok(Self(value))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EndpointHealthSample {
    pub group: EndpointName,
    pub endpoint: EndpointName,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<u32>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    pub reachable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EndpointHealthReport {
    pub installation: InstallationId,
    #[serde(rename = "checkedAt")]
    pub checked_at: CheckedAt,
    pub strategy: EndpointStrategy,
    pub samples: Vec<EndpointHealthSample>,
}

impl EndpointHealthReport {
    pub fn validate(&self) -> Result<(), ApiError> {
        if !is_uuid(self.installation.as_str())
            || !is_rfc3339_utc(self.checked_at.as_str())
            || self.samples.is_empty()
            || self.samples.len() > 128
        {
            return Err(ApiError::InvalidEndpointReport);
        }
        if self.samples.iter().any(|sample| {
            !is_endpoint_name(sample.group.as_str())
                || !is_endpoint_name(sample.endpoint.as_str())
                || sample.latency_ms.is_some_and(|latency| latency > 30_000)
                || sample
                    .speed_mbps
                    .is_some_and(|speed| !speed.is_finite() || speed <= 0.0 || speed > 100_000.0)
        }) {
            return Err(ApiError::InvalidEndpointReport);
        }
        Ok(())
    }
}

/// The handler supplies the current time because protocol code must not read
/// a clock.  The old route accepts reports from one minute in the future to
/// one hour in the past.
pub fn validate_report_age(age_ms: i64) -> Result<(), ApiError> {
    if !(-60_000..=3_600_000).contains(&age_ms) {
        Err(ApiError::InvalidReportTime)
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EndpointHealthInput {
    pub authorization: BearerToken,
    pub report: EndpointHealthReport,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MacosApiCommand {
    InstallBootstrap(InstallBootstrapInput),
    InstallVersion(InstallVersionInput),
    MacHosts,
    LegacyInstaller(LegacyInstallerInput),
    ClientXrayConfig(ClientXrayConfigInput),
    EndpointHealth(EndpointHealthInput),
    PublicGeo(GeoAssetInput),
    ClientGeo(GeoAssetInput),
    ClientPolicy(ClientPolicyInput),
}

impl MacosApiCommand {
    /// Decode one request into a command without performing auth, DB, file, or
    /// network work.
    pub fn decode(request: HttpRequest) -> Result<Self, ApiError> {
        let route = MacosApiRoute::parse(request.method, &request.path)?;
        match route {
            MacosApiRoute::InstallBootstrap => Ok(Self::InstallBootstrap(InstallBootstrapInput {
                query_token: query_token(&request.query, "token")?,
                query_token_present: request.query.contains_key("token"),
                bearer_token: request.authorization,
            })),
            MacosApiRoute::InstallVersion => Ok(Self::InstallVersion(InstallVersionInput {
                query_token: query_token(&request.query, "token")?,
                bearer_token: request.authorization,
            })),
            MacosApiRoute::MacHosts => Ok(Self::MacHosts),
            MacosApiRoute::LegacyInstaller => Ok(Self::LegacyInstaller(LegacyInstallerInput {
                token: required_query_token(&request.query, "token")?,
            })),
            MacosApiRoute::ClientXrayConfig { .. } => {
                let mode = request
                    .query
                    .get("mode")
                    .map_or(Err(ApiError::InvalidMode), |value| {
                        ClientConfigMode::parse(value)
                    })?;
                Ok(Self::ClientXrayConfig(ClientXrayConfigInput {
                    authorization: required_authorization(request.authorization)?,
                    mode,
                }))
            }
            MacosApiRoute::EndpointHealth => {
                let authorization = required_authorization(request.authorization)?;
                let report: EndpointHealthReport = request
                    .body
                    .ok_or(ApiError::InvalidEndpointReport)
                    .and_then(|body| {
                        serde_json::from_value(body).map_err(|_| ApiError::InvalidEndpointReport)
                    })?;
                report.validate()?;
                Ok(Self::EndpointHealth(EndpointHealthInput {
                    authorization,
                    report,
                }))
            }
            MacosApiRoute::PublicGeo { asset } => Ok(Self::PublicGeo(GeoAssetInput {
                authorization: None,
                asset,
            })),
            MacosApiRoute::ClientGeo { asset } => Ok(Self::ClientGeo(GeoAssetInput {
                authorization: Some(required_authorization(request.authorization)?),
                asset,
            })),
            MacosApiRoute::ClientPolicy { .. } => Ok(Self::ClientPolicy(ClientPolicyInput {
                authorization: required_authorization(request.authorization)?,
            })),
        }
    }
}

fn query_token(
    query: &BTreeMap<String, String>,
    name: &str,
) -> Result<Option<ClientToken>, ApiError> {
    query
        .get(name)
        .filter(|value| !value.trim().is_empty())
        .map(|value| ClientToken::new(value.trim().to_owned()))
        .transpose()
}

fn required_query_token(
    query: &BTreeMap<String, String>,
    name: &str,
) -> Result<ClientToken, ApiError> {
    query
        .get(name)
        .filter(|value| !value.is_empty())
        .map(|value| ClientToken::new(value.clone()))
        .transpose()?
        .ok_or(ApiError::TokenRequired)
}

fn required_authorization(authorization: Option<BearerToken>) -> Result<BearerToken, ApiError> {
    authorization.ok_or(ApiError::Unauthorized)
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn is_endpoint_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_rfc3339_utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let date_time_digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if date_time_digits
        .iter()
        .any(|index| !bytes[*index].is_ascii_digit())
    {
        return false;
    }
    let timezone_start = if bytes.len() == 20 {
        19
    } else if bytes[19] == b'.'
        && bytes[20..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
            > 0
    {
        20 + bytes[20..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    } else {
        return false;
    };
    timezone_start + 1 == bytes.len() && bytes[timezone_start] == b'Z'
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApiError {
    Unauthorized,
    InvalidMode,
    UnknownGeoAsset,
    InvalidEndpointReport,
    InvalidReportTime,
    TokenRequired,
    InstallerNotFound,
    GeoUnavailable,
    NotFound,
    MethodNotAllowed,
    InvalidJson,
}

impl ApiError {
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::InvalidMode
            | Self::InvalidEndpointReport
            | Self::InvalidReportTime
            | Self::TokenRequired
            | Self::InvalidJson => 400,
            Self::UnknownGeoAsset | Self::InstallerNotFound | Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::GeoUnavailable => 503,
        }
    }

    pub const fn message(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::InvalidMode => "mode must be smart, all or ru",
            Self::UnknownGeoAsset => "unknown geo asset",
            Self::InvalidEndpointReport => "invalid Bez endpoint report",
            Self::InvalidReportTime => "invalid report time",
            Self::TokenRequired => "token is required",
            Self::InstallerNotFound => "installer not found",
            Self::GeoUnavailable => "geo asset is not available",
            Self::NotFound => "not found",
            Self::MethodNotAllowed => "method not allowed",
            Self::InvalidJson => "invalid JSON body",
        }
    }

    pub fn response(&self) -> WireResponse {
        WireResponse::json(
            self.status_code(),
            ErrorResponse {
                error: self.message().to_owned(),
            },
        )
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for ApiError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentType {
    TextPlain,
    Json,
    OctetStream,
}

impl ContentType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TextPlain => "text/plain; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
            Self::OctetStream => "application/octet-stream",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheControl {
    NoStore,
    PublicMaxAge3600,
}

impl CacheControl {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoStore => "no-store",
            Self::PublicMaxAge3600 => "public, max-age=3600",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResponseBody {
    Text(String),
    Json(Value),
    Binary(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct WireResponse {
    pub status_code: u16,
    pub content_type: ContentType,
    pub cache_control: CacheControl,
    pub body: ResponseBody,
}

impl WireResponse {
    pub fn text(status_code: u16, body: impl Into<String>) -> Self {
        Self {
            status_code,
            content_type: ContentType::TextPlain,
            cache_control: CacheControl::NoStore,
            body: ResponseBody::Text(body.into()),
        }
    }

    pub fn json<T: Serialize>(status_code: u16, body: T) -> Self {
        let body = serde_json::to_value(body).unwrap_or(Value::Null);
        Self {
            status_code,
            content_type: ContentType::Json,
            cache_control: CacheControl::NoStore,
            body: ResponseBody::Json(body),
        }
    }

    pub fn public_binary(body: Vec<u8>) -> Self {
        Self {
            status_code: 200,
            content_type: ContentType::OctetStream,
            cache_control: CacheControl::PublicMaxAge3600,
            body: ResponseBody::Binary(body),
        }
    }

    pub fn private_binary(body: Vec<u8>) -> Self {
        Self {
            status_code: 200,
            content_type: ContentType::OctetStream,
            cache_control: CacheControl::NoStore,
            body: ResponseBody::Binary(body),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionResponse {
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcceptedResponse {
    pub ok: bool,
}

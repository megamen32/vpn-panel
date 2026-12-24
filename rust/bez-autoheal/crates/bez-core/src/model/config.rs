//! Secret-safe configuration and client-token contracts.
//!
//! This module is deliberately side-effect free. File permissions, environment
//! variables, randomness, and database lookups belong to adapters. The model
//! accepts only typed values and secret references, so it never needs to read or
//! print a credential.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fmt;

use super::infrastructure::{EndpointCatalog, InfrastructureConfig};
use std::sync::LazyLock;

fn example_catalog() -> EndpointCatalog {
    InfrastructureConfig::example()
        .expect("bundled infrastructure example must be valid")
        .catalog
}

pub static FIXED_CLIENT_LOGIN: LazyLock<String> = LazyLock::new(|| {
    InfrastructureConfig::example()
        .expect("bundled infrastructure example must be valid")
        .app
        .fixed_client_login
});

pub static ENDPOINT_ORDER: LazyLock<Vec<String>> =
    LazyLock::new(|| example_catalog().endpoint_order);
pub static MOBILE_RELAY_ENDPOINT_ORDER: LazyLock<Vec<String>> =
    LazyLock::new(|| example_catalog().mobile_relay_endpoint_order);
pub static DIAGNOSTIC_ENDPOINT_ORDER: LazyLock<Vec<String>> =
    LazyLock::new(|| example_catalog().diagnostic_endpoint_order);
pub static LEGACY_FALLBACK_ENDPOINT_ORDER: LazyLock<Vec<String>> =
    LazyLock::new(|| example_catalog().legacy_fallback_endpoint_order);
pub static SUBSCRIPTION_ENDPOINT_ORDER: LazyLock<Vec<String>> =
    LazyLock::new(|| example_catalog().subscription_endpoint_order);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidJson,
    InsecureFileMode(u32),
    EmptySecretReference,
    EmptyNodeId,
    EmptyNodeAddress,
    EmptyVpsId,
    InvalidPort(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => formatter.write_str("secure config is not valid JSON"),
            Self::InsecureFileMode(mode) => {
                write!(
                    formatter,
                    "secure config mode is readable by group or others: {mode:o}"
                )
            }
            Self::EmptySecretReference => formatter.write_str("secret reference must not be empty"),
            Self::EmptyNodeId => formatter.write_str("endpoint id must not be empty"),
            Self::EmptyNodeAddress => formatter.write_str("endpoint address must not be empty"),
            Self::EmptyVpsId => formatter.write_str("VPS id must not be empty"),
            Self::InvalidPort(field) => write!(formatter, "{field} must be between 1 and 65535"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretRef {
    #[serde(rename = "secret_ref")]
    name: String,
}

impl SecretRef {
    pub fn new(name: impl Into<String>) -> Result<Self, ConfigError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(ConfigError::EmptySecretReference);
        }
        Ok(Self { name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretRef(<redacted>)")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SecureDefaults {
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default = "default_flow")]
    pub flow: String,
    #[serde(default = "default_sni")]
    pub sni: String,
    #[serde(default = "default_domain_strategy")]
    pub domain_strategy: String,
    #[serde(default)]
    pub fragment: Option<String>,
    #[serde(default)]
    pub noises: Option<String>,
}

impl Default for SecureDefaults {
    fn default() -> Self {
        Self {
            fingerprint: default_fingerprint(),
            flow: default_flow(),
            sni: default_sni(),
            domain_strategy: default_domain_strategy(),
            fragment: None,
            noises: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecureNode {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub public_catalog: bool,
    #[serde(default)]
    pub subscription_pinned: Option<bool>,
    #[serde(default)]
    pub exit_vps_id: Option<String>,
    #[serde(default)]
    pub relay_entry: Option<bool>,
    #[serde(default = "default_endpoint_kind")]
    pub kind: String,
    pub address: String,
    #[serde(deserialize_with = "deserialize_port")]
    pub port: u16,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub profiles: Option<Vec<String>>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub fragment: Option<String>,
    #[serde(default)]
    pub noises: Option<String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HappConfig {
    #[serde(default = "default_provider_code")]
    pub provider_code: String,
    #[serde(default)]
    pub auth_key: Option<SecretRef>,
    #[serde(default = "default_happ_base_url")]
    pub base_url: String,
}

impl Default for HappConfig {
    fn default() -> Self {
        Self {
            provider_code: default_provider_code(),
            auth_key: None,
            base_url: default_happ_base_url(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpsConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ssh_port", deserialize_with = "deserialize_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub username: String,
    #[serde(default)]
    pub password: Option<SecretRef>,
    #[serde(default)]
    pub private_key: Option<SecretRef>,
    #[serde(default)]
    pub passphrase: Option<SecretRef>,
    #[serde(default = "default_vps_label")]
    pub label: String,
    #[serde(default)]
    pub relay_only: bool,
}

impl Default for VpsConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            port: default_ssh_port(),
            username: default_ssh_user(),
            password: None,
            private_key: None,
            passphrase: None,
            label: default_vps_label(),
            relay_only: false,
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct SecureConfig {
    #[serde(default)]
    pub defaults: SecureDefaults,
    pub nodes: Vec<SecureNode>,
    #[serde(default)]
    pub server_configs: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub happ: HappConfig,
    #[serde(default)]
    pub vps: VpsConfig,
    #[serde(default)]
    pub vps_list: Vec<VpsConfig>,
}

impl fmt::Debug for SecureConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecureConfig")
            .field("defaults", &self.defaults)
            .field("nodes", &self.nodes)
            .field("server_configs", &"<redacted opaque values>")
            .field("happ", &self.happ)
            .field("vps", &self.vps)
            .field("vps_list", &self.vps_list)
            .finish()
    }
}

impl SecureConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self = serde_json::from_slice(bytes).map_err(|_| ConfigError::InvalidJson)?;
        validate_config(&config)?;
        Ok(normalize_config(config))
    }

    pub fn from_json_with_infrastructure(
        bytes: &[u8],
        infrastructure: &InfrastructureConfig,
    ) -> Result<Self, ConfigError> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| ConfigError::InvalidJson)?;
        let explicit_provider = value
            .get("happ")
            .and_then(|happ| happ.get("provider_code"))
            .is_some();
        let mut config: Self =
            serde_json::from_value(value).map_err(|_| ConfigError::InvalidJson)?;
        if !explicit_provider {
            config.happ.provider_code = infrastructure.app.happ_provider_code.clone();
        }
        validate_config(&config)?;
        Ok(normalize_config_with_catalog(
            config,
            &infrastructure.catalog,
        ))
    }
}

pub fn validate_secret_file_mode(mode: u32) -> Result<(), ConfigError> {
    let permissions = mode & 0o777;
    if permissions & 0o077 != 0 {
        return Err(ConfigError::InsecureFileMode(permissions));
    }
    Ok(())
}

pub fn validate_config(config: &SecureConfig) -> Result<(), ConfigError> {
    for node in &config.nodes {
        if node.id.trim().is_empty() {
            return Err(ConfigError::EmptyNodeId);
        }
        if node.address.trim().is_empty() {
            return Err(ConfigError::EmptyNodeAddress);
        }
        if node.port == 0 {
            return Err(ConfigError::InvalidPort("endpoint port"));
        }
    }
    for vps in std::iter::once(&config.vps).chain(config.vps_list.iter()) {
        if vps.port == 0 {
            return Err(ConfigError::InvalidPort("VPS port"));
        }
        validate_secret_ref(&vps.password)?;
        validate_secret_ref(&vps.private_key)?;
        validate_secret_ref(&vps.passphrase)?;
    }
    if config.vps_list.iter().any(|vps| vps.id.trim().is_empty()) {
        return Err(ConfigError::EmptyVpsId);
    }
    validate_secret_ref(&config.happ.auth_key)
}

pub fn normalize_config(config: SecureConfig) -> SecureConfig {
    normalize_config_with_catalog(config, &example_catalog())
}

pub fn normalize_config_with_catalog(
    mut config: SecureConfig,
    catalog: &EndpointCatalog,
) -> SecureConfig {
    for node in &mut config.nodes {
        if catalog.retired_endpoint_ids.iter().any(|id| id == &node.id) {
            node.enabled = false;
        }
    }
    config
}

pub fn endpoint_profile(node: &SecureNode) -> &str {
    node.profiles
        .as_deref()
        .and_then(|profiles| profiles.first())
        .filter(|profile| !profile.is_empty())
        .map(String::as_str)
        .unwrap_or(&node.id)
}

pub fn is_user_facing_endpoint(id: &str) -> bool {
    ENDPOINT_ORDER.iter().any(|value| value == id)
}

pub fn is_subscription_endpoint(id: &str) -> bool {
    SUBSCRIPTION_ENDPOINT_ORDER.iter().any(|value| value == id)
}

#[derive(Clone, Eq, PartialEq)]
pub struct Token(String);

impl Token {
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        (!value.is_empty()).then_some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(<redacted>)")
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct RequestHeaders {
    /// Values preserve the old HTTP adapter contract. Only the first value is used.
    pub authorization: Vec<String>,
}

impl fmt::Debug for RequestHeaders {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestHeaders")
            .field(
                "authorization",
                &format_args!("<{} value(s), redacted>", self.authorization.len()),
            )
            .finish()
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct ClientTokenInput {
    pub query_token: Option<String>,
    pub headers: RequestHeaders,
}

impl fmt::Debug for ClientTokenInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientTokenInput")
            .field(
                "query_token",
                &self.query_token.as_ref().map(|_| "<redacted>"),
            )
            .field("headers", &self.headers)
            .finish()
    }
}

pub fn bearer_token(headers: &RequestHeaders) -> Option<Token> {
    headers
        .authorization
        .first()
        .and_then(|value| parse_bearer_token(value))
}

pub fn parse_bearer_token(value: &str) -> Option<Token> {
    let prefix = value.get(..6)?;
    if !prefix.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let mut separator_end = 6;
    while separator_end < value.len() {
        let character = value[separator_end..].chars().next()?;
        if !character.is_whitespace() {
            break;
        }
        separator_end += character.len_utf8();
    }
    if separator_end == 6 || separator_end == value.len() {
        return None;
    }
    Token::new(value[separator_end..].to_owned())
}

pub fn client_token_from_request(input: &ClientTokenInput) -> Option<Token> {
    input
        .query_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .and_then(|token| Token::new(token.to_owned()))
        .or_else(|| bearer_token(&input.headers))
}

pub fn same_token(given: &Token, expected: &Token) -> bool {
    constant_time_eq(given.0.as_bytes(), expected.0.as_bytes())
}

pub fn check_macos_token(headers: &RequestHeaders, expected: &Token) -> bool {
    bearer_token(headers)
        .as_ref()
        .is_some_and(|given| same_token(given, expected))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientTokenPrincipal {
    FixedProfile,
    Subscription,
}

pub fn classify_client_token(token: &Token, macos_token: &Token) -> ClientTokenPrincipal {
    if same_token(token, macos_token) {
        ClientTokenPrincipal::FixedProfile
    } else {
        ClientTokenPrincipal::Subscription
    }
}

pub fn client_token_valid(
    token: &Token,
    macos_token: &Token,
    enabled_subscription_exists: bool,
) -> bool {
    match classify_client_token(token, macos_token) {
        ClientTokenPrincipal::FixedProfile => true,
        ClientTokenPrincipal::Subscription => enabled_subscription_exists,
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = (left.len() ^ right.len()) as u8;
    let length = left.len().max(right.len());
    for index in 0..length {
        difference |=
            left.get(index).copied().unwrap_or(0) ^ right.get(index).copied().unwrap_or(0);
    }
    difference == 0
}

fn validate_secret_ref(reference: &Option<SecretRef>) -> Result<(), ConfigError> {
    if reference
        .as_ref()
        .is_some_and(|value| value.name.trim().is_empty())
    {
        return Err(ConfigError::EmptySecretReference);
    }
    Ok(())
}

fn deserialize_port<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    let port = match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| u16::try_from(value).ok())
        }
        serde_json::Value::String(value) => value.parse::<u16>().ok(),
        _ => None,
    }
    .filter(|value| *value > 0);
    port.ok_or_else(|| D::Error::custom("port must be a positive integer"))
}

fn default_enabled() -> bool {
    true
}

fn default_endpoint_kind() -> String {
    "vless-reality".to_owned()
}

fn default_fingerprint() -> String {
    "firefox".to_owned()
}

fn default_flow() -> String {
    "xtls-rprx-vision".to_owned()
}

fn default_sni() -> String {
    "ya.ru".to_owned()
}

fn default_domain_strategy() -> String {
    "IPIfNonMatch".to_owned()
}

fn default_provider_code() -> String {
    InfrastructureConfig::example()
        .expect("bundled infrastructure example must be valid")
        .app
        .happ_provider_code
}

fn default_happ_base_url() -> String {
    "https://happ-proxy.com".to_owned()
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "root".to_owned()
}

fn default_vps_label() -> String {
    "VPS".to_owned()
}

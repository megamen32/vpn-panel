use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

pub const PROTECTED_PROXY_SUFFIXES: &[&str] = &["ua", "hailuo.ai"];

const SMART_DNS_LOCAL: &str = "127.0.0.1";
const SMART_DNS_SITE_IP: &str = "203.0.113.1";
const SMART_DNS_VIRTUAL_NET: &str = "198.18.0.0/15";
const SMART_DNS_UPSTREAM_IP: &str = "1.1.1.1";
const SMART_DNS_UPSTREAM_HOST: &str = "cloudflare-dns.com";
const SMART_DNS_MACOS_PORT: u16 = 28_153;
const SMART_DNS_WINDOWS_PORT: u16 = 53;

const DIRECT_SUFFIXES: &[&str] = &[
    "ru",
    "su",
    "xn--p1ai",
    "vk.com",
    "local",
    "lan",
    "z.ai",
    "github.com",
    "github.io",
    "githubcopilot.com",
    "githubassets.com",
    "githubusercontent.com",
];
const DIRECT_DOMAINS: &[&str] = &["localhost"];
const VPN2_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "oaistatsig.com",
    "openaimerge.com",
    "workos.com",
    "workoscdn.com",
    "openrouter.ai",
    "default-exp-tas.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "anthropic.com",
    "spotify.com",
    "scdn.co",
    "spotifycdn.com",
    "sponsor.ajay.app",
    "notion.com",
    "notion.so",
    "notion.site",
    "notion-static.com",
    "notionusercontent.com",
    "notion-status.com",
    "qoder.com",
];
const VPN2_EXACT_DOMAINS: &[&str] = &["cdn.auth0.com"];
const INTERNAL_VPN2_SUFFIXES: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtube.googleapis.com",
    "youtubei.googleapis.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordstatus.com",
    "whatsapp.com",
    "whatsapp.net",
    "wa.me",
    "facebook.com",
    "facebook.net",
    "fb.com",
    "fbsbx.com",
    "messenger.com",
    "m.me",
    "threads.net",
    "threads.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "ig.me",
    "x.com",
    "twitter.com",
    "t.co",
    "twimg.com",
    "grok.com",
    "x.ai",
    "signal.org",
    "signal.art",
    "viber.com",
    "viber.me",
    "viber.net",
    "linkedin.com",
    "licdn.com",
];
const VPN_DIRECT_SUFFIXES: &[&str] = &["cloudflare.com"];
const VUSA_SUFFIXES: &[&str] = &[
    "telegram.org",
    "telegram.me",
    "t.me",
    "tdesktop.com",
    "telesco.pe",
    "telegra.ph",
];
const OPENAI_LAN_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "oaistatsig.com",
    "openaimerge.com",
    "sora.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
];
const OPENAI_LAN_EXACT_DOMAINS: &[&str] = &[
    "cdn.workos.com",
    "forwarder.workos.com",
    "frontend-apps-multi-region.workos.com",
    "images.workoscdn.com",
    "setup.workos.com",
    "workos.imgix.net",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmartDnsMode {
    Full,
    Smart,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PublishedSmartDnsMode {
    NonRuViaProxy,
    Smart,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DefaultRoute {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsClientInput {
    pub account_id: String,
    pub login: String,
    pub display_name: String,
    pub client_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsModeClient {
    #[serde(rename = "accountId")]
    pub account_id: String,
    pub login: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "clientId")]
    pub client_id: String,
    pub enabled: bool,
    pub mode: PublishedSmartDnsMode,
    #[serde(rename = "defaultRoute")]
    pub default_route: DefaultRoute,
}

pub fn smart_dns_mode_client_id(client_id: &str, mode: SmartDnsMode) -> String {
    match mode {
        SmartDnsMode::Full => client_id.to_owned(),
        SmartDnsMode::Smart => format!("smart-{client_id}"),
    }
}

pub fn smart_dns_mode_clients(client: &SmartDnsClientInput) -> [SmartDnsModeClient; 2] {
    let base = |client_id: String, mode: PublishedSmartDnsMode, default_route: DefaultRoute| {
        SmartDnsModeClient {
            account_id: client.account_id.clone(),
            login: client.login.clone(),
            display_name: client.display_name.clone(),
            client_id,
            enabled: client.enabled,
            mode,
            default_route,
        }
    };
    [
        base(
            smart_dns_mode_client_id(&client.client_id, SmartDnsMode::Full),
            PublishedSmartDnsMode::NonRuViaProxy,
            DefaultRoute::Proxy,
        ),
        base(
            smart_dns_mode_client_id(&client.client_id, SmartDnsMode::Smart),
            PublishedSmartDnsMode::Smart,
            DefaultRoute::Direct,
        ),
    ]
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum RuleMatch {
    Exact,
    Suffix,
    Set,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum DnsScope {
    ExternalDns,
    InternalDns,
    Vpn,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RouteTarget {
    Direct,
    Vpn2,
    Vusa,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedRoute {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmartDnsRoute {
    Direct,
    Proxy,
    #[serde(rename = "local-proxy")]
    LocalProxy,
    #[serde(rename = "vusa-proxy")]
    VusaProxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PublicEdgeProfile {
    Public,
    Vusa,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VpnRoute {
    Direct,
    Vpn2,
    Vusa,
    Unknown,
}

pub type SmartDnsResolvedRoute = ResolvedRoute;
pub type SmartDnsRouteCheck = SmartDnsRoutePlan;
pub type MatchKind = RuleMatch;
pub type RouteScope = DnsScope;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsRule {
    pub id: String,
    pub text: String,
    #[serde(rename = "match")]
    pub match_kind: RuleMatch,
    pub through: Vec<RouteTarget>,
    pub conditions: Vec<DnsScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsPolicy {
    pub rules: Vec<SmartDnsRule>,
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug)]
pub enum SmartDnsCompilerError {
    InvalidInput(String),
    Json(serde_json::Error),
}

impl fmt::Display for SmartDnsCompilerError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) => output.write_str(message),
            Self::Json(error) => write!(output, "invalid Smart DNS JSON: {error}"),
        }
    }
}

impl std::error::Error for SmartDnsCompilerError {}

impl From<serde_json::Error> for SmartDnsCompilerError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Compile the platform-neutral Smart DNS policy into the sing-box config
/// consumed by the macOS and Windows adapters.
pub fn compile_smart_dns_config(
    payload: &Value,
    platform: &str,
    cache_path: &Path,
    socks_port: u16,
) -> Result<Value, SmartDnsCompilerError> {
    let resolver_port = match platform {
        "macos" => SMART_DNS_MACOS_PORT,
        "windows" => SMART_DNS_WINDOWS_PORT,
        _ => {
            return Err(SmartDnsCompilerError::InvalidInput(
                "invalid Smart DNS platform".into(),
            ))
        }
    };
    if !(1024..=u16::MAX).contains(&socks_port) || socks_port == resolver_port {
        return Err(SmartDnsCompilerError::InvalidInput(
            "invalid Smart DNS SOCKS port".into(),
        ));
    }
    let rules = payload
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS rules".into()))?;
    if rules.len() > 4096 {
        return Err(SmartDnsCompilerError::InvalidInput(
            "invalid Smart DNS rules".into(),
        ));
    }

    let mut dns_rules = vec![json!({
        "domain": ["bez-smart-dns.invalid"],
        "query_type": ["A"],
        "action": "predefined",
        "answer": ["bez-smart-dns.invalid. 30 IN A 127.0.0.1"]
    })];
    let mut sites = Vec::new();
    let mut exact = std::collections::BTreeMap::<String, (usize, String)>::new();
    let mut suffix = std::collections::BTreeMap::<String, (usize, String)>::new();

    for (index, rule) in rules.iter().enumerate() {
        let row = rule
            .as_array()
            .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS rule".into()))?;
        if row.len() != 3 {
            return Err(SmartDnsCompilerError::InvalidInput(
                "invalid Smart DNS rule".into(),
            ));
        }
        let action = row[0].as_str().ok_or_else(|| {
            SmartDnsCompilerError::InvalidInput("invalid Smart DNS rule action".into())
        })?;
        let suffixes = string_list(&row[1])?;
        let names = string_list(&row[2])?;
        let mut domains = names.clone();
        domains.extend(suffixes.iter().cloned());
        domains.sort();
        domains.dedup();
        let mut matcher = serde_json::Map::new();
        if !suffixes.is_empty() {
            matcher.insert("domain_suffix".into(), json!(suffixes));
        }
        if !names.is_empty() {
            matcher.insert("domain".into(), json!(names));
        }
        if matcher.is_empty() {
            continue;
        }
        match action {
            "proxy" => {
                dns_rules.push(json!({
                    "domain": domains,
                    "query_type": ["A"],
                    "action": "predefined",
                    "answer": [format!("*. 5 IN A {SMART_DNS_SITE_IP}")]
                }));
                if !suffixes.is_empty() {
                    dns_rules.push(json!({
                        "domain_suffix": suffixes,
                        "query_type": ["A"],
                        "action": "route",
                        "server": "virtual",
                        "rewrite_ttl": 5
                    }));
                }
                let mut rule = matcher.clone();
                rule.insert("query_type".into(), json!(["AAAA", "HTTPS", "SVCB"]));
                rule.insert("action".into(), json!("predefined"));
                dns_rules.push(Value::Object(rule));
            }
            "direct" => {
                let mut rule = matcher;
                rule.insert("action".into(), json!("route"));
                rule.insert("server".into(), json!("upstream"));
                dns_rules.push(Value::Object(rule));
            }
            "block" => {
                let mut rule = matcher;
                rule.insert("action".into(), json!("predefined"));
                rule.insert("rcode".into(), json!("NXDOMAIN"));
                dns_rules.push(Value::Object(rule));
            }
            _ => {
                return Err(SmartDnsCompilerError::InvalidInput(
                    "invalid Smart DNS rule action".into(),
                ))
            }
        }
        for name in names {
            exact.entry(name).or_insert((index, action.into()));
        }
        for name in suffixes {
            suffix.entry(name).or_insert((index, action.into()));
        }
    }

    let mut site_names = exact
        .keys()
        .chain(suffix.keys())
        .cloned()
        .collect::<Vec<_>>();
    site_names.sort();
    site_names.dedup();
    for name in site_names {
        let labels = name.split('.').collect::<Vec<_>>();
        let mut matches = Vec::new();
        for start in 0..labels.len() {
            if let Some(value) = suffix.get(&labels[start..].join(".")) {
                matches.push(value);
            }
        }
        if let Some(value) = exact.get(&name) {
            matches.push(value);
        }
        if matches.iter().min().map(|(_, action)| action.as_str()) == Some("proxy")
            && !name
                .chars()
                .all(|character| character.is_ascii_digit() || character == '.')
        {
            sites.push(json!({
                "inbound": ["sites"],
                "domain": [name],
                "action": "route-options",
                "override_address": name
            }));
        }
    }

    let mut inbounds = vec![
        json!({"type": "direct", "tag": "dns", "listen": SMART_DNS_LOCAL, "listen_port": resolver_port}),
        json!({"type": "tun", "tag": "sites", "address": ["172.31.255.249/30"], "auto_route": true, "route_address": [format!("{SMART_DNS_SITE_IP}/32"), SMART_DNS_VIRTUAL_NET], "stack": "system"}),
    ];
    let mut route_rules = vec![
        json!({"inbound": ["dns"], "action": "hijack-dns"}),
        json!({"inbound": ["sites"], "ip_cidr": [format!("{SMART_DNS_SITE_IP}/32")], "action": "sniff", "sniffer": ["tls", "http"]}),
    ];
    route_rules.extend(sites);
    route_rules.extend([
        json!({"inbound": ["sites"], "action": "resolve", "server": "upstream", "strategy": "ipv4_only"}),
        json!({"inbound": ["sites"], "ip_cidr": ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"], "action": "reject"}),
        json!({"inbound": ["sites"], "network": "tcp", "port": [80, 443], "ip_cidr": ["0.0.0.0/0"], "action": "route", "outbound": "xray"}),
        json!({"inbound": ["sites"], "action": "reject"}),
    ]);
    if platform == "windows" {
        inbounds.insert(
            1,
            json!({"type": "direct", "tag": "dns6", "listen": "::1", "listen_port": 53}),
        );
        inbounds.last_mut().unwrap()["interface_name"] = json!("Bez Smart DNS");
        route_rules[0]["inbound"] = json!(["dns", "dns6"]);
        route_rules.insert(
            1,
            json!({"inbound": ["sites"], "port": [53], "action": "hijack-dns"}),
        );
    }
    Ok(json!({
        "log": {"level": "warn"},
        "experimental": {"cache_file": {"enabled": true, "path": cache_path.to_string_lossy(), "store_fakeip": true}},
        "dns": {"servers": [{"type": "https", "tag": "upstream", "server": SMART_DNS_UPSTREAM_IP, "tls": {"server_name": SMART_DNS_UPSTREAM_HOST}}, {"type": "fakeip", "tag": "virtual", "inet4_range": SMART_DNS_VIRTUAL_NET}], "rules": dns_rules, "final": "upstream", "independent_cache": true},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "socks", "tag": "xray", "server": SMART_DNS_LOCAL, "server_port": socks_port}],
        "route": {"final": "direct", "auto_detect_interface": true, "default_domain_resolver": "upstream", "rules": route_rules}
    }))
}

/// Build an opt-in transport candidate for the existing Go resolver.
/// System DNS must not be changed before the resolver and synthetic route
/// are both verified. The legacy desktop compiler is unchanged.
pub fn compile_smart_dns_go_transport(
    payload: &Value,
    platform: &str,
    cache_path: &Path,
    socks_port: u16,
    go_resolver: std::net::SocketAddrV4,
) -> Result<Value, SmartDnsCompilerError> {
    let port = go_resolver.port();
    if *go_resolver.ip() != std::net::Ipv4Addr::LOCALHOST
        || port < 1024
        || port == SMART_DNS_MACOS_PORT
        || port == socks_port
    {
        return Err(SmartDnsCompilerError::InvalidInput(
            "Go Smart DNS needs a dedicated 127.0.0.1 resolver port".into(),
        ));
    }
    let mut config = compile_smart_dns_config(payload, platform, cache_path, socks_port)?;
    let origin = config["dns"]["servers"][0].clone();
    // Queries from the DNS listener use only Go. The explicit upstream tag
    // remains for origin/dial resolution after a connection reaches TUN;
    // asking Go to resolve that origin would return the synthetic IP again.
    config["dns"] = json!({
        "servers": [
            {
                "type": "udp",
                "tag": "go-policy",
                "server": go_resolver.ip().to_string(),
                "server_port": port
            },
            origin
        ],
        "final": "go-policy",
        "disable_cache": true
    });
    if let Some(object) = config.as_object_mut() {
        object.remove("experimental");
    }
    Ok(config)
}

fn string_list(value: &Value) -> Result<Vec<String>, SmartDnsCompilerError> {
    let values = value
        .as_array()
        .ok_or_else(|| SmartDnsCompilerError::InvalidInput("invalid Smart DNS domains".into()))?;
    values
        .iter()
        .map(|value| {
            let name = value.as_str().ok_or_else(|| {
                SmartDnsCompilerError::InvalidInput("invalid Smart DNS domain".into())
            })?;
            if name.is_empty()
                || name.len() > 253
                || !name.chars().all(|character| {
                    character.is_ascii_lowercase()
                        || character.is_ascii_digit()
                        || ".-".contains(character)
                })
            {
                return Err(SmartDnsCompilerError::InvalidInput(
                    "invalid Smart DNS domain".into(),
                ));
            }
            Ok(name.to_owned())
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegacySmartDnsPolicy {
    #[serde(rename = "defaultRoute")]
    pub default_route: Option<DefaultRoute>,
    #[serde(rename = "localDefaultRoute")]
    pub local_default_route: Option<DefaultRoute>,
    #[serde(default, rename = "blockSuffixes")]
    pub block_suffixes: Vec<String>,
    #[serde(default, rename = "blockDomains")]
    pub block_domains: Vec<String>,
    #[serde(default, rename = "directSuffixes")]
    pub direct_suffixes: Vec<String>,
    #[serde(default, rename = "directDomains")]
    pub direct_domains: Vec<String>,
    #[serde(default, rename = "proxySuffixes")]
    pub proxy_suffixes: Vec<String>,
    #[serde(default, rename = "proxyDomains")]
    pub proxy_domains: Vec<String>,
    #[serde(default, rename = "localProxySuffixes")]
    pub local_proxy_suffixes: Vec<String>,
    #[serde(default, rename = "localProxyDomains")]
    pub local_proxy_domains: Vec<String>,
    #[serde(default, rename = "vusaProxySuffixes")]
    pub vusa_proxy_suffixes: Vec<String>,
    #[serde(default, rename = "vusaProxyDomains")]
    pub vusa_proxy_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsRouteDimensions {
    #[serde(rename = "internalDns")]
    pub internal_dns: ResolvedRoute,
    #[serde(rename = "externalDns")]
    pub external_dns: ResolvedRoute,
    pub lan: ResolvedRoute,
    pub vpn: VpnRoute,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartDnsRoutePlan {
    pub input: String,
    pub host: String,
    pub route: SmartDnsRoute,
    #[serde(rename = "localRoute")]
    pub local_route: ResolvedRoute,
    #[serde(rename = "publicRoute")]
    pub public_route: ResolvedRoute,
    #[serde(rename = "publicEdgeProfile")]
    pub public_edge_profile: Option<PublicEdgeProfile>,
    #[serde(rename = "vpnRoute")]
    pub vpn_route: VpnRoute,
    pub reason: String,
    pub matched: Option<String>,
    #[serde(rename = "vpnMatched")]
    pub vpn_matched: Option<String>,
    #[serde(rename = "internalDns")]
    pub internal_dns: ResolvedRoute,
    #[serde(rename = "externalDns")]
    pub external_dns: ResolvedRoute,
    pub lan: ResolvedRoute,
    pub dimensions: SmartDnsRouteDimensions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartDnsError {
    EmptyInput,
    InvalidHost { value: String },
    EmptyRuleId,
    DuplicateRuleId { id: String },
    InvalidDomain { value: String },
    EmptyTargets { id: String },
    InvalidTargetCombination { id: String },
    EmptyConditions { id: String },
    InvalidSetSelector { id: String, value: String },
    InvalidSetScope { id: String },
    LegacyBlockRulesNeedDecision,
}

impl fmt::Display for SmartDnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => formatter.write_str("Smart DNS input is empty"),
            Self::InvalidHost { value } => write!(formatter, "invalid Smart DNS host: {value}"),
            Self::EmptyRuleId => formatter.write_str("Smart DNS rule id is empty"),
            Self::DuplicateRuleId { id } => write!(formatter, "duplicate Smart DNS rule id: {id}"),
            Self::InvalidDomain { value } => write!(formatter, "invalid Smart DNS domain: {value}"),
            Self::EmptyTargets { id } => write!(formatter, "Smart DNS rule has no targets: {id}"),
            Self::InvalidTargetCombination { id } => {
                write!(
                    formatter,
                    "direct cannot be combined with a VPN target: {id}"
                )
            }
            Self::EmptyConditions { id } => {
                write!(formatter, "Smart DNS rule has no conditions: {id}")
            }
            Self::InvalidSetSelector { id, value } => {
                write!(formatter, "invalid Smart DNS set selector {value} in {id}")
            }
            Self::InvalidSetScope { id } => {
                write!(
                    formatter,
                    "Smart DNS set selector must use only the vpn scope: {id}"
                )
            }
            Self::LegacyBlockRulesNeedDecision => formatter
                .write_str("legacy Smart DNS block rules need an explicit migration decision"),
        }
    }
}

impl std::error::Error for SmartDnsError {}

impl RuleMatch {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Suffix => "suffix",
            Self::Set => "set",
        }
    }
}

fn normalize_domain(value: &str) -> Result<String, SmartDnsError> {
    let domain = value.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain
            .chars()
            .any(|character| character.is_whitespace() || "/:?#".contains(character))
    {
        return Err(SmartDnsError::InvalidDomain {
            value: value.to_owned(),
        });
    }
    Ok(domain)
}

pub fn host_from_input(input: &str) -> Result<String, SmartDnsError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(SmartDnsError::EmptyInput);
    }

    let authority = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(raw)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .find(']')
            .map(|end| &authority[1..end])
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    normalize_domain(host).map_err(|_| SmartDnsError::InvalidHost {
        value: raw.to_owned(),
    })
}

fn normalize_rule(rule: &SmartDnsRule) -> Result<SmartDnsRule, SmartDnsError> {
    let id = rule.id.trim().to_owned();
    if id.is_empty() {
        return Err(SmartDnsError::EmptyRuleId);
    }
    let mut through = rule.through.clone();
    through.dedup();
    if through.is_empty() {
        return Err(SmartDnsError::EmptyTargets { id });
    }
    if through.contains(&RouteTarget::Direct) && through.len() != 1 {
        return Err(SmartDnsError::InvalidTargetCombination { id });
    }
    let mut conditions = rule.conditions.to_vec();
    conditions.sort();
    conditions.dedup();
    if conditions.is_empty() {
        return Err(SmartDnsError::EmptyConditions { id });
    }
    if rule.match_kind == RuleMatch::Set
        && (conditions.len() != 1 || conditions[0] != DnsScope::Vpn)
    {
        return Err(SmartDnsError::InvalidSetScope { id });
    }
    let text = match rule.match_kind {
        RuleMatch::Set => {
            let value = rule.text.trim().to_ascii_lowercase();
            let valid = value.split_once(':').is_some_and(|(kind, tag)| {
                (kind == "geoip" || kind == "geosite") && !tag.is_empty()
            });
            if !valid {
                return Err(SmartDnsError::InvalidSetSelector { id, value });
            }
            value
        }
        RuleMatch::Exact | RuleMatch::Suffix => normalize_domain(&rule.text)?,
    };
    Ok(SmartDnsRule {
        id,
        text,
        match_kind: rule.match_kind,
        through,
        conditions,
    })
}

fn protected_rule(text: &str) -> SmartDnsRule {
    SmartDnsRule {
        id: format!("protected:{text}"),
        text: text.to_owned(),
        match_kind: RuleMatch::Suffix,
        through: vec![RouteTarget::Vpn2],
        conditions: vec![DnsScope::ExternalDns, DnsScope::InternalDns, DnsScope::Vpn],
    }
}

fn is_protected_child(text: &str, suffix: &str) -> bool {
    text == suffix || text.ends_with(&format!(".{suffix}"))
}

fn is_openai_lan_host(text: &str, match_kind: RuleMatch) -> bool {
    OPENAI_LAN_EXACT_DOMAINS
        .iter()
        .any(|domain| match_kind == RuleMatch::Exact && *domain == text)
        || OPENAI_LAN_SUFFIXES.iter().any(|suffix| {
            match_kind == RuleMatch::Suffix
                && (text == *suffix || text.ends_with(&format!(".{suffix}")))
        })
}

fn apply_openai_lan_policy(rules: Vec<SmartDnsRule>) -> Vec<SmartDnsRule> {
    let mut transformed = Vec::with_capacity(
        rules.len() + OPENAI_LAN_SUFFIXES.len() + OPENAI_LAN_EXACT_DOMAINS.len(),
    );
    for mut rule in rules {
        if rule.id.starts_with("openai-us:") {
            continue;
        }
        if !rule.conditions.contains(&DnsScope::InternalDns)
            || !is_openai_lan_host(&rule.text, rule.match_kind)
        {
            transformed.push(rule);
            continue;
        }
        rule.conditions
            .retain(|condition| *condition != DnsScope::InternalDns);
        if rule.conditions.is_empty() {
            rule.conditions.push(DnsScope::InternalDns);
            rule.through = vec![RouteTarget::Vusa];
        }
        transformed.push(rule);
    }
    transformed.extend(OPENAI_LAN_SUFFIXES.iter().map(|text| SmartDnsRule {
        id: format!("openai-us:suffix:{text}"),
        text: (*text).to_owned(),
        match_kind: RuleMatch::Suffix,
        through: vec![RouteTarget::Vusa],
        conditions: vec![DnsScope::InternalDns],
    }));
    transformed.extend(OPENAI_LAN_EXACT_DOMAINS.iter().map(|text| SmartDnsRule {
        id: format!("openai-us:exact:{text}"),
        text: (*text).to_owned(),
        match_kind: RuleMatch::Exact,
        through: vec![RouteTarget::Vusa],
        conditions: vec![DnsScope::InternalDns],
    }));
    transformed
}

pub fn normalize_smart_dns_policy(policy: SmartDnsPolicy) -> Result<SmartDnsPolicy, SmartDnsError> {
    let source = apply_openai_lan_policy(policy.rules);
    let mut rules = PROTECTED_PROXY_SUFFIXES
        .iter()
        .map(|suffix| protected_rule(suffix))
        .collect::<Vec<_>>();
    let mut ids = rules
        .iter()
        .map(|rule| rule.id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for rule in source {
        let normalized = normalize_rule(&rule)?;
        if normalized.id.starts_with("protected:") {
            continue;
        }
        if PROTECTED_PROXY_SUFFIXES.iter().any(|suffix| {
            normalized.through.first() == Some(&RouteTarget::Vpn2)
                && is_protected_child(&normalized.text, suffix)
        }) {
            if ids.insert(normalized.id.clone()) {
                rules.push(normalized);
            }
            continue;
        }
        if PROTECTED_PROXY_SUFFIXES
            .iter()
            .any(|suffix| is_protected_child(&normalized.text, suffix))
        {
            continue;
        }
        if !ids.insert(normalized.id.clone()) {
            return Err(SmartDnsError::DuplicateRuleId { id: normalized.id });
        }
        rules.push(normalized);
    }
    Ok(SmartDnsPolicy {
        rules,
        updated_at: policy.updated_at,
    })
}

fn legacy_rules(
    output: &mut Vec<SmartDnsRule>,
    values: &[String],
    match_kind: RuleMatch,
    through: RouteTarget,
    conditions: &[DnsScope],
    prefix: &str,
) {
    output.extend(values.iter().enumerate().map(|(index, text)| SmartDnsRule {
        id: format!("legacy:{prefix}:{index}"),
        text: text.clone(),
        match_kind,
        through: vec![through],
        conditions: conditions.to_vec(),
    }));
}

pub fn migrate_legacy_smart_dns_policy(
    legacy: LegacySmartDnsPolicy,
) -> Result<SmartDnsPolicy, SmartDnsError> {
    if !legacy.block_suffixes.is_empty() || !legacy.block_domains.is_empty() {
        return Err(SmartDnsError::LegacyBlockRulesNeedDecision);
    }
    let all = [DnsScope::ExternalDns, DnsScope::InternalDns, DnsScope::Vpn];
    let internal_and_vpn = [DnsScope::InternalDns, DnsScope::Vpn];
    let mut rules = Vec::new();
    legacy_rules(
        &mut rules,
        &legacy.direct_domains,
        RuleMatch::Exact,
        RouteTarget::Direct,
        &all,
        "direct-exact",
    );
    legacy_rules(
        &mut rules,
        &legacy.direct_suffixes,
        RuleMatch::Suffix,
        RouteTarget::Direct,
        &all,
        "direct-suffix",
    );
    legacy_rules(
        &mut rules,
        &legacy.vusa_proxy_domains,
        RuleMatch::Exact,
        RouteTarget::Vusa,
        &all,
        "vusa-exact",
    );
    legacy_rules(
        &mut rules,
        &legacy.vusa_proxy_suffixes,
        RuleMatch::Suffix,
        RouteTarget::Vusa,
        &all,
        "vusa-suffix",
    );
    legacy_rules(
        &mut rules,
        &legacy.proxy_domains,
        RuleMatch::Exact,
        RouteTarget::Vpn2,
        &all,
        "proxy-exact",
    );
    legacy_rules(
        &mut rules,
        &legacy.proxy_suffixes,
        RuleMatch::Suffix,
        RouteTarget::Vpn2,
        &all,
        "proxy-suffix",
    );
    legacy_rules(
        &mut rules,
        &legacy.local_proxy_domains,
        RuleMatch::Exact,
        RouteTarget::Vpn2,
        &internal_and_vpn,
        "local-exact",
    );
    legacy_rules(
        &mut rules,
        &legacy.local_proxy_suffixes,
        RuleMatch::Suffix,
        RouteTarget::Vpn2,
        &internal_and_vpn,
        "local-suffix",
    );
    normalize_smart_dns_policy(SmartDnsPolicy {
        rules,
        updated_at: None,
    })
}

fn add_rules(
    rules: &mut Vec<SmartDnsRule>,
    prefix: &str,
    values: &[&str],
    match_kind: RuleMatch,
    through: RouteTarget,
    conditions: &[DnsScope],
) {
    rules.extend(values.iter().enumerate().map(|(index, text)| SmartDnsRule {
        id: format!("{prefix}-{index}"),
        text: (*text).to_owned(),
        match_kind,
        through: vec![through],
        conditions: conditions.to_vec(),
    }));
}

pub fn default_smart_dns_policy() -> SmartDnsPolicy {
    let all = [DnsScope::ExternalDns, DnsScope::InternalDns, DnsScope::Vpn];
    let internal_and_vpn = [DnsScope::InternalDns, DnsScope::Vpn];
    let mut rules = Vec::new();
    let mut vpn2_suffixes = PROTECTED_PROXY_SUFFIXES.to_vec();
    vpn2_suffixes.extend_from_slice(VPN2_SUFFIXES);
    add_rules(
        &mut rules,
        "default:direct-exact",
        DIRECT_DOMAINS,
        RuleMatch::Exact,
        RouteTarget::Direct,
        &all,
    );
    add_rules(
        &mut rules,
        "default:direct-suffix",
        DIRECT_SUFFIXES,
        RuleMatch::Suffix,
        RouteTarget::Direct,
        &all,
    );
    add_rules(
        &mut rules,
        "default:vpn-direct-suffix",
        VPN_DIRECT_SUFFIXES,
        RuleMatch::Suffix,
        RouteTarget::Direct,
        &[DnsScope::Vpn],
    );
    add_rules(
        &mut rules,
        "default:vpn2-suffix",
        &vpn2_suffixes,
        RuleMatch::Suffix,
        RouteTarget::Vpn2,
        &all,
    );
    add_rules(
        &mut rules,
        "default:vpn2-exact",
        VPN2_EXACT_DOMAINS,
        RuleMatch::Exact,
        RouteTarget::Vpn2,
        &all,
    );
    add_rules(
        &mut rules,
        "default:internal-vpn2-exact",
        &["i.instagram.com"],
        RuleMatch::Exact,
        RouteTarget::Vpn2,
        &internal_and_vpn,
    );
    add_rules(
        &mut rules,
        "default:internal-vpn2-suffix",
        INTERNAL_VPN2_SUFFIXES,
        RuleMatch::Suffix,
        RouteTarget::Vpn2,
        &internal_and_vpn,
    );
    add_rules(
        &mut rules,
        "default:vusa-exact",
        &["api.telegram.org", "web.telegram.org"],
        RuleMatch::Exact,
        RouteTarget::Vusa,
        &all,
    );
    add_rules(
        &mut rules,
        "default:vusa-suffix",
        VUSA_SUFFIXES,
        RuleMatch::Suffix,
        RouteTarget::Vusa,
        &all,
    );
    normalize_smart_dns_policy(SmartDnsPolicy {
        rules,
        updated_at: None,
    })
    .expect("built-in Smart DNS policy must be valid")
}

/// Add operator-owned control-plane DNS rules without hardcoding a deployment.
pub fn default_smart_dns_policy_with_infrastructure(
    infrastructure: &crate::model::infrastructure::InfrastructureConfig,
) -> Result<SmartDnsPolicy, SmartDnsError> {
    let mut policy = default_smart_dns_policy();
    let all = [DnsScope::ExternalDns, DnsScope::InternalDns, DnsScope::Vpn];
    for (prefix, values, kind) in [
        (
            "infrastructure:direct-exact",
            &infrastructure.routing.direct_domains,
            RuleMatch::Exact,
        ),
        (
            "infrastructure:direct-suffix",
            &infrastructure.routing.direct_suffixes,
            RuleMatch::Suffix,
        ),
    ] {
        let values = values.iter().map(String::as_str).collect::<Vec<_>>();
        add_rules(
            &mut policy.rules,
            prefix,
            &values,
            kind,
            RouteTarget::Direct,
            &all,
        );
    }
    normalize_smart_dns_policy(policy)
}

pub static DEFAULT_SMART_DNS_POLICY: LazyLock<SmartDnsPolicy> =
    LazyLock::new(default_smart_dns_policy);

fn matches(rule: &SmartDnsRule, host: &str) -> bool {
    match rule.match_kind {
        RuleMatch::Exact => rule.text == host,
        RuleMatch::Suffix => host == rule.text || host.ends_with(&format!(".{}", rule.text)),
        RuleMatch::Set => false,
    }
}

fn best_matching_rule<'a>(
    rules: &'a [SmartDnsRule],
    host: &str,
    scope: DnsScope,
) -> Option<&'a SmartDnsRule> {
    rules
        .iter()
        .filter(|rule| rule.conditions.contains(&scope) && matches(rule, host))
        .fold(None, |best, candidate| {
            let candidate_score = (
                if candidate.match_kind == RuleMatch::Exact {
                    10_000
                } else {
                    0
                },
                candidate.text.len(),
            );
            match best {
                None => Some(candidate),
                Some(current) => {
                    let current_score = (
                        if current.match_kind == RuleMatch::Exact {
                            10_000
                        } else {
                            0
                        },
                        current.text.len(),
                    );
                    (candidate_score > current_score)
                        .then_some(candidate)
                        .or(Some(current))
                }
            }
        })
}

fn resolved_route(target: Option<RouteTarget>) -> ResolvedRoute {
    match target {
        Some(RouteTarget::Vpn2 | RouteTarget::Vusa) => ResolvedRoute::Proxy,
        Some(RouteTarget::Direct) | None => ResolvedRoute::Direct,
    }
}

fn vpn_route(target: Option<RouteTarget>) -> VpnRoute {
    match target {
        Some(RouteTarget::Direct) => VpnRoute::Direct,
        Some(RouteTarget::Vpn2) => VpnRoute::Vpn2,
        Some(RouteTarget::Vusa) => VpnRoute::Vusa,
        None => VpnRoute::Unknown,
    }
}

pub fn plan_smart_dns_route(
    input: &str,
    policy: &SmartDnsPolicy,
) -> Result<SmartDnsRoutePlan, SmartDnsError> {
    let host = host_from_input(input)?;
    let internal_rule = best_matching_rule(&policy.rules, &host, DnsScope::InternalDns);
    let external_rule = best_matching_rule(&policy.rules, &host, DnsScope::ExternalDns);
    let vpn_rule = best_matching_rule(&policy.rules, &host, DnsScope::Vpn);
    let matching_dns_rules = policy
        .rules
        .iter()
        .filter(|rule| {
            (rule.conditions.contains(&DnsScope::InternalDns)
                || rule.conditions.contains(&DnsScope::ExternalDns))
                && matches(rule, &host)
        })
        .collect::<Vec<_>>();
    let local_route = resolved_route(internal_rule.and_then(|rule| rule.through.first().copied()));
    let public_route = external_rule
        .map(|rule| resolved_route(rule.through.first().copied()))
        .unwrap_or_else(|| {
            if matching_dns_rules
                .iter()
                .all(|rule| rule.id.starts_with("openai-us:"))
                && !matching_dns_rules.is_empty()
            {
                ResolvedRoute::Proxy
            } else {
                ResolvedRoute::Direct
            }
        });
    let public_edge_profile = (public_route == ResolvedRoute::Proxy).then(|| {
        if external_rule.and_then(|rule| rule.through.first()) == Some(&RouteTarget::Vusa) {
            PublicEdgeProfile::Vusa
        } else {
            PublicEdgeProfile::Public
        }
    });
    let primary_rule = external_rule.or(internal_rule).or(vpn_rule);
    let route = if public_edge_profile == Some(PublicEdgeProfile::Vusa) {
        SmartDnsRoute::VusaProxy
    } else if local_route == ResolvedRoute::Proxy && public_route == ResolvedRoute::Direct {
        SmartDnsRoute::LocalProxy
    } else if public_route == ResolvedRoute::Proxy {
        SmartDnsRoute::Proxy
    } else {
        SmartDnsRoute::Direct
    };
    let vpn_route = vpn_route(vpn_rule.and_then(|rule| rule.through.first().copied()));
    let reason = primary_rule
        .map(|rule| format!("routing rule {}", rule.match_kind.as_str()))
        .unwrap_or_else(|| "runtime profile default".to_owned());
    let vpn_matched = vpn_rule.map(|rule| rule.text.clone()).or_else(|| {
        let sets = policy
            .rules
            .iter()
            .filter(|rule| {
                rule.match_kind == RuleMatch::Set && rule.conditions.contains(&DnsScope::Vpn)
            })
            .map(|rule| rule.text.as_str())
            .collect::<Vec<_>>();
        (!sets.is_empty()).then(|| sets.join(", "))
    });
    Ok(SmartDnsRoutePlan {
        input: input.to_owned(),
        host,
        route,
        local_route,
        public_route,
        public_edge_profile,
        vpn_route,
        reason,
        matched: primary_rule.map(|rule| rule.text.clone()),
        vpn_matched,
        internal_dns: local_route,
        external_dns: public_route,
        lan: local_route,
        dimensions: SmartDnsRouteDimensions {
            internal_dns: local_route,
            external_dns: public_route,
            lan: local_route,
            vpn: vpn_route,
        },
    })
}

pub fn check_smart_dns_route(
    input: &str,
    policy: &SmartDnsPolicy,
) -> Result<SmartDnsRoutePlan, SmartDnsError> {
    plan_smart_dns_route(input, policy)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum QuickSmartDnsRouteMode {
    SmartDns,
    Vpn,
    Direct,
}

pub fn quick_smart_dns_rule(
    host: &str,
    mode: QuickSmartDnsRouteMode,
) -> Result<SmartDnsRule, SmartDnsError> {
    let text = normalize_domain(host)?;
    let conditions = match mode {
        QuickSmartDnsRouteMode::SmartDns => vec![DnsScope::InternalDns, DnsScope::Vpn],
        QuickSmartDnsRouteMode::Vpn | QuickSmartDnsRouteMode::Direct => {
            vec![DnsScope::ExternalDns, DnsScope::InternalDns, DnsScope::Vpn]
        }
    };
    let through = match mode {
        QuickSmartDnsRouteMode::Direct => vec![RouteTarget::Direct],
        QuickSmartDnsRouteMode::SmartDns | QuickSmartDnsRouteMode::Vpn => vec![RouteTarget::Vpn2],
    };
    Ok(SmartDnsRule {
        id: format!("quick:vpn:{text}"),
        text,
        match_kind: RuleMatch::Exact,
        through,
        conditions,
    })
}

#[cfg(test)]
mod compiler_tests {
    use super::*;

    #[test]
    fn compiler_emits_complete_macos_config_for_empty_policy() {
        let config = compile_smart_dns_config(
            &json!({"rules": []}),
            "macos",
            Path::new("/tmp/smart-dns-cache.db"),
            28_108,
        )
        .expect("Smart DNS config");

        assert!(config.get("dns").is_some());
        assert!(config.get("route").is_some());
        assert_eq!(config["inbounds"][0]["listen_port"], 28_153);
    }

    #[test]
    fn compiler_preserves_proxy_and_direct_policy_shapes() {
        let config = compile_smart_dns_config(
            &json!({
                "rules": [
                    ["direct", [], ["direct.example"]],
                    ["proxy", ["proxy.example"], []]
                ]
            }),
            "macos",
            Path::new("/tmp/smart-dns-cache.db"),
            28_108,
        )
        .expect("Smart DNS config");
        let rules = config["dns"]["rules"].as_array().expect("DNS rules");

        assert!(rules.iter().any(|rule| {
            rule["domain"] == json!(["direct.example"]) && rule["action"] == "route"
        }));
        assert!(rules.iter().any(|rule| {
            rule["domain"] == json!(["proxy.example"])
                && rule["answer"] == json!(["*. 5 IN A 203.0.113.1"])
        }));
    }

    #[test]
    fn compiler_keeps_the_shared_windows_composition_complete() {
        let config = compile_smart_dns_config(
            &json!({"rules": []}),
            "windows",
            Path::new("C:/BezVPN/dns.db"),
            28_108,
        )
        .expect("Smart DNS config");

        assert_eq!(config["inbounds"][0]["listen_port"], 53);
        assert_eq!(config["inbounds"][1]["tag"], "dns6");
        assert_eq!(config["inbounds"][2]["interface_name"], "Bez Smart DNS");
        assert_eq!(
            config["route"]["rules"][0]["inbound"],
            json!(["dns", "dns6"])
        );
    }
}

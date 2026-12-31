use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::path::Path;

mod names;
pub use names::*;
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

pub type RouteScope = DnsScope;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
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

mod config;
mod listener;
pub use listener::*;
pub mod native;
mod voice;
pub use config::*;
pub use voice::*;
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
        &[RU_DIRECT_SUFFIXES, DIRECT_SUFFIXES].concat(),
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

fn public_dns_route(
    rules: &[SmartDnsRule],
    host: &str,
    external_rule: Option<&SmartDnsRule>,
) -> ResolvedRoute {
    if let Some(rule) = external_rule {
        return resolved_route(rule.through.first().copied());
    }
    // Preserve the public-only fallback for OpenAI LAN rows.
    let mut matching = rules.iter().filter(|rule| {
        (rule.conditions.contains(&DnsScope::InternalDns)
            || rule.conditions.contains(&DnsScope::ExternalDns))
            && matches(rule, host)
    });
    if matching
        .next()
        .is_some_and(|rule| rule.id.starts_with("openai-us:"))
        && matching.all(|rule| rule.id.starts_with("openai-us:"))
    {
        ResolvedRoute::Proxy
    } else {
        ResolvedRoute::Direct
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
    let local_route = resolved_route(internal_rule.and_then(|rule| rule.through.first().copied()));
    let public_route = public_route(&policy.rules, &host, external_rule);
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

#[cfg(test)]
mod compiler_tests;

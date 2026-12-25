use serde::{Deserialize, Serialize};
use std::fmt;

/// A consumer scope in which a routing rule is eligible.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum RoutingCondition {
    ExternalDns,
    InternalDns,
    Vpn,
}

/// A route target. The order of a VPN list is the primary-to-fallback order.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum RoutingTarget {
    Direct,
    Vpn2,
    Vusa,
}

impl RoutingTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Vpn2 => "vpn2",
            Self::Vusa => "vusa",
        }
    }
}

/// The selector semantics used by the unified routing editor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMatch {
    Exact,
    Suffix,
    Set,
}

/// One ordered row in the unified routing policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingRule {
    pub id: String,
    pub text: String,
    #[serde(rename = "match")]
    pub match_kind: RoutingMatch,
    pub through: Vec<RoutingTarget>,
    pub conditions: Vec<RoutingCondition>,
}

/// The legacy persisted fields accepted by the one-way policy migration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct LegacySmartDnsPolicy {
    pub default_route: Option<LegacyRoute>,
    pub local_default_route: Option<LegacyRoute>,
    pub block_suffixes: Vec<String>,
    pub block_domains: Vec<String>,
    pub direct_suffixes: Vec<String>,
    pub direct_domains: Vec<String>,
    pub proxy_suffixes: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub local_proxy_suffixes: Vec<String>,
    pub local_proxy_domains: Vec<String>,
    pub vusa_proxy_suffixes: Vec<String>,
    pub vusa_proxy_domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LegacyRoute {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LegacyBlockedRuleKind {
    Suffix,
    Domain,
}

/// Errors raised while normalizing or migrating policy input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingPolicyError {
    EmptyRuleId,
    DuplicateRuleId(String),
    EmptyConditions { rule_id: String },
    EmptyTargets { rule_id: String },
    DirectWithVpnTarget { rule_id: String },
    InvalidDomainSelector(String),
    GeoSelectorRequiresSet { rule_id: String },
    GeoSelectorRequiresVpn { rule_id: String },
    InvalidGeoSelector(String),
    LegacyBlockedRules(LegacyBlockedRuleKind),
}

impl fmt::Display for RoutingPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRuleId => formatter.write_str("routing rule id must not be empty"),
            Self::DuplicateRuleId(id) => write!(formatter, "duplicate routing rule id: {id}"),
            Self::EmptyConditions { rule_id } => {
                write!(formatter, "routing rule has no conditions: {rule_id}")
            }
            Self::EmptyTargets { rule_id } => {
                write!(formatter, "routing rule has no targets: {rule_id}")
            }
            Self::DirectWithVpnTarget { rule_id } => {
                write!(
                    formatter,
                    "direct cannot be combined with a VPN target: {rule_id}"
                )
            }
            Self::InvalidDomainSelector(value) => {
                write!(formatter, "invalid domain selector: {value}")
            }
            Self::GeoSelectorRequiresSet { rule_id } => {
                write!(formatter, "geo selectors require match=set: {rule_id}")
            }
            Self::GeoSelectorRequiresVpn { rule_id } => {
                write!(
                    formatter,
                    "geo selectors support only the vpn condition: {rule_id}"
                )
            }
            Self::InvalidGeoSelector(value) => write!(formatter, "invalid geo selector: {value}"),
            Self::LegacyBlockedRules(kind) => {
                match kind {
                    LegacyBlockedRuleKind::Suffix => formatter
                        .write_str("legacy block suffixes need an explicit migration decision"),
                    LegacyBlockedRuleKind::Domain => formatter
                        .write_str("legacy block domains need an explicit migration decision"),
                }
            }
        }
    }
}

impl std::error::Error for RoutingPolicyError {}

fn normalize_domain(value: &str) -> Result<String, RoutingPolicyError> {
    let domain = value.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain
            .chars()
            .any(|character| character.is_whitespace() || "/:?#".contains(character))
    {
        return Err(RoutingPolicyError::InvalidDomainSelector(value.to_owned()));
    }
    Ok(domain)
}

fn normalize_conditions(
    rule_id: &str,
    values: &[RoutingCondition],
) -> Result<Vec<RoutingCondition>, RoutingPolicyError> {
    let order = [
        RoutingCondition::ExternalDns,
        RoutingCondition::InternalDns,
        RoutingCondition::Vpn,
    ];
    let normalized = order
        .into_iter()
        .filter(|condition| values.contains(condition))
        .collect::<Vec<_>>();
    if normalized.is_empty() {
        return Err(RoutingPolicyError::EmptyConditions {
            rule_id: rule_id.to_owned(),
        });
    }
    Ok(normalized)
}

fn normalize_targets(
    rule_id: &str,
    values: &[RoutingTarget],
) -> Result<Vec<RoutingTarget>, RoutingPolicyError> {
    let mut normalized = Vec::new();
    for target in values {
        if !normalized.contains(target) {
            normalized.push(*target);
        }
    }
    if normalized.is_empty() {
        return Err(RoutingPolicyError::EmptyTargets {
            rule_id: rule_id.to_owned(),
        });
    }
    if normalized.contains(&RoutingTarget::Direct) && normalized.len() != 1 {
        return Err(RoutingPolicyError::DirectWithVpnTarget {
            rule_id: rule_id.to_owned(),
        });
    }
    Ok(normalized)
}

fn parse_geo_selector(value: &str) -> Result<Option<String>, RoutingPolicyError> {
    let Some((kind, tag)) = value.split_once(':') else {
        return Ok(None);
    };
    if !kind.eq_ignore_ascii_case("geoip") && !kind.eq_ignore_ascii_case("geosite") {
        return Ok(None);
    }
    if tag.is_empty()
        || !tag
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.-".contains(character))
    {
        return Err(RoutingPolicyError::InvalidGeoSelector(value.to_owned()));
    }
    Ok(Some(format!(
        "{}:{}",
        kind.to_ascii_lowercase(),
        tag.to_ascii_lowercase()
    )))
}

/// Normalize rule ids, selectors, scope order, and target order without effects.
pub fn normalize_routing_rules(
    input: &[RoutingRule],
) -> Result<Vec<RoutingRule>, RoutingPolicyError> {
    let mut ids = Vec::new();
    input
        .iter()
        .map(|rule| {
            let id = rule.id.trim().to_owned();
            if id.is_empty() {
                return Err(RoutingPolicyError::EmptyRuleId);
            }
            if ids.contains(&id) {
                return Err(RoutingPolicyError::DuplicateRuleId(id));
            }
            ids.push(id.clone());

            let conditions = normalize_conditions(&id, &rule.conditions)?;
            let through = normalize_targets(&id, &rule.through)?;
            let text = rule.text.trim();
            if let Some(geo) = parse_geo_selector(text)? {
                if rule.match_kind != RoutingMatch::Set {
                    return Err(RoutingPolicyError::GeoSelectorRequiresSet { rule_id: id });
                }
                if conditions.as_slice() != [RoutingCondition::Vpn] {
                    return Err(RoutingPolicyError::GeoSelectorRequiresVpn { rule_id: id });
                }
                return Ok(RoutingRule {
                    id,
                    text: geo,
                    match_kind: RoutingMatch::Set,
                    through,
                    conditions,
                });
            }
            if rule.match_kind == RoutingMatch::Set {
                return Err(RoutingPolicyError::InvalidGeoSelector(text.to_owned()));
            }
            Ok(RoutingRule {
                id,
                text: normalize_domain(text)?,
                match_kind: rule.match_kind,
                through,
                conditions,
            })
        })
        .collect()
}

fn rule_slug(text: &str) -> String {
    let mut slug = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_owned()
}

fn legacy_rule_id(match_kind: RoutingMatch, text: &str, target: RoutingTarget) -> String {
    let prefix = if text.starts_with("geo") {
        text.split_once(':')
            .map(|(prefix, _)| prefix)
            .unwrap_or_else(|| {
                text.char_indices()
                    .next_back()
                    .map(|(end, _)| &text[..end])
                    .unwrap_or("")
            })
    } else {
        "domain"
    };
    let match_name = match_kind.as_str();
    format!(
        "{prefix}-{match_name}-{}-{}",
        rule_slug(text),
        target.as_str()
    )
}

impl RoutingMatch {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Suffix => "suffix",
            Self::Set => "set",
        }
    }
}

fn legacy_rules(
    values: &[String],
    match_kind: RoutingMatch,
    through: Vec<RoutingTarget>,
    conditions: Vec<RoutingCondition>,
) -> Vec<RoutingRule> {
    let target = through[0];
    values
        .iter()
        .map(|text| RoutingRule {
            id: legacy_rule_id(match_kind, text, target),
            text: text.clone(),
            match_kind,
            through: through.clone(),
            conditions: conditions.clone(),
        })
        .collect()
}

/// Convert legacy SmartDNS groups while keeping their original scope.
pub fn migrate_legacy_smart_dns_policy_to_routing_rules(
    input: &LegacySmartDnsPolicy,
) -> Result<Vec<RoutingRule>, RoutingPolicyError> {
    if !input.block_suffixes.is_empty() {
        return Err(RoutingPolicyError::LegacyBlockedRules(
            LegacyBlockedRuleKind::Suffix,
        ));
    }
    if !input.block_domains.is_empty() {
        return Err(RoutingPolicyError::LegacyBlockedRules(
            LegacyBlockedRuleKind::Domain,
        ));
    }

    let all = vec![
        RoutingCondition::ExternalDns,
        RoutingCondition::InternalDns,
        RoutingCondition::Vpn,
    ];
    let internal_and_vpn = vec![RoutingCondition::InternalDns, RoutingCondition::Vpn];
    let mut legacy = [
        legacy_rules(
            &input.direct_domains,
            RoutingMatch::Exact,
            vec![RoutingTarget::Direct],
            all.clone(),
        ),
        legacy_rules(
            &input.direct_suffixes,
            RoutingMatch::Suffix,
            vec![RoutingTarget::Direct],
            all.clone(),
        ),
        legacy_rules(
            &input.vusa_proxy_domains,
            RoutingMatch::Exact,
            vec![RoutingTarget::Vusa],
            all.clone(),
        ),
        legacy_rules(
            &input.vusa_proxy_suffixes,
            RoutingMatch::Suffix,
            vec![RoutingTarget::Vusa],
            all.clone(),
        ),
        legacy_rules(
            &input.proxy_domains,
            RoutingMatch::Exact,
            vec![RoutingTarget::Vpn2],
            all.clone(),
        ),
        legacy_rules(
            &input.proxy_suffixes,
            RoutingMatch::Suffix,
            vec![RoutingTarget::Vpn2],
            all.clone(),
        ),
        legacy_rules(
            &input.local_proxy_domains,
            RoutingMatch::Exact,
            vec![RoutingTarget::Vpn2],
            internal_and_vpn.clone(),
        ),
        legacy_rules(
            &input.local_proxy_suffixes,
            RoutingMatch::Suffix,
            vec![RoutingTarget::Vpn2],
            internal_and_vpn,
        ),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();

    let mut seen_ids = Vec::new();
    for (index, rule) in legacy.iter_mut().enumerate() {
        if seen_ids.contains(&rule.id) {
            rule.id = format!("{}-{index}", rule.id);
        }
        seen_ids.push(rule.id.clone());
    }

    for rule in &mut legacy {
        // JavaScript lowercases only after the stable ID has been generated.
        rule.text = rule
            .text
            .trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
            .to_lowercase();
    }
    normalize_routing_rules(&legacy)
}

/// Compatibility alias for migration callers using the shorter old name.
pub fn migrate_smart_dns_policy_to_routing_rules(
    input: &LegacySmartDnsPolicy,
) -> Result<Vec<RoutingRule>, RoutingPolicyError> {
    migrate_legacy_smart_dns_policy_to_routing_rules(input)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRoutingRule {
    pub id: String,
    pub text: String,
    #[serde(rename = "match")]
    pub match_kind: RoutingMatch,
    pub through: Vec<RoutingTarget>,
}

/// Project rules into a DNS consumer scope. Set selectors are VPN-only.
pub fn compile_dns_routing_rules(
    rules: &[RoutingRule],
    condition: RoutingCondition,
) -> Vec<DnsRoutingRule> {
    rules
        .iter()
        .filter(|rule| rule.conditions.contains(&condition) && rule.match_kind != RoutingMatch::Set)
        .map(|rule| DnsRoutingRule {
            id: rule.id.clone(),
            text: rule.text.clone(),
            match_kind: rule.match_kind,
            through: rule.through.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnRoutingRule {
    pub id: String,
    pub domain: Vec<String>,
    pub ip: Vec<String>,
    pub through: Vec<RoutingTarget>,
}

/// Project rules into native Xray or sing-box domain/IP selectors.
pub fn compile_vpn_routing_rules(rules: &[RoutingRule]) -> Vec<VpnRoutingRule> {
    rules
        .iter()
        .filter(|rule| rule.conditions.contains(&RoutingCondition::Vpn))
        .map(|rule| {
            let (domain, ip) = match rule.match_kind {
                RoutingMatch::Set if rule.text.starts_with("geoip:") => {
                    (Vec::new(), vec![rule.text.clone()])
                }
                RoutingMatch::Set => (vec![rule.text.clone()], Vec::new()),
                RoutingMatch::Exact => (vec![format!("full:{}", rule.text)], Vec::new()),
                RoutingMatch::Suffix => (vec![format!("domain:{}", rule.text)], Vec::new()),
            };
            VpnRoutingRule {
                id: rule.id.clone(),
                domain,
                ip,
                through: rule.through.clone(),
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientRoutingAction {
    Block,
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientRoutingPolicy {
    pub default_action: ClientRoutingAction,
    pub block: Vec<String>,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
}

fn normalize_client_domain(value: &str) -> Option<String> {
    let value = value.trim();
    let exact = value.starts_with('=');
    let host = value
        .trim_start_matches('=')
        .trim_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then(|| if exact { format!("={host}") } else { host })
}

pub fn normalize_client_routing_domains(values: &[String]) -> Vec<String> {
    let mut normalized = values
        .iter()
        .filter_map(|value| normalize_client_domain(value))
        .collect::<Vec<_>>();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Project VPN domain rules into the desktop client policy shape.
pub fn client_routing_policy_from_rules(rules: &[RoutingRule]) -> ClientRoutingPolicy {
    let direct = rules
        .iter()
        .filter(|rule| rule.match_kind != RoutingMatch::Set)
        .filter(|rule| rule.through.first() == Some(&RoutingTarget::Direct))
        .map(|rule| match rule.match_kind {
            RoutingMatch::Exact => format!("={}", rule.text),
            RoutingMatch::Suffix => rule.text.clone(),
            RoutingMatch::Set => unreachable!(),
        })
        .collect::<Vec<_>>();
    let proxy = rules
        .iter()
        .filter(|rule| rule.match_kind != RoutingMatch::Set)
        .filter(|rule| rule.through.first() != Some(&RoutingTarget::Direct))
        .map(|rule| match rule.match_kind {
            RoutingMatch::Exact => format!("={}", rule.text),
            RoutingMatch::Suffix => rule.text.clone(),
            RoutingMatch::Set => unreachable!(),
        })
        .collect::<Vec<_>>();
    ClientRoutingPolicy {
        default_action: ClientRoutingAction::Direct,
        block: Vec::new(),
        direct: normalize_client_routing_domains(&direct),
        proxy: normalize_client_routing_domains(&proxy),
    }
}

pub fn xray_domains(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .map(|domain| {
            domain
                .strip_prefix('=')
                .map_or_else(|| format!("domain:{domain}"), |host| format!("full:{host}"))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OpenAiPreferredCountry {
    Auto,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OpenAiFallback {
    HealthyTunnel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OpenAiLanPolicy {
    pub preferred_country: OpenAiPreferredCountry,
    pub fallback: OpenAiFallback,
    pub suffixes: Vec<String>,
    pub domains: Vec<String>,
}

impl Default for OpenAiLanPolicy {
    fn default() -> Self {
        Self {
            preferred_country: OpenAiPreferredCountry::Auto,
            fallback: OpenAiFallback::HealthyTunnel,
            suffixes: [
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
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            domains: [
                "cdn.workos.com",
                "forwarder.workos.com",
                "frontend-apps-multi-region.workos.com",
                "images.workoscdn.com",
                "setup.workos.com",
                "workos.imgix.net",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        }
    }
}

pub fn is_open_ai_lan_host(host: &str, policy: &OpenAiLanPolicy) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    policy.domains.iter().any(|domain| domain == &host)
        || policy
            .suffixes
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// Add the OpenAI LAN policy and remove an existing internal-DNS row's scope.
pub fn apply_open_ai_lan_policy(
    input: &[RoutingRule],
    policy: &OpenAiLanPolicy,
) -> Vec<RoutingRule> {
    let retained = input.iter().filter_map(|rule| {
        if rule.id.starts_with("openai-us:") {
            return None;
        }
        if rule.match_kind == RoutingMatch::Set
            || !rule.conditions.contains(&RoutingCondition::InternalDns)
            || !is_open_ai_lan_host(&rule.text, policy)
        {
            return Some(rule.clone());
        }
        let conditions = rule
            .conditions
            .iter()
            .copied()
            .filter(|condition| *condition != RoutingCondition::InternalDns)
            .collect::<Vec<_>>();
        if conditions.is_empty() {
            Some(RoutingRule {
                through: vec![RoutingTarget::Vusa],
                ..rule.clone()
            })
        } else {
            Some(RoutingRule {
                conditions,
                ..rule.clone()
            })
        }
    });

    let defaults = policy
        .suffixes
        .iter()
        .map(|text| RoutingRule {
            id: format!("openai-us:suffix:{text}"),
            text: text.clone(),
            match_kind: RoutingMatch::Suffix,
            through: vec![RoutingTarget::Vusa],
            conditions: vec![RoutingCondition::InternalDns],
        })
        .chain(policy.domains.iter().map(|text| RoutingRule {
            id: format!("openai-us:exact:{text}"),
            text: text.clone(),
            match_kind: RoutingMatch::Exact,
            through: vec![RoutingTarget::Vusa],
            conditions: vec![RoutingCondition::InternalDns],
        }));

    defaults.chain(retained).collect()
}

fn rule_matches(rule: &RoutingRule, host: &str) -> bool {
    match rule.match_kind {
        RoutingMatch::Exact => rule.text == host,
        RoutingMatch::Suffix => host == rule.text || host.ends_with(&format!(".{}", rule.text)),
        RoutingMatch::Set => false,
    }
}

fn rule_priority(rule: &RoutingRule) -> (u8, usize) {
    let exact = u8::from(rule.match_kind == RoutingMatch::Exact);
    (exact, rule.text.len())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RouteDecision {
    pub host: String,
    pub scope: RoutingCondition,
    pub through: Vec<RoutingTarget>,
    pub matched_rule_id: Option<String>,
    pub matched_text: Option<String>,
}

/// Resolve one consumer scope with exact-over-suffix and longest-suffix priority.
pub fn route_decision(
    rules: &[RoutingRule],
    host: &str,
    scope: RoutingCondition,
) -> Result<RouteDecision, RoutingPolicyError> {
    let host = normalize_domain(host)?;
    let selected = rules
        .iter()
        .filter(|rule| rule.conditions.contains(&scope) && rule_matches(rule, &host))
        .fold(None, |best, candidate| match best {
            None => Some(candidate),
            Some(current) if rule_priority(candidate) > rule_priority(current) => Some(candidate),
            Some(current) => Some(current),
        });
    Ok(RouteDecision {
        host,
        scope,
        through: selected
            .map(|rule| rule.through.clone())
            .unwrap_or_else(|| vec![RoutingTarget::Direct]),
        matched_rule_id: selected.map(|rule| rule.id.clone()),
        matched_text: selected.map(|rule| rule.text.clone()),
    })
}

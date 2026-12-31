//! Pure site-rule policy for the macOS BezVPN configuration.
//!
//! The legacy owner combined site persistence, Xray JSON inspection and route
//! refreshes in Python. This module keeps the policy part only. Callers pass
//! decoded values in and receive a decision or an Xray overlay out. It does
//! not read files, execute commands, resolve DNS, or change a running route.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_HOST_LENGTH: usize = 253;
pub(super) const MAX_SITE_RULES: usize = 1_000;
pub(super) const MAX_GROUPS: usize = 26;
const MAX_GROUP_DOMAINS: usize = 128;
const MAX_GROUP_NAME_LENGTH: usize = 80;

mod host;
pub use host::*;
/// A user-selected route for one exact site.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteRoute {
    Proxy,
    Direct,
}

impl SiteRoute {
    pub fn parse(value: &str) -> Result<Self, SitePolicyError> {
        match value {
            "proxy" => Ok(Self::Proxy),
            "direct" => Ok(Self::Direct),
            _ => Err(SitePolicyError::InvalidAction {
                value: value.to_owned(),
            }),
        }
    }
}

/// A route shown by the profile-level inspection result.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteMode {
    Proxy,
    Direct,
    Block,
    Conditional,
}

/// A country string accepted by a site group. `auto` is always available.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SiteCountry(String);

impl SiteCountry {
    pub fn parse(value: &str) -> Result<Self, SitePolicyError> {
        let value = value.trim().to_ascii_lowercase();
        if value.is_empty()
            || !value.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
        {
            return Err(SitePolicyError::InvalidCountry { value });
        }
        Ok(Self(value))
    }

    pub fn auto() -> Self {
        Self("auto".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for SiteCountry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SiteCountry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// The strategy stored with a group. Route materialization leaves this value
/// intact. Probe planning consumes it at a later boundary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteGroupStrategy {
    MaxSpeed,
    LeastPing,
    Balanced,
}

/// Below it noise would move a connection, above it nothing would.
const SWITCH_GAIN_PERCENT: std::ops::RangeInclusive<u16> = 5..=1000;
/// Group-level selection is independent of performance ranking and country preference.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteSelectionMode {
    Adaptive,
    Sticky,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiteSelectionAffinity {
    EgressIp,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteGroupSelection {
    pub mode: SiteSelectionMode,
    pub affinity: SiteSelectionAffinity,
    #[serde(default)]
    pub allow_system: bool,
    /// How much better another server must be before the group moves to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_gain_percent: Option<u16>,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteUnknownEgressAction {
    Block,
}
/// This guard describes admission, never performance or preferred-country ranking.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteEgressGuard {
    /// When not empty, every other country is denied.
    #[serde(
        default,
        deserialize_with = "deserialize_egress_countries",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_countries: Vec<String>,
    #[serde(deserialize_with = "deserialize_egress_countries")]
    pub deny_countries: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_egress_ips",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub deny_ips: Vec<String>,
    pub unknown: SiteUnknownEgressAction,
}
fn deserialize_egress_ips<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let ips = Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|ip| ip.trim().to_owned())
        .collect::<Vec<_>>();
    if !super::egress::valid_ip_filters(&ips) {
        return Err(serde::de::Error::custom(
            "invalid or duplicate egress IP/CIDR",
        ));
    }
    Ok(ips)
}

fn valid_egress_guard(guard: &SiteEgressGuard) -> bool {
    valid_egress_countries(&guard.allow_countries)
        && valid_egress_countries(&guard.deny_countries)
        && super::egress::valid_ip_filters(&guard.deny_ips)
}
fn deserialize_egress_countries<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let countries = Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|country| country.trim().to_ascii_uppercase())
        .collect::<Vec<_>>();
    if !valid_egress_countries(&countries) {
        return Err(serde::de::Error::custom(
            "invalid or duplicate egress country code",
        ));
    }
    Ok(countries)
}
fn valid_egress_countries(countries: &[String]) -> bool {
    countries.len() <= 249
        && countries
            .iter()
            .all(|country| country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()))
        && countries.iter().collect::<BTreeSet<_>>().len() == countries.len()
}

/// One persisted user group after host normalization.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteGroup {
    pub id: String,
    /// A disabled group retains its preferences and falls through to the main proxy.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Stable routing identity for groups imported from an older configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_tag: Option<String>,
    pub name: String,
    pub domains: Vec<SiteHost>,
    pub country: SiteCountry,
    /// When present, replaces the legacy preference; an empty set means any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_countries: Option<BTreeSet<super::exit_country::ExitCountry>>,
    pub strategy: SiteGroupStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SiteGroupSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_guard: Option<SiteEgressGuard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default)]
    pub max_latency_ms: Option<f64>,
    #[serde(default)]
    pub min_speed_mbps: Option<f64>,
}

/// Site and group state supplied by persistence or the API adapter.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct SitePolicy {
    pub sites: BTreeMap<SiteHost, SiteRoute>,
    pub groups: Vec<SiteGroup>,
}

/// Errors raised while normalizing site policy input.
#[derive(Clone, Debug, PartialEq)]
pub enum SitePolicyError {
    InvalidHost { value: String, reason: &'static str },
    InvalidAction { value: String },
    InvalidCountry { value: String },
    InvalidGroupId { value: String },
    InvalidGroupName,
    InvalidGroupDomainCount,
    DuplicateGroupDomain,
    UnknownGroupCountry { value: String },
    InvalidGroupStrategy,
    InvalidGroupCheck,
    InvalidEgressGuard,
    InvalidThreshold,
    TooManySites,
    TooManyGroups,
    MissingRoutesForGroup { group: String },
}

impl fmt::Display for SitePolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost { value, reason } => {
                write!(formatter, "invalid site host {value:?}: {reason}")
            }
            Self::InvalidAction { value } => write!(formatter, "invalid site action: {value}"),
            Self::InvalidCountry { value } => write!(formatter, "invalid site country: {value}"),
            Self::InvalidGroupId { value } => write!(formatter, "invalid site group id: {value}"),
            Self::InvalidGroupName => {
                formatter.write_str("site group name must be 1 to 80 characters")
            }
            Self::InvalidGroupDomainCount => {
                formatter.write_str("site group must contain 1 to 128 domains")
            }
            Self::DuplicateGroupDomain => {
                formatter.write_str("a domain is present in more than one site group")
            }
            Self::UnknownGroupCountry { value } => {
                write!(formatter, "site country is unavailable: {value}")
            }
            Self::InvalidGroupStrategy => formatter.write_str("site group strategy is invalid"),
            Self::InvalidGroupCheck => formatter.write_str("site group check is invalid"),
            Self::InvalidEgressGuard => formatter.write_str("site group egress guard is invalid"),
            Self::InvalidThreshold => {
                formatter.write_str("site group threshold must be finite and positive")
            }
            Self::TooManySites => formatter.write_str("the maximum number of site rules is 1000"),
            Self::TooManyGroups => formatter.write_str("the maximum number of site groups is 24"),
            Self::MissingRoutesForGroup { group } => {
                write!(formatter, "profile has no routes for site group {group}")
            }
        }
    }
}

impl std::error::Error for SitePolicyError {}

/// Normalize the old `site_host` input without consulting the network.
pub fn site_host(value: &str) -> Result<SiteHost, SitePolicyError> {
    SiteHost::parse(value)
}

/// Return true when a host belongs to an exact or subdomain scope.
pub fn domain_in_scope(host: &SiteHost, domain: &SiteHost) -> bool {
    host == domain || host.as_str().ends_with(&format!(".{}", domain.as_str()))
}

fn enabled_by_default() -> bool {
    true
}

/// Stable, shell-independent identities also admit named presets and imported groups.
pub fn valid_group_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub fn site_group_tag(group: &SiteGroup) -> String {
    group
        .routing_tag
        .clone()
        .unwrap_or_else(|| format!("bez-user-{}", group.id))
}

fn valid_group_tag(tag: &str) -> bool {
    tag.starts_with("bez-")
        && valid_group_id(tag)
        && !matches!(tag, "bez-de" | "bez-all" | "bez-api" | "bez-block")
        && ![
            "bez-canary-",
            "bez-dns-",
            "bez-control-",
            "bez-site-",
            "bez-custom-",
            "bez-heal-",
            "bez-group-",
        ]
        .iter()
        .any(|prefix| tag.starts_with(prefix))
}

/// A service probe preset shared by all groups.
pub fn valid_group_check(check: &str) -> bool {
    matches!(
        check,
        "neutral" | "chatgpt" | "claude" | "youtube" | "telegram"
    )
}

fn valid_threshold(value: Option<f64>, maximum: f64) -> bool {
    value.is_none_or(|value| value.is_finite() && value > 0.0 && value <= maximum)
}

/// Validate site count and group count while preserving list order.
pub fn validate_site_policy(policy: &SitePolicy) -> Result<(), SitePolicyError> {
    if policy.sites.len() > MAX_SITE_RULES {
        return Err(SitePolicyError::TooManySites);
    }
    if policy.groups.len() > MAX_GROUPS {
        return Err(SitePolicyError::TooManyGroups);
    }
    let mut group_ids = BTreeSet::new();
    let mut group_tags = BTreeSet::new();
    let mut domains = BTreeSet::new();
    for group in &policy.groups {
        if !valid_group_id(&group.id)
            || !group_ids.insert(group.id.as_str())
            || group
                .routing_tag
                .as_deref()
                .is_some_and(|tag| !valid_group_tag(tag))
            || !group_tags.insert(site_group_tag(group))
        {
            return Err(SitePolicyError::InvalidGroupId {
                value: group.id.clone(),
            });
        }
        if group
            .preferred_countries
            .as_ref()
            .is_some_and(|countries| countries.contains(&super::exit_country::ExitCountry::Auto))
        {
            return Err(SitePolicyError::InvalidCountry {
                value: "auto".into(),
            });
        }
        if group.name.trim().is_empty() || group.name.chars().count() > MAX_GROUP_NAME_LENGTH {
            return Err(SitePolicyError::InvalidGroupName);
        }
        if group.domains.is_empty() || group.domains.len() > MAX_GROUP_DOMAINS {
            return Err(SitePolicyError::InvalidGroupDomainCount);
        }
        if group
            .check
            .as_deref()
            .is_some_and(|check| !valid_group_check(check))
        {
            return Err(SitePolicyError::InvalidGroupCheck);
        }
        if group
            .egress_guard
            .as_ref()
            .is_some_and(|guard| !valid_egress_guard(guard))
        {
            return Err(SitePolicyError::InvalidEgressGuard);
        }
        if !valid_threshold(group.max_latency_ms, 60_000.0)
            || !valid_threshold(group.min_speed_mbps, 100_000.0)
            || group
                .selection
                .and_then(|selection| selection.switch_gain_percent)
                .is_some_and(|gain| !SWITCH_GAIN_PERCENT.contains(&gain))
        {
            return Err(SitePolicyError::InvalidThreshold);
        }
        for domain in &group.domains {
            if !domains.insert(domain) {
                return Err(SitePolicyError::DuplicateGroupDomain);
            }
        }
    }
    Ok(())
}

/// The origin of the selected site rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteDecisionSource {
    Site,
    Group,
    Profile,
}

/// Result of asking how a host is expected to open.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteDecision {
    /// Index in the supplied profile, only for a determinate match.
    #[serde(skip)]
    pub matched_index: Option<usize>,
    pub host: SiteHost,
    pub mode: SiteMode,
    pub source: SiteDecisionSource,
    pub override_route: Option<SiteRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate: Option<String>,
}

/// Domain selector in a profile rule. `Other` preserves an IP/geosite-like
/// selector that cannot be resolved from a domain-only inspection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileDomainSelector {
    Full(SiteHost),
    Domain(SiteHost),
    Other(String),
}

/// One decoded profile rule relevant to the site inspection decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileRuleInput {
    pub rule_tag: String,
    pub has_inbound_selector: bool,
    pub has_ip_selector: bool,
    pub domains: Vec<ProfileDomainSelector>,
    pub target: Option<String>,
    pub mode: SiteMode,
    pub group: Option<String>,
    pub has_unsupported_conditions: bool,
    pub supports_tcp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainStrategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileRoutingInput {
    pub domain_strategy: DomainStrategy,
    pub rules: Vec<ProfileRuleInput>,
}

fn profile_domain_matches(selector: &ProfileDomainSelector, host: &SiteHost) -> bool {
    match selector {
        ProfileDomainSelector::Full(domain) => host == domain,
        ProfileDomainSelector::Domain(domain) => domain_in_scope(host, domain),
        ProfileDomainSelector::Other(_) => false,
    }
}

/// Resolve personal rules, groups, and finally the profile fallback in the
/// same order as the legacy `site_result` implementation.
pub fn site_decision(
    host: &SiteHost,
    policy: &SitePolicy,
    profile: &ProfileRoutingInput,
) -> SiteDecision {
    if let Some(route) = policy.sites.get(host).copied() {
        return SiteDecision {
            matched_index: None,
            host: host.clone(),
            mode: match route {
                SiteRoute::Proxy => SiteMode::Proxy,
                SiteRoute::Direct => SiteMode::Direct,
            },
            source: SiteDecisionSource::Site,
            override_route: Some(route),
            group: None,
            target: None,
            candidate: None,
        };
    }

    let mut selected_group: Option<(&SiteGroup, usize)> = None;
    for group in &policy.groups {
        for domain in &group.domains {
            if !domain_in_scope(host, domain) {
                continue;
            }
            let specificity = domain.as_str().matches('.').count();
            if selected_group
                .map(|(_, current)| specificity > current)
                .unwrap_or(true)
            {
                selected_group = Some((group, specificity));
            }
        }
    }
    if let Some((group, _)) = selected_group {
        return SiteDecision {
            matched_index: None,
            host: host.clone(),
            mode: SiteMode::Proxy,
            source: SiteDecisionSource::Group,
            override_route: None,
            group: Some(group.name.clone()),
            target: if group.enabled {
                Some(site_group_tag(group))
            } else {
                profile
                    .rules
                    .iter()
                    .filter_map(|rule| rule.target.as_ref())
                    .find(|tag| matches!(tag.as_str(), "bez-de" | "bez-all"))
                    .cloned()
            },
            candidate: None,
        };
    }

    let domain_first = matches!(
        profile.domain_strategy,
        DomainStrategy::AsIs | DomainStrategy::IpIfNonMatch
    );
    let mut conditional = false;
    for (index, rule) in profile.rules.iter().enumerate() {
        if rule.has_inbound_selector
            || rule.rule_tag.starts_with("bez-site-")
            || rule.rule_tag.starts_with("bez-user-")
            || rule.rule_tag == "bez-control-direct"
            || rule
                .target
                .as_deref()
                .is_none_or(|target| target == "bez-api")
        {
            continue;
        }
        if domain_first && rule.has_ip_selector {
            continue;
        }

        if !rule.domains.is_empty() {
            let matched = rule
                .domains
                .iter()
                .any(|selector| profile_domain_matches(selector, host));
            if !matched {
                if rule
                    .domains
                    .iter()
                    .any(|selector| matches!(selector, ProfileDomainSelector::Other(_)))
                {
                    conditional = true;
                }
                continue;
            }
        }
        if rule.has_unsupported_conditions || !rule.supports_tcp {
            conditional = true;
            continue;
        }
        if conditional {
            return SiteDecision {
                matched_index: None,
                host: host.clone(),
                mode: SiteMode::Conditional,
                source: SiteDecisionSource::Profile,
                override_route: None,
                group: None,
                target: rule.target.clone(),
                candidate: if rule.domains.is_empty() {
                    None
                } else {
                    rule.target.clone()
                },
            };
        }
        return SiteDecision {
            matched_index: Some(index),
            host: host.clone(),
            mode: rule.mode,
            source: SiteDecisionSource::Profile,
            override_route: None,
            group: rule.group.clone(),
            target: rule.target.clone(),
            candidate: None,
        };
    }

    SiteDecision {
        matched_index: None,
        host: host.clone(),
        mode: SiteMode::Conditional,
        source: SiteDecisionSource::Profile,
        override_route: None,
        group: None,
        target: None,
        candidate: None,
    }
}

/// A decoded Xray outbound needed by site overlay selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteOutboundInput {
    pub tag: String,
    pub protocol: SiteOutboundProtocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteOutboundProtocol {
    Vless,
    Hysteria,
    Hysteria2,
    /// A server of another protocol, for example from a foreign subscription.
    OtherServer,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteBalancerInput {
    pub tag: String,
    pub selector: Vec<String>,
    pub fallback_tag: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteRoutingConfig {
    pub outbounds: Vec<SiteOutboundInput>,
    pub balancers: Vec<SiteBalancerInput>,
    pub countries: BTreeMap<String, SiteCountry>,
}

/// The Xray fields changed by site policy materialization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteOverlayRule {
    #[serde(rename = "type")]
    pub rule_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_tag: Option<String>,
    pub domain: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balancer_tag: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SiteMaterializedPolicy {
    pub balancers: Vec<SiteBalancerInput>,
    pub overlay: Vec<SiteOverlayRule>,
}

fn is_allowed_protocol(protocol: SiteOutboundProtocol) -> bool {
    matches!(
        protocol,
        SiteOutboundProtocol::Vless
            | SiteOutboundProtocol::Hysteria
            | SiteOutboundProtocol::Hysteria2
            | SiteOutboundProtocol::OtherServer
    )
}

/// Return route tags selected by at least one non-user balancer, preserving
/// outbound order as the old `site_allowed_routes` did.
pub fn site_allowed_routes(config: &SiteRoutingConfig) -> Vec<String> {
    let balancers = config
        .balancers
        .iter()
        .filter(|balancer| !balancer.tag.starts_with("bez-user-"))
        .collect::<Vec<_>>();
    config
        .outbounds
        .iter()
        .filter(|outbound| is_allowed_protocol(outbound.protocol) && !outbound.tag.is_empty())
        .filter(|outbound| {
            balancers.iter().any(|balancer| {
                balancer.fallback_tag.as_deref() == Some(outbound.tag.as_str())
                    || balancer
                        .selector
                        .iter()
                        .any(|prefix| outbound.tag.starts_with(prefix))
            })
        })
        .map(|outbound| outbound.tag.clone())
        .collect()
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Materialize site overrides and user-group balancers without mutating the
/// source routing configuration.
pub fn site_materialize(
    config: &SiteRoutingConfig,
    policy: &SitePolicy,
    main_balancer: &str,
    subscription: Option<&SiteRoutingConfig>,
) -> Result<SiteMaterializedPolicy, SitePolicyError> {
    let original = config
        .balancers
        .iter()
        .filter(|balancer| {
            !balancer.tag.starts_with("bez-user-")
                && !policy
                    .groups
                    .iter()
                    .any(|group| site_group_tag(group) == balancer.tag)
        })
        .cloned()
        .collect::<Vec<_>>();
    let source = if policy.groups.is_empty() {
        config
    } else {
        subscription.unwrap_or(config)
    };
    let allowed = site_allowed_routes(source);
    let mut overlay = Vec::new();

    let direct_domains = policy
        .sites
        .iter()
        .filter(|(_, route)| *route == &SiteRoute::Direct)
        .map(|(host, _)| format!("full:{}", host.as_str()))
        .collect::<Vec<_>>();
    if !direct_domains.is_empty() {
        overlay.push(SiteOverlayRule {
            rule_type: "field",
            rule_tag: Some("bez-site-direct".to_owned()),
            domain: direct_domains,
            outbound_tag: Some("direct".to_owned()),
            balancer_tag: None,
        });
    }
    let proxy_domains = policy
        .sites
        .iter()
        .filter(|(_, route)| *route == &SiteRoute::Proxy)
        .map(|(host, _)| format!("full:{}", host.as_str()))
        .collect::<Vec<_>>();
    if !proxy_domains.is_empty() {
        overlay.push(SiteOverlayRule {
            rule_type: "field",
            rule_tag: Some("bez-site-proxy".to_owned()),
            domain: proxy_domains,
            outbound_tag: None,
            balancer_tag: Some(main_balancer.to_owned()),
        });
    }

    let mut balancers = original.clone();
    let mut group_domains = Vec::new();
    for group in &policy.groups {
        let group_tag = site_group_tag(group);
        if !group.enabled {
            group_domains.extend(
                group
                    .domains
                    .iter()
                    .map(|domain| (domain.clone(), main_balancer.to_owned())),
            );
            continue;
        }
        if allowed.is_empty() {
            return Err(SitePolicyError::MissingRoutesForGroup {
                group: group.name.clone(),
            });
        }
        let preferred = allowed
            .iter()
            .filter(|tag| {
                source.countries.get(*tag).is_some_and(|candidate| {
                    group.preferred_countries.as_ref().map_or_else(
                        || candidate == &group.country,
                        |countries| {
                            super::exit_country::ExitCountry::parse(candidate.as_str())
                                .is_ok_and(|code| countries.contains(&code))
                        },
                    )
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        let fallback = original
            .iter()
            .find(|balancer| balancer.tag == main_balancer)
            .and_then(|balancer| balancer.fallback_tag.as_ref())
            .filter(|tag| allowed.contains(tag))
            .cloned()
            .unwrap_or_else(|| allowed[0].clone());
        let mut selector = preferred.clone();
        for tag in &allowed {
            push_unique(&mut selector, tag.clone());
        }
        let fallback_tag = preferred.first().cloned().unwrap_or(fallback);
        balancers.push(SiteBalancerInput {
            tag: group_tag.clone(),
            selector,
            fallback_tag: Some(fallback_tag),
        });
        group_domains.extend(
            group
                .domains
                .iter()
                .map(|domain| (domain.clone(), group_tag.clone())),
        );
    }

    group_domains.sort_by(|(left, _), (right, _)| {
        right
            .as_str()
            .split('.')
            .count()
            .cmp(&left.as_str().split('.').count())
            .then_with(|| left.cmp(right))
    });
    overlay.extend(
        group_domains
            .into_iter()
            .map(|(domain, group_tag)| SiteOverlayRule {
                rule_type: "field",
                rule_tag: Some(format!("bez-group-overlay-{}", domain.as_str())),
                domain: vec![format!("domain:{}", domain.as_str())],
                outbound_tag: None,
                balancer_tag: Some(group_tag),
            }),
    );

    Ok(SiteMaterializedPolicy { balancers, overlay })
}

/// Return the selected group for an Xray user balancer tag.
pub fn site_group_preferences<'a>(policy: &'a SitePolicy, tag: &str) -> Option<&'a SiteGroup> {
    policy
        .groups
        .iter()
        .find(|group| group.enabled && site_group_tag(group) == tag)
}

#[cfg(test)]
mod configurable_group_tests;

#[cfg(test)]
mod sticky_group_schema_tests;

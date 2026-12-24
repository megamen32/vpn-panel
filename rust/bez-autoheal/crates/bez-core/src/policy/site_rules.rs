//! Pure site-rule policy for the macOS Bez configuration.
//!
//! The legacy owner combined site persistence, Xray JSON inspection and route
//! refreshes in Python. This module keeps the policy part only. Callers pass
//! decoded values in and receive a decision or an Xray overlay out. It does
//! not read files, execute commands, resolve DNS, or change a running route.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_HOST_LENGTH: usize = 253;
const MAX_SITE_RULES: usize = 1_000;
const MAX_GROUPS: usize = 26;
const MAX_GROUP_DOMAINS: usize = 128;
const MAX_GROUP_NAME_LENGTH: usize = 80;

/// A normalized public DNS name used by a site rule.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SiteHost(String);

impl SiteHost {
    pub fn parse(value: &str) -> Result<Self, SitePolicyError> {
        let value = value.trim();
        if value.is_empty() || value.len() > 4096 {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "host is empty or too long",
            });
        }
        if value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
            || value.contains('\\')
        {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "host contains whitespace or a backslash",
            });
        }

        let (authority, has_explicit_scheme) = if let Some((scheme, rest)) = value.split_once("://")
        {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "only http and https URLs are supported",
                });
            }
            (rest, true)
        } else {
            (value, false)
        };

        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "a public hostname without credentials is required",
            });
        }

        let host = if authority.starts_with('[') {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "IP addresses are not site domains",
            });
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if !has_explicit_scheme {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "a port requires an explicit http or https scheme",
                });
            }
            if host.is_empty()
                || port.is_empty()
                || !port.chars().all(|character| character.is_ascii_digit())
            {
                return Err(SitePolicyError::InvalidHost {
                    value: value.to_owned(),
                    reason: "the URL port is invalid",
                });
            }
            host
        } else {
            authority
        };

        let host = normalize_idna_host(host, value)?;
        if host.parse::<std::net::IpAddr>().is_ok()
            || host.len() > MAX_HOST_LENGTH
            || !host.contains('.')
            || host.ends_with(".local")
            || host.ends_with(".lan")
            || host.ends_with(".localhost")
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '-')
            })
        {
            return Err(SitePolicyError::InvalidHost {
                value: value.to_owned(),
                reason: "a public ASCII domain name is required",
            });
        }

        Ok(Self(host))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn normalize_idna_host(host: &str, original: &str) -> Result<String, SitePolicyError> {
    let labels = host
        .trim_end_matches('.')
        .to_lowercase()
        .split('.')
        .map(punycode_label)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| SitePolicyError::InvalidHost {
            value: original.to_owned(),
            reason: "the domain name could not be IDNA-normalized",
        })?;
    Ok(labels.join("."))
}

fn punycode_label(label: &str) -> Option<String> {
    const BASE: u64 = 36;
    const T_MIN: u64 = 1;
    const T_MAX: u64 = 26;
    const INITIAL_BIAS: u64 = 72;
    const INITIAL_N: u64 = 128;

    if label.is_ascii() {
        return Some(label.to_owned());
    }
    let codepoints = label
        .chars()
        .map(|character| character as u32)
        .collect::<Vec<_>>();
    let mut output = codepoints
        .iter()
        .copied()
        .filter(|codepoint| *codepoint < 0x80)
        .filter_map(char::from_u32)
        .collect::<String>();
    let basic_count = output.chars().count();
    let mut handled = basic_count as u64;
    if basic_count > 0 {
        output.push('-');
    }

    let mut n = INITIAL_N;
    let mut delta = 0u64;
    let mut bias = INITIAL_BIAS;
    while handled < codepoints.len() as u64 {
        let next = codepoints
            .iter()
            .copied()
            .map(u64::from)
            .filter(|codepoint| *codepoint >= n)
            .min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for codepoint in codepoints.iter().copied().map(u64::from) {
            if codepoint < n {
                delta = delta.checked_add(1)?;
            }
            if codepoint != n {
                continue;
            }
            let mut quotient = delta;
            let mut k = BASE;
            loop {
                let threshold = if k <= bias + T_MIN {
                    T_MIN
                } else if k >= bias + T_MAX {
                    T_MAX
                } else {
                    k - bias
                };
                if quotient < threshold {
                    output.push(punycode_digit(quotient)?);
                    break;
                }
                let digit = threshold + (quotient - threshold) % (BASE - threshold);
                output.push(punycode_digit(digit)?);
                quotient = (quotient - threshold) / (BASE - threshold);
                k = k.checked_add(BASE)?;
            }
            bias = punycode_adapt(delta, handled + 1, handled == basic_count as u64);
            delta = 0;
            handled += 1;
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    if output.ends_with('-') {
        output.pop();
    }
    Some(if basic_count == codepoints.len() {
        output
    } else {
        format!("xn--{output}")
    })
}

fn punycode_digit(value: u64) -> Option<char> {
    match value {
        0..=25 => char::from_u32(u32::from(b'a') + value as u32),
        26..=35 => char::from_u32(u32::from(b'0') + value as u32 - 26),
        _ => None,
    }
}

fn punycode_adapt(mut delta: u64, points: u64, first: bool) -> u64 {
    const BASE: u64 = 36;
    const T_MIN: u64 = 1;
    const T_MAX: u64 = 26;
    const SKEW: u64 = 38;
    const DAMP: u64 = 700;
    delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

impl Serialize for SiteHost {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SiteHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// A user-selected route for one exact site.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteRoute {
    Proxy,
    Direct,
}

/// Action accepted by the old `/api/site-rule` handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteAction {
    Check,
    Proxy,
    Direct,
    Default,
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
    valid_egress_countries(&guard.deny_countries)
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

/// Typed input for creating or replacing a group.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteGroupInput {
    pub id: Option<String>,
    pub enabled: bool,
    pub routing_tag: Option<String>,
    pub name: String,
    pub domains: Vec<String>,
    pub country: String,
    pub strategy: SiteGroupStrategy,
    pub selection: Option<SiteGroupSelection>,
    pub egress_guard: Option<SiteEgressGuard>,
    pub check: Option<String>,
    pub max_latency_ms: Option<f64>,
    pub min_speed_mbps: Option<f64>,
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

/// Validate and normalize one group using the routes currently available to
/// the profile. This is the pure part of the legacy `site_group_input`.
pub fn normalize_site_group(
    input: &SiteGroupInput,
    existing_id: Option<&str>,
    available_countries: &BTreeSet<SiteCountry>,
) -> Result<SiteGroup, SitePolicyError> {
    let id = existing_id.or(input.id.as_deref()).unwrap_or_default();
    if !valid_group_id(id) {
        return Err(SitePolicyError::InvalidGroupId {
            value: id.to_owned(),
        });
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > MAX_GROUP_NAME_LENGTH {
        return Err(SitePolicyError::InvalidGroupName);
    }
    if input.domains.is_empty() || input.domains.len() > MAX_GROUP_DOMAINS {
        return Err(SitePolicyError::InvalidGroupDomainCount);
    }
    let mut domains = input
        .domains
        .iter()
        .map(|domain| SiteHost::parse(domain))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = BTreeSet::new();
    domains.retain(|domain| seen.insert(domain.clone()));
    if domains.len() != input.domains.len() {
        return Err(SitePolicyError::DuplicateGroupDomain);
    }

    let country = SiteCountry::parse(&input.country)?;
    if country.as_str() != "auto" && !available_countries.contains(&country) {
        return Err(SitePolicyError::UnknownGroupCountry {
            value: country.as_str().to_owned(),
        });
    }
    if input
        .check
        .as_deref()
        .is_some_and(|check| !valid_group_check(check))
    {
        return Err(SitePolicyError::InvalidGroupCheck);
    }
    if input
        .egress_guard
        .as_ref()
        .is_some_and(|guard| !valid_egress_guard(guard))
    {
        return Err(SitePolicyError::InvalidEgressGuard);
    }
    if !valid_threshold(input.max_latency_ms, 60_000.0)
        || !valid_threshold(input.min_speed_mbps, 100_000.0)
    {
        return Err(SitePolicyError::InvalidThreshold);
    }

    if input
        .routing_tag
        .as_deref()
        .is_some_and(|tag| !valid_group_tag(tag))
    {
        return Err(SitePolicyError::InvalidGroupId {
            value: id.to_owned(),
        });
    }

    Ok(SiteGroup {
        id: id.to_owned(),
        enabled: input.enabled,
        routing_tag: input.routing_tag.clone(),
        name: name.to_owned(),
        domains,
        country,
        strategy: input.strategy,
        selection: input.selection,
        egress_guard: input.egress_guard.clone(),
        check: input.check.clone(),
        max_latency_ms: input.max_latency_ms,
        min_speed_mbps: input.min_speed_mbps,
    })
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

/// Apply one site action to a copied policy. Persistence and route refresh are
/// deliberately outside this function.
pub fn apply_site_rule(
    current: &SitePolicy,
    recommended: &SitePolicy,
    host: SiteHost,
    action: SiteAction,
) -> Result<SitePolicy, SitePolicyError> {
    let mut next = current.clone();
    match action {
        SiteAction::Check => return Ok(next),
        SiteAction::Proxy => {
            if !next.sites.contains_key(&host) && next.sites.len() >= MAX_SITE_RULES {
                return Err(SitePolicyError::TooManySites);
            }
            next.sites.insert(host, SiteRoute::Proxy);
        }
        SiteAction::Direct => {
            if !next.sites.contains_key(&host) && next.sites.len() >= MAX_SITE_RULES {
                return Err(SitePolicyError::TooManySites);
            }
            next.sites.insert(host, SiteRoute::Direct);
        }
        SiteAction::Default => {
            if let Some(route) = recommended.sites.get(&host).copied() {
                next.sites.insert(host, route);
            } else {
                next.sites.remove(&host);
            }
        }
    }
    Ok(next)
}

/// Insert or replace a validated group while preserving the original order.
pub fn upsert_site_group(
    current: &SitePolicy,
    group: SiteGroup,
) -> Result<SitePolicy, SitePolicyError> {
    let mut next = current.clone();
    let existing = next.groups.iter().position(|item| item.id == group.id);
    if existing.is_none() && next.groups.len() >= MAX_GROUPS {
        return Err(SitePolicyError::TooManyGroups);
    }
    if next
        .groups
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != existing)
        .any(|(_, item)| {
            item.domains
                .iter()
                .any(|domain| group.domains.contains(domain))
        })
    {
        return Err(SitePolicyError::DuplicateGroupDomain);
    }
    if let Some(index) = existing {
        next.groups[index] = group;
    } else {
        next.groups.push(group);
    }
    Ok(next)
}

/// Remove a group by its persisted id and return the new policy.
pub fn remove_site_group(current: &SitePolicy, id: &str) -> Result<SitePolicy, SitePolicyError> {
    let mut next = current.clone();
    let Some(index) = next.groups.iter().position(|group| group.id == id) else {
        return Err(SitePolicyError::InvalidGroupId {
            value: id.to_owned(),
        });
    };
    next.groups.remove(index);
    Ok(next)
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
    for rule in &profile.rules {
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

/// Countries that can actually be selected by a group in this profile.
pub fn site_available_countries(config: &SiteRoutingConfig) -> BTreeSet<SiteCountry> {
    site_allowed_routes(config)
        .into_iter()
        .filter_map(|tag| config.countries.get(&tag).cloned())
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
            .filter(|tag| source.countries.get(*tag) == Some(&group.country))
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

/// Build the stable JSON material used by the legacy revision hash. The hash
/// itself belongs to the persistence/protocol owner because this policy crate
/// deliberately does not add a hashing dependency or perform I/O.
pub fn site_revision_material(policy: &SitePolicy) -> Result<String, serde_json::Error> {
    serde_json::to_string(policy)
}

/// Return the selected group for an Xray user balancer tag.
pub fn site_group_preferences<'a>(policy: &'a SitePolicy, tag: &str) -> Option<&'a SiteGroup> {
    policy
        .groups
        .iter()
        .find(|group| group.enabled && site_group_tag(group) == tag)
}

/// Return all groups by the tags consumed by the Xray runtime.
pub fn site_group_metadata(policy: &SitePolicy) -> BTreeMap<String, SiteGroup> {
    policy
        .groups
        .iter()
        .map(|group| (site_group_tag(group), group.clone()))
        .collect()
}

#[cfg(test)]
mod configurable_group_tests {
    use super::*;
    use serde_json::json;
    fn group() -> SiteGroup {
        serde_json::from_value(json!({"id":"project-docs","name":"Docs","domains":["docs.example.org"],"country":"auto","strategy":"leastping","check":"neutral"})).unwrap()
    }
    #[test]
    fn legacy_enabled_default_and_named_group_validation_are_generic() {
        let group = group();
        assert!(group.enabled);
        assert_eq!(site_group_tag(&group), "bez-user-project-docs");
        assert!(validate_site_policy(&SitePolicy {
            sites: BTreeMap::new(),
            groups: vec![group]
        })
        .is_ok());
        for id in ["bez-ai-us", "0123456789AB", "research_work"] {
            assert!(valid_group_id(id));
        }
        for id in ["", "../main", "bad id", "-bad"] {
            assert!(!valid_group_id(id));
        }
    }
    #[test]
    fn group_alias_cannot_claim_main_control_or_another_group() {
        for tag in [
            "bez-de",
            "bez-all",
            "bez-api",
            "bez-block",
            "bez-control-direct",
            "bez-group-overlay-host",
            "bez-canary-de",
        ] {
            let mut group = group();
            group.routing_tag = Some(tag.into());
            assert!(
                validate_site_policy(&SitePolicy {
                    sites: BTreeMap::new(),
                    groups: vec![group]
                })
                .is_err(),
                "{tag}"
            );
        }
        let mut one = group();
        one.routing_tag = Some("bez-research".into());
        let mut two = group();
        two.id = "another".into();
        two.domains = vec![site_host("other.example.org").unwrap()];
        two.routing_tag = one.routing_tag.clone();
        assert!(validate_site_policy(&SitePolicy {
            sites: BTreeMap::new(),
            groups: vec![one, two]
        })
        .is_err());
    }
    #[test]
    fn disabled_group_has_main_overlay_without_probe_balancer() {
        let mut group = group();
        group.enabled = false;
        let config = SiteRoutingConfig {
            outbounds: vec![SiteOutboundInput {
                tag: "de-route".into(),
                protocol: SiteOutboundProtocol::Vless,
            }],
            balancers: vec![SiteBalancerInput {
                tag: "bez-de".into(),
                selector: vec!["de-route".into()],
                fallback_tag: Some("de-route".into()),
            }],
            countries: BTreeMap::new(),
        };
        let policy = SitePolicy {
            sites: BTreeMap::new(),
            groups: vec![group.clone()],
        };
        let result = site_materialize(&config, &policy, "bez-de", None).unwrap();
        assert_eq!(result.balancers.len(), 1);
        assert_eq!(result.overlay[0].balancer_tag.as_deref(), Some("bez-de"));
        assert!(site_group_preferences(&policy, &site_group_tag(&group)).is_none());
        assert_eq!(site_group_metadata(&policy)[&site_group_tag(&group)], group);
    }
}

#[cfg(test)]
mod sticky_group_schema_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn sticky_and_country_guard_survive_generic_group_roundtrip() {
        let value = json!({"id":"project","name":"Project","domains":["claude.ai"],"country":"us","strategy":"leastping","selection":{"mode":"sticky","affinity":"egress-ip"},"egressGuard":{"denyCountries":["RU"],"unknown":"block"}});
        let group: SiteGroup = serde_json::from_value(value.clone()).unwrap();
        let actual = serde_json::to_value(group).unwrap();
        let mut selection = value["selection"].clone();
        selection["allowSystem"] = json!(false);
        assert_eq!(actual["selection"], selection);
        assert_eq!(actual["egressGuard"], value["egressGuard"]);
    }
    #[test]
    fn unknown_sticky_modes_and_guard_actions_are_rejected() {
        let base = json!({"id":"project","name":"Project","domains":["claude.ai"],"country":"us","strategy":"leastping"});
        for selection in [
            json!({"mode":"sticky-forever","affinity":"egress-ip"}),
            json!({"mode":"sticky","affinity":"route-tag"}),
            json!({"mode":"sticky","affinity":"egress-ip","bypass":true}),
        ] {
            let mut value = base.clone();
            value["selection"] = selection;
            assert!(serde_json::from_value::<SiteGroup>(value).is_err());
        }
        let mut value = base;
        value["egressGuard"] = json!({"denyCountries":["RU"],"unknown":"allow"});
        assert!(serde_json::from_value::<SiteGroup>(value).is_err());
    }
    #[test]
    fn selection_allow_system_defaults_off_and_preserves_explicit_choices() {
        let legacy: SiteGroupSelection =
            serde_json::from_value(json!({"mode":"sticky","affinity":"egress-ip"})).unwrap();
        assert_eq!(serde_json::to_value(legacy).unwrap()["allowSystem"], false);
        for allowed in [true, false] {
            let input = json!({"mode":"sticky","affinity":"egress-ip","allowSystem":allowed});
            let selection: SiteGroupSelection = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(serde_json::to_value(selection).unwrap(), input);
        }
        assert!(serde_json::from_value::<SiteGroupSelection>(
            json!({"mode":"sticky","affinity":"egress-ip","allowSystem":"true"})
        )
        .is_err());
    }
    #[test]
    fn generic_exit_ip_filters_roundtrip_without_rewriting_rule_order() {
        let input = json!({
            "denyCountries": [" fi ", "DE"],
            "denyIps": [" 8.8.8.8 ", "2001:4860:abcd::1/32", "::ffff:1.1.1.1/128"],
            "unknown": "block"
        });
        let guard: SiteEgressGuard = serde_json::from_value(input).unwrap();
        assert_eq!(
            serde_json::to_value(guard).unwrap(),
            json!({
                "denyCountries": ["FI", "DE"],
                "denyIps": ["8.8.8.8", "2001:4860:abcd::1/32", "::ffff:1.1.1.1/128"],
                "unknown": "block"
            })
        );
    }

    #[test]
    fn verified_exit_guard_accepts_empty_denial_lists_without_disabling_it() {
        let guard: SiteEgressGuard = serde_json::from_value(json!({
            "denyCountries": [], "denyIps": [], "unknown": "block"
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(guard).unwrap(),
            json!({
                "denyCountries": [], "unknown": "block"
            })
        );
    }

    #[test]
    fn invalid_exit_ip_rules_are_rejected_instead_of_silently_removed() {
        for rule in [
            "",
            "example.org",
            "8.8.8.8:443",
            "[2001:4860::1]",
            "8.8.8.8/33",
            "2001:4860::1/129",
            "8.8.8.8/-1",
            "8.8.8.8/+24",
            "8.8.8.8/ 24",
            "8.8.8.8/24/25",
            "8.8.8.8/",
            "8.8.8.8/24.0",
            "8.8.08.8",
            "fe80::1%en0",
            "::ffff:8.8.8.8/80",
        ] {
            let input = json!({"denyCountries": [], "denyIps": [rule], "unknown": "block"});
            assert!(
                serde_json::from_value::<SiteEgressGuard>(input).is_err(),
                "{rule}"
            );
        }
        for ips in [
            json!(["8.8.8.8", " 8.8.8.8 "]),
            json!((0..257)
                .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
                .collect::<Vec<_>>()),
            serde_json::Value::Null,
            json!("8.8.8.8"),
        ] {
            assert!(serde_json::from_value::<SiteEgressGuard>(json!({
                "denyCountries": [], "denyIps": ips, "unknown": "block"
            }))
            .is_err());
        }
    }

    #[test]
    fn in_memory_guard_validation_cannot_bypass_ip_filters() {
        let mut group: SiteGroup = serde_json::from_value(json!({
            "id":"work", "name":"Work", "domains":["example.org"], "country":"auto", "strategy":"maxspeed",
            "egressGuard":{"denyCountries":[], "denyIps":["8.8.8.8"], "unknown":"block"}
        })).unwrap();
        group
            .egress_guard
            .as_mut()
            .unwrap()
            .deny_ips
            .push("8.8.8.8/33".into());
        assert_eq!(
            validate_site_policy(&SitePolicy {
                sites: BTreeMap::new(),
                groups: vec![group.clone()]
            }),
            Err(SitePolicyError::InvalidEgressGuard)
        );
        let input = SiteGroupInput {
            id: Some(group.id),
            enabled: group.enabled,
            routing_tag: group.routing_tag,
            name: group.name,
            domains: vec!["example.org".into()],
            country: "auto".into(),
            strategy: group.strategy,
            selection: group.selection,
            egress_guard: group.egress_guard,
            check: group.check,
            max_latency_ms: group.max_latency_ms,
            min_speed_mbps: group.min_speed_mbps,
        };
        assert_eq!(
            normalize_site_group(&input, None, &BTreeSet::new()),
            Err(SitePolicyError::InvalidEgressGuard)
        );
    }
}

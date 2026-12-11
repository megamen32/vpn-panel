//! Pure exit-country policy for the macOS Bez configuration.
//!
//! The old owner read Xray JSON and local settings from Python. This module
//! receives the already decoded values and returns new values without I/O.
//! In particular, an exit tag is allowed only when an Xray prefix selector
//! cannot also select an unknown or differently assigned outbound.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Countries exposed by the main exit-country selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExitCountry {
    Auto,
    De,
    Fi,
    Us,
}

impl ExitCountry {
    pub const REAL: [Self; 3] = [Self::De, Self::Fi, Self::Us];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Автоматически",
            Self::De => "Германия",
            Self::Fi => "Финляндия",
            Self::Us => "США",
        }
    }

    pub const fn is_real(self) -> bool {
        !matches!(self, Self::Auto)
    }

    pub fn parse(value: &str) -> Result<Self, ExitCountryPolicyError> {
        match value {
            "auto" => Ok(Self::Auto),
            "de" => Ok(Self::De),
            "fi" => Ok(Self::Fi),
            "us" => Ok(Self::Us),
            _ => Err(ExitCountryPolicyError::InvalidCountry {
                value: value.to_owned(),
            }),
        }
    }
}

/// AI-specific country preference. AI supports automatic selection or the US.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiCountry {
    Auto,
    Us,
}

impl AiCountry {
    pub fn parse(value: &str) -> Result<Self, ExitCountryPolicyError> {
        match value {
            "auto" => Ok(Self::Auto),
            "us" => Ok(Self::Us),
            _ => Err(ExitCountryPolicyError::InvalidAiCountry {
                value: value.to_owned(),
            }),
        }
    }
}

/// The outbound protocols that the legacy country policy considered exits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExitOutboundProtocol {
    Hysteria,
    Hysteria2,
    Vless,
    Blackhole,
    Other(String),
}

impl ExitOutboundProtocol {
    fn from_wire(value: String) -> Self {
        match value.as_str() {
            "hysteria" => Self::Hysteria,
            "hysteria2" => Self::Hysteria2,
            "vless" => Self::Vless,
            "blackhole" => Self::Blackhole,
            _ => Self::Other(value),
        }
    }

    fn as_wire(&self) -> &str {
        match self {
            Self::Hysteria => "hysteria",
            Self::Hysteria2 => "hysteria2",
            Self::Vless => "vless",
            Self::Blackhole => "blackhole",
            Self::Other(value) => value,
        }
    }

    const fn is_country_exit(&self) -> bool {
        matches!(self, Self::Hysteria | Self::Hysteria2 | Self::Vless)
    }
}

impl Serialize for ExitOutboundProtocol {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_wire())
    }
}

impl<'de> Deserialize<'de> for ExitOutboundProtocol {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self::from_wire(String::deserialize(deserializer)?))
    }
}

/// The minimum outbound information needed by the country policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExitOutboundInput {
    pub tag: String,
    pub protocol: ExitOutboundProtocol,
}

/// A routing rule reference used to identify the active primary balancer.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExitRoutingRuleInput {
    #[serde(rename = "balancerTag")]
    pub balancer_tag: Option<String>,
    #[serde(rename = "inboundTag")]
    pub inbound_tag: Option<String>,
}

/// A typed Xray balancer input and the fields changed by country selection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExitBalancerInput {
    pub tag: String,
    pub selector: Vec<String>,
    #[serde(rename = "fallbackTag")]
    pub fallback_tag: Option<String>,
}

/// Decoded configuration consumed by the pure policy functions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExitPolicyInput {
    pub outbounds: Vec<ExitOutboundInput>,
    pub balancers: Vec<ExitBalancerInput>,
    pub rules: Vec<ExitRoutingRuleInput>,
}

/// A route known to the public exit catalog.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CountryRoute {
    pub tag: String,
    pub country: ExitCountry,
}

/// AI thresholds from the embedded or downloaded recommended policy.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct AiCountryPreferences {
    pub country: AiCountry,
    #[serde(rename = "maxLatencyMs")]
    pub max_latency_ms: u32,
    #[serde(rename = "minSpeedMbps")]
    pub min_speed_mbps: f64,
}

/// Partial local overrides merged over the recommended AI policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AiCountryOverrides {
    pub country: Option<AiCountry>,
    #[serde(rename = "maxLatencyMs")]
    pub max_latency_ms: Option<u32>,
    #[serde(rename = "minSpeedMbps")]
    pub min_speed_mbps: Option<f64>,
}

/// Already decoded local state. File reads and JSON decoding belong to an
/// adapter or protocol owner, so malformed JSON cannot enter this type.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ExitCountrySettings {
    #[serde(default)]
    pub profiles: BTreeMap<String, ExitCountry>,
    #[serde(default)]
    pub ai: AiCountryOverrides,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ExitCountryPolicyError {
    InvalidCountry { value: String },
    InvalidAiCountry { value: String },
    InvalidAiLatency { value: u32 },
    InvalidAiSpeed,
    MissingBlackhole,
    UnsafeBlackholeSelector { tag: String },
}

impl fmt::Display for ExitCountryPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCountry { value } => {
                write!(formatter, "invalid exit country: {value}")
            }
            Self::InvalidAiCountry { value } => {
                write!(formatter, "invalid AI exit country: {value}")
            }
            Self::InvalidAiLatency { value } => {
                write!(formatter, "AI latency threshold is out of range: {value}")
            }
            Self::InvalidAiSpeed => formatter.write_str("AI speed threshold is out of range"),
            Self::MissingBlackhole => {
                formatter.write_str("no blackhole outbound is available for an unavailable country")
            }
            Self::UnsafeBlackholeSelector { tag } => {
                write!(formatter, "blackhole selector is not isolated: {tag}")
            }
        }
    }
}

impl std::error::Error for ExitCountryPolicyError {}

/// Stable endpoint-to-country catalog copied from the old VPS and HAOS maps.
pub const KNOWN_EXIT_COUNTRIES: &[(&str, ExitCountry)] = &[
    ("de-hysteria2", ExitCountry::De),
    ("us-hysteria2", ExitCountry::Us),
    ("fi-hysteria2", ExitCountry::Fi),
    ("full-de-relay", ExitCountry::De),
    ("full-us-relay", ExitCountry::Us),
    ("fi-helsinki-relay", ExitCountry::Fi),
    ("full-de-relay-mobile", ExitCountry::De),
    ("full-us-relay-mobile", ExitCountry::Us),
];

pub fn known_exit_country(tag: &str) -> Option<ExitCountry> {
    KNOWN_EXIT_COUNTRIES
        .iter()
        .find(|(known_tag, _)| *known_tag == tag)
        .map(|(_, country)| *country)
}

/// Return known country routes in outbound order.
pub fn country_route_map(input: &ExitPolicyInput) -> Vec<CountryRoute> {
    input
        .outbounds
        .iter()
        .filter(|outbound| outbound.protocol.is_country_exit())
        .filter_map(|outbound| {
            known_exit_country(&outbound.tag).map(|country| CountryRoute {
                tag: outbound.tag.clone(),
                country,
            })
        })
        .collect()
}

/// Select exits whose Xray prefix selector is safe for the supplied scope.
pub fn country_exit_tags(
    input: &ExitPolicyInput,
    country: ExitCountry,
    eligible: Option<&[String]>,
) -> Vec<String> {
    if !country.is_real() {
        return Vec::new();
    }

    let all_tags = input
        .outbounds
        .iter()
        .map(|outbound| outbound.tag.as_str())
        .collect::<Vec<_>>();
    let allowed = eligible
        .map(|tags| tags.iter().map(String::as_str).collect::<BTreeSet<_>>())
        .unwrap_or_else(|| all_tags.iter().copied().collect());
    let routes = country_route_map(input)
        .into_iter()
        .filter(|route| route.country == country)
        .map(|route| route.tag)
        .collect::<BTreeSet<_>>();
    let eligible_tags = routes
        .iter()
        .filter(|tag| allowed.contains(tag.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>();

    all_tags
        .iter()
        .copied()
        .filter(|tag| eligible_tags.contains(*tag))
        .filter(|tag| {
            all_tags
                .iter()
                .filter(|other| other.starts_with(tag))
                .all(|other| eligible_tags.contains(*other))
        })
        .map(str::to_owned)
        .collect()
}

fn primary_country_balancer_index(input: &ExitPolicyInput) -> Option<usize> {
    ["bez-all", "bez-de"].iter().find_map(|name| {
        input
            .balancers
            .iter()
            .position(|balancer| balancer.tag == *name)
            .filter(|_| {
                input.rules.iter().any(|rule| {
                    rule.inbound_tag.is_none() && rule.balancer_tag.as_deref() == Some(*name)
                })
            })
    })
}

/// Find the active primary country balancer using the legacy precedence.
pub fn primary_country_balancer(input: &ExitPolicyInput) -> Option<&ExitBalancerInput> {
    primary_country_balancer_index(input).map(|index| &input.balancers[index])
}

/// Build the available country options for the active primary balancer.
pub fn main_country_options(input: &ExitPolicyInput) -> BTreeMap<ExitCountry, Vec<String>> {
    let Some(primary) = primary_country_balancer(input) else {
        return BTreeMap::new();
    };
    let routes = country_route_map(input);
    let candidates = routes
        .iter()
        .filter(|route| {
            primary
                .selector
                .iter()
                .any(|selector| route.tag.starts_with(selector))
        })
        .map(|route| route.tag.clone())
        .collect::<Vec<_>>();

    ExitCountry::REAL
        .into_iter()
        .filter_map(|country| {
            let tags = country_exit_tags(input, country, Some(&candidates));
            (!tags.is_empty()).then_some((country, tags))
        })
        .collect()
}

/// Apply a country choice without mutating the caller's decoded snapshot.
pub fn apply_main_country(
    input: &ExitPolicyInput,
    country: ExitCountry,
) -> Result<ExitPolicyInput, ExitCountryPolicyError> {
    if country == ExitCountry::Auto {
        return Ok(input.clone());
    }

    let Some(index) = primary_country_balancer_index(input) else {
        return Ok(input.clone());
    };
    let tags = main_country_options(input)
        .get(&country)
        .cloned()
        .unwrap_or_default();
    let selected = if tags.is_empty() {
        let block = input
            .outbounds
            .iter()
            .find(|outbound| outbound.protocol == ExitOutboundProtocol::Blackhole)
            .map(|outbound| outbound.tag.clone())
            .ok_or(ExitCountryPolicyError::MissingBlackhole)?;
        if input
            .outbounds
            .iter()
            .any(|outbound| outbound.tag.starts_with(&block) && outbound.tag != block)
        {
            return Err(ExitCountryPolicyError::UnsafeBlackholeSelector { tag: block });
        }
        vec![block]
    } else {
        tags
    };

    let mut result = input.clone();
    let balancer = &mut result.balancers[index];
    balancer.selector = selected.clone();
    if !selected
        .iter()
        .any(|tag| balancer.fallback_tag.as_deref() == Some(tag))
    {
        balancer.fallback_tag = selected.first().cloned();
    }
    Ok(result)
}

/// Validate thresholds using the bounds of the recommended AI policy.
pub fn validate_ai_country(
    value: AiCountryPreferences,
) -> Result<AiCountryPreferences, ExitCountryPolicyError> {
    if value.max_latency_ms == 0 || value.max_latency_ms > 60_000 {
        return Err(ExitCountryPolicyError::InvalidAiLatency {
            value: value.max_latency_ms,
        });
    }
    if !value.min_speed_mbps.is_finite() || !(0.0..=10_000.0).contains(&value.min_speed_mbps) {
        return Err(ExitCountryPolicyError::InvalidAiSpeed);
    }
    Ok(value)
}

/// Embedded values copied from `bezRecommendedPolicy.ai`.
pub fn recommended_ai_defaults() -> AiCountryPreferences {
    AiCountryPreferences {
        country: AiCountry::Us,
        max_latency_ms: 850,
        min_speed_mbps: 5.0,
    }
}

/// Merge typed local overrides over the recommended policy and validate them.
pub fn ai_preferences_for(
    settings: &ExitCountrySettings,
    defaults: AiCountryPreferences,
) -> Result<AiCountryPreferences, ExitCountryPolicyError> {
    validate_ai_country(AiCountryPreferences {
        country: settings.ai.country.unwrap_or(defaults.country),
        max_latency_ms: settings
            .ai
            .max_latency_ms
            .unwrap_or(defaults.max_latency_ms),
        min_speed_mbps: settings
            .ai
            .min_speed_mbps
            .unwrap_or(defaults.min_speed_mbps),
    })
}

/// Return a stored profile choice, preserving the legacy missing-value default.
pub fn stored_main_country(settings: &ExitCountrySettings, profile: &str) -> ExitCountry {
    settings
        .profiles
        .get(profile)
        .copied()
        .unwrap_or(ExitCountry::Auto)
}

/// Whether the dedicated AI balancer has at least one safe US exit.
pub fn ai_country_available(input: &ExitPolicyInput) -> bool {
    let Some(balancer) = input
        .balancers
        .iter()
        .find(|balancer| balancer.tag == "bez-ai-us")
    else {
        return false;
    };
    let candidates = country_route_map(input)
        .into_iter()
        .filter(|route| {
            balancer
                .selector
                .iter()
                .any(|selector| route.tag.starts_with(selector))
        })
        .map(|route| route.tag)
        .collect::<Vec<_>>();
    !country_exit_tags(input, ExitCountry::Us, Some(&candidates)).is_empty()
}

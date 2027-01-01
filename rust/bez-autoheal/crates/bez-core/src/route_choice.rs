//! Which route a group of sites should use, from measurements alone.
//!
//! The caller measures and names the moment; these functions compare. The same
//! samples at the same moment give the same answer on every system.

use crate::policy::exit_country as country;
use crate::route_gain::{keeps_the_same_limits, kept_within_limits, worth_moving};
use crate::selector::SelectorObservation;
use bez_domain::macos_reducer::{self as reducer, Strategy};
use bez_domain::reserve::is_reserve;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// What the person asked of one group of sites.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupPolicy {
    pub strategy: Strategy,
    pub country: Option<country::ExitCountry>,
    pub max_latency_ms: Option<f64>,
    pub min_speed_mbps: Option<f64>,
    pub sticky: bool,
    pub allow_system: bool,
    /// How much better another server must be, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_gain_percent: Option<u16>,
    pub egress_guard: Option<crate::policy::site_rules::SiteEgressGuard>,
    pub witness: crate::probe_plan::ProbeWitness,
    pub service: Option<crate::probe_plan::ProbeWitness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<crate::probe_plan::ProbeWitness>,
}

pub fn group_policy(
    context_policy: &Value,
    group: &str,
    endpoint: &str,
) -> Result<GroupPolicy, String> {
    use crate::policy::site_rules::{self as sites, SiteGroupStrategy};
    use crate::probe_plan::{ProbeWitness, AUTO_NEUTRAL_URL, LEGACY_WITNESS_URL};
    let groups: Vec<sites::SiteGroup> = serde_json::from_value(
        context_policy["sites"]["groups"]
            .as_array()
            .cloned()
            .map(Value::Array)
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )
    .map_err(|error| error.to_string())?;
    let prefs = groups
        .iter()
        .find(|value| sites::site_group_tag(value) == group);
    if prefs.is_some_and(|group| !group.enabled) {
        return Err("routing group is disabled".into());
    }
    let codes = BTreeSet::from([200, 301, 302, 303, 307, 308]);
    let mut policy = GroupPolicy {
        strategy: match prefs.map(|group| group.strategy) {
            Some(SiteGroupStrategy::MaxSpeed) => Strategy::MaxSpeed,
            Some(SiteGroupStrategy::LeastPing) => Strategy::LeastPing,
            Some(SiteGroupStrategy::Balanced) => Strategy::Balanced,
            None if endpoint == "auto-maxspeed" => Strategy::MaxSpeed,
            None if endpoint == "auto-balanced" => Strategy::Balanced,
            None => Strategy::LeastPing,
        },
        country: prefs
            .and_then(|group| country::ExitCountry::parse(group.country.as_str()).ok())
            .filter(|country| country.is_real()),
        max_latency_ms: prefs.and_then(|group| group.max_latency_ms),
        min_speed_mbps: prefs.and_then(|group| group.min_speed_mbps),
        sticky: prefs
            .and_then(|group| group.selection)
            .is_some_and(|selection| selection.mode == sites::SiteSelectionMode::Sticky),
        allow_system: prefs
            .and_then(|group| group.selection)
            .is_some_and(|selection| selection.allow_system),
        switch_gain_percent: prefs
            .and_then(|group| group.selection)
            .and_then(|selection| selection.switch_gain_percent),
        egress_guard: prefs.and_then(|group| group.egress_guard.clone()),
        witness: ProbeWitness {
            url: if prefs.is_some() {
                AUTO_NEUTRAL_URL
            } else {
                LEGACY_WITNESS_URL
            }
            .into(),
            accepted_statuses: if prefs.is_some() {
                BTreeSet::from([204])
            } else {
                codes.clone()
            },
        },
        service: None,
        site: None,
    };
    match prefs
        .and_then(|group| group.check.as_deref())
        .unwrap_or("neutral")
    {
        "neutral" => {}
        "chatgpt" => {
            if prefs.is_some_and(|g| g.domains.iter().any(|d| d.as_str() == "chatgpt.site")) {
                policy.site = Some(ProbeWitness {
                    url: "https://chatgpt.site/robots.txt".into(),
                    accepted_statuses: BTreeSet::from([200, 301, 302, 401]),
                });
            }
            policy.witness = ProbeWitness {
                url: "https://api.openai.com/v1/models".into(),
                accepted_statuses: BTreeSet::from([401]),
            };
            policy.service = Some(ProbeWitness {
                // An anonymous GET reaches the POST-only service without a payload.
                url: "https://chatgpt.com/backend-api/codex/responses".into(),
                accepted_statuses: BTreeSet::from([405]),
            });
        }
        "claude" => {
            policy.witness = ProbeWitness {
                url: "https://api.anthropic.com/v1/models".into(),
                accepted_statuses: BTreeSet::from([401]),
            };
            policy.service = Some(ProbeWitness {
                url: "https://claude.ai/robots.txt".into(),
                accepted_statuses: BTreeSet::from([200]),
            });
        }
        "youtube" => {
            policy.service = Some(ProbeWitness {
                url: "https://www.youtube.com/robots.txt".into(),
                accepted_statuses: BTreeSet::from([200]),
            });
        }
        "telegram" => {
            policy.witness = ProbeWitness {
                url: "https://t.me/".into(),
                accepted_statuses: codes,
            };
        }
        _ => return Err("unknown group service check".into()),
    }
    Ok(policy)
}

/// One group as it stood when a round began.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupRound {
    pub group: String,
    pub observed: SelectorObservation,
    pub active: Option<String>,
    pub pending_candidate: Option<String>,
    pub policy: GroupPolicy,
    pub endpoints: Vec<String>,
}

/// Round-local work may be shared only when both the installed candidate
/// paths and the effective policy agree. The current route, shortlist and
/// pending candidate also matter for sticky exits and paired speed tests.
pub struct MeasurementScope<'a> {
    pub round: GroupRound,
    pub allowed: &'a [String],
    pub check_voice: bool,
}

/// Ordered by first occurrence, so callers can rotate before taking a budget.
pub struct MeasurementBatch<'a> {
    pub scope: MeasurementScope<'a>,
    pub aliases: Vec<String>,
}

pub fn measurement_batches<'a>(
    scopes: impl IntoIterator<Item = MeasurementScope<'a>>,
) -> Vec<MeasurementBatch<'a>> {
    let mut batches: Vec<MeasurementBatch<'a>> = Vec::new();
    for scope in scopes {
        if let Some(batch) = batches
            .iter_mut()
            .find(|batch| batch.scope.equivalent(&scope))
        {
            batch.aliases.push(scope.round.group);
        } else {
            batches.push(MeasurementBatch {
                scope,
                aliases: Vec::new(),
            });
        }
    }
    batches
}

impl MeasurementScope<'_> {
    pub fn equivalent(&self, other: &Self) -> bool {
        self.allowed == other.allowed
            && self.check_voice == other.check_voice
            && self.round.policy == other.round.policy
            && self.round.observed == other.round.observed
            && self.round.active == other.round.active
            && self.round.pending_candidate == other.round.pending_candidate
            && self.round.endpoints == other.round.endpoints
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ExitPath {
    Direct(String),
    Relay(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeFailure {
    pub host: String,
    pub reason: ProbeFailureReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProbeFailureReason {
    Timeout,
    IncompleteBody,
    Unavailable,
    ConnectionRefused,
    TlsHandshake,
    HttpStatus,
    UploadReset,
    Protocol,
    SelectorAck,
    Unknown,
}

/// One measured route of one group.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub group: String,
    pub strategy: String,
    pub endpoint: String,
    pub reachable: bool,
    pub http_code: Option<u16>,
    pub latency_ms: Option<u32>,
    // Omit empty evidence to preserve the serialized form of old journal events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_failures: Vec<ProbeFailure>,
    pub service_latency_ms: Option<u32>,
    pub speed_mbps: Option<f64>,
    pub speed_probe_bytes: Option<u64>,
    pub checked_at_unix_ms: u64,
    pub egress_ip: Option<std::net::IpAddr>,
    pub egress_country: Option<String>,
    pub egress_checked_at_unix_ms: Option<u64>,
    pub declared_exit_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<ExitPath>,
    pub route_catalog_present: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quality {
    Pass,
    Fail,
    Unknown,
}

pub fn quality(sample: &Sample, policy: &GroupPolicy) -> Quality {
    if !sample.reachable {
        return Quality::Fail;
    }
    let mut unknown = false;
    let latency = sample
        .service_latency_ms
        .or(sample.latency_ms)
        .map(f64::from);
    if let Some(maximum) = policy.max_latency_ms {
        match latency {
            Some(value) if value > maximum => return Quality::Fail,
            Some(_) => {}
            None => unknown = true,
        }
    }
    if let Some(minimum) = policy.min_speed_mbps {
        match sample.speed_mbps.filter(|v| v.is_finite() && *v >= 0.0) {
            Some(speed) if speed < minimum => return Quality::Fail,
            Some(_) => {}
            None => unknown = true,
        }
    }
    if unknown {
        Quality::Unknown
    } else {
        Quality::Pass
    }
}

pub const EGRESS_MAX_AGE_MS: u64 = 120_000;

pub fn fresh_egress_ip(sample: &Sample, now: u64) -> Option<std::net::IpAddr> {
    let checked = sample.egress_checked_at_unix_ms?;
    if checked > now || now.saturating_sub(checked) > EGRESS_MAX_AGE_MS {
        return None;
    }
    sample.egress_ip
}

pub fn observed_egress_admitted(
    sample: &Sample,
    guard: Option<&crate::policy::site_rules::SiteEgressGuard>,
    now: u64,
) -> bool {
    use crate::policy::egress::{admit_guard, Admission, ObservedEgress};
    let observed = sample
        .egress_ip
        .zip(sample.egress_country.clone())
        .map(|(ip, country)| ObservedEgress { ip, country });
    admit_guard(
        observed.as_ref(),
        guard,
        sample.egress_checked_at_unix_ms.unwrap_or(0),
        now,
        EGRESS_MAX_AGE_MS,
    ) == Admission::Allowed
}

pub fn egress_admitted(sample: &Sample, policy: &GroupPolicy, now: u64) -> bool {
    if sample.endpoint == crate::policy::system_route::TAG && !policy.allow_system {
        return false;
    }
    policy
        .egress_guard
        .as_ref()
        .map(|guard| observed_egress_admitted(sample, Some(guard), now))
        .unwrap_or(true)
}

pub fn candidate_admitted(sample: &Sample, policy: &GroupPolicy, now: u64) -> bool {
    egress_admitted(sample, policy, now)
        && (sample.endpoint != crate::policy::system_route::TAG
            || observed_egress_admitted(sample, policy.egress_guard.as_ref(), now))
}

pub fn service_probe_admitted(
    sample: &Sample,
    policy: &GroupPolicy,
    current: bool,
    now: u64,
) -> bool {
    if current
        && sample.endpoint == crate::policy::system_route::TAG
        && policy.egress_guard.is_none()
    {
        return egress_admitted(sample, policy, now);
    }
    candidate_admitted(sample, policy, now)
}

pub fn sample_country(sample: &Sample, now: u64) -> Option<country::ExitCountry> {
    if fresh_egress_ip(sample, now).is_some() {
        if let Some(code) = sample.egress_country.as_deref() {
            return country::ExitCountry::parse(&code.to_ascii_lowercase())
                .ok()
                .filter(|cc| cc.is_real());
        }
    }
    if sample.route_catalog_present {
        return sample
            .declared_exit_country
            .as_deref()
            .and_then(|code| country::ExitCountry::parse(&code.to_ascii_lowercase()).ok())
            .filter(|cc| cc.is_real());
    }
    // Old profiles without a catalog retain their compatibility preference.
    // Present but unbound catalogs never authorize a country inferred from a tag.
    country::known_exit_country(&sample.endpoint)
}

pub fn preferred_sample(sample: &Sample, policy: &GroupPolicy, now: u64) -> bool {
    policy
        .country
        .is_some_and(|cc| sample_country(sample, now) == Some(cc))
}

pub fn compare_strategy_samples(
    a: &Sample,
    b: &Sample,
    policy: &GroupPolicy,
) -> std::cmp::Ordering {
    match policy.strategy {
        Strategy::LeastPing => a
            .service_latency_ms
            .or(a.latency_ms)
            .unwrap_or(u32::MAX)
            .cmp(&b.service_latency_ms.or(b.latency_ms).unwrap_or(u32::MAX)),
        Strategy::MaxSpeed => b
            .speed_mbps
            .unwrap_or(0.0)
            .total_cmp(&a.speed_mbps.unwrap_or(0.0)),
        Strategy::Balanced => balanced_cost(a).total_cmp(&balanced_cost(b)),
    }
}

/// Expected wait for the reference fetch; unmeasured latency sorts last.
pub fn balanced_cost(sample: &Sample) -> f64 {
    bez_domain::auto_route::expected_fetch_ms(
        sample.service_latency_ms.or(sample.latency_ms),
        sample.speed_mbps,
    )
    .unwrap_or(f64::INFINITY)
}

pub fn compare_samples(
    a: &Sample,
    b: &Sample,
    policy: &GroupPolicy,
    now: u64,
) -> std::cmp::Ordering {
    is_reserve(&a.endpoint)
        .cmp(&is_reserve(&b.endpoint))
        .then_with(|| preferred_sample(b, policy, now).cmp(&preferred_sample(a, policy, now)))
        .then_with(|| compare_strategy_samples(a, b, policy))
        .then_with(|| a.endpoint.cmp(&b.endpoint))
}

pub fn strategy_measured(sample: &Sample, policy: &GroupPolicy) -> bool {
    // Its speed is not measured: the way may cost somebody's allowance.
    if is_reserve(&sample.endpoint) {
        return sample.reachable;
    }
    match policy.strategy {
        Strategy::LeastPing | Strategy::Balanced => {
            sample.service_latency_ms.or(sample.latency_ms).is_some()
        }
        Strategy::MaxSpeed => sample
            .speed_mbps
            .is_some_and(|speed| speed.is_finite() && speed > 0.0),
    }
}

pub fn permits_degraded_start(policy: &GroupPolicy) -> bool {
    policy.sticky || policy.egress_guard.is_some()
}

fn replaces_relay(direct: &Sample, relay: &Sample, policy: &GroupPolicy, now: u64) -> bool {
    matches!((&direct.path, &relay.path),
        (Some(ExitPath::Direct(a)), Some(ExitPath::Relay(b))) if a == b)
        && !is_reserve(&direct.endpoint)
        && candidate_admitted(direct, policy, now)
        && quality(direct, policy) == Quality::Pass
        && strategy_measured(direct, policy)
        && (policy.country.is_none() || sample_country(direct, now) == sample_country(relay, now))
}

// Eliminate within an exit before comparing across exits. A pairwise sort
// mixing path priority and performance across exits would be non-transitive.
fn has_direct(
    relay: &Sample,
    samples: &[Sample],
    policy: &GroupPolicy,
    now: u64,
    sticky_ip: Option<std::net::IpAddr>,
) -> bool {
    matches!(relay.path, Some(ExitPath::Relay(_)))
        && samples.iter().any(|direct| {
            replaces_relay(direct, relay, policy, now)
                && (sticky_ip.is_none()
                    || fresh_egress_ip(relay, now) != sticky_ip
                    || fresh_egress_ip(direct, now) == sticky_ip)
        })
}

pub fn initial_target(samples: &[Sample], policy: &GroupPolicy, now: u64) -> Option<String> {
    let mut options = samples
        .iter()
        .filter(|row| {
            row.reachable && candidate_admitted(row, policy, now) && strategy_measured(row, policy)
        })
        .collect::<Vec<_>>();
    if samples.iter().any(|row| {
        !is_reserve(&row.endpoint) && row.reachable && candidate_admitted(row, policy, now)
    }) {
        options.retain(|row| !is_reserve(&row.endpoint));
    }
    let mut healthy = options
        .iter()
        .copied()
        .filter(|row| quality(row, policy) == Quality::Pass)
        .collect::<Vec<_>>();
    healthy.retain(|row| !has_direct(row, samples, policy, now, None));
    if !healthy.is_empty() {
        healthy.sort_by(|a, b| compare_samples(a, b, policy, now));
        return healthy.first().map(|row| row.endpoint.clone());
    }
    if !permits_degraded_start(policy) {
        return None;
    }
    // Quality may be degraded; an unobserved or denied exit is never admitted.
    options.sort_by(|a, b| {
        compare_strategy_samples(a, b, policy)
            .then_with(|| preferred_sample(b, policy, now).cmp(&preferred_sample(a, policy, now)))
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    options.first().map(|row| row.endpoint.clone())
}

pub fn proposed_target(
    active: &str,
    samples: &[Sample],
    policy: &GroupPolicy,
    now: u64,
) -> Option<String> {
    let current = samples.iter().find(|row| row.endpoint == active)?;
    let active_quality = quality(current, policy);
    let admitted = egress_admitted(current, policy, now);
    if is_reserve(active) {
        let back = samples
            .iter()
            .filter(|row| {
                !is_reserve(&row.endpoint)
                    && row.reachable
                    && candidate_admitted(row, policy, now)
                    && quality(row, policy) != Quality::Fail
                    && !has_direct(row, samples, policy, now, None)
            })
            .min_by(|a, b| compare_samples(a, b, policy, now));
        if let Some(server) = back {
            return Some(server.endpoint.clone());
        }
    }
    let preferred = policy.country.is_none() || preferred_sample(current, policy, now);
    let mut options = samples
        .iter()
        .filter(|row| {
            row.endpoint != active && row.reachable && candidate_admitted(row, policy, now)
        })
        .filter(|row| {
            !current.reachable
                || !admitted
                || (!is_reserve(&row.endpoint)
                    && (quality(row, policy) == Quality::Pass
                        || (active_quality == Quality::Fail
                            && keeps_the_same_limits(current, row, policy)
                            && worth_moving(current, row, policy))))
        })
        .collect::<Vec<_>>();
    let current_ip = fresh_egress_ip(current, now);
    let sticky_ip = current_ip.filter(|_| policy.sticky);
    options.retain(|row| !has_direct(row, samples, policy, now, sticky_ip));
    options.sort_by(|a, b| {
        let same_ip = |row: &Sample| {
            policy.sticky && current_ip.is_some() && fresh_egress_ip(row, now) == current_ip
        };
        let misses = |row: &Sample| quality(row, policy) != Quality::Pass;
        misses(a)
            .cmp(&misses(b))
            .then_with(|| same_ip(b).cmp(&same_ip(a)))
            .then_with(|| compare_samples(a, b, policy, now))
    });
    for candidate in options {
        if !current.reachable
            || !admitted
            || active_quality == Quality::Fail
            || (!policy.sticky && !preferred && preferred_sample(candidate, policy, now))
        {
            return Some(candidate.endpoint.clone());
        }
        // An accepted address is given up only for a large measured gain. A
        // missing speed sample is no reason.
        if policy.sticky {
            if !kept_within_limits(policy) && worth_moving(current, candidate, policy) {
                return Some(candidate.endpoint.clone());
            }
            continue;
        }
        if active_quality != Quality::Pass {
            continue;
        }
        if policy.country.is_some()
            && sample_country(current, now) != sample_country(candidate, now)
        {
            continue;
        }
        if replaces_relay(candidate, current, policy, now) {
            return Some(candidate.endpoint.clone());
        }
        if worth_moving(current, candidate, policy) {
            return Some(candidate.endpoint.clone());
        }
    }
    None
}

pub fn needs_sticky_override(group: &GroupRound, samples: &[Sample], now: u64) -> Option<String> {
    if !group.policy.sticky || group.observed.override_tag.is_some() {
        return None;
    }
    let active = group.active.as_ref()?;
    samples
        .iter()
        .find(|row| &row.endpoint == active)
        .filter(|row| {
            row.reachable
                && egress_admitted(row, &group.policy, now)
                && quality(row, &group.policy) != Quality::Fail
        })
        .map(|_| active.clone())
}

pub fn round_reason(initial: bool, quality: Option<Quality>, candidate: bool) -> &'static str {
    if initial {
        if candidate {
            match quality {
                Some(Quality::Fail) => {
                    "Нет подходящей по качеству альтернативы; выбран доступный разрешённый маршрут"
                }
                Some(Quality::Unknown) => {
                    "Нет полностью проверенной альтернативы; выбран доступный разрешённый маршрут"
                }
                _ => "Первый маршрут по свежим измерениям разрешённых кандидатов",
            }
        } else {
            "Нет кандидата, соответствующего правилам группы"
        }
    } else {
        match quality {
            Some(Quality::Pass) => "Свежие измерения в пределах правил группы",
            Some(Quality::Fail) if candidate => {
                "Текущий маршрут не соответствует правилам; проверяем подходящую замену"
            }
            Some(Quality::Fail) => {
                "Текущий маршрут не соответствует правилам; подходящая замена пока не найдена"
            }
            Some(Quality::Unknown) => "Недостаточно свежих измерений для оценки качества маршрута",
            None => "Проверка активного маршрута не завершена",
        }
    }
}

pub fn round_input_for(
    group: &GroupRound,
    samples: &[Sample],
    now: u64,
) -> Result<reducer::RoundGroup, String> {
    let active = group
        .active
        .as_ref()
        .and_then(|tag| samples.iter().find(|row| &row.endpoint == tag));
    if group.active.is_some() && active.is_none() {
        return Err("Проверка активного маршрута не завершена".into());
    }
    let target = match group.active.as_deref() {
        Some(active) => proposed_target(active, samples, &group.policy, now),
        None => group
            .pending_candidate
            .as_ref()
            .filter(|tag| {
                group.policy.sticky
                    && samples.iter().any(|row| {
                        row.endpoint == **tag
                            && row.reachable
                            && candidate_admitted(row, &group.policy, now)
                            && quality(row, &group.policy) == Quality::Pass
                    })
            })
            .cloned()
            .or_else(|| initial_target(samples, &group.policy, now)),
    };
    let mut ranked = samples
        .iter()
        .filter(|row| row.reachable && candidate_admitted(row, &group.policy, now))
        .filter(|row| {
            group.active.is_some()
                || (strategy_measured(row, &group.policy)
                    && (quality(row, &group.policy) == Quality::Pass
                        || permits_degraded_start(&group.policy)))
        })
        .collect::<Vec<_>>();
    let sticky_ip = active
        .filter(|_| group.policy.sticky)
        .and_then(|row| fresh_egress_ip(row, now));
    ranked.sort_by_key(|row| {
        (
            target.as_ref() != Some(&row.endpoint),
            is_reserve(&row.endpoint),
            has_direct(row, samples, &group.policy, now, sticky_ip),
            row.latency_ms.unwrap_or(u32::MAX),
        )
    });
    Ok(reducer::RoundGroup {
        group: group.group.clone(),
        active: group.active.clone(),
        active_reachable: active
            .is_some_and(|row| row.reachable && egress_admitted(row, &group.policy, now)),
        candidate: target.clone(),
        recovery_candidates: ranked
            .iter()
            .enumerate()
            .map(|(rank, row)| reducer::RouteObservation {
                route: row.endpoint.clone(),
                reachable: true,
                rank: rank as u32,
            })
            .collect(),
        urgent: false,
        strategy: group.policy.strategy,
        reason: round_reason(
            group.active.is_none(),
            active
                .or_else(|| {
                    target
                        .as_ref()
                        .and_then(|target| samples.iter().find(|row| &row.endpoint == target))
                })
                .map(|row| quality(row, &group.policy)),
            target.is_some(),
        )
        .into(),
    })
}

#[cfg(test)]
#[path = "route_choice_tests.rs"]
mod tests;

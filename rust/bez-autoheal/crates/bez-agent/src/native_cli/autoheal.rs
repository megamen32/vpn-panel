//! Scoped background recovery. Plans use the shared selector and reducer;
//! the live adapter owns observations, receipts and narrowly scoped Xray effects.
use super::*;
use bez_domain::macos_reducer::{self as reducer, Generation, PromotionStatus, Strategy};
use bez_platform::policy::exit_country as country;
use bez_platform::runtime_update::hash_bytes;
use bez_runtime::macos_selector::{self as selector, SelectorConfigInput, SelectorObservation};
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) mod live;
pub(super) fn step(round: &Value, manual: bool, guard: &dyn Fn() -> bool) -> Result<Value> {
    live::step(round, manual, guard)
}

pub(super) fn diagnostic_speed(endpoint: &str) -> Result<Value> {
    live::diagnostic_speed(endpoint)
}

pub(super) fn selected_route(root: &Path, group: &str) -> Result<Option<String>> {
    Ok(live::observe(root, group)?.effective_tag(None))
}

pub(super) fn quick_group_probe_plan() -> Result<Value> {
    live::quick_group_probe_plan()
}

const JOURNAL: &str = "native-autoheal-pending.json";
const LAST_GOOD: &str = "native-autoheal-last-good.json";
const SPEED_BYTES: u64 = 1_048_576;
const MAX_GROUPS: usize = 4;
const MAX_SAMPLES: usize = 48;
const MAX_ROUND_MS: u64 = 120_000;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    enabled: bool,
    interval_seconds: u64,
    speed_limit_mib_per_hour: u64,
}
impl Settings {
    fn read(root: &Path) -> Result<Self> {
        let v = optional_json(&root.join("auto-heal.json"), json!({}))?;
        Ok(Self {
            enabled: v["backgroundEnabled"].as_bool().unwrap_or(true),
            interval_seconds: v["intervalSeconds"]
                .as_u64()
                .filter(|v| (10..=3600).contains(v))
                .unwrap_or(300),
            speed_limit_mib_per_hour: v["speedLimitMiBPerHour"]
                .as_u64()
                .filter(|v| *v <= 9_007_199_254_740_991)
                .unwrap_or(0),
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Identity {
    config_revision: String,
    policy_revision: String,
    network_key: String,
    network_path: String,
    profile: String,
    endpoint: String,
    process_id: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pending {
    schema: String,
    context: Identity,
    group: String,
    target: String,
    previous: SelectorObservation,
    created_at_unix_ms: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Confirmed,
    PreflightFailed,
    Superseded,
    RolledBack,
    RollbackFailed,
}
impl Outcome {
    fn wire(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::PreflightFailed => "preflight-failed",
            Self::Superseded => "superseded",
            Self::RolledBack => "rollback",
            Self::RollbackFailed => "rollback-failed",
        }
    }
}
#[derive(Clone, Debug)]
struct Receipt {
    outcome: Outcome,
    observed: Option<SelectorObservation>,
    reason: String,
}
fn receipt(outcome: Outcome, observed: Option<SelectorObservation>, reason: &str) -> Receipt {
    Receipt {
        outcome,
        observed,
        reason: reason.into(),
    }
}

/// Every mutation is behind this boundary so races and failure recovery can be
/// tested without a running engine or a privileged helper.
trait SelectionEffects {
    fn admitted(&mut self) -> bool {
        true
    }
    fn context_valid(&mut self, context: &Identity) -> Result<bool>;
    fn observe(&mut self, group: &str) -> Result<SelectorObservation>;
    fn apply(&mut self, group: &str, target: Option<&str>) -> Result<()>;
    fn group_reachable(&mut self, group: &str) -> Result<bool>;
    fn save_pending(&mut self, pending: &Pending) -> Result<()>;
    fn save_last_good(&mut self, pending: &Pending) -> Result<()>;
    fn clear_pending(&mut self) -> Result<()>;
    fn archive_pending(&mut self, pending: &Pending) -> Result<()>;
}

fn decode_selector(config: &Value) -> SelectorConfigInput {
    SelectorConfigInput {
        outbounds: config["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|value| selector::OutboundInput {
                tag: value["tag"].as_str().map(str::to_owned),
                protocol: value["protocol"].as_str().map(str::to_owned),
            })
            .collect(),
        routing_rules: config["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|value| {
                !value["inboundTag"].as_array().is_some_and(|tags| {
                    !tags.is_empty()
                        && tags.iter().all(|tag| {
                            tag.as_str()
                                .is_some_and(|tag| tag.starts_with("bez-canary-"))
                        })
                })
            })
            .map(|value| selector::RoutingRuleInput {
                balancer_tag: value["balancerTag"].as_str().map(str::to_owned),
            })
            .collect(),
        balancers: config["routing"]["balancers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|value| selector::BalancerInput {
                tag: value["tag"].as_str().map(str::to_owned),
                selectors: value["selector"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
                fallback_tag: value["fallbackTag"].as_str().map(str::to_owned),
            })
            .collect(),
    }
}
pub(super) fn configured_groups(config: &Value) -> BTreeMap<String, Vec<String>> {
    // The installed selectors already contain the current country policy. A
    // base-config merge here could bring an explicitly excluded exit back.
    let mut groups = selector::auto_groups(&decode_selector(config), true);
    groups.retain(|tag, _| !tag.starts_with("bez-egress-guard-"));
    groups
}
pub(super) fn parse_observation(output: &str) -> Result<SelectorObservation> {
    let mut section: Option<usize> = None;
    let mut seen = [false; 2];
    let mut rows = [false; 2];
    let mut values: [Option<String>; 2] = [None, None];
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if let Some(label) = line.strip_prefix('-') {
            let index = match label.trim().trim_end_matches(':') {
                "Selecting Override" => 0,
                "Selects" => 1,
                _ => return Err("unrecognized Xray selector section".into()),
            };
            if seen[index] {
                return Err("duplicate Xray selector section".into());
            }
            seen[index] = true;
            section = Some(index);
            continue;
        }
        let index = section.ok_or("Xray selector row has no section")?;
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if rows[index] || !(1..=2).contains(&fields.len()) || fields[0] != "1" {
            return Err("invalid or duplicate Xray selector row".into());
        }
        rows[index] = true;
        if let Some(target) = fields.get(1) {
            if !valid_label(target) {
                return Err("invalid Xray selector observation".into());
            }
            values[index] = Some((*target).into());
        }
    }
    if seen != [true, true] || rows != [true, true] {
        return Err("Xray selector response is incomplete".into());
    }
    Ok(SelectorObservation {
        override_tag: values[0].take(),
        selected_tag: values[1].take(),
    })
}
/// An empty value is meaningful only after the strict RPC decoder succeeded.
/// Foreign nonempty selections cannot be reclassified as uninitialized.
fn observed_active(observed: &SelectorObservation, allowed: &[String]) -> Result<Option<String>> {
    if [
        observed.override_tag.as_ref(),
        observed.selected_tag.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|tag| !allowed.contains(tag))
    {
        return Err("Xray selected a route outside the configured group".into());
    }
    Ok(observed.effective_tag(None))
}
fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn validate_round(round: &Value, context: &Identity, now: u64) -> Result<()> {
    let finished = round["finishedAtUnixMs"]
        .as_u64()
        .ok_or("diagnostic timestamp is unavailable")?;
    if finished > now.saturating_add(5_000) || now.saturating_sub(finished) > MAX_ROUND_MS {
        return Err("diagnostic round is stale".into());
    }
    if context.network_key.is_empty()
        || context.network_key == "unknown"
        || context.network_path.is_empty()
        || round["networkChanged"] != false
        || round["contextChanged"] != false
        || round["network"]["key"].as_str() != Some(&context.network_key)
        || round["network"]["path"].as_str() != Some(&context.network_path)
        || round["configRevision"].as_str() != Some(&context.config_revision)
    {
        return Err("diagnostic network or configuration changed".into());
    }
    Ok(())
}

fn commit_selection<E: SelectionEffects>(
    effects: &mut E,
    config: &SelectorConfigInput,
    context: &Identity,
    group: &str,
    target: &str,
    previous: &SelectorObservation,
    preflight_ok: bool,
) -> Result<Receipt> {
    if !effects.admitted() {
        return Ok(receipt(
            Outcome::Superseded,
            None,
            "Подтверждение операции истекло",
        ));
    }
    if !preflight_ok {
        return Ok(receipt(
            Outcome::PreflightFailed,
            Some(previous.clone()),
            "Кандидат не прошёл проверку своей группы",
        ));
    }
    let request = selector::SelectionRequest {
        group: group.into(),
        ordered_candidates: vec![target.into()],
        generation: 1,
    };
    let mut prepared = if previous.override_tag.is_none() && previous.selected_tag.is_none() {
        selector::prepare_initial_selection(config, &request, previous)?
    } else {
        selector::prepare_selection(config, &request, previous)?
    };
    // Claim a healthy automatic selection once. Without an owned override,
    // Xray's independent leastPing strategy could change the IP between rounds.
    if prepared.commit.is_none()
        && previous.override_tag.is_none()
        && previous.selected_tag.as_deref() == Some(target)
    {
        prepared.outcome = selector::SelectionOutcome::Switch {
            previous: None,
            candidate: target.into(),
        };
        prepared.commit = Some(selector::CommitAction {
            group: group.into(),
            candidate: target.into(),
            generation: 1,
        });
        prepared.rollback = Some(selector::RollbackAction {
            group: group.into(),
            previous_override: None,
            generation: 1,
        });
    }
    if prepared.commit.is_none() {
        return Ok(receipt(
            Outcome::Superseded,
            Some(previous.clone()),
            "Маршрут уже выбран",
        ));
    }
    if !effects.context_valid(context)? {
        return Ok(receipt(
            Outcome::Superseded,
            None,
            "Изменились сеть, режим или настройки",
        ));
    }
    let before = effects.observe(group)?;
    if &before != previous {
        return Ok(receipt(
            Outcome::Superseded,
            Some(before),
            "Маршрут изменён параллельной операцией",
        ));
    }
    let pending = Pending {
        schema: "bez.native.autoheal.pending.v1".into(),
        context: context.clone(),
        group: group.into(),
        target: target.into(),
        previous: previous.clone(),
        created_at_unix_ms: now_ms(),
    };
    effects.save_pending(&pending)?;
    // Never let a queued probe re-enable anything after STOP or a user action.
    if !effects.admitted() || !effects.context_valid(context)? {
        effects.clear_pending()?;
        return Ok(receipt(
            Outcome::Superseded,
            Some(before),
            "Операция отменена до смены маршрута",
        ));
    }
    let applied = effects.apply(group, Some(target)).is_ok();
    let after = effects.observe(group).ok();
    let selected = after
        .as_ref()
        .is_some_and(|value| selector::verify_commit(&prepared, value).is_ok());
    let post_ok = applied && selected && effects.group_reachable(group).unwrap_or(false);
    let unchanged = effects.context_valid(context).unwrap_or(false);
    if post_ok && unchanged && effects.admitted() {
        // A successful HTTP exchange through the actual group and a fresh API
        // read are both required before persisting a last-known-good receipt.
        let final_read = effects.observe(group).ok();
        if final_read
            .as_ref()
            .is_some_and(|value| selector::verify_commit(&prepared, value).is_ok())
            && effects.save_last_good(&pending).is_ok()
        {
            effects.clear_pending()?;
            return Ok(receipt(
                Outcome::Confirmed,
                final_read,
                "Маршрут группы подтверждён запросом HTTPS",
            ));
        }
    }
    restore_pending(effects, &pending)
}

fn restore_pending<E: SelectionEffects>(effects: &mut E, pending: &Pending) -> Result<Receipt> {
    if !effects.context_valid(&pending.context).unwrap_or(false) {
        // Keep the durable receipt. A changed network, a replaced engine or
        // STOP must not be overwritten by a cleanup from the old generation.
        return Ok(receipt(
            Outcome::Superseded,
            None,
            "Контекст изменился; незавершённая операция сохранена",
        ));
    }
    let before = match effects.observe(&pending.group) {
        Ok(value) => value,
        Err(_) => {
            return Ok(receipt(
                Outcome::RollbackFailed,
                None,
                "Не удалось прочитать состояние для восстановления",
            ))
        }
    };
    if before.override_tag == pending.previous.override_tag {
        effects.clear_pending()?;
        return Ok(receipt(
            Outcome::RolledBack,
            Some(before),
            "Предыдущее переопределение уже восстановлено",
        ));
    }
    if before.override_tag.as_deref() != Some(pending.target.as_str()) {
        effects.archive_pending(pending)?;
        return Ok(receipt(
            Outcome::Superseded,
            Some(before),
            "Параллельный выбор маршрута сохранён",
        ));
    }
    let restored = effects
        .apply(&pending.group, pending.previous.override_tag.as_deref())
        .is_ok();
    let after = effects.observe(&pending.group).ok();
    if restored
        && after
            .as_ref()
            .is_some_and(|value| value.override_tag == pending.previous.override_tag)
    {
        effects.clear_pending()?;
        return Ok(receipt(
            Outcome::RolledBack,
            after,
            "Предыдущее переопределение восстановлено и прочитано",
        ));
    }
    Ok(receipt(
        Outcome::RollbackFailed,
        after,
        "Восстановление не подтверждено; новые переключения остановлены",
    ))
}

#[derive(Clone, Debug)]
struct BudgetPlan {
    admitted: bool,
    attempts: Vec<f64>,
    next_slot_at: Option<f64>,
}
fn budget_plan(raw: &Value, now: f64, limit: u64, count: usize) -> Result<BudgetPlan> {
    let mut attempts: Vec<f64> = raw
        .as_array()
        .ok_or("invalid speed budget")?
        .iter()
        .filter_map(Value::as_f64)
        .filter(|at| at.is_finite() && *at <= now && *at > now - 3600.0)
        .collect();
    attempts.sort_by(f64::total_cmp);
    let admitted =
        count == 0 || limit == 0 || (attempts.len() as u64).saturating_add(count as u64) <= limit;
    if admitted {
        attempts.extend(std::iter::repeat_n(now, count));
    }
    let next_slot_at = if limit > 0 && attempts.len() as u64 >= limit {
        Some(attempts[attempts.len() - limit as usize] + 3600.0)
    } else {
        None
    };
    Ok(BudgetPlan {
        admitted,
        attempts,
        next_slot_at,
    })
}

#[derive(Clone, Debug)]
struct GroupPolicy {
    strategy: Strategy,
    country: Option<country::ExitCountry>,
    max_latency_ms: Option<f64>,
    min_speed_mbps: Option<f64>,
    sticky: bool,
    allow_system: bool,
    egress_guard: Option<bez_platform::policy::site_rules::SiteEgressGuard>,
    witness: bez_probes::macos_plan::ProbeWitness,
    service: Option<bez_probes::macos_plan::ProbeWitness>,
}
fn group_policy(context_policy: &Value, group: &str, endpoint: &str) -> Result<GroupPolicy> {
    use bez_platform::policy::site_rules::{self as sites, SiteGroupStrategy};
    use bez_probes::macos_plan::{ProbeWitness, AUTO_NEUTRAL_URL, LEGACY_WITNESS_URL};
    let groups: Vec<sites::SiteGroup> = serde_json::from_value(
        context_policy["sites"]["groups"]
            .as_array()
            .cloned()
            .map(Value::Array)
            .unwrap_or_else(|| json!([])),
    )?;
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
    };
    match prefs
        .and_then(|group| group.check.as_deref())
        .unwrap_or("neutral")
    {
        "neutral" => {}
        "chatgpt" => {
            policy.witness = ProbeWitness {
                url: "https://api.openai.com/v1/models".into(),
                accepted_statuses: BTreeSet::from([401]),
            };
            policy.service = Some(ProbeWitness {
                url: "https://chatgpt.com/robots.txt".into(),
                accepted_statuses: BTreeSet::from([200]),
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
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Sample {
    group: String,
    strategy: String,
    endpoint: String,
    reachable: bool,
    http_code: Option<u16>,
    latency_ms: Option<u32>,
    service_latency_ms: Option<u32>,
    speed_mbps: Option<f64>,
    speed_probe_bytes: Option<u64>,
    checked_at_unix_ms: u64,
    egress_ip: Option<std::net::IpAddr>,
    egress_country: Option<String>,
    egress_checked_at_unix_ms: Option<u64>,
    declared_exit_country: Option<String>,
    route_catalog_present: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Quality {
    Pass,
    Fail,
    Unknown,
}
fn quality(sample: &Sample, policy: &GroupPolicy) -> Quality {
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
const EGRESS_MAX_AGE_MS: u64 = 120_000;
fn fresh_egress_ip(sample: &Sample, now: u64) -> Option<std::net::IpAddr> {
    let checked = sample.egress_checked_at_unix_ms?;
    if checked > now || now.saturating_sub(checked) > EGRESS_MAX_AGE_MS {
        return None;
    }
    sample.egress_ip
}
fn observed_egress_admitted(
    sample: &Sample,
    guard: Option<&bez_platform::policy::site_rules::SiteEgressGuard>,
) -> bool {
    use bez_platform::policy::egress::{admit, Admission, ObservedEgress};
    let observed = sample
        .egress_ip
        .zip(sample.egress_country.clone())
        .map(|(ip, country)| ObservedEgress { ip, country });
    admit(
        observed.as_ref(),
        guard
            .map(|guard| guard.deny_countries.as_slice())
            .unwrap_or(&[]),
        guard.map(|guard| guard.deny_ips.as_slice()).unwrap_or(&[]),
        sample.egress_checked_at_unix_ms.unwrap_or(0),
        now_ms(),
        EGRESS_MAX_AGE_MS,
        true,
    ) == Admission::Allowed
}
fn egress_admitted(sample: &Sample, policy: &GroupPolicy) -> bool {
    if sample.endpoint == bez_platform::policy::system_route::TAG && !policy.allow_system {
        return false;
    }
    policy
        .egress_guard
        .as_ref()
        .map(|guard| observed_egress_admitted(sample, Some(guard)))
        .unwrap_or(true)
}
fn candidate_admitted(sample: &Sample, policy: &GroupPolicy) -> bool {
    egress_admitted(sample, policy)
        && (sample.endpoint != bez_platform::policy::system_route::TAG
            || observed_egress_admitted(sample, policy.egress_guard.as_ref()))
}
fn service_probe_admitted(sample: &Sample, policy: &GroupPolicy, current: bool) -> bool {
    if current
        && sample.endpoint == bez_platform::policy::system_route::TAG
        && policy.egress_guard.is_none()
    {
        return egress_admitted(sample, policy);
    }
    candidate_admitted(sample, policy)
}
fn sample_country(sample: &Sample) -> Option<country::ExitCountry> {
    if fresh_egress_ip(sample, now_ms()).is_some() {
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
fn preferred_sample(sample: &Sample, policy: &GroupPolicy) -> bool {
    policy
        .country
        .is_some_and(|cc| sample_country(sample) == Some(cc))
}
fn compare_strategy_samples(a: &Sample, b: &Sample, policy: &GroupPolicy) -> std::cmp::Ordering {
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
fn balanced_cost(sample: &Sample) -> f64 {
    bez_domain::auto_route::expected_fetch_ms(
        sample.service_latency_ms.or(sample.latency_ms),
        sample.speed_mbps,
    )
    .unwrap_or(f64::INFINITY)
}
fn compare_samples(a: &Sample, b: &Sample, policy: &GroupPolicy) -> std::cmp::Ordering {
    preferred_sample(b, policy)
        .cmp(&preferred_sample(a, policy))
        .then_with(|| compare_strategy_samples(a, b, policy))
        .then_with(|| a.endpoint.cmp(&b.endpoint))
}
fn strategy_measured(sample: &Sample, policy: &GroupPolicy) -> bool {
    match policy.strategy {
        Strategy::LeastPing | Strategy::Balanced => {
            sample.service_latency_ms.or(sample.latency_ms).is_some()
        }
        Strategy::MaxSpeed => sample
            .speed_mbps
            .is_some_and(|speed| speed.is_finite() && speed > 0.0),
    }
}
fn permits_degraded_start(policy: &GroupPolicy) -> bool {
    policy.sticky || policy.egress_guard.is_some()
}
fn initial_target(samples: &[Sample], policy: &GroupPolicy) -> Option<String> {
    let mut options = samples
        .iter()
        .filter(|row| {
            row.reachable && candidate_admitted(row, policy) && strategy_measured(row, policy)
        })
        .collect::<Vec<_>>();
    let mut healthy = options
        .iter()
        .copied()
        .filter(|row| quality(row, policy) == Quality::Pass)
        .collect::<Vec<_>>();
    if !healthy.is_empty() {
        healthy.sort_by(|a, b| compare_samples(a, b, policy));
        return healthy.first().map(|row| row.endpoint.clone());
    }
    if !permits_degraded_start(policy) {
        return None;
    }
    // Quality may be degraded; an unobserved or denied exit is never admitted.
    options.sort_by(|a, b| {
        compare_strategy_samples(a, b, policy)
            .then_with(|| preferred_sample(b, policy).cmp(&preferred_sample(a, policy)))
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    options.first().map(|row| row.endpoint.clone())
}
fn proposed_target(active: &str, samples: &[Sample], policy: &GroupPolicy) -> Option<String> {
    let current = samples.iter().find(|row| row.endpoint == active)?;
    let active_quality = quality(current, policy);
    let admitted = egress_admitted(current, policy);
    // Lack of a fresh speed sample does not justify losing an accepted IP.
    if policy.sticky && current.reachable && admitted && active_quality != Quality::Fail {
        return None;
    }
    let preferred = policy.country.is_none() || preferred_sample(current, policy);
    let mut options = samples
        .iter()
        .filter(|row| row.endpoint != active && row.reachable && candidate_admitted(row, policy))
        .filter(|row| !current.reachable || !admitted || quality(row, policy) == Quality::Pass)
        .collect::<Vec<_>>();
    let now = now_ms();
    let current_ip = fresh_egress_ip(current, now);
    options.sort_by(|a, b| {
        let same_ip = |row: &Sample| {
            policy.sticky && current_ip.is_some() && fresh_egress_ip(row, now) == current_ip
        };
        same_ip(b)
            .cmp(&same_ip(a))
            .then_with(|| compare_samples(a, b, policy))
    });
    for candidate in options {
        if !current.reachable
            || !admitted
            || active_quality == Quality::Fail
            || (!policy.sticky && !preferred && preferred_sample(candidate, policy))
        {
            return Some(candidate.endpoint.clone());
        }
        if policy.sticky || active_quality != Quality::Pass {
            continue;
        }
        if policy.country.is_some() && sample_country(current) != sample_country(candidate) {
            continue;
        }
        let better = match policy.strategy {
            Strategy::LeastPing => current
                .service_latency_ms
                .or(current.latency_ms)
                .zip(candidate.service_latency_ms.or(candidate.latency_ms))
                .is_some_and(|(before, after)| {
                    f64::from(before.saturating_sub(after)) >= (f64::from(before) * 0.20).max(50.0)
                }),
            Strategy::MaxSpeed => {
                current
                    .speed_mbps
                    .zip(candidate.speed_mbps)
                    .is_some_and(|(before, after)| {
                        before.is_finite()
                            && after.is_finite()
                            && before > 0.0
                            && after - before >= (before * 0.20).max(1.0)
                    })
            }
            Strategy::Balanced => bez_domain::auto_route::balanced_improves(
                balanced_cost(current),
                balanced_cost(candidate),
            ),
        };
        if better {
            return Some(candidate.endpoint.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    fn config() -> Value {
        json!({"outbounds":[{"tag":"de-a","protocol":"vless"},{"tag":"de-b","protocol":"hysteria2"},{"tag":"us-a","protocol":"vless"}],
            "routing":{"rules":[{"balancerTag":"bez-de"},{"balancerTag":"bez-ai-us"},{"inboundTag":["bez-canary-unused"],"balancerTag":"unused"}],"balancers":[
                {"tag":"bez-de","selector":["de-"],"fallbackTag":"de-a"},
                {"tag":"bez-ai-us","selector":["us-"],"fallbackTag":"us-a"},
                {"tag":"unused","selector":["de-","us-"]}]}})
    }
    fn identity() -> Identity {
        Identity {
            config_revision: "config".into(),
            policy_revision: "policy".into(),
            network_key: "wifi:verified".into(),
            network_path: "physical:en0".into(),
            profile: "smart".into(),
            endpoint: "auto".into(),
            process_id: 123,
        }
    }
    #[test]
    fn active_group_scope_preserves_main_country_and_independent_ai() {
        let groups = configured_groups(&config());
        assert_eq!(
            groups.get("bez-de"),
            Some(&vec!["de-a".to_string(), "de-b".to_string()])
        );
        assert_eq!(groups.get("bez-ai-us"), Some(&vec!["us-a".to_string()]));
        assert!(!groups.contains_key("unused"));
        assert!(selector::prepare_selection(
            &decode_selector(&config()),
            &selector::SelectionRequest {
                group: "bez-de".into(),
                ordered_candidates: vec!["us-a".into()],
                generation: 1
            },
            &SelectorObservation {
                override_tag: None,
                selected_tag: Some("de-a".into())
            }
        )
        .is_err());
    }
    #[test]
    fn observations_never_invent_an_unobserved_fallback() {
        assert_eq!(
            parse_observation("- Selects:\n 1 de-a\n- Selecting Override:\n 1 de-b\n")
                .unwrap()
                .effective_tag(None),
            Some("de-b".into())
        );
        assert_eq!(
            parse_observation("- Selects:\n 1\n- Selecting Override:\n 1\n")
                .unwrap()
                .effective_tag(None),
            None
        );
        assert!(parse_observation("rpc error").is_err());
    }
    #[test]
    fn stale_or_foreign_diagnostic_round_cannot_be_used() {
        let ctx = identity();
        let mut round = json!({"finishedAtUnixMs":1000,"networkChanged":false,"contextChanged":false,"network":{"key":ctx.network_key,"path":ctx.network_path},"configRevision":ctx.config_revision});
        assert!(validate_round(&round, &ctx, 2000).is_ok());
        assert!(validate_round(&round, &ctx, 200000).is_err());
        round["network"]["path"] = json!("physical:en5");
        assert!(validate_round(&round, &ctx, 2000).is_err());
    }
    struct Fake {
        observed: SelectorObservation,
        contexts: VecDeque<bool>,
        admissions: VecDeque<bool>,
        writes: Vec<Option<String>>,
        reachable: bool,
        rollback_fails: bool,
        read_failure: bool,
        foreign_after_apply: Option<String>,
        pending: bool,
        last_good: bool,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                observed: SelectorObservation {
                    override_tag: Some("de-a".into()),
                    selected_tag: Some("de-a".into()),
                },
                contexts: VecDeque::new(),
                admissions: VecDeque::new(),
                writes: vec![],
                reachable: true,
                rollback_fails: false,
                read_failure: false,
                foreign_after_apply: None,
                pending: false,
                last_good: false,
            }
        }
    }
    impl SelectionEffects for Fake {
        fn admitted(&mut self) -> bool {
            self.admissions.pop_front().unwrap_or(true)
        }
        fn context_valid(&mut self, _: &Identity) -> Result<bool> {
            Ok(self.contexts.pop_front().unwrap_or(true))
        }
        fn observe(&mut self, _: &str) -> Result<SelectorObservation> {
            if self.read_failure {
                return Err("RPC unavailable".into());
            }
            Ok(self.observed.clone())
        }
        fn apply(&mut self, _: &str, target: Option<&str>) -> Result<()> {
            self.writes.push(target.map(str::to_owned));
            if self.rollback_fails && self.writes.len() > 1 {
                return Err("failed restore".into());
            }
            self.observed.override_tag = self
                .foreign_after_apply
                .clone()
                .or_else(|| target.map(str::to_owned));
            Ok(())
        }
        fn group_reachable(&mut self, _: &str) -> Result<bool> {
            Ok(self.reachable)
        }
        fn save_pending(&mut self, _: &Pending) -> Result<()> {
            self.pending = true;
            Ok(())
        }
        fn save_last_good(&mut self, _: &Pending) -> Result<()> {
            self.last_good = true;
            Ok(())
        }
        fn clear_pending(&mut self) -> Result<()> {
            self.pending = false;
            Ok(())
        }
        fn archive_pending(&mut self, _: &Pending) -> Result<()> {
            self.pending = false;
            Ok(())
        }
    }
    fn promote(fake: &mut Fake, before: &SelectorObservation, preflight: bool) -> Receipt {
        commit_selection(
            fake,
            &decode_selector(&config()),
            &identity(),
            "bez-de",
            "de-b",
            before,
            preflight,
        )
        .unwrap()
    }
    #[test]
    fn successful_promotion_requires_actual_group_exchange_before_last_good() {
        let mut fake = Fake::new();
        let before = fake.observed.clone();
        let result = promote(&mut fake, &before, true);
        assert_eq!(result.outcome, Outcome::Confirmed);
        assert_eq!(fake.writes, vec![Some("de-b".into())]);
        assert!(fake.last_good);
        assert!(!fake.pending);
    }
    #[test]
    fn preflight_and_selector_cas_fail_without_an_effect() {
        let mut fake = Fake::new();
        let before = fake.observed.clone();
        assert_eq!(
            promote(&mut fake, &before, false).outcome,
            Outcome::PreflightFailed
        );
        fake.observed.override_tag = Some("de-b".into());
        assert_eq!(
            promote(&mut fake, &before, true).outcome,
            Outcome::Superseded
        );
        assert!(fake.writes.is_empty());
        assert!(!fake.pending);
    }
    #[test]
    fn failed_postcheck_restores_previous_override_and_does_not_save_success() {
        let mut fake = Fake::new();
        fake.reachable = false;
        fake.observed.override_tag = None;
        let before = fake.observed.clone();
        assert_eq!(
            promote(&mut fake, &before, true).outcome,
            Outcome::RolledBack
        );
        assert_eq!(fake.writes, vec![Some("de-b".into()), None]);
        assert!(!fake.pending);
        assert!(!fake.last_good);
    }
    #[test]
    fn changed_network_after_apply_preserves_receipt_without_foreign_rollback() {
        let mut fake = Fake::new();
        fake.contexts = VecDeque::from([true, true, false, false]);
        let before = fake.observed.clone();
        assert_eq!(
            promote(&mut fake, &before, true).outcome,
            Outcome::Superseded
        );
        assert_eq!(fake.writes, vec![Some("de-b".into())]);
        assert!(fake.pending);
        assert!(!fake.last_good);
    }
    #[test]
    fn rollback_failure_retains_the_durable_pending_receipt() {
        let mut fake = Fake::new();
        fake.reachable = false;
        fake.rollback_fails = true;
        let before = fake.observed.clone();
        assert_eq!(
            promote(&mut fake, &before, true).outcome,
            Outcome::RollbackFailed
        );
        assert!(fake.pending);
        assert!(!fake.last_good);
    }
    #[test]
    fn expired_consent_cancels_queued_apply_and_restores_owned_changes() {
        let mut queued = Fake::new();
        queued.admissions = VecDeque::from([true, false]);
        let before = queued.observed.clone();
        assert_eq!(
            promote(&mut queued, &before, true).outcome,
            Outcome::Superseded
        );
        assert!(queued.writes.is_empty());
        assert!(!queued.pending);
        let mut applied = Fake::new();
        applied.admissions = VecDeque::from([true, true, false]);
        let before = applied.observed.clone();
        assert_eq!(
            promote(&mut applied, &before, true).outcome,
            Outcome::RolledBack
        );
        assert_eq!(
            applied.writes,
            vec![Some("de-b".into()), Some("de-a".into())]
        );
        assert!(!applied.last_good);
    }
    #[test]
    fn speed_pair_budget_is_reserved_together_and_expired_attempts_are_removed() {
        let rejected = budget_plan(&json!([100.0, 3699.0, 3800.0]), 3800.0, 3, 2).unwrap();
        assert!(!rejected.admitted);
        assert_eq!(rejected.attempts, vec![3699.0, 3800.0]);
        let admitted = budget_plan(&json!([100.0, 3699.0]), 3800.0, 3, 2).unwrap();
        assert!(admitted.admitted);
        assert_eq!(admitted.attempts.len(), 3);
        assert_eq!(admitted.next_slot_at, Some(7299.0));
    }
    #[test]
    fn healthy_maxspeed_never_substitutes_ping_for_missing_throughput() {
        let policy = group_policy(&json!({}), "bez-de", "auto-maxspeed").unwrap();
        let mut samples = vec![
            Sample {
                endpoint: "de-a".into(),
                reachable: true,
                latency_ms: Some(500),
                ..Default::default()
            },
            Sample {
                endpoint: "de-b".into(),
                reachable: true,
                latency_ms: Some(50),
                ..Default::default()
            },
        ];
        assert_eq!(proposed_target("de-a", &samples, &policy), None);
        samples[0].speed_mbps = Some(5.0);
        samples[1].speed_mbps = Some(10.0);
        assert_eq!(
            proposed_target("de-a", &samples, &policy),
            Some("de-b".into())
        );
    }

    #[test]
    fn sticky_claim_of_current_automatic_route_uses_verified_override_and_rollback() {
        let mut fake = Fake::new();
        fake.observed = SelectorObservation {
            override_tag: None,
            selected_tag: Some("de-a".into()),
        };
        let before = fake.observed.clone();
        let result = commit_selection(
            &mut fake,
            &decode_selector(&config()),
            &identity(),
            "bez-de",
            "de-a",
            &before,
            true,
        )
        .unwrap();
        assert_eq!(result.outcome, Outcome::Confirmed);
        assert_eq!(fake.writes, vec![Some("de-a".into())]);
        assert!(fake.last_good);
        let mut failed = Fake::new();
        failed.observed = before.clone();
        failed.reachable = false;
        let result = commit_selection(
            &mut failed,
            &decode_selector(&config()),
            &identity(),
            "bez-de",
            "de-a",
            &before,
            true,
        )
        .unwrap();
        assert_eq!(result.outcome, Outcome::RolledBack);
        assert_eq!(failed.writes, vec![Some("de-a".into()), None]);
        assert!(!failed.last_good);
    }
    #[test]
    fn initial_selection_requires_complete_explicit_empty_xray_readback() {
        // Captured from Xray 26.6.1 (94ffd50), both live bez-de and bez-ai-us.
        let empty = "  - Selecting Override:\n    1                 \n  - Selects:\n    1                 \n";
        assert_eq!(
            parse_observation(empty).unwrap(),
            SelectorObservation::default()
        );
        for malformed in [
            "  - Selecting Override:\n    1                 \n",
            "  - Selects:\n    1                 \n",
            "- Selecting Override:\n- Selects:\n",
            "- Selecting Override:\n 1\n- Selects:\n 2\n",
            "- Selecting Override:\n 1\n- Selects:\n 1\n 1 de-a\n",
            "- Selecting Override:\n 1\n- Selecting Override:\n 1\n- Selects:\n 1\n",
        ] {
            assert!(
                parse_observation(malformed).is_err(),
                "incomplete selector readback was admitted: {malformed:?}"
            );
        }
    }

    #[test]
    fn empty_selector_first_commit_including_fallback_winner_is_verified() {
        for target in ["de-a", "de-b"] {
            let mut fake = Fake::new();
            fake.observed = SelectorObservation::default();
            let before = fake.observed.clone();
            let result = commit_selection(
                &mut fake,
                &decode_selector(&config()),
                &identity(),
                "bez-de",
                target,
                &before,
                true,
            )
            .unwrap();
            assert_eq!(result.outcome, Outcome::Confirmed);
            assert_eq!(fake.writes, vec![Some(target.into())]);
            assert_eq!(
                result.observed.unwrap().override_tag.as_deref(),
                Some(target)
            );
            assert!(fake.last_good && !fake.pending);
        }
    }
    #[test]
    fn empty_selector_failed_postcheck_restores_empty_and_preserves_foreign_choice() {
        let mut fake = Fake::new();
        fake.observed = SelectorObservation::default();
        fake.reachable = false;
        let before = fake.observed.clone();
        let result = promote(&mut fake, &before, true);
        assert_eq!(result.outcome, Outcome::RolledBack);
        assert_eq!(fake.writes, vec![Some("de-b".into()), None]);
        assert_eq!(fake.observed, before);
        assert!(!fake.last_good && !fake.pending);

        let mut foreign = Fake::new();
        foreign.observed = SelectorObservation::default();
        foreign.foreign_after_apply = Some("de-a".into());
        let result = promote(&mut foreign, &before, true);
        assert_eq!(result.outcome, Outcome::Superseded);
        assert_eq!(foreign.writes, vec![Some("de-b".into())]);
        assert_eq!(foreign.observed.override_tag.as_deref(), Some("de-a"));
        assert!(!foreign.last_good);
    }
    #[test]
    fn empty_selector_cas_context_and_rpc_failure_never_write() {
        let before = SelectorObservation::default();
        let mut changed = Fake::new();
        assert_eq!(
            promote(&mut changed, &before, true).outcome,
            Outcome::Superseded
        );
        assert!(changed.writes.is_empty());

        let mut context = Fake::new();
        context.observed = before.clone();
        context.contexts = VecDeque::from([false]);
        assert_eq!(
            promote(&mut context, &before, true).outcome,
            Outcome::Superseded
        );
        assert!(context.writes.is_empty());

        let mut unavailable = Fake::new();
        unavailable.observed = before.clone();
        unavailable.read_failure = true;
        assert!(commit_selection(
            &mut unavailable,
            &decode_selector(&config()),
            &identity(),
            "bez-de",
            "de-b",
            &before,
            true
        )
        .is_err());
        assert!(unavailable.writes.is_empty() && !unavailable.pending);
        assert!(observed_active(
            &SelectorObservation {
                override_tag: Some("us-a".into()),
                selected_tag: None,
            },
            &configured_groups(&config())["bez-de"]
        )
        .is_err());
    }
    #[test]
    fn first_maxspeed_choice_requires_measured_throughput_and_policy_quality() {
        let mut policy = group_policy(&json!({}), "bez-de", "auto-maxspeed").unwrap();
        let mut samples = vec![
            Sample {
                endpoint: "de-a".into(),
                reachable: true,
                latency_ms: Some(50),
                ..Default::default()
            },
            Sample {
                endpoint: "de-b".into(),
                reachable: true,
                latency_ms: Some(100),
                ..Default::default()
            },
        ];
        assert_eq!(initial_target(&samples, &policy), None);
        samples[0].speed_mbps = Some(5.0);
        samples[1].speed_mbps = Some(10.0);
        assert_eq!(initial_target(&samples, &policy), Some("de-b".into()));
        policy.min_speed_mbps = Some(12.0);
        assert_eq!(initial_target(&samples, &policy), None);
        samples[1].speed_mbps = Some(f64::NAN);
        assert_eq!(initial_target(&samples, &policy), None);
        policy.min_speed_mbps = None;
        samples[0].reachable = false;
        assert_eq!(initial_target(&samples, &policy), None);
    }
    fn route(endpoint: &str, latency_ms: u32, speed_mbps: Option<f64>) -> Sample {
        Sample {
            endpoint: endpoint.into(),
            reachable: true,
            latency_ms: Some(latency_ms),
            speed_mbps,
            ..Default::default()
        }
    }
    #[test]
    fn balanced_auto_prefers_the_shorter_wait_over_raw_throughput() {
        let policy = group_policy(&json!({}), "bez-de", "auto-balanced").unwrap();
        assert_eq!(policy.strategy, Strategy::Balanced);
        // 900 Mbit/s that answers after 3 s loses to 40 Mbit/s that answers at once.
        let samples = vec![
            route("de-a", 3_000, Some(900.0)),
            route("de-b", 150, Some(40.0)),
        ];
        assert_eq!(initial_target(&samples, &policy), Some("de-b".into()));
        // With similar latency, throughput decides.
        let samples = vec![
            route("de-a", 300, Some(3.0)),
            route("de-b", 330, Some(60.0)),
        ];
        assert_eq!(initial_target(&samples, &policy), Some("de-b".into()));
        // A measured latency is enough to start; speed is optional.
        let samples = vec![route("de-a", 400, None), route("de-b", 200, None)];
        assert_eq!(initial_target(&samples, &policy), Some("de-b".into()));
    }
    #[test]
    fn balanced_auto_switches_only_for_a_clear_saving() {
        let policy = group_policy(&json!({}), "bez-de", "auto-balanced").unwrap();
        let close = vec![
            route("de-a", 300, Some(50.0)),
            route("de-b", 260, Some(55.0)),
        ];
        assert_eq!(proposed_target("de-a", &close, &policy), None);
        let clear = vec![
            route("de-a", 1_500, Some(50.0)),
            route("de-b", 250, Some(30.0)),
        ];
        assert_eq!(
            proposed_target("de-a", &clear, &policy),
            Some("de-b".into())
        );
    }
}

#[cfg(test)]
mod configurable_group_policy_tests {
    use super::*;
    fn context(id: &str, tag: &str, enabled: bool) -> Value {
        json!({"sites":{"sites":{},"groups":[{
            "id":id,"routingTag":tag,"name":"Configured service","enabled":enabled,
            "domains":["example.org"],"country":"auto","strategy":"maxspeed",
            "check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5
        }]}})
    }
    #[test]
    fn probe_policy_depends_on_configuration_and_excludes_disabled_groups() {
        let custom = group_policy(
            &context("research", "bez-research", true),
            "bez-research",
            "auto",
        )
        .unwrap();
        let historical = group_policy(
            &context("bez-ai-us", "bez-ai-us", true),
            "bez-ai-us",
            "auto",
        )
        .unwrap();
        assert_eq!(custom.witness, historical.witness);
        assert_eq!(custom.service, historical.service);
        assert_eq!(custom.strategy, Strategy::MaxSpeed);
        assert_eq!(custom.max_latency_ms, Some(850.0));
        assert_eq!(custom.min_speed_mbps, Some(5.0));
        assert!(group_policy(
            &context("research", "bez-research", false),
            "bez-research",
            "auto"
        )
        .is_err());
    }
    #[test]
    fn slow_current_route_is_not_promoted_when_no_candidate_meets_unchanged_rules() {
        let policy = group_policy(
            &context("research", "bez-research", true),
            "bez-research",
            "auto",
        )
        .unwrap();
        let slow = Sample {
            endpoint: "us-a".into(),
            reachable: true,
            latency_ms: Some(535),
            service_latency_ms: Some(467),
            speed_mbps: Some(1.36),
            ..Sample::default()
        };
        let alternative = Sample {
            endpoint: "us-b".into(),
            reachable: true,
            latency_ms: Some(1150),
            service_latency_ms: Some(1150),
            speed_mbps: Some(4.61),
            ..Sample::default()
        };
        assert_eq!(quality(&slow, &policy), Quality::Fail);
        assert_eq!(quality(&alternative, &policy), Quality::Fail);
        assert_eq!(
            proposed_target("us-a", &[slow.clone(), alternative], &policy),
            None
        );
        let qualified = Sample {
            endpoint: "de-good".into(),
            reachable: true,
            latency_ms: Some(350),
            service_latency_ms: Some(300),
            speed_mbps: Some(17.27),
            ..Sample::default()
        };
        assert_eq!(
            proposed_target("us-a", &[slow, qualified], &policy).as_deref(),
            Some("de-good")
        );
    }
}

#[cfg(test)]
mod sticky_selection_tests {
    use super::*;
    fn policy(sticky: bool) -> GroupPolicy {
        let mut group = json!({"id":"claude","name":"Claude","domains":["claude.ai"],"country":"us","strategy":"leastping","maxLatencyMs":2000,"minSpeedMbps":5});
        if sticky {
            group["selection"] = json!({"mode":"sticky","affinity":"egress-ip"});
        }
        group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-claude",
            "auto",
        )
        .unwrap()
    }
    fn sample(endpoint: &str, latency: u32, speed: Option<f64>) -> Sample {
        Sample {
            endpoint: endpoint.into(),
            reachable: true,
            latency_ms: Some(latency),
            speed_mbps: speed,
            ..Sample::default()
        }
    }
    #[test]
    fn sticky_catalog_preference_uses_bound_metadata_and_never_guesses_when_present() {
        let mut row = sample("us-hysteria2", 100, Some(20.0));
        row.route_catalog_present = true;
        assert_eq!(sample_country(&row), None);
        row.declared_exit_country = Some("DE".into());
        assert_eq!(sample_country(&row), Some(country::ExitCountry::De));
        row.endpoint = "custom-name".into();
        row.declared_exit_country = Some("US".into());
        assert_eq!(sample_country(&row), Some(country::ExitCountry::Us));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_country = Some("NL".into());
        row.egress_checked_at_unix_ms = Some(now_ms());
        assert_eq!(sample_country(&row), None);
        row.egress_country = Some("FI".into());
        assert_eq!(sample_country(&row), Some(country::ExitCountry::Fi));
        row.egress_checked_at_unix_ms = Some(now_ms().saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(sample_country(&row), Some(country::ExitCountry::Us));
    }
    #[test]
    fn sticky_initial_fallback_keeps_admission_hard_when_quality_is_degraded() {
        let mut p = policy(true);
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut ru = sample("us-hysteria2", 100, Some(50.0));
        ru.egress_ip = Some("8.8.8.8".parse().unwrap());
        ru.egress_country = Some("RU".into());
        ru.egress_checked_at_unix_ms = Some(now_ms());
        let de = Sample {
            endpoint: "de-hysteria2".into(),
            latency_ms: Some(2500),
            speed_mbps: Some(4.0),
            egress_country: Some("DE".into()),
            ..ru.clone()
        };
        let nl = Sample {
            endpoint: "custom-nl".into(),
            latency_ms: Some(2100),
            speed_mbps: Some(4.8),
            egress_country: Some("NL".into()),
            ..ru.clone()
        };
        assert_eq!(
            initial_target(&[ru.clone(), de.clone(), nl.clone()], &p).as_deref(),
            Some("custom-nl")
        );
        let healthy = Sample {
            endpoint: "de-healthy".into(),
            latency_ms: Some(1800),
            speed_mbps: Some(5.0),
            ..de
        };
        assert_eq!(
            initial_target(&[ru.clone(), nl, healthy.clone()], &p).as_deref(),
            Some("de-healthy")
        );
        assert_eq!(initial_target(&[ru], &p), None);
    }
    #[test]
    fn sticky_never_manages_an_egress_guard_balancer() {
        let config = json!({"outbounds":[{"tag":"route","protocol":"vless"}],
            "routing":{"rules":[{"balancerTag":"regular"},{"balancerTag":"bez-egress-guard-docs"}],
                "balancers":[{"tag":"regular","selector":["route"],"fallbackTag":"route"},
                    {"tag":"bez-egress-guard-docs","selector":["route"],"fallbackTag":"route"}]}});
        let groups = configured_groups(&config);
        assert!(groups.contains_key("regular"));
        assert!(!groups.contains_key("bez-egress-guard-docs"));
    }
    #[test]
    fn guarded_service_probe_waits_for_country_admission_even_on_private_canary() {
        let mut p = policy(true);
        p.allow_system = true;
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut row = sample("bez-system", 100, Some(20.0));
        assert!(!service_probe_admitted(&row, &p, false));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_country = Some("RU".into());
        row.egress_checked_at_unix_ms = Some(now_ms());
        assert!(!service_probe_admitted(&row, &p, false));
        assert!(!service_probe_admitted(&row, &p, true));
        row.egress_country = Some("NL".into());
        assert!(service_probe_admitted(&row, &p, false));
        row.endpoint = "us-hysteria2".into();
        row.egress_country = Some("RU".into());
        assert!(!service_probe_admitted(&row, &p, false));
        p.egress_guard = None;
        row.endpoint = "bez-system".into();
        row.egress_ip = None;
        row.egress_country = None;
        row.egress_checked_at_unix_ms = None;
        assert!(!service_probe_admitted(&row, &p, false));
        assert!(service_probe_admitted(&row, &p, true));
    }
    #[test]
    fn system_route_requires_opt_in_and_verified_egress_before_adoption() {
        let mut p = policy(true);
        p.allow_system = true;
        let mut system = sample("bez-system", 100, Some(20.0));
        assert_eq!(initial_target(&[system.clone()], &p), None);
        system.egress_ip = Some("8.8.8.8".parse().unwrap());
        system.egress_country = Some("NL".into());
        system.egress_checked_at_unix_ms = Some(now_ms());
        assert_eq!(
            initial_target(&[system.clone()], &p).as_deref(),
            Some("bez-system")
        );
        p.allow_system = false;
        assert_eq!(initial_target(&[system.clone()], &p), None);
        p.allow_system = true;
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        system.egress_country = Some("RU".into());
        assert_eq!(initial_target(&[system.clone()], &p), None);
        system.egress_country = Some("NL".into());
        system.egress_ip = Some("192.168.1.1".parse().unwrap());
        assert_eq!(initial_target(&[system.clone()], &p), None);
        system.egress_ip = Some("8.8.8.8".parse().unwrap());
        system.egress_checked_at_unix_ms = Some(now_ms().saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(initial_target(&[system.clone()], &p), None);
        system.egress_checked_at_unix_ms = Some(now_ms());
        let us = Sample {
            endpoint: "us-hysteria2".into(),
            egress_ip: Some("1.1.1.1".parse().unwrap()),
            egress_country: Some("US".into()),
            ..system.clone()
        };
        assert_eq!(proposed_target("bez-system", &[system, us], &p), None);
    }
    #[test]
    fn sticky_keeps_healthy_foreign_exit_without_us_failback_or_score_churn() {
        let samples = [
            sample("de-hysteria2", 1800, Some(5.5)),
            sample("us-hysteria2", 100, Some(50.0)),
        ];
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(true)),
            None
        );
        assert_eq!(
            initial_target(&samples, &policy(true)).as_deref(),
            Some("us-hysteria2")
        );
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(false)).as_deref(),
            Some("us-hysteria2")
        );
    }
    #[test]
    fn sticky_accepts_quality_boundaries_and_switches_only_beyond_them() {
        let p = policy(true);
        assert_eq!(
            quality(&sample("us-hysteria2", 2000, Some(5.0)), &p),
            Quality::Pass
        );
        assert_eq!(
            quality(&sample("us-hysteria2", 2001, Some(5.0)), &p),
            Quality::Fail
        );
        assert_eq!(
            quality(&sample("us-hysteria2", 2000, Some(4.99)), &p),
            Quality::Fail
        );
        let samples = [
            sample("us-hysteria2", 2001, Some(5.0)),
            sample("de-hysteria2", 100, Some(10.0)),
        ];
        assert_eq!(
            proposed_target("us-hysteria2", &samples, &p).as_deref(),
            Some("de-hysteria2")
        );
    }
    #[test]
    fn sticky_does_not_interpret_missing_throughput_as_failure() {
        let samples = [
            sample("de-hysteria2", 1500, None),
            sample("us-hysteria2", 100, Some(50.0)),
        ];
        assert_eq!(quality(&samples[0], &policy(true)), Quality::Unknown);
        assert_eq!(
            proposed_target("de-hysteria2", &samples, &policy(true)),
            None
        );
    }
    #[test]
    fn configured_country_guard_rejects_unobserved_candidate_even_with_us_tag() {
        let group = json!({"id":"claude","name":"Claude","domains":["claude.ai"],"country":"us","strategy":"leastping","selection":{"mode":"sticky","affinity":"egress-ip"},"egressGuard":{"denyCountries":["RU"],"unknown":"block"}});
        let p = group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-claude",
            "auto",
        )
        .unwrap();
        assert_eq!(
            initial_target(&[sample("us-hysteria2", 100, Some(20.0))], &p),
            None
        );
    }
    #[test]
    fn claude_has_an_independent_configurable_service_probe() {
        let group = json!({"id":"docs","name":"Docs","domains":["claude.ai"],"country":"auto","strategy":"leastping","check":"claude"});
        let p = group_policy(
            &json!({"sites":{"groups":[group]}}),
            "bez-user-docs",
            "auto",
        )
        .unwrap();
        assert!(p.witness.url.contains("anthropic.com"));
        assert!(p.service.unwrap().url.contains("claude.ai"));
    }
    #[test]
    fn sticky_prefers_fresh_same_ip_transport_before_a_new_us_exit() {
        let p = policy(true);
        let mut current = sample("de-hysteria2", 2500, Some(3.0));
        current.egress_ip = Some("8.8.8.8".parse().unwrap());
        current.egress_country = Some("DE".into());
        current.egress_checked_at_unix_ms = Some(now_ms());
        let mut same = sample("de-other", 1500, Some(6.0));
        same.egress_ip = current.egress_ip;
        same.egress_country = Some("DE".into());
        same.egress_checked_at_unix_ms = Some(now_ms());
        let mut us = sample("us-hysteria2", 100, Some(50.0));
        us.egress_ip = Some("1.1.1.1".parse().unwrap());
        us.egress_country = Some("US".into());
        us.egress_checked_at_unix_ms = Some(now_ms());
        assert_eq!(
            proposed_target(
                &current.endpoint,
                &[current.clone(), same.clone(), us.clone()],
                &p
            )
            .as_deref(),
            Some("de-other")
        );
        same.egress_checked_at_unix_ms = Some(now_ms().saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert_eq!(
            proposed_target(&current.endpoint, &[current.clone(), same, us], &p).as_deref(),
            Some("us-hysteria2")
        );
    }
    #[test]
    fn sticky_guard_blocks_ru_unknown_and_stale_but_adopts_any_fresh_foreign_exit() {
        let mut p = policy(true);
        p.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        let mut row = sample("us-hysteria2", 100, Some(50.0));
        row.egress_ip = Some("8.8.8.8".parse().unwrap());
        row.egress_checked_at_unix_ms = Some(now_ms());
        for code in ["RU", "XX", "ZZ", ""] {
            row.egress_country = Some(code.into());
            assert!(!egress_admitted(&row, &p), "{code}");
        }
        row.egress_country = Some("NL".into());
        assert!(egress_admitted(&row, &p));
        let alternative = Sample {
            endpoint: "us-other".into(),
            egress_country: Some("US".into()),
            egress_ip: Some("1.1.1.1".parse().unwrap()),
            ..row.clone()
        };
        assert_eq!(
            proposed_target(&row.endpoint, &[row.clone(), alternative], &p),
            None
        );
        row.egress_checked_at_unix_ms = Some(now_ms().saturating_sub(EGRESS_MAX_AGE_MS + 1));
        assert!(!egress_admitted(&row, &p));
    }
    #[test]
    fn generic_guard_checks_exit_ip_before_selection_service_probe_and_sticky_reuse() {
        let mut p = policy(true);
        p.country = None;
        p.allow_system = true;
        p.egress_guard = Some(serde_json::from_value(json!({
            "denyCountries": ["JP", "CN"], "denyIps": ["8.8.8.0/24", "2001:4860::/32"], "unknown": "block"
        })).unwrap());
        for endpoint in ["de-hysteria2", "bez-system"] {
            let mut denied = sample(endpoint, 100, Some(50.0));
            denied.egress_ip = Some("8.8.8.8".parse().unwrap());
            denied.egress_country = Some("FI".into());
            denied.egress_checked_at_unix_ms = Some(now_ms());
            let mut allowed = denied.clone();
            allowed.endpoint = "fi-allowed".into();
            allowed.egress_ip = Some("1.1.1.1".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p), "{endpoint}");
            assert!(!service_probe_admitted(&denied, &p, false), "{endpoint}");
            assert!(!service_probe_admitted(&denied, &p, true), "{endpoint}");
            assert_eq!(
                initial_target(&[denied.clone(), allowed.clone()], &p).as_deref(),
                Some("fi-allowed")
            );
            assert_eq!(
                proposed_target(endpoint, &[denied.clone(), allowed.clone()], &p).as_deref(),
                Some("fi-allowed")
            );
            denied.egress_ip = Some("::ffff:8.8.8.8".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p));
            denied.egress_ip = Some("2001:4860:1234::1".parse().unwrap());
            assert!(!candidate_admitted(&denied, &p));
            denied.egress_ip = Some("1.1.1.1".parse().unwrap());
            assert!(candidate_admitted(&denied, &p));
            assert!(service_probe_admitted(&denied, &p, true));
            denied.egress_country = Some("JP".into());
            assert!(!candidate_admitted(&denied, &p));
        }
    }
}

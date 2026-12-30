//! Scoped background recovery. Plans use the shared selector and reducer;
//! the live adapter owns observations, receipts and narrowly scoped Xray effects.
use super::*;
use bez_core::control::{self, Event, Measured, Outcome, Switch};
use bez_core::policy::exit_country as country;
use bez_core::route_choice::{
    candidate_admitted, egress_admitted, fresh_egress_ip, group_policy, quality, sample_country,
    service_probe_admitted, GroupPolicy, GroupRound, Quality, Sample,
};
use bez_core::route_gain::after_switch;
use bez_domain::macos_reducer::Strategy;
use bez_platform::runtime_update::hash_bytes;
use bez_runtime::macos_selector::{self as selector, SelectorConfigInput, SelectorObservation};
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

mod decisions;
mod engine;
mod first_pick;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) mod home_gateway;
pub(super) use first_pick::choices;
pub(super) use first_pick::pick as first_pick;
#[cfg(target_os = "android")]
pub(super) use first_pick::Choices;
pub(super) mod live;
mod probing;
mod speed;
pub(super) fn step(round: &Value, manual: bool, guard: &dyn Fn() -> bool) -> Result<Value> {
    live::step(round, manual, guard)
}

pub(super) fn diagnostic_speed(endpoint: &str) -> Result<Value> {
    live::diagnostic_speed(endpoint)
}

pub(super) fn selected_route(root: &Path, group: &str) -> Result<Option<String>> {
    Ok(engine::observe(root, group)?.effective_tag(None))
}

/// Moves one selector of the running engine, by the wish of a person.
pub(super) fn select(root: &Path, group: &str, server: &str) -> Result<()> {
    engine::select(root, group, Some(server))
}

pub(super) fn check_decisions(root: &Path, file: Option<&Path>) -> Result<String> {
    decisions::check(root, file).map(|report| format!("{report:#}\n"))
}

pub(super) fn quick_group_probe_plan() -> Result<Value> {
    live::quick_group_probe_plan()
}

const JOURNAL: &str = "native-autoheal-pending.json";
const LAST_GOOD: &str = "native-autoheal-last-good.json";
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
/// The servers a group may take. A group behind an egress guard is named by no
/// rule, the rules name the guard, so `configured_groups` can leave it out.
pub(super) fn members_of(config: &Value, group: &str) -> Vec<String> {
    selector::auto_groups(&decode_selector(config), false)
        .remove(group)
        .unwrap_or_default()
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
}

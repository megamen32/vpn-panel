//! Telegram readiness policy for the existing gateway adapter.
//!
//! This module has no cadence, persistence, network, selector, or restart effects.
//! The caller supplies one immutable observation snapshot and applies the returned
//! selection only to new connections. The adapter owns spaced two-DC probe rounds
//! and resets the success streak after failure, expiry, or context changes.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_CANDIDATES: usize = 1024;
pub const MAX_CHOICES: usize = 5;
pub const MAX_GEO_AGE_MS: u64 = 1_800_000;
pub const MAX_PROTOCOL_AGE_MS: u64 = 180_000;
pub const REQUIRED_PROTOCOL_SUCCESSES: u8 = 2;
const MAX_ID_BYTES: usize = 128;
// Match the gateway's verified country catalog. Unknown and special provider
// labels must not be interpreted as a known non-Russian exit.
const ISO_COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramCandidate {
    pub id: String,
    pub tier: u16,
    pub geo_ok: bool,
    pub country: Option<String>,
    pub geo_checked_at_ms: Option<u64>,
    pub protocol_ok: bool,
    pub protocol_checked_at_ms: Option<u64>,
    pub protocol_success_streak: u8,
    pub latency_ms: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramPlanRequest {
    pub schema_version: u16,
    pub now_ms: u64,
    pub current: Option<String>,
    pub candidates: Vec<TelegramCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionReason {
    HoldHealthy,
    InitialSelection,
    Failover,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramPlan {
    pub schema_version: u16,
    pub selected: Option<String>,
    /// Ordered, verified choices for new Telegram connections; selected is first.
    pub eligible: Vec<String>,
    pub reason: SelectionReason,
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum TelegramPlanError {
    #[error("unsupported Telegram plan schema version")]
    SchemaVersion,
    #[error("Telegram plan requires a positive current timestamp")]
    InvalidNow,
    #[error("too many Telegram candidates")]
    TooManyCandidates,
    #[error("invalid Telegram candidate identifier")]
    InvalidIdentifier,
    #[error("duplicate Telegram candidate identifier")]
    DuplicateIdentifier,
}

/// Plan only Telegram routing. It neither edits the supplied geo observations nor
/// returns an instruction to restart the gateway when upstreams are unavailable.
pub fn plan(request: &TelegramPlanRequest) -> Result<TelegramPlan, TelegramPlanError> {
    if request.schema_version != SCHEMA_VERSION {
        return Err(TelegramPlanError::SchemaVersion);
    }
    if request.now_ms == 0 {
        return Err(TelegramPlanError::InvalidNow);
    }
    if request.candidates.len() > MAX_CANDIDATES {
        return Err(TelegramPlanError::TooManyCandidates);
    }
    if request.current.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(TelegramPlanError::InvalidIdentifier);
    }
    let mut ids = BTreeSet::new();
    for candidate in &request.candidates {
        if !valid_id(&candidate.id) {
            return Err(TelegramPlanError::InvalidIdentifier);
        }
        if !ids.insert(candidate.id.as_str()) {
            return Err(TelegramPlanError::DuplicateIdentifier);
        }
    }

    let mut eligible = request
        .candidates
        .iter()
        .filter(|candidate| qualified(candidate, request.now_ms))
        .collect::<Vec<_>>();
    eligible.sort_by(|left, right| {
        left.tier
            .cmp(&right.tier)
            .then_with(|| {
                // Qualification guarantees finite, nonnegative latency. Treat
                // positive and negative zero as equal observations.
                left.latency_ms
                    .unwrap_or(f64::MAX)
                    .max(0.0)
                    .total_cmp(&right.latency_ms.unwrap_or(f64::MAX).max(0.0))
            })
            .then_with(|| left.id.cmp(&right.id))
    });
    let held = request.current.as_deref().and_then(|current| {
        eligible
            .iter()
            .position(|candidate| candidate.id == current)
    });
    if let Some(position) = held {
        let current = eligible.remove(position);
        eligible.insert(0, current);
    }
    let eligible = eligible
        .into_iter()
        .take(MAX_CHOICES)
        .map(|candidate| candidate.id.clone())
        .collect::<Vec<_>>();
    let selected = eligible.first().cloned();
    let reason = match (&selected, held, &request.current) {
        (None, _, _) => SelectionReason::Unavailable,
        (Some(_), Some(_), _) => SelectionReason::HoldHealthy,
        (Some(_), None, Some(_)) => SelectionReason::Failover,
        (Some(_), None, None) => SelectionReason::InitialSelection,
    };
    Ok(TelegramPlan {
        schema_version: SCHEMA_VERSION,
        selected,
        eligible,
        reason,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES && id.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn fresh(observed_at_ms: Option<u64>, now_ms: u64, max_age_ms: u64) -> bool {
    observed_at_ms
        .filter(|observed| *observed > 0)
        .and_then(|observed| now_ms.checked_sub(observed))
        .is_some_and(|age| age <= max_age_ms)
}

pub(crate) fn is_known_country(country: &str) -> bool {
    ISO_COUNTRIES
        .split_ascii_whitespace()
        .any(|known| known == country)
}

fn qualified(candidate: &TelegramCandidate, now_ms: u64) -> bool {
    candidate.geo_ok
        && candidate.protocol_ok
        && candidate.protocol_success_streak >= REQUIRED_PROTOCOL_SUCCESSES
        && candidate
            .country
            .as_deref()
            .is_some_and(|country| country != "RU" && is_known_country(country))
        && fresh(candidate.geo_checked_at_ms, now_ms, MAX_GEO_AGE_MS)
        && fresh(
            candidate.protocol_checked_at_ms,
            now_ms,
            MAX_PROTOCOL_AGE_MS,
        )
        && candidate
            .latency_ms
            .is_some_and(|latency| latency.is_finite() && latency >= 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 2_000_000;

    fn candidate(id: &str, tier: u16, latency: f64) -> TelegramCandidate {
        TelegramCandidate {
            id: id.into(),
            tier,
            geo_ok: true,
            country: Some("FI".into()),
            geo_checked_at_ms: Some(NOW - 1000),
            protocol_ok: true,
            protocol_checked_at_ms: Some(NOW - 1000),
            protocol_success_streak: 2,
            latency_ms: Some(latency),
        }
    }

    fn request(current: Option<&str>, candidates: Vec<TelegramCandidate>) -> TelegramPlanRequest {
        TelegramPlanRequest {
            schema_version: SCHEMA_VERSION,
            now_ms: NOW,
            current: current.map(str::to_owned),
            candidates,
        }
    }

    #[test]
    fn holds_healthy_current_despite_faster_or_lower_tier_candidates() {
        let input = request(
            Some("active"),
            vec![candidate("faster", 0, 10.0), candidate("active", 2, 900.0)],
        );
        assert_eq!(
            plan(&input).unwrap(),
            TelegramPlan {
                schema_version: 1,
                selected: Some("active".into()),
                eligible: vec!["active".into(), "faster".into()],
                reason: SelectionReason::HoldHealthy,
            }
        );
    }

    #[test]
    fn protocol_failure_selects_reserve_without_changing_geo_observations() {
        let mut active = candidate("active", 0, 10.0);
        active.protocol_ok = false;
        let input = request(Some("active"), vec![active, candidate("reserve", 1, 200.0)]);
        let before = input.clone();
        let result = plan(&input).unwrap();
        assert_eq!(result.selected.as_deref(), Some("reserve"));
        assert_eq!(result.eligible, vec!["reserve"]);
        assert_eq!(result.reason, SelectionReason::Failover);
        assert_eq!(input, before);
        assert!(input.candidates[0].geo_ok);
    }

    #[test]
    fn orders_initial_selection_by_tier_latency_and_id_not_input_order() {
        let mut input = request(
            None,
            vec![
                candidate("d", 1, 1.0),
                candidate("c", 0, 50.0),
                candidate("b", 0, 20.0),
                candidate("a", 0, 20.0),
            ],
        );
        let expected = plan(&input).unwrap();
        input.candidates.reverse();
        assert_eq!(plan(&input).unwrap(), expected);
        assert_eq!(expected.selected.as_deref(), Some("a"));
        assert_eq!(expected.eligible, vec!["a", "b", "c", "d"]);
        assert_eq!(expected.reason, SelectionReason::InitialSelection);
    }

    #[test]
    fn caps_choices_and_preserves_a_healthy_current_outside_top_five() {
        let candidates = (0..20)
            .map(|index| candidate(&format!("exit-{index:02}"), 0, index as f64))
            .collect();
        let result = plan(&request(Some("exit-19"), candidates)).unwrap();
        assert_eq!(result.selected.as_deref(), Some("exit-19"));
        assert_eq!(
            result.eligible,
            vec!["exit-19", "exit-00", "exit-01", "exit-02", "exit-03"]
        );
    }

    #[test]
    fn two_successful_aggregate_rounds_are_required_for_every_selection() {
        let mut one_success = candidate("active", 0, 10.0);
        one_success.protocol_success_streak = 1;
        let result = plan(&request(Some("active"), vec![one_success])).unwrap();
        assert_eq!(result.selected, None);
        assert!(result.eligible.is_empty());
        assert_eq!(result.reason, SelectionReason::Unavailable);
    }

    #[test]
    fn accepts_freshness_boundary_and_rejects_one_millisecond_older() {
        let mut value = candidate("exit", 0, 10.0);
        value.geo_checked_at_ms = Some(NOW - MAX_GEO_AGE_MS);
        value.protocol_checked_at_ms = Some(NOW - MAX_PROTOCOL_AGE_MS);
        assert_eq!(
            plan(&request(None, vec![value.clone()]))
                .unwrap()
                .selected
                .as_deref(),
            Some("exit")
        );
        value.geo_checked_at_ms = Some(NOW - MAX_GEO_AGE_MS - 1);
        assert_eq!(
            plan(&request(None, vec![value.clone()])).unwrap().selected,
            None
        );
        value.geo_checked_at_ms = Some(NOW);
        value.protocol_checked_at_ms = Some(NOW - MAX_PROTOCOL_AGE_MS - 1);
        assert_eq!(plan(&request(None, vec![value])).unwrap().selected, None);
    }

    #[test]
    fn missing_zero_and_future_evidence_never_qualifies() {
        for checked in [None, Some(0), Some(NOW + 1), Some(u64::MAX)] {
            let mut value = candidate("exit", 0, 10.0);
            value.geo_checked_at_ms = checked;
            assert_eq!(plan(&request(None, vec![value])).unwrap().selected, None);
            let mut value = candidate("exit", 0, 10.0);
            value.protocol_checked_at_ms = checked;
            assert_eq!(plan(&request(None, vec![value])).unwrap().selected, None);
        }
    }

    #[test]
    fn invalid_latency_is_excluded_without_poisoning_healthy_reserves() {
        for latency in [
            None,
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(f64::NEG_INFINITY),
        ] {
            let mut value = candidate("bad", 0, 10.0);
            value.latency_ms = latency;
            let result = plan(&request(None, vec![value, candidate("good", 1, 40.0)])).unwrap();
            assert_eq!(result.eligible, vec!["good"]);
        }
    }

    #[test]
    fn accepts_valid_non_ru_world_countries_and_rejects_unknown_countries() {
        for code in ["DE", "FI", "US", "JP", "BR", "ZA", "AX", "BQ"] {
            let mut value = candidate("exit", 0, 0.0);
            value.country = Some(code.into());
            assert_eq!(
                plan(&request(None, vec![value]))
                    .unwrap()
                    .selected
                    .as_deref(),
                Some("exit")
            );
        }
        for code in [
            None,
            Some("RU"),
            Some("XX"),
            Some("ZZ"),
            Some("T1"),
            Some("fi"),
            Some(" FI"),
            Some("FIN"),
            Some(""),
        ] {
            let mut value = candidate("exit", 0, 10.0);
            value.country = code.map(str::to_owned);
            assert_eq!(plan(&request(None, vec![value])).unwrap().selected, None);
        }
    }

    #[test]
    fn failed_geo_is_not_replaced_by_a_successful_protocol_probe() {
        let mut value = candidate("exit", 0, 10.0);
        value.geo_ok = false;
        assert_eq!(plan(&request(None, vec![value])).unwrap().selected, None);
    }

    #[test]
    fn unavailable_snapshot_returns_no_verified_selection_or_restart_effect() {
        let mut value = candidate("active", 0, 10.0);
        value.protocol_ok = false;
        let result = plan(&request(Some("active"), vec![value])).unwrap();
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({"schema_version":1,"selected":null,"eligible":[],"reason":"unavailable"})
        );
    }

    #[test]
    fn removed_current_fails_over_to_a_verified_reserve() {
        let result = plan(&request(
            Some("removed"),
            vec![candidate("reserve", 0, 10.0)],
        ))
        .unwrap();
        assert_eq!(result.selected.as_deref(), Some("reserve"));
        assert_eq!(result.reason, SelectionReason::Failover);
    }

    #[test]
    fn duplicate_identifiers_fail_closed_even_when_observations_disagree() {
        let mut bad = candidate("same", 0, 10.0);
        bad.protocol_ok = false;
        assert_eq!(
            plan(&request(None, vec![candidate("same", 0, 10.0), bad])),
            Err(TelegramPlanError::DuplicateIdentifier)
        );
    }

    #[test]
    fn invalid_identifiers_and_current_are_rejected() {
        for id in [
            "".to_owned(),
            "white space".into(),
            "line\nbreak".into(),
            "nonascii-é".into(),
            "x".repeat(MAX_ID_BYTES + 1),
        ] {
            assert_eq!(
                plan(&request(None, vec![candidate(&id, 0, 10.0)])),
                Err(TelegramPlanError::InvalidIdentifier)
            );
            assert_eq!(
                plan(&request(Some(&id), vec![])),
                Err(TelegramPlanError::InvalidIdentifier)
            );
        }
    }

    #[test]
    fn input_limits_and_schema_are_enforced() {
        let mut input = request(None, vec![]);
        input.schema_version = 2;
        assert_eq!(plan(&input), Err(TelegramPlanError::SchemaVersion));
        input.schema_version = 1;
        input.now_ms = 0;
        assert_eq!(plan(&input), Err(TelegramPlanError::InvalidNow));
        input.now_ms = NOW;
        input.candidates = (0..=MAX_CANDIDATES)
            .map(|i| candidate(&format!("exit-{i}"), 0, 1.0))
            .collect();
        assert_eq!(plan(&input), Err(TelegramPlanError::TooManyCandidates));
    }

    #[test]
    fn wire_contract_rejects_unknown_fields_and_invalid_numeric_types() {
        let input = request(None, vec![candidate("exit", 0, 10.0)]);
        let mut wire = serde_json::to_value(input).unwrap();
        wire["candidates"][0]["protocol_checked_at_ms"] = serde_json::json!("bad");
        assert!(serde_json::from_value::<TelegramPlanRequest>(wire).is_err());
        let mut wire = serde_json::to_value(request(None, vec![])).unwrap();
        wire["restart"] = serde_json::json!(true);
        assert!(serde_json::from_value::<TelegramPlanRequest>(wire).is_err());
    }
}

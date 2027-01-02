//! One rule chooses the server on the client and on the home gateway. The
//! same recorded measurements go through the client, the regional planner and
//! the OpenAI planner; the three move in the same rounds or the test fails.
use bez_core::control::{advance, initial, Event, Measured, Outcome, Switch};
use bez_core::route_choice::{group_policy, GroupRound, Sample};
use bez_core::selector::SelectorObservation;
use bez_domain::infrastructure::{
    plan as regional_plan, InfrastructurePlan, InfrastructurePlanRequest, RegionalCandidate,
    RegionalPolicy, RegionalRequest,
};
use bez_domain::openai::{
    plan as openai_plan, OpenAiAction, OpenAiCandidate, OpenAiEffectResult, OpenAiFamily,
    OpenAiPlanRequest,
};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// A round index and the lane moved to in it.
type Move = (usize, String);

#[derive(Deserialize)]
struct Fixture {
    series: Vec<Series>,
}

#[derive(Deserialize)]
struct Series {
    name: String,
    sticky: bool,
    start: Option<String>,
    rounds: Vec<Round>,
    moves: Vec<Move>,
    #[serde(rename = "moves_as_ordinary")]
    moves_as_ordinary: Option<Vec<Move>>,
    #[serde(rename = "moves_as_kept")]
    moves_as_kept: Option<Vec<Move>>,
}

#[derive(Deserialize)]
struct Round {
    at: u64,
    /// `[answers, answer time]`; a lane missing from the round was not measured.
    lanes: BTreeMap<String, (Option<bool>, Option<u32>)>,
}

impl Series {
    /// The moves of this series under the kept-address rule or the ordinary one.
    fn moves_under(&self, kept: bool) -> &[Move] {
        if kept == self.sticky {
            &self.moves
        } else if kept {
            self.moves_as_kept.as_deref().unwrap_or(&self.moves)
        } else {
            self.moves_as_ordinary.as_deref().unwrap_or(&self.moves)
        }
    }

    fn lanes(&self) -> Vec<String> {
        self.rounds
            .iter()
            .flat_map(|round| round.lanes.keys().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("same-choice.json")).unwrap()
}

fn round_time(round: &Round) -> u64 {
    1_800_000_000_000 + round.at
}

/// What a lane answered in a round: whether it answers, when it was measured
/// and how long it took. A lane missing from the round gave no answer.
fn answer(round: &Round, lane: &str, now_ms: u64) -> (Option<bool>, Option<u64>, Option<u32>) {
    match round.lanes.get(lane) {
        Some((ok, ms)) => (*ok, Some(now_ms), *ms),
        None => (None, None, None),
    }
}

/// The client: the answer time is what is compared, so the group asks for the
/// shortest answer. The caller carries out every move at once and confirms it.
fn client(series: &Series, sticky: bool) -> Vec<Move> {
    let mode = if sticky { "sticky" } else { "adaptive" };
    let groups = json!({"sites":{"groups":[{
        "id":"g","name":"G","domains":["example.com"],"country":"auto","strategy":"leastping",
        "selection":{"mode":mode,"affinity":"egress-ip"}}]}});
    let policy = group_policy(&groups, "bez-user-g", "auto").unwrap();
    let mut state = initial();
    let mut active = series.start.clone();
    let mut moves = Vec::new();
    for (index, round) in series.rounds.iter().enumerate() {
        let at_ms = round_time(round);
        let samples = round
            .lanes
            .iter()
            .map(|(lane, (answers, ms))| Sample {
                endpoint: lane.clone(),
                reachable: *answers == Some(true),
                latency_ms: *ms,
                checked_at_unix_ms: at_ms,
                route_catalog_present: true,
                ..Sample::default()
            })
            .collect::<Vec<_>>();
        let event = Event::Measured {
            at_ms,
            groups: vec![Measured {
                round: GroupRound {
                    group: "bez-user-g".into(),
                    observed: SelectorObservation {
                        override_tag: active.clone(),
                        selected_tag: None,
                    },
                    active: active.clone(),
                    pending_candidate: None,
                    policy: policy.clone(),
                    endpoints: samples.iter().map(|row| row.endpoint.clone()).collect(),
                },
                samples,
            }],
        };
        let step = advance(&state, &event).unwrap();
        state = step.state;
        for switch in step.switches {
            let Switch { target, .. } = &switch;
            moves.push((index, target.clone()));
            active = Some(target.clone());
            let done = Event::Switched {
                at_ms,
                switch,
                outcome: Outcome::Confirmed,
                observed: active.clone(),
            };
            state = advance(&state, &done).unwrap().state;
        }
    }
    moves
}

/// The regional planner of the gateway. A lane that was not measured is a
/// candidate without an answer. The caller reports the route in use and
/// carries the saved state from round to round.
fn regional(series: &Series, sticky: bool) -> Vec<Move> {
    let mut current = series.start.clone();
    let mut state = None;
    let mut moves = Vec::new();
    for (index, round) in series.rounds.iter().enumerate() {
        let now_ms = round_time(round);
        let candidates = series
            .lanes()
            .into_iter()
            .map(|id| {
                let (ok, checked_at_ms, latency_ms) = answer(round, &id, now_ms);
                RegionalCandidate {
                    id,
                    ok,
                    checked_at_ms,
                    latency_ms,
                    speed_mbps: None,
                    speed_ceiling_mbps: None,
                    country: None,
                    tier: 0,
                }
            })
            .collect();
        let request = RegionalRequest {
            schema_version: 1,
            now_ms,
            context: "same-choice".into(),
            current: current.clone(),
            candidates,
            policy: RegionalPolicy {
                sticky,
                ..RegionalPolicy::default()
            },
            state,
        };
        let InfrastructurePlan::Regional(plan) =
            regional_plan(&InfrastructurePlanRequest::Regional(request)).unwrap()
        else {
            unreachable!("a regional request gets a regional plan")
        };
        if let Some(target) = plan.target {
            moves.push((index, target.clone()));
            current = Some(target);
        }
        state = Some(plan.state);
    }
    moves
}

/// The OpenAI planner of the gateway. It keeps its address, whatever the
/// series says. After every move the caller reports at once what the selector
/// shows, in the same round, as the adapter on the gateway does.
fn openai(series: &Series) -> Vec<Move> {
    let mut current = series.start.clone();
    let mut state = None;
    let mut moves = Vec::new();
    for (index, round) in series.rounds.iter().enumerate() {
        let now_ms = round_time(round);
        let candidates: Vec<OpenAiCandidate> = series
            .lanes()
            .into_iter()
            .map(|id| {
                let (ok, checked_at_ms, latency_ms) = answer(round, &id, now_ms);
                OpenAiCandidate {
                    id,
                    ok,
                    checked_at_ms,
                    latency_ms,
                    confirmed: false,
                    country: "unknown".into(),
                    country_checked_at_ms: None,
                }
            })
            .collect();
        let ask = |current: &Option<String>, state, effect_result| {
            openai_plan(&OpenAiPlanRequest {
                family: OpenAiFamily::OpenAiRoute,
                schema_version: 1,
                now_ms,
                context: "same-choice".into(),
                current: current.clone(),
                candidates: candidates.clone(),
                topology_valid: true,
                state,
                effect_result,
            })
            .unwrap()
        };
        let mut plan = ask(&current, state, None);
        if plan.action == OpenAiAction::Select {
            let target = plan.target.clone().expect("a select names its target");
            moves.push((index, target.clone()));
            current = Some(target.clone());
            let readback = ask(
                &current,
                Some(plan.state),
                Some(OpenAiEffectResult {
                    target,
                    actual: current.clone(),
                    generation_matches: true,
                    ok: Some(true),
                    confirmed: false,
                    checked_at_ms: Some(now_ms),
                }),
            );
            assert_eq!(
                readback.action,
                OpenAiAction::Hold,
                "{}: round {index} is confirmed by the selector",
                series.name
            );
            plan = readback;
        }
        state = Some(plan.state);
    }
    moves
}

#[test]
fn the_client_follows_the_rule_of_recorded_measurements() {
    for series in fixture().series {
        for kept in [true, false] {
            assert_eq!(
                client(&series, kept),
                series.moves_under(kept),
                "{}: client, {} rule",
                series.name,
                rule(kept)
            );
        }
    }
}

#[test]
fn the_regional_planner_follows_the_rule_of_recorded_measurements() {
    for series in fixture().series {
        for kept in [true, false] {
            assert_eq!(
                regional(&series, kept),
                series.moves_under(kept),
                "{}: regional planner, {} rule",
                series.name,
                rule(kept)
            );
        }
    }
}

#[test]
fn the_openai_planner_keeps_its_address_like_the_client() {
    for series in fixture().series {
        assert_eq!(
            openai(&series),
            series.moves_under(true),
            "{}: OpenAI planner",
            series.name
        );
    }
}

fn rule(kept: bool) -> &'static str {
    if kept {
        "kept-address"
    } else {
        "ordinary"
    }
}

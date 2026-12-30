//! These protect the balance: a slow server is left, a small difference does
//! not cost the person the address, and every outcome is explained.
use super::*;
use crate::control::{advance, initial, Event, Measured, Outcome, Step};
use crate::route_choice::{group_policy, proposed_target, GroupRound};
use crate::selector::SelectorObservation;
use bez_domain::macos_reducer::ReducerState as State;
use serde_json::json;

const NOW: u64 = 1_800_000_000_000;

fn policy(strategy: &str, mode: &str, gain: Option<u16>) -> GroupPolicy {
    let mut selection = json!({"mode":mode,"affinity":"egress-ip"});
    if let Some(gain) = gain {
        selection["switchGainPercent"] = json!(gain);
    }
    let groups = json!({"sites":{"groups":[{"id":"g","name":"G","domains":["example.com"],
        "country":"auto","strategy":strategy,"selection":selection}]}});
    group_policy(&groups, "bez-user-g", "auto").unwrap()
}
fn row(endpoint: &str, country: &str, ms: u32, mbps: f64) -> Sample {
    Sample {
        endpoint: endpoint.into(),
        reachable: true,
        latency_ms: Some(ms),
        speed_mbps: Some(mbps),
        checked_at_unix_ms: NOW,
        route_catalog_present: true,
        declared_exit_country: Some(country.into()),
        ..Sample::default()
    }
}
/// Measured on a Mac on 30.12.2026, while the kept server was slow.
fn that_night() -> [Sample; 3] {
    [
        row("us", "US", 1900, 0.4),
        row("de", "DE", 490, 30.0),
        row("fi", "FI", 580, 39.0),
    ]
}

#[test]
fn a_kept_server_is_left_when_it_became_several_times_slower() {
    for strategy in ["maxspeed", "leastping", "balanced"] {
        let policy = policy(strategy, "sticky", None);
        let target = proposed_target("us", &that_night(), &policy, NOW);
        assert!(target.is_some(), "{strategy}");
        let why = explain(Some("us"), target.as_deref(), &that_night(), &policy, NOW);
        assert_eq!(why.code, "too-slow");
        assert!(
            why.text.contains("США") && why.text.contains("0,4 Мбит/с"),
            "{}",
            why.text
        );
    }
}

#[test]
fn a_kept_server_stays_when_another_is_only_somewhat_faster() {
    let rows = [row("de", "DE", 500, 20.0), row("fi", "FI", 400, 39.0)];
    let kept = policy("maxspeed", "sticky", None);
    assert_eq!(proposed_target("de", &rows, &kept, NOW), None);
    let why = explain(Some("de"), None, &rows, &kept, NOW);
    assert_eq!(why.code, "held");
    let free = policy("maxspeed", "adaptive", None);
    assert_eq!(
        proposed_target("de", &rows, &free, NOW).as_deref(),
        Some("fi")
    );
    assert_eq!(
        explain(Some("de"), Some("fi"), &rows, &free, NOW).code,
        "faster"
    );
}

#[test]
fn the_person_decides_which_gain_is_enough() {
    let rows = [row("de", "DE", 500, 20.0), row("fi", "FI", 500, 23.0)];
    let moves =
        |mode, gain| proposed_target("de", &rows, &policy("maxspeed", mode, gain), NOW).is_some();
    assert!(!moves("adaptive", None));
    assert!(moves("adaptive", Some(10)));
    assert!(moves("sticky", Some(10)));
    assert!(!moves("sticky", Some(50)));
}

#[test]
fn below_the_limit_a_much_better_server_is_taken_even_if_it_misses_the_limit_too() {
    let mut policy = policy("maxspeed", "sticky", None);
    policy.min_speed_mbps = Some(5.0);
    let slow = [row("us", "US", 1900, 0.4), row("fi", "FI", 500, 4.0)];
    assert_eq!(
        proposed_target("us", &slow, &policy, NOW).as_deref(),
        Some("fi")
    );
    let alike = [row("us", "US", 600, 3.0), row("fi", "FI", 500, 4.0)];
    assert_eq!(proposed_target("us", &alike, &policy, NOW), None);
}

/// One round of a fast group that keeps its address.
fn round(state: &State, active: &str, at_ms: u64, samples: Vec<Sample>) -> Step {
    let round = GroupRound {
        group: "bez-user-g".into(),
        observed: SelectorObservation {
            override_tag: Some(active.into()),
            selected_tag: None,
        },
        active: Some(active.into()),
        pending_candidate: None,
        policy: policy("maxspeed", "sticky", None),
        endpoints: samples.iter().map(|row| row.endpoint.clone()).collect(),
    };
    let groups = vec![Measured { round, samples }];
    advance(state, &Event::Measured { at_ms, groups }).unwrap()
}

/// One bad round must not cost the address; two in a row do. Afterwards the
/// new server is kept just as firmly.
#[test]
fn a_kept_server_is_changed_once_and_then_kept() {
    let night = || that_night().to_vec();
    let calm = || vec![row("us", "US", 300, 30.0), row("fi", "FI", 580, 39.0)];

    let once = round(&initial(), "us", NOW, night());
    assert!(once.switches.is_empty());
    let calmed = round(&once.state, "us", NOW + 1000, calm());
    let again = round(&calmed.state, "us", NOW + 2000, night());
    assert!(
        again.switches.is_empty(),
        "the calm round starts the count anew"
    );
    let twice = round(&again.state, "us", NOW + 3000, night());
    let switch = twice.switches[0].clone();
    assert_eq!(switch.target, "fi");
    assert_eq!(twice.decisions["bez-user-g"].why.code, "too-slow");

    let moved = advance(
        &twice.state,
        &Event::Switched {
            at_ms: NOW + 3000,
            switch,
            outcome: Outcome::Confirmed,
            observed: Some("fi".into()),
        },
    )
    .unwrap();
    let later = (1..6u64).fold(moved.state, |state, turn| {
        let faster = vec![row("fi", "FI", 500, 20.0), row("de", "DE", 400, 39.0)];
        let step = round(&state, "fi", NOW + 3000 + turn * 3_600_000, faster);
        assert!(step.switches.is_empty());
        step.state
    });
    assert!(!later.rollback_failed);
}

#[test]
fn an_explanation_has_no_server_tag_and_exists_without_measurements() {
    let policy = policy("balanced", "adaptive", None);
    assert_eq!(
        explain(Some("us"), None, &[], &policy, NOW).code,
        "unmeasured"
    );
    assert_eq!(explain(None, None, &[], &policy, NOW).code, "unmeasured");
    let mut rows = that_night();
    for row in &mut rows {
        row.endpoint = format!("secret-{}", row.endpoint);
    }
    rows[0].reachable = false;
    let why = explain(Some("secret-us"), Some("secret-fi"), &rows, &policy, NOW);
    assert_eq!(why.code, "unreachable");
    assert!(!why.text.contains("secret"));
}

/// Limits that the person has set are the definition of "too slow". A chosen
/// gain adds to them.
#[test]
fn own_limits_decide_alone_until_a_gain_is_chosen() {
    let rows = [row("us", "US", 900, 6.0), row("fi", "FI", 500, 39.0)];
    let limited = |gain| {
        let mut policy = policy("maxspeed", "sticky", gain);
        policy.min_speed_mbps = Some(5.0);
        proposed_target("us", &rows, &policy, NOW)
    };
    assert_eq!(limited(None), None);
    assert_eq!(limited(Some(200)).as_deref(), Some("fi"));
    let mut slow = rows.clone();
    slow[0].speed_mbps = Some(0.4);
    let mut policy = policy("maxspeed", "sticky", None);
    policy.min_speed_mbps = Some(5.0);
    assert_eq!(
        proposed_target("us", &slow, &policy, NOW).as_deref(),
        Some("fi")
    );
}

/// Three rounds: better, nobody answers, better. Two good rounds in a row are
/// needed, and these are not in a row.
#[test]
fn a_round_without_any_answer_breaks_the_confirmation() {
    let good = || vec![row("us", "US", 900, 5.0), row("fi", "FI", 300, 39.0)];
    let silent = || {
        good()
            .into_iter()
            .map(|sample| Sample {
                reachable: false,
                ..sample
            })
            .collect::<Vec<_>>()
    };
    let first = round(&initial(), "us", NOW, good());
    assert!(first.switches.is_empty());
    let second = round(&first.state, "us", NOW + 1000, silent());
    let third = round(&second.state, "us", NOW + 2000, good());
    assert!(third.switches.is_empty());
    let fourth = round(&third.state, "us", NOW + 3000, good());
    assert_eq!(fourth.switches.len(), 1);
}

#[test]
fn a_kept_address_is_not_given_up_for_an_assumed_speed() {
    let policy = policy("balanced", "sticky", None);
    let present = row("us", "US", 100, 2.0);
    let mut rival = row("fi", "FI", 100, 39.0);
    assert!(worth_moving(&present, &rival, &policy));
    rival.speed_mbps = None;
    assert!(!worth_moving(&present, &rival, &policy));
}

#[test]
fn an_answer_within_the_first_millisecond_is_a_measurement() {
    let policy = policy("leastping", "adaptive", None);
    assert!(worth_moving(
        &row("us", "US", 500, 5.0),
        &row("fi", "FI", 0, 5.0),
        &policy
    ));
}

#[test]
fn a_move_that_failed_is_not_described_as_done() {
    let plan = Why::new("faster", "Теперь сервер лучше");
    let code = |outcome| after_switch(plan.clone(), outcome).code;
    assert_eq!(code(Outcome::Confirmed), "faster");
    assert_eq!(code(Outcome::PreflightFailed), "not-moved");
    assert_eq!(code(Outcome::RolledBack), "not-moved");
    // Nobody knows here that the former server is still in use.
    assert_eq!(code(Outcome::Superseded), "superseded");
    assert_eq!(code(Outcome::RollbackFailed), "not-restored");
}

/// What the home gateway orders after `rounds` equal rounds of measurements.
fn gateway_moves(active: u32, other: u32, sticky: bool, rounds: u64) -> bool {
    use bez_domain::infrastructure::{plan, InfrastructurePlanRequest};
    let mut state = json!(null);
    (1..=rounds).any(|round| {
        let at = NOW + round * 60_000;
        let lane =
            |id: &str, ms: u32| json!({"id":id,"ok":true,"checked_at_ms":at,"latency_ms":ms});
        let request: InfrastructurePlanRequest = serde_json::from_value(json!({
            "family":"regional","schema_version":1,"now_ms":at,"context":"same","current":"de",
            "candidates":[lane("de", active), lane("fi", other)],
            "policy":{"sticky":sticky},"state":state}))
        .unwrap();
        let answer = serde_json::to_value(plan(&request).unwrap()).unwrap();
        state = answer["state"].clone();
        answer["target"] == "fi"
    })
}

#[test]
fn the_home_gateway_moves_exactly_when_the_client_does() {
    let times = [20, 45, 60, 100, 149, 200, 251, 450, 599, 600, 601, 1900];
    for (sticky, mode) in [(true, "sticky"), (false, "adaptive")] {
        let policy = policy("leastping", mode, None);
        assert_eq!(policy.sticky, sticky);
        for (active, other) in times
            .iter()
            .flat_map(|a| times.iter().map(move |b| (*a, *b)))
        {
            let client = worth_moving(
                &row("de", "DE", active, 10.0),
                &row("fi", "FI", other, 10.0),
                &policy,
            );
            assert_eq!(
                gateway_moves(active, other, sticky, 2),
                client,
                "{mode} {active} {other}"
            );
            assert!(
                !gateway_moves(active, other, sticky, 1),
                "one round is not enough"
            );
        }
    }
}

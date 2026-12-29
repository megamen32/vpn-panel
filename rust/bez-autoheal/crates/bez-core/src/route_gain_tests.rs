//! These protect the balance: a slow server is left, a small difference does
//! not cost the person the address, and every outcome is explained.
use super::*;
use crate::control::{advance, initial, Event, Measured, Outcome};
use crate::route_choice::{group_policy, proposed_target, GroupRound};
use crate::selector::SelectorObservation;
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

/// One bad round must not cost the address; two in a row do. Afterwards the
/// new server is kept just as firmly.
#[test]
fn a_kept_server_is_changed_once_and_then_kept() {
    let policy = policy("maxspeed", "sticky", None);
    let round = |state: &_, active: &str, at_ms: u64, samples: Vec<Sample>| {
        let round = GroupRound {
            group: "bez-user-g".into(),
            observed: SelectorObservation {
                override_tag: Some(active.into()),
                selected_tag: None,
            },
            active: Some(active.into()),
            pending_candidate: None,
            policy: policy.clone(),
            endpoints: samples.iter().map(|row| row.endpoint.clone()).collect(),
        };
        let groups = vec![Measured { round, samples }];
        advance(state, &Event::Measured { at_ms, groups }).unwrap()
    };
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

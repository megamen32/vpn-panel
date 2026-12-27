//! These protect the person's connection: a healthy route stays, a dead one is
//! left at once, a slow one only after two bad rounds, and a failed repair
//! stops further changes.

use super::*;
use crate::journal::{entry, replay, start, Origin};
use crate::route_choice::{group_policy, EGRESS_MAX_AGE_MS};
use crate::selector::SelectorObservation;
use serde_json::json;

const NOW: u64 = 1_800_000_000_000;
const MINUTE: u64 = 60_000;

fn scope() -> GroupRound {
    let policy=group_policy(&json!({"sites":{"groups":[{
        "id":"docs","name":"Docs","domains":["claude.ai"],"country":"us","strategy":"leastping",
        "selection":{"mode":"sticky","affinity":"egress-ip"},"maxLatencyMs":2000,"minSpeedMbps":5
    }]}}),"bez-user-docs","auto").unwrap();
    GroupRound {
        group: "bez-user-docs".into(),
        observed: SelectorObservation {
            override_tag: Some("de-hysteria2".into()),
            selected_tag: None,
        },
        active: Some("de-hysteria2".into()),
        pending_candidate: None,
        policy,
        endpoints: vec!["de-hysteria2".into(), "us-hysteria2".into()],
    }
}
fn samples() -> Vec<Sample> {
    vec![
        Sample {
            endpoint: "de-hysteria2".into(),
            reachable: true,
            latency_ms: Some(2500),
            speed_mbps: Some(4.0),
            ..Sample::default()
        },
        Sample {
            endpoint: "us-hysteria2".into(),
            reachable: true,
            latency_ms: Some(500),
            speed_mbps: Some(20.0),
            ..Sample::default()
        },
    ]
}

fn event(minute: u64, groups: Vec<Measured>) -> Event {
    Event::Measured {
        at_ms: NOW + minute * MINUTE,
        groups,
    }
}

fn one(round: &GroupRound, samples: &[Sample]) -> Vec<Measured> {
    vec![Measured {
        round: round.clone(),
        samples: samples.to_vec(),
    }]
}

fn status(step: &Step) -> &str {
    step.decisions["bez-user-docs"].status
}

#[test]
fn sticky_only_claims_an_unowned_acceptable_current_route() {
    let mut group = scope();
    let mut rows = samples();
    rows[0].latency_ms = Some(1500);
    rows[0].speed_mbps = Some(5.0);
    assert_eq!(needs_sticky_override(&group, &rows, NOW), None);
    group.observed.override_tag = None;
    group.observed.selected_tag = group.active.clone();
    assert_eq!(needs_sticky_override(&group, &rows, NOW), group.active);
    group.policy.egress_guard =
        Some(serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap());
    assert_eq!(needs_sticky_override(&group, &rows, NOW), None);
    rows[0].egress_ip = Some("8.8.8.8".parse().unwrap());
    rows[0].egress_country = Some("NL".into());
    rows[0].egress_checked_at_unix_ms = Some(NOW);
    assert_eq!(needs_sticky_override(&group, &rows, NOW), group.active);
}

#[test]
fn direct_recovery_needs_two_votes_and_survives_replay() {
    use crate::route_choice::ExitPath;
    let mut group = scope();
    group.policy = group_policy(&json!({}), "default", "auto").unwrap();
    let mut rows = samples();
    rows[0].latency_ms = Some(10);
    rows[0].path = Some(ExitPath::Relay("de".into()));
    rows[1].path = Some(ExitPath::Direct("de".into()));
    let replayed = |minute, rows: &[Sample]| {
        serde_json::from_value(serde_json::to_value(event(minute, one(&group, rows))).unwrap())
            .unwrap()
    };
    let first = advance(&initial(), &replayed(0, &rows)).unwrap();
    assert_eq!(status(&first), "confirm-next");
    assert!(first.switches.is_empty());
    let second = advance(&first.state, &replayed(1, &rows)).unwrap();
    assert_eq!(second.switches[0].target, rows[1].endpoint);
    rows[1].reachable = false;
    let held = advance(&first.state, &replayed(1, &rows)).unwrap();
    assert!(held.switches.is_empty());
    assert!(held.state.groups[&group.group].vote.is_none());
}

/// A single bad round is noise; the vote must not survive a good round.
#[test]
fn a_slow_route_is_left_only_after_two_bad_rounds_in_a_row() {
    let group = scope();
    let bad = samples();
    let mut good = samples();
    good[0].latency_ms = Some(1500);
    good[0].speed_mbps = None;
    let first = advance(&initial(), &event(0, one(&group, &bad))).unwrap();
    assert_eq!(status(&first), "confirm-next");
    assert!(first.switches.is_empty());
    let held = advance(&first.state, &event(1, one(&group, &good))).unwrap();
    assert_eq!(status(&held), "hold");
    assert!(held.state.groups[&group.group].vote.is_none());
    let again = advance(&held.state, &event(2, one(&group, &bad))).unwrap();
    assert_eq!(status(&again), "confirm-next");
    let left = advance(&again.state, &event(3, one(&group, &bad))).unwrap();
    assert_eq!(left.switches.len(), 1);
    assert_eq!(left.switches[0].target, "us-hysteria2");
}

#[test]
fn a_dead_route_is_left_at_once() {
    let group = scope();
    let mut rows = samples();
    rows[0].reachable = false;
    let step = advance(&initial(), &event(0, one(&group, &rows))).unwrap();
    assert_eq!(step.switches.len(), 1);
    assert_eq!(step.switches[0].target, "us-hysteria2");
    assert_eq!(step.switches[0].previous.as_deref(), Some("de-hysteria2"));
}

/// The active route was not measured: say so and change nothing.
#[test]
fn an_unfinished_measurement_changes_nothing() {
    let group = scope();
    let step = advance(&initial(), &event(0, one(&group, &samples()[1..]))).unwrap();
    assert_eq!(status(&step), "unknown");
    assert!(step.switches.is_empty());
}

fn dead_route_step() -> Step {
    let mut rows = samples();
    rows[0].reachable = false;
    advance(&initial(), &event(0, one(&scope(), &rows))).unwrap()
}

fn finished(step: &Step, outcome: Outcome) -> State {
    advance(
        &step.state,
        &Event::Switched {
            at_ms: NOW + MINUTE,
            switch: step.switches[0].clone(),
            outcome,
            observed: Some("us-hysteria2".into()),
        },
    )
    .unwrap()
    .state
}

#[test]
fn a_confirmed_switch_becomes_the_active_route() {
    let state = finished(&dead_route_step(), Outcome::Confirmed);
    let group = &state.groups["bez-user-docs"];
    assert_eq!(group.active.as_deref(), Some("us-hysteria2"));
    assert!(group.pending.is_none());
}

/// Without the pause a broken candidate would be tried every round.
#[test]
fn a_candidate_that_failed_rests_before_the_next_try() {
    for outcome in [Outcome::PreflightFailed, Outcome::RolledBack] {
        let state = finished(&dead_route_step(), outcome);
        let mut rows = samples();
        rows[0].reachable = false;
        let soon = advance(&state, &event(2, one(&scope(), &rows))).unwrap();
        assert!(soon.switches.is_empty(), "{outcome:?}");
        let later = advance(&state, &event(20, one(&scope(), &rows))).unwrap();
        assert_eq!(later.switches.len(), 1, "{outcome:?}");
    }
}

/// The engine is in an unknown state, so nothing may move until it is repaired.
#[test]
fn a_failed_rollback_stops_every_switch_until_it_is_restored() {
    let state = finished(&dead_route_step(), Outcome::RollbackFailed);
    assert!(state.rollback_failed);
    let mut rows = samples();
    rows[0].reachable = false;
    let blocked = advance(&state, &event(30, one(&scope(), &rows))).unwrap();
    assert!(blocked.switches.is_empty() && blocked.decisions.is_empty());
    let restored = advance(&state, &Event::Restored { failed: false }).unwrap();
    let step = advance(&restored.state, &event(30, one(&scope(), &rows))).unwrap();
    assert_eq!(step.switches.len(), 1);
}

#[test]
fn a_postponed_switch_is_proposed_again() {
    let step = dead_route_step();
    let state = advance(
        &step.state,
        &Event::Postponed {
            group: "bez-user-docs".into(),
        },
    )
    .unwrap()
    .state;
    let mut rows = samples();
    rows[0].reachable = false;
    let next = advance(&state, &event(1, one(&scope(), &rows))).unwrap();
    assert_eq!(next.switches.len(), 1);
}

#[test]
fn another_network_forgets_votes_and_pauses() {
    let state = finished(&dead_route_step(), Outcome::PreflightFailed);
    let next = advance(
        &state,
        &Event::ContextChanged {
            cooldown_ms: 1,
            vote_ttl_ms: 2,
        },
    )
    .unwrap()
    .state;
    assert!(next.groups.is_empty() && next.cooldowns.is_empty());
    assert_eq!(next.generation.0, state.generation.0 + 1);
    assert_eq!((next.cooldown_ms, next.vote_ttl_ms), (1, 2));
}

fn restart(change: impl FnOnce(&mut Vec<Measured>)) -> Vec<String> {
    let mut groups = [
        "bez-ai-us",
        "bez-de",
        "bez-user-claude",
        "bez-user-telegram",
    ]
    .map(|name| {
        let mut round = scope();
        round.group = name.into();
        round.active = None;
        round.observed = SelectorObservation::default();
        round.endpoints = vec!["us-hysteria2".into()];
        if name == "bez-user-claude" {
            round.policy.egress_guard = Some(
                serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
            );
        }
        Measured {
            round,
            samples: vec![Sample {
                endpoint: "us-hysteria2".into(),
                reachable: true,
                latency_ms: Some(500),
                speed_mbps: Some(10.0),
                egress_ip: Some("8.8.8.8".parse().unwrap()),
                egress_country: Some("US".into()),
                egress_checked_at_unix_ms: Some(NOW),
                ..Sample::default()
            }],
        }
    })
    .to_vec();
    change(&mut groups);
    advance(&initial(), &event(0, groups))
        .unwrap()
        .switches
        .into_iter()
        .map(|switch| switch.group)
        .collect()
}

/// Only two switches fit into a round, and a guarded group is closed until its
/// first one.
#[test]
fn a_closed_guarded_group_goes_first_after_a_restart() {
    assert_eq!(
        restart(|_| ()),
        [
            "bez-user-claude",
            "bez-ai-us",
            "bez-de",
            "bez-user-telegram"
        ]
    );
    assert_eq!(
        restart(|groups| groups[2].round.policy.egress_guard = None)[..2],
        ["bez-ai-us", "bez-de"]
    );
}

#[test]
fn a_guarded_group_without_a_fresh_allowed_exit_gets_no_switch() {
    let denied: [fn(&mut Sample); 4] = [
        |row| row.egress_country = Some("RU".into()),
        |row| row.egress_ip = None,
        |row| row.egress_checked_at_unix_ms = Some(NOW - EGRESS_MAX_AGE_MS - 1),
        |row| row.reachable = false,
    ];
    for change in denied {
        assert_eq!(
            restart(|groups| change(&mut groups[2].samples[0])),
            ["bez-ai-us", "bez-de", "bez-user-telegram"]
        );
    }
}

fn story() -> Vec<Event> {
    let mut dead = samples();
    dead[0].reachable = false;
    dead[0].egress_ip = Some("2001:4860:4860::8888".parse().unwrap());
    dead[1].speed_mbps = Some(33.554432);
    let switch = Switch {
        group: "bez-user-docs".into(),
        target: "us-hysteria2".into(),
        previous: Some("de-hysteria2".into()),
        pinned: false,
    };
    vec![
        Event::ContextChanged {
            cooldown_ms: 10 * MINUTE,
            vote_ttl_ms: 10 * MINUTE,
        },
        event(0, one(&scope(), &samples())),
        event(1, one(&scope(), &dead)),
        Event::Switched {
            at_ms: NOW + 2 * MINUTE,
            switch: switch.clone(),
            outcome: Outcome::RolledBack,
            observed: Some("de-hysteria2".into()),
        },
        event(3, one(&scope(), &dead)),
        event(20, one(&scope(), &dead)),
        Event::Switched {
            at_ms: NOW + 21 * MINUTE,
            switch,
            outcome: Outcome::Confirmed,
            observed: Some("us-hysteria2".into()),
        },
        event(25, one(&scope(), &[])),
        Event::Postponed {
            group: "bez-user-docs".into(),
        },
        Event::Restored { failed: true },
    ]
}

fn recorded(origin: &Origin) -> (String, State) {
    story().iter().fold(
        (start(origin, &initial()).unwrap(), initial()),
        |(text, state), event| {
            let step = advance(&state, event).unwrap();
            (text + &entry(event, &step).unwrap(), step.state)
        },
    )
}

fn origin(platform: &str) -> Origin {
    Origin {
        version: "1.5.0".into(),
        platform: platform.into(),
    }
}

/// This journal was recorded on Linux and is replayed by the tests on every
/// system. `BEZ_RECORD_JOURNAL=1` writes it anew after a wanted change of the
/// rules.
#[test]
fn a_journal_from_another_system_replays_to_the_same_decisions() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/decisions-linux.jsonl");
    if std::env::var_os("BEZ_RECORD_JOURNAL").is_some() {
        std::fs::write(path, recorded(&origin("linux-x86_64")).0).unwrap();
    }
    let stored = std::fs::read_to_string(path).unwrap();
    let replayed = replay(&stored).unwrap();
    assert_eq!(replayed.origins, [origin("linux-x86_64")]);
    assert_eq!(replayed.events, story().len());
    assert_eq!(replayed.state, recorded(&origin("here")).1);
}

/// A restart of the program continues the same file with a new start line.
#[test]
fn a_journal_may_hold_several_starts() {
    let (text, state) = recorded(&origin("a"));
    let twice = replay(&(text.clone() + &text)).unwrap();
    assert_eq!(twice.origins.len(), 2);
    assert_eq!(twice.events, 2 * story().len());
    assert_eq!(twice.state, state);
}

#[test]
fn a_changed_journal_names_the_line_that_does_not_repeat() {
    let (text, _) = recorded(&origin("a"));
    let lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    let other_step = text.replacen(&lines[2][lines[2].len() - 10..], "00000000\"}", 1);
    assert_eq!(replay(&other_step).unwrap_err().line, 3);
    assert_eq!(replay("").unwrap_err().line, 1);
    assert_eq!(replay(&lines[1]).unwrap_err().line, 1);
    assert_eq!(replay(&(lines[0].clone() + "\n{}")).unwrap_err().line, 2);
}

#[test]
fn stalled_service_gets_a_switch_slot_before_unguarded_startups() {
    let order = restart(|groups| {
        let row = &mut groups[0];
        let active = "full-us-relay-mobile";
        row.round.active = Some(active.into());
        row.round.observed.override_tag = Some(active.into());
        row.round.endpoints.push(active.into());
        row.samples.push(Sample {
            endpoint: active.into(),
            http_code: Some(401),
            latency_ms: Some(250),
            reachable: false,
            ..Sample::default()
        });
        groups.rotate_left(1);
    });
    assert_eq!(
        order,
        [
            "bez-user-claude",
            "bez-ai-us",
            "bez-de",
            "bez-user-telegram"
        ]
    );
}

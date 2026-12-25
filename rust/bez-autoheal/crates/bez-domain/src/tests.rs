use super::*;

fn fixture() -> (State, Policy) {
    let network = NetworkContext {
        kind: NetworkKind::Wired,
        interface: "eth0".into(),
        fingerprint: "wired-a".into(),
        mtu: Some(1500),
        ipv6: true,
    };
    let selector = SelectorState {
        capabilities: vec![
            SelectorCapability::ConnectionPinning,
            SelectorCapability::AtomicAck,
        ],
        selected: Some("a".into()),
        generation: 1,
        pending_generation: None,
    };
    let mut state = State::new(network, selector, false);
    state.active = Some(ActiveLease {
        candidate: "a".into(),
        generation: 1,
        since_ms: 0,
        expires_at_ms: 1_000_000,
        active_streams: 0,
        stream_failures: 0,
    });
    state.candidates.insert(
        "a".into(),
        CandidateState {
            id: "a".into(),
            score_milli: 800,
            eligible: true,
            success_streak: 2,
            failure_streak: 0,
            last_probe_ms: 0,
            last_success_ms: Some(0),
            last_failure_ms: None,
            last_round_id: Some(1),
            current_round_seen: 3,
            current_round_total: 3,
            current_round_failed: false,
            current_round_closed: true,
            current_round_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
            verified_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
        },
    );
    state.candidates.insert(
        "b".into(),
        CandidateState {
            id: "b".into(),
            score_milli: 950,
            eligible: true,
            success_streak: 2,
            failure_streak: 0,
            last_probe_ms: 0,
            last_success_ms: Some(0),
            last_failure_ms: None,
            last_round_id: Some(1),
            current_round_seen: 3,
            current_round_total: 3,
            current_round_failed: false,
            current_round_closed: true,
            current_round_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
            verified_kinds: vec![ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Http],
        },
    );
    (
        state,
        Policy {
            min_dwell_ms: 0,
            switch_cooldown_ms: 0,
            ..Policy::default()
        },
    )
}

#[test]
fn one_probe_failure_does_not_switch() {
    let (state, policy) = fixture();
    let transition = reduce(
        state,
        Command::ProbeResult(ProbeObservation {
            candidate: "a".into(),
            network_fingerprint: "wired-a".into(),
            kind: ProbeKind::Tls,
            round_id: 2,
            round_total: 1,
            ok: false,
            latency_ms: None,
            error: Some(ErrorClass::TlsHandshake),
            observed_at_ms: 1,
            generation: 1,
        }),
        &policy,
    );
    assert!(transition
        .effects
        .iter()
        .all(|effect| !matches!(effect, Effect::PrepareSelector { .. })));
}

#[test]
fn stale_stream_event_is_telemetry_only() {
    let (state, policy) = fixture();
    let transition = reduce(
        state,
        Command::Stream(StreamEvent {
            candidate: "a".into(),
            generation: 0,
            network_fingerprint: "wired-a".into(),
            kind: StreamEventKind::Reset,
            observed_at_ms: 1,
        }),
        &policy,
    );
    assert_eq!(transition.state.active.unwrap().stream_failures, 0);
}

#[test]
fn active_degradation_starts_switch_only_after_threshold() {
    let (mut state, policy) = fixture();
    state.now_ms = 100_000;
    let first = reduce(
        state,
        Command::Stream(StreamEvent {
            candidate: "a".into(),
            generation: 1,
            network_fingerprint: "wired-a".into(),
            kind: StreamEventKind::Reset,
            observed_at_ms: 100_000,
        }),
        &policy,
    );
    let second = reduce(
        first.state,
        Command::Stream(StreamEvent {
            candidate: "a".into(),
            generation: 1,
            network_fingerprint: "wired-a".into(),
            kind: StreamEventKind::Reset,
            observed_at_ms: 100_001,
        }),
        &policy,
    );
    assert!(second.effects.iter().any(
        |effect| matches!(effect, Effect::PrepareSelector { candidate, .. } if candidate == "b")
    ));
}

#[test]
fn selector_failure_rolls_back_and_keeps_active() {
    let (mut state, policy) = fixture();
    state.now_ms = 100_000;
    let transition = reduce(
        state,
        Command::ManualSwitch {
            candidate: "b".into(),
        },
        &policy,
    );
    let generation = transition.state.pending_switch.as_ref().unwrap().generation;
    let failed = reduce(
        transition.state,
        Command::SelectorAck {
            generation,
            ok: false,
            error: Some(ErrorClass::SelectorAck),
        },
        &policy,
    );
    assert!(failed.state.pending_switch.is_none());
    assert_eq!(failed.state.active.unwrap().candidate, "a");
    assert!(failed
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::RollbackSelector { .. })));
}

#[test]
fn commit_failure_rolls_back_without_promoting_new_lease() {
    let (mut state, policy) = fixture();
    state.now_ms = 100_000;
    let prepared = reduce(
        state,
        Command::ManualSwitch {
            candidate: "b".into(),
        },
        &policy,
    );
    let generation = prepared.state.pending_switch.as_ref().unwrap().generation;
    let acknowledged = reduce(
        prepared.state,
        Command::SelectorAck {
            generation,
            ok: true,
            error: None,
        },
        &policy,
    );
    assert_eq!(acknowledged.state.active.as_ref().unwrap().candidate, "a");
    let failed = reduce(
        acknowledged.state,
        Command::CommitAck {
            generation,
            ok: false,
            error: Some(ErrorClass::SelectorAck),
        },
        &policy,
    );
    assert_eq!(failed.state.active.unwrap().candidate, "a");
    assert!(failed.state.pending_switch.is_none());
    assert!(failed
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::RollbackSelector { .. })));
}

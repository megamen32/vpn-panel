//! Fail-safe startup policy. Clients persist an event before applying its effect.
//! The caller owns an exclusive lease, verifies connectivity through the actual
//! candidate, and checks that network ownership is gone before advancing.
use crate::NetworkKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const TRIAL_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Routing {
    Smart,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Vpn,
    Proxy,
    SmartDns,
}

/// Identifiers, not URLs or credentials. The caller maps these to its catalog.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Candidate {
    pub routing: Routing,
    pub connection: Connection,
    pub tunnel: String,
    pub exit_id: String,
}

fn public_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Candidate {
    fn valid(&self) -> bool {
        public_id(&self.tunnel) && public_id(&self.exit_id)
    }
}

/// Local, deployment-keyed fingerprint of the underlying internet connection.
/// Never pass a VPN interface, raw SSID, BSSID, public IP or gateway here.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub kind: NetworkKind,
    pub fingerprint: String,
}

impl Network {
    fn valid(&self) -> bool {
        self.fingerprint.len() == 64
            && self
                .fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Guard,
    Deadline,
    Activation,
    Interrupted,
    NetworkChanged,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    OffVerified {
        at_ms: u64,
    },
    Started {
        network: Network,
        candidate: Candidate,
        at_ms: u64,
    },
    Failed {
        network: Network,
        candidate: Candidate,
        at_ms: u64,
        reason: Failure,
    },
    Confirmed {
        network: Network,
        candidate: Candidate,
        at_ms: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Phase {
    NeedOff,
    Ready,
    Pending {
        network: Network,
        candidate: Candidate,
        started_ms: u64,
        deadline_ms: u64,
    },
    Confirmed {
        network: Network,
        candidate: Candidate,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    attempted: BTreeSet<(Network, Candidate)>,
    last_ms: Option<u64>,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid guarded startup journal transition")]
pub struct InvalidTransition;

pub fn replay(events: &[Event]) -> Result<State, InvalidTransition> {
    events.iter().try_fold(
        State {
            attempted: BTreeSet::new(),
            last_ms: None,
            phase: Phase::NeedOff,
        },
        apply,
    )
}

fn apply(mut state: State, event: &Event) -> Result<State, InvalidTransition> {
    let at = match event {
        Event::OffVerified { at_ms }
        | Event::Started { at_ms, .. }
        | Event::Failed { at_ms, .. }
        | Event::Confirmed { at_ms, .. } => *at_ms,
    };
    if state.last_ms.is_some_and(|last| at < last) {
        return Err(InvalidTransition);
    }
    state.phase = match (&state.phase, event) {
        (Phase::NeedOff, Event::OffVerified { .. }) => Phase::Ready,
        (
            Phase::Ready,
            Event::Started {
                network, candidate, ..
            },
        ) if network.valid()
            && candidate.valid()
            && state.attempted.insert((network.clone(), candidate.clone())) =>
        {
            Phase::Pending {
                network: network.clone(),
                candidate: candidate.clone(),
                started_ms: at,
                deadline_ms: at.checked_add(TRIAL_MS).ok_or(InvalidTransition)?,
            }
        }
        (
            Phase::Pending {
                network,
                candidate,
                deadline_ms,
                ..
            },
            Event::Failed {
                network: recorded,
                candidate: attempted,
                reason,
                ..
            },
        ) if recorded == network
            && attempted == candidate
            && (*reason != Failure::Deadline || at >= *deadline_ms) =>
        {
            Phase::NeedOff
        }
        (
            Phase::Pending {
                network,
                candidate,
                deadline_ms,
                ..
            },
            Event::Confirmed {
                network: recorded,
                candidate: verified,
                ..
            },
        ) if recorded == network && verified == candidate && at < *deadline_ms => {
            Phase::Confirmed {
                network: network.clone(),
                candidate: candidate.clone(),
            }
        }
        (
            Phase::Confirmed { network, candidate },
            Event::Failed {
                network: recorded,
                candidate: attempted,
                reason: Failure::NetworkChanged,
                ..
            },
        ) if recorded == network && attempted == candidate => Phase::NeedOff,
        _ => return Err(InvalidTransition),
    };
    state.last_ms = Some(at);
    Ok(state)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation<'a> {
    Tick,
    Restarted,
    ActivationFailed(&'a Candidate),
    Healthy {
        network: &'a Network,
        candidate: &'a Candidate,
        started_ms: u64,
        observed_ms: u64,
    },
    OffVerified,
}

/// Execute an effect only after any accompanying event has been durably appended.
/// A stale health report can never confirm a different route or extend a deadline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    ShutDown { record: Option<Event> },
    Record(Event),
    Activate { record: Event, deadline_ms: u64 },
    Wait,
    Exhausted,
    Done,
}

pub fn decide(
    state: &State,
    ordered: &[Candidate],
    current_network: Option<&Network>,
    now_ms: u64,
    observation: Observation<'_>,
) -> Result<Decision, InvalidTransition> {
    // Rollback/restart cannot silently reset the trial budget. The persisted
    // timeline remains monotonic even if the caller's wall clock moved backwards.
    let at_ms = state.last_ms.map_or(now_ms, |last| last.max(now_ms));
    let current_network = current_network.filter(|network| network.valid());
    Ok(match &state.phase {
        Phase::NeedOff => match observation {
            Observation::OffVerified => Decision::Record(Event::OffVerified { at_ms }),
            _ => Decision::ShutDown { record: None },
        },
        Phase::Ready => match current_network {
            Some(network) if now_ms >= at_ms => match ordered
                .iter()
                .find(|c| c.valid() && !state.attempted.contains(&(network.clone(), (*c).clone())))
            {
                Some(candidate) => Decision::Activate {
                    record: Event::Started {
                        network: network.clone(),
                        candidate: candidate.clone(),
                        at_ms,
                    },
                    deadline_ms: at_ms.checked_add(TRIAL_MS).ok_or(InvalidTransition)?,
                },
                None => Decision::Exhausted,
            },
            _ => Decision::Wait,
        },
        Phase::Pending {
            network,
            candidate,
            started_ms,
            deadline_ms,
        } => {
            let failure = if now_ms < *started_ms || observation == Observation::Restarted {
                Some(Failure::Interrupted)
            } else if current_network != Some(network) {
                Some(Failure::NetworkChanged)
            } else if at_ms >= *deadline_ms {
                Some(Failure::Deadline)
            } else if observation == Observation::ActivationFailed(candidate) {
                Some(Failure::Activation)
            } else {
                None
            };
            if let Some(reason) = failure {
                Decision::ShutDown {
                    record: Some(Event::Failed {
                        network: network.clone(),
                        candidate: candidate.clone(),
                        at_ms,
                        reason,
                    }),
                }
            } else if matches!(observation, Observation::Healthy {
                network: observed_network, candidate: checked, started_ms: bound, observed_ms,
            } if observed_network == network && checked == candidate && bound == *started_ms
                && observed_ms >= *started_ms && observed_ms <= now_ms)
            {
                Decision::Record(Event::Confirmed {
                    network: network.clone(),
                    candidate: candidate.clone(),
                    at_ms,
                })
            } else {
                Decision::Wait
            }
        }
        Phase::Confirmed { network, candidate } if current_network != Some(network) => {
            Decision::ShutDown {
                record: Some(Event::Failed {
                    network: network.clone(),
                    candidate: candidate.clone(),
                    at_ms,
                    reason: Failure::NetworkChanged,
                }),
            }
        }
        Phase::Confirmed { .. } => Decision::Done,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Network {
        Network {
            kind: NetworkKind::Wifi,
            fingerprint: "a".repeat(64),
        }
    }

    fn candidate(exit: &str) -> Candidate {
        Candidate {
            routing: Routing::Smart,
            connection: Connection::Vpn,
            tunnel: "xray_tun".into(),
            exit_id: exit.into(),
        }
    }

    fn history(active: &Candidate) -> Vec<Event> {
        vec![
            Event::OffVerified { at_ms: 0 },
            Event::Started {
                network: net(),
                candidate: active.clone(),
                at_ms: 10,
            },
        ]
    }

    #[test]
    fn exact_minute_wins_over_late_success_and_next_requires_off_readback() {
        let a = candidate("first_exit");
        let b = candidate("next_exit");
        let options = [a.clone(), b.clone()];
        let mut events = history(&a);
        let state = replay(&events).unwrap();
        assert_eq!(
            decide(&state, &options, Some(&net()), 60_009, Observation::Tick).unwrap(),
            Decision::Wait
        );
        let Decision::ShutDown {
            record: Some(failure),
        } = decide(
            &state,
            &options,
            Some(&net()),
            60_010,
            Observation::Healthy {
                network: &net(),
                candidate: &a,
                started_ms: 10,
                observed_ms: 12,
            },
        )
        .unwrap()
        else {
            panic!()
        };
        events.push(failure);
        let state = replay(&events).unwrap();
        assert_eq!(
            decide(&state, &options, Some(&net()), 60_011, Observation::Tick).unwrap(),
            Decision::ShutDown { record: None }
        );
        events.push(Event::OffVerified { at_ms: 60_012 });
        assert_eq!(
            decide(
                &replay(&events).unwrap(),
                &options,
                Some(&net()),
                60_013,
                Observation::Tick
            )
            .unwrap(),
            Decision::Activate {
                record: Event::Started {
                    network: net(),
                    candidate: b,
                    at_ms: 60_013
                },
                deadline_ms: 120_013
            }
        );
    }

    #[test]
    fn restart_or_clock_rollback_never_reuses_an_interrupted_candidate() {
        let a = candidate("exit");
        for (now, observation) in [(12, Observation::Restarted), (5, Observation::Tick)] {
            let mut events = history(&a);
            let Decision::ShutDown {
                record: Some(failed),
            } = decide(
                &replay(&events).unwrap(),
                &[],
                Some(&net()),
                now,
                observation,
            )
            .unwrap()
            else {
                panic!()
            };
            assert!(matches!(
                failed,
                Event::Failed {
                    reason: Failure::Interrupted,
                    ..
                }
            ));
            events.push(failed);
            events.push(Event::OffVerified { at_ms: 20 });
            assert_eq!(
                decide(
                    &replay(&events).unwrap(),
                    &[a.clone()],
                    Some(&net()),
                    25,
                    Observation::Tick
                )
                .unwrap(),
                Decision::Exhausted
            );
        }
    }

    #[test]
    fn a_success_must_be_for_this_route_and_journal_keeps_four_dimensions() {
        let a = candidate("exit_a");
        let mut b = a.clone();
        b.connection = Connection::Proxy;
        b.tunnel = "http".into();
        let mut events = history(&a);
        let state = replay(&events).unwrap();
        assert_eq!(
            decide(
                &state,
                &[],
                Some(&net()),
                12,
                Observation::Healthy {
                    network: &net(),
                    candidate: &b,
                    started_ms: 10,
                    observed_ms: 12
                }
            )
            .unwrap(),
            Decision::Wait
        );
        assert_eq!(
            decide(
                &state,
                &[],
                Some(&net()),
                12,
                Observation::Healthy {
                    network: &net(),
                    candidate: &a,
                    started_ms: 1,
                    observed_ms: 12,
                }
            )
            .unwrap(),
            Decision::Wait,
        );
        let Decision::Record(done) = decide(
            &state,
            &[],
            Some(&net()),
            13,
            Observation::Healthy {
                network: &net(),
                candidate: &a,
                started_ms: 10,
                observed_ms: 12,
            },
        )
        .unwrap() else {
            panic!()
        };
        events.push(done);
        assert_eq!(
            decide(
                &replay(&events).unwrap(),
                &[],
                Some(&net()),
                14,
                Observation::Tick
            )
            .unwrap(),
            Decision::Done
        );
        let record = serde_json::to_value(&events[1]).unwrap();
        assert_eq!(
            record["candidate"],
            serde_json::json!({
                "routing": "smart", "connection": "vpn", "tunnel": "xray_tun", "exit_id": "exit_a"
            })
        );
    }

    #[test]
    fn invalid_journal_and_sensitive_shaped_identifier_fail_closed() {
        let a = candidate("first");
        assert_eq!(
            replay(&[Event::Started {
                network: net(),
                candidate: a.clone(),
                at_ms: 1
            }]),
            Err(InvalidTransition)
        );
        let mut events = history(&a);
        events.push(Event::Failed {
            network: net(),
            candidate: a.clone(),
            at_ms: 20,
            reason: Failure::Activation,
        });
        events.push(Event::OffVerified { at_ms: 21 });
        assert_eq!(
            decide(
                &replay(&events).unwrap(),
                &[candidate("https://user:pass@example.com")],
                Some(&net()),
                22,
                Observation::Tick
            )
            .unwrap(),
            Decision::Exhausted
        );
        events.push(Event::Started {
            network: net(),
            candidate: a,
            at_ms: 22,
        });
        assert_eq!(replay(&events), Err(InvalidTransition));
    }
    #[test]
    fn seen_routes_are_scoped_to_the_actual_underlying_network() {
        let a = candidate("same_exit");
        let home = net();
        let office = Network {
            kind: NetworkKind::Wifi,
            fingerprint: "b".repeat(64),
        };
        let mut events = history(&a);
        let state = replay(&events).unwrap();
        let Decision::ShutDown {
            record: Some(failed),
        } = decide(&state, &[a.clone()], Some(&office), 11, Observation::Tick).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            failed,
            Event::Failed {
                network: home.clone(),
                candidate: a.clone(),
                at_ms: 11,
                reason: Failure::NetworkChanged
            }
        );
        events.push(failed);
        events.push(Event::OffVerified { at_ms: 12 });
        let state = replay(&events).unwrap();
        assert_eq!(
            decide(&state, &[a.clone()], Some(&home), 13, Observation::Tick).unwrap(),
            Decision::Exhausted
        );
        assert!(
            matches!(decide(&state, &[a.clone()], Some(&office), 13, Observation::Tick).unwrap(),
            Decision::Activate { record: Event::Started { network, .. }, .. } if network == office)
        );
        assert_eq!(
            decide(&state, &[a.clone()], None, 13, Observation::Tick).unwrap(),
            Decision::Wait
        );
        let raw = Network {
            kind: NetworkKind::Wifi,
            fingerprint: "Home Wi-Fi:192.168.1.1".into(),
        };
        assert_eq!(
            decide(&state, &[a], Some(&raw), 13, Observation::Tick).unwrap(),
            Decision::Wait
        );
    }
}

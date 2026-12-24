//! The latest measurement of a running connection and what it speaks for.
//!
//! Pure: the caller observes the connection, passes the clock and keeps the
//! record. A measurement belongs to one connection in one network; when either
//! changes, nothing is known until it is measured again.
use super::connection_check::{Evidence, Exit};
use serde::{Deserialize, Serialize};

/// How long a measurement speaks for its connection.
pub const VALID_MS: u64 = 300_000;
const HEALTHY_PAUSE_MS: u64 = 120_000;
const BROKEN_PAUSE_MS: u64 = 20_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub mode: String,
    /// The choice of the person: a server or a kind of automatic choice.
    pub selected: String,
    /// One start of the engine.
    pub engine: Option<String>,
    /// The physical network and the interface that carries ordinary traffic.
    pub network: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pulse {
    pub identity: Identity,
    pub evidence: Evidence,
    pub at_unix_ms: u64,
}

fn age(pulse: &Pulse, now: u64) -> Option<u64> {
    // A clock that went back makes the age unknown, and the record useless.
    now.checked_sub(pulse.at_unix_ms)
}
fn healthy(evidence: Evidence) -> bool {
    evidence.engine && evidence.path && matches!(evidence.exit, Exit::Active | Exit::Unknown)
}
/// A working connection is measured rarely, a broken one often enough to notice
/// the recovery.
pub fn due(pulse: Option<&Pulse>, now: u64) -> bool {
    pulse.is_none_or(|pulse| {
        let pause = if healthy(pulse.evidence) {
            HEALTHY_PAUSE_MS
        } else {
            BROKEN_PAUSE_MS
        };
        age(pulse, now).is_none_or(|age| age >= pause)
    })
}
/// What is known about exactly this connection now.
pub fn known(pulse: Option<&Pulse>, identity: &Identity, now: u64) -> Option<Evidence> {
    pulse
        .filter(|pulse| pulse.identity == *identity)
        .filter(|pulse| age(pulse, now).is_some_and(|age| age < VALID_MS))
        .map(|pulse| pulse.evidence)
}
/// A result counts only when the connection stayed the same while it was measured.
pub fn measured(before: Identity, after: &Identity, evidence: Evidence, now: u64) -> Option<Pulse> {
    (before == *after).then_some(Pulse {
        identity: before,
        evidence,
        at_unix_ms: now,
    })
}
/// Traffic must not sit on a dead server until the ordinary round comes: the
/// server of the automatic choice is silent while others answer, and no round
/// was started since that was seen.
pub fn urgent(pulse: Option<&Pulse>, last_round: Option<u64>, now: u64) -> bool {
    pulse.is_some_and(|pulse| {
        pulse.evidence.exit == Exit::Other
            && pulse.identity.selected.starts_with("auto")
            && age(pulse, now).is_some_and(|age| age < VALID_MS)
            && last_round.is_none_or(|round| round < pulse.at_unix_ms)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEALTHY: Evidence = Evidence {
        engine: true,
        path: true,
        exit: Exit::Active,
        direct: true,
    };
    const DEAD: Evidence = Evidence {
        exit: Exit::Other,
        ..HEALTHY
    };
    fn identity() -> Identity {
        Identity {
            mode: "global".into(),
            selected: "auto-balanced".into(),
            engine: Some("one".into()),
            network: "home|en0".into(),
        }
    }
    fn pulse(evidence: Evidence) -> Pulse {
        Pulse {
            identity: identity(),
            evidence,
            at_unix_ms: 1_000_000,
        }
    }

    #[test]
    fn a_measurement_speaks_only_for_its_connection_and_network() {
        let pulse = pulse(HEALTHY);
        let ask = |identity: Identity| known(Some(&pulse), &identity, 1_010_000);
        assert_eq!(ask(identity()), Some(HEALTHY));
        for other in [
            Identity {
                mode: "local".into(),
                ..identity()
            },
            Identity {
                selected: "de".into(),
                ..identity()
            },
            Identity {
                engine: Some("two".into()),
                ..identity()
            },
            Identity {
                network: "cafe|en0".into(),
                ..identity()
            },
            Identity {
                network: "home|utun9".into(),
                ..identity()
            },
        ] {
            assert_eq!(ask(other.clone()), None);
            assert_eq!(measured(identity(), &other, HEALTHY, 5), None);
        }
        assert_eq!(known(Some(&pulse), &identity(), 1_000_000 + VALID_MS), None);
        assert_eq!(known(Some(&pulse), &identity(), 999_999), None);
        assert_eq!(known(None, &identity(), 5), None);
    }

    #[test]
    fn a_working_connection_is_measured_rarely_and_a_broken_one_often() {
        assert!(due(None, 0));
        assert!(!due(Some(&pulse(HEALTHY)), 1_060_000));
        assert!(due(Some(&pulse(HEALTHY)), 1_120_000));
        assert!(!due(Some(&pulse(DEAD)), 1_010_000));
        assert!(due(Some(&pulse(DEAD)), 1_020_000));
        assert!(due(Some(&pulse(HEALTHY)), 999_999), "the clock went back");
        const { assert!(HEALTHY_PAUSE_MS * 2 < VALID_MS) };
    }

    #[test]
    fn a_dead_server_hurries_one_round_and_only_the_automatic_choice() {
        let now = 1_005_000;
        assert!(urgent(Some(&pulse(DEAD)), Some(900_000), now));
        assert!(urgent(Some(&pulse(DEAD)), None, now));
        assert!(!urgent(Some(&pulse(DEAD)), Some(1_000_001), now));
        assert!(!urgent(Some(&pulse(HEALTHY)), None, now));
        let pinned = Pulse {
            identity: Identity {
                selected: "de".into(),
                ..identity()
            },
            ..pulse(DEAD)
        };
        assert!(!urgent(Some(&pinned), None, now));
        assert!(!urgent(Some(&pulse(DEAD)), None, 1_000_000 + VALID_MS));
    }
}

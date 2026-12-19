//! Receipt format and pure transition contract for the existing guardian.
//! No executor or CLI is installed. A future adapter must bind the owner to
//! immutable release/profile identity and use the existing protected lock.
use super::PendingActivation;
#[path = "go_journal.rs"]
pub(super) mod go_journal;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    GoStarting,
    TunStarting,
    Applying,
    Active,
    Restoring,
    StoppingTun,
    StoppingGo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: u8,
    owner: [u8; 32],
    phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    StartGo,
    StartTun,
    ApplyDns,
    UseExistingWatch,
    RestoreDns,
    StopTun,
    StopGo,
}

#[derive(Clone, Copy)]
enum Event {
    GoReady,
    TunReady,
    DnsApplied,
    Recover,
    ReadbackUncertain,
    DnsDetached,
    TunGone,
}

struct Decision {
    record: Record,
    effect: Effect,
}

fn decide(old: Record, phase: Phase, effect: Effect) -> Decision {
    Decision {
        record: Record { phase, ..old },
        effect,
    }
}

fn begin(
    pending: &PendingActivation,
    pin: bool,
    reviewed: bool,
    locked: bool,
    owner: Option<[u8; 32]>,
) -> Result<Decision, &'static str> {
    pending
        .validate()
        .map_err(|_| "invalid existing pending activation")?;
    if !pin || !reviewed || !locked || pending.before_active || pending.global_before {
        return Err("unadmitted or conflicting Go activation");
    }
    let owner = owner
        .filter(|id| *id != [0; 32])
        .ok_or("missing owned generation")?;
    Ok(Decision {
        record: Record {
            schema: 1,
            owner,
            phase: Phase::GoStarting,
        },
        effect: Effect::StartGo,
    })
}

fn advance(
    record: Record,
    event: Event,
    observed_owner: Option<[u8; 32]>,
) -> Result<Decision, &'static str> {
    if record.schema != 1 || record.owner == [0; 32] || observed_owner != Some(record.owner) {
        return Err("unverified Go transaction ownership");
    }
    use Event::*;
    use Phase::*;
    let (phase, effect) = match (record.phase, event) {
        (_, Recover) | (Restoring, ReadbackUncertain) => (Restoring, Effect::RestoreDns),
        (GoStarting, GoReady) => (TunStarting, Effect::StartTun),
        (TunStarting, TunReady) => (Applying, Effect::ApplyDns),
        (Applying, DnsApplied) => (Active, Effect::UseExistingWatch),
        (Restoring, DnsDetached) => (StoppingTun, Effect::StopTun),
        (StoppingTun, TunGone) => (StoppingGo, Effect::StopGo),
        _ => return Err("out-of-order Go network evidence"),
    };
    Ok(decide(record, phase, effect))
}

/// The adapter persists the decision in its protected journal before executing
/// even one effect. Failed persistence cannot run a worker or change DNS.
fn recorded_effect(
    decision: Decision,
    persist: impl FnOnce(Record) -> Result<(), &'static str>,
    effect: impl FnOnce(Effect) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    persist(decision.record)?;
    effect(decision.effect)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admitted_transaction_guards_switch_and_recovery() {
        let pending = PendingActivation::new(false, vec![], false);
        assert!(begin(&pending, false, true, true, Some([7; 32])).is_err());
        assert!(begin(&pending, true, false, true, Some([7; 32])).is_err());
        assert!(begin(&pending, true, true, false, Some([7; 32])).is_err());
        assert!(begin(&pending, true, true, true, None).is_err());
        let start = begin(&pending, true, true, true, Some([7; 32])).unwrap();
        assert_eq!(start.effect, Effect::StartGo);
        let decision = decide(start.record, Phase::Applying, Effect::ApplyDns);
        assert!(recorded_effect(
            decision,
            |_| Err("journal failed"),
            |_| panic!("no effect without journal")
        )
        .is_err());
        let decision = decide(start.record, Phase::GoStarting, Effect::StartGo);
        let order = std::cell::RefCell::new(Vec::new());
        recorded_effect(
            decision,
            |_| {
                order.borrow_mut().push("journal");
                Ok(())
            },
            |_| {
                order.borrow_mut().push("effect");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*order.borrow(), ["journal", "effect"]);
        assert!(advance(start.record, Event::TunReady, Some([7; 32])).is_err());
        let tun = advance(start.record, Event::GoReady, Some([7; 32])).unwrap();
        assert_eq!(tun.effect, Effect::StartTun);
        let apply = advance(tun.record, Event::TunReady, Some([7; 32])).unwrap();
        assert_eq!(apply.effect, Effect::ApplyDns);
        assert!(advance(apply.record, Event::DnsApplied, Some([8; 32])).is_err());
        let active = advance(apply.record, Event::DnsApplied, Some([7; 32])).unwrap();
        assert_eq!(active.effect, Effect::UseExistingWatch);
        for at in [start.record, tun.record, apply.record, active.record] {
            let encoded = serde_json::to_vec(&at).unwrap();
            let reloaded = serde_json::from_slice(&encoded).unwrap();
            let restore = advance(reloaded, Event::Recover, Some([7; 32])).unwrap();
            assert_eq!(restore.effect, Effect::RestoreDns);
            let retry = advance(restore.record, Event::ReadbackUncertain, Some([7; 32])).unwrap();
            assert_eq!(retry.effect, Effect::RestoreDns);
            assert!(advance(retry.record, Event::TunGone, Some([7; 32])).is_err());
            let stop_tun = advance(retry.record, Event::DnsDetached, Some([7; 32])).unwrap();
            assert_eq!(stop_tun.effect, Effect::StopTun);
            let stop_go = advance(stop_tun.record, Event::TunGone, Some([7; 32])).unwrap();
            assert_eq!(stop_go.effect, Effect::StopGo);
        }
    }
}

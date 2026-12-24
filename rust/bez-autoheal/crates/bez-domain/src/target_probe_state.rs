//! Pure state deltas for the scheduled target probe, not due selection or dispatch.
//! An adapter merges only the named fields and retains ownership of persistence.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeMode {
    Scheduled,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Reserved,
    Completed,
    NonzeroExit,
    Crashed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochField {
    Attempt,
    Success,
}

impl EpochField {
    pub fn persisted_key(self) -> &'static str {
        match self {
            Self::Attempt => "lastScheduledAttemptEpoch",
            Self::Success => "lastScheduledSuccessEpoch",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatePatch<'a> {
    pub target_id: &'a str,
    pub profile: &'a str,
    pub epoch_field: EpochField,
    pub epoch: i64,
}

/// Clock input is the scheduler tick time, not the completion time.
/// Retaining the other epoch and arbitrary existing fields is mandatory.
pub fn state_patch<'a>(
    mode: ProbeMode,
    target_id: &'a str,
    profile: &'a str,
    tick_epoch: i64,
    outcome: Outcome,
) -> Option<StatePatch<'a>> {
    let epoch_field = match (mode, outcome) {
        (ProbeMode::Scheduled, Outcome::Reserved) => EpochField::Attempt,
        (ProbeMode::Scheduled, Outcome::Completed) => EpochField::Success,
        _ => return None,
    };
    Some(StatePatch {
        target_id,
        profile,
        epoch_field,
        epoch: tick_epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_no_clock_or_state_and_targets_only_one_epoch_per_event() {
        for (outcome, key) in [
            (Outcome::Reserved, "lastScheduledAttemptEpoch"),
            (Outcome::Completed, "lastScheduledSuccessEpoch"),
        ] {
            let patch =
                state_patch(ProbeMode::Scheduled, "fixture", "health", 123, outcome).unwrap();
            assert_eq!(patch.epoch_field.persisted_key(), key);
            assert_eq!(
                (patch.target_id, patch.profile, patch.epoch),
                ("fixture", "health", 123)
            );
        }
    }

    #[test]
    fn manual_run_and_failed_or_crashed_scheduled_completion_leave_state_unchanged() {
        for outcome in [
            Outcome::Reserved,
            Outcome::Completed,
            Outcome::NonzeroExit,
            Outcome::Crashed,
        ] {
            assert!(state_patch(ProbeMode::Manual, "fixture", "health", 123, outcome).is_none());
        }
        for outcome in [Outcome::NonzeroExit, Outcome::Crashed] {
            assert!(state_patch(ProbeMode::Scheduled, "fixture", "health", 123, outcome).is_none());
        }
    }
}

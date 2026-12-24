#[path = "../../../rust/bez-autoheal/crates/bez-domain/src/target_probe_state.rs"]
mod target_probe_state;
use target_probe_state::{state_patch, Outcome, ProbeMode};

fn main() {
    for (mode, prefix) in [
        (ProbeMode::Scheduled, "scheduled"),
        (ProbeMode::Manual, "manual"),
    ] {
        for (outcome, label) in [
            (Outcome::Completed, "completed"),
            (Outcome::NonzeroExit, "nonzero"),
            (Outcome::Crashed, "crashed"),
        ] {
            for event in [Outcome::Reserved, outcome] {
                if let Some(patch) = state_patch(mode, "fixture", "health", 123, event) {
                    println!(
                        "{prefix} {label} {} {} {} {}",
                        patch.target_id,
                        patch.epoch_field.persisted_key(),
                        patch.epoch,
                        patch.profile
                    );
                }
            }
        }
    }
}

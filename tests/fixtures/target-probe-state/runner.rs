#[allow(dead_code)] // Standalone fixture only; other transitions are covered by parity.rs.
#[path = "../../../rust/bez-autoheal/crates/bez-domain/src/target_probe_state.rs"]
mod target_probe_state;
use target_probe_state::{state_patch, Outcome, ProbeMode};

fn main() {
    // Standalone test transport only: no files read/written or commands run.
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [id, profile, epoch, event] = args.as_slice() else {
        panic!("test runner expects id, profile, epoch and event");
    };
    let outcome = match event.as_str() {
        "attempt" => Outcome::Reserved,
        "success" => Outcome::Completed,
        _ => panic!("unknown test event"),
    };
    let patch = state_patch(
        ProbeMode::Scheduled,
        id,
        profile,
        epoch.parse().unwrap(),
        outcome,
    )
    .expect("scheduled state event");
    println!(
        "{}\t{}\t{}",
        patch.epoch_field.persisted_key(),
        patch.epoch,
        patch.profile
    );
}

//! Persists the stage of a running connection change so the web UI and the
//! tray can show it while OS readback is still settling. The stage logic is
//! pure and lives in `bez_platform::ui::transition`; this module only reads
//! and writes the journal file.
use super::*;
use bez_platform::ui::transition::{self, Stage, Transition};

const FILE: &str = "transition-state.json";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn read(root: &Path) -> Option<Transition> {
    read_file(&root.join(FILE), 65_536, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}
fn write(root: &Path, value: &Transition) {
    // Progress is advisory; a failed write never fails the change itself.
    if let Ok(bytes) = serde_json::to_vec(value) {
        let _ = atomic_write(&root.join(FILE), &bytes);
    }
}
fn own(root: &Path) -> Option<Transition> {
    read(root).filter(|value| value.owner == std::process::id() && !value.stage.terminal())
}
/// Reports that the running change of this process reached `stage`.
pub(super) fn step(root: &Path, stage: Stage) {
    if let Some(current) = own(root) {
        write(root, &transition::advance(current, stage, now_ms()));
    }
}
/// Runs `run` and journals its stages when the command changes the connection.
pub(super) fn tracked(
    root: &Path,
    parts: &[&str],
    run: impl FnOnce() -> Result<String>,
) -> Result<String> {
    let Some((action, target)) = transition::classify(parts) else {
        return run();
    };
    write(
        root,
        &transition::begin(action, &target, std::process::id(), now_ms()),
    );
    let result = run();
    step(root, Stage::Verifying);
    let outcome = result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.to_string());
    if let Some(current) = own(root) {
        write(root, &transition::finish(current, outcome, now_ms()));
    }
    result
}
/// The change to show right now, if any.
pub fn view(root: &Path) -> Option<Value> {
    let now = now_ms();
    read(root)
        .filter(|value| transition::visible(value, now))
        .map(|value| transition::view(&value, now))
}

use super::{home, state_dir};
use bez_platform::log_files;
use std::path::{Path, PathBuf};

/// Every log of the client, whichever system it runs on.
pub(crate) fn own_logs(home: &Path) -> Vec<PathBuf> {
    let state = state_dir().ok();
    [
        cfg!(target_os = "macos").then(|| home.join("Library/Logs")),
        cfg!(target_os = "macos").then(|| PathBuf::from("/Library/Logs")),
        state.as_ref().map(|root| root.join("runtime-jobs")),
        state,
    ]
    .into_iter()
    .flatten()
    .flat_map(|folder| log_files::own_logs(&folder))
    .collect()
}

/// Logs of the privileged helpers belong to them, a refusal there is expected.
pub(crate) fn shorten_logs() {
    let Ok(home) = home() else { return };
    for path in own_logs(&home) {
        let _ = log_files::shorten(&path);
    }
}

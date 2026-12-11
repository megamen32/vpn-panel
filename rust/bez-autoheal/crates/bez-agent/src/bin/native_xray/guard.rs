//! Guard supervisor timing and source-configuration ownership.
use bez_platform::runtime_update::hash_bytes;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) fn read_source(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 8 * 1024 * 1024
    {
        return Err("unsafe Xray source configuration".into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|error| error.to_string())?;
    if !file
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("Xray source configuration is not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("Xray source configuration exceeds limit".into());
    }
    Ok(bytes)
}
fn sync_outcome(value: Value) -> Result<(), String> {
    if value["revoked"] == true {
        return Err("egress guard grant revoked; existing streams must close".into());
    }
    Ok(())
}
pub(super) struct GuardWatch {
    revision: String,
    started: Instant,
    ready: bool,
}
impl GuardWatch {
    pub(super) fn new(revision: String) -> Self {
        Self {
            revision,
            started: Instant::now(),
            ready: false,
        }
    }
    fn verify_revision(&self, revision: &str) -> Result<(), String> {
        if self.revision != revision {
            return Err("Xray source configuration changed; restart required".into());
        }
        Ok(())
    }
    fn record(&mut self, elapsed: Duration, outcome: Result<(), String>) -> Result<(), String> {
        match outcome {
            Ok(()) => {
                self.ready = true;
                Ok(())
            }
            Err(error)
                if !self.ready
                    && elapsed < Duration::from_secs(8)
                    && matches!(
                        error.as_str(),
                        "Xray did not accept egress guard rules"
                            | "egress guard readback failed"
                            | "egress guard API timed out"
                    ) =>
            {
                Ok(())
            }
            Err(error) => Err(format!("egress guard enforcement failed: {error}")),
        }
    }
    pub(super) fn tick(
        &mut self,
        binary: &Path,
        config: &Path,
        runtime: Option<&Value>,
        child_pid: u32,
    ) -> Result<(), String> {
        self.verify_revision(&hash_bytes(&read_source(config)?))?;
        let outcome =
            bez_platform::adapters::egress_guard::sync(binary, config, runtime, child_pid)
                .and_then(sync_outcome);
        // A source edit during the API call must also terminate the old runtime.
        self.verify_revision(&hash_bytes(&read_source(config)?))?;
        self.record(self.started.elapsed(), outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unavailable() -> Result<(), String> {
        Err("Xray did not accept egress guard rules".into())
    }
    #[test]
    fn watchdog_revocation_terminates_existing_streams_even_during_startup() {
        let mut watch = GuardWatch::new("source".into());
        assert!(watch
            .record(
                Duration::ZERO,
                sync_outcome(serde_json::json!({"enabled":true,"revoked":true}))
            )
            .is_err());
    }
    #[test]
    fn watchdog_startup_grace_is_bounded_and_not_reset_by_errors() {
        let mut watch = GuardWatch::new("source".into());
        assert!(watch.record(Duration::from_secs(0), unavailable()).is_ok());
        assert!(watch.record(Duration::from_secs(7), unavailable()).is_ok());
        assert!(watch.record(Duration::from_secs(8), unavailable()).is_err());
    }
    #[test]
    fn watchdog_first_success_ends_startup_grace() {
        let mut watch = GuardWatch::new("source".into());
        assert!(watch.record(Duration::from_secs(1), Ok(())).is_ok());
        assert!(watch.record(Duration::from_secs(2), unavailable()).is_err());
    }
    #[test]
    fn watchdog_non_api_errors_are_fatal_even_during_startup() {
        let mut watch = GuardWatch::new("source".into());
        assert!(watch
            .record(Duration::ZERO, Err("guard API must be loopback".into()))
            .is_err());
        assert!(watch
            .record(Duration::ZERO, Err("invalid guard source".into()))
            .is_err());
    }
    #[test]
    fn watchdog_changed_source_stops_before_api_even_during_startup() {
        let watch = GuardWatch::new("original".into());
        assert!(watch.verify_revision("original").is_ok());
        assert!(watch.verify_revision("new-config").is_err());
    }
}

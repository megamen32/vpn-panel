//! Small user-owned CLI effects shared with the existing desktop state files.
use super::macos_live::DesktopSnapshot;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryAction {
    On,
    Off,
    Status,
}

#[derive(Debug)]
pub struct UserCliError {
    path: PathBuf,
    message: String,
}

impl fmt::Display for UserCliError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "invalid BezVPN user state {}: {}",
            self.path.display(),
            self.message
        )
    }
}
impl std::error::Error for UserCliError {}

fn invalid(path: &Path, message: impl Into<String>) -> UserCliError {
    UserCliError {
        path: path.into(),
        message: message.into(),
    }
}

fn existing_state(path: &Path) -> Result<Option<Vec<u8>>, UserCliError> {
    match fs::symlink_metadata(path) {
        Ok(info) => {
            if !info.is_file() || info.file_type().is_symlink() || info.len() > 16 {
                return Err(invalid(
                    path,
                    "telemetry state must be a small regular file",
                ));
            }
            fs::read(path)
                .map(Some)
                .map_err(|error| invalid(path, error.to_string()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(invalid(path, error.to_string())),
    }
}

fn write_atomic(path: &Path, payload: &[u8]) -> Result<(), UserCliError> {
    let dir = path
        .parent()
        .ok_or_else(|| invalid(path, "missing parent"))?;
    if !dir.is_dir() {
        return Err(invalid(path, "installed state directory is unavailable"));
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| invalid(path, error.to_string()))?
        .as_nanos();
    let tmp = dir.join(format!(".telemetry-next-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<(), io::Error> {
        let mut file = options.open(&tmp)?;
        file.write_all(payload)?;
        file.sync_all()?;
        // Never follow a symlink in the original file at the activation edge.
        if fs::symlink_metadata(path).is_ok_and(|info| info.file_type().is_symlink()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "telemetry symlink rejected",
            ));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|error| invalid(path, error.to_string()))
}

/// Native telemetry is the same user-owned state file the Python control plane
/// already consumes. This is not a second or shadow Rust state store.
pub fn telemetry(dir: &Path, action: TelemetryAction) -> Result<String, UserCliError> {
    let path = dir.join("telemetry");
    let existing = existing_state(&path)?;
    match action {
        TelemetryAction::Status => {
            let on = existing
                .as_deref()
                .is_some_and(|bytes| bytes.starts_with(b"on\n") || bytes == b"on");
            Ok(if on { "on" } else { "off" }.into())
        }
        TelemetryAction::On | TelemetryAction::Off => {
            let enabled = action == TelemetryAction::On;
            write_atomic(&path, if enabled { b"on\n" } else { b"off\n" })?;
            Ok(if enabled {
                "BezVPN: телеметрия endpoint-проверок включена"
            } else {
                "BezVPN: телеметрия endpoint-проверок выключена"
            }
            .into())
        }
    }
}

/// Shell environment exports are text, not a global operating-system proxy change.
pub fn proxy_exports(state: &DesktopSnapshot) -> String {
    format!(
        "export http_proxy=http://127.0.0.1:{http}\n\
         export https_proxy=http://127.0.0.1:{http}\n\
         export all_proxy=socks5h://127.0.0.1:{socks}\n\
         export HTTP_PROXY=http://127.0.0.1:{http}\n\
         export HTTPS_PROXY=http://127.0.0.1:{http}\n\
         export ALL_PROXY=socks5h://127.0.0.1:{socks}",
        http = state.http_port,
        socks = state.socks_port
    )
}

pub fn unproxy_exports() -> &'static str {
    "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    #[test]
    fn native_telemetry_is_atomic_and_uses_existing_file() {
        let root = std::env::temp_dir().join(format!(
            "bez-telemetry-unit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        assert_eq!(telemetry(&root, TelemetryAction::Status).unwrap(), "off");
        assert!(telemetry(&root, TelemetryAction::On)
            .unwrap()
            .contains("включена"));
        assert_eq!(fs::read(root.join("telemetry")).unwrap(), b"on\n");
        assert_eq!(telemetry(&root, TelemetryAction::Status).unwrap(), "on");
        assert!(telemetry(&root, TelemetryAction::Off)
            .unwrap()
            .contains("выключена"));
        assert_eq!(telemetry(&root, TelemetryAction::Status).unwrap(), "off");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(root.join("telemetry"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn telemetry_refuses_symlink_file() {
        use std::os::unix::fs::symlink;
        let root =
            std::env::temp_dir().join(format!("bez-telemetry-symlink-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("other"), "on\n").unwrap();
        symlink(root.join("other"), root.join("telemetry")).unwrap();
        assert!(telemetry(&root, TelemetryAction::Off).is_err());
        assert_eq!(fs::read(root.join("other")).unwrap(), b"on\n");
        fs::remove_dir_all(root).unwrap();
    }
}

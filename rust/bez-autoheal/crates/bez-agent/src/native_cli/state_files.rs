//! The client's own files: read whole, replaced whole, never through a link.
use super::*;

pub(super) fn read_file(path: &Path, limit: u64, private: bool) -> Result<Vec<u8>> {
    #[cfg(windows)]
    {
        bez_platform::adapters::windows_native::reject_reparse(path)?;
        let _ = private;
    }
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || info.file_type().is_symlink() || info.len() > limit {
        return Err("unsafe or oversized state file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if private && (info.uid() != uid() || info.mode() & 0o077 != 0) {
            return Err("private state must be owned by this user with mode 0600".into());
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        options.custom_flags(0x100);
        #[cfg(not(target_os = "macos"))]
        options.custom_flags(0x20000);
    }
    let file = options.open(path)?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("state file exceeds read limit".into());
    }
    Ok(data)
}
pub(super) fn text(path: &Path) -> Result<String> {
    Ok(String::from_utf8(read_file(path, MAX_FILE, false)?)?)
}
pub(super) fn optional_json(path: &Path, fallback: Value) -> Result<Value> {
    revisioned_json(path, fallback).map(|(value, _)| value)
}
/// A JSON file and the revision of the very bytes it was parsed from, so a
/// later comparison speaks about the same file contents as the parsed value.
pub(super) fn revisioned_json(path: &Path, fallback: Value) -> Result<(Value, Option<String>)> {
    match read_file(path, MAX_FILE, false) {
        Ok(bytes) => Ok((
            serde_json::from_slice(&bytes)?,
            Some(bez_platform::runtime_update::hash_bytes(&bytes)),
        )),
        Err(_) if !path.exists() => Ok((fallback, None)),
        Err(e) => Err(e),
    }
}
#[cfg(windows)]
pub(super) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    bez_platform::adapters::windows_native::atomic_write(path, bytes).map_err(Into::into)
}
#[cfg(not(windows))]
pub(super) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("refusing to replace non-regular state".into());
        }
    }
    let parent = path.parent().ok_or("state parent missing")?;
    let temp = parent.join(format!(
        ".native-{}-{}",
        std::process::id(),
        secure_token()?
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut f = opts.open(&temp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        bez_platform::runtime_update::sync_directory(parent)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    result
}
pub(super) fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

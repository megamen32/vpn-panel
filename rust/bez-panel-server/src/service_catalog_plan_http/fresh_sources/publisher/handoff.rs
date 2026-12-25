//! Coordinated legacy draft fence. Updated Node writer uses the same mkdir
//! lock; native generation ownership changes under Location's directory flock.
//! No process is stopped here. Upgrade/stop older unfenced binaries first.
use super::{
    directory, read_snapshot, scoped_child, CatalogGenerationPublishError as Error,
    GenerationOwner, Location, MAX_SNAPSHOT_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::fs::MetadataExt,
};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogOwnerHandoff {
    Fence,
    Activate,
    Rollback,
    Verify,
}
struct LegacyLock<'a> {
    dir: &'a File,
    name: CString,
}
impl Drop for LegacyLock<'_> {
    fn drop(&mut self) {
        // Only remove the directory created by this command, never contents.
        unsafe {
            libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}
fn lock<'a>(dir: &'a File, name: CString) -> Result<LegacyLock<'a>, Error> {
    // mkdir is the exact interprocess lock shared with the legacy Node bridge.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(Error::LockUnavailable);
    }
    Ok(LegacyLock { dir, name })
}
fn suffixed(name: &CString, suffix: &[u8]) -> Result<CString, Error> {
    CString::new([name.as_bytes(), suffix].concat()).map_err(|_| Error::InvalidManifest)
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn marker_value(
    manifest: &Path,
    location: &Location,
    legacy_bytes: &Option<Vec<u8>>,
) -> Result<Value, Error> {
    Ok(
        json!({"schemaVersion":1,"manifest":manifest.to_str().ok_or(Error::InvalidManifest)?,
      "generation":location.generation.to_str().map_err(|_|Error::InvalidManifest)?,
      "draftDigest":legacy_bytes.as_deref().map(digest)}),
    )
}
fn create_marker(dir: &File, name: &CString, value: &Value) -> Result<(), Error> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(Error::UnsafeDestination);
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let bytes = serde_json::to_vec(value).map_err(|_| Error::InvalidObservation)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::CommitUnknown)?;
    dir.sync_all().map_err(|_| Error::CommitUnknown)
}
fn switch_manifest(
    location: &Location,
    manifest: &Path,
    owner: GenerationOwner,
) -> Result<(), Error> {
    let parent = manifest.parent().ok_or(Error::InvalidManifest)?;
    let name = scoped_child(parent, manifest).ok_or(Error::InvalidManifest)?;
    let generation = location
        .generation
        .to_str()
        .map_err(|_| Error::InvalidManifest)?;
    let value = match owner {
        GenerationOwner::External => json!({"schemaVersion":1,"generation":generation}),
        GenerationOwner::Native => {
            json!({"schemaVersion":2,"generation":generation,"draftOwner":"native"})
        }
    };
    location.write_value(&name, value, 8 * 1024)
}
fn same_draft(location: &Location, legacy: &Option<Value>) -> Result<(), Error> {
    let current = location.current()?;
    if &current["draft"] != legacy.as_ref().unwrap_or(&Value::Null) {
        return Err(Error::NativeOwnedDraft);
    }
    Ok(())
}
/// Fence before capture; activate only an exact external observation; rollback
/// an interrupted activation only while no native draft has diverged. Native
/// HTTP/CLI writes re-read the owner under the same generation directory lock.
pub fn catalog_owner_handoff(
    mode: CatalogOwnerHandoff,
    legacy: &Path,
    manifest: &Path,
) -> Result<(), Error> {
    let parent = legacy.parent().ok_or(Error::InvalidManifest)?;
    let name = scoped_child(parent, legacy).ok_or(Error::InvalidManifest)?;
    let dir = directory(parent).map_err(|_| Error::UnsafeDestination)?;
    let uid = dir.metadata().map_err(|_| Error::UnsafeDestination)?.uid();
    if legacy == manifest {
        return Err(Error::InvalidManifest);
    }
    let marker = suffixed(&name, b".native-owner")?;
    let _lease = lock(&dir, suffixed(&name, b".owner-lock")?)?;
    let location = Location::open(manifest)?;
    if manifest.parent().is_some_and(|p| p == parent)
        && location.generation.as_bytes() == name.as_bytes()
    {
        return Err(Error::InvalidManifest);
    }
    let old_bytes = super::source::read_pinned(&dir, uid, &name, true, MAX_SNAPSHOT_BYTES)?;
    let old = old_bytes
        .as_deref()
        .map(serde_json::from_slice::<Value>)
        .transpose()
        .map_err(|_| Error::InvalidObservation)?;
    let expected = marker_value(manifest, &location, &old_bytes)?;
    let current =
        read_snapshot(&dir, uid, &marker, false, 8 * 1024).map_err(|_| Error::UnsafeDestination)?;
    if mode == CatalogOwnerHandoff::Fence {
        if location.owner != GenerationOwner::External {
            return Err(Error::NativeOwnedDraft);
        }
        return match current {
            None => create_marker(&dir, &marker, &expected),
            Some(found) if found == expected => Ok(()),
            _ => Err(Error::InvalidManifest),
        };
    }
    if current.as_ref() != Some(&expected) {
        return Err(Error::InvalidManifest);
    }
    match mode {
        CatalogOwnerHandoff::Activate => {
            same_draft(&location, &old)?;
            if location.owner == GenerationOwner::External {
                switch_manifest(&location, manifest, GenerationOwner::Native)?;
            }
        }
        CatalogOwnerHandoff::Rollback => {
            if location.owner == GenerationOwner::Native {
                same_draft(&location, &old)?;
                switch_manifest(&location, manifest, GenerationOwner::External)?;
            } else if read_snapshot(
                &location.dir,
                location.uid,
                &location.generation,
                false,
                MAX_SNAPSHOT_BYTES,
            )
            .map_err(|_| Error::InvalidObservation)?
            .is_some()
            {
                // Refuse to unfence a legacy draft behind a diverged generation
                // even if an operator already replaced the manifest externally.
                same_draft(&location, &old)?;
            }
            if unsafe { libc::unlinkat(dir.as_raw_fd(), marker.as_ptr(), 0) } != 0 {
                return Err(Error::CommitUnknown);
            }
            dir.sync_all().map_err(|_| Error::CommitUnknown)?;
        }
        CatalogOwnerHandoff::Verify => {
            if location.owner != GenerationOwner::Native {
                return Err(Error::InvalidManifest);
            }
        }
        CatalogOwnerHandoff::Fence => unreachable!(),
    }
    Ok(())
}

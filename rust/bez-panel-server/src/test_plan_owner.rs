//! Canonical test-plan write owner, separate from read-only page and runner.
//! The caller supplies one explicitly approved canonical test-plan path.
//! No target host data or command is returned.
use crate::{
    admin_test_plan::project_plan,
    admin_test_target_change::{target_enabled, TargetChangeError},
    pinned_small_state::{self, digest, StateFile},
};
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

const PLAN: StateFile = StateFile {
    name: c"test-plan.json",
    pending: c".test-plan.json.pending",
    limit: 1024 * 1024,
};
const MARKER: StateFile = StateFile {
    name: c"test-plan.json.native-owner",
    pending: c".test-plan.json.native-owner.pending",
    limit: 1024,
};
const LOCK: &std::ffi::CStr = c"test-plan.json.owner-lock";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Uncertain,
    Conflict,
    InvalidRequest,
    UnknownTarget,
}
type Result<T> = std::result::Result<T, Error>;
pub struct TestPlanOwner {
    path: PathBuf,
    dir: File,
}
struct LegacyLock<'a> {
    dir: &'a File,
    dev: u64,
    ino: u64,
}
impl Drop for LegacyLock<'_> {
    fn drop(&mut self) {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let rc = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                LOCK.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let stat = unsafe { stat.assume_init() };
            if stat.st_dev == self.dev
                && stat.st_ino == self.ino
                && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            {
                unsafe {
                    libc::unlinkat(self.dir.as_raw_fd(), LOCK.as_ptr(), libc::AT_REMOVEDIR);
                }
            }
        }
    }
}
impl TestPlanOwner {
    fn open_path(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path.file_name().and_then(|v| v.to_str()) != Some("test-plan.json")
            || path.canonicalize().map_err(|_| Error::Unavailable)? != path
        {
            return Err(Error::Unavailable);
        }
        let parent = path.parent().ok_or(Error::Unavailable)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|_| Error::Unavailable)?;
        pinned_small_state::owner_dir(&dir).map_err(|_| Error::Unavailable)?;
        Ok(Self {
            path: path.to_owned(),
            dir,
        })
    }
    fn named(&self) -> Result<()> {
        let pinned = self.dir.metadata().map_err(|_| Error::Unavailable)?;
        let named = std::fs::symlink_metadata(self.path.parent().ok_or(Error::Unavailable)?)
            .map_err(|_| Error::Unavailable)?;
        if !named.is_dir() || pinned.dev() != named.dev() || pinned.ino() != named.ino() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn lock(&self) -> Result<LegacyLock<'_>> {
        self.named()?;
        // mkdir shared exactly with legacy writer. No recursive cleanup.
        if unsafe { libc::mkdirat(self.dir.as_raw_fd(), LOCK.as_ptr(), 0o700) } != 0 {
            return Err(Error::Conflict);
        }
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                LOCK.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Error::Unavailable);
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata().map_err(|_| Error::Unavailable)?;
        let held = LegacyLock {
            dir: &self.dir,
            dev: m.dev(),
            ino: m.ino(),
        };
        self.named()?;
        Ok(held)
    }
    fn marker_value(&self, initial: &str) -> Value {
        json!({"schemaVersion":1,"owner":"native-test-plan","pathDigest":hex::encode(digest(self.path.as_os_str().as_encoded_bytes())),"initialDigest":initial})
    }
    fn checked_marker(&self, dir: &File) -> Result<Vec<u8>> {
        MARKER
            .require_no_pending(dir)
            .map_err(|_| Error::Unavailable)?;
        let raw = MARKER.read(dir).map_err(|_| Error::Unavailable)?;
        let marker: Value = serde_json::from_slice(&raw).map_err(|_| Error::Unavailable)?;
        let initial = marker["initialDigest"]
            .as_str()
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or(Error::Unavailable)?;
        if marker != self.marker_value(initial) {
            return Err(Error::Unavailable);
        }
        Ok(raw)
    }
    fn current(dir: &File) -> Result<(Vec<u8>, Value)> {
        PLAN.require_no_pending(dir)
            .map_err(|_| Error::Unavailable)?;
        let raw = PLAN.read(dir).map_err(|_| Error::Unavailable)?;
        let value = serde_json::from_slice(&raw).map_err(|_| Error::Unavailable)?;
        project_plan(&value).map_err(|_| Error::Unavailable)?;
        Ok((raw, value))
    }

    pub fn open(path: &Path) -> Result<Self> {
        let owner = Self::open_path(path)?;
        {
            let _legacy = owner.lock()?;
            let dir = pinned_small_state::lock(&owner.dir).map_err(|_| Error::Conflict)?;
            owner.checked_marker(&dir)?;
            Self::current(&dir)?;
        }
        Ok(owner)
    }
    pub fn fence(path: &Path, expected: &str) -> Result<()> {
        let owner = Self::open_path(path)?;
        let _legacy = owner.lock()?;
        let dir = pinned_small_state::lock(&owner.dir).map_err(|_| Error::Conflict)?;
        let (raw, _) = Self::current(&dir)?;
        if hex::encode(digest(&raw)) != expected {
            return Err(Error::Conflict);
        }
        let marker =
            serde_json::to_vec(&owner.marker_value(expected)).map_err(|_| Error::Unavailable)?;
        MARKER
            .create(&dir, &marker)
            .map_err(|_| Error::Unavailable)?;
        owner.named()
    }
    pub fn rollback(path: &Path, expected: &str) -> Result<()> {
        let owner = Self::open_path(path)?;
        let _legacy = owner.lock()?;
        let dir = pinned_small_state::lock(&owner.dir).map_err(|_| Error::Conflict)?;
        let marker = owner.checked_marker(&dir)?;
        let (raw, _) = Self::current(&dir)?;
        if hex::encode(digest(&raw)) != expected {
            return Err(Error::Conflict);
        }
        MARKER
            .remove(&dir, digest(&marker))
            .map_err(|_| Error::Unavailable)?;
        owner.named()
    }
    pub fn set_enabled(&self, target: &str, enabled: bool) -> Result<Value> {
        let _legacy = self.lock()?;
        let dir = pinned_small_state::lock(&self.dir).map_err(|_| Error::Conflict)?;
        self.checked_marker(&dir)?;
        let (raw, plan) = Self::current(&dir)?;
        let change = target_enabled(&plan, target, enabled).map_err(|e| match e {
            TargetChangeError::InvalidRequest => Error::InvalidRequest,
            TargetChangeError::UnknownTarget => Error::UnknownTarget,
            TargetChangeError::InvalidPlan => Error::Unavailable,
        })?;
        let mut bytes = serde_json::to_vec_pretty(&change.next).map_err(|_| Error::Unavailable)?;
        bytes.push(b'\n');
        PLAN.replace(&dir, digest(&raw), &bytes)
            .map_err(|e| match e {
                pinned_small_state::Error::Stale => Error::Conflict,
                pinned_small_state::Error::DurabilityUnknown => Error::Uncertain,
                _ => Error::Unavailable,
            })?;
        self.named().map_err(|_| Error::Uncertain)?;
        Ok(change.reply)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}
pub fn cli_error(_: Error) -> io::Error {
    io::Error::other("test plan owner transition rejected")
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pinned_small_state::FixtureDirectory;
    #[test]
    fn actual_raw_compare_and_swap_rejects_stale_observation() {
        let raw = b"{\"testTargets\":[],\"httpChecks\":[]}";
        let lab = FixtureDirectory::new(b"/tmp/bezvpn-test-plan-cas-XXXXXX\0", &PLAN, raw).unwrap();
        let dir = lab.lock().unwrap();
        assert_eq!(
            PLAN.replace(&dir, digest(b"older observation"), b"stale write"),
            Err(pinned_small_state::Error::Stale)
        );
        assert_eq!(PLAN.read(&dir).unwrap(), raw);
        PLAN.require_no_pending(&dir).unwrap();
    }
}

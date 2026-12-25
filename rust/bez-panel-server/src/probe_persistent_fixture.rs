//! Persistent synthetic probe fixture owner. Never admits probe.sh or any
//! path-selected remote command. Restart must observe the existing lease,
//! never silently create Idle. This is a fixture, not a production owner.
use crate::{
    pinned_small_state::{self, digest, StateFile},
    probe_runner_fixture::{Error, ProbeLeaseStore},
    probe_runner_owner::{self, LeaseState, ProbeError, ProbeRequest, ProcessIdentity},
};
use std::{
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Error>;
const LEASE: StateFile = StateFile {
    name: c"probe.lease",
    pending: c".probe.lease.pending",
    limit: 512,
};
const MARKER: StateFile = StateFile {
    name: c"probe.fixture-native-owner",
    pending: c".probe.fixture-native-owner.pending",
    limit: 64,
};
const PROCESS_LOCK: &std::ffi::CStr = c"probe.fixture-process-lock";
const LEGACY_LOCK: &std::ffi::CStr = c"probe.fixture-legacy-lock";
const FIXTURE_MARKER: &[u8] = b"native-probe-fixture-v1\n";
const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
fn fixture_dir(path: &Path) -> Result<File> {
    if !path.is_absolute()
        || path.canonicalize().map_err(|_| Error::Store)? != path
        || !matches!(
            path.parent().and_then(Path::to_str),
            Some("/tmp" | "/var/tmp")
        )
        || !path
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.starts_with("bezvpn-probe-owner-fixture-"))
    {
        return Err(Error::Store);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(DIR_FLAGS)
        .open(path)
        .map_err(|_| Error::Store)?;
    pinned_small_state::owner_dir(&dir)?;
    Ok(dir)
}
fn named(path: &Path, dir: &File) -> Result<()> {
    let p = dir.metadata().map_err(|_| Error::Store)?;
    let n = std::fs::symlink_metadata(path).map_err(|_| Error::Store)?;
    if !n.is_dir() || p.dev() != n.dev() || p.ino() != n.ino() {
        return Err(Error::Store);
    }
    Ok(())
}
fn open_process_lock(dir: &File, create: bool) -> Result<File> {
    let flags = libc::O_RDWR
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | if create {
            libc::O_CREAT | libc::O_EXCL
        } else {
            0
        };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), PROCESS_LOCK.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(Error::Store);
    }
    let lock = unsafe { File::from_raw_fd(fd) };
    let meta = lock.metadata().map_err(|_| Error::Store)?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(Error::Store);
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Decision(ProbeError::ReconcileRequired));
    }
    Ok(lock)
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
                LEGACY_LOCK.as_ptr(),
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
                    libc::unlinkat(
                        self.dir.as_raw_fd(),
                        LEGACY_LOCK.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
    }
}
fn legacy_lock(dir: &File) -> Result<LegacyLock<'_>> {
    if unsafe { libc::mkdirat(dir.as_raw_fd(), LEGACY_LOCK.as_ptr(), 0o700) } != 0 {
        return Err(Error::Decision(ProbeError::ReconcileRequired));
    }
    let fd = unsafe { libc::openat(dir.as_raw_fd(), LEGACY_LOCK.as_ptr(), DIR_FLAGS) };
    if fd < 0 {
        return Err(Error::Store);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|_| Error::Store)?;
    Ok(LegacyLock {
        dir,
        dev: meta.dev(),
        ino: meta.ino(),
    })
}
/// Only a freshly-created explicitly named private fixture directory qualifies.
/// Fence fails if the synthetic legacy owner holds its lifetime lock. Marker
/// is written before lease; interrupted init remains fail-closed.
pub fn initialize_fixture(path: &Path) -> Result<()> {
    let dir = fixture_dir(path)?;
    let _legacy = legacy_lock(&dir)?;
    let held = pinned_small_state::lock(&dir)?;
    // No implicit cleanup or replacement of any existing source state.
    for entry in std::fs::read_dir(path).map_err(|_| Error::Store)? {
        let entry = entry.map_err(|_| Error::Store)?;
        if entry.file_name() != LEGACY_LOCK.to_str().expect("static name") {
            return Err(Error::Store);
        }
    }
    named(path, &dir)?;
    MARKER.create(&held, FIXTURE_MARKER)?;
    let process = open_process_lock(&held, true)?;
    process.sync_all().map_err(|_| Error::Store)?;
    LEASE.create(&held, LeaseState::Idle.encode().as_bytes())?;
    named(path, &dir)?;
    Ok(())
}

pub struct PersistentFixture {
    path: PathBuf,
    dir: File,
    // OS lifetime lock prevents two native HTTP owners of even Idle state.
    // Crash releases this lock, not the durable lease.
    _process_owner: File,
}
impl PersistentFixture {
    pub fn open(path: &Path) -> Result<Self> {
        let dir = fixture_dir(path)?;
        let process = open_process_lock(&dir, false)?;
        let owner = Self {
            path: path.to_owned(),
            dir,
            _process_owner: process,
        };
        // Observe existing state, including Prepared/Running, never reset.
        owner.state()?;
        Ok(owner)
    }
    fn read_locked(&self, dir: &File) -> Result<(Vec<u8>, LeaseState)> {
        named(&self.path, &self.dir)?;
        let process = self._process_owner.metadata().map_err(|_| Error::Store)?;
        let named_process = std::fs::symlink_metadata(
            self.path
                .join(PROCESS_LOCK.to_str().expect("static process lock")),
        )
        .map_err(|_| Error::Store)?;
        if !named_process.is_file()
            || process.dev() != named_process.dev()
            || process.ino() != named_process.ino()
        {
            return Err(Error::Store);
        }
        MARKER.require_no_pending(dir)?;
        if MARKER.read(dir)? != FIXTURE_MARKER {
            return Err(Error::Store);
        }
        LEASE.require_no_pending(dir)?;
        let raw = LEASE.read(dir)?;
        let value = std::str::from_utf8(&raw)
            .map_err(|_| Error::Decision(ProbeError::ReconcileRequired))?;
        let state = LeaseState::decode(value)?;
        Ok((raw, state))
    }
    fn transition(
        &self,
        decide: impl FnOnce(&LeaseState) -> std::result::Result<LeaseState, ProbeError>,
    ) -> Result<LeaseState> {
        let dir = pinned_small_state::lock(&self.dir)?;
        let (raw, before) = self.read_locked(&dir)?;
        let after = decide(&before)?;
        LEASE.replace(&dir, digest(&raw), after.encode().as_bytes())?;
        named(&self.path, &self.dir)?;
        Ok(after)
    }
}
impl ProbeLeaseStore for PersistentFixture {
    fn path(&self) -> &Path {
        &self.path
    }
    fn state(&self) -> Result<LeaseState> {
        let held = pinned_small_state::lock(&self.dir)?;
        self.read_locked(&held).map(|(_, state)| state)
    }
    fn prepare(&self, lease: u64, request: ProbeRequest) -> Result<LeaseState> {
        self.transition(|s| probe_runner_owner::prepare(s, lease, request))
    }
    fn record_spawn(&self, lease: u64, process: ProcessIdentity) -> Result<LeaseState> {
        self.transition(|s| probe_runner_owner::record_spawn(s, lease, process))
    }
    fn record_exit(&self, lease: u64, process: &ProcessIdentity, code: i32) -> Result<LeaseState> {
        self.transition(|s| probe_runner_owner::record_exit(s, lease, process, code))
    }
}
/// Rollback only after all native owners have stopped and the durable state
/// is known Idle/Completed. Preserve ledger as an immutable receipt; remove
/// exact marker only. Stale Prepared/Running cannot be rolled back by guessing.
pub fn rollback_fixture(path: &Path) -> Result<()> {
    let dir = fixture_dir(path)?;
    let _legacy = legacy_lock(&dir)?;
    let _process = open_process_lock(&dir, false)?;
    let held = pinned_small_state::lock(&dir)?;
    named(path, &dir)?;
    MARKER.require_no_pending(&held)?;
    let marker = MARKER.read(&held)?;
    if marker != FIXTURE_MARKER {
        return Err(Error::Store);
    }
    LEASE.require_no_pending(&held)?;
    let raw = LEASE.read(&held)?;
    let state = LeaseState::decode(std::str::from_utf8(&raw).map_err(|_| Error::Store)?)?;
    if !matches!(state, LeaseState::Idle | LeaseState::Completed { .. }) {
        return Err(Error::Decision(ProbeError::ReconcileRequired));
    }
    MARKER.remove(&held, digest(&marker))?;
    named(path, &dir)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    #[test]
    fn restart_never_turns_prepared_into_idle() {
        let root = PathBuf::from("/var/tmp").join(format!(
            "bezvpn-probe-owner-fixture-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let result = (|| -> Result<()> {
            initialize_fixture(&root)?;
            let owner = PersistentFixture::open(&root)?;
            let request = ProbeRequest::from_query(Some("mac"), Some("both"))?;
            let prepared = owner.prepare(1, request)?;
            assert!(matches!(prepared, LeaseState::Prepared { lease: 1, .. }));
            drop(owner);
            let reopened = PersistentFixture::open(&root)?;
            assert_eq!(reopened.state()?, prepared);
            assert!(reopened.prepare(2, request).is_err());
            drop(reopened);
            assert!(rollback_fixture(&root).is_err());
            Ok(())
        })();
        // Only the fresh synthetic fixture; no real process was started.
        fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }
}

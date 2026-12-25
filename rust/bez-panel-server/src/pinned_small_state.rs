//! Shared private pinned-directory state transaction for isolated fixtures.
//! Names are fixed compile-time constants, never supplied by a user request.
use crate::directory_transaction_lock::lock_directory;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};
pub(crate) type Revision = [u8; 32];
type Result<T> = std::result::Result<T, Error>;
const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const READ_FLAGS: i32 = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
const CREATE_FLAGS: i32 =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Unsafe,
    Invalid,
    Stale,
    Busy,
    WriteFailed,
    DurabilityUnknown,
}
pub(crate) fn digest(raw: &[u8]) -> Revision {
    Sha256::digest(raw).into()
}
fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}
pub(crate) fn owner_dir(dir: &File) -> Result<(u64, u64)> {
    let m = dir.metadata().map_err(|_| Error::Unsafe)?;
    if !m.is_dir() || m.uid() != effective_uid() || m.mode() & 0o7777 != 0o700 {
        return Err(Error::Unsafe);
    }
    Ok((m.dev(), m.ino()))
}
fn owned_file(file: &File) -> Result<()> {
    let m = file.metadata().map_err(|_| Error::Unsafe)?;
    if !m.is_file() || m.uid() != effective_uid() || m.mode() & 0o7777 != 0o600 || m.nlink() != 1 {
        return Err(Error::Unsafe);
    }
    Ok(())
}
fn open_at(dir: &File, name: &CStr, flags: i32) -> io::Result<File> {
    // All names are compile-time constants, relative to a pinned directory FD.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600 as libc::mode_t) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}
pub(crate) fn lock(dir: &File) -> Result<File> {
    // Re-open ".", rather than dup, to get an independent open file
    // description. Directory inode lock matches publisher's flock convention.
    let held = open_at(dir, c".", DIR_FLAGS).map_err(|_| Error::Unsafe)?;
    if owner_dir(dir)? != owner_dir(&held)? {
        return Err(Error::Unsafe);
    }
    lock_directory(&held, Duration::from_secs(2), Duration::from_millis(10))
        .map_err(|_| Error::Busy)?;
    owner_dir(&held)?;
    Ok(held)
}

fn read(dir: &File, name: &CStr, limit: usize) -> Result<Vec<u8>> {
    owner_dir(dir)?;
    let file = open_at(dir, name, READ_FLAGS).map_err(|_| Error::Unsafe)?;
    read_opened(&file, limit)
}
fn read_opened(file: &File, limit: usize) -> Result<Vec<u8>> {
    owned_file(file)?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unsafe)?;
    if bytes.len() > limit {
        return Err(Error::Invalid);
    }
    owned_file(&file)?;
    Ok(bytes)
}
fn write_new(dir: &File, name: &CStr, raw: &[u8]) -> Result<File> {
    let mut file = open_at(dir, name, CREATE_FLAGS).map_err(|_| Error::WriteFailed)?;
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(Error::WriteFailed);
    }
    owned_file(&file)?;
    file.write_all(raw)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::WriteFailed)?;
    Ok(file)
}
// Only digest-named protected backups; no arbitrary caller path or overwrite.
fn backup_name(revision: Revision) -> std::ffi::CString {
    std::ffi::CString::new(format!(".secure.legacy-backup-{}", hex::encode(revision)))
        .expect("hex filename")
}
pub(crate) fn read_digest_backup(dir: &File, revision: Revision) -> Result<Vec<u8>> {
    let raw = read(dir, &backup_name(revision), 1024 * 1024)?;
    if digest(&raw) != revision {
        return Err(Error::Unsafe);
    }
    Ok(raw)
}
pub(crate) fn ensure_digest_backup(dir: &File, revision: Revision, raw: &[u8]) -> Result<()> {
    if digest(raw) != revision || raw.len() > 1024 * 1024 {
        return Err(Error::Invalid);
    }
    owner_dir(dir)?;
    let name = backup_name(revision);
    match open_at(dir, &name, READ_FLAGS) {
        Ok(f) => {
            if read_opened(&f, 1024 * 1024)? != raw {
                return Err(Error::Unsafe);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            write_new(dir, &name, raw)?;
        }
        Err(_) => return Err(Error::Unsafe),
    }
    dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
    if read_digest_backup(dir, revision)? != raw {
        return Err(Error::DurabilityUnknown);
    }
    Ok(())
}
struct Temp<'a> {
    dir: &'a File,
    installed: bool,
    pending: &'a CStr,
}
impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.installed {
            // Path was exclusively created by this invocation while holding the
            // lock; unknown pre-existing pending names are never removed.
            unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.pending.as_ptr(), 0) };
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ReplaceBoundary {
    StagedSynced,
    Renamed,
    DirectorySynced,
}
fn replace(
    dir: &File,
    expected: Revision,
    next: &[u8],
    name: &CStr,
    pending: &CStr,
    limit: usize,
    hook: &mut impl FnMut(ReplaceBoundary),
) -> Result<()> {
    if next.len() > limit {
        return Err(Error::Invalid);
    }
    // No implicit cleanup of a crashed/unknown pending file: fail closed.
    let mut file = open_at(dir, pending, CREATE_FLAGS).map_err(|_| Error::WriteFailed)?;
    let mut temp = Temp {
        dir,
        installed: false,
        pending,
    };
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(Error::WriteFailed);
    }
    owned_file(&file)?;
    file.write_all(next)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::WriteFailed)?;
    hook(ReplaceBoundary::StagedSynced);
    if digest(&read(dir, name, limit)?) != expected {
        return Err(Error::Stale);
    }
    owner_dir(dir)?;
    owned_file(&file)?;
    let named = open_at(dir, pending, READ_FLAGS).map_err(|_| Error::Unsafe)?;
    owned_file(&named)?;
    let staged = file.metadata().map_err(|_| Error::Unsafe)?;
    let named = named.metadata().map_err(|_| Error::Unsafe)?;
    if (staged.dev(), staged.ino()) != (named.dev(), named.ino()) {
        return Err(Error::Unsafe);
    }
    // SAFETY: both names resolve in the same pinned directory under its lock.
    if unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            pending.as_ptr(),
            dir.as_raw_fd(),
            name.as_ptr(),
        )
    } != 0
    {
        return Err(Error::WriteFailed);
    }
    temp.installed = true;
    hook(ReplaceBoundary::Renamed);
    // After rename, failure is an uncertain commit, never a successful receipt
    // or permission to blindly retry/rollback.
    dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
    if read(dir, name, limit).map_err(|_| Error::DurabilityUnknown)? != next {
        return Err(Error::DurabilityUnknown);
    }
    hook(ReplaceBoundary::DirectorySynced);
    Ok(())
}

/// Fixed state-file identity; the caller must hold the directory lock for
/// read/compare/write. A fixture path is created internally, never provided
/// to an HTTP or CLI request.
pub(crate) struct StateFile {
    pub(crate) name: &'static CStr,
    pub(crate) pending: &'static CStr,
    pub(crate) limit: usize,
}
impl StateFile {
    pub(crate) fn create(&self, dir: &File, raw: &[u8]) -> Result<()> {
        self.require_no_pending(dir)?;
        if raw.len() > self.limit {
            return Err(Error::Invalid);
        }
        write_new(dir, self.name, raw)?;
        dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
        if self.read(dir)? != raw {
            return Err(Error::DurabilityUnknown);
        }
        Ok(())
    }
    pub(crate) fn remove(&self, dir: &File, expected: Revision) -> Result<()> {
        self.require_no_pending(dir)?;
        if digest(&self.read(dir)?) != expected {
            return Err(Error::Stale);
        }
        if unsafe { libc::unlinkat(dir.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err(Error::WriteFailed);
        }
        dir.sync_all().map_err(|_| Error::DurabilityUnknown)
    }
    pub(crate) fn read(&self, dir: &File) -> Result<Vec<u8>> {
        read(dir, self.name, self.limit)
    }
    pub(crate) fn replace(&self, dir: &File, expected: Revision, next: &[u8]) -> Result<()> {
        self.replace_observed(dir, expected, next, &mut |_| {})
    }
    pub(crate) fn replace_observed(
        &self,
        dir: &File,
        expected: Revision,
        next: &[u8],
        hook: &mut impl FnMut(ReplaceBoundary),
    ) -> Result<()> {
        replace(
            dir,
            expected,
            next,
            self.name,
            self.pending,
            self.limit,
            hook,
        )
    }
    // Read only a verified pending file. The caller must additionally prove
    // this candidate is the exact legal journal transition before adoption.
    pub(crate) fn read_pending(&self, dir: &File) -> Result<Option<Vec<u8>>> {
        owner_dir(dir)?;
        match open_at(dir, self.pending, READ_FLAGS) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Error::Unsafe),
            Ok(file) => read_opened(&file, self.limit).map(Some),
        }
    }
    /// Explicit recovery only after a higher-level durable journal proved the
    /// exact candidate. Never remove an unknown or mismatched pending file.
    pub(crate) fn recover_known(&self, dir: &File, expected: Revision, next: &[u8]) -> Result<()> {
        if next.len() > self.limit {
            return Err(Error::Invalid);
        }
        let current = self.read(dir)?;
        if current == next {
            self.require_no_pending(dir)?;
            dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
            return if self.read(dir)? == next {
                Ok(())
            } else {
                Err(Error::DurabilityUnknown)
            };
        }
        if digest(&current) != expected {
            return Err(Error::Stale);
        }
        let file = match open_at(dir, self.pending, READ_FLAGS) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return self.replace(dir, expected, next)
            }
            Err(_) => return Err(Error::Unsafe),
            Ok(file) => file,
        };
        if read_opened(&file, self.limit)? != next {
            return Err(Error::Unsafe);
        }
        file.sync_all().map_err(|_| Error::DurabilityUnknown)?;
        owner_dir(dir)?;
        let named = open_at(dir, self.pending, READ_FLAGS).map_err(|_| Error::Unsafe)?;
        let a = file.metadata().map_err(|_| Error::Unsafe)?;
        let b = named.metadata().map_err(|_| Error::Unsafe)?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) || read_opened(&named, self.limit)? != next {
            return Err(Error::Unsafe);
        }
        if digest(&self.read(dir)?) != expected {
            return Err(Error::Stale);
        }
        owned_file(&file)?;
        // SAFETY: pinned, held directory and fixed names, exact known bytes and
        // inode rechecked. Never follow a substituted destination symlink.
        if unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                self.pending.as_ptr(),
                dir.as_raw_fd(),
                self.name.as_ptr(),
            )
        } != 0
        {
            return Err(Error::WriteFailed);
        }
        dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
        if self.read(dir).map_err(|_| Error::DurabilityUnknown)? != next {
            return Err(Error::DurabilityUnknown);
        }
        Ok(())
    }
    pub(crate) fn require_no_pending(&self, dir: &File) -> Result<()> {
        match open_at(dir, self.pending, READ_FLAGS) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(Error::Unsafe),
        }
    }
}

pub(crate) struct FixtureDirectory {
    path: PathBuf,
    dir: File,
}
impl FixtureDirectory {
    pub(crate) fn new(template: &'static [u8], state: &StateFile, raw: &[u8]) -> Result<Self> {
        if raw.len() > state.limit {
            return Err(Error::Invalid);
        }
        let mut template = template.to_vec();
        let pointer = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if pointer.is_null() {
            return Err(Error::Unsafe);
        }
        let path = PathBuf::from(OsString::from_vec(
            unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec(),
        ));
        let built = (|| {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(DIR_FLAGS)
                .open(&path)
                .map_err(|_| Error::Unsafe)?;
            owner_dir(&dir)?;
            write_new(&dir, state.name, raw)?;
            dir.sync_all().map_err(|_| Error::WriteFailed)?;
            Ok(Self {
                path: path.clone(),
                dir,
            })
        })();
        if built.is_err() {
            let _ = fs::remove_dir_all(&path);
        }
        built
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn lock(&self) -> Result<File> {
        lock(&self.dir)
    }
}
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        if let (Ok(pinned), Ok(named)) = (self.dir.metadata(), fs::symlink_metadata(&self.path)) {
            if named.is_dir() && (pinned.dev(), pinned.ino()) == (named.dev(), named.ino()) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
}

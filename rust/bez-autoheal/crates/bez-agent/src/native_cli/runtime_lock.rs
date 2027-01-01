//! One change of the client at a time, also between its programs.
use super::*;

#[derive(Debug)]
pub(crate) struct RuntimeBusy;

impl std::fmt::Display for RuntimeBusy {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("another BezVPN operation owns the runtime lock")
    }
}

impl std::error::Error for RuntimeBusy {}

pub(crate) struct RuntimeLock {
    pub(super) _file: File,
}
impl RuntimeLock {
    pub(super) fn acquire(root: &Path) -> Result<Self> {
        Self::acquire_with_timeout(root, Duration::from_secs(5))
    }
    pub(super) fn try_acquire(root: &Path) -> Result<Option<Self>> {
        match Self::acquire_with_timeout(root, Duration::ZERO) {
            Ok(lock) => Ok(Some(lock)),
            Err(error) if error.is::<RuntimeBusy>() => Ok(None),
            Err(error) => Err(error),
        }
    }
    #[cfg(unix)]
    pub(super) fn inherited_file() -> Option<File> {
        use std::os::fd::FromRawFd;
        let fd = std::env::var("BEZ_RUNTIME_LOCK_FD")
            .ok()?
            .parse::<i32>()
            .ok()?;
        if fd < 3 {
            return None;
        }
        // The syscall rejects invalid descriptors without constructing an invalid
        // BorrowedFd. Only the successful, close-on-exec duplicate becomes ours.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            None
        } else {
            Some(unsafe { File::from_raw_fd(duplicate) })
        }
    }
    pub(super) fn acquire_with_timeout(root: &Path, timeout: Duration) -> Result<Self> {
        // Capture before opening anything: a stale descriptor number must not be
        // recycled by our own open and mistaken for an inherited lock.
        #[cfg(unix)]
        let inherited = Self::inherited_file();
        let path = root.join("runtime.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("unsafe runtime lock".into());
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            #[cfg(target_os = "macos")]
            opts.custom_flags(0x100);
            #[cfg(not(target_os = "macos"))]
            opts.custom_flags(0x20000);
        }
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0).custom_flags(0x0020_0000);
            let deadline = Instant::now() + timeout;
            loop {
                match opts.open(&path) {
                    Ok(file) => break file,
                    Err(error)
                        if matches!(error.raw_os_error(), Some(32 | 33))
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(30))
                    }
                    Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => {
                        return Err(RuntimeBusy.into())
                    }
                    Err(error) => return Err(format!("BezVPN runtime lock: {error}").into()),
                }
            }
        };
        #[cfg(not(windows))]
        let file = opts.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::{fs::MetadataExt, io::AsRawFd};
            let meta = file.metadata()?;
            if meta.uid() != uid() || meta.mode() & 0o022 != 0 {
                return Err("unsafe runtime lock owner".into());
            }
            // macOS /dev/fd path metadata can report a different device from
            // fstat. Check the actual owned descriptor, including flock ownership;
            // matching an inode alone does not exclude another open description.
            if let Some(inherited) = inherited {
                if inherited
                    .metadata()
                    .is_ok_and(|m| m.dev() == meta.dev() && m.ino() == meta.ino())
                    && unsafe { flock(inherited.as_raw_fd(), 2 | 4) } == 0
                {
                    return Ok(Self { _file: inherited });
                }
            }
            let deadline = Instant::now() + timeout;
            loop {
                if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                match error.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => {}
                    _ => return Err(error.into()),
                }
                if Instant::now() >= deadline {
                    return Err(RuntimeBusy.into());
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        Ok(Self { _file: file })
    }
}

#[cfg(not(windows))]
pub(crate) fn desktop_operation_lock() -> Result<RuntimeLock> {
    RuntimeLock::acquire(&state_dir()?)
}

#[cfg(all(test, unix))]
mod tests;

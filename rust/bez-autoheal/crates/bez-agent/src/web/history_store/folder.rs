//! The folder of the history: nobody else can change what lies there.
use super::*;

/// A checked directory handle anchors every Unix file operation. In particular,
/// a symlink substitution of the path cannot redirect a write after checking it.
pub(super) struct Directory {
    pub(super) path: PathBuf,
    pub(super) handle: File,
}
pub(super) fn failure(error: impl std::fmt::Display) -> String {
    format!("diagnostic history: {error}")
}
pub(super) fn check_owner(meta: &Metadata, private: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mask = if private { 0o077 } else { 0o022 };
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & mask != 0 {
            return Err(failure("unsafe file owner or permissions"));
        }
    }
    #[cfg(not(unix))]
    let _ = (meta, private);
    Ok(())
}
pub(super) fn file_meta(file: &File, private: bool, allow_links: bool) -> Result<Metadata> {
    let meta = file.metadata().map_err(failure)?;
    if !meta.is_file() {
        return Err(failure("expected a regular file"));
    }
    check_owner(&meta, private)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !allow_links && meta.nlink() != 1 {
            return Err(failure("hard-linked state is not allowed"));
        }
    }
    #[cfg(not(unix))]
    let _ = allow_links;
    Ok(meta)
}
pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}
#[cfg(unix)]
pub(super) fn c_name(name: &str) -> Result<std::ffi::CString> {
    if !valid_name(name) {
        return Err(failure("unsafe archive path"));
    }
    std::ffi::CString::new(name).map_err(failure)
}
impl Directory {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let before = fs::symlink_metadata(path).map_err(failure)?;
        if before.file_type().is_symlink() || !before.is_dir() {
            return Err(failure("unsafe history directory"));
        }
        check_owner(&before, false)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0200_0000 | 0x0020_0000);
        }
        let handle = options.open(path).map_err(failure)?;
        check_owner(&handle.metadata().map_err(failure)?, false)?;
        Ok(Self {
            path: path.into(),
            handle,
        })
    }
    pub(super) fn child(&self, name: &str, create: bool) -> Result<Self> {
        if !valid_name(name) {
            return Err(failure("unsafe archive directory name"));
        }
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let name_c = c_name(name)?;
            if create
                && unsafe { libc::mkdirat(self.handle.as_raw_fd(), name_c.as_ptr(), 0o700) } != 0
            {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(failure(error));
                }
            }
            let fd = unsafe {
                libc::openat(
                    self.handle.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(failure(io::Error::last_os_error()));
            }
            let handle = unsafe { File::from_raw_fd(fd) };
            check_owner(&handle.metadata().map_err(failure)?, false)?;
            Ok(Self {
                path: self.path.join(name),
                handle,
            })
        }
        #[cfg(not(unix))]
        {
            let path = self.path.join(name);
            if create {
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(failure(error)),
                }
            }
            Self::open(&path)
        }
    }
    pub(super) fn open_file(&self, name: &str, write: bool, create_new: bool) -> io::Result<File> {
        if !valid_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe history path",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            let name = std::ffi::CString::new(name)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let flags = if write {
                libc::O_RDWR | libc::O_CREAT
            } else {
                libc::O_RDONLY
            };
            let flags = flags | if create_new { libc::O_EXCL } else { 0 };
            let fd = unsafe {
                libc::openat(
                    self.handle.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        }
        #[cfg(not(unix))]
        {
            let path = self.path.join(name);
            if fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsafe history file",
                ));
            }
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(write)
                .create(write)
                .create_new(create_new);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.custom_flags(0x0020_0000);
                if write && !create_new {
                    options.share_mode(0);
                }
            }
            options.open(path)
        }
    }
    pub(super) fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        self.read_file(name, limit, false)
    }
    pub(super) fn blob(&self, hash: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        if !valid_hash(hash) {
            return Err(failure("invalid archive blob reference"));
        }
        // An interrupted no-replace publication may leave its temporary hard
        // link. Immutable data is safe to read only after verifying its name
        // against the complete bytes; mutable state still requires one link.
        let bytes = self.read_file(hash, limit, true)?;
        if bytes
            .as_ref()
            .is_some_and(|bytes| hash_bytes(bytes) != hash)
        {
            return Err(failure("archive blob integrity check failed"));
        }
        Ok(bytes)
    }
    pub(super) fn read_file(
        &self,
        name: &str,
        limit: usize,
        allow_links: bool,
    ) -> Result<Option<Vec<u8>>> {
        let file = match self.open_file(name, false, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failure(error)),
        };
        let meta = file_meta(&file, false, allow_links)?;
        if meta.len() > limit as u64 {
            return Err(failure("file exceeds bounded read limit"));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        if bytes.len() > limit {
            return Err(failure("file exceeds bounded read limit"));
        }
        Ok(Some(bytes))
    }
    pub(super) fn sync(&self) -> Result<()> {
        #[cfg(unix)]
        self.handle.sync_all().map_err(failure)?;
        Ok(())
    }
    pub(super) fn remove(&self, name: &str) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if let Ok(name) = c_name(name) {
                unsafe {
                    libc::unlinkat(self.handle.as_raw_fd(), name.as_ptr(), 0);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fs::remove_file(self.path.join(name));
        }
    }
    pub(super) fn install(&self, name: &str, bytes: &[u8], immutable: bool) -> Result<()> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let temporary = format!(
            ".history-{}-{}-{}",
            std::process::id(),
            super::super::utc_stamp().replace(':', ""),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let result = (|| {
            let mut file = self.open_file(&temporary, true, true).map_err(failure)?;
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(failure)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let source = c_name(&temporary)?;
                let target = c_name(name)?;
                let fd = self.handle.as_raw_fd();
                let status = unsafe {
                    if immutable {
                        libc::linkat(fd, source.as_ptr(), fd, target.as_ptr(), 0)
                    } else {
                        libc::renameat(fd, source.as_ptr(), fd, target.as_ptr())
                    }
                };
                if status != 0 {
                    return Err(failure(io::Error::last_os_error()));
                }
            }
            #[cfg(not(unix))]
            {
                if immutable {
                    fs::hard_link(self.path.join(&temporary), self.path.join(name))
                        .map_err(failure)?;
                } else {
                    fs::rename(self.path.join(&temporary), self.path.join(name))
                        .map_err(failure)?;
                }
            }
            self.remove(&temporary);
            self.sync()
        })();
        self.remove(&temporary);
        result
    }
    pub(super) fn put(&self, bytes: &[u8]) -> Result<Chunk> {
        let sha256 = hash_bytes(bytes);
        match self.blob(&sha256, super::super::FILE_LIMIT as usize)? {
            Some(existing) if existing != bytes => {
                return Err(failure("immutable archive hash conflict"))
            }
            Some(_) => {}
            None => self.install(&sha256, bytes, true)?,
        }
        Ok(Chunk {
            sha256,
            bytes: bytes.len(),
        })
    }
    pub(super) fn chunks(&self, bytes: &[u8]) -> Result<Vec<Chunk>> {
        bytes
            .chunks(BLOB_LIMIT)
            .map(|part| self.put(part))
            .collect()
    }
    pub(super) fn load_chunks(&self, chunks: &[Chunk]) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for chunk in chunks {
            if !valid_hash(&chunk.sha256)
                || chunk.bytes == 0
                || chunk.bytes > BLOB_LIMIT
                || bytes.len() + chunk.bytes > LEGACY_LIMIT
            {
                return Err(failure("invalid archive chunk bounds"));
            }
            let part = self
                .blob(&chunk.sha256, BLOB_LIMIT)?
                .ok_or_else(|| failure("archive chunk missing"))?;
            if part.len() != chunk.bytes {
                return Err(failure("archive chunk integrity check failed"));
            }
            bytes.extend_from_slice(&part);
        }
        Ok(bytes)
    }
}

#[cfg(windows)]
const BUSY: io::ErrorKind = io::ErrorKind::PermissionDenied;
#[cfg(target_os = "macos")]
const BUSY: io::ErrorKind = io::ErrorKind::NotFound;
pub(super) fn lock(root: &Directory) -> Result<File> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let file = match root.open_file("endpoint-diagnostics-history.lock", true, false) {
            Ok(file) => file,
            // Windows refuses while another writer holds the file. macOS answers
            // "not found" to one of several writers that create it at once.
            #[cfg(any(windows, target_os = "macos"))]
            Err(error) if error.kind() == BUSY && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(error) => return Err(failure(error)),
        };
        file_meta(&file, true, false)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::WouldBlock {
                    return Err(failure(error));
                }
                if Instant::now() >= deadline {
                    return Err(failure("another writer owns the history lock"));
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        }
        return Ok(file);
    }
}

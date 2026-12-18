//! File durability is an adapter effect, outside the pure decision domain.
use std::io;
use std::path::Path;

#[cfg(unix)]
pub fn sync_path(path: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    // O_NONBLOCK makes a FIFO fail the type check without waiting for a writer.
    // O_NOFOLLOW checks the actual opened object, not an earlier path snapshot.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "durable sync requires a regular file or directory",
        ));
    }
    file.sync_all()
}

#[cfg(not(unix))]
pub fn sync_path(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sync-path is a POSIX adapter operation",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    #[test]
    fn sync_accepts_files_and_directories_but_never_follows_links_or_blocks_on_fifo() {
        let directory = std::env::temp_dir().join(format!("bez-plan-sync-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("state.json");
        std::fs::write(&file, b"{\"reserved\":true}\n").unwrap();
        assert!(sync_path(&file).is_ok());
        assert!(sync_path(&directory).is_ok());
        let link = directory.join("link");
        symlink(&file, &link).unwrap();
        assert!(sync_path(&link).is_err());
        assert!(sync_path(&directory.join("missing")).is_err());
        let fifo = directory.join("fifo");
        let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a live NUL-terminated path; mkfifo stores no pointer.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(sync_path(&fifo).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"{\"reserved\":true}\n");
        std::fs::remove_dir_all(directory).unwrap();
    }
}

//! Shared Linux advisory lock on a pinned directory, not a replaceable filename.
use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    thread,
    time::{Duration, Instant},
};

/// Caller opens/validates the directory and keeps the independent descriptor
/// alive for the full transaction. Each contender must have a separate open
/// file description, not a dup of another contender's descriptor.
pub(crate) fn lock_directory(dir: &File, timeout: Duration, retry: Duration) -> io::Result<()> {
    let start = Instant::now();
    loop {
        // SAFETY: this live descriptor is owned by dir.
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) || start.elapsed() >= timeout
        {
            return Err(error);
        }
        thread::sleep(retry);
    }
}

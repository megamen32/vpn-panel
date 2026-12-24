//! The client's own log files on disk.

use crate::policy::log_limits::{kept, too_long, KEEP_BYTES};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Shared folders hold logs of other programs, only ours are named here.
pub fn own_logs(folder: &Path) -> Vec<PathBuf> {
    let shared = folder.ends_with("Library/Logs");
    let mut found = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|value| value == "log"))
        .filter(|path| {
            !shared
                || path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("BezVPN"))
        })
        .collect::<Vec<_>>();
    found.sort();
    found
}

/// Leaves the newest part of a log that has grown too long. The file stays the
/// same one: running programs hold it open and append to it.
pub fn shorten(path: &Path) -> io::Result<bool> {
    let mut reader = open(OpenOptions::new().read(true), path)?;
    let metadata = reader.metadata()?;
    if !only_a_log(&metadata) || !too_long(metadata.len()) {
        return Ok(false);
    }
    let writer = open(OpenOptions::new().write(true), path)?;
    let mut appender = open(OpenOptions::new().append(true), path)?;
    reader.seek(SeekFrom::Start(metadata.len() - KEEP_BYTES))?;
    let mut newest = Vec::new();
    reader.take(KEEP_BYTES).read_to_end(&mut newest)?;
    writer.set_len(0)?;
    appender.write_all(kept(&String::from_utf8_lossy(&newest)).as_bytes())?;
    Ok(true)
}

/// A link of either kind could lead a program with more rights to another file.
#[cfg(unix)]
fn only_a_log(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.is_file() && metadata.nlink() == 1
}
#[cfg(not(unix))]
fn only_a_log(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
}
#[cfg(unix)]
fn open(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW).open(path)
}
#[cfg(not(unix))]
fn open(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.open(path)
}

#[cfg(test)]
mod tests {
    // Protects: only our own logs are touched, and a program that has the file
    // open goes on writing to the same shortened file.
    use super::*;
    use crate::policy::log_limits::LIMIT_BYTES;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir()
            .join(format!("bez-logs-{name}-{}", std::process::id()))
            .join("Library/Logs");
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn a_shared_folder_gives_only_our_logs() {
        let folder = folder("own");
        for name in ["BezVPN.log", "Other.log", "BezVPN.json"] {
            fs::write(folder.join(name), "x").unwrap();
        }
        assert_eq!(own_logs(&folder), [folder.join("BezVPN.log")]);
        fs::remove_dir_all(folder.ancestors().nth(2).unwrap()).unwrap();
    }

    #[test]
    fn a_long_log_is_shortened_under_a_running_writer() {
        let folder = folder("long");
        let path = folder.join("BezVPN.log");
        fs::write(&path, "short\n").unwrap();
        assert!(!shorten(&path).unwrap());
        fs::write(
            &path,
            "0123456789abcde\n".repeat(LIMIT_BYTES as usize / 16 + 1),
        )
        .unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        writer.write_all(b"newest\n").unwrap();
        assert!(shorten(&path).unwrap());
        writer.write_all(b"after\n").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.len() as u64 <= KEEP_BYTES + 6);
        assert!(text.starts_with("0123456789abcde\n"));
        assert!(text.ends_with("newest\nafter\n"));
        fs::remove_dir_all(folder.ancestors().nth(2).unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_followed() {
        let folder = folder("link");
        let target = folder.join("precious");
        fs::write(&target, vec![b'x'; LIMIT_BYTES as usize + 1]).unwrap();
        std::os::unix::fs::symlink(&target, folder.join("BezVPN.log")).unwrap();
        assert!(own_logs(&folder).is_empty());
        assert!(shorten(&folder.join("BezVPN.log")).is_err());
        fs::hard_link(&target, folder.join("BezVPN-tun.log")).unwrap();
        assert!(!shorten(&folder.join("BezVPN-tun.log")).unwrap());
        assert_eq!(fs::metadata(&target).unwrap().len(), LIMIT_BYTES + 1);
        fs::remove_dir_all(folder.ancestors().nth(2).unwrap()).unwrap();
    }
}

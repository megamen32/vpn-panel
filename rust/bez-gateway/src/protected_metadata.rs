//! Read-only exact path metadata check for stock BusyBox without stat or
//! find -links. No file contents, configuration, subprocess, or output.
use std::{
    ffi::{OsStr, OsString},
    fs,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::PathBuf,
};

#[derive(Clone, Copy)]
enum Kind {
    File,
    Directory,
}

fn literal_metadata(path: &OsStr) -> Option<fs::Metadata> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return None;
    }
    // Path::components normalizes repeated slash and dot. Reject those
    // aliases before walking every literal component, including ancestors.
    let mut current = PathBuf::from("/");
    let mut components = bytes[1..].split(|&b| b == b'/').peekable();
    while let Some(part) = components.next() {
        if part.is_empty() || part == b"." || part == b".." {
            return None;
        }
        current.push(OsStr::from_bytes(part));
        let metadata = fs::symlink_metadata(&current).ok()?;
        if metadata.file_type().is_symlink() {
            return None;
        }
        if components.peek().is_none() {
            return Some(metadata);
        }
        if !metadata.is_dir() {
            return None;
        }
    }
    None
}

pub(crate) fn verify_cli(args: Vec<OsString>) -> bool {
    let [path, owner, kind, mode] = args.as_slice() else {
        return false;
    };
    let Some(owner) = owner.to_str() else {
        return false;
    };
    let Ok(uid) = owner.parse::<u32>() else {
        return false;
    };
    if uid.to_string() != owner {
        return false;
    }
    let kind = match kind.to_str() {
        Some("f") => Kind::File,
        Some("d") => Kind::Directory,
        _ => return false,
    };
    let mode = match mode.to_str() {
        Some("600") => 0o600,
        Some("644") => 0o644,
        Some("700") => 0o700,
        Some("755") => 0o755,
        _ => return false,
    };
    let Some(metadata) = literal_metadata(path) else {
        return false;
    };
    if metadata.uid() != uid || metadata.mode() & 0o7777 != mode {
        return false;
    }
    match kind {
        Kind::File => metadata.is_file() && metadata.nlink() == 1,
        Kind::Directory => metadata.is_dir(),
    }
}

//! Read the existing published-installer receipt format. Configuration must
//! supply the approved artifact root and exact packaged version; this module
//! does not search alternate roots, publish files or serve a download.

use crate::account_install::InstallerPublication;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek};
use std::path::{Component, Path, PathBuf};

const MAX_RECEIPT_BYTES: u64 = 8192;

#[derive(Clone, Copy)]
pub(crate) enum InstallerPlatform {
    MacArm64,
    MacX64,
    WindowsX64,
    WindowsArm64,
}

impl InstallerPlatform {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "macos-arm64" => Some(Self::MacArm64),
            "macos-x64" => Some(Self::MacX64),
            "windows-x64" => Some(Self::WindowsX64),
            "windows-arm64" => Some(Self::WindowsArm64),
            _ => None,
        }
    }

    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::MacArm64 => ("macos-arm64", "pkg"),
            Self::MacX64 => ("macos-x64", "pkg"),
            Self::WindowsX64 => ("windows-x64", "exe"),
            Self::WindowsArm64 => ("windows-arm64", "exe"),
        }
    }
}

pub(crate) struct VerifiedInstaller {
    pub file: File,
    pub filename: String,
    pub size: u64,
}

pub struct ApprovedInstallerDirectory {
    directory: PathBuf,
    version: String,
}

impl ApprovedInstallerDirectory {
    pub fn new(approved_root: &Path, version: &str) -> Option<Self> {
        if !approved_root.is_absolute()
            || approved_root
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || version.is_empty()
            || matches!(version, "." | "..")
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return None;
        }
        Some(Self {
            directory: approved_root.join(version),
            version: version.to_owned(),
        })
    }

    /// Missing, malformed, or unreadable artifacts are not available.
    pub fn read(&self) -> InstallerPublication {
        use InstallerPlatform::*;
        InstallerPublication {
            macos_arm64: self.open_verified(MacArm64).is_some(),
            macos_x64: self.open_verified(MacX64).is_some(),
            windows_x64: self.open_verified(WindowsX64).is_some(),
            windows_arm64: self.open_verified(WindowsArm64).is_some(),
        }
    }

    pub(crate) fn open_verified(&self, platform: InstallerPlatform) -> Option<VerifiedInstaller> {
        self.check(platform).ok().flatten()
    }

    fn check(&self, platform: InstallerPlatform) -> io::Result<Option<VerifiedInstaller>> {
        if !self.directory.symlink_metadata()?.file_type().is_dir() {
            return Ok(None);
        }
        let (platform, extension) = platform.names();
        let name = format!("Bez-{}-{platform}.{extension}", self.version);
        let receipt_path = self.directory.join(format!("{name}.json"));
        let artifact_path = self.directory.join(&name);
        let (receipt, receipt_meta) = open_regular(&receipt_path)?;
        if receipt_meta.len() > MAX_RECEIPT_BYTES {
            return Ok(None);
        }
        let mut contents = Vec::new();
        receipt
            .take(MAX_RECEIPT_BYTES + 1)
            .read_to_end(&mut contents)?;
        if contents.len() as u64 > MAX_RECEIPT_BYTES {
            return Ok(None);
        }
        let Ok(value) = serde_json::from_slice::<Value>(&contents) else {
            return Ok(None);
        };
        let (mut artifact, artifact_meta) = open_regular(&artifact_path)?;
        let size = artifact_meta.len();
        let Some(expected) = verified_receipt(&value, &self.version, platform, &name, size) else {
            return Ok(None);
        };
        if !digest_matches(&mut artifact, size, expected)?
            || !same_file(&artifact_meta, &artifact.metadata()?)
        {
            return Ok(None);
        }
        artifact.rewind()?;
        Ok(Some(VerifiedInstaller {
            file: artifact,
            filename: name,
            size,
        }))
    }
}

fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    // Approved publication consists of ordinary files atomically replaced
    // under the scoped artifact directory; no symlink publication admitted.
    let before = path.symlink_metadata()?;
    if !before.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((file, opened))
}

fn same_file(before: &Metadata, after: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return false;
        }
    }
    after.is_file()
        && before.len() == after.len()
        && before.modified().ok() == after.modified().ok()
}

fn verified_receipt<'a>(
    value: &'a Value,
    version: &str,
    platform: &str,
    name: &str,
    size: u64,
) -> Option<&'a str> {
    let commit = value["sourceCommit"].as_str()?;
    if value["schema"] != "bez.desktop.installer.v1"
        || value["platform"] != platform
        || value["version"] != version
        || value["file"] != name
        || value["size"].as_f64() != Some(size as f64)
        || !lower_hex(commit, 40)
    {
        return None;
    }
    value["sha256"]
        .as_str()
        .filter(|digest| lower_hex(digest, 64))
}

fn lower_hex(text: &str, chars: usize) -> bool {
    text.len() == chars
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn digest_matches(file: &mut File, size: u64, expected: &str) -> io::Result<bool> {
    let Some(limit) = size.checked_add(1) else {
        return Ok(false);
    };
    let mut body = file.take(limit);
    let mut digest = Sha256::new();
    let mut buffer = [0; 8192];
    let mut read = 0;
    loop {
        let count = body.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        read += count as u64;
        digest.update(&buffer[..count]);
    }
    Ok(read == size && hex::encode(digest.finalize()) == expected)
}

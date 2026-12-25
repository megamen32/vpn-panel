//! Explicit native personal ZIP preparation fixture; no production login
//! source or HTTP entrypoint. Generic installer bytes and opaque grant are
//! provided by the caller, never read from a real credential store here.
mod store;
use crate::{
    admin_write_request::public_origin,
    session_admission::{Role, SessionPrincipal},
};
use std::{
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipDeny {
    UnknownPlatform,
    OriginRejected,
    SignInFirst,
    AccessDenied,
    MissingLogin,
    Busy,
    ArchiveUnavailable,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipTarget {
    account_id: String,
    platform: &'static str,
}
impl ZipTarget {
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
}
fn platform(value: &str) -> Option<&'static str> {
    match value {
        "macos-arm64" => Some("macos-arm64"),
        "macos-x64" => Some("macos-x64"),
        "windows-x64" => Some("windows-x64"),
        "windows-arm64" => Some("windows-arm64"),
        _ => None,
    }
}
/// Same order and trusted role/identity semantics as the legacy ZIP boundary.
pub fn admit_personal_zip(
    platform_text: &str,
    origin: Option<&str>,
    expected_origin: &str,
    caller: Option<&SessionPrincipal>,
    requested: &str,
) -> Result<ZipTarget, ZipDeny> {
    let platform = platform(platform_text).ok_or(ZipDeny::UnknownPlatform)?;
    if public_origin(expected_origin).as_deref() != Some(expected_origin)
        || origin != Some(expected_origin)
    {
        return Err(ZipDeny::OriginRejected);
    }
    let caller = caller.ok_or(ZipDeny::SignInFirst)?;
    let id = if requested == "self" {
        caller.account_id.as_str()
    } else {
        requested
    };
    if id.is_empty()
        || id.len() > 19
        || id.starts_with('0')
        || !id.bytes().all(|b| b.is_ascii_digit())
        || (caller.role != Role::Admin && id != caller.account_id)
    {
        return Err(ZipDeny::AccessDenied);
    }
    Ok(ZipTarget {
        account_id: id.to_owned(),
        platform,
    })
}
/// JavaScript regex without /u replaces UTF-16 code units, not scalars.
pub fn personal_filename(login: &str, platform_text: &str) -> Option<String> {
    let platform = platform(platform_text)?;
    let safe: String = login
        .encode_utf16()
        .take(50)
        .map(|unit| match unit {
            0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x2e | 0x5f | 0x2d => {
                char::from_u32(u32::from(unit)).expect("ASCII")
            }
            _ => '_',
        })
        .collect();
    Some(format!("Bez-{safe}-{platform}.zip"))
}
/// A future caller needs an actual authorized narrow eligible login source.
/// No such production provider is mounted by this module.
pub trait ZipFilenamePort {
    fn eligible_login(&self, id: &str) -> Option<String>;
}
#[derive(Default)]
pub struct ZipCapacity(AtomicUsize);
pub struct ZipPermit<'a>(&'a ZipCapacity);
impl Drop for ZipPermit<'_> {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::AcqRel);
    }
}
impl ZipCapacity {
    pub fn try_acquire(&self) -> Option<ZipPermit<'_>> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 2).then_some(n + 1)
            })
            .ok()?;
        Some(ZipPermit(self))
    }
}
fn valid_version(value: &str) -> bool {
    let parts = value.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
}
fn names(target: &ZipTarget, version: &str) -> Option<(String, &'static str)> {
    if !valid_version(version) {
        return None;
    }
    let mac = target.platform.starts_with("macos");
    let ext = if mac { "pkg" } else { "exe" };
    Some((
        format!("Bez-{version}-{}.{ext}", target.platform),
        if mac {
            "Activate.bezactivation"
        } else {
            "activation.bezactivation"
        },
    ))
}
fn activation(target: &ZipTarget, version: &str, grant: &str) -> Option<Vec<u8>> {
    if grant.is_empty() || grant.len() > 4096 {
        return None;
    }
    let quote = |value: &str| serde_json::to_string(value).ok();
    // Exact Node key order and newline, no password in the archive.
    Some(
        format!(
            "{{\"platform\":{},\"version\":{},\"grant\":{}}}\n",
            quote(target.platform)?,
            quote(version)?,
            quote(grant)?
        )
        .into_bytes(),
    )
}
fn archive_name() -> &'static CStr {
    CStr::from_bytes_with_nul(b"archive.zip\0").expect("static child")
}
struct Scratch {
    parent: File,
    dir: File,
    name: CString,
    dev: u64,
    ino: u64,
}
impl Scratch {
    fn new(parent: &Path, nonce: [u8; 16]) -> io::Result<Self> {
        if !parent.is_absolute() || parent.canonicalize()?.as_os_str() != parent.as_os_str() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let meta = parent.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = CString::new(format!("bez-personal-{}", hex::encode(nonce))).expect("hex");
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR);
            }
            return Err(error);
        }
        let dir = unsafe { File::from_raw_fd(fd) };
        let meta = dir.metadata()?;
        Ok(Self {
            parent,
            dir,
            name,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    fn create_archive(&self) -> io::Result<File> {
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                archive_name().as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Delete only the file in our pinned directory. Never recurse or
        // follow a replacement path in the parent.
        unsafe {
            libc::unlinkat(self.dir.as_raw_fd(), archive_name().as_ptr(), 0);
        }
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            let stat = unsafe { stat.assume_init() };
            if stat.st_dev == self.dev
                && stat.st_ino == self.ino
                && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            {
                unsafe {
                    libc::unlinkat(
                        self.parent.as_raw_fd(),
                        self.name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
    }
}
pub struct PersonalZipArchive {
    filename: String,
    file: File,
    _scratch: Scratch,
}
impl PersonalZipArchive {
    pub fn filename(&self) -> &str {
        &self.filename
    }
    pub fn reader(&mut self) -> &mut File {
        &mut self.file
    }
}
/// Caller-provided eligible filename source, already verified generic file
/// bytes and synthetic grant for now. Effects are limited to one private
/// scratch directory; no archive is returned on short/extra/overflow input.
pub fn prepare_personal_zip(
    capacity: &ZipCapacity,
    source: &impl ZipFilenamePort,
    target: &ZipTarget,
    version: &str,
    grant: &str,
    parent: &Path,
    nonce: [u8; 16],
    installer: impl Read,
    installer_size: u64,
) -> Result<PersonalZipArchive, ZipDeny> {
    let _permit = capacity.try_acquire().ok_or(ZipDeny::Busy)?;
    let login = source
        .eligible_login(target.account_id())
        .ok_or(ZipDeny::MissingLogin)?;
    let filename = personal_filename(&login, target.platform).ok_or(ZipDeny::ArchiveUnavailable)?;
    let (installer_name, activation_name) =
        names(target, version).ok_or(ZipDeny::ArchiveUnavailable)?;
    let activation = activation(target, version, grant).ok_or(ZipDeny::ArchiveUnavailable)?;
    store::bounded_sizes(
        &installer_name,
        installer_size,
        activation_name,
        activation.len(),
    )
    .map_err(|_| ZipDeny::ArchiveUnavailable)?;
    let scratch = Scratch::new(parent, nonce).map_err(|_| ZipDeny::ArchiveUnavailable)?;
    let mut file = scratch
        .create_archive()
        .map_err(|_| ZipDeny::ArchiveUnavailable)?;
    store::write_zip(
        &mut file,
        installer,
        installer_size,
        &installer_name,
        &activation,
        activation_name,
    )
    .and_then(|_| file.sync_all())
    .and_then(|_| file.rewind())
    .map_err(|_| ZipDeny::ArchiveUnavailable)?;
    Ok(PersonalZipArchive {
        filename,
        file,
        _scratch: scratch,
    })
}

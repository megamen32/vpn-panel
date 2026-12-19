//! Verified, atomic installation of the complete native client.
//!
//! CLI, tray, proxy and DNS use one immutable manifest and switch together.
//! The store never changes user settings. Windows uses a regular pointer file
//! so updates need neither symlink privileges nor replacement of running EXEs.
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const SCHEMA: &str = "bez.runtime.v1";
pub const MANIFEST: &str = "runtime-manifest.json";
pub const REQUIRED_FILES: [&str; 4] = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"];
const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub sha256: String,
    pub bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub version: String,
    pub source_commit: String,
    pub platform: String,
    pub artifacts: BTreeMap<String, Artifact>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReceipt {
    pub schema: String,
    pub current_commit: String,
    pub previous_commit: Option<String>,
    pub version: String,
    pub verified_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    windows_transition: Option<CommittedTransition>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommittedTransition {
    pub generation: u64,
    pub transaction_id: String,
    pub previous_slot: Option<PathBuf>,
    pub previous_manifest_sha256: Option<String>,
    pub current_slot: PathBuf,
    pub current_manifest_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    phase: String,
    next: PathBuf,
    previous: Option<PathBuf>,
}

pub fn host_platform() -> Result<&'static str, String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("macos-arm64"),
        ("macos", "x86_64") => Ok("macos-x64"),
        ("linux", "x86_64") => Ok("linux-x64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("windows", "x86_64") => Ok("windows-x64"),
        ("windows", "aarch64") => Ok("windows-arm64"),
        _ => Err("unsupported native runtime platform".to_owned()),
    }
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for value in bytes {
        result.push(DIGITS[(value >> 4) as usize] as char);
        result.push(DIGITS[(value & 15) as usize] as char);
    }
    result
}
pub fn hash_bytes(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&SHA256, bytes).as_ref())
}

fn is_hash(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
/// Artifact keys are identical across platforms; Windows executable suffixes
/// belong to the filesystem adapter, not to the distribution protocol.
pub fn artifact_path(directory: &Path, name: &str) -> PathBuf {
    directory.join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    })
}
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}
fn regular(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("runtime artifact metadata: {e}"))?;
    if !meta.file_type().is_file() || is_reparse_point(&meta) {
        return Err("runtime artifact must be a regular file".to_owned());
    }
    #[cfg(unix)]
    if meta.mode() & 0o022 != 0 {
        return Err("runtime artifact is writable by other users".to_owned());
    }
    Ok(meta)
}
fn bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let meta = regular(path)?;
    if meta.len() > max {
        return Err("runtime artifact exceeds size bound".to_owned());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err("runtime artifact exceeds size bound".to_owned());
    }
    Ok(bytes)
}
pub fn read_manifest(directory: &Path) -> Result<Manifest, String> {
    let manifest: Manifest =
        serde_json::from_slice(&bounded(&directory.join(MANIFEST), 16 * 1024)?)
            .map_err(|e| format!("runtime manifest: {e}"))?;
    let version_ok = manifest.version.split('.').count() == 3
        && manifest
            .version
            .split('.')
            .all(|v| !v.is_empty() && v.len() <= 10 && v.bytes().all(|c| c.is_ascii_digit()));
    if manifest.schema != SCHEMA
        || !version_ok
        || !is_hash(&manifest.source_commit, 40)
        || manifest.platform != host_platform()?
        || manifest.artifacts.len() != REQUIRED_FILES.len()
    {
        return Err("runtime manifest contract/platform mismatch".to_owned());
    }
    for name in REQUIRED_FILES {
        let artifact = manifest
            .artifacts
            .get(name)
            .ok_or("runtime manifest omits required artifact")?;
        if !is_hash(&artifact.sha256, 64) || artifact.bytes == 0 || artifact.bytes > MAX_FILE_BYTES
        {
            return Err("runtime artifact digest/size is invalid".to_owned());
        }
    }
    Ok(manifest)
}
pub(crate) fn file_hash(path: &Path) -> Result<(u64, String), String> {
    let meta = regular(path)?;
    if meta.len() > MAX_FILE_BYTES {
        return Err("runtime artifact is too large".to_owned());
    }
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 64 * 1024];
    let mut bytes = 0;
    loop {
        let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > MAX_FILE_BYTES {
            return Err("runtime artifact grew beyond bound".to_owned());
        }
        hash.update(&buffer[..count]);
    }
    Ok((bytes, hex(hash.finish().as_ref())))
}
pub fn verify_bundle(directory: &Path) -> Result<Manifest, String> {
    let metadata = fs::symlink_metadata(directory).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
        return Err("runtime directory must not be a symlink".to_owned());
    }
    let manifest = read_manifest(directory)?;
    for (name, expected) in &manifest.artifacts {
        let (bytes, sha256) = file_hash(&artifact_path(directory, name))?;
        if bytes != expected.bytes || sha256 != expected.sha256 {
            return Err(format!("runtime artifact verification failed: {name}"));
        }
        #[cfg(unix)]
        if regular(&artifact_path(directory, name))?.mode() & 0o111 == 0 {
            return Err(format!("runtime artifact is not executable: {name}"));
        }
    }
    Ok(manifest)
}
fn valid_pointer(pointer: &Path) -> bool {
    let parts = pointer.components().collect::<Vec<_>>();
    matches!(parts.as_slice(),[Component::Normal(parent),Component::Normal(name)] if *parent=="releases" && name.to_string_lossy().bytes().all(|c|c.is_ascii_alphanumeric() || c==b'-') && !name.is_empty())
}
#[cfg(unix)]
fn pointer(root: &Path) -> Result<Option<PathBuf>, String> {
    match fs::symlink_metadata(root.join("current")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Err("runtime current pointer is not a symlink".to_owned());
            }
            let target = fs::read_link(root.join("current")).map_err(|e| e.to_string())?;
            if !valid_pointer(&target) {
                return Err("runtime current pointer escapes release store".to_owned());
            }
            Ok(Some(target))
        }
    }
}
#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowsPointer {
    schema: String,
    target: PathBuf,
}
#[cfg(windows)]
fn pointer(root: &Path) -> Result<Option<PathBuf>, String> {
    let path = root.join("current.json");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(_) => {
            let receipt: WindowsPointer = serde_json::from_slice(&bounded(&path, 4096)?)
                .map_err(|e| format!("runtime current pointer: {e}"))?;
            if receipt.schema != "bez.runtime.pointer.v1" || !valid_pointer(&receipt.target) {
                return Err("runtime current pointer escapes release store".to_owned());
            }
            Ok(Some(receipt.target))
        }
    }
}
/// Resolve the same immutable directory on every OS. Never construct
/// `root/current` at call sites: Windows does not require symlink privileges.
pub fn current_directory(root: &Path) -> Result<Option<PathBuf>, String> {
    pointer(root)?
        .map(|p| {
            let directory = root.join(p);
            verify_bundle(&directory)?;
            Ok(directory)
        })
        .transpose()
}
pub fn current_manifest(root: &Path) -> Result<Option<Manifest>, String> {
    pointer(root)?
        .map(|p| verify_bundle(&root.join(p)))
        .transpose()
}
fn ensure_directory(path: &Path) -> Result<(), String> {
    if !path.exists() {
        fs::create_dir_all(path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_dir() || is_reparse_point(&meta) {
        return Err("runtime store directory is not a directory".to_owned());
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        if meta.uid() != unsafe { geteuid() } || meta.mode() & 0o022 != 0 {
            return Err("runtime store ownership/permissions are unsafe".to_owned());
        }
    }
    Ok(())
}
#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())
}
#[cfg(windows)]
fn sync_directory(_path: &Path) -> Result<(), String> {
    // Windows has no supported directory fsync. Every written file is flushed
    // before publication, and atomic_rename requests a write-through rename.
    Ok(())
}
#[cfg(unix)]
fn atomic_rename(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|e| e.to_string())
}
#[cfg(windows)]
fn atomic_rename(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
    }
    let from = from
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let to = to
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH; never COPY_ALLOWED.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0x1 | 0x8) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}
fn temporary(parent: &Path, kind: &str) -> PathBuf {
    parent.join(format!(
        ".{kind}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}
fn atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let parent = path.parent().ok_or("runtime receipt has no parent")?;
    let tmp = temporary(parent, "receipt");
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut file, value).map_err(|e| e.to_string())?;
        file.write_all(b"\n")
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        drop(file);
        atomic_rename(&tmp, path)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
#[cfg(unix)]
struct StoreLock(File);
#[cfg(unix)]
impl StoreLock {
    fn acquire(root: &Path) -> Result<Self, String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        let path = root.join("update.lock");
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
            return Err("runtime update lock must be regular".to_owned());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
            return Err("another native runtime update is active".to_owned());
        }
        Ok(Self(file))
    }
}
#[cfg(unix)]
impl Drop for StoreLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        let _ = unsafe { flock(self.0.as_raw_fd(), 8) };
    }
}
#[cfg(windows)]
struct StoreLock {
    _file: File,
}
#[cfg(windows)]
impl StoreLock {
    fn acquire(root: &Path) -> Result<Self, String> {
        use std::os::windows::fs::OpenOptionsExt;
        let path = root.join("update.lock");
        if fs::symlink_metadata(&path).is_ok() {
            regular(&path)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&path)
            .map_err(|e| format!("native runtime update lock unavailable: {e}"))?;
        Ok(Self { _file: file })
    }
}
#[cfg(windows)]
fn set_pointer(root: &Path, target: Option<&Path>) -> Result<(), String> {
    let current = root.join("current.json");
    if let Some(target) = target {
        if !valid_pointer(target) {
            return Err("runtime pointer is invalid".to_owned());
        }
        if fs::symlink_metadata(&current).is_ok() {
            regular(&current)?;
        }
        atomic_json(
            &current,
            &WindowsPointer {
                schema: "bez.runtime.pointer.v1".to_owned(),
                target: target.to_owned(),
            },
        )?;
    } else if fs::symlink_metadata(&current).is_ok() {
        regular(&current)?;
        fs::remove_file(current).map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[cfg(unix)]
fn set_pointer(root: &Path, target: Option<&Path>) -> Result<(), String> {
    let current = root.join("current");
    if let Some(target) = target {
        if !valid_pointer(target) {
            return Err("runtime pointer is invalid".to_owned());
        }
        let tmp = temporary(root, "current");
        std::os::unix::fs::symlink(target, &tmp).map_err(|e| e.to_string())?;
        if let Err(e) = fs::rename(&tmp, &current) {
            let _ = fs::remove_file(tmp);
            return Err(e.to_string());
        }
    } else if current.symlink_metadata().is_ok() {
        fs::remove_file(current).map_err(|e| e.to_string())?;
    }
    sync_directory(root)
}
/// Run a consumer-only handoff under the real store fence after a complete
/// activation committed. Callers acquire their native operation lock first.
/// A busy writer, a rolled-back journal, or another revision causes no effect.
#[cfg(unix)]
pub fn with_committed_current<T>(
    root: &Path,
    expected: &str,
    accept: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<Option<T>, String> {
    if !root.exists() {
        return Ok(None);
    }
    ensure_directory(root)?;
    let _lock = match StoreLock::acquire(root) {
        Ok(lock) => lock,
        Err(error) if error == "another native runtime update is active" => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(current) = pointer(root)? else {
        return Ok(None);
    };
    let manifest = verify_bundle(&root.join(&current))?;
    if manifest.source_commit != expected {
        return Ok(None);
    }
    let journal: Journal =
        serde_json::from_slice(&bounded(&root.join("update-journal.json"), 4096)?)
            .map_err(|error| format!("runtime update journal: {error}"))?;
    if journal.phase != "committed" || journal.next != current {
        return Ok(None);
    }
    accept(&root.join(current)).map(Some)
}

/// Rolls back an interrupted activation only while its exact pointer is current.
pub fn recover_interrupted(root: &Path) -> Result<bool, String> {
    recover_interrupted_with(root, || Ok(()))
}
/// Restore consumers before releasing the same fence that restored the pointer.
/// Callers with an OS operation lock must acquire it before entering this call.
pub fn recover_interrupted_with(
    root: &Path,
    restored: impl FnOnce() -> Result<(), String>,
) -> Result<bool, String> {
    if !root.exists() {
        return Ok(false);
    }
    ensure_directory(root)?;
    let _lock = StoreLock::acquire(root)?;
    let recovered = recover_locked(root)?;
    if recovered {
        restored()?;
    }
    Ok(recovered)
}
fn recover_locked(root: &Path) -> Result<bool, String> {
    let path = root.join("update-journal.json");
    if !path.exists() {
        return Ok(false);
    }
    let mut journal: Journal =
        serde_json::from_slice(&bounded(&path, 4096)?).map_err(|e| e.to_string())?;
    if journal.phase != "activating" {
        return Ok(false);
    }
    if !valid_pointer(&journal.next)
        || journal
            .previous
            .as_deref()
            .is_some_and(|p| !valid_pointer(p))
    {
        return Err("runtime update journal pointer is invalid".to_owned());
    }
    let current = pointer(root)?;
    if current.as_ref() == Some(&journal.next) {
        if let Some(previous) = &journal.previous {
            verify_bundle(&root.join(previous))?;
        }
        set_pointer(root, journal.previous.as_deref())?;
    } else if current != journal.previous {
        return Err(
            "runtime revision changed during interrupted update; preserved newer revision"
                .to_owned(),
        );
    }
    journal.phase = "rolledBack".to_owned();
    atomic_json(&path, &journal)?;
    Ok(true)
}
/// The store-relative slot a build of this revision lives in.
pub fn release_slot(manifest: &Manifest) -> PathBuf {
    PathBuf::from("releases").join(format!("{}-{}", manifest.source_commit, manifest.platform))
}
/// What installing a build does with the slot named by its revision.
#[derive(Debug, PartialEq, Eq)]
enum Slot {
    /// No release in the slot yet: stage the build into it.
    Fresh,
    /// The slot already holds exactly this build: reuse it.
    Reuse,
    /// The slot holds another build of the same revision that nothing points
    /// to, such as one left after a rolled-back attempt: replace it, so it
    /// never blocks a later build of that revision.
    Replace,
}
/// The slot keeps its one name per revision, because launchers and the
/// native job read that exact shape. A slot that fails verification, or that
/// holds another build and is the current release, is refused.
fn slot_plan(
    root: &Path,
    next: &Path,
    manifest: &Manifest,
    current: Option<&Path>,
) -> Result<Slot, String> {
    let destination = root.join(next);
    if !destination.exists() {
        return Ok(Slot::Fresh);
    }
    occupied_slot_plan(
        verify_bundle(&destination)? == *manifest,
        current == Some(next),
        &manifest.platform,
    )
}
fn occupied_slot_plan(same_build: bool, current: bool, platform: &str) -> Result<Slot, String> {
    match (same_build, current, platform) {
        (true, _, _) => Ok(Slot::Reuse),
        // Windows cannot yet prove that no live native process holds the slot.
        // Never allow same-revision replacement on that platform.
        (false, false, "macos-arm64" | "macos-x64" | "linux-x64" | "linux-arm64") => {
            Ok(Slot::Replace)
        }
        (false, _, _) => Err("existing runtime release differs from candidate".to_owned()),
    }
}
/// Swap a staged build into an idle slot. The old build is moved aside first
/// and put back if the new one cannot take its place.
fn replace_slot(stage: &Path, destination: &Path, releases: &Path) -> Result<(), String> {
    let retired = temporary(releases, "retired");
    atomic_rename(destination, &retired)?;
    if let Err(error) = atomic_rename(stage, destination) {
        let _ = atomic_rename(&retired, destination);
        return Err(error);
    }
    let _ = fs::remove_dir_all(&retired);
    Ok(())
}
pub fn install_bundle<F>(
    root: &Path,
    source: &Path,
    expected_previous: Option<&str>,
    accept: F,
) -> Result<InstallReceipt, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    ensure_directory(root)?;
    let _lock = StoreLock::acquire(root)?;
    recover_locked(root)?;
    let previous_target = pointer(root)?;
    let previous = current_manifest(root)?;
    if previous.as_ref().map(|v| v.source_commit.as_str()) != expected_previous {
        return Err("native runtime revision changed; installation refused".to_owned());
    }
    let manifest = verify_bundle(source)?;
    let next = release_slot(&manifest);
    let releases = root.join("releases");
    ensure_directory(&releases)?;
    let destination = root.join(&next);
    let plan = slot_plan(root, &next, &manifest, previous_target.as_deref())?;
    if plan != Slot::Reuse {
        let stage = temporary(&releases, "stage");
        fs::create_dir(&stage).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let staged = (|| {
            for name in REQUIRED_FILES {
                let mut input =
                    File::open(artifact_path(source, name)).map_err(|e| e.to_string())?;
                let output = artifact_path(&stage, name);
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&output)
                    .map_err(|e| e.to_string())?;
                let copied = std::io::copy(
                    &mut std::io::Read::by_ref(&mut input).take(MAX_FILE_BYTES + 1),
                    &mut file,
                )
                .map_err(|e| e.to_string())?;
                if copied > MAX_FILE_BYTES {
                    return Err("runtime artifact exceeds staging bound".to_owned());
                }
                #[cfg(unix)]
                fs::set_permissions(&output, fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
                file.sync_all().map_err(|e| e.to_string())?;
            }
            atomic_json(&stage.join(MANIFEST), &manifest)?;
            if verify_bundle(&stage)? != manifest {
                return Err("staged runtime verification failed".to_owned());
            }
            sync_directory(&stage)?;
            match plan {
                Slot::Replace => replace_slot(&stage, &destination, &releases)?,
                _ => atomic_rename(&stage, &destination)?,
            }
            sync_directory(&releases)
        })();
        if let Err(error) = staged {
            let _ = fs::remove_dir_all(&stage);
            return Err(error);
        }
    }
    if pointer(root)? != previous_target {
        return Err("runtime pointer changed before activation".to_owned());
    }
    let journal_path = root.join("update-journal.json");
    let mut journal = Journal {
        phase: "activating".to_owned(),
        next: next.clone(),
        previous: previous_target.clone(),
    };
    atomic_json(&journal_path, &journal)?;
    set_pointer(root, Some(&next))?;
    if let Err(error) = accept(&destination) {
        if pointer(root)?.as_ref() != Some(&next) {
            return Err(format!(
                "runtime acceptance failed ({error}); concurrent revision preserved"
            ));
        }
        set_pointer(root, previous_target.as_deref())?;
        journal.phase = "rolledBack".to_owned();
        atomic_json(&journal_path, &journal)?;
        return Err(format!(
            "native runtime acceptance failed and rolled back: {error}"
        ));
    }
    // Keep the new attestation in the existing atomic receipt. Until the
    // journal below commits, consumers refuse this pre-commit evidence.
    let windows_transition = if manifest.platform.starts_with("windows-") {
        use ring::rand::{SecureRandom, SystemRandom};
        let previous_generation = read_install_receipt(root)?
            .and_then(|receipt| receipt.windows_transition)
            .map_or(0, |transition| transition.generation);
        let mut transaction_id = [0; 16];
        SystemRandom::new()
            .fill(&mut transaction_id)
            .map_err(|_| "runtime transition ID unavailable")?;
        if verify_bundle(&destination)? != manifest {
            return Err("runtime slot changed before commit proof".into());
        }
        Some(CommittedTransition {
            generation: checked_transition_generation(previous_generation)?,
            transaction_id: hex(&transaction_id),
            previous_slot: previous_target,
            previous_manifest_sha256: previous.as_ref().map(manifest_digest).transpose()?,
            current_slot: next,
            current_manifest_sha256: manifest_digest(&manifest)?,
        })
    } else {
        None
    };
    let receipt = InstallReceipt {
        schema: "bez.runtime.install.v1".to_owned(),
        windows_transition,
        current_commit: manifest.source_commit,
        previous_commit: previous.map(|m| m.source_commit),
        version: manifest.version,
        verified_artifacts: REQUIRED_FILES.into_iter().map(str::to_owned).collect(),
    };
    atomic_json(&root.join("runtime-update.json"), &receipt)?;
    journal.phase = "committed".to_owned();
    atomic_json(&journal_path, &journal)?;
    Ok(receipt)
}

fn checked_transition_generation(previous: u64) -> Result<u64, String> {
    previous
        .checked_add(1)
        .ok_or_else(|| "runtime transition generation exhausted".into())
}

fn manifest_digest(manifest: &Manifest) -> Result<String, String> {
    Ok(hash_bytes(
        &serde_json::to_vec(manifest).map_err(|error| error.to_string())?,
    ))
}

fn read_install_receipt(root: &Path) -> Result<Option<InstallReceipt>, String> {
    let path = root.join("runtime-update.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => serde_json::from_slice(&bounded(&path, 8192)?)
            .map(Some)
            .map_err(|error| format!("runtime installation receipt: {error}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn transition_matches(
    transition: &CommittedTransition,
    generation_floor: u64,
    expected_transaction: Option<&str>,
    journal: &Journal,
    current: &Path,
    prior_digest: Option<&str>,
    current_digest: &str,
) -> bool {
    transition.generation > generation_floor
        && is_hash(&transition.transaction_id, 32)
        && expected_transaction.is_none_or(|id| id == transition.transaction_id)
        && journal.phase == "committed"
        && journal.next == current
        && journal.next == transition.current_slot
        && journal.previous == transition.previous_slot
        && transition
            .previous_slot
            .as_ref()
            .is_some_and(|p| valid_pointer(p) && p != current)
        && prior_digest.is_some()
        && transition.previous_manifest_sha256.as_deref() == prior_digest
        && transition.current_manifest_sha256 == current_digest
}

/// This readback is only transaction evidence. It does not own, stop, or
/// authorize a process; callers also need independently proved watcher identity.
pub fn committed_transition(
    root: &Path,
    generation_floor: u64,
    expected_transaction: Option<&str>,
) -> Result<Option<CommittedTransition>, String> {
    with_committed_transition(root, generation_floor, expected_transaction, Ok)
}

/// Run evidence publication under the same store lock as exact-current readback.
pub fn with_committed_transition<T>(
    root: &Path,
    generation_floor: u64,
    expected_transaction: Option<&str>,
    checked: impl FnOnce(CommittedTransition) -> Result<T, String>,
) -> Result<Option<T>, String> {
    if !root.exists() {
        return Ok(None);
    }
    let _lock = StoreLock::acquire(root)?;
    let Some(transition) = read_install_receipt(root)?.and_then(|r| r.windows_transition) else {
        return Ok(None);
    };
    let journal: Journal =
        serde_json::from_slice(&bounded(&root.join("update-journal.json"), 4096)?)
            .map_err(|error| format!("runtime update journal: {error}"))?;
    let Some(current) = pointer(root)? else {
        return Ok(None);
    };
    let Some(prior) = transition
        .previous_slot
        .as_ref()
        .filter(|p| valid_pointer(p))
    else {
        return Ok(None);
    };
    let current_digest = manifest_digest(&verify_bundle(&root.join(&current))?)?;
    let prior_digest = manifest_digest(&verify_bundle(&root.join(prior))?)?;
    transition_matches(
        &transition,
        generation_floor,
        expected_transaction,
        &journal,
        &current,
        Some(&prior_digest),
        &current_digest,
    )
    .then(|| checked(transition))
    .transpose()
}

#[cfg(test)]
#[test]
fn transition_generation_is_nonzero_increasing_and_cannot_wrap() {
    assert_eq!(checked_transition_generation(0), Ok(1));
    assert_eq!(checked_transition_generation(41), Ok(42));
    assert!(checked_transition_generation(u64::MAX).is_err());
}

#[test]
fn transition_proof_rejects_replay_partial_commit_and_wrong_identity() {
    let proof = CommittedTransition {
        generation: 4,
        transaction_id: "a".repeat(32),
        previous_slot: Some("releases/old".into()),
        previous_manifest_sha256: Some("prior".into()),
        current_slot: "releases/new".into(),
        current_manifest_sha256: "current".into(),
    };
    let mut journal = Journal {
        phase: "committed".into(),
        next: proof.current_slot.clone(),
        previous: proof.previous_slot.clone(),
    };
    let current = &proof.current_slot;
    assert!(transition_matches(
        &proof,
        3,
        Some(&proof.transaction_id),
        &journal,
        current,
        Some("prior"),
        "current"
    ));
    assert!(!transition_matches(
        &proof,
        4,
        Some(&proof.transaction_id),
        &journal,
        current,
        Some("prior"),
        "current"
    ));
    assert!(!transition_matches(
        &proof,
        3,
        Some("other transaction"),
        &journal,
        current,
        Some("prior"),
        "current"
    ));
    assert!(!transition_matches(
        &proof,
        3,
        None,
        &journal,
        current,
        Some("wrong prior"),
        "current"
    ));
    assert!(!transition_matches(
        &proof,
        3,
        None,
        &journal,
        current,
        Some("prior"),
        "wrong current"
    ));
    assert!(!transition_matches(
        &proof,
        3,
        None,
        &journal,
        Path::new("releases/other"),
        Some("prior"),
        "current"
    ));
    for phase in ["activating", "rolledBack"] {
        journal.phase = phase.into();
        assert!(!transition_matches(
            &proof,
            3,
            None,
            &journal,
            current,
            Some("prior"),
            "current"
        ));
    }
}

#[test]
fn old_install_receipt_parser_reads_new_witness_and_new_parser_reads_old() {
    // Exact previous public InstallReceipt fields and Serde attributes.
    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PreviousInstallReceipt {
        schema: String,
        current_commit: String,
        previous_commit: Option<String>,
        version: String,
        verified_artifacts: Vec<String>,
    }
    let old = PreviousInstallReceipt {
        schema: "bez.runtime.install.v1".into(),
        current_commit: "new".into(),
        previous_commit: Some("old".into()),
        version: "1.4.3".into(),
        verified_artifacts: vec!["bez".into()],
    };
    let mut new: InstallReceipt =
        serde_json::from_slice(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert!(new.windows_transition.is_none());
    new.windows_transition = Some(CommittedTransition {
        generation: 7,
        transaction_id: "b".repeat(32),
        previous_slot: Some("releases/old".into()),
        previous_manifest_sha256: Some("prior".into()),
        current_slot: "releases/new".into(),
        current_manifest_sha256: "current".into(),
    });
    let decoded: PreviousInstallReceipt =
        serde_json::from_slice(&serde_json::to_vec(&new).unwrap()).unwrap();
    assert_eq!(decoded.current_commit, old.current_commit);
    assert_eq!(decoded.previous_commit, old.previous_commit);
    assert_eq!(decoded.verified_artifacts, old.verified_artifacts);
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    #[cfg(unix)]
    #[test]
    fn committed_consumer_fence_covers_interrupted_recovery_callback() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let b = f.bundle('b');
        let old = "a".repeat(40);
        let next = "b".repeat(40);
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        let previous = pointer(&root).unwrap();
        install_bundle(&root, &b, Some(&old), |_| Ok(())).unwrap();
        let journal = Journal {
            phase: "activating".into(),
            next: pointer(&root).unwrap().unwrap(),
            previous,
        };
        atomic_json(&root.join("update-journal.json"), &journal).unwrap();
        assert!(recover_interrupted_with(&root, || {
            assert_eq!(current_manifest(&root)?.unwrap().source_commit, old);
            assert!(install_bundle(&root, &b, Some(&old), |_| Ok(())).is_err());
            Ok(())
        })
        .unwrap());
        assert_eq!(current_manifest(&root).unwrap().unwrap().source_commit, old);
        assert!(
            !recover_interrupted_with(&root, || Err("must not run without recovery".into()))
                .unwrap()
        );
        assert!(with_committed_current(&root, &next, |_| Ok(()))
            .unwrap()
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn committed_consumer_fence_defers_active_writer_and_late_rollback() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let b = f.bundle('b');
        let old = "a".repeat(40);
        let next = "b".repeat(40);
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        let failed = install_bundle(&root, &b, Some(&old), |_| {
            let accepted = with_committed_current(&root, &next, |_| -> Result<(), String> {
                panic!("an active old updater must fence out background adoption")
            })?;
            assert!(accepted.is_none());
            Err("late legacy tray failure".into())
        });
        assert!(failed.is_err());
        assert_eq!(current_manifest(&root).unwrap().unwrap().source_commit, old);
        assert!(
            with_committed_current(&root, &next, |_| -> Result<(), String> {
                panic!("a rolled-back candidate must never adopt consumers")
            })
            .unwrap()
            .is_none()
        );
        install_bundle(&root, &b, Some(&old), |_| Ok(())).unwrap();
        let accepted = with_committed_current(&root, &next, |directory| {
            assert_eq!(verify_bundle(directory)?.source_commit, next);
            let concurrent = install_bundle(&root, &a, Some(&next), |_| Ok(()));
            assert!(
                concurrent.is_err(),
                "consumer adoption must hold the real writer fence"
            );
            Ok(directory.to_owned())
        })
        .unwrap()
        .unwrap();
        assert_eq!(Some(accepted), current_directory(&root).unwrap());
    }
    #[cfg(unix)]
    #[test]
    fn committed_consumer_fence_rejects_uncommitted_or_mismatched_journal() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let source = "a".repeat(40);
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        let mut journal: Journal =
            serde_json::from_slice(&bounded(&root.join("update-journal.json"), 4096).unwrap())
                .unwrap();
        for phase in ["activating", "rolledBack", "unknown"] {
            journal.phase = phase.into();
            atomic_json(&root.join("update-journal.json"), &journal).unwrap();
            assert!(
                with_committed_current(&root, &source, |_| -> Result<(), String> {
                    panic!("not committed")
                })
                .unwrap()
                .is_none()
            );
        }
        journal.phase = "committed".into();
        journal.next = PathBuf::from(format!(
            "releases/{}-{}",
            "b".repeat(40),
            host_platform().unwrap()
        ));
        atomic_json(&root.join("update-journal.json"), &journal).unwrap();
        assert!(
            with_committed_current(&root, &source, |_| -> Result<(), String> {
                panic!("foreign journal target")
            })
            .unwrap()
            .is_none()
        );
    }
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "bez-runtime-update-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn bundle(&self, id: char) -> PathBuf {
            self.build(id, "")
        }
        /// Another build of revision `id`: same commit, different files.
        fn build(&self, id: char, build: &str) -> PathBuf {
            let dir = self.0.join(format!("candidate-{id}{build}"));
            fs::create_dir(&dir).unwrap();
            let mut artifacts = BTreeMap::new();
            for name in REQUIRED_FILES {
                let bytes = format!("native-{id}{build}-{name}\n").into_bytes();
                fs::write(artifact_path(&dir, name), &bytes).unwrap();
                #[cfg(unix)]
                fs::set_permissions(artifact_path(&dir, name), fs::Permissions::from_mode(0o755))
                    .unwrap();
                artifacts.insert(
                    name.to_string(),
                    Artifact {
                        sha256: hash_bytes(&bytes),
                        bytes: bytes.len() as u64,
                    },
                );
            }
            let manifest = Manifest {
                schema: SCHEMA.to_owned(),
                version: "1.3.3".to_owned(),
                source_commit: id.to_string().repeat(40),
                platform: host_platform().unwrap().to_owned(),
                artifacts,
            };
            fs::write(dir.join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
            #[cfg(unix)]
            fs::set_permissions(dir.join(MANIFEST), fs::Permissions::from_mode(0o600)).unwrap();
            dir
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn all_components_activate_together_and_failed_acceptance_rolls_back() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let b = f.bundle('b');
        let receipt = install_bundle(&root, &a, None, |path| {
            for name in REQUIRED_FILES {
                assert!(artifact_path(path, name).is_file());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(receipt.current_commit, "a".repeat(40));
        let error = install_bundle(&root, &b, Some(&"a".repeat(40)), |_| {
            Err("real consumer refused".to_owned())
        })
        .unwrap_err();
        assert!(error.contains("rolled back"), "{error}");
        assert_eq!(
            current_manifest(&root).unwrap().unwrap().source_commit,
            "a".repeat(40)
        );
        let current = current_directory(&root).unwrap().unwrap();
        for name in REQUIRED_FILES {
            assert_eq!(
                fs::read(artifact_path(&current, name)).unwrap(),
                fs::read(artifact_path(&a, name)).unwrap()
            );
        }
    }
    #[test]
    fn stale_revision_and_corrupt_tray_never_replace_current() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let b = f.bundle('b');
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        assert!(install_bundle(&root, &b, None, |_| Ok(()))
            .unwrap_err()
            .contains("revision changed"));
        fs::write(artifact_path(&b, "bez-tray"), b"corrupt").unwrap();
        assert!(install_bundle(&root, &b, Some(&"a".repeat(40)), |_| Ok(()))
            .unwrap_err()
            .contains("artifact"));
        assert_eq!(
            current_manifest(&root).unwrap().unwrap().source_commit,
            "a".repeat(40)
        );
    }
    #[test]
    #[cfg(unix)]
    fn symlink_artifact_and_escape_pointer_are_rejected() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        fs::remove_file(a.join("bez-tray")).unwrap();
        std::os::unix::fs::symlink("bez", a.join("bez-tray")).unwrap();
        assert!(verify_bundle(&a).unwrap_err().contains("regular file"));
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink("../candidate-a", root.join("current")).unwrap();
        assert!(current_manifest(&root).unwrap_err().contains("pointer"));
    }
    #[test]
    fn interrupted_activation_recovers_exact_previous_pair() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        let b = f.bundle('b');
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        let previous = pointer(&root).unwrap();
        install_bundle(&root, &b, Some(&"a".repeat(40)), |_| Ok(())).unwrap();
        let next = pointer(&root).unwrap().unwrap();
        atomic_json(
            &root.join("update-journal.json"),
            &Journal {
                phase: "activating".to_owned(),
                next,
                previous,
            },
        )
        .unwrap();
        assert!(recover_interrupted(&root).unwrap());
        assert_eq!(
            current_manifest(&root).unwrap().unwrap().source_commit,
            "a".repeat(40)
        );
        assert!(!recover_interrupted(&root).unwrap());
    }
    #[test]
    fn windows_keeps_different_slot_bytes_even_when_the_pointer_moved() {
        for platform in ["windows-x64", "windows-arm64"] {
            assert!(occupied_slot_plan(false, false, platform).is_err());
            assert!(occupied_slot_plan(false, true, platform).is_err());
            assert_eq!(
                occupied_slot_plan(true, false, platform).unwrap(),
                Slot::Reuse
            );
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn an_idle_build_of_the_same_revision_is_replaced_and_the_current_one_kept() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let b = f.bundle('b');
        let user = f.build('a', "u");
        let package = f.build('a', "p");
        let other = f.build('a', "x");
        let (a_commit, b_commit) = ("a".repeat(40), "b".repeat(40));
        install_bundle(&root, &b, None, |_| Ok(())).unwrap();
        // A rolled-back build keeps its slot; it must not block the next build.
        assert!(
            install_bundle(&root, &user, Some(&b_commit), |_| Err("refused".into()))
                .unwrap_err()
                .contains("rolled back")
        );
        install_bundle(&root, &package, Some(&b_commit), |_| Ok(())).unwrap();
        let slot = root
            .join("releases")
            .join(format!("{a_commit}-{}", host_platform().unwrap()));
        assert_eq!(current_directory(&root).unwrap().unwrap(), slot);
        let same_files = |dir: &Path, bundle: &Path| {
            REQUIRED_FILES.into_iter().all(|name| {
                fs::read(artifact_path(dir, name)).unwrap()
                    == fs::read(artifact_path(bundle, name)).unwrap()
            })
        };
        assert!(same_files(&slot, &package));
        // No slot with another name and no leftover of the replaced build.
        assert_eq!(fs::read_dir(root.join("releases")).unwrap().count(), 2);
        // The current release is never replaced by another build of it.
        assert!(install_bundle(&root, &other, Some(&a_commit), |_| Ok(()))
            .unwrap_err()
            .contains("differs"));
        assert!(same_files(&slot, &package));
        // A repeat of the current build reuses its slot.
        install_bundle(&root, &package, Some(&a_commit), |_| Ok(())).unwrap();
        assert!(same_files(&slot, &package));
    }
    #[test]
    fn existing_release_is_reverified_before_reuse() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        let current = current_directory(&root).unwrap().unwrap();
        fs::write(artifact_path(&current, "bez-tray"), b"tamper").unwrap();
        assert!(install_bundle(&root, &a, Some(&"a".repeat(40)), |_| Ok(())).is_err());
    }
    #[test]
    fn rejected_first_activation_preserves_user_state_and_has_no_current_release() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let settings = f.0.join("settings.json");
        fs::write(&settings, b"personal settings").unwrap();
        let a = f.bundle('a');
        assert!(
            install_bundle(&root, &a, None, |_| Err("startup refused".to_owned()))
                .unwrap_err()
                .contains("rolled back")
        );
        assert_eq!(current_directory(&root).unwrap(), None);
        assert_eq!(fs::read(&settings).unwrap(), b"personal settings");
        assert!(!recover_interrupted(&root).unwrap());
    }
    #[test]
    fn runtime_lock_is_exclusive_and_released_by_drop() {
        let f = Fixture::new();
        let first = StoreLock::acquire(&f.0).unwrap();
        assert!(StoreLock::acquire(&f.0).is_err());
        drop(first);
        assert!(StoreLock::acquire(&f.0).is_ok());
    }
    #[test]
    fn pointer_requires_one_immutable_release_and_artifact_uses_native_suffix() {
        let f = Fixture::new();
        for invalid in [
            "../escape",
            "releases/../escape",
            "releases/a/extra",
            "/releases/a",
        ] {
            assert!(
                set_pointer(&f.0, Some(Path::new(invalid))).is_err(),
                "{invalid}"
            );
        }
        let filename = artifact_path(&f.0, "bez");
        assert_eq!(
            filename.file_name().unwrap(),
            if cfg!(windows) { "bez.exe" } else { "bez" }
        );
    }
    #[test]
    #[cfg(windows)]
    fn windows_pointer_is_regular_and_rejects_escape_json() {
        let f = Fixture::new();
        let root = f.0.join("runtime");
        let a = f.bundle('a');
        install_bundle(&root, &a, None, |_| Ok(())).unwrap();
        assert!(fs::symlink_metadata(root.join("current.json"))
            .unwrap()
            .is_file());
        fs::write(
            root.join("current.json"),
            br#"{"schema":"bez.runtime.pointer.v1","target":"../escape"}"#,
        )
        .unwrap();
        assert!(current_directory(&root).unwrap_err().contains("pointer"));
    }
}

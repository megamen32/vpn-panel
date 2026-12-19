//! Bounded recent diagnostics with immutable, lossless cold storage.
//!
//! The active JSON is the commit point. Blobs and their manifest are synced
//! before that file is replaced, so an interrupted append leaves either the
//! old history or the complete new history. Unreferenced blobs are harmless.
use bez_platform::runtime_update::hash_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const ACTIVE: &str = "endpoint-diagnostics-history.json";
const ARCHIVE: &str = "endpoint-diagnostics-archive";
const IMPORT: &str = "endpoint-diagnostics-import.json";
pub(super) const ACTIVE_LIMIT: usize = 4 * 1024 * 1024;
const LEGACY_LIMIT: usize = 32 * 1024 * 1024;
const BLOB_LIMIT: usize = 2 * 1024 * 1024;
const CATALOGUE_LIMIT: usize = 64 * 1024 * 1024;
const MAX_MANIFESTS: usize = 65_536;
const MAX_RUNS: usize = 320;
const RETAIN_RUNS: usize = 256;
const SCHEMA: &str = "bez.history.archive.v1";
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    sha256: String,
    bytes: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunIndex {
    id: String,
    network_key: String,
    finished_at: String,
    has_speed: bool,
    completed: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema: String,
    previous: Option<String>,
    payload: Vec<Chunk>,
    days: BTreeMap<String, Value>,
    runs: Vec<RunIndex>,
    // Exact input bytes are retained for first migration and explicit imports.
    original: Vec<Chunk>,
    source_sha256: Option<String>,
    import_sha256: Option<String>,
}

/// A checked directory handle anchors every Unix file operation. In particular,
/// a symlink substitution of the path cannot redirect a write after checking it.
struct Directory {
    path: PathBuf,
    handle: File,
}
fn failure(error: impl std::fmt::Display) -> String {
    format!("diagnostic history: {error}")
}
fn check_owner(meta: &Metadata, private: bool) -> Result<()> {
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
fn file_meta(file: &File, private: bool, allow_links: bool) -> Result<Metadata> {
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
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}
#[cfg(unix)]
fn c_name(name: &str) -> Result<std::ffi::CString> {
    if !valid_name(name) {
        return Err(failure("unsafe archive path"));
    }
    std::ffi::CString::new(name).map_err(failure)
}
impl Directory {
    fn open(path: &Path) -> Result<Self> {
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
    fn child(&self, name: &str, create: bool) -> Result<Self> {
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
    fn open_file(&self, name: &str, write: bool, create_new: bool) -> io::Result<File> {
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
    fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        self.read_file(name, limit, false)
    }
    fn blob(&self, hash: &str, limit: usize) -> Result<Option<Vec<u8>>> {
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
    fn read_file(&self, name: &str, limit: usize, allow_links: bool) -> Result<Option<Vec<u8>>> {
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
    fn sync(&self) -> Result<()> {
        #[cfg(unix)]
        self.handle.sync_all().map_err(failure)?;
        Ok(())
    }
    fn remove(&self, name: &str) {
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
    fn install(&self, name: &str, bytes: &[u8], immutable: bool) -> Result<()> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let temporary = format!(
            ".history-{}-{}-{}",
            std::process::id(),
            super::utc_stamp().replace(':', ""),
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
    fn put(&self, bytes: &[u8]) -> Result<Chunk> {
        let sha256 = hash_bytes(bytes);
        match self.blob(&sha256, super::FILE_LIMIT as usize)? {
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
    fn chunks(&self, bytes: &[u8]) -> Result<Vec<Chunk>> {
        bytes
            .chunks(BLOB_LIMIT)
            .map(|part| self.put(part))
            .collect()
    }
    fn load_chunks(&self, chunks: &[Chunk]) -> Result<Vec<u8>> {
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

fn lock(root: &Directory) -> Result<File> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let file = match root.open_file("endpoint-diagnostics-history.lock", true, false) {
            Ok(file) => file,
            #[cfg(windows)]
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied && Instant::now() < deadline =>
            {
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
fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn normalized(bytes: Option<&[u8]>) -> Result<Value> {
    let mut value: Value = match bytes {
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| failure("invalid history JSON"))?
        }
        None => json!({"runs":[],"daily":{}}),
    };
    if value.is_array() {
        value = json!({"runs":value,"daily":{}});
    }
    if !value["runs"].is_array() || (!value["daily"].is_null() && !value["daily"].is_object()) {
        return Err(failure("invalid diagnostic history"));
    }
    if value["daily"].is_null() {
        value["daily"] = json!({});
    }
    if let Some(head) = value.get("archiveHead").filter(|head| !head.is_null()) {
        if !head.as_str().is_some_and(valid_hash) {
            return Err(failure("invalid archive head"));
        }
    }
    if value.get("archiveFormat").is_some_and(|format| format != 1) {
        return Err(failure("unsupported history format"));
    }
    Ok(value)
}
fn validate_chunks(chunks: &[Chunk], required: bool) -> Result<()> {
    if required && chunks.is_empty() || chunks.len() > LEGACY_LIMIT / BLOB_LIMIT {
        return Err(failure("invalid archive chunk count"));
    }
    let mut total = 0usize;
    for (index, chunk) in chunks.iter().enumerate() {
        if !valid_hash(&chunk.sha256)
            || chunk.bytes == 0
            || chunk.bytes > BLOB_LIMIT
            || index + 1 < chunks.len() && chunk.bytes != BLOB_LIMIT
        {
            return Err(failure("invalid archive chunk bounds"));
        }
        total = total
            .checked_add(chunk.bytes)
            .ok_or_else(|| failure("archive size overflow"))?;
        if total > LEGACY_LIMIT {
            return Err(failure("archive exceeds bounded size"));
        }
    }
    Ok(())
}
fn manifest(archive: &Directory, hash: &str) -> Result<(Manifest, usize)> {
    if !valid_hash(hash) {
        return Err(failure("invalid archive manifest reference"));
    }
    let bytes = archive
        .blob(hash, super::FILE_LIMIT as usize)?
        .ok_or_else(|| failure("archive manifest missing"))?;
    let value: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid archive manifest"))?;
    if value.schema != SCHEMA
        || value
            .previous
            .as_deref()
            .is_some_and(|head| !valid_hash(head))
        || value.payload.is_empty()
    {
        return Err(failure("invalid archive manifest schema"));
    }
    validate_chunks(&value.payload, true)?;
    validate_chunks(&value.original, false)?;
    if value
        .source_sha256
        .as_deref()
        .is_some_and(|hash| !valid_hash(hash))
        || value
            .import_sha256
            .as_deref()
            .is_some_and(|hash| !valid_hash(hash))
    {
        return Err(failure("invalid archive source checksum"));
    }
    Ok((value, bytes.len()))
}
fn visit(
    archive: &Directory,
    head: Option<&str>,
    mut visitor: impl FnMut(&str, &Manifest) -> Result<bool>,
) -> Result<()> {
    let mut head = head.map(str::to_owned);
    let mut seen = BTreeSet::new();
    let mut bytes = 0;
    while let Some(hash) = head {
        if seen.len() >= MAX_MANIFESTS || !seen.insert(hash.clone()) {
            return Err(failure("archive chain exceeds safe catalogue bounds"));
        }
        let (entry, size) = manifest(archive, &hash)?;
        bytes += size;
        if bytes > CATALOGUE_LIMIT {
            return Err(failure("archive catalogue exceeds safe read bounds"));
        }
        if !visitor(&hash, &entry)? {
            break;
        }
        head = entry.previous;
    }
    Ok(())
}
fn payload(archive: &Directory, entry: &Manifest) -> Result<Value> {
    normalized(Some(&archive.load_chunks(&entry.payload)?))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ArchiveReference {
    schema: String,
    key: String,
    record_sha256: String,
    manifest: String,
}
const REFERENCE_SCHEMA: &str = "bez.history.reference.v1";
const MAX_COMMITS_PER_WRITE: usize = 2; // An explicit import and one cold batch.

fn is_committed(archive: &Directory, hash: &str) -> Result<bool> {
    if !valid_hash(hash) {
        return Err(failure("invalid history commit reference"));
    }
    let expected = format!("bez.history.commit.v1\n{hash}\n");
    // A marker can retain its temporary link after interrupted publication.
    // Its complete expected content is known from the manifest digest.
    let value = archive.read_file(&format!("commit-{hash}"), 128, true)?;
    match value {
        None => Ok(false),
        Some(value) if value == expected.as_bytes() => Ok(true),
        Some(_) => Err(failure("invalid history commit marker")),
    }
}
fn mark_committed(archive: &Directory, hash: &str) -> Result<()> {
    if !is_committed(archive, hash)? {
        archive.install(
            &format!("commit-{hash}"),
            format!("bez.history.commit.v1\n{hash}\n").as_bytes(),
            true,
        )?;
    }
    Ok(())
}
fn recover_commits(archive: &Directory, active: &Value) -> Result<()> {
    let commits = match active.get("archiveCommitSet") {
        Some(value) => value
            .as_array()
            .ok_or_else(|| failure("invalid archive commit set"))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .filter(|hash| valid_hash(hash))
                    .map(str::to_owned)
                    .ok_or_else(|| failure("invalid archive commit reference"))
            })
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    if commits.len() > MAX_COMMITS_PER_WRITE {
        return Err(failure("archive commit set exceeds transaction bounds"));
    }
    let mut expected = active["archiveHead"].as_str().map(str::to_owned);
    let commits = if commits.is_empty() {
        expected.clone().into_iter().collect::<Vec<_>>()
    } else {
        commits
    };
    // Validate every member against the committed head before creating markers.
    // One active CAS can make both the import and the following cold batch live.
    for hash in commits.iter().rev() {
        if expected.as_deref() != Some(hash.as_str()) {
            return Err(failure("archive commit set does not match active history"));
        }
        expected = manifest(archive, hash)?.0.previous;
    }
    for hash in &commits {
        mark_committed(archive, hash)?;
    }
    Ok(())
}
fn reference(archive: &Directory, kind: &str, key: &str) -> Result<Option<ArchiveReference>> {
    let directory = archive.child(kind, false)?;
    let name = hash_bytes(key.as_bytes());
    let Some(bytes) = directory.read(&name, 2048)? else {
        return Ok(None);
    };
    let value: ArchiveReference =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid history index record"))?;
    if value.schema != REFERENCE_SCHEMA
        || value.key != key
        || !valid_hash(&value.manifest)
        || !valid_hash(&value.record_sha256)
    {
        return Err(failure("history index identity mismatch"));
    }
    Ok(Some(value))
}
fn register_reference(
    archive: &Directory,
    kind: &str,
    key: &str,
    record_sha256: &str,
    hash: &str,
) -> Result<()> {
    let directory = archive.child(kind, true)?;
    archive.sync()?;
    if let Some(previous) = reference(archive, kind, key)? {
        if previous.manifest == hash && previous.record_sha256 == record_sha256 {
            return Ok(());
        }
        if is_committed(archive, &previous.manifest)? {
            if previous.record_sha256 != record_sha256 {
                return Err(failure("committed history index conflicts with record"));
            }
            return Ok(());
        }
        // A staged pointer whose batch never became active is not a commit.
        // It can be replaced under the same OS writer lock on a later retry.
    }
    let value = ArchiveReference {
        schema: REFERENCE_SCHEMA.into(),
        key: key.into(),
        record_sha256: record_sha256.into(),
        manifest: hash.into(),
    };
    directory.install(
        &hash_bytes(key.as_bytes()),
        &serde_json::to_vec(&value).map_err(failure)?,
        false,
    )
}
fn archived_run(archive: &Directory, id: &str) -> Result<Option<Value>> {
    let Some(reference) = reference(archive, "run-index", id)? else {
        return Ok(None);
    };
    if !is_committed(archive, &reference.manifest)? {
        return Ok(None);
    }
    let entry = manifest(archive, &reference.manifest)?.0;
    let data = payload(archive, &entry)?;
    let run = data["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["id"] == id)
        .ok_or_else(|| failure("history index points to a missing run"))?;
    if hash_bytes(&serde_json::to_vec(run).map_err(failure)?) != reference.record_sha256 {
        return Err(failure("history index run checksum mismatch"));
    }
    Ok(Some(run.clone()))
}

fn sum(target: &mut Value, incoming: &Value, field: &str) -> Result<()> {
    target[field] = json!(target[field]
        .as_u64()
        .unwrap_or(0)
        .checked_add(incoming[field].as_u64().unwrap_or(0))
        .ok_or_else(|| failure("archive counter overflow"))?);
    Ok(())
}
fn merge_routes(target: &mut Value, incoming: &Value) -> Result<()> {
    if !target.is_object() {
        *target = json!({});
    }
    for (group, routes) in incoming.as_object().into_iter().flatten() {
        if !target[group].is_object() {
            target[group] = json!({});
        }
        for (tag, row) in routes.as_object().into_iter().flatten() {
            if target[group].get(tag).is_none() {
                target[group][tag] = row.clone();
                continue;
            }
            let current = &mut target[group][tag];
            for field in ["samples", "succeeded"] {
                sum(current, row, field)?;
            }
            for metric in ["latencyMs", "speedMbps"] {
                let count = current[metric][1]
                    .as_u64()
                    .unwrap_or(0)
                    .checked_add(row[metric][1].as_u64().unwrap_or(0))
                    .ok_or_else(|| failure("archive sample overflow"))?;
                let total = current[metric][0].as_f64().unwrap_or(0.0)
                    + row[metric][0].as_f64().unwrap_or(0.0);
                if !total.is_finite() {
                    return Err(failure("archive metric overflow"));
                }
                current[metric] = json!([total, count]);
            }
        }
    }
    Ok(())
}
fn merge_day(target: &mut Value, incoming: &Value) -> Result<()> {
    if target.is_null() {
        *target = incoming.clone();
        return Ok(());
    }
    if !target.is_object() || !incoming.is_object() {
        return Err(failure("invalid archived day"));
    }
    for field in ["runs", "failedRuns"] {
        sum(target, incoming, field)?;
    }
    merge_routes(&mut target["routes"], &incoming["routes"])?;
    if !target["networks"].is_object() {
        target["networks"] = json!({});
    }
    for (key, scope) in incoming["networks"].as_object().into_iter().flatten() {
        if target["networks"].get(key).is_none() {
            target["networks"][key] = scope.clone();
            continue;
        }
        let current = &mut target["networks"][key];
        for field in ["runs", "failedRuns"] {
            sum(current, scope, field)?;
        }
        merge_routes(&mut current["routes"], &scope["routes"])?;
    }
    Ok(())
}
fn daily(data: &Value) -> Result<Value> {
    let mut days = data["daily"].clone();
    for run in data["runs"].as_array().into_iter().flatten() {
        super::rollup_history_run(&mut days, run)?;
    }
    Ok(days)
}
fn day_index(day: &Value) -> Value {
    let networks = day["networks"].as_object().into_iter().flatten().map(|(key, scope)| {
        let mut network = Map::new();
        for field in ["key", "label", "path", "kind"] {
            if let Some(text) = scope["network"][field].as_str().filter(|value| value.len() <= 1024) {
                network.insert(field.into(), json!(text));
            }
        }
        (key.clone(), json!({"runs":scope["runs"],"failedRuns":scope["failedRuns"],"network":network,"routes":{}}))
    }).collect::<Map<_,_>>();
    json!({"runs":day["runs"],"failedRuns":day["failedRuns"],"routes":{},"networks":networks})
}
fn completed(run: &Value) -> bool {
    run["results"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
        && run["error"].is_null()
        && run["contextChanged"] != true
        && run["networkChanged"] != true
}
fn archive_batch(
    archive: &Directory,
    head: Option<&str>,
    data: &Value,
    original: Option<&[u8]>,
    import_sha256: Option<&str>,
) -> Result<String> {
    let bytes = serde_json::to_vec(data).map_err(failure)?;
    if bytes.len() > LEGACY_LIMIT {
        return Err(failure("archive transaction exceeds bounded size"));
    }
    let days = daily(data)?
        .as_object()
        .ok_or_else(|| failure("invalid history daily archive"))?
        .iter()
        .map(|(day, value)| (day.clone(), day_index(value)))
        .collect();
    let runs = data["runs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|run| RunIndex {
            id: run["id"].as_str().unwrap_or("").to_owned(),
            network_key: run["network"]["key"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned(),
            finished_at: run["finishedAt"].as_str().unwrap_or("").to_owned(),
            has_speed: run["results"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|row| row["speedMbps"].is_number()),
            completed: completed(run),
        })
        .collect();
    let entry = Manifest {
        schema: SCHEMA.into(),
        previous: head.map(str::to_owned),
        payload: archive.chunks(&bytes)?,
        days,
        runs,
        original: original
            .map(|bytes| archive.chunks(bytes))
            .transpose()?
            .unwrap_or_default(),
        source_sha256: original.map(hash_bytes),
        import_sha256: import_sha256.map(str::to_owned),
    };
    let bytes = serde_json::to_vec(&entry).map_err(failure)?;
    if bytes.len() > super::FILE_LIMIT as usize {
        return Err(failure("archive manifest exceeds bounded size"));
    }
    let hash = archive.put(&bytes)?.sha256;
    archive.child("run-index", true)?;
    archive.child("import-index", true)?;
    archive.sync()?;
    for run in data["runs"].as_array().into_iter().flatten() {
        if let Some(id) = run["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 256)
        {
            register_reference(
                archive,
                "run-index",
                id,
                &hash_bytes(&serde_json::to_vec(run).map_err(failure)?),
                &hash,
            )?;
        }
    }
    if let Some(source) = import_sha256 {
        register_reference(archive, "import-index", source, source, &hash)?;
    }
    Ok(hash)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportRequest {
    schema: String,
    path: String,
    sha256: String,
}
fn import_request(root: &Directory) -> Result<Option<(ImportRequest, Vec<u8>)>> {
    let Some(bytes) = root.read(IMPORT, 4096)? else {
        return Ok(None);
    };
    let request: ImportRequest =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid explicit import request"))?;
    if request.schema != "bez.history.import.v1" || !valid_hash(&request.sha256) {
        return Err(failure("invalid explicit import schema or checksum"));
    }
    let parts = Path::new(&request.path)
        .components()
        .map(|part| match part {
            Component::Normal(value) => value
                .to_str()
                .filter(|name| valid_name(name))
                .map(str::to_owned)
                .ok_or_else(|| failure("unsafe import path")),
            _ => Err(failure("unsafe import path")),
        })
        .collect::<Result<Vec<_>>>()?;
    if parts.len() < 2 || parts.first().map(String::as_str) != Some("backups") {
        return Err(failure("explicit import must name a file below backups"));
    }
    let mut directory = root.child(&parts[0], false)?;
    for part in &parts[1..parts.len() - 1] {
        directory = directory.child(part, false)?;
    }
    let source = directory
        .read(parts.last().unwrap(), LEGACY_LIMIT)?
        .ok_or_else(|| failure("import source missing"))?;
    if hash_bytes(&source) != request.sha256 {
        return Err(failure("import source checksum changed"));
    }
    Ok(Some((request, source)))
}
fn import_receipt(
    request: &ImportRequest,
    source_bytes: usize,
    hash: &str,
    days: impl Iterator<Item = String>,
) -> Value {
    json!({"schema":"bez.history.import-result.v1","status":"imported","path":request.path,
        "sha256":request.sha256,"sourceBytes":source_bytes,"archiveManifest":hash,"days":days.collect::<Vec<_>>()})
}
fn apply_import(
    root: &Directory,
    archive: &Directory,
    active: &mut Value,
) -> Result<Option<Value>> {
    let Some((request, source)) = import_request(root)? else {
        return Ok(None);
    };
    if let Some(index) = reference(archive, "import-index", &request.sha256)? {
        if is_committed(archive, &index.manifest)? {
            let entry = manifest(archive, &index.manifest)?.0;
            if index.record_sha256 != request.sha256
                || entry.import_sha256.as_deref() != Some(request.sha256.as_str())
            {
                return Err(failure("import index does not match archived source"));
            }
            return Ok(Some(import_receipt(
                &request,
                source.len(),
                &index.manifest,
                entry.days.keys().cloned(),
            )));
        }
    }
    let wrapper: Value =
        serde_json::from_slice(&source).map_err(|_| failure("invalid import JSON"))?;
    if wrapper["schema"] != "bez.history.daily.v1"
        || !wrapper["days"].is_object()
        || wrapper["days"]
            .as_object()
            .is_some_and(|days| days.values().any(|day| !day.is_object()))
        || !wrapper["sourceSha256"].as_str().is_some_and(valid_hash)
    {
        return Err(failure("invalid daily import wrapper"));
    }
    let data = json!({"runs":[],"daily":wrapper["days"]});
    // A caller may retry the same import. A different source for an already
    // archived legacy day is an explicit conflict, not a second contribution.
    let imported_days = data["daily"].as_object().unwrap();
    if active["runs"].as_array().unwrap().iter().any(|run| {
        run["finishedAt"]
            .as_str()
            .and_then(|stamp| stamp.get(..10))
            .map(str::to_owned)
            .or_else(|| {
                run["finishedAtUnixMs"]
                    .as_u64()
                    .map(|millis| super::format_utc(millis / 1000)[..10].to_owned())
            })
            .is_some_and(|day| imported_days.contains_key(&day))
    }) {
        return Err(failure("import overlaps a day represented by active runs"));
    }
    visit(archive, active["archiveHead"].as_str(), |_, entry| {
        if entry.days.keys().any(|day| imported_days.contains_key(day)) {
            return Err(failure("import overlaps an existing archived day"));
        }
        Ok(true)
    })?;
    if active["daily"]
        .as_object()
        .unwrap()
        .keys()
        .any(|day| imported_days.contains_key(day))
    {
        return Err(failure("import overlaps an active day"));
    }
    let head = archive_batch(
        archive,
        active["archiveHead"].as_str(),
        &data,
        Some(&source),
        Some(&request.sha256),
    )?;
    active["archiveHead"] = json!(head);
    active["archiveCommitSet"]
        .as_array_mut()
        .unwrap()
        .push(json!(head));
    Ok(Some(import_receipt(
        &request,
        source.len(),
        &head,
        imported_days.keys().cloned(),
    )))
}
fn compare_and_swap(root: &Directory, expected: Option<&[u8]>, bytes: &[u8]) -> Result<()> {
    if bytes.len() > ACTIVE_LIMIT {
        return Err(failure("recent history exceeds its byte budget"));
    }
    if root.read(ACTIVE, LEGACY_LIMIT)?.as_deref() != expected {
        return Err(failure(
            "history changed while preparing the transaction; retry",
        ));
    }
    root.install(ACTIVE, bytes, false)
}
fn transact(path: &Path, run: Option<Value>) -> Result<()> {
    let root = Directory::open(path)?;
    let _lock = lock(&root)?;
    let original = root.read(ACTIVE, LEGACY_LIMIT)?;
    let mut active = normalized(original.as_deref())?;
    let is_legacy = active["archiveFormat"] != 1;
    if !is_legacy
        && original
            .as_ref()
            .is_some_and(|bytes| bytes.len() > super::FILE_LIMIT as usize)
    {
        return Err(failure("managed recent history is unexpectedly oversized"));
    }
    let archive = root.child(ARCHIVE, true)?;
    // Persist the directory entry itself before the active commit may name it.
    root.sync()?;
    archive.child("run-index", is_legacy)?;
    archive.child("import-index", is_legacy)?;
    archive.sync()?;
    recover_commits(&archive, &active)?;
    active["archiveCommitSet"] = json!([]);
    let mut changed = is_legacy;
    if let Some(run) = run {
        let id = run["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 256)
            .ok_or_else(|| failure("history run needs a bounded id"))?;
        let mut duplicate = active["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|old| old["id"] == id)
            .cloned();
        if duplicate.is_none() {
            duplicate = archived_run(&archive, id)?;
        }
        if let Some(previous) = duplicate {
            if previous != run {
                return Err(failure("run id already exists with different content"));
            }
        } else {
            if serde_json::to_vec(&run).map_err(failure)?.len() + 256 > ACTIVE_LIMIT {
                return Err(failure(
                    "individual diagnostic run exceeds recent byte budget",
                ));
            }
            active["runs"].as_array_mut().unwrap().insert(0, run);
            changed = true;
        }
    }
    let import = match apply_import(&root, &archive, &mut active) {
        Ok(receipt) => receipt,
        Err(error) => {
            Some(json!({"schema":"bez.history.import-result.v1","status":"error","error":error}))
        }
    };
    if let Some(receipt) = import {
        if active["historyImport"] != receipt {
            changed = true;
        }
        active["historyImport"] = receipt;
    }
    let mut cold = json!({"runs":[],"daily":active["daily"].take()});
    active["daily"] = json!({});
    active["archiveFormat"] = json!(1);
    let runs = active["runs"].as_array_mut().unwrap();
    if runs.len() > MAX_RUNS {
        cold["runs"] = json!(runs.split_off(RETAIN_RUNS));
    }
    // Reserve room for the archive pointer before sizing the exact JSON bytes.
    let previous = active["archiveHead"].as_str().map(str::to_owned);
    active["archiveHead"] = json!(previous.clone().unwrap_or_else(|| "0".repeat(64)));
    active["archiveCommitSet"]
        .as_array_mut()
        .unwrap()
        .push(json!("0".repeat(64)));
    while serde_json::to_vec(&active).map_err(failure)?.len() > ACTIVE_LIMIT {
        let runs = active["runs"].as_array_mut().unwrap();
        if runs.len() <= 1 {
            return Err(failure("history metadata exceeds recent byte budget"));
        }
        let run = runs.pop().unwrap();
        cold["runs"].as_array_mut().unwrap().insert(0, run);
    }
    let has_cold = !cold["runs"].as_array().unwrap().is_empty()
        || !cold["daily"].as_object().unwrap().is_empty();
    if has_cold || is_legacy && original.is_some() {
        let head = archive_batch(
            &archive,
            previous.as_deref(),
            &cold,
            if is_legacy { original.as_deref() } else { None },
            None,
        )?;
        active["archiveHead"] = json!(head);
        *active["archiveCommitSet"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap() = json!(head);
        changed = true;
    } else {
        active["archiveHead"] = json!(previous);
        active["archiveCommitSet"].as_array_mut().unwrap().pop();
    }
    if changed {
        let bytes = serde_json::to_vec(&active).map_err(failure)?;
        compare_and_swap(&root, original.as_deref(), &bytes)?;
        recover_commits(&archive, &active)?;
    }
    Ok(())
}
pub(super) fn append(path: &Path, run: Value) -> Result<()> {
    transact(path, Some(run))
}

/// The first read repairs a legacy file once. Ordinary polls read the bounded
/// active file only; serde skips daily data when checking its format marker.
pub(super) fn recent_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let root = Directory::open(path)?;
    let bytes = match root.read(ACTIVE, super::FILE_LIMIT as usize) {
        Ok(bytes) => bytes,
        Err(error) => {
            // The migration reader still validates type, owner, no-follow and
            // its independent ceiling. It never relaxes the general file limit.
            transact(path, None).map_err(|repair| format!("{error}; recovery: {repair}"))?;
            return root.read(ACTIVE, ACTIVE_LIMIT);
        }
    };
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    #[derive(Deserialize)]
    struct Marker {
        #[serde(rename = "archiveFormat")]
        format: Option<u32>,
    }
    let managed =
        serde_json::from_slice::<Marker>(&bytes).is_ok_and(|marker| marker.format == Some(1));
    if !managed || bytes.len() > ACTIVE_LIMIT {
        transact(path, None)?;
        return root.read(ACTIVE, ACTIVE_LIMIT);
    }
    Ok(Some(bytes))
}
pub(super) fn recent(path: &Path) -> Result<Value> {
    normalized(recent_bytes(path)?.as_deref())
}

pub(super) fn diagnostics(path: &Path, requested: &str, network_key: &str) -> Result<Value> {
    let mut active = recent(path)?;
    active["archivedRuns"] = json!([]);
    let root = Directory::open(path)?;
    let Some(head) = active["archiveHead"].as_str().map(str::to_owned) else {
        return Ok(active);
    };
    let archive = root.child(ARCHIVE, false)?;
    let day = requested.strip_prefix("day:");
    let mut selected_day = Value::Null;
    let mut read_bytes = 0;
    let matches_network =
        |key: &str| network_key == "all" || network_key != "unknown" && network_key == key;
    let mut selected_run = active["runs"].as_array().unwrap().iter().any(|run| {
        if !matches_network(run["network"]["key"].as_str().unwrap_or("unknown")) {
            return false;
        }
        if requested == "latest-speed" {
            completed(run)
                && run["results"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|row| row["speedMbps"].is_number())
        } else {
            run["id"] == requested
        }
    });
    visit(&archive, Some(&head), |_, entry| {
        if let Some(day) = day {
            for run in entry.runs.iter().filter(|run| {
                run.finished_at.get(..10) == Some(day) && matches_network(&run.network_key)
            }) {
                active["archivedRuns"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::to_value(run).map_err(failure)?);
            }
        }
        for (date, index) in &entry.days {
            merge_day(&mut active["daily"][date], index)?;
        }
        let load_day = day.is_some_and(|day| entry.days.contains_key(day));
        let run_id = if selected_run || day.is_some() || requested.is_empty() {
            None
        } else if requested == "latest-speed" {
            entry
                .runs
                .iter()
                .find(|run| run.completed && run.has_speed && matches_network(&run.network_key))
                .map(|run| run.id.as_str())
        } else {
            entry
                .runs
                .iter()
                .find(|run| run.id == requested && matches_network(&run.network_key))
                .map(|run| run.id.as_str())
        };
        if load_day || run_id.is_some() {
            read_bytes += entry.payload.iter().map(|chunk| chunk.bytes).sum::<usize>();
            if read_bytes > CATALOGUE_LIMIT {
                return Err(failure("selected archive view exceeds safe read bounds"));
            }
            let data = payload(&archive, entry)?;
            if let Some(day) = day.filter(|_| load_day) {
                let days = daily(&data)?;
                if let Some(value) = days.get(day) {
                    merge_day(&mut selected_day, value)?;
                }
            }
            if let Some(id) = run_id {
                let run = data["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|run| run["id"] == id)
                    .ok_or_else(|| failure("archive run index does not match payload"))?;
                active["runs"].as_array_mut().unwrap().push(run.clone());
                selected_run = true;
            }
        }
        Ok(true)
    })?;
    if let Some(day) = day.filter(|_| !selected_day.is_null()) {
        active["daily"][day] = selected_day;
    }
    Ok(active)
}
pub(super) fn since(path: &Path, from: u64) -> Result<Value> {
    let mut active = recent(path)?;
    let root = Directory::open(path)?;
    let Some(head) = active["archiveHead"].as_str().map(str::to_owned) else {
        return Ok(active);
    };
    let archive = root.child(ARCHIVE, false)?;
    let from = super::format_utc(from);
    let mut read_bytes = 0;
    visit(&archive, Some(&head), |_, entry| {
        if entry
            .runs
            .iter()
            .any(|run| run.finished_at.is_empty() || run.finished_at >= from)
        {
            read_bytes += entry.payload.iter().map(|chunk| chunk.bytes).sum::<usize>();
            if read_bytes > CATALOGUE_LIMIT {
                return Err(failure("history time window exceeds safe read bounds"));
            }
            let data = payload(&archive, entry)?;
            active["runs"].as_array_mut().unwrap().extend(
                data["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|run| {
                        run["finishedAt"]
                            .as_str()
                            .is_none_or(|stamp| stamp >= from.as_str())
                    })
                    .cloned(),
            );
        }
        Ok(true)
    })?;
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "bez-history-store-{}-{}-{}",
                std::process::id(),
                super::super::utc_stamp().replace(':', ""),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(path)
        }
        fn dir(&self) -> Directory {
            Directory::open(&self.0).unwrap()
        }
        fn write(&self, bytes: &[u8]) {
            self.dir().install(ACTIVE, bytes, false).unwrap();
        }
        fn json(&self, value: &Value) {
            self.write(&serde_json::to_vec(value).unwrap());
        }
        fn archive(&self) -> Directory {
            self.dir().child(ARCHIVE, false).unwrap()
        }
        fn files(&self) -> usize {
            fs::read_dir(self.0.join(ARCHIVE))
                .unwrap()
                .filter(|entry| {
                    entry
                        .as_ref()
                        .is_ok_and(|entry| entry.file_name().to_str().is_some_and(valid_hash))
                })
                .count()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn run(id: usize) -> Value {
        json!({"id":format!("run-{id}"),"source":"maxspeed","startedAt":"2026-12-09T10:00:00Z",
            "finishedAt":"2026-12-09T10:00:01Z","network":{"key":"net-a","label":"saved"},
            "configRevision":"revision-a","error":null,
            "results":[{"group":"configured-group","endpoint":"route-a","reachable":true,"latencyMs":12,"speedMbps":25.0}]})
    }
    fn day() -> Value {
        json!({"runs":42,"failedRuns":2,"routes":{},"networks":{"net-old":{"runs":42,"failedRuns":2,
            "network":{"key":"net-old","label":"Original network"},"routes":{"old-group":{"old-route":{
                "samples":40,"succeeded":39,"latencyMs":[480.0,40],"speedMbps":[1000.0,40]}}}}}})
    }

    #[test]
    fn actual_eight_mib_boundary_recovers_exact_bytes_and_selected_day_after_restart() {
        let fixture = Fixture::new();
        let mut old_day = day();
        old_day["unknownLegacyData"] = json!("");
        let mut data = json!({"runs":[run(1)],"daily":{"2026-11-30":old_day}});
        let overhead = serde_json::to_vec(&data).unwrap().len();
        data["daily"]["2026-11-30"]["unknownLegacyData"] =
            json!("x".repeat(super::super::FILE_LIMIT as usize + 1 - overhead));
        let original = serde_json::to_vec(&data).unwrap();
        assert_eq!(original.len(), super::super::FILE_LIMIT as usize + 1);
        fixture.write(&original);
        append(&fixture.0, run(2)).unwrap();
        let current = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
        assert!(current.len() < ACTIVE_LIMIT);
        assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([run(2), run(1)]));

        // Reopen everything from disk, including the full original byte backup.
        let state = recent(&fixture.0).unwrap();
        let archive = fixture.archive();
        let (entry, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
        assert_eq!(entry.source_sha256, Some(hash_bytes(&original)));
        assert_eq!(archive.load_chunks(&entry.original).unwrap(), original);
        assert!(entry.original.iter().all(|chunk| chunk.bytes <= BLOB_LIMIT));
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-11-30", "all").unwrap()["daily"]["2026-11-30"],
            data["daily"]["2026-11-30"]
        );
        let catalogue = diagnostics(&fixture.0, "", "all").unwrap();
        assert_eq!(
            catalogue["daily"]["2026-11-30"]["networks"]["net-old"]["network"]["label"],
            "Original network"
        );
        assert!(serde_json::to_vec(&catalogue).unwrap().len() < 4096);
        let count = fixture.files();
        append(&fixture.0, run(2)).unwrap();
        assert_eq!(
            fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
            current
        );
        assert_eq!(fixture.files(), count);
    }

    #[test]
    fn raw_run_rotation_preserves_order_identity_metrics_and_archive_access() {
        let fixture = Fixture::new();
        let runs = (0..330).rev().map(run).collect::<Vec<_>>();
        // The historical bare array is still supported.
        fixture.json(&json!(runs));
        append(&fixture.0, run(330)).unwrap();
        let recent = recent(&fixture.0).unwrap();
        assert_eq!(recent["runs"].as_array().unwrap().len(), RETAIN_RUNS);
        assert_eq!(recent["runs"][0], run(330));
        let all = since(&fixture.0, 0).unwrap();
        assert_eq!(
            all["runs"],
            json!((0..331).rev().map(run).collect::<Vec<_>>())
        );
        let selected = diagnostics(&fixture.0, "run-0", "all").unwrap();
        assert_eq!(
            selected["runs"].as_array().unwrap().last().unwrap(),
            &run(0)
        );
        let summary = diagnostics(&fixture.0, "day:2026-12-09", "all").unwrap();
        let archived = 331 - RETAIN_RUNS;
        assert_eq!(summary["archivedRuns"].as_array().unwrap().len(), archived);
        assert!(diagnostics(&fixture.0, "", "all").unwrap()["archivedRuns"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(summary["daily"]["2026-12-09"]["runs"], archived);
        assert_eq!(
            summary["daily"]["2026-12-09"]["networks"]["net-a"]["routes"]["configured-group"]
                ["route-a"]["speedMbps"],
            json!([25.0 * archived as f64, archived])
        );
        assert!(
            since(&fixture.0, 1_798_000_000).unwrap()["runs"]
                .as_array()
                .unwrap()
                .len()
                <= MAX_RUNS
        );
        let bytes = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
        append(&fixture.0, run(0)).unwrap();
        assert_eq!(
            fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
            bytes
        );
        let mut changed = run(0);
        changed["error"] = json!("different result");
        assert!(append(&fixture.0, changed)
            .unwrap_err()
            .contains("different content"));
    }

    #[test]
    fn archived_latest_speed_keeps_selected_network_and_completion_filters() {
        let fixture = Fixture::new();
        let runs = (0..330)
            .rev()
            .map(|id| {
                let mut value = run(id);
                if id > 1 {
                    value["network"]["key"] = json!("net-b");
                }
                if id == 1 {
                    value["contextChanged"] = json!(true);
                }
                value
            })
            .collect::<Vec<_>>();
        fixture.json(&json!(runs));
        let mut next = run(330);
        next["network"]["key"] = json!("net-b");
        append(&fixture.0, next).unwrap();
        let selected = diagnostics(&fixture.0, "latest-speed", "net-a").unwrap();
        assert_eq!(
            selected["runs"].as_array().unwrap().last().unwrap(),
            &run(0)
        );
        assert_eq!(selected["runs"].as_array().unwrap().len(), RETAIN_RUNS + 1);
        let unknown = diagnostics(&fixture.0, "latest-speed", "unknown").unwrap();
        assert_eq!(unknown["runs"].as_array().unwrap().len(), RETAIN_RUNS);
    }

    #[test]
    fn byte_budget_rotates_before_count_limit_and_keeps_more_than_thirty_days() {
        let fixture = Fixture::new();
        let days = (1..=31)
            .map(|day_number| (format!("2026-10-{day_number:02}"), day()))
            .chain((1..=9).map(|day_number| (format!("2026-11-{day_number:02}"), day())))
            .collect::<Map<_, _>>();
        let mut previous = run(1);
        previous["opaque"] = json!("a".repeat(3 * 1024 * 1024));
        let mut next = run(2);
        next["opaque"] = json!("b".repeat(3 * 1024 * 1024));
        fixture.json(&json!({"runs":[previous],"daily":days}));
        append(&fixture.0, next.clone()).unwrap();
        assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([next]));
        assert!(fs::metadata(fixture.0.join(ACTIVE)).unwrap().len() <= ACTIVE_LIMIT as u64);
        let catalogue = diagnostics(&fixture.0, "", "all").unwrap();
        assert_eq!(catalogue["daily"].as_object().unwrap().len(), 41);
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-10-01", "all").unwrap()["daily"]["2026-10-01"],
            day()
        );
        assert_eq!(
            diagnostics(&fixture.0, "run-1", "all").unwrap()["runs"][1],
            previous
        );
    }

    #[test]
    fn interrupted_staging_is_idempotent_and_stale_cas_preserves_concurrent_data() {
        let fixture = Fixture::new();
        let data = json!({"runs":[run(1)],"daily":{"2026-11-30":day()}});
        let original = serde_json::to_vec(&data).unwrap();
        fixture.write(&original);
        let archive = fixture.dir().child(ARCHIVE, true).unwrap();
        let cold = json!({"runs":[],"daily":data["daily"]});
        let staged = archive_batch(&archive, None, &cold, Some(&original), None).unwrap();
        let (staged_manifest, _) = manifest(&archive, &staged).unwrap();
        fs::hard_link(
            archive.path.join(&staged),
            archive.path.join(".history-crash-manifest"),
        )
        .unwrap();
        fs::hard_link(
            archive.path.join(&staged_manifest.payload[0].sha256),
            archive.path.join(".history-crash-payload"),
        )
        .unwrap();
        let count = fixture.files();
        // Simulate process death here: the active file still references no stage.
        assert_eq!(
            fixture.dir().read(ACTIVE, LEGACY_LIMIT).unwrap().unwrap(),
            original
        );
        append(&fixture.0, run(2)).unwrap();
        assert_eq!(recent(&fixture.0).unwrap()["archiveHead"], staged);
        assert_eq!(fixture.files(), count);
        let committed = fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap();
        assert!(compare_and_swap(&fixture.dir(), Some(&original), b"{}")
            .unwrap_err()
            .contains("changed"));
        assert_eq!(
            fixture.dir().read(ACTIVE, ACTIVE_LIMIT).unwrap().unwrap(),
            committed
        );
    }

    #[test]
    fn new_appends_and_duplicate_lookup_do_not_scan_the_old_catalogue() {
        let fixture = Fixture::new();
        fixture.json(&json!((0..330).rev().map(run).collect::<Vec<_>>()));
        append(&fixture.0, run(330)).unwrap();
        let mut state = recent(&fixture.0).unwrap();
        let archive = fixture.archive();
        let (mut head, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
        // An older catalogue is deliberately unreadable. New writes and direct
        // duplicate lookup must not visit it (nor a valid catalogue over the
        // browse limit); browsing still reports the archive failure honestly.
        head.previous = Some("f".repeat(64));
        state["archiveHead"] = json!(
            archive
                .put(&serde_json::to_vec(&head).unwrap())
                .unwrap()
                .sha256
        );
        state["archiveCommitSet"] = json!([]);
        fixture.json(&state);
        assert!(diagnostics(&fixture.0, "", "all").is_err());
        append(&fixture.0, run(331)).unwrap();
        append(&fixture.0, run(0)).unwrap();
        let current = recent(&fixture.0).unwrap();
        assert_eq!(current["runs"][0], run(331));
        assert_eq!(current["runs"].as_array().unwrap().len(), RETAIN_RUNS + 1);
        assert_eq!(archived_run(&archive, "run-0").unwrap(), Some(run(0)));
    }

    #[test]
    fn restart_commits_every_batch_and_replaces_only_uncommitted_index_pointers() {
        let fixture = Fixture::new();
        let archive = fixture.dir().child(ARCHIVE, true).unwrap();
        let source = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1",
            "sourceSha256":"a".repeat(64),"days":{"2026-11-29":day()}}))
        .unwrap();
        let source_hash = hash_bytes(&source);
        let imported = archive_batch(
            &archive,
            None,
            &json!({"runs":[],"daily":{"2026-11-29":day()}}),
            Some(&source),
            Some(&source_hash),
        )
        .unwrap();
        let rotated = archive_batch(
            &archive,
            Some(&imported),
            &json!({"runs":[run(1)],"daily":{}}),
            None,
            None,
        )
        .unwrap();
        fixture.json(&json!({"runs":[run(2)],"daily":{},"archiveFormat":1,
            "archiveHead":rotated,"archiveCommitSet":[imported,rotated]}));
        assert!(!is_committed(&archive, &imported).unwrap());
        assert!(!is_committed(&archive, &rotated).unwrap());
        // The active CAS succeeded but the process died before either marker.
        append(&fixture.0, run(1)).unwrap();
        assert!(is_committed(&archive, &imported).unwrap());
        assert!(is_committed(&archive, &rotated).unwrap());
        assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([run(2)]));
        let imported_reference = reference(&archive, "import-index", &source_hash)
            .unwrap()
            .unwrap();
        assert_eq!(imported_reference.manifest, imported);
        assert!(is_committed(&archive, &imported_reference.manifest).unwrap());
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"],
            day()
        );

        let retry = Fixture::new();
        let archive = retry.dir().child(ARCHIVE, true).unwrap();
        let abandoned = archive_batch(
            &archive,
            None,
            &json!({"runs":[run(7)],"daily":{}}),
            None,
            None,
        )
        .unwrap();
        assert!(!is_committed(&archive, &abandoned).unwrap());
        let mut replacement = run(7);
        replacement["replacement"] = json!(true);
        append(&retry.0, replacement.clone()).unwrap();
        assert_eq!(recent(&retry.0).unwrap()["runs"], json!([replacement]));
        // A later rotation may replace the stale pointer from the failed CAS.
        let mut active = recent(&retry.0).unwrap();
        active["runs"] = json!((100..421)
            .rev()
            .map(run)
            .chain([replacement.clone()])
            .collect::<Vec<_>>());
        retry.json(&active);
        append(&retry.0, run(421)).unwrap();
        let committed = reference(&archive, "run-index", "run-7").unwrap().unwrap();
        assert_ne!(committed.manifest, abandoned);
        assert!(is_committed(&archive, &committed.manifest).unwrap());
        assert_eq!(archived_run(&archive, "run-7").unwrap(), Some(replacement));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_retry_preserves_the_timed_out_write_exactly_once() {
        let fixture = Fixture::new();
        let root = fixture.dir();
        let held = lock(&root).unwrap();
        let entry = run(99);
        assert_eq!(
            append(&fixture.0, entry.clone()),
            Err(failure("another writer owns the history lock")),
        );
        assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([]));
        drop(held);
        append(&fixture.0, entry.clone()).unwrap();
        assert_eq!(recent(&fixture.0).unwrap()["runs"], json!([entry]));
    }

    fn settle_concurrent_writes(
        completed: impl IntoIterator<Item = (Value, Result<()>)>,
        mut replay: impl FnMut(Value) -> Result<()>,
    ) -> Result<()> {
        // Only the exact lock conflict is known to have occurred before any
        // write. Record those inputs, but let any other error abort before
        // serial replay is allowed to change the fixture.
        let mut unwritten = Vec::new();
        for (entry, result) in completed {
            match result {
                Err(error) if error == failure("another writer owns the history lock") => {
                    unwritten.push(entry);
                }
                other => other?,
            }
        }
        unwritten.into_iter().try_for_each(&mut replay)
    }

    #[test]
    fn only_known_prewrite_conflicts_are_replayed_after_a_round() {
        let busy = || failure("another writer owns the history lock");
        let mut replayed = Vec::new();
        settle_concurrent_writes(
            [
                (run(1), Ok(())),
                (run(2), Err(busy())),
                (run(3), Err(busy())),
            ],
            |entry| {
                replayed.push(entry);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(replayed, [run(2), run(3)]);
        let unrelated = failure("history changed while preparing the transaction; retry");
        assert_eq!(
            settle_concurrent_writes(
                [(run(4), Err(busy())), (run(5), Err(unrelated.clone()))],
                |_| panic!("unexpected error is not contention and must abort the round"),
            ),
            Err(unrelated),
        );
    }

    #[test]
    fn independent_writers_do_not_overwrite_each_other() {
        use std::sync::{Arc, Barrier};
        let fixture = Fixture::new();
        let expected = (0..12).map(run).collect::<Vec<_>>();
        let gate = Arc::new(Barrier::new(expected.len()));
        let workers = expected
            .iter()
            .cloned()
            .map(|entry| {
                let path = fixture.0.clone();
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || {
                    gate.wait();
                    let outcome = append(&path, entry.clone());
                    (entry, outcome)
                })
            })
            .collect::<Vec<_>>();
        let completed = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        let successes = completed
            .iter()
            .filter(|(_, result)| result.is_ok())
            .map(|(entry, _)| entry.clone())
            .collect::<Vec<_>>();
        assert!(!successes.is_empty());

        let assert_entries = |mut expected: Vec<Value>| {
            let state = recent(&fixture.0).unwrap();
            let mut observed = state["runs"].as_array().unwrap().clone();
            let compare = |a: &Value, b: &Value| a["id"].as_str().cmp(&b["id"].as_str());
            observed.sort_by(compare);
            expected.sort_by(compare);
            assert_eq!(observed, expected);
        };
        // Prove pre-write conflicts did not partially commit, and finish them
        // once, only after all contenders have released their OS locks.
        assert_entries(successes);
        settle_concurrent_writes(completed, |entry| append(&fixture.0, entry)).unwrap();
        assert_entries(expected);
    }

    #[test]
    fn explicit_daily_import_checks_hash_and_is_lossless_idempotent_and_opt_in() {
        let fixture = Fixture::new();
        let backup = fixture
            .dir()
            .child("backups", true)
            .unwrap()
            .child("known-recovery", true)
            .unwrap();
        let source = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1","sourceSha256":"a".repeat(64),"days":{"2026-11-29":day()}})).unwrap();
        backup.install("daily.json", &source, true).unwrap();
        append(&fixture.0, run(1)).unwrap();
        assert!(diagnostics(&fixture.0, "", "all").unwrap()["daily"]
            .as_object()
            .unwrap()
            .is_empty());
        let mut request = json!({"schema":"bez.history.import.v1","path":"backups/known-recovery/daily.json","sha256":"b".repeat(64)});
        fixture
            .dir()
            .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
            .unwrap();
        append(&fixture.0, run(2)).unwrap();
        let failed = recent(&fixture.0).unwrap();
        assert_eq!(failed["runs"][0], run(2));
        assert_eq!(failed["historyImport"]["status"], "error");
        assert!(failed["historyImport"]["error"]
            .as_str()
            .unwrap()
            .contains("checksum"));
        request["sha256"] = json!(hash_bytes(&source));
        fixture
            .dir()
            .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
            .unwrap();
        append(&fixture.0, run(2)).unwrap();
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"],
            day()
        );
        let current = recent(&fixture.0).unwrap();
        assert_eq!(current["historyImport"]["status"], "imported");
        assert_eq!(current["historyImport"]["sha256"], request["sha256"]);
        assert_eq!(current["historyImport"]["days"], json!(["2026-11-29"]));
        let (entry, _) =
            manifest(&fixture.archive(), current["archiveHead"].as_str().unwrap()).unwrap();
        assert_eq!(entry.import_sha256, Some(hash_bytes(&source)));
        assert_eq!(
            fixture.archive().load_chunks(&entry.original).unwrap(),
            source
        );
        let count = fixture.files();
        append(&fixture.0, run(3)).unwrap();
        assert_eq!(fixture.files(), count);
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"]
                ["runs"],
            42
        );
        request["path"] = json!("backups/../endpoint-diagnostics-history.json");
        fixture
            .dir()
            .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
            .unwrap();
        append(&fixture.0, run(4)).unwrap();
        assert!(recent(&fixture.0).unwrap()["historyImport"]["error"]
            .as_str()
            .unwrap()
            .contains("unsafe import path"));
        fixture
            .dir()
            .install(IMPORT, b"{bad request", false)
            .unwrap();
        append(&fixture.0, run(5)).unwrap();
        let malformed = recent(&fixture.0).unwrap();
        assert_eq!(malformed["runs"][0], run(5));
        assert_eq!(malformed["historyImport"]["status"], "error");
        let conflict = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1","sourceSha256":"c".repeat(64),"days":{"2026-11-29":day()}})).unwrap();
        backup.install("conflict.json", &conflict, true).unwrap();
        request["path"] = json!("backups/known-recovery/conflict.json");
        request["sha256"] = json!(hash_bytes(&conflict));
        fixture
            .dir()
            .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
            .unwrap();
        for id in [6, 7] {
            append(&fixture.0, run(id)).unwrap();
        }
        let overlap = recent(&fixture.0).unwrap();
        assert_eq!(overlap["runs"][0], run(7));
        assert_eq!(overlap["runs"].as_array().unwrap().len(), 7);
        assert!(overlap["historyImport"]["error"]
            .as_str()
            .unwrap()
            .contains("overlaps"));
        assert_eq!(
            diagnostics(&fixture.0, "day:2026-11-29", "all").unwrap()["daily"]["2026-11-29"]
                ["runs"],
            42
        );

        let active_day = serde_json::to_vec(&json!({"schema":"bez.history.daily.v1",
            "sourceSha256":"d".repeat(64),"days":{"2026-12-09":day()}}))
        .unwrap();
        backup
            .install("active-day.json", &active_day, true)
            .unwrap();
        request["path"] = json!("backups/known-recovery/active-day.json");
        request["sha256"] = json!(hash_bytes(&active_day));
        fixture
            .dir()
            .install(IMPORT, &serde_json::to_vec(&request).unwrap(), false)
            .unwrap();
        append(&fixture.0, run(8)).unwrap();
        let rejected = recent(&fixture.0).unwrap();
        assert_eq!(rejected["runs"][0], run(8));
        assert_eq!(rejected["historyImport"]["status"], "error");
        assert!(rejected["historyImport"]["error"]
            .as_str()
            .unwrap()
            .contains("represented by active runs"));
    }

    #[test]
    fn corrupt_archive_and_invalid_or_too_large_legacy_are_explicit_errors() {
        let fixture = Fixture::new();
        for bytes in [
            b"null".as_slice(),
            b"{bad",
            b"{\"runs\":false}",
            b"{\"runs\":[],\"archiveFormat\":2}",
        ] {
            fixture.write(bytes);
            assert!(recent(&fixture.0).is_err());
            assert!(append(&fixture.0, run(1)).is_err());
            assert_eq!(fs::read(fixture.0.join(ACTIVE)).unwrap(), bytes);
        }
        fixture.json(&json!({"runs":[run(1)],"daily":{"2026-11-30":day()}}));
        append(&fixture.0, run(2)).unwrap();
        let state = recent(&fixture.0).unwrap();
        let archive = fixture.archive();
        let (entry, _) = manifest(&archive, state["archiveHead"].as_str().unwrap()).unwrap();
        let mut malformed = entry.clone();
        malformed.payload[0].bytes = usize::MAX;
        let bad_hash = archive
            .put(&serde_json::to_vec(&malformed).unwrap())
            .unwrap()
            .sha256;
        let mut bad_state = state.clone();
        bad_state["archiveHead"] = json!(bad_hash);
        fixture.json(&bad_state);
        assert!(diagnostics(&fixture.0, "", "all")
            .unwrap_err()
            .contains("chunk bounds"));
        fixture.json(&state);
        archive
            .install(&entry.payload[0].sha256, b"corrupt", false)
            .unwrap();
        assert!(diagnostics(&fixture.0, "day:2026-11-30", "all")
            .unwrap_err()
            .contains("integrity"));
        assert_eq!(recent(&fixture.0).unwrap()["runs"][0], run(2));
        let mut large = File::create(fixture.0.join(ACTIVE)).unwrap();
        large.write_all(b"[").unwrap();
        large.set_len(LEGACY_LIMIT as u64 + 1).unwrap();
        assert!(recent(&fixture.0)
            .unwrap_err()
            .contains("bounded read limit"));
        assert_eq!(
            fs::metadata(fixture.0.join(ACTIVE)).unwrap().len(),
            LEGACY_LIMIT as u64 + 1
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_hardlinks_fifos_and_writable_files_cannot_redirect_history() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let fixture = Fixture::new();
        let outside = Fixture::new();
        outside.json(&json!({"runs":[],"daily":{}}));
        let expected = fs::read(outside.0.join(ACTIVE)).unwrap();
        for name in [ACTIVE, "endpoint-diagnostics-history.lock"] {
            let _ = fs::remove_file(fixture.0.join(name));
            symlink(outside.0.join(ACTIVE), fixture.0.join(name)).unwrap();
            assert!(append(&fixture.0, run(1)).is_err());
            assert_eq!(fs::read(outside.0.join(ACTIVE)).unwrap(), expected);
            fs::remove_file(fixture.0.join(name)).unwrap();
        }
        symlink(&outside.0, fixture.0.join(ARCHIVE)).unwrap();
        assert!(append(&fixture.0, run(1)).is_err());
        fs::remove_file(fixture.0.join(ARCHIVE)).unwrap();
        let alias = fixture.0.join("alias");
        symlink(&outside.0, &alias).unwrap();
        assert!(append(&alias, run(1)).is_err());
        fs::hard_link(outside.0.join(ACTIVE), fixture.0.join(ACTIVE)).unwrap();
        assert!(append(&fixture.0, run(1)).is_err());
        fs::remove_file(fixture.0.join(ACTIVE)).unwrap();
        let fifo =
            std::ffi::CString::new(fixture.0.join(ACTIVE).as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(append(&fixture.0, run(1)).is_err());
        fs::remove_file(fixture.0.join(ACTIVE)).unwrap();
        fixture.json(&json!({"runs":[],"daily":{}}));
        fs::set_permissions(fixture.0.join(ACTIVE), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(append(&fixture.0, run(1)).is_err());
        assert_eq!(fs::read(outside.0.join(ACTIVE)).unwrap(), expected);
    }
}

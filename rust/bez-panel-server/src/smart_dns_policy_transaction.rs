//! Linux scratch acceptance only. No live policy, authorization, route, or sync.
use crate::{
    smart_dns_policy_reader::{canonical_rules_revision, parse_policy_bytes, TrustedPolicyInputs},
    smart_dns_saved_rules_admission::SavedRulesAdmission,
};
use bez_domain::{
    routing_policy::RoutingRule,
    smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs},
};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const POLICY: &str = "smart-dns-policy.json";
const LOCK: &str = "smart-dns-policy.json.lock";
const PREFIX: &str = "bezvpn-policy-transaction-";
const RETRY: Duration = Duration::from_millis(20);
static NONCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScratchPolicyError {
    UnsafeFixture,
    InvalidTimestamp,
    LockUnavailable,
    ObservationFailed,
    RevisionConflict,
    InvalidRules,
    WriteFailed,
    DurabilityUnknown,
}

use ScratchPolicyError::*;

fn fixture_directory(root: &Path) -> Result<File, ScratchPolicyError> {
    if root.parent() != Some(Path::new("/tmp"))
        || !root
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.strip_prefix(PREFIX).is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            })
        || root.canonicalize().ok().as_deref() != Some(root)
    {
        return Err(UnsafeFixture);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(|_| UnsafeFixture)?;
    let meta = dir.metadata().map_err(|_| UnsafeFixture)?;
    // SAFETY: geteuid has no arguments and returns a value.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
        return Err(UnsafeFixture);
    }
    Ok(dir)
}

fn open_owned(
    path: &Path,
    uid: u32,
    create_lock: bool,
) -> Result<Option<File>, ScratchPolicyError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if create_lock {
        options.write(true).create(true).mode(0o600);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if !create_lock && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Err(UnsafeFixture),
        Err(_) => {
            return Err(if create_lock {
                LockUnavailable
            } else {
                ObservationFailed
            })
        }
    };
    let meta = file.metadata().map_err(|_| UnsafeFixture)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(UnsafeFixture);
    }
    Ok(Some(file))
}

fn take_existing_lock(file: File) -> Result<File, ScratchPolicyError> {
    let start = Instant::now();
    loop {
        // SAFETY: the File owns this live descriptor. The kernel releases this
        // advisory lock when the descriptor closes; no unlink is performed.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error().kind();
        if !matches!(
            error,
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) || start.elapsed() >= Duration::from_secs(10)
        {
            return Err(LockUnavailable);
        }
        thread::sleep(RETRY);
    }
}

fn current_rules(
    policy: &Path,
    uid: u32,
    inputs: TrustedPolicyInputs<'_>,
    norms: PolicyNormalizationInputs<'_>,
) -> Result<(Vec<RoutingRule>, u32), ScratchPolicyError> {
    for attempt in 1..=3 {
        let Some(mut file) = open_owned(policy, uid, false)? else {
            return Ok((inputs.default_rules.to_vec(), 0o600));
        };
        let mode = file.metadata().map_err(|_| ObservationFailed)?.mode() & 0o777;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| ObservationFailed)?;
        match parse_policy_bytes(&bytes) {
            Ok(raw) => {
                return normalize_saved(raw, norms)
                    .map(|(rules, _)| (rules, mode))
                    .map_err(|_| ObservationFailed)
            }
            Err(_) if attempt < 3 => thread::sleep(RETRY),
            Err(_) => return Err(ObservationFailed),
        }
    }
    unreachable!("all attempts return or retry")
}

fn observe_current_revision(
    rules: Vec<RoutingRule>,
    input: PolicyNormalizationInputs<'_>,
) -> Result<String, ScratchPolicyError> {
    // Match smartDnsPolicyRevision(loadSmartDnsPolicy(file)): normalize the
    // observed or default rules again before computing the existing fingerprint.
    let rules = serde_json::to_value(rules).map_err(|_| ObservationFailed)?;
    let (normalized, _) =
        normalize_saved(json!({"rules":rules}), input).map_err(|_| ObservationFailed)?;
    canonical_rules_revision(&normalized).map_err(|_| ObservationFailed)
}

fn canonical_stamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 24
        || [4, 7, 10, 13, 16, 19, 23]
            .into_iter()
            .zip(*b"--T::.Z")
            .any(|(i, expected)| b[i] != expected)
    {
        return false;
    }
    let ranges = [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23];
    if ranges
        .iter()
        .any(|range| !b[range.clone()].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let number = |a, z| {
        b[a..z]
            .iter()
            .fold(0_u32, |v, c| v * 10 + u32::from(c - b'0'))
    };
    let year = number(0, 4);
    let days = match number(5, 7) {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&number(8, 10))
        && number(11, 13) <= 23
        && number(14, 16) <= 59
        && number(17, 19) <= 59
}

fn next_document(
    rules: &[RoutingRule],
    stamp: &str,
) -> Result<(String, String), ScratchPolicyError> {
    let revision = canonical_rules_revision(rules).map_err(|_| WriteFailed)?;
    let pretty = serde_json::to_string_pretty(rules)
        .map_err(|_| WriteFailed)?
        .replace('\n', "\n  ");
    // Fixed property order and indentation match the existing JSON.stringify
    // document. The string fields here are fixed syntax and validated ASCII.
    let body = format!("{{\n  \"rules\": {pretty},\n  \"revision\": \"{revision}\",\n  \"updatedAt\": \"{stamp}\"\n}}\n");
    Ok((revision, body))
}

struct Temp(Option<PathBuf>);
impl Drop for Temp {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_and_sync(
    root: &Path,
    dir: &File,
    policy: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ScratchPolicyError> {
    let (file, path) = (0..32)
        .find_map(|_| {
            let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(".{POLICY}.{}-{nonce}.tmp", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
            {
                Ok(file) => Some(Ok((file, path))),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                Err(_) => Some(Err(WriteFailed)),
            }
        })
        .ok_or(WriteFailed)??;
    let mut temp = Temp(Some(path));
    let mut file = file;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| WriteFailed)?;
    let fd = file.into_raw_fd();
    // SAFETY: ownership of this descriptor was transferred once above; no
    // retry after close as Linux may already have released it on error.
    if unsafe { libc::close(fd) } != 0 {
        return Err(WriteFailed);
    }
    fs::rename(temp.0.as_ref().expect("owned temp"), policy).map_err(|_| WriteFailed)?;
    temp.0 = None;
    dir.sync_all().map_err(|_| DurabilityUnknown)
}

/// Run only on an explicit owned mode-0700 /tmp/bezvpn-policy-transaction-*
/// fixture. Blocking I/O; no production integration or host policy path.
pub fn scratch_commit_policy(
    root: &Path,
    admitted: &SavedRulesAdmission,
    inputs: TrustedPolicyInputs<'_>,
    timestamp: &str,
) -> Result<String, ScratchPolicyError> {
    if !canonical_stamp(timestamp) {
        return Err(InvalidTimestamp);
    }
    let dir = fixture_directory(root)?;
    let uid = dir.metadata().map_err(|_| UnsafeFixture)?.uid();
    let lock = open_owned(&root.join(LOCK), uid, true)?.ok_or(LockUnavailable)?;
    let _locked = take_existing_lock(lock)?;
    let policy = root.join(POLICY);
    let norms = PolicyNormalizationInputs {
        protected_proxy_suffixes: inputs.protected_proxy_suffixes,
        openai_lan_suffixes: inputs.openai_lan_suffixes,
        openai_lan_domains: inputs.openai_lan_domains,
    };
    let (current, mode) = current_rules(&policy, uid, inputs, norms)?;
    let latest = observe_current_revision(current, norms)?;
    let compared = admitted
        .check_observed_revision(&latest)
        .map_err(|_| RevisionConflict)?;
    let rules = compared
        .normalize_for_commit(norms)
        .map_err(|_| InvalidRules)?;
    let (revision, bytes) = next_document(&rules, timestamp)?;
    write_and_sync(root, &dir, &policy, bytes.as_bytes(), mode)?;
    Ok(revision)
}

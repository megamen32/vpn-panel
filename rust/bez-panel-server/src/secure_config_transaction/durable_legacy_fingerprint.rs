//! Fixture-only native narrow operator, using the existing cross-language
//! compatibility lease and protected-file CAS. No runtime or production path.
use super::{
    digest, lease, legacy_admission, owner_dir, raw_json, Error, Result, Revision, StateFile, STATE,
};
use crate::pinned_small_state::{ensure_digest_backup, lock, read_digest_backup};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
const LEGACY_STATE: StateFile = StateFile {
    name: c"secure.json",
    pending: c".secure.legacy-candidate",
    limit: 1024 * 1024,
};
pub enum FingerprintFixtureMode {
    Inspect,
    Apply(Revision),
    Rollback {
        backup: Revision,
        expected: Revision,
    },
}
pub(super) fn open_fixture(root: &Path) -> Result<File> {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("bezvpn-legacy-fence-"))
        .ok_or(Error::Unsafe)?;
    if root.parent() != Some(Path::new("/tmp"))
        || name.len() != 6
        || !name.bytes().all(|b| b.is_ascii_alphanumeric())
        || fs::canonicalize(root).map_err(|_| Error::Unsafe)? != root
    {
        return Err(Error::Unsafe);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root)
        .map_err(|_| Error::Unsafe)?;
    verify(root, &dir)?;
    Ok(dir)
}
fn verify(root: &Path, dir: &File) -> Result<()> {
    let actual = owner_dir(dir)?;
    let named = fs::symlink_metadata(root).map_err(|_| Error::Unsafe)?;
    if !named.is_dir() || (named.dev(), named.ino()) != actual {
        return Err(Error::Unsafe);
    }
    Ok(())
}
pub(super) fn observed(root: &Path, dir: &File) -> Result<Vec<u8>> {
    verify(root, dir)?;
    legacy_admission(dir)?;
    if !lease::absent(dir, lease::LEASE)? {
        return Err(Error::Busy);
    }
    LEGACY_STATE.require_no_pending(dir)?;
    Ok(STATE.read(dir)?)
}
fn plan(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    raw_json::fingerprint_patch(raw).map_err(|_| Error::DecisionRejected)
}
pub(super) fn receipt(status: &str, revision: Revision, changed: bool) -> Value {
    json!({"status":status,"revision":lease::hex(&revision),"changed":changed,"fixtureOnly":true})
}
pub(super) fn transition(root: &Path, dir: &File, before: &[u8], next: &[u8]) -> Result<Revision> {
    let expected = digest(before);
    let after = digest(next);
    let held = lease::Lease::acquire_legacy(dir, expected, after)?;
    let admitted = (|| {
        let locked = lock(dir)?;
        verify(root, &locked)?;
        legacy_admission(&locked)?;
        LEGACY_STATE.require_no_pending(&locked)?;
        if STATE.read(&locked)? != before {
            return Err(Error::Stale);
        }
        Ok(locked)
    })();
    let locked = match admitted {
        Ok(v) => v,
        Err(e) => {
            held.release(dir)?;
            return Err(e);
        }
    };
    if before != next {
        ensure_digest_backup(&locked, expected, before)?;
        LEGACY_STATE.replace(&locked, expected, next)?;
        if STATE.read(&locked)? != next {
            return Err(Error::DurabilityUnknown);
        }
    }
    held.release(dir)?;
    Ok(after)
}
/// Only a freshly named caller-owned private /tmp fixture. No production path,
/// environment-derived owner authority, raw output, or arbitrary write request.
pub fn run_fingerprint_fixture_operator(
    root: &Path,
    mode: FingerprintFixtureMode,
) -> Result<Value> {
    let dir = open_fixture(root)?;
    let raw = observed(root, &dir)?;
    let revision = digest(&raw);
    match mode {
        FingerprintFixtureMode::Inspect => Ok(receipt(
            if plan(&raw)?.is_some() {
                "reviewed"
            } else {
                "unchanged"
            },
            revision,
            false,
        )),
        FingerprintFixtureMode::Apply(expected) => {
            if revision != expected {
                return Err(Error::Stale);
            }
            let candidate = plan(&raw)?;
            let changed = candidate.is_some();
            let next = candidate.as_deref().unwrap_or(&raw);
            let actual = transition(root, &dir, &raw, next)?;
            Ok(receipt(
                if changed { "applied" } else { "unchanged" },
                actual,
                changed,
            ))
        }
        FingerprintFixtureMode::Rollback { backup, expected } => {
            if revision != expected {
                return Err(Error::Stale);
            }
            let before = read_digest_backup(&dir, backup)?;
            let proposed = plan(&before)?.ok_or(Error::Invalid)?;
            if proposed != raw {
                return Err(Error::Stale);
            }
            let actual = transition(root, &dir, &raw, &before)?;
            Ok(receipt("rolled-back", actual, true))
        }
    }
}

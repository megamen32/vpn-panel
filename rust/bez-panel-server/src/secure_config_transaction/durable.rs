//! Fixture-only crash-recoverable protected-file receipt. Possession of this
//! internally created private directory is NOT production owner admission.
//! Durable success here confirms secure bytes, not a catalog generation.
#[path = "durable_catalog.rs"]
mod catalog;
pub use catalog::LinkedFixture;
#[path = "durable_legacy_bridge.rs"]
mod legacy_bridge;
pub use legacy_bridge::{LegacyFenceFixture,StaleLegacyProof,run_fingerprint_fixture_operator,FingerprintFixtureMode, run_fleet_fixture_operator, FleetFixtureMode};
#[path = "durable_record.rs"]
mod record;
use super::{
    digest, owner_dir, raw_json, Error, FixtureDirectory, Result, Revision, StateFile, STATE,
};
use crate::{
    pinned_small_state::ReplaceBoundary,
    vps_config_owner_decision::{plan_vps_change, Change, OwnerEvidence},
};
pub use record::DurableVersion;
use record::{Identity, Phase, Record};
use serde_json::Value;
use std::{fs, fs::File, os::unix::fs::MetadataExt, path::Path};
const JOURNAL: StateFile = StateFile {
    name: c".secure.transaction",
    pending: c".secure.transaction.pending",
    limit: 2 * 1024 * 1024 + 256,
};

/// Fresh fixture only: no constructor takes a caller-selected path or owner
/// marker. The random epoch and pinned directory identity are private.
pub struct DurableFixture {
    directory: FixtureDirectory,
    identity: Identity,
}
impl DurableFixture {
    pub fn new(raw: &[u8]) -> Result<Self> {
        raw_json::validated(raw).map_err(|_| Error::Invalid)?;
        let directory = FixtureDirectory::new(b"/tmp/bezvpn-durable-secure-XXXXXX\0", &STATE, raw)?;
        let dir = directory.lock()?;
        let mut epoch = [0u8; 16];
        // SAFETY: epoch is writable for exactly its length. Fail closed on partial
        // system entropy; a fixture never borrows a production owner identity.
        if unsafe { libc::getrandom(epoch.as_mut_ptr().cast(), epoch.len(), 0) }
            != epoch.len() as isize
        {
            return Err(Error::Unsafe);
        }
        let identity = Identity {
            directory: owner_dir(&dir)?,
            epoch,
        };
        let journal = Record::ready(identity, raw.to_vec())?.encode()?;
        JOURNAL.create(&dir, &journal)?;
        Ok(Self {
            directory,
            identity,
        })
    }
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
    fn lock(&self) -> Result<File> {
        let dir = self.directory.lock()?;
        verify_dir(&dir, self.path(), self.identity)?;
        Ok(dir)
    }
    pub fn version(&self) -> Result<DurableVersion> {
        let dir = self.lock()?;
        let (current, _, _) = read_clean(&dir, self.identity)?;
        current.version().ok_or(Error::DurabilityUnknown)
    }
    pub fn apply(
        &self,
        expected: DurableVersion,
        change: Change,
        request: &Value,
    ) -> Result<DurableVersion> {
        let dir = self.lock()?;
        apply_locked(&dir, self.identity, expected, change, request, &mut |_| {})
    }
    pub fn rollback(&self, expected: DurableVersion) -> Result<DurableVersion> {
        let dir = self.lock()?;
        let (current, bytes, _) = read_clean(&dir, self.identity)?;
        if current.version() != Some(expected) {
            return Err(Error::Stale);
        }
        if current.phase != Phase::Committed {
            return Err(Error::Invalid);
        }
        let prepared = current.prepare(current.before.clone())?;
        commit(&dir, &bytes, prepared, &mut |_| {})
    }
    /// Explicit restart reconciliation. Unknown pending/foreign bytes remain
    /// untouched; no new operation may begin before this succeeds.
    pub fn reconcile(&self) -> Result<DurableVersion> {
        let dir = self.lock()?;
        reconcile_locked(&dir, self.identity)
    }
}
fn verify_dir(dir: &File, path: &Path, identity: Identity) -> Result<()> {
    if owner_dir(dir)? != identity.directory {
        return Err(Error::Unsafe);
    }
    let named = fs::symlink_metadata(path).map_err(|_| Error::Unsafe)?;
    if !named.is_dir() || (named.dev(), named.ino()) != identity.directory {
        return Err(Error::Unsafe);
    }
    Ok(())
}
fn decode_for(bytes: &[u8], identity: Identity) -> Result<Record> {
    let record = Record::decode(bytes)?;
    if record.identity != identity {
        return Err(Error::Unsafe);
    }
    Ok(record)
}
fn read_clean(dir: &File, identity: Identity) -> Result<(Record, Vec<u8>, Vec<u8>)> {
    JOURNAL.require_no_pending(dir)?;
    STATE.require_no_pending(dir)?;
    let bytes = JOURNAL.read(dir)?;
    let current = decode_for(&bytes, identity)?;
    let observed = STATE.read(dir)?;
    if current.authoritative() != Some(observed.as_slice()) {
        return Err(Error::DurabilityUnknown);
    }
    // Even after a process died immediately after a journal rename, do not
    // report an observed complete record before the directory is durable.
    dir.sync_all().map_err(|_| Error::DurabilityUnknown)?;
    if JOURNAL.read(dir)? != bytes || STATE.read(dir)? != observed {
        return Err(Error::DurabilityUnknown);
    }
    Ok((current, bytes, observed))
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Boundary {
    JournalPrepared(ReplaceBoundary),
    Secure(ReplaceBoundary),
    JournalCommitted(ReplaceBoundary),
}
fn apply_locked(
    dir: &File,
    identity: Identity,
    expected: DurableVersion,
    change: Change,
    request: &Value,
    hook: &mut impl FnMut(Boundary),
) -> Result<DurableVersion> {
    let (current, bytes, observed) = read_clean(dir, identity)?;
    if current.version() != Some(expected) {
        return Err(Error::Stale);
    }
    let raw = raw_json::validated(&observed).map_err(|_| Error::Invalid)?;
    let evidence = OwnerEvidence::VerifiedNativeExclusive {
        expected: expected.revision,
        observed: digest(&observed),
    };
    let plan =
        plan_vps_change(&raw, change, request, evidence).map_err(|_| Error::DecisionRejected)?;
    let candidate = plan
        .candidate_for_commit(evidence)
        .map_err(|_| Error::DecisionRejected)?;
    let Some(candidate) = candidate else {
        return Ok(expected);
    };
    let next = raw_json::replace_vps_list(&observed, &candidate).map_err(|_| Error::Invalid)?;
    let prepared = current.prepare(next)?;
    commit(dir, &bytes, prepared, hook)
}
fn commit(
    dir: &File,
    old_journal: &[u8],
    prepared: Record,
    hook: &mut impl FnMut(Boundary),
) -> Result<DurableVersion> {
    let encoded = prepared.encode()?;
    JOURNAL.replace_observed(dir, digest(old_journal), &encoded, &mut |point| {
        hook(Boundary::JournalPrepared(point))
    })?;
    STATE.replace_observed(
        dir,
        digest(&prepared.before),
        &prepared.after,
        &mut |point| hook(Boundary::Secure(point)),
    )?;
    let committed = prepared.committed()?;
    let receipt = committed.encode()?;
    JOURNAL.replace_observed(dir, digest(&encoded), &receipt, &mut |point| {
        hook(Boundary::JournalCommitted(point))
    })?;
    committed.version().ok_or(Error::DurabilityUnknown)
}
fn reconcile_locked(dir: &File, identity: Identity) -> Result<DurableVersion> {
    if owner_dir(dir)? != identity.directory {
        return Err(Error::Unsafe);
    }
    let mut bytes = JOURNAL.read(dir)?;
    let mut current = decode_for(&bytes, identity)?;
    let observed = STATE.read(dir)?;
    if let Some(pending) = JOURNAL.read_pending(dir)? {
        let next = decode_for(&pending, identity)?;
        if !current.legal_next(&next, &observed) {
            return Err(Error::Unsafe);
        }
        JOURNAL.recover_known(dir, digest(&bytes), &pending)?;
        bytes = pending;
        current = next;
    }
    match current.phase {
        Phase::Prepared => {
            if observed != current.before && observed != current.after {
                return Err(Error::Stale);
            }
            STATE.recover_known(dir, digest(&current.before), &current.after)?;
            let committed = current.committed()?;
            let receipt = committed.encode()?;
            JOURNAL.replace(dir, digest(&bytes), &receipt)?;
            committed.version().ok_or(Error::DurabilityUnknown)
        }
        _ => {
            let (current, _, _) = read_clean(dir, identity)?;
            current.version().ok_or(Error::DurabilityUnknown)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::PathBuf, process::Command};
    const RAW:&[u8]=br#"{ "foreign":{"decimal":1.2300e+4},"vps_list":[{"id":"a","host":"a.invalid","label":"A","password":"fixture-secret"}] }"#;
    fn point(name: &str) -> Boundary {
        match name {
            "prepare-file" => Boundary::JournalPrepared(ReplaceBoundary::StagedSynced),
            "prepare-dir" => Boundary::JournalPrepared(ReplaceBoundary::DirectorySynced),
            "secure-file" => Boundary::Secure(ReplaceBoundary::StagedSynced),
            "secure-rename" => Boundary::Secure(ReplaceBoundary::Renamed),
            "secure-dir" => Boundary::Secure(ReplaceBoundary::DirectorySynced),
            "receipt-file" => Boundary::JournalCommitted(ReplaceBoundary::StagedSynced),
            "receipt-rename" => Boundary::JournalCommitted(ReplaceBoundary::Renamed),
            _ => panic!("invalid synthetic test point"),
        }
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(s: &str) -> [u8; 16] {
        assert_eq!(s.len(), 32);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }
    #[test]
    #[ignore = "child worker launched only by private fixture crash test"]
    fn crash_child() {
        // No library/CLI API opens an arbitrary path. This unit-test-only worker
        // receives the identity of its parent's private disposable fixture.
        let path = PathBuf::from(std::env::var_os("BEZ_DURABLE_PATH").unwrap());
        assert_eq!(path.parent(), Some(Path::new("/tmp")));
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("bezvpn-durable-secure-"));
        assert_eq!(path.canonicalize().unwrap(), path);
        let identity = Identity {
            directory: (
                std::env::var("BEZ_DURABLE_DEV").unwrap().parse().unwrap(),
                std::env::var("BEZ_DURABLE_INO").unwrap().parse().unwrap(),
            ),
            epoch: unhex(&std::env::var("BEZ_DURABLE_EPOCH").unwrap()),
        };
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .unwrap();
        verify_dir(&dir, &path, identity).unwrap();
        let dir = crate::pinned_small_state::lock(&dir).unwrap();
        let (record, _, _) = read_clean(&dir, identity).unwrap();
        let expected = record.version().unwrap();
        let crash = point(&std::env::var("BEZ_DURABLE_POINT").unwrap());
        let _ = apply_locked(
            &dir,
            identity,
            expected,
            Change::Update,
            &json!({"id":"a","label":"B"}),
            &mut |at| {
                if at == crash {
                    // Abrupt process exit, bypassing Rust destructors and pending cleanup;
                    // this is not a claim of power-loss/storage-controller testing.
                    unsafe { libc::_exit(91) }
                }
            },
        );
        panic!("child did not reach requested durable boundary");
    }
    fn spawn_crash(f: &DurableFixture, name: &str) {
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .env_clear()
            .env("BEZ_DURABLE_PATH", f.path())
            .env("BEZ_DURABLE_DEV", f.identity.directory.0.to_string())
            .env("BEZ_DURABLE_INO", f.identity.directory.1.to_string())
            .env("BEZ_DURABLE_EPOCH", hex(&f.identity.epoch))
            .env("BEZ_DURABLE_POINT", name)
            .args([
                "--exact",
                "secure_config_transaction::durable::tests::crash_child",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(91),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    fn real_process_crash_reconciles_every_known_boundary() {
        for name in [
            "prepare-file",
            "prepare-dir",
            "secure-file",
            "secure-rename",
            "secure-dir",
            "receipt-file",
            "receipt-rename",
        ] {
            let f = DurableFixture::new(RAW).unwrap();
            let initial = f.version().unwrap();
            spawn_crash(&f, name);
            let settled = f.reconcile().unwrap();
            assert_eq!(settled.operation(), 1, "{name}");
            let after = fs::read(f.path().join("secure.json")).unwrap();
            let v: Value = serde_json::from_slice(&after).unwrap();
            assert_eq!(v["vps_list"][0]["label"], "B");
            assert!(std::str::from_utf8(&after)
                .unwrap()
                .contains(r#""foreign":{"decimal":1.2300e+4}"#));
            assert_eq!(f.reconcile().unwrap(), settled);
            assert!(!f.path().join(".secure.json.pending").exists());
            assert!(!f.path().join(".secure.transaction.pending").exists());
            assert_eq!(
                f.apply(initial, Change::Update, &json!({"id":"a","label":"late"}))
                    .err(),
                Some(Error::Stale)
            );
            let rollback = f.rollback(settled).unwrap();
            assert_eq!(rollback.operation(), 2);
            assert_eq!(rollback.revision(), initial.revision());
            assert_eq!(fs::read(f.path().join("secure.json")).unwrap(), RAW);
        }
    }
    #[test]
    fn journal_pending_transition_and_corruption_fail_closed() {
        let f = DurableFixture::new(RAW).unwrap();
        let dir = f.lock().unwrap();
        let (before, _, _) = read_clean(&dir, f.identity).unwrap();
        let next = br#"{"vps_list":[{"id":"a","host":"a.invalid","label":"B"}]}"#.to_vec();
        let prepared = before.prepare(next).unwrap();
        assert!(before.legal_next(&prepared, RAW));
        assert!(!before.legal_next(&prepared, b"foreign"));
        let committed = prepared.committed().unwrap();
        assert!(prepared.legal_next(&committed, &prepared.after));
        assert!(!prepared.legal_next(&committed, RAW));
        let mut encoded = prepared.encode().unwrap();
        let n = encoded.len();
        encoded[n - 1] ^= 1;
        assert!(Record::decode(&encoded).is_err());
        assert!(Record::decode(&encoded[..40]).is_err());
    }
    #[test]
    fn mismatched_real_pending_after_crash_is_not_consumed() {
        let f = DurableFixture::new(RAW).unwrap();
        spawn_crash(&f, "secure-file");
        let pending = f.path().join(".secure.json.pending");
        fs::write(&pending, b"foreign pending bytes").unwrap();
        assert!(f.reconcile().is_err());
        assert_eq!(fs::read(&pending).unwrap(), b"foreign pending bytes");
        assert_eq!(fs::read(f.path().join("secure.json")).unwrap(), RAW);
    }
}

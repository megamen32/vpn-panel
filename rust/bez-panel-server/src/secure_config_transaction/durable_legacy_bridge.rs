//! Synthetic secure owner transition using the actual legacy compatibility
//! mkdir lease and native protected directory flock. No runtime registration.
#[path = "durable_legacy_lease.rs"]
mod lease;
use super::{
    apply_locked, digest, owner_dir, raw_json, read_clean, verify_dir, DurableVersion, Error,
    FixtureDirectory, Identity, Phase, Record, Result, Revision, StateFile, JOURNAL, STATE,
};
use crate::vps_config_owner_decision::Change;
pub use lease::StaleLegacyProof;
#[path="durable_legacy_fingerprint.rs"]
mod fingerprint;
pub use fingerprint::{run_fingerprint_fixture_operator,FingerprintFixtureMode};
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
const MARKER: StateFile = StateFile {
    name: c".secure.native-owner",
    pending: c".secure.native-owner.pending",
    limit: 4096,
};
fn legacy_admission(root: &File) -> Result<()> {
    for name in [
        ".secure.native-owner",
        ".secure.native-owner.pending",
        ".secure.transaction",
        ".secure.transaction.pending",
        ".secure.json.pending",
        ".secure.legacy-candidate.pending",
    ] {
        if !lease::absent(root, name)? {
            return Err(Error::Unsafe);
        }
    }
    Ok(())
}
pub struct LegacyFenceFixture {
    directory: FixtureDirectory,
    identity: Identity,
}
impl LegacyFenceFixture {
    pub fn new(raw: &[u8]) -> Result<Self> {
        raw_json::validated(raw).map_err(|_| Error::Invalid)?;
        let directory = FixtureDirectory::new(b"/tmp/bezvpn-legacy-fence-XXXXXX\0", &STATE, raw)?;
        let dir = directory.lock()?;
        let identity = Identity {
            directory: owner_dir(&dir)?,
            epoch: lease::random()?,
        };
        Ok(Self {
            directory,
            identity,
        })
    }
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
    fn root(&self) -> Result<File> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path())
            .map_err(|_| Error::Unsafe)?;
        verify_dir(&dir, self.path(), self.identity)?;
        Ok(dir)
    }
    fn lock(&self) -> Result<File> {
        let dir = self.directory.lock()?;
        verify_dir(&dir, self.path(), self.identity)?;
        Ok(dir)
    }
    pub fn revision(&self) -> Result<Revision> {
        let dir = self.lock()?;
        STATE.require_no_pending(&dir)?;
        Ok(digest(&STATE.read(&dir)?))
    }
    fn marker(&self, initial: &str) -> Result<Vec<u8>> {
        if initial.len() != 64
            || !initial
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(Error::Unsafe);
        }
        let (dev, ino) = self.identity.directory;
        serde_json::to_vec(&json!({"schemaVersion":1,"kind":"native","rootDev":dev.to_string(),"rootIno":ino.to_string(),"epoch":lease::hex(&self.identity.epoch),"initial":initial})).map_err(|_|Error::Invalid)
    }
    fn verify_marker(&self, dir: &File, version: DurableVersion) -> Result<Vec<u8>> {
        MARKER.require_no_pending(dir)?;
        let bytes = MARKER.read(dir)?;
        let marker: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Unsafe)?;
        let initial = marker["initial"].as_str().ok_or(Error::Unsafe)?;
        if self.marker(initial)? != bytes
            || version.epoch != self.identity.epoch
            || (version.operation() == 0 && initial != lease::hex(&version.revision()))
        {
            return Err(Error::Unsafe);
        }
        Ok(bytes)
    }
    /// The marker and journal may only be created under both leases; an
    /// incomplete transition leaves the persistent compatibility lease held.
    pub fn fence(&self, expected: Revision) -> Result<DurableVersion> {
        let root = self.root()?;
        let lease = lease::Lease::acquire(&root, expected)?;
        let admitted = (|| {
            let dir = self.lock()?;
            legacy_admission(&dir)?;
            if !lease::absent(&dir, lease::CANDIDATE)? {
                return Err(Error::Unsafe);
            }
            let raw = STATE.read(&dir)?;
            if digest(&raw) != expected {
                return Err(Error::Stale);
            }
            raw_json::validated(&raw).map_err(|_| Error::Invalid)?;
            Ok((dir, Record::ready(self.identity, raw)?))
        })();
        let (dir, record) = match admitted {
            Ok(v) => v,
            Err(e) => {
                lease.release(&root)?;
                return Err(e);
            }
        };
        let version = record.version().ok_or(Error::DurabilityUnknown)?;
        JOURNAL.create(&dir, &record.encode()?)?;
        MARKER.create(&dir, &self.marker(&lease::hex(&expected))?)?;
        self.verify_marker(&dir, version)?;
        read_clean(&dir, self.identity)?;
        lease.release(&root)?;
        Ok(version)
    }
    pub fn apply(
        &self,
        expected: DurableVersion,
        change: Change,
        request: &Value,
    ) -> Result<DurableVersion> {
        let root = self.root()?;
        let lease = lease::Lease::acquire(&root, expected.revision())?;
        let admitted = (|| {
            let dir = self.lock()?;
            let (record, _, _) = read_clean(&dir, self.identity)?;
            if record.version() != Some(expected) {
                return Err(Error::Stale);
            }
            self.verify_marker(&dir, expected)?;
            Ok(dir)
        })();
        let dir = match admitted {
            Ok(v) => v,
            Err(e) => {
                lease.release(&root)?;
                return Err(e);
            }
        };
        let result = apply_locked(&dir, self.identity, expected, change, request, &mut |_| {});
        match result {
            Ok(v) => {
                lease.release(&root)?;
                Ok(v)
            }
            Err(e) => {
                // Release only if no durable mutation or pending intent escaped.
                if let Ok((record, _, _)) = read_clean(&dir, self.identity) {
                    if record.version() == Some(expected) {
                        lease.release(&root)?;
                    }
                }
                Err(e)
            }
        }
    }
    /// Restore legacy authority only if the activated native owner never mutated.
    /// Any interruption between journal and marker removal is a held transition.
    pub fn rollback_fence(&self, expected: DurableVersion) -> Result<()> {
        let root = self.root()?;
        let lease = lease::Lease::acquire(&root, expected.revision())?;
        let admitted = (|| {
            let dir = self.lock()?;
            let (record, journal, _) = read_clean(&dir, self.identity)?;
            if record.version() != Some(expected)
                || record.phase != Phase::Ready
                || expected.operation() != 0
            {
                return Err(Error::Stale);
            }
            let marker = self.verify_marker(&dir, expected)?;
            Ok((dir, journal, marker))
        })();
        let (dir, journal, marker) = match admitted {
            Ok(v) => v,
            Err(e) => {
                lease.release(&root)?;
                return Err(e);
            }
        };
        JOURNAL.remove(&dir, digest(&journal))?;
        MARKER.remove(&dir, digest(&marker))?;
        legacy_admission(&dir)?;
        lease.release(&root)
    }
    pub fn inspect_stale_legacy_lease(&self) -> Result<StaleLegacyProof> {
        let dir = self.lock()?;
        legacy_admission(&dir)?;
        lease::inspect(&dir)
    }
    pub fn recover_stale_legacy_lease(&self, proof: StaleLegacyProof) -> Result<()> {
        let dir = self.lock()?;
        legacy_admission(&dir)?;
        lease::recover(&dir, proof)
    }
}

#[path = "durable_legacy_fleet.rs"]
mod fleet;
pub use fleet::{run_fleet_fixture_operator, FleetFixtureMode};

//! Synthetic linked secure/catalog owner. No path admission or production registration.
use super::{
    apply_locked, commit, digest, owner_dir, read_clean, reconcile_locked, verify_dir,
    DurableFixture, DurableVersion, Error, FixtureDirectory, Phase, Result, StateFile,
};
use crate::{
    service_catalog_plan_http::{
        capture_catalog_sources, captured_generation_digest, catalog_owner_handoff,
        guarded_catalog_refresh, publish_catalog_sources, CatalogOwnerHandoff,
        CatalogPlanGenerationSource,
    },
    vps_config_owner_decision::Change,
    vps_roster::VpsRosterObservation,
};
use serde_json::{json, Value};
use std::{ffi::CStr, fs::File, path::Path};
const MANIFEST: StateFile = StateFile {
    name: c"manifest.json",
    pending: c".manifest.pending",
    limit: 4096,
};
const SOURCE: StateFile = StateFile {
    name: c"source.json",
    pending: c".source.pending",
    limit: 16 * 1024,
};
const PROOF: StateFile = StateFile {
    name: c".secure.generation-proof",
    pending: c".secure.generation-proof.pending",
    limit: 108,
};
const MAGIC: &[u8; 4] = b"BCG1";
#[derive(PartialEq, Eq)]
struct Proof {
    version: DurableVersion,
    catalog: (u64, u64),
    generation: [u8; 32],
}
impl Proof {
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(108);
        b.extend(MAGIC);
        b.extend(self.version.epoch);
        b.extend(self.version.operation.to_be_bytes());
        b.extend(self.version.revision);
        b.extend(self.catalog.0.to_be_bytes());
        b.extend(self.catalog.1.to_be_bytes());
        b.extend(self.generation);
        b
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 108 || &b[..4] != MAGIC {
            return Err(Error::Unsafe);
        }
        let u = |range: std::ops::Range<usize>| u64::from_be_bytes(b[range].try_into().unwrap());
        Ok(Self {
            version: DurableVersion {
                epoch: b[4..20].try_into().unwrap(),
                operation: u(20..28),
                revision: b[28..60].try_into().unwrap(),
            },
            catalog: (u(60..68), u(68..76)),
            generation: b[76..108].try_into().unwrap(),
        })
    }
    fn qualifies(&self, version: DurableVersion, catalog: (u64, u64)) -> bool {
        self.catalog == catalog
            && self.version.epoch == version.epoch
            && (self.version == version
                || self.version.operation.checked_add(1) == Some(version.operation))
    }
}
fn encode(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Invalid)
}
fn json_file(dir: &File, name: &'static CStr, pending: &'static CStr, v: &Value) -> Result<()> {
    StateFile {
        name,
        pending,
        limit: 1024 * 1024,
    }
    .create(dir, &encode(v)?)?;
    Ok(())
}
fn hex(b: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for n in b {
        write!(&mut s, "{n:02x}").unwrap()
    }
    s
}

/// The two directories can only be created internally. The secure file lock
/// precedes every catalog operation; independent catalog draft writes keep
/// their existing owner and never acquire the secure lock.
pub struct LinkedFixture {
    secure: DurableFixture,
    catalog: FixtureDirectory,
    catalog_id: (u64, u64),
}
impl LinkedFixture {
    pub fn new(
        raw: &[u8],
        infrastructure: &Value,
        restricted: &Value,
        overrides: &Value,
        edge: &Value,
    ) -> Result<Self> {
        let secure = DurableFixture::new(raw)?;
        let dir = secure.lock()?;
        let (record, _, _) = read_clean(&dir, secure.identity)?;
        let version = record.version().ok_or(Error::DurabilityUnknown)?;
        let catalog = FixtureDirectory::new(
            b"/tmp/bezvpn-linked-catalog-XXXXXX\0",
            &MANIFEST,
            &encode(&json!({"schemaVersion":1,"generation":"generation.json"}))?,
        )?;
        let cat = catalog.lock()?;
        let catalog_id = owner_dir(&cat)?;
        json_file(
            &cat,
            c"infrastructure.json",
            c".infrastructure.pending",
            infrastructure,
        )?;
        json_file(&cat, c"restricted.json", c".restricted.pending", restricted)?;
        json_file(&cat, c"overrides.json", c".overrides.pending", overrides)?;
        json_file(&cat, c"edge.json", c".edge.pending", edge)?;
        drop(cat);
        let this = Self {
            secure,
            catalog,
            catalog_id,
        };
        this.handoff(CatalogOwnerHandoff::Fence)?;
        let spec = this.capture(version, false)?;
        let desired = captured_generation_digest(&spec).map_err(|_| Error::Invalid)?;
        {
            let c = this.catalog.lock()?;
            SOURCE.create(&c, &encode(&spec)?)?;
        }
        publish_catalog_sources(
            &this.catalog_path().join("manifest.json"),
            &this.catalog_path().join("source.json"),
        )
        .map_err(|_| Error::WriteFailed)?;
        this.handoff(CatalogOwnerHandoff::Activate)?;
        let (actual, roster) = this.observe()?;
        if actual != desired || roster.to_json()["secureSha256"] != hex(version.revision) {
            return Err(Error::DurabilityUnknown);
        }
        PROOF.create(
            &dir,
            &Proof {
                version,
                catalog: catalog_id,
                generation: desired,
            }
            .encode(),
        )?;
        Ok(this)
    }
    pub fn catalog_path(&self) -> &Path {
        self.catalog.path()
    }
    fn check_catalog(&self) -> Result<()> {
        let dir = self.catalog.lock()?;
        // The pinned directory must be exactly the named root before accessing
        // canonical source paths. An alias cannot inherit the fixture's owner.
        let identity = super::Identity {
            directory: self.catalog_id,
            epoch: self.secure.identity.epoch,
        };
        verify_dir(&dir, self.catalog_path(), identity)
    }
    fn handoff(&self, mode: CatalogOwnerHandoff) -> Result<()> {
        self.check_catalog()?;
        catalog_owner_handoff(
            mode,
            &self.catalog_path().join("legacy-draft.json"),
            &self.catalog_path().join("manifest.json"),
        )
        .map_err(|_| Error::Unsafe)
    }
    fn capture(&self, version: DurableVersion, native: bool) -> Result<Value> {
        self.check_catalog()?;
        let c = self.catalog_path();
        let draft = if native {
            Value::Null
        } else {
            json!(c.join("legacy-draft.json"))
        };
        let spec = json!({"schemaVersion":3,"mode":if native{"native-refresh"}else{"external-bootstrap"},
        "infrastructure":c.join("infrastructure.json"),"secure":self.secure.path().join("secure.json"),
        "overrides":c.join("overrides.json"),"edgeState":c.join("edge.json"),"restrictedCatalog":c.join("restricted.json"),
        "draft":draft,"adminDisplayOutput":null});
        let captured =
            capture_catalog_sources(encode(&spec)?.as_slice()).map_err(|_| Error::Invalid)?;
        if captured["secure"]["sha256"] != hex(version.revision) {
            return Err(Error::Stale);
        }
        Ok(captured)
    }
    fn observe(&self) -> Result<([u8; 32], VpsRosterObservation)> {
        self.handoff(CatalogOwnerHandoff::Verify)?;
        let c = self.catalog_path();
        CatalogPlanGenerationSource::new(c.to_path_buf(), c.join("generation.json"))
            .map_err(|_| Error::Unsafe)?
            .read_linked_generation()
            .map_err(|_| Error::Invalid)
    }
    fn proof(&self, dir: &File, version: DurableVersion) -> Result<(Proof, Vec<u8>)> {
        let bytes = PROOF.read(dir)?;
        let p = Proof::decode(&bytes)?;
        if !p.qualifies(version, self.catalog_id) {
            return Err(Error::Unsafe);
        }
        Ok((p, bytes))
    }
    fn ready_locked(
        &self,
        dir: &File,
        version: DurableVersion,
    ) -> Result<Option<VpsRosterObservation>> {
        PROOF.require_no_pending(dir)?;
        let (p, _) = self.proof(dir, version)?;
        if p.version != version {
            return Ok(None);
        }
        let (hash, roster) = self.observe()?;
        if p.generation != hash || roster.to_json()["secureSha256"] != hex(version.revision) {
            return Ok(None);
        }
        Ok(Some(roster))
    }
    pub fn version(&self) -> Result<DurableVersion> {
        self.secure.version()
    }
    pub fn ready(&self) -> Result<bool> {
        let dir = self.secure.lock()?;
        let (record, _, _) = read_clean(&dir, self.secure.identity)?;
        Ok(self
            .ready_locked(&dir, record.version().ok_or(Error::DurabilityUnknown)?)?
            .is_some())
    }
    pub fn ready_roster(&self) -> Result<VpsRosterObservation> {
        let dir = self.secure.lock()?;
        let (record, _, _) = read_clean(&dir, self.secure.identity)?;
        self.ready_locked(&dir, record.version().ok_or(Error::DurabilityUnknown)?)?
            .ok_or(Error::Stale)
    }
    pub fn apply(
        &self,
        expected: DurableVersion,
        change: Change,
        request: &Value,
    ) -> Result<DurableVersion> {
        let dir = self.secure.lock()?;
        let (record, _, _) = read_clean(&dir, self.secure.identity)?;
        if record.version() != Some(expected) || self.ready_locked(&dir, expected)?.is_none() {
            return Err(Error::Stale);
        }
        apply_locked(
            &dir,
            self.secure.identity,
            expected,
            change,
            request,
            &mut |_| {},
        )
    }
    pub fn rollback(&self, expected: DurableVersion) -> Result<DurableVersion> {
        let dir = self.secure.lock()?;
        let (record, bytes, _) = read_clean(&dir, self.secure.identity)?;
        if record.version() != Some(expected) || self.ready_locked(&dir, expected)?.is_none() {
            return Err(Error::Stale);
        }
        if record.phase != Phase::Committed {
            return Err(Error::Invalid);
        }
        let prepared = record.prepare(record.before.clone())?;
        commit(&dir, &bytes, prepared, &mut |_| {})
    }
    pub fn reconcile_secure(&self) -> Result<DurableVersion> {
        let dir = self.secure.lock()?;
        reconcile_locked(&dir, self.secure.identity)
    }
    /// The previous proof remains durable and stale while a refresh is pending.
    /// The catalog publisher checks both previous and exact proposed dependency
    /// hashes under its own lock. We never overwrite an unknown generation.
    pub fn sync(&self, expected: DurableVersion) -> Result<()> {
        let dir = self.secure.lock()?;
        let (record, _, _) = read_clean(&dir, self.secure.identity)?;
        if record.version() != Some(expected) {
            return Err(Error::Stale);
        }
        let (old, bytes) = self.proof(&dir, expected)?;
        if old.version != expected
            && (record.phase != Phase::Committed || digest(&record.before) != old.version.revision)
        {
            return Err(Error::Unsafe);
        }

        self.handoff(CatalogOwnerHandoff::Verify)?;
        let spec = self.capture(expected, true)?;
        let desired = captured_generation_digest(&spec).map_err(|_| Error::Invalid)?;
        let next = Proof {
            version: expected,
            catalog: self.catalog_id,
            generation: desired,
        }
        .encode();
        let pending = PROOF.read_pending(&dir)?;
        if let Some(ref p) = pending {
            if p != &next || next == bytes {
                return Err(Error::Unsafe);
            }
        }
        guarded_catalog_refresh(
            &self.catalog_path().join("manifest.json"),
            &spec,
            old.generation,
            desired,
        )
        .map_err(|_| Error::Stale)?;
        let (actual, roster) = self.observe()?;
        if actual != desired || roster.to_json()["secureSha256"] != hex(expected.revision) {
            return Err(Error::DurabilityUnknown);
        }
        if next != bytes {
            if pending.is_some() {
                PROOF.recover_known(&dir, digest(&bytes), &next)?
            } else {
                PROOF.replace(&dir, digest(&bytes), &next)?
            }
        }
        Ok(())
    }
    /// Only this disposable fixture's own generated root, for failure-injection tests.
    pub fn secure_path(&self) -> &Path {
        self.secure.path()
    }
}

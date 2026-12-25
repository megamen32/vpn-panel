//! Native secure-config transaction boundary for disposable fixtures only.
//! Production admission and server route/CLI registration are deliberately absent.
#[path = "secure_config_transaction/raw_json.rs"]
mod raw_json;
use crate::{
    pinned_small_state::{self, digest, owner_dir, FixtureDirectory, Revision, StateFile},
    vps_config_owner_decision::{plan_vps_change, Change, OwnerEvidence},
};
use serde_json::Value;
use std::path::Path;
type Result<T> = std::result::Result<T, Error>;
const STATE: StateFile = StateFile {
    name: c"secure.json",
    pending: c".secure.json.pending",
    limit: 1024 * 1024,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unsafe,
    Invalid,
    Stale,
    Busy,
    WriteFailed,
    DurabilityUnknown,
    DecisionRejected,
}

impl From<pinned_small_state::Error> for Error {
    fn from(value: pinned_small_state::Error) -> Self {
        use pinned_small_state::Error as Shared;
        match value {
            Shared::Unsafe => Self::Unsafe,
            Shared::Invalid => Self::Invalid,
            Shared::Stale => Self::Stale,
            Shared::Busy => Self::Busy,
            Shared::WriteFailed => Self::WriteFailed,
            Shared::DurabilityUnknown => Self::DurabilityUnknown,
        }
    }
}
/// Never serializable/debuggable: holds the exact protected preimage, scoped
/// to the same pinned directory, and is consumed by a guarded rollback.
pub struct Receipt {
    before: Vec<u8>,
    after: Revision,
    directory: (u64, u64),
}
impl Receipt {
    pub fn revision(&self) -> Revision {
        self.after
    }
}

/// No constructor from a caller-selected path or owner marker. Fresh private
/// directory is the only supported admission. No production runtime entry point
/// calls this module. Do not copy real data into the fixture.
pub struct Fixture {
    directory: FixtureDirectory,
}
impl Fixture {
    pub fn new(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            directory: FixtureDirectory::new(
                b"/tmp/bezvpn-secure-transaction-XXXXXX\0",
                &STATE,
                raw,
            )?,
        })
    }
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
    pub fn apply(&self, expected: Revision, change: Change, request: &Value) -> Result<Receipt> {
        let dir = self.directory.lock()?;
        let identity = owner_dir(&dir)?;
        let before = STATE.read(&dir)?;
        let observed = digest(&before);
        if expected != observed {
            return Err(Error::Stale);
        }
        let raw = raw_json::validated(&before).map_err(|_| Error::Invalid)?;
        // This is fixture-local ownership evidence only, from the possession
        // of an internally created private directory and the actual held lock.
        let evidence = OwnerEvidence::VerifiedNativeExclusive { expected, observed };
        let plan = plan_vps_change(&raw, change, request, evidence)
            .map_err(|_| Error::DecisionRejected)?;
        let candidate = plan
            .candidate_for_commit(evidence)
            .map_err(|_| Error::DecisionRejected)?;
        let after = match candidate {
            Some(candidate) => {
                let next =
                    raw_json::replace_vps_list(&before, &candidate).map_err(|_| Error::Invalid)?;
                STATE.replace(&dir, expected, &next)?;
                digest(&next)
            }
            None => observed,
        };
        Ok(Receipt {
            before,
            after,
            directory: identity,
        })
    }
    pub fn rollback(&self, receipt: Receipt) -> Result<Revision> {
        let dir = self.directory.lock()?;
        if owner_dir(&dir)? != receipt.directory {
            return Err(Error::Unsafe);
        }
        let current = STATE.read(&dir)?;
        if digest(&current) != receipt.after {
            return Err(Error::Stale);
        }
        if current != receipt.before {
            STATE.replace(&dir, receipt.after, &receipt.before)?;
        }
        Ok(digest(&receipt.before))
    }
}

#[path = "secure_config_transaction/durable.rs"]
mod durable;
pub use durable::{DurableFixture,DurableVersion,LinkedFixture,LegacyFenceFixture,StaleLegacyProof,run_fingerprint_fixture_operator,FingerprintFixtureMode, run_fleet_fixture_operator, FleetFixtureMode};

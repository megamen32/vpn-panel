use super::fingerprint::{observed, open_fixture, receipt, transition};
use super::{digest, raw_json, Error, Result, Revision, StateFile};
use crate::pinned_small_state::read_digest_backup;
use serde_json::{json, Value};
use std::path::Path;

const FLEET: StateFile = StateFile {
    name: c"fleet.fixture.json",
    pending: c"fleet.fixture.pending",
    limit: 64 * 1024,
};
const KEY: StateFile = StateFile {
    name: c"fleet-key.fixture",
    pending: c"fleet-key.fixture.pending",
    limit: 128,
};
pub enum FleetFixtureMode {
    Inspect,
    Apply {
        expected: Revision,
        candidate: Revision,
    },
    Rollback {
        backup: Revision,
        expected: Revision,
    },
}
/// Synthetic-only owner path. Both auxiliary inputs are fixed protected
/// fixture files; the pure plan rejects real addresses and any actual key.
/// Candidate digest binds auxiliary input effects across inspect/apply.
pub fn run_fleet_fixture_operator(
    root: &Path,
    mode: FleetFixtureMode,
    selected: &[String],
) -> Result<Value> {
    let dir = open_fixture(root)?;
    let raw = observed(root, &dir)?;
    FLEET.require_no_pending(&dir)?;
    KEY.require_no_pending(&dir)?;
    let fleet = FLEET.read(&dir)?;
    let key = KEY.read(&dir)?;
    let plan = |raw: &[u8]| {
        raw_json::fleet_patch(raw, &fleet, &key, selected).map_err(|_| Error::DecisionRejected)
    };
    let revision = digest(&raw);
    match mode {
        FleetFixtureMode::Inspect => {
            let next = plan(&raw)?;
            let changed = next.is_some();
            let candidate = digest(next.as_deref().unwrap_or(&raw));
            let mut r = receipt(
                if changed { "reviewed" } else { "unchanged" },
                revision,
                false,
            );
            r["candidateRevision"] = json!(hex::encode(candidate));
            Ok(r)
        }
        FleetFixtureMode::Apply {
            expected,
            candidate,
        } => {
            if revision != expected {
                return Err(Error::Stale);
            }
            let next = plan(&raw)?;
            let changed = next.is_some();
            let bytes = next.as_deref().unwrap_or(&raw);
            if digest(bytes) != candidate {
                return Err(Error::Stale);
            }
            let actual = transition(root, &dir, &raw, bytes)?;
            Ok(receipt(
                if changed { "applied" } else { "unchanged" },
                actual,
                changed,
            ))
        }
        FleetFixtureMode::Rollback { backup, expected } => {
            if revision != expected {
                return Err(Error::Stale);
            }
            let before = read_digest_backup(&dir, backup)?;
            if plan(&before)?.ok_or(Error::Invalid)? != raw {
                return Err(Error::Stale);
            }
            let actual = transition(root, &dir, &raw, &before)?;
            Ok(receipt("rolled-back", actual, true))
        }
    }
}

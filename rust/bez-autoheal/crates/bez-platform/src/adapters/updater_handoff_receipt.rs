use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Claim {
    pub role: String,
    pub owner_sid: String,
    pub app_root: PathBuf,
    pub runtime_root: PathBuf,
    pub generation: u64,
    pub transaction_id: String,
    pub prior_slot: PathBuf,
    pub prior_manifest_sha256: String,
    pub candidate_slot: PathBuf,
    pub candidate_manifest_sha256: String,
    pub old_pid: u32,
    pub old_created: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Acknowledgment {
    pub candidate_pid: u32,
    pub candidate_created: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Pending {
    pub schema: String,
    pub claim: Claim,
    pub acknowledgment: Option<Acknowledgment>,
}

const SCHEMA: &str = "bez.windows.updater-handoff.v1";

pub(crate) fn plan_claim(
    existing: Option<&Pending>,
    claim: Claim,
) -> Result<Option<Pending>, &'static str> {
    if claim.role != "updater-watcher"
        || claim.generation == 0
        || claim.old_pid == 0
        || claim.old_created == 0
        || claim.prior_slot == claim.candidate_slot
    {
        return Err("invalid updater handoff claim");
    }
    match existing {
        Some(pending) if pending.schema == SCHEMA && pending.claim == claim => Ok(None),
        Some(_) => Err("updater handoff claim conflicts with durable state"),
        None => Ok(Some(Pending {
            schema: SCHEMA.into(),
            claim,
            acknowledgment: None,
        })),
    }
}

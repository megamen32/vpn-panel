//! Finished days, kept apart from the running one.
use super::*;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ArchiveReference {
    pub(super) schema: String,
    pub(super) key: String,
    pub(super) record_sha256: String,
    pub(super) manifest: String,
}
pub(super) const REFERENCE_SCHEMA: &str = "bez.history.reference.v1";
pub(super) const MAX_COMMITS_PER_WRITE: usize = 2; // An explicit import and one cold batch.

pub(super) fn is_committed(archive: &Directory, hash: &str) -> Result<bool> {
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
pub(super) fn mark_committed(archive: &Directory, hash: &str) -> Result<()> {
    if !is_committed(archive, hash)? {
        archive.install(
            &format!("commit-{hash}"),
            format!("bez.history.commit.v1\n{hash}\n").as_bytes(),
            true,
        )?;
    }
    Ok(())
}
pub(super) fn recover_commits(archive: &Directory, active: &Value) -> Result<()> {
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
pub(super) fn reference(
    archive: &Directory,
    kind: &str,
    key: &str,
) -> Result<Option<ArchiveReference>> {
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
pub(super) fn register_reference(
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
pub(super) fn archived_run(archive: &Directory, id: &str) -> Result<Option<Value>> {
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

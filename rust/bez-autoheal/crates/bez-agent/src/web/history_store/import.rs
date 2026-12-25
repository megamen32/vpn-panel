//! History that an earlier client has left.
use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ImportRequest {
    pub(super) schema: String,
    pub(super) path: String,
    pub(super) sha256: String,
}
pub(super) fn import_request(root: &Directory) -> Result<Option<(ImportRequest, Vec<u8>)>> {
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
pub(super) fn import_receipt(
    request: &ImportRequest,
    source_bytes: usize,
    hash: &str,
    days: impl Iterator<Item = String>,
) -> Value {
    json!({"schema":"bez.history.import-result.v1","status":"imported","path":request.path,
        "sha256":request.sha256,"sourceBytes":source_bytes,"archiveManifest":hash,"days":days.collect::<Vec<_>>()})
}
pub(super) fn apply_import(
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
                    .map(|millis| super::super::format_utc(millis / 1000)[..10].to_owned())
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

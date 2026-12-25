//! Bounded recent diagnostics with immutable, lossless cold storage.
//!
//! The active JSON is the commit point. Blobs and their manifest are synced
//! before that file is replaced, so an interrupted append leaves either the
//! old history or the complete new history. Unreferenced blobs are harmless.
use bez_platform::runtime_update::hash_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const ACTIVE: &str = "endpoint-diagnostics-history.json";
const ARCHIVE: &str = "endpoint-diagnostics-archive";
const IMPORT: &str = "endpoint-diagnostics-import.json";
pub(super) const ACTIVE_LIMIT: usize = 4 * 1024 * 1024;
const LEGACY_LIMIT: usize = 32 * 1024 * 1024;
const BLOB_LIMIT: usize = 2 * 1024 * 1024;
const CATALOGUE_LIMIT: usize = 64 * 1024 * 1024;
const MAX_MANIFESTS: usize = 65_536;
const MAX_RUNS: usize = 320;
const RETAIN_RUNS: usize = 256;
const SCHEMA: &str = "bez.history.archive.v1";
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    sha256: String,
    bytes: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunIndex {
    id: String,
    network_key: String,
    finished_at: String,
    has_speed: bool,
    completed: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema: String,
    previous: Option<String>,
    payload: Vec<Chunk>,
    days: BTreeMap<String, Value>,
    runs: Vec<RunIndex>,
    // Exact input bytes are retained for first migration and explicit imports.
    original: Vec<Chunk>,
    source_sha256: Option<String>,
    import_sha256: Option<String>,
}

#[path = "history_store/folder.rs"]
mod folder;
use folder::*;
fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn normalized(bytes: Option<&[u8]>) -> Result<Value> {
    let mut value: Value = match bytes {
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| failure("invalid history JSON"))?
        }
        None => json!({"runs":[],"daily":{}}),
    };
    if value.is_array() {
        value = json!({"runs":value,"daily":{}});
    }
    if !value["runs"].is_array() || (!value["daily"].is_null() && !value["daily"].is_object()) {
        return Err(failure("invalid diagnostic history"));
    }
    if value["daily"].is_null() {
        value["daily"] = json!({});
    }
    if let Some(head) = value.get("archiveHead").filter(|head| !head.is_null()) {
        if !head.as_str().is_some_and(valid_hash) {
            return Err(failure("invalid archive head"));
        }
    }
    if value.get("archiveFormat").is_some_and(|format| format != 1) {
        return Err(failure("unsupported history format"));
    }
    Ok(value)
}
fn validate_chunks(chunks: &[Chunk], required: bool) -> Result<()> {
    if required && chunks.is_empty() || chunks.len() > LEGACY_LIMIT / BLOB_LIMIT {
        return Err(failure("invalid archive chunk count"));
    }
    let mut total = 0usize;
    for (index, chunk) in chunks.iter().enumerate() {
        if !valid_hash(&chunk.sha256)
            || chunk.bytes == 0
            || chunk.bytes > BLOB_LIMIT
            || index + 1 < chunks.len() && chunk.bytes != BLOB_LIMIT
        {
            return Err(failure("invalid archive chunk bounds"));
        }
        total = total
            .checked_add(chunk.bytes)
            .ok_or_else(|| failure("archive size overflow"))?;
        if total > LEGACY_LIMIT {
            return Err(failure("archive exceeds bounded size"));
        }
    }
    Ok(())
}
fn manifest(archive: &Directory, hash: &str) -> Result<(Manifest, usize)> {
    if !valid_hash(hash) {
        return Err(failure("invalid archive manifest reference"));
    }
    let bytes = archive
        .blob(hash, super::FILE_LIMIT as usize)?
        .ok_or_else(|| failure("archive manifest missing"))?;
    let value: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid archive manifest"))?;
    if value.schema != SCHEMA
        || value
            .previous
            .as_deref()
            .is_some_and(|head| !valid_hash(head))
        || value.payload.is_empty()
    {
        return Err(failure("invalid archive manifest schema"));
    }
    validate_chunks(&value.payload, true)?;
    validate_chunks(&value.original, false)?;
    if value
        .source_sha256
        .as_deref()
        .is_some_and(|hash| !valid_hash(hash))
        || value
            .import_sha256
            .as_deref()
            .is_some_and(|hash| !valid_hash(hash))
    {
        return Err(failure("invalid archive source checksum"));
    }
    Ok((value, bytes.len()))
}
fn visit(
    archive: &Directory,
    head: Option<&str>,
    mut visitor: impl FnMut(&str, &Manifest) -> Result<bool>,
) -> Result<()> {
    let mut head = head.map(str::to_owned);
    let mut seen = BTreeSet::new();
    let mut bytes = 0;
    while let Some(hash) = head {
        if seen.len() >= MAX_MANIFESTS || !seen.insert(hash.clone()) {
            return Err(failure("archive chain exceeds safe catalogue bounds"));
        }
        let (entry, size) = manifest(archive, &hash)?;
        bytes += size;
        if bytes > CATALOGUE_LIMIT {
            return Err(failure("archive catalogue exceeds safe read bounds"));
        }
        if !visitor(&hash, &entry)? {
            break;
        }
        head = entry.previous;
    }
    Ok(())
}
fn payload(archive: &Directory, entry: &Manifest) -> Result<Value> {
    normalized(Some(&archive.load_chunks(&entry.payload)?))
}
#[path = "history_store/archive.rs"]
mod archive;
use archive::*;
fn sum(target: &mut Value, incoming: &Value, field: &str) -> Result<()> {
    target[field] = json!(target[field]
        .as_u64()
        .unwrap_or(0)
        .checked_add(incoming[field].as_u64().unwrap_or(0))
        .ok_or_else(|| failure("archive counter overflow"))?);
    Ok(())
}
fn merge_routes(target: &mut Value, incoming: &Value) -> Result<()> {
    if !target.is_object() {
        *target = json!({});
    }
    for (group, routes) in incoming.as_object().into_iter().flatten() {
        if !target[group].is_object() {
            target[group] = json!({});
        }
        for (tag, row) in routes.as_object().into_iter().flatten() {
            if target[group].get(tag).is_none() {
                target[group][tag] = row.clone();
                continue;
            }
            let current = &mut target[group][tag];
            for field in ["samples", "succeeded"] {
                sum(current, row, field)?;
            }
            for metric in ["latencyMs", "speedMbps"] {
                let count = current[metric][1]
                    .as_u64()
                    .unwrap_or(0)
                    .checked_add(row[metric][1].as_u64().unwrap_or(0))
                    .ok_or_else(|| failure("archive sample overflow"))?;
                let total = current[metric][0].as_f64().unwrap_or(0.0)
                    + row[metric][0].as_f64().unwrap_or(0.0);
                if !total.is_finite() {
                    return Err(failure("archive metric overflow"));
                }
                current[metric] = json!([total, count]);
            }
        }
    }
    Ok(())
}
fn merge_day(target: &mut Value, incoming: &Value) -> Result<()> {
    if target.is_null() {
        *target = incoming.clone();
        return Ok(());
    }
    if !target.is_object() || !incoming.is_object() {
        return Err(failure("invalid archived day"));
    }
    for field in ["runs", "failedRuns"] {
        sum(target, incoming, field)?;
    }
    merge_routes(&mut target["routes"], &incoming["routes"])?;
    if !target["networks"].is_object() {
        target["networks"] = json!({});
    }
    for (key, scope) in incoming["networks"].as_object().into_iter().flatten() {
        if target["networks"].get(key).is_none() {
            target["networks"][key] = scope.clone();
            continue;
        }
        let current = &mut target["networks"][key];
        for field in ["runs", "failedRuns"] {
            sum(current, scope, field)?;
        }
        merge_routes(&mut current["routes"], &scope["routes"])?;
    }
    Ok(())
}
fn daily(data: &Value) -> Result<Value> {
    let mut days = data["daily"].clone();
    for run in data["runs"].as_array().into_iter().flatten() {
        super::rollup_history_run(&mut days, run)?;
    }
    Ok(days)
}
fn day_index(day: &Value) -> Value {
    let networks = day["networks"].as_object().into_iter().flatten().map(|(key, scope)| {
        let mut network = Map::new();
        for field in ["key", "label", "path", "kind"] {
            if let Some(text) = scope["network"][field].as_str().filter(|value| value.len() <= 1024) {
                network.insert(field.into(), json!(text));
            }
        }
        (key.clone(), json!({"runs":scope["runs"],"failedRuns":scope["failedRuns"],"network":network,"routes":{}}))
    }).collect::<Map<_,_>>();
    json!({"runs":day["runs"],"failedRuns":day["failedRuns"],"routes":{},"networks":networks})
}
fn completed(run: &Value) -> bool {
    run["results"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
        && run["error"].is_null()
        && run["contextChanged"] != true
        && run["networkChanged"] != true
}
fn archive_batch(
    archive: &Directory,
    head: Option<&str>,
    data: &Value,
    original: Option<&[u8]>,
    import_sha256: Option<&str>,
) -> Result<String> {
    let bytes = serde_json::to_vec(data).map_err(failure)?;
    if bytes.len() > LEGACY_LIMIT {
        return Err(failure("archive transaction exceeds bounded size"));
    }
    let days = daily(data)?
        .as_object()
        .ok_or_else(|| failure("invalid history daily archive"))?
        .iter()
        .map(|(day, value)| (day.clone(), day_index(value)))
        .collect();
    let runs = data["runs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|run| RunIndex {
            id: run["id"].as_str().unwrap_or("").to_owned(),
            network_key: run["network"]["key"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned(),
            finished_at: run["finishedAt"].as_str().unwrap_or("").to_owned(),
            has_speed: run["results"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|row| row["speedMbps"].is_number()),
            completed: completed(run),
        })
        .collect();
    let entry = Manifest {
        schema: SCHEMA.into(),
        previous: head.map(str::to_owned),
        payload: archive.chunks(&bytes)?,
        days,
        runs,
        original: original
            .map(|bytes| archive.chunks(bytes))
            .transpose()?
            .unwrap_or_default(),
        source_sha256: original.map(hash_bytes),
        import_sha256: import_sha256.map(str::to_owned),
    };
    let bytes = serde_json::to_vec(&entry).map_err(failure)?;
    if bytes.len() > super::FILE_LIMIT as usize {
        return Err(failure("archive manifest exceeds bounded size"));
    }
    let hash = archive.put(&bytes)?.sha256;
    archive.child("run-index", true)?;
    archive.child("import-index", true)?;
    archive.sync()?;
    for run in data["runs"].as_array().into_iter().flatten() {
        if let Some(id) = run["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 256)
        {
            register_reference(
                archive,
                "run-index",
                id,
                &hash_bytes(&serde_json::to_vec(run).map_err(failure)?),
                &hash,
            )?;
        }
    }
    if let Some(source) = import_sha256 {
        register_reference(archive, "import-index", source, source, &hash)?;
    }
    Ok(hash)
}

#[path = "history_store/import.rs"]
mod import;
use import::*;
fn compare_and_swap(root: &Directory, expected: Option<&[u8]>, bytes: &[u8]) -> Result<()> {
    if bytes.len() > ACTIVE_LIMIT {
        return Err(failure("recent history exceeds its byte budget"));
    }
    if root.read(ACTIVE, LEGACY_LIMIT)?.as_deref() != expected {
        return Err(failure(
            "history changed while preparing the transaction; retry",
        ));
    }
    root.install(ACTIVE, bytes, false)
}
fn transact(path: &Path, run: Option<Value>) -> Result<()> {
    let root = Directory::open(path)?;
    let _lock = lock(&root)?;
    let original = root.read(ACTIVE, LEGACY_LIMIT)?;
    let mut active = normalized(original.as_deref())?;
    let is_legacy = active["archiveFormat"] != 1;
    if !is_legacy
        && original
            .as_ref()
            .is_some_and(|bytes| bytes.len() > super::FILE_LIMIT as usize)
    {
        return Err(failure("managed recent history is unexpectedly oversized"));
    }
    let archive = root.child(ARCHIVE, true)?;
    // Persist the directory entry itself before the active commit may name it.
    root.sync()?;
    archive.child("run-index", is_legacy)?;
    archive.child("import-index", is_legacy)?;
    archive.sync()?;
    recover_commits(&archive, &active)?;
    active["archiveCommitSet"] = json!([]);
    let mut changed = is_legacy;
    if let Some(run) = run {
        let id = run["id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 256)
            .ok_or_else(|| failure("history run needs a bounded id"))?;
        let mut duplicate = active["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|old| old["id"] == id)
            .cloned();
        if duplicate.is_none() {
            duplicate = archived_run(&archive, id)?;
        }
        if let Some(previous) = duplicate {
            if previous != run {
                return Err(failure("run id already exists with different content"));
            }
        } else {
            if serde_json::to_vec(&run).map_err(failure)?.len() + 256 > ACTIVE_LIMIT {
                return Err(failure(
                    "individual diagnostic run exceeds recent byte budget",
                ));
            }
            active["runs"].as_array_mut().unwrap().insert(0, run);
            changed = true;
        }
    }
    let import = match apply_import(&root, &archive, &mut active) {
        Ok(receipt) => receipt,
        Err(error) => {
            Some(json!({"schema":"bez.history.import-result.v1","status":"error","error":error}))
        }
    };
    if let Some(receipt) = import {
        if active["historyImport"] != receipt {
            changed = true;
        }
        active["historyImport"] = receipt;
    }
    let mut cold = json!({"runs":[],"daily":active["daily"].take()});
    active["daily"] = json!({});
    active["archiveFormat"] = json!(1);
    let runs = active["runs"].as_array_mut().unwrap();
    if runs.len() > MAX_RUNS {
        cold["runs"] = json!(runs.split_off(RETAIN_RUNS));
    }
    // Reserve room for the archive pointer before sizing the exact JSON bytes.
    let previous = active["archiveHead"].as_str().map(str::to_owned);
    active["archiveHead"] = json!(previous.clone().unwrap_or_else(|| "0".repeat(64)));
    active["archiveCommitSet"]
        .as_array_mut()
        .unwrap()
        .push(json!("0".repeat(64)));
    while serde_json::to_vec(&active).map_err(failure)?.len() > ACTIVE_LIMIT {
        let runs = active["runs"].as_array_mut().unwrap();
        if runs.len() <= 1 {
            return Err(failure("history metadata exceeds recent byte budget"));
        }
        let run = runs.pop().unwrap();
        cold["runs"].as_array_mut().unwrap().insert(0, run);
    }
    let has_cold = !cold["runs"].as_array().unwrap().is_empty()
        || !cold["daily"].as_object().unwrap().is_empty();
    if has_cold || is_legacy && original.is_some() {
        let head = archive_batch(
            &archive,
            previous.as_deref(),
            &cold,
            if is_legacy { original.as_deref() } else { None },
            None,
        )?;
        active["archiveHead"] = json!(head);
        *active["archiveCommitSet"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap() = json!(head);
        changed = true;
    } else {
        active["archiveHead"] = json!(previous);
        active["archiveCommitSet"].as_array_mut().unwrap().pop();
    }
    if changed {
        let bytes = serde_json::to_vec(&active).map_err(failure)?;
        compare_and_swap(&root, original.as_deref(), &bytes)?;
        recover_commits(&archive, &active)?;
    }
    Ok(())
}
pub(super) fn append(path: &Path, run: Value) -> Result<()> {
    transact(path, Some(run))
}

/// The first read repairs a legacy file once. Ordinary polls read the bounded
/// active file only; serde skips daily data when checking its format marker.
pub(super) fn recent_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let root = Directory::open(path)?;
    let bytes = match root.read(ACTIVE, super::FILE_LIMIT as usize) {
        Ok(bytes) => bytes,
        Err(error) => {
            // The migration reader still validates type, owner, no-follow and
            // its independent ceiling. It never relaxes the general file limit.
            transact(path, None).map_err(|repair| format!("{error}; recovery: {repair}"))?;
            return root.read(ACTIVE, ACTIVE_LIMIT);
        }
    };
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    #[derive(Deserialize)]
    struct Marker {
        #[serde(rename = "archiveFormat")]
        format: Option<u32>,
    }
    let managed =
        serde_json::from_slice::<Marker>(&bytes).is_ok_and(|marker| marker.format == Some(1));
    if !managed || bytes.len() > ACTIVE_LIMIT {
        transact(path, None)?;
        return root.read(ACTIVE, ACTIVE_LIMIT);
    }
    Ok(Some(bytes))
}
pub(super) fn recent(path: &Path) -> Result<Value> {
    normalized(recent_bytes(path)?.as_deref())
}

pub(super) fn diagnostics(path: &Path, requested: &str, network_key: &str) -> Result<Value> {
    let mut active = recent(path)?;
    active["archivedRuns"] = json!([]);
    let root = Directory::open(path)?;
    let Some(head) = active["archiveHead"].as_str().map(str::to_owned) else {
        return Ok(active);
    };
    let archive = root.child(ARCHIVE, false)?;
    let day = requested.strip_prefix("day:");
    let mut selected_day = Value::Null;
    let mut read_bytes = 0;
    let matches_network =
        |key: &str| network_key == "all" || network_key != "unknown" && network_key == key;
    let mut selected_run = active["runs"].as_array().unwrap().iter().any(|run| {
        if !matches_network(run["network"]["key"].as_str().unwrap_or("unknown")) {
            return false;
        }
        if requested == "latest-speed" {
            completed(run)
                && run["results"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|row| row["speedMbps"].is_number())
        } else {
            run["id"] == requested
        }
    });
    visit(&archive, Some(&head), |_, entry| {
        if let Some(day) = day {
            for run in entry.runs.iter().filter(|run| {
                run.finished_at.get(..10) == Some(day) && matches_network(&run.network_key)
            }) {
                active["archivedRuns"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::to_value(run).map_err(failure)?);
            }
        }
        for (date, index) in &entry.days {
            merge_day(&mut active["daily"][date], index)?;
        }
        let load_day = day.is_some_and(|day| entry.days.contains_key(day));
        let run_id = if selected_run || day.is_some() || requested.is_empty() {
            None
        } else if requested == "latest-speed" {
            entry
                .runs
                .iter()
                .find(|run| run.completed && run.has_speed && matches_network(&run.network_key))
                .map(|run| run.id.as_str())
        } else {
            entry
                .runs
                .iter()
                .find(|run| run.id == requested && matches_network(&run.network_key))
                .map(|run| run.id.as_str())
        };
        if load_day || run_id.is_some() {
            read_bytes += entry.payload.iter().map(|chunk| chunk.bytes).sum::<usize>();
            if read_bytes > CATALOGUE_LIMIT {
                return Err(failure("selected archive view exceeds safe read bounds"));
            }
            let data = payload(&archive, entry)?;
            if let Some(day) = day.filter(|_| load_day) {
                let days = daily(&data)?;
                if let Some(value) = days.get(day) {
                    merge_day(&mut selected_day, value)?;
                }
            }
            if let Some(id) = run_id {
                let run = data["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|run| run["id"] == id)
                    .ok_or_else(|| failure("archive run index does not match payload"))?;
                active["runs"].as_array_mut().unwrap().push(run.clone());
                selected_run = true;
            }
        }
        Ok(true)
    })?;
    if let Some(day) = day.filter(|_| !selected_day.is_null()) {
        active["daily"][day] = selected_day;
    }
    Ok(active)
}
pub(super) fn since(path: &Path, from: u64) -> Result<Value> {
    let mut active = recent(path)?;
    let root = Directory::open(path)?;
    let Some(head) = active["archiveHead"].as_str().map(str::to_owned) else {
        return Ok(active);
    };
    let archive = root.child(ARCHIVE, false)?;
    let from = super::format_utc(from);
    let mut read_bytes = 0;
    visit(&archive, Some(&head), |_, entry| {
        if entry
            .runs
            .iter()
            .any(|run| run.finished_at.is_empty() || run.finished_at >= from)
        {
            read_bytes += entry.payload.iter().map(|chunk| chunk.bytes).sum::<usize>();
            if read_bytes > CATALOGUE_LIMIT {
                return Err(failure("history time window exceeds safe read bounds"));
            }
            let data = payload(&archive, entry)?;
            active["runs"].as_array_mut().unwrap().extend(
                data["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|run| {
                        run["finishedAt"]
                            .as_str()
                            .is_none_or(|stamp| stamp >= from.as_str())
                    })
                    .cloned(),
            );
        }
        Ok(true)
    })?;
    Ok(active)
}

#[cfg(test)]
#[path = "history_store/tests.rs"]
mod tests;

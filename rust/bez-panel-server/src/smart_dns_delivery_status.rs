//! Saved Smart DNS delivery status for an already-authorized caller.
//! No policy revision generation, device inspection, retries, or writes.
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryStatusError {
    InvalidPath,
}

/// Legacy default filename beside the caller-selected policy file. A caller
/// may instead pass its explicit configured status file to the reader.
pub fn sibling_delivery_status_path(policy_file: &Path) -> Result<PathBuf, DeliveryStatusError> {
    if !policy_file.is_absolute() {
        return Err(DeliveryStatusError::InvalidPath);
    }
    let mut name = policy_file.as_os_str().to_os_string();
    name.push(".delivery.json");
    Ok(PathBuf::from(name))
}

fn status(revision: &str, state: &str, now: &str) -> Value {
    json!({"desiredRevision":revision,"state":state,"requestedAt":now,"updatedAt":now})
}

fn unverifiable(revision: &str, now: &str) -> Value {
    let mut result = status(revision, "failed", now);
    result["error"] = json!("Could not verify the saved delivery receipt");
    result
}

fn has_pair_of_acknowledgements(saved: &Value, revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && ["haos", "standby"].into_iter().all(|target| {
            saved["targets"][target]["appliedPolicyRevision"].as_str() == Some(revision)
        })
}

fn project_saved(saved: Value, revision: &str, now: &str) -> Value {
    // Like the legacy property access, an explicit JSON null is an error,
    // while a saved value without a matching revision is merely stale.
    if saved.is_null() {
        return unverifiable(revision, now);
    }
    if saved["desiredRevision"].as_str() != Some(revision) {
        return status(revision, "pending", now);
    }
    match saved["state"].as_str() {
        Some("pending" | "applying" | "failed" | "disabled") => saved,
        Some("applied") if has_pair_of_acknowledgements(&saved, revision) => saved,
        _ => unverifiable(revision, now),
    }
}

async fn read_with<Read, ResultFuture>(
    revision: &str,
    enabled: bool,
    now: &str,
    read: Read,
) -> Value
where
    Read: FnOnce() -> ResultFuture,
    ResultFuture: Future<Output = io::Result<Vec<u8>>>,
{
    if !enabled {
        return status(revision, "disabled", now);
    }
    match read().await {
        Ok(content) => match serde_json::from_str(&String::from_utf8_lossy(&content)) {
            Ok(saved) => project_saved(saved, revision, now),
            Err(_) => unverifiable(revision, now),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => status(revision, "pending", now),
        Err(_) => unverifiable(revision, now),
    }
}

/// Read exactly the explicit status path. Revision is an opaque string
/// received from the caller's existing policy reader, never recomputed here.
pub async fn read_delivery_status(
    status_file: &Path,
    revision: &str,
    enabled: bool,
    now: &str,
) -> Result<Value, DeliveryStatusError> {
    if !status_file.is_absolute() {
        return Err(DeliveryStatusError::InvalidPath);
    }
    Ok(read_with(revision, enabled, now, || tokio::fs::read(status_file)).await)
}

#[cfg(test)]
mod tests {
    use super::{read_with, status};

    #[tokio::test]
    async fn disabled_never_calls_the_file_reader() {
        assert_eq!(
            read_with("policy", false, "clock", || async {
                panic!("unexpected read")
            })
            .await,
            status("policy", "disabled", "clock"),
        );
    }
}

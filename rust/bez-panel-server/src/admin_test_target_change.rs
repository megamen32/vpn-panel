//! Pure canonical test-plan target mutation. No file or runner authority.
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetChangeError {
    InvalidRequest,
    InvalidPlan,
    UnknownTarget,
}
pub struct TargetChange {
    pub next: Value,
    pub reply: Value,
}
pub fn target_enabled(
    plan: &Value,
    target: &str,
    enabled: bool,
) -> Result<TargetChange, TargetChangeError> {
    if target.is_empty()
        || !target
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    {
        return Err(TargetChangeError::InvalidRequest);
    }
    let mut next = plan.clone();
    let rows = next
        .get_mut("testTargets")
        .and_then(Value::as_array_mut)
        .ok_or(TargetChangeError::InvalidPlan)?;
    let mut found = false;
    for row in rows {
        let object = row.as_object_mut().ok_or(TargetChangeError::InvalidPlan)?;
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(TargetChangeError::InvalidPlan)?;
        if id == target {
            // Legacy maps every match, including duplicate matching IDs.
            found = true;
            object.insert("enabled".into(), json!(enabled));
        }
    }
    if !found {
        return Err(TargetChangeError::UnknownTarget);
    }
    Ok(TargetChange {
        next,
        reply: json!({"target":{"id":target,"enabled":enabled}}),
    })
}

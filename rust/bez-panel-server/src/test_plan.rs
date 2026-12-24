use super::*;
use serde_json::{json, Value};
use std::path::PathBuf;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
fn change(mut plan: Value, id: &str, enabled: bool) -> Result<Value, StatusCode> {
    let targets = plan["testTargets"].as_array_mut().ok_or(UNAVAILABLE)?;
    if targets.iter().any(|t| !t["id"].is_string()) {
        return Err(UNAVAILABLE);
    }
    let mut matched = targets.iter_mut().filter(|t| t["id"] == id);
    let target = matched.next().ok_or(StatusCode::NOT_FOUND)?;
    if matched.next().is_some() {
        return Err(UNAVAILABLE);
    }
    target["enabled"] = Value::Bool(enabled);
    Ok(plan)
}
pub(super) async fn path() -> Result<PathBuf, StatusCode> {
    let file = std::env::var_os("VPN_PANEL_TEST_PLAN")
        .unwrap_or_else(|| "vpn-testing/test-plan.json".into());
    tokio::fs::canonicalize(file).await.map_err(|_| UNAVAILABLE)
}
pub(super) async fn set(
    axum::extract::Path(id): axum::extract::Path<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, StatusCode> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(BAD);
    }
    let enabled = body.map_err(|_| BAD)?["enabled"].as_bool().ok_or(BAD)?;
    let file = path().await?;
    let _guard = dns::lock(file.clone()).await?;
    let raw = tokio::fs::read(&file).await.map_err(|_| UNAVAILABLE)?;
    let plan = serde_json::from_slice(&raw).map_err(|_| UNAVAILABLE)?;
    dns::save(file, change(plan, &id, enabled)?).await?;
    Ok(Json(json!({"target":{"id":id,"enabled":enabled}})))
}

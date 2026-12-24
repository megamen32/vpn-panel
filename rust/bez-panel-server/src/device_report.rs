use super::{bearer, subscription, Json, Reply, Request, Shared, State, StatusCode, UNAVAILABLE};
use axum::{extract::FromRequest, response::IntoResponse};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

fn name(s: &Value) -> bool {
    s.as_str().is_some_and(|s| {
        (1..=96).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    })
}
fn sample(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == 5 && m.contains_key("speedMbps") && m.contains_key("latencyMs"))
        && name(&v["group"])
        && name(&v["endpoint"])
        && v["reachable"].is_boolean()
        && (v["latencyMs"].is_null()
            || v["latencyMs"]
                .as_f64()
                .is_some_and(|n| n.fract() == 0.0 && (0.0..=30000.0).contains(&n)))
        && (v["speedMbps"].is_null()
            || v["speedMbps"]
                .as_f64()
                .is_some_and(|n| n > 0.0 && n <= 100000.0))
}
fn validate(v: &Value, now: i64) -> Result<(), &'static str> {
    const INVALID: &str = "invalid Bez endpoint report";
    let id = v["installation"].as_str().ok_or(INVALID)?;
    let checked = v["checkedAt"]
        .as_str()
        .filter(|s| s.ends_with('Z'))
        .ok_or(INVALID)?;
    let time = chrono::DateTime::parse_from_rfc3339(checked).map_err(|_| INVALID)?;
    if v.as_object().map(|m| m.len()) != Some(4)
        || id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || !matches!(v["strategy"].as_str(), Some("leastping" | "maxspeed"))
        || !v["samples"]
            .as_array()
            .is_some_and(|s| (1..=128).contains(&s.len()) && s.iter().all(sample))
    {
        return Err(INVALID);
    }
    if !(-60000..=3600000).contains(&(now - time.timestamp_millis())) {
        return Err("invalid report time");
    }
    Ok(())
}
pub(super) async fn account(c: &Shared, token: &str) -> Result<Option<i64>, StatusCode> {
    let account = if token.is_empty() {
        None
    } else if c
        .store
        .mac_key
        .as_ref()
        .is_some_and(|k| bool::from(k.as_bytes().ct_eq(token.as_bytes())))
    {
        sqlx::query_scalar("SELECT a.id FROM accounts a JOIN vpn_clients v ON v.account_id=a.id JOIN subscription_tokens s ON s.client_id=v.id WHERE a.login=$1 AND a.role='user' AND a.enabled AND v.enabled AND s.enabled AND s.token<>'' LIMIT 1").bind(&c.fixed_login).fetch_optional(&c.store.db).await.map_err(|_|UNAVAILABLE)?
    } else {
        subscription(&c.store, token).await?
    };
    Ok(account)
}
pub(super) async fn submit(State(c): State<Shared>, req: Request) -> Reply {
    let Some(id) = account(&c, bearer(req.headers()).unwrap_or("")).await? else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    };
    let body = Json::<Value>::from_request(req, &())
        .await
        .map_err(|e| e.status())?
        .0;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|_| UNAVAILABLE)?
        .as_millis() as i64;
    if let Err(error) = validate(&body, now) {
        return Ok((StatusCode::BAD_REQUEST, Json(json!({"error":error}))).into_response());
    }
    sqlx::query("INSERT INTO bez_endpoint_reports(account_id,installation,checked_at,strategy,samples)
        SELECT $1,(v->>'installation')::uuid,(v->>'checkedAt')::timestamptz,v->>'strategy',v->'samples' FROM (SELECT $2::text::jsonb v) input
        ON CONFLICT(account_id,installation) DO UPDATE SET checked_at=excluded.checked_at,strategy=excluded.strategy,samples=excluded.samples
        WHERE excluded.checked_at>bez_endpoint_reports.checked_at").bind(id).bind(body.to_string()).execute(&c.store.db).await.map_err(|_|UNAVAILABLE)?;
    Ok((StatusCode::ACCEPTED, Json(json!({"ok":true}))).into_response())
}

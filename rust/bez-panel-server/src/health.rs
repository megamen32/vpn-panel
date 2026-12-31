use super::{sid, Store, UNAVAILABLE};
use axum::{
    extract::{FromRequest, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use bez_panel_server::session_admission::{read_session, require_role, Admission, Role};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use subtle::ConstantTimeEq;

pub(super) async fn list(
    State(store): State<Store>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let role = read_session(&store, sid(&headers)).await?.map(|p| p.role);
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    if let Admission::Reject {
        status,
        location,
        content_type,
        body,
    } = require_role(role, Role::Admin, accept)
    {
        let status = StatusCode::from_u16(status).map_err(|_| UNAVAILABLE)?;
        return Ok(match location {
            Some(url) => (status, [(header::LOCATION, url)]).into_response(),
            None => (
                status,
                [(
                    header::CONTENT_TYPE,
                    content_type.unwrap_or("application/json"),
                )],
                body,
            )
                .into_response(),
        });
    }
    let body:String=sqlx::query_scalar("SELECT json_build_object('health',coalesce(json_agg(h ORDER BY endpoint_id),'[]'))::text FROM
       (SELECT endpoint_id, latency_ms, speed_mbps::text, exit_ip, pass_count, fail_count, sites,
       to_char(checked_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS checked_at FROM endpoint_health) h")
        .fetch_one(&store.db).await.map_err(|_|UNAVAILABLE)?;
    Ok((
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response())
}

#[derive(Deserialize)]
struct Batch {
    results: Vec<Observation>,
}
#[derive(Deserialize, Serialize)]
struct Site {
    label: String,
    code: String,
    ms: f64,
    ok: bool,
}
#[derive(Deserialize)]
struct Observation {
    endpoint: String,
    latency_ms: Option<i32>,
    speed_mbps: Option<f64>,
    exit_ip: Option<String>,
    #[serde(default)]
    pass: i32,
    #[serde(default)]
    fail: i32,
    #[serde(default)]
    sites: Vec<Site>,
    error: Option<String>,
    last_ok: Option<bool>,
    observed_at: Option<String>,
}
pub(super) fn valid_key(headers: &HeaderMap, expected: Option<&str>) -> bool {
    crate::runtime::bearer(headers)
        .zip(expected)
        .is_some_and(|(given, key)| bool::from(given.as_bytes().ct_eq(key.as_bytes())))
}
pub(super) async fn update(
    State(store): State<Store>,
    req: Request,
) -> Result<Response, StatusCode> {
    if !valid_key(req.headers(), store.health_key.as_deref()) {
        match read_session(&store, sid(req.headers()))
            .await?
            .map(|p| p.role)
        {
            Some(Role::Admin) => (),
            Some(Role::User) => {
                return Ok(
                    (StatusCode::FORBIDDEN, Json(json!({"error":"forbidden"}))).into_response()
                )
            }
            None => {
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"unauthorized"})),
                )
                    .into_response())
            }
        }
    }
    let Json(batch) = Json::<Batch>::from_request(req, &())
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    save(&store.db, &batch).await?;
    Ok(Json(json!({"ok":true,"updated":batch.results.len()})).into_response())
}
pub(super) async fn save_quick(db: &PgPool, rows: Vec<Value>) -> Result<(), StatusCode> {
    let batch = serde_json::from_value(json!({"results":rows})).map_err(|_| UNAVAILABLE)?;
    save(db, &batch).await
}
async fn save(db: &PgPool, batch: &Batch) -> Result<(), StatusCode> {
    let mut tx = db.begin().await.map_err(|_| UNAVAILABLE)?;
    for row in batch
        .results
        .iter()
        .filter(|r| r.error.as_deref().unwrap_or("").is_empty())
    {
        let sites = serde_json::to_string(&row.sites).map_err(|_| StatusCode::BAD_REQUEST)?;
        sqlx::query("INSERT INTO endpoint_health(endpoint_id,latency_ms,speed_mbps,exit_ip,pass_count,fail_count,sites,last_ok,checked_at)
            VALUES ($1,$2,$3::float8,$4,$5,$6,$7::text::jsonb,$8,coalesce($9::text::timestamptz, now()))
            ON CONFLICT(endpoint_id) DO UPDATE SET
            latency_ms=excluded.latency_ms,speed_mbps=excluded.speed_mbps,exit_ip=excluded.exit_ip,
            pass_count=excluded.pass_count,fail_count=excluded.fail_count,sites=excluded.sites,last_ok=excluded.last_ok,checked_at=excluded.checked_at")
            .bind(&row.endpoint).bind(row.latency_ms).bind(row.speed_mbps).bind(&row.exit_ip).bind(row.pass).bind(row.fail).bind(sites)
            .bind(row.last_ok).bind(&row.observed_at)
            .execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    }
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok(())
}

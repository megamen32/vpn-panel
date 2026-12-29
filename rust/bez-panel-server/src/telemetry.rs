use super::{health::valid_key, Store, UNAVAILABLE};
use axum::{
    extract::{FromRequest, Path, Query, Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder};
use std::collections::HashMap;
type Reply = Result<Response, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
fn timestamp(s: &str) -> bool {
    s.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(s).is_ok()
}
fn length(s: &str, n: usize) -> bool {
    !s.is_empty() && s.encode_utf16().count() <= n
}
fn network(wire: &str) -> Option<&'static str> {
    match wire {
        "4g" => Some("external-mobile"),
        "wifi" => Some("external-wireless"),
        "wire-external" => Some("external-wired"),
        "unknown" => Some("external-unknown"),
        "wire-internal" => Some("lan"),
        _ => None,
    }
}
fn valid(name: &str, s: &str) -> bool {
    match name {
        "networkClass" => matches!(
            s,
            "lan" | "external-wired" | "external-wireless" | "external-mobile" | "external-unknown"
        ),
        "client" => matches!(s, "xray" | "sing-box" | "smartdns"),
        "accessMethod" => matches!(s, "http-proxy" | "socks-proxy" | "smart-http" | "dns"),
        "wireMethod" => network(s).is_some(),
        "hostRole" => matches!(
            s,
            "server-44" | "server-88" | "server-100" | "mac" | "android"
        ),
        "profile" => matches!(s, "quick" | "health" | "benchmark"),
        "status" => matches!(s, "running" | "passed" | "degraded" | "failed" | "error"),
        "type" => matches!(
            s,
            "run_started"
                | "endpoint_started"
                | "stage_started"
                | "stage_finished"
                | "endpoint_finished"
                | "run_finished"
        ),
        "timestamp" | "from" | "to" => timestamp(s),
        "endpoint" => length(s, 200),
        _ => length(s, 100),
    }
}
fn valid_event(e: &Value, test_host: &str) -> bool {
    let t = &e["target"];
    let locality = match (t.get("executionHostAddress"), t.get("executionLocality")) {
        (None, None) => true,
        (Some(Value::String(address)), Some(Value::String(loc))) => {
            loc == if !test_host.is_empty() && address == test_host {
                "local"
            } else {
                "non-local"
            }
        }
        _ => false,
    };
    e["schemaVersion"] == 1
        && e["payload"].is_object()
        && locality
        && e["sequence"]
            .as_i64()
            .is_some_and(|n| (1..=i32::MAX as i64).contains(&n))
        && ["eventId", "runId", "type", "timestamp", "profile"]
            .iter()
            .all(|k| e[*k].as_str().is_some_and(|s| valid(k, s)))
        && ["endpoint", "stage"].iter().all(|k| {
            e.get(*k)
                .map_or(true, |v| v.as_str().is_some_and(|s| valid(k, s)))
        })
        && [
            "id",
            "client",
            "accessMethod",
            "wireMethod",
            "hostRole",
            "networkClass",
        ]
        .iter()
        .all(|k| t[*k].as_str().is_some_and(|s| valid(k, s)))
        && t["wireMethod"].as_str().and_then(network) == t["networkClass"].as_str()
}
fn outcome(summary: &Value) -> &'static str {
    let n = |k: &str| {
        summary[k]
            .as_i64()
            .or_else(|| summary[k].as_str()?.parse().ok())
            .unwrap_or(0)
    };
    if n("errors") > 0 {
        "error"
    } else if n("total") > 0 && n("total") == n("eligible") {
        "passed"
    } else if n("eligible") > 0 {
        "degraded"
    } else {
        "failed"
    }
}
fn allowed(path: &std::path::Path, root: &std::path::Path) -> bool {
    let relative = path.strip_prefix(root).unwrap_or(path);
    !relative
        .components()
        .any(|c| c == std::path::Component::ParentDir)
        && ["bench-results", "vpn-testing/results"].iter().any(|dir| {
            relative
                .strip_prefix(dir)
                .is_ok_and(|p| !p.as_os_str().is_empty())
        })
}
pub(super) async fn artifact(State(store): State<Store>, Path(run): Path<String>) -> Reply {
    if !length(&run, 100) {
        return Err(BAD);
    }
    let saved:Option<Option<String>>=sqlx::query_scalar("SELECT payload->>'artifactPath' FROM vpn_test_events WHERE run_id=$1 AND payload ? 'artifactPath' ORDER BY sequence DESC LIMIT 1").bind(run).fetch_optional(&store.db).await.map_err(|_|UNAVAILABLE)?;
    let missing =
        |message: &str| (StatusCode::NOT_FOUND, Json(json!({"error":message}))).into_response();
    let Some(name) = saved.flatten().filter(|s| !s.is_empty()) else {
        return Ok(missing("artifact not found"));
    };
    let denied = || {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"artifact path is outside allowed roots"})),
        )
            .into_response()
    };
    let path = store.results.join(name);
    if !allowed(&path, &store.results) {
        return Ok(denied());
    }
    let Ok(real) = tokio::fs::canonicalize(path).await else {
        return Ok(missing("artifact file is unavailable"));
    };
    if !allowed(&real, &store.results) {
        return Ok(denied());
    }
    match tokio::fs::read_to_string(real).await {
        Ok(file) => json_response(file),
        Err(_) => Ok(missing("artifact file is unavailable")),
    }
}
fn artifact_url(run: &str, payload: &Value, root: &std::path::Path) -> Option<String> {
    if let Some(url) = payload["artifactUrl"].as_str() {
        return Some(url.to_owned());
    }
    let path = std::path::Path::new(payload["artifactPath"].as_str()?);
    if !allowed(path, root) {
        return None;
    }
    let id = run
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect::<String>();
    Some(format!("/api/admin/vpn-tests/runs/{id}/artifact"))
}
pub(super) async fn ingest(State(store): State<Store>, req: Request) -> Reply {
    if ![store.health_key.as_deref(), store.mac_key.as_deref()]
        .into_iter()
        .any(|key| valid_key(req.headers(), key))
    {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    }
    let Json(e) = Json::<Value>::from_request(req, &())
        .await
        .map_err(|_| BAD)?;
    if !valid_event(&e, &store.site.test_host) {
        return Ok((BAD,Json(json!({"error":"invalid telemetry event","detail":"invalid fields or inconsistent target dimensions"}))).into_response());
    }
    let mut tx = store.db.begin().await.map_err(|_| UNAVAILABLE)?;
    let run = e["runId"].as_str().ok_or(BAD)?;
    let finished = e["type"] == "run_finished";
    let payload = &e["payload"];
    let inserted=sqlx::query("WITH i AS (SELECT $1::text::jsonb e) INSERT INTO vpn_test_events(event_id,run_id,sequence,event_timestamp,event_type,profile,target_id,client,access_method,wire_method,host_role,network_class,endpoint_id,stage,payload)
        SELECT e->>'eventId',e->>'runId',(e->>'sequence')::int,(e->>'timestamp')::timestamptz,e->>'type',e->>'profile',e#>>'{target,id}',e#>>'{target,client}',e#>>'{target,accessMethod}',e#>>'{target,wireMethod}',e#>>'{target,hostRole}',e#>>'{target,networkClass}',e->>'endpoint',e->>'stage',jsonb_build_object('target',e->'target') || (e->'payload') FROM i ON CONFLICT DO NOTHING")
        .bind(e.to_string()).execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?.rows_affected();
    if inserted > 0 {
        let summary = if !finished {
            json!({})
        } else if payload["summary"].is_object() {
            payload["summary"].clone()
        } else {
            let (total,eligible,errors):(i64,i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE (payload->>'eligible')::boolean),count(*) FILTER(WHERE payload ? 'error') FROM vpn_test_events WHERE run_id=$1 AND event_type='endpoint_finished'").bind(run).fetch_one(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
            json!({"total":total,"eligible":eligible,"errors":errors})
        };
        sqlx::query("INSERT INTO vpn_test_runs(run_id,profile,target_id,client,access_method,wire_method,host_role,network_class,engine,status,summary,artifact_url,started_at,finished_at,last_event_at)
            SELECT run_id,profile,target_id,client,access_method,wire_method,host_role,network_class,$2,$3,$4::text::jsonb,$5,event_timestamp,CASE WHEN $6 THEN event_timestamp END,event_timestamp FROM vpn_test_events WHERE event_id=$1
            ON CONFLICT(run_id) DO UPDATE SET client=excluded.client,access_method=excluded.access_method,wire_method=excluded.wire_method,host_role=excluded.host_role,
            engine=coalesce(excluded.engine,vpn_test_runs.engine),artifact_url=coalesce(excluded.artifact_url,vpn_test_runs.artifact_url),
            status=CASE WHEN $6 THEN excluded.status ELSE vpn_test_runs.status END,summary=CASE WHEN $6 THEN excluded.summary ELSE vpn_test_runs.summary END,
            finished_at=CASE WHEN $6 THEN excluded.finished_at ELSE vpn_test_runs.finished_at END,last_event_at=greatest(vpn_test_runs.last_event_at,excluded.last_event_at)")
            .bind(e["eventId"].as_str()).bind(payload["engine"].as_str()).bind(if finished{outcome(&summary)}else{"running"})
            .bind(summary.to_string()).bind(artifact_url(run,payload,&store.results)).bind(finished).execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    }
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"ok":true,"eventId":e["eventId"]})),
    )
        .into_response())
}
#[derive(serde::Deserialize)]
pub(super) struct Window {
    days: Option<i32>,
}

pub(super) async fn summary(
    State(store): State<Store>,
    Path(id): Path<String>,
    Query(window): Query<Window>,
) -> Reply {
    let days = window.days.unwrap_or(3);
    if !(1..=30).contains(&days) || !(1..=200).contains(&id.encode_utf16().count()) {
        return Err(BAD);
    }
    let body = sqlx::query_scalar(include_str!("endpoint_summary.sql"))
        .bind(id)
        .bind(days)
        .fetch_one(&store.db)
        .await
        .map_err(|_| UNAVAILABLE)?;
    json_response(body)
}

fn json_response(body: String) -> Reply {
    Ok((
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response())
}
pub(super) async fn runs(
    State(store): State<Store>,
    Query(filters): Query<HashMap<String, String>>,
) -> Reply {
    let integer = |key: &str, default: i64| {
        filters
            .get(key)
            .map_or(Ok(default), |s| s.parse::<i64>().map_err(|_| BAD))
    };
    let limit = integer("limit", 50)?;
    let offset = integer("offset", 0)?;
    if !(1..=200).contains(&limit) || offset < 0 {
        return Err(BAD);
    }
    let mut query = QueryBuilder::<Postgres>::new(
        "WITH rows AS (SELECT r.*,count(*) OVER() total_count FROM vpn_test_runs r WHERE true",
    );
    for (k, col) in [
        ("networkClass", "network_class"),
        ("client", "client"),
        ("accessMethod", "access_method"),
        ("wireMethod", "wire_method"),
        ("hostRole", "host_role"),
        ("target", "target_id"),
        ("profile", "profile"),
        ("status", "status"),
        ("from", "started_at"),
        ("to", "started_at"),
        ("endpoint", "endpoint_id"),
    ] {
        if let Some(value) = filters.get(k) {
            if !valid(k, value) {
                return Err(BAD);
            }
            query.push(" AND ");
            match k {
                "endpoint" => {
                    query.push("EXISTS(SELECT 1 FROM vpn_test_events e WHERE e.run_id=r.run_id AND e.endpoint_id=").push_bind(value).push(")");
                }
                "from" | "to" => {
                    query
                        .push(if k == "from" {
                            "r.started_at >= "
                        } else {
                            "r.started_at <= "
                        })
                        .push_bind(value)
                        .push("::text::timestamptz");
                }
                _ => {
                    query.push("r.").push(col).push("=").push_bind(value);
                }
            }
        }
    }
    query.push(" ORDER BY started_at DESC LIMIT ").push_bind(limit).push(" OFFSET ").push_bind(offset)
        .push(") SELECT json_build_object('runs',coalesce(json_agg(to_jsonb(rows)-'total_count' ORDER BY started_at DESC),'[]'),'total',coalesce(max(total_count),0))::text FROM rows");
    json_response(
        query
            .build_query_scalar()
            .fetch_one(&store.db)
            .await
            .map_err(|_| UNAVAILABLE)?,
    )
}
pub(super) async fn events(State(store): State<Store>, Path(run): Path<String>) -> Reply {
    if !length(&run, 100) {
        return Err(BAD);
    }
    json_response(sqlx::query_scalar("SELECT json_build_object('runId',$1::text,'events',coalesce(json_agg(e ORDER BY sequence),'[]'))::text FROM vpn_test_events e WHERE run_id=$1").bind(run).fetch_one(&store.db).await.map_err(|_|UNAVAILABLE)?)
}

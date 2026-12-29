use super::{dns, UNAVAILABLE};
use axum::{
    http::{HeaderMap, StatusCode},
    response::Redirect,
    Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    time::SystemTime,
};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
type Result<T> = std::result::Result<T, StatusCode>;
type Targets = BTreeMap<String, Value>;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Draft {
    schema_version: u8,
    updated_at: String,
    description: String,
    services: Vec<Service>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Service {
    id: String,
    label: String,
    enabled: Option<bool>,
    probe_url: Option<String>,
    work_in: String,
    route_to: Route,
    domains: Vec<Domain>,
}
#[derive(Deserialize)]
struct Domain {
    r#match: String,
    value: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Route {
    #[serde(rename = "direct")]
    Direct {},
    #[serde(rename = "vps-pool")]
    Pool {
        #[serde(rename = "allowedVpsIds")]
        ids: Vec<String>,
        #[serde(rename = "onNoHealthyTarget")]
        fallback: String,
    },
}
pub(super) fn timestamp(s: &str) -> Result<i64> {
    DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_rfc3339(&format!("{s}T00:00:00Z")))
        .map(|d| d.timestamp_millis())
        .map_err(|_| BAD)
}
fn valid_domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|p| {
            (1..=63).contains(&p.len())
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub(super) fn valid_draft(doc: &Value) -> bool {
    parse_draft(doc).is_ok()
}
fn parse_draft(doc: &Value) -> Result<Draft> {
    let d: Draft = serde_json::from_value(doc.clone()).map_err(|_| BAD)?;
    timestamp(&d.updated_at)?;
    if d.schema_version != 2 || d.description.trim().is_empty() {
        return Err(BAD);
    }
    let mut names = HashSet::new();
    let mut rules = HashSet::new();
    for s in &d.services {
        if !names.insert(&s.id)
            || !s.id.split('-').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
            || s.label.trim().is_empty()
            || s.domains.is_empty()
            || !matches!(s.work_in.as_str(), "both" | "lan-only" | "external")
            || s.probe_url
                .as_ref()
                .is_some_and(|p| !url::Url::parse(p).is_ok_and(|u| u.scheme() == "https"))
        {
            return Err(BAD);
        }
        for r in &s.domains {
            if !matches!(r.r#match.as_str(), "suffix" | "exact")
                || !valid_domain(&r.value)
                || !rules.insert((&r.r#match, &r.value))
            {
                return Err(BAD);
            }
        }
        if let Route::Pool { ids, fallback } = &s.route_to {
            if ids.is_empty()
                || ids.iter().collect::<HashSet<_>>().len() != ids.len()
                || !matches!(fallback.as_str(), "servfail" | "direct")
            {
                return Err(BAD);
            }
        }
    }
    Ok(d)
}
fn validate(doc: &Value, targets: &Targets) -> Result<Draft> {
    let d = parse_draft(doc)?;
    for s in &d.services {
        if let Route::Pool { ids, .. } = &s.route_to {
            for id in ids {
                let cap = targets.get(id).ok_or(BAD)?;
                if (s.work_in != "lan-only" && cap["publicDnsEdge"] != true)
                    || (s.work_in != "external"
                        && (cap["lanEgress"] != true
                            || cap["lanBalancerTag"]
                                .as_str()
                                .unwrap_or_default()
                                .is_empty()))
                {
                    return Err(BAD);
                }
            }
        }
    }
    Ok(d)
}
fn reason(
    s: &Service,
    r: &Domain,
    scope: &str,
    active: &str,
    targets: &Targets,
) -> Option<&'static str> {
    let Route::Pool { ids, fallback } = &s.route_to else {
        return None;
    };
    if s.work_in == "external" {
        Some("external-only-pool-unavailable")
    } else if fallback == "direct" {
        Some("direct-fallback-unavailable")
    } else if ids.len() > 1 {
        Some("multi-vps-selector-unavailable")
    } else if scope == "lan" && r.r#match == "exact" {
        Some("lan-exact-proxy-unrepresentable")
    } else if scope == "external"
        && ids[0] != active
        && targets[&ids[0]]["dedicatedPublicDnsProfile"] != "vusa"
    {
        Some("public-target-not-active")
    } else {
        None
    }
}
fn plan(d: &Draft, targets: &Targets, active: &str) -> Value {
    let mut diagnostics = Vec::new();
    let mut count = 0;
    for s in d.services.iter().filter(|s| s.enabled != Some(false)) {
        count += s.domains.len();
        for r in &s.domains {
            for scope in ["lan", "external"] {
                if (scope == "lan" && s.work_in == "external")
                    || (scope == "external" && s.work_in == "lan-only")
                {
                    continue;
                }
                if let Some(code) = reason(s, r, scope, active, targets) {
                    let suffix = r.r#match == "suffix";
                    diagnostics.push((
                        (
                            scope != "lan",
                            suffix,
                            Reverse(if suffix { r.value.len() } else { 0 }),
                            &r.value,
                            &s.id,
                        ),
                        json!({"serviceId":s.id,"scope":scope,"domain":r.value,"code":code}),
                    ));
                }
            }
        }
    }
    diagnostics.sort_by(|a, b| a.0.cmp(&b.0));
    let ready = diagnostics.is_empty();
    json!({"schemaVersion":1,"draftRevision":d.updated_at,"activePublicDnsEdgeId":active,"status":if ready{"ready"}else{"blocked"},"routeCount":if ready{count}else{0},"diagnostics":diagnostics.into_iter().map(|(_,v)|v).collect::<Vec<_>>()})
}
pub(super) fn legacy(v: Value) -> Result<Value> {
    let services = v["services"]
        .as_array()
        .ok_or(BAD)?
        .iter()
        .map(|row| {
            let (scope, target) = match row["route"].as_str() {
                Some("local-proxy") => ("lan-only", "vpn2"),
                Some("proxy") => ("both", "vpn2"),
                Some("vusa-proxy") => ("both", "vusa"),
                Some("monitor") => ("lan-only", ""),
                _ => return Err(BAD),
            };
            let mut s = row.clone();
            s.as_object_mut().ok_or(BAD)?.remove("route");
            s["enabled"] = json!(true);
            s["workIn"] = json!(scope);
            s["routeTo"] = if target.is_empty() {
                json!({"kind":"direct"})
            } else {
                json!({"kind":"vps-pool","allowedVpsIds":[target],"onNoHealthyTarget":"servfail"})
            };
            s["domains"] = Value::Array(
                row["domains"]
                    .as_array()
                    .ok_or(BAD)?
                    .iter()
                    .map(|x| json!({"match":"suffix","value":x}))
                    .collect(),
            );
            Ok(s)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(
        json!({"schemaVersion":2,"description":v["description"],"updatedAt":v["updatedAt"],"services":services}),
    )
}
pub(super) fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key).map(PathBuf::from).unwrap_or_else(|| {
        let plan = std::env::var_os("VPN_PANEL_TEST_PLAN")
            .map(PathBuf::from)
            .unwrap_or_default();
        plan.parent()
            .and_then(Path::parent)
            .unwrap_or(Path::new("."))
            .join(default)
    })
}
pub(super) async fn load(path: &Path) -> Result<Option<Value>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| UNAVAILABLE),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(UNAVAILABLE),
    }
}
pub(super) fn draft_path() -> PathBuf {
    path("VPN_PANEL_SERVICE_CATALOG", "data/service-catalog.json")
}
async fn read(file: &Path) -> Result<(Value, Targets, String)> {
    let doc = match load(file).await? {
        Some(d) => d,
        None => legacy(
            load(&path(
                "VPN_PANEL_RESTRICTED_SERVICES_CATALOG",
                "vpn-testing/restricted-services.json",
            ))
            .await?
            .ok_or(UNAVAILABLE)?,
        )?,
    };
    let infra = load(&path(
        "VPN_PANEL_INFRA_CONFIG",
        "private/infrastructure.json",
    ))
    .await?
    .ok_or(UNAVAILABLE)?;
    let mut targets: Targets = infra["smartEdgePresets"]
        .as_object()
        .ok_or(UNAVAILABLE)?
        .iter()
        .map(|(k, v)| (k.clone(), v["capabilities"].clone()))
        .collect();
    if let Some(custom) = load(&path(
        "VPN_PANEL_SMART_EDGE_TARGETS",
        "data/smart-edge-targets.json",
    ))
    .await?
    {
        for t in custom
            .as_array()
            .or_else(|| custom["targets"].as_array())
            .ok_or(UNAVAILABLE)?
        {
            if let Some(c) = t.get("capabilities") {
                targets.insert(t["id"].as_str().ok_or(UNAVAILABLE)?.to_owned(), c.clone());
            }
        }
    }
    let state = load(&path(
        "VPN_PANEL_SMART_EDGE_STATE",
        "data/smart-edge-state.json",
    ))
    .await?
    .unwrap_or_default();
    let active = state["activeEdgeId"].as_str().unwrap_or("vusa");
    Ok((doc, targets, active.to_owned()))
}
pub(super) async fn preview() -> Result<Json<Value>> {
    let (doc, targets, active) = read(&draft_path()).await?;
    Ok(Json(plan(&validate(&doc, &targets)?, &targets, &active)))
}
fn update(
    mut doc: Value,
    fields: Vec<(String, String)>,
    targets: &Targets,
    now: i64,
) -> Result<Value> {
    let values = |key: &str| {
        fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    let scalar = |key: &str| match values(key).as_slice() {
        [s] if !s.trim().is_empty() => Ok(*s),
        _ => Err(BAD),
    };
    let checked = |key: &str| {
        values(key)
            .iter()
            .any(|s| matches!(*s, "on" | "true" | "1"))
    };
    let old = validate(&doc, targets)?;
    if scalar("revision")? != old.updated_at {
        return Err(StatusCode::CONFLICT);
    }
    let id = scalar("serviceId")?;
    let s = doc["services"]
        .as_array_mut()
        .ok_or(BAD)?
        .iter_mut()
        .find(|s| s["id"] == id)
        .ok_or(BAD)?;
    s["workIn"] = json!(match (checked("workInLan"), checked("workInExternal")) {
        (true, true) => "both",
        (true, false) => "lan-only",
        (false, true) => "external",
        _ => return Err(BAD),
    });
    s["enabled"] = json!(checked("enabled"));
    s["routeTo"] = match scalar("routeKind")? {
        "direct" => json!({"kind":"direct"}),
        "vps-pool" => {
            json!({"kind":"vps-pool","allowedVpsIds":values("allowedVpsIds"),"onNoHealthyTarget":s["routeTo"]["onNoHealthyTarget"].as_str().unwrap_or("servfail")})
        }
        _ => return Err(BAD),
    };
    let next = now.max(timestamp(&old.updated_at)? + 1);
    doc["updatedAt"] = json!(DateTime::from_timestamp_millis(next)
        .ok_or(BAD)?
        .to_rfc3339_opts(SecondsFormat::Millis, true));
    validate(&doc, targets)?;
    Ok(doc)
}
pub(super) async fn edit(headers: HeaderMap, body: axum::body::Bytes) -> Result<Redirect> {
    let fields = match headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
    {
        Some("application/x-www-form-urlencoded") => {
            url::form_urlencoded::parse(&body).into_owned().collect()
        }
        Some("application/json") => {
            let obj: serde_json::Map<String, Value> =
                serde_json::from_slice(&body).map_err(|_| BAD)?;
            let mut fields = Vec::new();
            for (k, v) in obj {
                match v {
                    Value::Array(a) if k == "allowedVpsIds" => {
                        for id in a {
                            fields.push((k.clone(), id.as_str().ok_or(BAD)?.to_owned()))
                        }
                    }
                    Value::Bool(b) => fields.push((k, b.to_string())),
                    Value::String(s) => fields.push((k, s)),
                    _ => return Err(BAD),
                }
            }
            fields
        }
        _ => return Err(BAD),
    };
    let file = draft_path();
    let _guard = dns::lock(file.clone()).await?;
    let (doc, targets, _) = read(&file).await?;
    let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    dns::save(file, update(doc, fields, &targets, now)?).await?;
    Ok(Redirect::to("/admin/smart-dns#service-catalog"))
}

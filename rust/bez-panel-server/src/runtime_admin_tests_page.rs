//! Opt-in active read-only test center; existing admin and telemetry roles.
//! No probe execution, target writes, or database grants are created here.
use crate::{
    admin_test_plan::{project_plan, AdminTestPlan},
    admin_users_http::{admit_admin, AdminHealthService},
    admin_users_sqlx::SqlxAdminUsers,
    admin_write_request::{form_encoding, parse_form, public_origin, same_origin, FormEncoding},
    presentation::{
        admin_tests_active_html_with_speed, AdminTestEndpoint, AdminTestHealth,
        AdminTestMatrixDetails, AdminTestPurpose, AdminTestScore, AdminTestsDashboardView,
        AdminTestsView,
    },
    service_catalog_plan_http::{read_owned_json, read_startup_manifest},
    smart_dns_page_clock::RuntimeRestrictedSyntax,
    smart_dns_restricted_status::RestrictedStatusSyntax,
    subscription_sqlx_http::ranking::snapshots::{read_endpoint_scores, FullEndpointScore},
    test_plan_owner::{Error as WriteError, TestPlanOwner},
};
use axum::{
    body::Body,
    extract::{Path as RoutePath, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, patch},
    Router,
};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone)]
pub struct PageConfig {
    plan: PathBuf,
    order: BTreeSet<String>,
}
fn bad() -> io::Error {
    io::Error::other("invalid admin tests page authority")
}
fn approved_source(parent: &Path, v: &Value) -> io::Result<PathBuf> {
    let s = v
        .as_str()
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
        .ok_or_else(bad)?;
    let path = Path::new(s);
    let joined = if path.is_absolute() {
        path.to_owned()
    } else {
        if path.components().count() != 1 || matches!(s, "." | "..") {
            return Err(bad());
        }
        parent.join(path)
    };
    // Do not accept dot/dotdot/symlink aliases of a source owner.
    if joined.canonicalize().map_err(|_| bad())? != joined {
        return Err(bad());
    }
    Ok(joined)
}
impl PageConfig {
    pub fn load(path: &Path, active_account: Option<&Path>) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(bad());
        }
        let doc = read_startup_manifest(path).map_err(|_| bad())?;
        if doc.as_object().map(|o| o.len()) != Some(4)
            || doc["schemaVersion"] != 1
            || doc["timezone"] != "UTC"
        {
            return Err(bad());
        }
        let root = path.parent().ok_or_else(bad)?;
        let plan = approved_source(root, &doc["testPlanFile"])?;
        let account = approved_source(root, &doc["accountSettingsFile"])?;
        if active_account.is_some_and(|p| p != account.as_path()) {
            return Err(bad());
        }
        // Same startup snapshot as the existing account owner. The test
        // plan itself is read per request to reflect legacy enable changes.
        let order = read_order(&account).map_err(|_| bad())?;
        let c = Self { plan, order };
        c.plan().map_err(|_| bad())?;
        Ok(c)
    }
    fn plan(&self) -> Result<AdminTestPlan, ()> {
        project_plan(&read_owned_json(&self.plan, 1024 * 1024)?).map_err(|_| ())
    }
}
fn read_order(account: &Path) -> Result<BTreeSet<String>, ()> {
    let d = read_startup_manifest(account)?;
    if d.as_object().map(|o| o.len()) != Some(6)
        || d["schemaVersion"] != 1
        || d["locale"] != "node-ascii-v1"
    {
        return Err(());
    }
    let rows = d["builtInOrder"].as_array().ok_or(())?;
    let mut ids = BTreeSet::new();
    for row in rows {
        let id = row
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .ok_or(())?;
        if !ids.insert(id.to_owned()) {
            return Err(());
        }
    }
    Ok(ids)
}
#[derive(Clone)]
struct PageState {
    admin: SqlxAdminUsers,
    admin_pool: PgPool,
    telemetry: PgPool,
    config: PageConfig,
    writer: Option<Arc<TestPlanOwner>>,
    origin: String,
}
fn respond(status: StatusCode, body: &str, content_type: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body.to_owned()))
        .expect("fixed response")
}
fn unavailable() -> Response {
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        r#"{"error":"Internal Server Error"}"#,
        "application/json; charset=utf-8",
    )
}

pub fn mount(
    base: Router,
    admin: SqlxAdminUsers,
    pool: PgPool,
    telemetry: PgPool,
    config: PageConfig,
    write: bool,
    public_base: &str,
) -> io::Result<Router> {
    let writer = if write {
        Some(Arc::new(
            TestPlanOwner::open(&config.plan).map_err(crate::test_plan_owner::cli_error)?,
        ))
    } else {
        None
    };
    let origin = public_origin(public_base).ok_or_else(bad)?;
    let mut routes = Router::new()
        .route("/admin/tests", get(tests_page))
        .route("/admin/endpoints", get(endpoint_alias));
    if writer.is_some() {
        routes = routes.route(
            "/api/admin/endpoint-health/targets/:targetId",
            patch(target_patch),
        );
    }
    Ok(base.merge(routes.with_state(PageState {
        admin,
        admin_pool: pool,
        telemetry,
        config,
        writer,
        origin,
    })))
}
fn json_error(status: StatusCode, message: &str) -> Response {
    respond(
        status,
        &serde_json::json!({"error":message}).to_string(),
        "application/json; charset=utf-8",
    )
}
async fn target_patch(
    State(state): State<PageState>,
    RoutePath(id): RoutePath<String>,
    request: Request,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, request.headers()).await {
        return denial;
    }
    if !same_origin(request.headers(), &state.origin) {
        return json_error(StatusCode::FORBIDDEN, "invalid request origin");
    }
    let valid = || {
        json_error(
            StatusCode::BAD_REQUEST,
            "target ID and enabled state are required",
        )
    };
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        || form_encoding(request.headers()) != Some(FormEncoding::Json)
    {
        return valid();
    }
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), 64 * 1024).await else {
        return valid();
    };
    let Some(enabled) = parse_form(&bytes, FormEncoding::Json)
        .and_then(|v| v.get("enabled").and_then(Value::as_bool))
    else {
        return valid();
    };
    let Some(writer) = state.writer else {
        return unavailable();
    };
    let target = id.clone();
    match tokio::task::spawn_blocking(move || writer.set_enabled(&target, enabled)).await {
        Ok(Ok(reply)) => respond(
            StatusCode::OK,
            &reply.to_string(),
            "application/json; charset=utf-8",
        ),
        Ok(Err(WriteError::UnknownTarget)) => {
            json_error(StatusCode::NOT_FOUND, &format!("unknown test target: {id}"))
        }
        Ok(Err(WriteError::InvalidRequest)) => valid(),
        Ok(Err(WriteError::Conflict)) => {
            json_error(StatusCode::CONFLICT, "test plan changed or owner busy")
        }
        Ok(Err(WriteError::Uncertain)) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "test plan commit outcome unknown; refresh before retry",
        ),
        _ => unavailable(),
    }
}
async fn endpoint_alias(State(state): State<PageState>, headers: HeaderMap) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, "/admin/tests#current-endpoints")
        .body(Body::empty())
        .expect("fixed response")
}
struct Endpoint {
    id: String,
    label: String,
    kind: String,
    enabled: bool,
}
async fn endpoints(pool: &PgPool) -> Result<Vec<Endpoint>, ()> {
    sqlx::query("select id,label,kind,enabled from endpoints order by sort_order,id")
        .try_map(|r: sqlx::postgres::PgRow| {
            Ok(Endpoint {
                id: r.try_get("id")?,
                label: r.try_get("label")?,
                kind: r.try_get("kind")?,
                enabled: r.try_get("enabled")?,
            })
        })
        .fetch_all(pool)
        .await
        .map_err(|_| ())
}
struct Health {
    id: String,
    passed: u32,
    failed: u32,
    time: Option<i64>,
    display: Option<String>,
    labels: Vec<String>,
    sites: Vec<bool>,
    latency: Option<f64>,
    speed: Option<String>,
}
fn utc_date(value: &str) -> Option<(i64, String)> {
    if value.len() != 24 || !value.ends_with('Z') || !value.is_ascii() {
        return None;
    }
    let ms = RuntimeRestrictedSyntax.timestamp_ms(value)?;
    Some((
        ms,
        format!(
            "{}/{}/{}, {}",
            &value[8..10],
            &value[5..7],
            &value[0..4],
            &value[11..16]
        ),
    ))
}

fn project_health(row: &Value) -> Result<Health, ()> {
    let id = row["endpoint_id"].as_str().ok_or(())?.to_owned();
    let passed = u32::try_from(row["pass_count"].as_u64().ok_or(())?).map_err(|_| ())?;
    let failed = u32::try_from(row["fail_count"].as_u64().ok_or(())?).map_err(|_| ())?;
    let (time, display) = if row["checked_at"].is_null() {
        (None, None)
    } else {
        let (ms, shown) = utc_date(row["checked_at"].as_str().ok_or(())?).ok_or(())?;
        (Some(ms), Some(shown))
    };
    let mut labels = Vec::new();
    let mut sites = Vec::new();
    for site in row["sites"].as_array().ok_or(())? {
        let ok = site["ok"].as_bool().ok_or(())?;
        sites.push(ok);
        if !ok {
            if let Some(label) = site["label"]
                .as_str()
                .filter(|v| !v.is_empty())
                .or_else(|| site["code"].as_str())
            {
                labels.push(label.to_owned())
            }
        }
    }
    let speed = row["speed_mbps"].as_str().map(str::to_owned);
    if speed
        .as_ref()
        .is_some_and(|v| v.parse::<f64>().ok().filter(|f| f.is_finite()).is_none())
    {
        return Err(());
    }
    Ok(Health {
        id,
        passed,
        failed,
        time,
        display,
        labels,
        sites,
        latency: row["latency_ms"].as_f64(),
        speed,
    })
}
fn render(
    ep: &[Endpoint],
    health: &[Health],
    score: &[FullEndpointScore],
    plan: &AdminTestPlan,
    order: &BTreeSet<String>,
    now: i64,
) -> Result<String, ()> {
    let endpoints: Vec<_> = ep
        .iter()
        .map(|e| AdminTestEndpoint {
            id: &e.id,
            enabled: e.enabled,
        })
        .collect();
    let labels: Vec<Vec<&str>> = health
        .iter()
        .map(|h| h.labels.iter().map(String::as_str).collect())
        .collect();
    let states: Vec<_> = health
        .iter()
        .zip(&labels)
        .map(|(h, l)| AdminTestHealth {
            endpoint_id: &h.id,
            passed: h.passed,
            failed: h.failed,
            checked_at_ms: h.time,
            failed_labels: l,
        })
        .collect();
    let by_id: BTreeMap<_, _> = health.iter().map(|h| (h.id.as_str(), h)).collect();
    let matrix: Vec<_> = ep
        .iter()
        .map(|e| {
            let h = by_id.get(e.id.as_str());
            AdminTestMatrixDetails {
                endpoint_id: &e.id,
                label: &e.label,
                kind: &e.kind,
                purpose: if order.contains(&e.id) {
                    AdminTestPurpose::UserRelay
                } else {
                    AdminTestPurpose::DiagnosticFallback
                },
                latency_ms: h.and_then(|h| h.latency),
                speed_mbps: None,
                site_passes: h.map_or(&[][..], |h| h.sites.as_slice()),
                checked_at_display: h.and_then(|h| h.display.as_deref()),
            }
        })
        .collect();
    let raw: BTreeMap<_, _> = health
        .iter()
        .filter_map(|h| h.speed.as_deref().map(|s| (h.id.as_str(), s)))
        .collect();
    let latest = health
        .iter()
        .filter_map(|h| h.time.zip(h.display.as_deref()))
        .max_by_key(|(ms, _)| *ms)
        .map(|(_, s)| s);
    let scores: Vec<_> = score
        .iter()
        .map(|v| AdminTestScore {
            endpoint_id: &v.endpoint_id,
            score: v.score,
            passed: v.passed,
            effective_observations: v.effective_observations,
            endpoint_failures: v.endpoint_failures,
            runner_errors: v.runner_errors,
            telegram_median_ms: v.telegram_median_ms,
        })
        .collect();
    admin_tests_active_html_with_speed(
        AdminTestsDashboardView {
            tests: AdminTestsView {
                endpoints: &endpoints,
                health: &states,
                now_ms: now,
            },
            matrix: &matrix,
            latest_check_display: latest,
        },
        plan,
        &scores,
        &raw,
    )
    .map_err(|_| ())
}
async fn load(state: &PageState) -> Result<String, ()> {
    let plan = state.config.plan()?;
    let (ep, health, scores) = tokio::try_join!(
        endpoints(&state.admin_pool),
        state.admin.endpoint_health(),
        async {
            read_endpoint_scores(&state.telemetry, 3)
                .await
                .map_err(|_| ())
        }
    )?;
    let health = health
        .iter()
        .map(project_health)
        .collect::<Result<Vec<_>, _>>()?;
    let (_, now) = crate::runtime_delivery::current_observation().ok_or(())?;
    render(&ep, &health, &scores, &plan, &state.config.order, now)
}
async fn tests_page(State(state): State<PageState>, headers: HeaderMap) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    match load(&state).await {
        Ok(html) => respond(StatusCode::OK, &html, "text/html; charset=utf-8"),
        Err(()) => unavailable(),
    }
}

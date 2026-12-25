//! Candidate HTTP coordinator over a real local fixture child, not mounted
//! production owner. Existing session/origin admission precedes mutation.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{public_origin, same_origin},
    probe_runner_fixture::{execute_for_store, Fixture, FixtureScenario, ProbeLeaseStore},
    probe_runner_owner::{LeaseState, LogRing, ProbeError, ProbeRequest},
    runtime_delivery::current_utc_millis,
};
use axum::{
    body::Body,
    extract::{RawQuery, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Router,
};
use futures_util::stream;
use serde_json::{json, Value};
use std::{
    convert::Infallible,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};

struct Live {
    lease: u64,
    started_at: String,
    logs: Mutex<LogRing>,
    done: Mutex<Option<i32>>,
    failed: AtomicBool,
}
struct Owner {
    fixture: Arc<dyn ProbeLeaseStore>,
    scenario: FixtureScenario,
    current: Mutex<Option<Arc<Live>>>,
}
#[derive(Clone)]
struct HttpState<A> {
    admin: A,
    origin: String,
    owner: Arc<Owner>,
}
#[derive(Clone, Copy, Debug)]
enum Fault {
    Conflict(Option<u32>),
    Unavailable,
}
fn unavailable() -> Response {
    json_reply(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error":"probe owner reconciliation required"}),
    )
}
fn json_reply(status: StatusCode, payload: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(payload.to_string()))
        .expect("static response")
}
fn fault_reply(fault: Fault) -> Response {
    match fault {
        Fault::Conflict(Some(pid)) => json_reply(
            StatusCode::CONFLICT,
            json!({"error":"Probe already running","pid":pid}),
        ),
        Fault::Conflict(None) => json_reply(
            StatusCode::CONFLICT,
            json!({"error":"Probe already running"}),
        ),
        Fault::Unavailable => unavailable(),
    }
}
impl Owner {
    fn start(&self, request: ProbeRequest) -> Result<u32, Fault> {
        let mut current = self.current.lock().map_err(|_| Fault::Unavailable)?;
        let state = self.fixture.state().map_err(|_| Fault::Unavailable)?;
        let lease = match state {
            LeaseState::Idle => 1,
            LeaseState::Completed { lease, .. } => {
                lease.checked_add(1).ok_or(Fault::Unavailable)?
            }
            LeaseState::Running { lease, process, .. } => {
                if !current
                    .as_ref()
                    .is_some_and(|run| run.lease == lease && !run.failed.load(Ordering::Acquire))
                {
                    return Err(Fault::Unavailable);
                }
                return Err(Fault::Conflict(Some(process.pid())));
            }
            LeaseState::Prepared { .. } => {
                if current
                    .as_ref()
                    .is_some_and(|run| !run.failed.load(Ordering::Acquire))
                {
                    return Err(Fault::Conflict(None));
                }
                return Err(Fault::Unavailable);
            }
        };
        let started_at = current_utc_millis().ok_or(Fault::Unavailable)?;
        self.fixture
            .prepare(lease, request)
            .map_err(|_| Fault::Unavailable)?;
        let live = Arc::new(Live {
            lease,
            started_at,
            logs: Mutex::new(LogRing::default()),
            done: Mutex::new(None),
            failed: AtomicBool::new(false),
        });
        *current = Some(live.clone());
        drop(current);
        let fixture = self.fixture.clone();
        let scenario = self.scenario;
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = live.clone();
        if thread::Builder::new()
            .name("probe-fixture-owner".into())
            .spawn(move || {
                let result = execute_for_store(
                    &*fixture,
                    lease,
                    request,
                    scenario,
                    &worker.logs,
                    move |pid| {
                        let _ = sender.send(pid);
                    },
                );
                match result {
                    Ok((_, code)) => {
                        if let Ok(mut done) = worker.done.lock() {
                            *done = Some(code)
                        } else {
                            worker.failed.store(true, Ordering::Release)
                        }
                    }
                    Err(_) => worker.failed.store(true, Ordering::Release),
                }
            })
            .is_err()
        {
            live.failed.store(true, Ordering::Release);
            return Err(Fault::Unavailable);
        }
        match receiver.recv_timeout(Duration::from_secs(2)) {
            Ok(pid) => Ok(pid),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                live.failed.store(true, Ordering::Release);
                Err(Fault::Unavailable)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Err(Fault::Unavailable),
        }
    }
    fn status(&self) -> Result<Value, Fault> {
        let state = self.fixture.state().map_err(|_| Fault::Unavailable)?;
        match state {
            LeaseState::Idle | LeaseState::Completed { .. } => Ok(json!({"status":"idle"})),
            LeaseState::Prepared { .. } => Err(Fault::Unavailable),
            LeaseState::Running { lease, process, .. } => {
                let current = self.current.lock().map_err(|_| Fault::Unavailable)?;
                let live = current
                    .as_ref()
                    .filter(|run| run.lease == lease && !run.failed.load(Ordering::Acquire))
                    .ok_or(Fault::Unavailable)?;
                let count = live.logs.lock().map_err(|_| Fault::Unavailable)?.len();
                Ok(
                    json!({"status":"running","pid":process.pid(),"started_at":live.started_at,"log_count":count}),
                )
            }
        }
    }
    fn logs(&self) -> Result<Option<Arc<Live>>, Fault> {
        let current = self.current.lock().map_err(|_| Fault::Unavailable)?;
        let state = self.fixture.state().map_err(|_| Fault::Unavailable)?;
        match state {
            LeaseState::Idle => Ok(None),
            LeaseState::Completed { .. } if current.is_none() => Ok(None),
            LeaseState::Completed { lease, .. } | LeaseState::Running { lease, .. } => current
                .as_ref()
                .filter(|run| run.lease == lease && !run.failed.load(Ordering::Acquire))
                .cloned()
                .map(Some)
                .ok_or(Fault::Unavailable),
            LeaseState::Prepared { .. } => Err(Fault::Unavailable),
        }
    }
}
/// Fresh disposable fixture only; no main.rs registration, path argument,
/// remote program or production account mutation.
pub fn mount_probe_fixture<A: AdminUsersService>(
    base: Router,
    admin: A,
    public_base: &str,
    scenario: FixtureScenario,
) -> io::Result<Router> {
    let error = || io::Error::other("probe fixture unavailable");
    mount_with_store(
        base,
        admin,
        public_base,
        Arc::new(Fixture::new().map_err(|_| error())?),
        scenario,
    )
}
/// Explicit persistent synthetic fixture only; no real probe script.
pub fn mount_persistent_probe_fixture<A: AdminUsersService>(
    base: Router,
    admin: A,
    public_base: &str,
    path: &std::path::Path,
) -> io::Result<Router> {
    let owner = crate::probe_persistent_fixture::PersistentFixture::open(path)
        .map_err(|_| io::Error::other("persistent probe fixture unavailable"))?;
    mount_with_store(
        base,
        admin,
        public_base,
        Arc::new(owner),
        FixtureScenario::Hold,
    )
}
fn mount_with_store<A: AdminUsersService>(
    base: Router,
    admin: A,
    public_base: &str,
    fixture: Arc<dyn ProbeLeaseStore>,
    scenario: FixtureScenario,
) -> io::Result<Router> {
    let error = || io::Error::other("probe fixture unavailable");
    let origin = public_origin(public_base).ok_or_else(error)?;
    let owner = Arc::new(Owner {
        fixture,
        scenario,
        current: Mutex::new(None),
    });
    Ok(base.merge(
        Router::new()
            .route("/api/admin/probe/run", post(run::<A>))
            .route("/api/admin/probe/status", get(status::<A>))
            .route("/api/admin/probe/logs", get(logs::<A>))
            .with_state(HttpState {
                admin,
                origin,
                owner,
            }),
    ))
}
fn request(query: Option<&str>) -> Result<ProbeRequest, ProbeError> {
    let mut node = None;
    let mut engine = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match name.as_ref() {
            "node" => {
                if node.replace(value).is_some() {
                    return Err(ProbeError::InvalidNode);
                }
            }
            "engine" => {
                if engine.replace(value).is_some() {
                    return Err(ProbeError::InvalidEngine);
                }
            }
            _ => {}
        }
    }
    ProbeRequest::from_query(node.as_deref(), engine.as_deref())
}
async fn run<A: AdminUsersService>(
    State(state): State<HttpState<A>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(response) = admit_admin(&state.admin, &headers).await {
        return response;
    }
    if !same_origin(&headers, &state.origin) {
        return json_reply(
            StatusCode::FORBIDDEN,
            json!({"error":"invalid request origin"}),
        );
    }
    let request = match request(query.as_deref()) {
        Ok(value) => value,
        Err(ProbeError::InvalidNode) => {
            return json_reply(StatusCode::BAD_REQUEST, json!({"error":"Invalid node"}))
        }
        Err(_) => return json_reply(StatusCode::BAD_REQUEST, json!({"error":"Invalid engine"})),
    };
    match tokio::task::spawn_blocking(move || state.owner.start(request)).await {
        Ok(Ok(pid)) => json_reply(StatusCode::OK, json!({"status":"running","pid":pid})),
        Ok(Err(fault)) => fault_reply(fault),
        Err(_) => unavailable(),
    }
}
async fn status<A: AdminUsersService>(
    State(state): State<HttpState<A>>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = admit_admin(&state.admin, &headers).await {
        return response;
    }
    match tokio::task::spawn_blocking(move || state.owner.status()).await {
        Ok(Ok(value)) => json_reply(StatusCode::OK, value),
        _ => unavailable(),
    }
}
struct Cursor {
    run: Option<Arc<Live>>,
    sequence: u64,
    initial: bool,
    finished: bool,
}
async fn next_event(mut cursor: Cursor) -> Option<(Result<Event, Infallible>, Cursor)> {
    if cursor.finished {
        return None;
    }
    loop {
        let Some(run) = &cursor.run else {
            cursor.finished = true;
            return Some((
                Ok(Event::default().data(json!({"type":"done"}).to_string())),
                cursor,
            ));
        };
        let value = {
            match run.logs.lock() {
                Ok(logs) => {
                    let slice = logs.since(cursor.sequence);
                    if !slice.lines.is_empty() {
                        let kind = if cursor.initial { "init" } else { "logs" };
                        let mut value = json!({"type":kind,"logs":slice.lines.iter().map(|line|line.text.as_str()).collect::<Vec<_>>()});
                        if slice.dropped > 0 {
                            value["dropped"] = json!(slice.dropped)
                        }
                        cursor.sequence = slice.next_cursor;
                        cursor.initial = false;
                        Some(value)
                    } else {
                        None
                    }
                }
                Err(_) => {
                    cursor.finished = true;
                    Some(json!({"type":"done","status":"reconcile_required"}))
                }
            }
        };
        if let Some(value) = value {
            return Some((Ok(Event::default().data(value.to_string())), cursor));
        }
        let terminal = run.done.lock().ok().and_then(|done| *done);
        if let Some(code) = terminal {
            // Worker publishes completion only after log append; a terminal
            // observation can race the first log read, so flush any new
            // lines before emitting done.
            if run
                .logs
                .lock()
                .ok()
                .is_some_and(|logs| logs.since(cursor.sequence).next_cursor > cursor.sequence)
            {
                continue;
            }
            cursor.finished = true;
            return Some((
                Ok(Event::default().data(json!({"type":"done","status":code}).to_string())),
                cursor,
            ));
        }
        if run.failed.load(Ordering::Acquire) {
            cursor.finished = true;
            return Some((
                Ok(Event::default()
                    .data(json!({"type":"done","status":"reconcile_required"}).to_string())),
                cursor,
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn logs<A: AdminUsersService>(
    State(state): State<HttpState<A>>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = admit_admin(&state.admin, &headers).await {
        return response;
    }
    let run = match tokio::task::spawn_blocking(move || state.owner.logs()).await {
        Ok(Ok(run)) => run,
        _ => return unavailable(),
    };
    let stream = stream::unfold(
        Cursor {
            run,
            sequence: 0,
            initial: true,
            finished: false,
        },
        next_event,
    );
    let mut response = Sse::new(stream).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    response
        .headers_mut()
        .insert("x-accel-buffering", header::HeaderValue::from_static("no"));
    response
}

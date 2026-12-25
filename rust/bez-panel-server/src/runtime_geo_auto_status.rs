//! Shared GeoAuto display provider for admin status and dashboard.
//! The fixed service is queried only after admin admission.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    geo_auto_moscow::{load_system_moscow, MoscowZone},
    geo_auto_status::{self, Failure},
    geo_auto_transport::{fetch_owner, DEADLINE},
};
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde_json::Value;
use std::{
    io,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Clone)]
pub struct GeoAutoProvider {
    zone: Arc<MoscowZone>,
}
impl GeoAutoProvider {
    pub fn from_system() -> io::Result<Self> {
        Ok(Self {
            zone: Arc::new(load_system_moscow()?),
        })
    }
    pub async fn read_display(&self) -> Value {
        let start = Instant::now();
        let task = tokio::task::spawn_blocking(move || {
            let remain = DEADLINE
                .checked_sub(start.elapsed())
                .filter(|v| !v.is_zero())
                .ok_or(Failure::Timeout)?;
            fetch_owner(remain)
        });
        let result = match tokio::time::timeout(DEADLINE, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(Failure::Unreachable),
            Err(_) => Err(Failure::Timeout),
        };
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as f64 / 1000.0,
            Err(e) => -(e.duration().as_millis() as f64 / 1000.0),
        };
        geo_auto_status::display(result.as_ref().map_err(|e| *e), now, |t| {
            self.zone.format(t)
        })
    }
}
#[derive(Clone)]
struct StatusState<A> {
    admin: A,
    provider: GeoAutoProvider,
}
pub fn mount<A: AdminUsersService>(base: Router, admin: A, provider: GeoAutoProvider) -> Router {
    base.merge(
        Router::new()
            .route("/api/admin/geo-auto/status", get(status::<A>))
            .with_state(StatusState { admin, provider }),
    )
}
async fn status<A: AdminUsersService>(
    State(state): State<StatusState<A>>,
    headers: HeaderMap,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    let display = state.provider.read_display().await;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        display.to_string(),
    )
        .into_response()
}

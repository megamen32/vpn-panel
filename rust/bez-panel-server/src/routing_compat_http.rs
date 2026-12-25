//! Legacy Xray policy URLs are redirects only; no policy effect or second owner.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{public_origin, same_origin},
};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde_json::json;
#[derive(Clone)]
struct CompatState<A> {
    admin: A,
    origin: String,
}
pub fn xray_policy_compat_router<A: AdminUsersService>(
    admin: A,
    base_origin: &str,
) -> Result<Router, ()> {
    let origin = public_origin(base_origin).ok_or(())?;
    Ok(Router::new()
        .route("/admin/xray-policy", get(get_legacy::<A>))
        .route("/api/admin/xray-policy", post(post_legacy::<A>))
        .with_state(CompatState { admin, origin }))
}
fn redirect(status: StatusCode, location: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .expect("static redirect")
}
async fn get_legacy<A: AdminUsersService>(
    State(state): State<CompatState<A>>,
    headers: HeaderMap,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    redirect(StatusCode::FOUND, "/admin/smart-dns#smart-dns-check")
}
async fn post_legacy<A: AdminUsersService>(
    State(state): State<CompatState<A>>,
    headers: HeaderMap,
) -> Response {
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    if !same_origin(&headers, &state.origin) {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(
                json!({"error":"invalid request origin"}).to_string(),
            ))
            .expect("static denial");
    }
    redirect(StatusCode::SEE_OTHER, "/admin/smart-dns")
}

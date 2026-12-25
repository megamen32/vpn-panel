//! Native SmartDNS user client mutation, explicit separate scoped role.
use crate::{
    account_lifecycle::canonical_account_id,
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{form_encoding, parse_form, public_origin, same_origin},
    smart_dns_client_mutation::{parse_toggle, Mutation, Outcome, SmartDnsWriter},
};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::json;
use sqlx::PgPool;
use std::{io, sync::Arc};
#[derive(Clone)]
struct ClientState<A> {
    admin: A,
    writer: Arc<SmartDnsWriter>,
    origin: String,
}
pub async fn mount<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    let writer = Arc::new(SmartDnsWriter::admit(writer).await?);
    let origin = public_origin(public_base)
        .ok_or_else(|| io::Error::other("invalid SmartDNS mutation origin"))?;
    Ok(base.merge(
        Router::new()
            .route(
                "/api/admin/users/:id/smart-dns/generate",
                post(generate_http::<A>),
            )
            .route(
                "/api/admin/users/:id/smart-dns/toggle",
                post(toggle_http::<A>),
            )
            .with_state(ClientState {
                admin,
                writer,
                origin,
            }),
    ))
}
fn error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(json!({"error":message}).to_string()))
        .expect("static response")
}
fn unconfirmed() -> Response {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "SmartDNS mutation unavailable; verify account state",
    )
}
async fn apply<A: AdminUsersService>(s: &ClientState<A>, id: i64, mutation: Mutation) -> Response {
    match s.writer.apply(id, mutation).await {
        Ok(Outcome::Updated) => Response::builder()
            .status(StatusCode::FOUND)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::LOCATION, format!("/admin/users/{id}"))
            .body(Body::empty())
            .expect("validated account path"),
        Ok(Outcome::MissingUser) => error(StatusCode::NOT_FOUND, "not found"),
        Ok(Outcome::MissingClient) if matches!(mutation, Mutation::Toggle(_)) => {
            error(StatusCode::NOT_FOUND, "smart dns client not found")
        }
        _ => unconfirmed(),
    }
}
async fn generate_http<A: AdminUsersService>(
    State(s): State<ClientState<A>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(r) = admit_admin(&s.admin, request.headers()).await {
        return r;
    }
    if !same_origin(request.headers(), &s.origin) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(id) = canonical_account_id(&id).filter(|n| n.to_string() == id) else {
        return error(StatusCode::BAD_REQUEST, "invalid user id");
    };
    let mut entropy = [0u8; 24];
    if getrandom::getrandom(&mut entropy).is_err() {
        return unconfirmed();
    }
    apply(&s, id, Mutation::Generate(entropy)).await
}
async fn toggle_http<A: AdminUsersService>(
    State(s): State<ClientState<A>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(r) = admit_admin(&s.admin, request.headers()).await {
        return r;
    }
    if !same_origin(request.headers(), &s.origin) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(id) = canonical_account_id(&id).filter(|n| n.to_string() == id) else {
        return error(StatusCode::BAD_REQUEST, "invalid user id");
    };
    let Some(enc) = form_encoding(request.headers()) else {
        return error(StatusCode::BAD_REQUEST, "invalid SmartDNS toggle");
    };
    let Some(enabled) = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .ok()
        .and_then(|b| parse_form(&b, enc))
        .as_ref()
        .and_then(parse_toggle)
    else {
        return error(StatusCode::BAD_REQUEST, "invalid SmartDNS toggle");
    };
    apply(&s, id, Mutation::Toggle(enabled)).await
}

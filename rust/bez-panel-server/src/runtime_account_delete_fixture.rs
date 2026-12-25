//! Fixture-only native account deletion HTTP. No external provider cleanup.
use crate::{
    account_delete_fixture::{strict_target, DeleteFixtureOwner, DeleteResult},
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{public_origin, same_origin},
};
use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::delete,
    Router,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{io, sync::Arc};
#[derive(Clone)]
struct DeleteState<A> {
    admin: A,
    owner: Arc<DeleteFixtureOwner>,
    origin: String,
}
pub async fn mount<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    let owner = Arc::new(DeleteFixtureOwner::admit(writer).await?);
    let origin = public_origin(public_base)
        .ok_or_else(|| io::Error::other("invalid account delete origin"))?;
    Ok(base.merge(
        Router::new()
            .route("/api/admin/users/:id", delete(delete_http::<A>))
            .with_state(DeleteState {
                admin,
                owner,
                origin,
            }),
    ))
}
fn reply(status: StatusCode, body: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(body.to_string()))
        .expect("static response")
}
async fn delete_http<A: AdminUsersService>(
    State(s): State<DeleteState<A>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(r) = admit_admin(&s.admin, request.headers()).await {
        return r;
    }
    if !same_origin(request.headers(), &s.origin) {
        return reply(StatusCode::FORBIDDEN, json!({"error":"forbidden"}));
    }
    let Some(id) = strict_target(&id) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid user id"}));
    };
    match s.owner.delete(id).await {
        DeleteResult::Committed => reply(StatusCode::OK, json!({"ok":true})),
        DeleteResult::RolledBack => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"account deletion rolled back"}),
        ),
        DeleteResult::Unconfirmed => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"account deletion unconfirmed; verify state before retry"}),
        ),
    }
}

//! Explicit native account create/rotate routes with separate least-privilege owners.
use crate::{
    account_lifecycle::{canonical_account_id, parse_create, prepare_create, token_from_entropy},
    account_lifecycle_role::{qualify, OwnerKind},
    account_lifecycle_sqlx::{create, rotate, ResultState},
    admin_users_http::{admit_admin, AdminUsersService},
    admin_write_request::{form_encoding, parse_form, public_origin, same_origin},
};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{io, sync::Arc};
use tokio::sync::Semaphore;

#[derive(Clone)]
struct CreateState<A> {
    admin: A,
    pool: PgPool,
    origin: String,
    workers: Arc<Semaphore>,
}
#[derive(Clone)]
struct RotateState<A> {
    admin: A,
    pool: PgPool,
    origin: String,
}
pub async fn mount_create<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    qualify(&writer, OwnerKind::Create).await?;
    let origin =
        public_origin(public_base).ok_or_else(|| io::Error::other("invalid lifecycle origin"))?;
    Ok(base.merge(
        Router::new()
            .route("/api/admin/users", post(create_http::<A>))
            .with_state(CreateState {
                admin,
                pool: writer,
                origin,
                workers: Arc::new(Semaphore::new(1)),
            }),
    ))
}
pub async fn mount_rotate<A: AdminUsersService>(
    base: Router,
    admin: A,
    writer: PgPool,
    public_base: &str,
) -> io::Result<Router> {
    qualify(&writer, OwnerKind::Rotate).await?;
    let origin =
        public_origin(public_base).ok_or_else(|| io::Error::other("invalid lifecycle origin"))?;
    Ok(base.merge(
        Router::new()
            .route("/api/admin/users/:id/rotate-token", post(rotate_http::<A>))
            .with_state(RotateState {
                admin,
                pool: writer,
                origin,
            }),
    ))
}
fn error(status: StatusCode, message: &str) -> Response {
    json_response(status, json!({"error":message}))
}
fn json_response(status: StatusCode, v: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(v.to_string()))
        .expect("static response")
}
fn redirect() -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::LOCATION, "/admin")
        .body(Body::empty())
        .expect("static response")
}
fn failure<T>(result: ResultState<T>) -> Response {
    match result {
        ResultState::NotFound => error(StatusCode::NOT_FOUND, "user not found"),
        ResultState::Conflict => error(StatusCode::CONFLICT, "account lifecycle conflict"),
        ResultState::Unavailable => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "account lifecycle unavailable",
        ),
        ResultState::CommitUnknown => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "account lifecycle result unconfirmed; reconcile before retry",
        ),
        ResultState::Committed(_) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
        }
    }
}
async fn create_http<A: AdminUsersService>(
    State(state): State<CreateState<A>>,
    request: Request,
) -> Response {
    if let Err(r) = admit_admin(&state.admin, request.headers()).await {
        return r;
    }
    if !same_origin(request.headers(), &state.origin) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(encoding) = form_encoding(request.headers()) else {
        return error(StatusCode::BAD_REQUEST, "invalid account creation");
    };
    let body = match to_bytes(request.into_body(), 1024 * 1024)
        .await
        .ok()
        .and_then(|b| parse_form(&b, encoding))
    {
        Some(v) => v,
        None => return error(StatusCode::BAD_REQUEST, "invalid account creation"),
    };
    let input = match parse_create(&body) {
        Ok(v) => v,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid account creation"),
    };
    let guard = match state.workers.clone().try_acquire_owned() {
        Ok(v) => v,
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "account creation busy"),
    };
    let prepared = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let mut salt = [0u8; 16];
        let mut token = [0u8; 32];
        let mut uuid = [0u8; 16];
        getrandom::getrandom(&mut salt).ok()?;
        getrandom::getrandom(&mut token).ok()?;
        if input.xray_uuid.is_none() {
            getrandom::getrandom(&mut uuid).ok()?
        }
        prepare_create(input, salt, token, uuid).ok()
    })
    .await;
    let p = match prepared {
        Ok(Some(v)) => v,
        _ => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "account lifecycle unavailable",
            )
        }
    };
    match create(&state.pool, p).await {
        ResultState::Committed(()) => redirect(),
        err => failure(err),
    }
}
async fn rotate_http<A: AdminUsersService>(
    State(state): State<RotateState<A>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(r) = admit_admin(&state.admin, request.headers()).await {
        return r;
    }
    if !same_origin(request.headers(), &state.origin) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(id) = canonical_account_id(&id) else {
        return error(StatusCode::BAD_REQUEST, "invalid user id");
    };
    let mut entropy = [0u8; 32];
    if getrandom::getrandom(&mut entropy).is_err() {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "account lifecycle unavailable",
        );
    }
    match rotate(&state.pool, id, token_from_entropy(entropy)).await {
        ResultState::Committed(token) => json_response(StatusCode::OK, json!({"token":token})),
        err => failure(err),
    }
}

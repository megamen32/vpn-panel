//! Any person may share site rules: their computer sends them here, and those
//! who know the ID of the person take them from here.
use super::*;
use crate::sessions::{shared_policies as shared, Store};
use axum::{body::Bytes, extract::Path, http::header};
use bez_platform::policy::follow::{author_name, AuthorId};
use sqlx::PgPool;

/// The account behind the key of a client.
async fn account(store: &Store, token: &str) -> Result<Option<i64>, StatusCode> {
    if token.is_empty() {
        return Ok(None);
    }
    let fixed = store
        .mac_key
        .as_ref()
        .is_some_and(|k| bool::from(k.as_bytes().ct_eq(token.as_bytes())));
    let query = if fixed {
        let login = std::env::var("BEZ_FIXED_CLIENT_LOGIN").map_err(|_| UNAVAILABLE)?;
        sqlx::query_scalar("SELECT id FROM accounts WHERE login=$1 AND enabled").bind(login)
    } else {
        sqlx::query_scalar("SELECT a.id FROM subscription_tokens s JOIN vpn_clients v ON v.id=s.client_id JOIN accounts a ON a.id=v.account_id WHERE s.token=$1 AND s.enabled AND v.enabled AND a.enabled")
            .bind(token.to_owned())
    };
    query
        .fetch_optional(&store.db)
        .await
        .map_err(|_| UNAVAILABLE)
}
fn refuse(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({"error":error}))).into_response()
}
fn stranger() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer realm=\"BezVPN\"")],
        Json(json!({"error":"unauthorized"})),
    )
        .into_response()
}

/// What a client learns about its own sharing together with the policy.
pub(super) async fn own(store: &Store, token: &str) -> Result<Value, StatusCode> {
    let Some(account) = account(store, token).await? else {
        return Ok(Value::Null);
    };
    let db: &PgPool = &store.db;
    Ok(json!({
        "id":shared::own_id(db, account).await?,
        "active":shared::active(db, account).await?,
    }))
}

/// Whose rules this installation offers to those who follow nobody:
/// `VPN_PANEL_DEFAULT_AUTHOR` is an ID like any other.
pub(super) fn default_author() -> Option<AuthorId> {
    let id = std::env::var("VPN_PANEL_DEFAULT_AUTHOR").ok()?;
    AuthorId::read(&id)
}

/// Knowing the ID is the permission: there are 60 random bits in it.
pub(super) async fn read(
    State(ctx): State<Arc<Context>>,
    Path(id): Path<String>,
) -> Result<Response, StatusCode> {
    let found = match AuthorId::read(&id) {
        Some(id) => shared::read(&ctx.store.db, &id).await?,
        None => None,
    };
    Ok(match found {
        Some(publication) => Json(publication).into_response(),
        None => refuse(StatusCode::NOT_FOUND, "unknown author"),
    })
}

pub(super) async fn share(
    State(ctx): State<Arc<Context>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let token = crate::runtime::bearer(&headers).unwrap_or("");
    let Some(account) = account(&ctx.store, token).await? else {
        return Ok(stranger());
    };
    let body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    let base = &ctx.catalog.publication;
    let Some(policy) = recommendations::accepted(base, &body["sites"], &body["groups"]) else {
        return Ok(refuse(StatusCode::BAD_REQUEST, "invalid shared policy"));
    };
    let name = body["name"].as_str().and_then(author_name);
    let id = shared::keep(&ctx.store.db, account, name.as_deref(), Some(&policy)).await?;
    Ok(Json(json!({"id":id,"active":true})).into_response())
}

pub(super) async fn withdraw(
    State(ctx): State<Arc<Context>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let token = crate::runtime::bearer(&headers).unwrap_or("");
    let Some(account) = account(&ctx.store, token).await? else {
        return Ok(stranger());
    };
    let id = shared::keep(&ctx.store.db, account, None, None).await?;
    Ok(Json(json!({"id":id,"active":false})).into_response())
}

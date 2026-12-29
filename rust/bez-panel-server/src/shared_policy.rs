//! The owner's computer sends its site rules here. Every other client receives
//! them as recommendations, and its own settings stay above them.
use super::*;
use crate::sessions::Store;
use axum::{body::Bytes, http::header};

/// Whose computer may change the recommendations. Without a separate setting
/// this is the login of the operator's own computers.
fn owner() -> Option<String> {
    ["BEZ_SHARED_POLICY_LOGIN", "BEZ_FIXED_CLIENT_LOGIN"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
}
async fn login(store: &Store, token: &str) -> Result<Option<String>, StatusCode> {
    if token.is_empty() {
        return Ok(None);
    }
    if store
        .mac_key
        .as_ref()
        .is_some_and(|k| bool::from(k.as_bytes().ct_eq(token.as_bytes())))
    {
        return Ok(std::env::var("BEZ_FIXED_CLIENT_LOGIN").ok());
    }
    sqlx::query_scalar("SELECT a.login FROM subscription_tokens s JOIN vpn_clients v ON v.id=s.client_id JOIN accounts a ON a.id=v.account_id WHERE s.token=$1 AND s.enabled AND v.enabled AND a.enabled")
        .bind(token)
        .fetch_optional(&store.db)
        .await
        .map_err(|_| UNAVAILABLE)
}
pub(super) async fn allowed(store: &Store, token: &str) -> Result<bool, StatusCode> {
    let Some(owner) = owner() else {
        return Ok(false);
    };
    Ok(login(store, token)
        .await?
        .is_some_and(|login| login == owner))
}
pub(super) async fn submit(
    State(ctx): State<Arc<Context>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let refuse = |status: StatusCode, error: &str| {
        Ok((status, Json(json!({"error":error}))).into_response())
    };
    let token = crate::runtime::bearer(&headers).unwrap_or("");
    if login(&ctx.store, token).await?.is_none() {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"BezVPN\"")],
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    }
    if !allowed(&ctx.store, token).await? {
        return refuse(StatusCode::FORBIDDEN, "not the owner");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid shared policy");
    };
    let today: String = sqlx::query_scalar("SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD')")
        .fetch_one(&ctx.store.db)
        .await
        .map_err(|_| UNAVAILABLE)?;
    match recommendations::share(&ctx.catalog.publication, &today, &body)
        .await
        .map_err(|_| UNAVAILABLE)?
    {
        recommendations::Shared::Invalid => {
            refuse(StatusCode::BAD_REQUEST, "invalid shared policy")
        }
        recommendations::Shared::Saved(revision) => {
            Ok(Json(json!({"revision":revision,"changed":true})).into_response())
        }
        recommendations::Shared::Unchanged(revision) => {
            Ok(Json(json!({"revision":revision,"changed":false})).into_response())
        }
    }
}

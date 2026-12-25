//! Explicit HTTP boundary for the managed Apple Smart DNS profile.
use super::{content_disposition, mobileconfig_for_account, Mode, CACHE_CONTROL, CONTENT_TYPE};
use crate::subscription_happ_json::http::optional_query_value;
use axum::{
    extract::{rejection::PathRejection, Path, RawQuery, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::{future::Future, sync::Arc};

pub struct AccountIdentity {
    pub account_id: String,
    pub login: String,
}

pub struct SmartDnsClient {
    pub client_id: String,
    pub enabled: bool,
}

pub trait MobileconfigHttpPorts: Send + Sync + 'static {
    fn find_account(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<AccountIdentity>, ()>> + Send;
    fn find_smart_dns(
        &self,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<SmartDnsClient>, ()>> + Send;
}

fn reply(status: StatusCode, mime: &'static str, body: impl IntoResponse) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, CACHE_CONTROL),
            (header::CONTENT_TYPE, mime),
        ],
        body,
    )
        .into_response()
}

fn error(status: StatusCode, message: &'static str) -> Response {
    reply(
        status,
        "application/json; charset=utf-8",
        serde_json::json!({"error":message}).to_string(),
    )
}

fn missing(message: &'static str) -> Response {
    reply(
        StatusCode::NOT_FOUND,
        crate::subscription_plain::CONTENT_TYPE,
        message,
    )
}

async fn get_profile<P: MobileconfigHttpPorts>(
    State(ports): State<Arc<P>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
) -> Response {
    let Ok(Path(token)) = path else {
        return error(StatusCode::BAD_REQUEST, "Bad Request");
    };
    let Some(mode) = optional_query_value(query.as_deref(), "mode")
        .ok()
        .and_then(|mode| Mode::from_query(mode.as_deref()))
    else {
        return error(StatusCode::BAD_REQUEST, "Invalid mode");
    };
    let account = match ports.find_account(&token).await {
        Ok(Some(account)) => account,
        Ok(None) => return missing(crate::subscription_plain::NOT_FOUND),
        Err(()) => return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    let client = match ports.find_smart_dns(&account.account_id).await {
        Ok(Some(client)) if client.enabled => client,
        Ok(_) => return missing("smart dns profile not found"),
        Err(()) => return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    let filename = HeaderValue::try_from(content_disposition(&account.login));
    let Ok(filename) = filename else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    };
    let body = mobileconfig_for_account(mode, &account.login, &client.client_id);
    let mut response = reply(StatusCode::OK, CONTENT_TYPE, body);
    response
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, filename);
    response
}

/// Mount only with the approved admission and account-scoped DNS adapters.
pub fn mobileconfig_subscription_router<P: MobileconfigHttpPorts>(ports: P) -> Router {
    mobileconfig_subscription_router_shared(Arc::new(ports))
}

pub(crate) fn mobileconfig_subscription_router_shared<P: MobileconfigHttpPorts>(
    ports: Arc<P>,
) -> Router {
    Router::new()
        .route(
            "/sub/:token/smart-dns.mobileconfig",
            get(get_profile::<P>).fallback(|| async { error(StatusCode::NOT_FOUND, "Not Found") }),
        )
        .with_state(ports)
}

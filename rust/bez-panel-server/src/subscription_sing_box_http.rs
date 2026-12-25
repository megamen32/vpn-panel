//! Explicit HTTP adapter for an authorized sing-box subscription.
use super::{
    standard_sing_box_subscription, Mode, PreparedEndpoint, SerializationError, ShapeError,
};
use crate::subscription_happ_json::http::{optional_query_value, request_fields};
use axum::{
    extract::{rejection::PathRejection, Path, RawQuery, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc};

pub struct PreparedSubscription<'a> {
    pub endpoints: Vec<PreparedEndpoint<'a, Value>>,
    pub public_base_url: &'a str,
}

pub trait SingBoxHttpPorts: Send + Sync + 'static {
    type Bundle: Send + Sync;
    fn find_bundle(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<Self::Bundle>, ()>> + Send;
    fn capture_hwid(
        &self,
        bundle: &Self::Bundle,
        allowed_headers: &HeaderMap,
    ) -> impl Future<Output = Result<(), ()>> + Send;
    /// Reuse the existing ordering, endpoint conversion and automatic status.
    /// No raw request headers or credential-bearing URL reach this adapter.
    fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
    ) -> impl Future<Output = Result<PreparedSubscription<'a>, ()>> + Send;
}

fn reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn error(status: StatusCode, message: &'static str) -> Response {
    reply(status, json!({"error":message}))
}

async fn get_sing_box<P: SingBoxHttpPorts>(
    State(ports): State<Arc<P>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(token)) = path else {
        return error(StatusCode::BAD_REQUEST, "Bad Request");
    };
    let Ok(mode) = optional_query_value(query.as_deref(), "mode")
        .and_then(|mode| Mode::from_query(mode.as_deref()).map_err(|_| ()))
    else {
        return error(StatusCode::BAD_REQUEST, "Invalid mode");
    };
    let bundle = match ports.find_bundle(&token).await {
        Ok(Some(bundle)) => bundle,
        Ok(None) => return error(StatusCode::NOT_FOUND, crate::subscription_plain::NOT_FOUND),
        Err(()) => return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    let _ = ports.capture_hwid(&bundle, &request_fields(&headers)).await;
    let Ok(prepared) = ports.prepare(&bundle).await else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    };
    match standard_sing_box_subscription(prepared.endpoints, mode, prepared.public_base_url) {
        Ok(body) => reply(StatusCode::OK, body),
        Err(SerializationError::Shape(ShapeError::NoCompatibleEndpoints)) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "client has no sing-box compatible endpoints",
        ),
        Err(SerializationError::Shape(ShapeError::MissingPanelUrl)) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the RU sing-box mode needs the public base URL of the panel",
        ),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    }
}

pub fn sing_box_subscription_router<P: SingBoxHttpPorts>(ports: P) -> Router {
    sing_box_subscription_router_shared(Arc::new(ports))
}

pub(crate) fn sing_box_subscription_router_shared<P: SingBoxHttpPorts>(ports: Arc<P>) -> Router {
    Router::new()
        .route(
            "/sub/:token/sing-box",
            get(get_sing_box::<P>).fallback(|| async { error(StatusCode::NOT_FOUND, "Not Found") }),
        )
        .with_state(ports)
}

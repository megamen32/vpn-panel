//! Explicit Happ JSON request boundary. The owner supplies the same admitted
//! bundle, metadata and policy preparation adapters as the panel. Nothing in
//! this module is mounted in production or allowed to log token-bearing URLs.
use super::{happ_json_document, ManualProfile, PreparedAuto};
use axum::{
    extract::{rejection::PathRejection, Path, RawQuery, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc};

const METADATA: &[&str] = &[
    "profile-title",
    "profile-update-interval",
    "routing-enable",
    "routing",
    "providerid",
    "announce",
];
const DEVICE_FIELDS: &[&str] = &[
    "hwid",
    "device-name",
    "device-model",
    "os-version",
    "app-version",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QualityTarget {
    #[default]
    AllNetworks,
    ExternalMac,
    ExternalWirelessAndroid,
    LanServer44,
}

pub trait HappJsonHttpPorts: Send + Sync + 'static {
    type Bundle: Send + Sync;

    fn find_bundle(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<Self::Bundle>, ()>> + Send;
    fn metadata(&self, bundle: &Self::Bundle)
        -> impl Future<Output = Result<HeaderMap, ()>> + Send;
    fn capture_hwid(
        &self,
        bundle: &Self::Bundle,
        headers: &HeaderMap,
    ) -> impl Future<Output = Result<(), ()>> + Send;
    /// Prepare ranked routes and approved policy for only this admitted bundle.
    fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
        target: QualityTarget,
    ) -> impl Future<Output = Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()>> + Send;
}

fn form_component(encoded: &str) -> Option<String> {
    let mut input = encoded.bytes();
    let mut data = Vec::with_capacity(encoded.len());
    fn digit(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    while let Some(b) = input.next() {
        data.push(match b {
            b'+' => b' ',
            b'%' => (digit(input.next()?)? << 4) | digit(input.next()?)?,
            _ => b,
        });
    }
    String::from_utf8(data).ok()
}

pub(crate) fn optional_query_value(
    query: Option<&str>,
    parameter: &str,
) -> Result<Option<String>, ()> {
    let mut matching = query
        .unwrap_or_default()
        .split('&')
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .filter(|(k, _)| form_component(k).as_deref() == Some(parameter));
    let Some((_, value)) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(());
    }
    form_component(value).map(Some).ok_or(())
}

fn quality_target(query: Option<&str>) -> Result<QualityTarget, ()> {
    let Some(value) = optional_query_value(query, "target")? else {
        return Ok(QualityTarget::AllNetworks);
    };
    match value.as_str() {
        "external-mac" => Ok(QualityTarget::ExternalMac),
        "external-wireless-android" => Ok(QualityTarget::ExternalWirelessAndroid),
        "lan-server44" => Ok(QualityTarget::LanServer44),
        _ => Err(()),
    }
}

pub(crate) fn request_fields(source: &HeaderMap) -> HeaderMap {
    DEVICE_FIELDS
        .iter()
        .filter_map(|&name| {
            let value = source.get(name).filter(|v| v.to_str().is_ok())?;
            Some((header::HeaderName::from_static(name), value.clone()))
        })
        .collect()
}

fn reply(status: StatusCode, body: Value, metadata: Option<&HeaderMap>) -> Response {
    let mut response = (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        ],
        body.to_string(),
    )
        .into_response();
    if let Some(headers) = metadata {
        for &name in METADATA {
            for value in headers.get_all(name).iter() {
                response
                    .headers_mut()
                    .append(header::HeaderName::from_static(name), value.clone());
            }
        }
    }
    response
}

fn fail(status: StatusCode, message: &str, headers: Option<&HeaderMap>) -> Response {
    reply(status, json!({"error":message}), headers)
}

async fn get_happ_json<P: HappJsonHttpPorts>(
    State(ports): State<Arc<P>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(Path(token)) = path else {
        return fail(StatusCode::BAD_REQUEST, "Bad Request", None);
    };
    let Ok(target) = quality_target(query.as_deref()) else {
        return fail(StatusCode::BAD_REQUEST, "Invalid target", None);
    };
    let bundle = match ports.find_bundle(&token).await {
        Ok(Some(bundle)) => bundle,
        Ok(None) => {
            return fail(
                StatusCode::NOT_FOUND,
                super::super::subscription_plain::NOT_FOUND,
                None,
            )
        }
        Err(()) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                None,
            )
        }
    };
    let Ok(metadata) = ports.metadata(&bundle).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            None,
        );
    };
    let _ = ports.capture_hwid(&bundle, &request_fields(&headers)).await;
    let Ok((auto, manual)) = ports.prepare(&bundle, target).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            Some(&metadata),
        );
    };
    match happ_json_document(auto, manual) {
        Ok(documents) => reply(StatusCode::OK, Value::Array(documents), Some(&metadata)),
        Err(message) => fail(StatusCode::INTERNAL_SERVER_ERROR, message, Some(&metadata)),
    }
}

/// Mount explicitly at the candidate boundary; this function never builds a
/// pool, creates credentials, or mutates the shipped application router.
pub fn happ_json_subscription_router<P: HappJsonHttpPorts>(ports: P) -> Router {
    happ_json_subscription_router_shared(Arc::new(ports))
}

pub(crate) fn happ_json_subscription_router_shared<P: HappJsonHttpPorts>(ports: Arc<P>) -> Router {
    Router::new()
        .route(
            "/sub/:token/happ-json",
            get(get_happ_json::<P>)
                .fallback(|| async { fail(StatusCode::NOT_FOUND, "Not Found", None) }),
        )
        .with_state(ports)
}

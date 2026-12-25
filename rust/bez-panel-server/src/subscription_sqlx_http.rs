//! Explicit SQLx-backed subscription router factory. No binary or startup
//! config calls this factory; no logging middleware surrounds token URLs here.
#[path = "subscription_endpoint_ranking.rs"]
pub mod ranking;

use crate::subscription_sqlx::{ExistingScopePolicy, SqlxSubscriptionDriver};
use crate::{
    subscription_happ_json::{
        http::{happ_json_subscription_router_shared, HappJsonHttpPorts, QualityTarget},
        ManualProfile, PreparedAuto,
    },
    subscription_happ_text::{read_happ_text, HappTextPorts},
    subscription_mobileconfig::http::{
        mobileconfig_subscription_router_shared, AccountIdentity, MobileconfigHttpPorts,
        SmartDnsClient,
    },
    subscription_pg_port::{AccountDetails, PgAdmissionError, SubscriptionPgPort},
    subscription_plain::{
        read_plain_subscription, PlainReply, PlainSubscriptionPorts, CONTENT_TYPE, NOT_FOUND,
    },
    subscription_sing_box::http::{
        sing_box_subscription_router_shared, PreparedSubscription, SingBoxHttpPorts,
    },
    subscription_token::{resolve_serving_bundle, ScopedBundle},
    subscription_v2ray::read_v2ray_subscription,
};
use axum::{
    extract::{rejection::PathRejection, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use sqlx::PgPool;
use std::{future::Future, sync::Arc};

const SUBSCRIPTION_METADATA: &[&str] = &[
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

/// Only known legacy request fields can reach the existing capture adapter.
pub struct SubscriptionDeviceHeaders(HeaderMap);

impl SubscriptionDeviceHeaders {
    fn from_request(headers: &HeaderMap) -> Self {
        let mut selected = HeaderMap::new();
        for &name in DEVICE_FIELDS {
            if let Some(value) = headers.get(name).filter(|v| v.to_str().is_ok()) {
                selected.insert(name, value.clone());
            }
        }
        Self(selected)
    }

    pub fn fields(&self) -> &HeaderMap {
        &self.0
    }
}

/// The owner supplies adapters for existing metadata/device logic and the typed
/// endpoint renderer. No effect receives the raw subscription URL or token.
pub trait PlainSubscriptionHttpEffects<T>: Send + Sync {
    fn metadata(
        &self,
        details: &AccountDetails,
    ) -> impl Future<Output = Result<HeaderMap, ()>> + Send;
    fn capture_hwid(
        &self,
        details: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> impl Future<Output = Result<(), ()>> + Send;
    fn enabled(&self, endpoint: &T) -> bool;
    fn format_links(&self, details: &AccountDetails, endpoint: &T) -> Vec<String>;
}

/// Happ uses a second routing preference lookup after the shared metadata and
/// capture effects; this is not derived from the first metadata snapshot.
pub trait HappTextHttpEffects<T>: PlainSubscriptionHttpEffects<T> {
    fn routing_prefix(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<Option<String>, ()>> + Send;
}

/// Construct explicitly with a primary pool approved by the owner. This
/// factory cannot read environment config or configure a pool/TLS policy.
pub struct SqlxSubscriptionPorts<S, E> {
    store: SubscriptionPgPort<SqlxSubscriptionDriver<S>>,
    effects: E,
}

impl<S, E> SqlxSubscriptionPorts<S, E> {
    pub fn from_primary(pool: PgPool, scope: S, effects: E) -> Self {
        Self {
            store: SubscriptionPgPort(SqlxSubscriptionDriver::from_primary(pool, scope)),
            effects,
        }
    }
}

struct RequestPorts<'a, S, E> {
    ports: &'a SqlxSubscriptionPorts<S, E>,
    device: SubscriptionDeviceHeaders,
}

enum RequestFailure {
    Store,
    Metadata,
    Capture,
}

impl From<PgAdmissionError> for RequestFailure {
    fn from(_: PgAdmissionError) -> Self {
        Self::Store
    }
}

impl<S, E> PlainSubscriptionPorts for RequestPorts<'_, S, E>
where
    S: ExistingScopePolicy + Send,
    S::Endpoint: Sync,
    E: PlainSubscriptionHttpEffects<S::Endpoint>,
{
    type Bundle = ScopedBundle<AccountDetails, S::Endpoint>;
    type Endpoint = S::Endpoint;
    type Metadata = HeaderMap;
    type Error = RequestFailure;

    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, Self::Error> {
        resolve_serving_bundle(&self.ports.store, token)
            .await
            .map_err(Into::into)
    }

    async fn build_metadata(&self, bundle: &Self::Bundle) -> Result<HeaderMap, Self::Error> {
        self.ports
            .effects
            .metadata(&bundle.details)
            .await
            .map_err(|_| RequestFailure::Metadata)
    }

    async fn capture_hwid_best_effort(&self, bundle: &Self::Bundle) -> Result<(), Self::Error> {
        self.ports
            .effects
            .capture_hwid(&bundle.details, &self.device)
            .await
            .map_err(|_| RequestFailure::Capture)
    }

    fn endpoints<'b>(&self, bundle: &'b Self::Bundle) -> &'b [Self::Endpoint] {
        &bundle.endpoints
    }

    fn endpoint_enabled(&self, endpoint: &Self::Endpoint) -> bool {
        self.ports.effects.enabled(endpoint)
    }

    fn format_endpoint_links(
        &self,
        bundle: &Self::Bundle,
        endpoint: &Self::Endpoint,
    ) -> Vec<String> {
        self.ports.effects.format_links(&bundle.details, endpoint)
    }
}

impl<S, E> HappTextPorts for RequestPorts<'_, S, E>
where
    S: ExistingScopePolicy + Send,
    S::Endpoint: Sync,
    E: HappTextHttpEffects<S::Endpoint>,
{
    async fn routing_prefix(&self, bundle: &Self::Bundle) -> Result<Option<String>, Self::Error> {
        self.ports
            .effects
            .routing_prefix(&bundle.details)
            .await
            .map_err(|_| RequestFailure::Metadata)
    }
}

fn protected_response(
    status: StatusCode,
    content_type: &'static str,
    body: impl IntoResponse,
) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, content_type),
        ],
        body,
    )
        .into_response()
}

fn internal_error() -> Response {
    protected_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "application/json; charset=utf-8",
        r#"{"error":"Internal Server Error"}"#,
    )
}

async fn get_plain<S, E>(
    State(ports): State<Arc<SqlxSubscriptionPorts<S, E>>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: PlainSubscriptionHttpEffects<S::Endpoint> + 'static,
{
    let Ok(Path(token)) = path else {
        return protected_response(
            StatusCode::BAD_REQUEST,
            "application/json; charset=utf-8",
            r#"{"error":"Bad Request"}"#,
        );
    };
    let request = RequestPorts {
        ports: &ports,
        device: SubscriptionDeviceHeaders::from_request(&headers),
    };
    wire_reply(read_plain_subscription(&request, &token).await)
}

fn wire_reply(reply: Result<PlainReply<HeaderMap>, RequestFailure>) -> Response {
    match reply {
        Ok(PlainReply::NotFound) => {
            protected_response(StatusCode::NOT_FOUND, CONTENT_TYPE, NOT_FOUND)
        }
        Ok(PlainReply::Found { metadata, body }) => {
            let mut response = protected_response(StatusCode::OK, CONTENT_TYPE, body);
            for &name in SUBSCRIPTION_METADATA {
                for value in metadata.get_all(name).iter() {
                    response
                        .headers_mut()
                        .append(header::HeaderName::from_static(name), value.clone());
                }
            }
            response
        }
        Err(_) => internal_error(),
    }
}

#[derive(Clone, Copy)]
enum EncodedText {
    V2Ray,
    Happ,
}

async fn get_encoded<S, E>(
    state: State<Arc<SqlxSubscriptionPorts<S, E>>>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    format: EncodedText,
) -> Response
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: HappTextHttpEffects<S::Endpoint> + 'static,
{
    let State(ports) = state;
    let Ok(Path(token)) = path else {
        return protected_response(
            StatusCode::BAD_REQUEST,
            "application/json; charset=utf-8",
            r#"{"error":"Bad Request"}"#,
        );
    };
    let request = RequestPorts {
        ports: &ports,
        device: SubscriptionDeviceHeaders::from_request(&headers),
    };
    let reply = match format {
        EncodedText::V2Ray => read_v2ray_subscription(&request, &token).await,
        EncodedText::Happ => read_happ_text(&request, &token).await,
    };
    wire_reply(reply)
}

async fn method_not_found() -> Response {
    protected_response(
        StatusCode::NOT_FOUND,
        "application/json; charset=utf-8",
        r#"{"error":"Not Found"}"#,
    )
}

/// Explicit GET adapter; never mounted from the shipped router. Mount policy,
/// TLS/auth and URL scrubbing of any *outer* access logger belong to the owner.
/// Do not add a generic URL/debug logger to this router.
pub fn plain_subscription_router<S, E>(ports: SqlxSubscriptionPorts<S, E>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: PlainSubscriptionHttpEffects<S::Endpoint> + 'static,
{
    Router::new()
        .route(
            "/sub/:token/plain",
            get(get_plain::<S, E>).fallback(|| async {
                protected_response(
                    StatusCode::NOT_FOUND,
                    "application/json; charset=utf-8",
                    r#"{"error":"Not Found"}"#,
                )
            }),
        )
        .with_state(Arc::new(ports))
}

/// Detached ordinary pair. Do not mount Happ or any other candidate path.
pub(crate) fn plain_v2ray_subscription_router<S, E>(ports: SqlxSubscriptionPorts<S, E>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: HappTextHttpEffects<S::Endpoint> + 'static,
{
    Router::new()
        .route(
            "/sub/:token/plain",
            get(get_plain::<S, E>).fallback(method_not_found),
        )
        .route(
            "/sub/:token/v2ray",
            get(|state, path, headers| {
                get_encoded::<S, E>(state, path, headers, EncodedText::V2Ray)
            })
            .fallback(method_not_found),
        )
        .with_state(Arc::new(ports))
}

/// Explicit custom text subscription router. The runtime binary never mounts it.
pub fn text_subscription_router<S, E>(ports: SqlxSubscriptionPorts<S, E>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: HappTextHttpEffects<S::Endpoint> + 'static,
{
    text_subscription_router_shared(Arc::new(ports))
}

fn text_subscription_router_shared<S, E>(ports: Arc<SqlxSubscriptionPorts<S, E>>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync,
    E: HappTextHttpEffects<S::Endpoint> + 'static,
{
    Router::new()
        .route(
            "/sub/:token/plain",
            get(get_plain::<S, E>).fallback(method_not_found),
        )
        .route(
            "/sub/:token/v2ray",
            get(|state, path, headers| {
                get_encoded::<S, E>(state, path, headers, EncodedText::V2Ray)
            })
            .fallback(method_not_found),
        )
        .route(
            "/sub/:token/happ",
            get(|state, path, headers| {
                get_encoded::<S, E>(state, path, headers, EncodedText::Happ)
            })
            .fallback(method_not_found),
        )
        .with_state(ports)
}

/// Adapter for the existing subscriber policy/quality producer. It receives
/// the admitted account and already scoped endpoints, never the token.
pub trait HappJsonSqlxEffects<T>: PlainSubscriptionHttpEffects<T> {
    fn prepare_happ_json<'a>(
        &'a self,
        bundle: &'a ScopedBundle<AccountDetails, T>,
        target: QualityTarget,
    ) -> impl Future<Output = Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()>> + Send;
}

impl<S, E> HappJsonHttpPorts for SqlxSubscriptionPorts<S, E>
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: HappJsonSqlxEffects<S::Endpoint> + 'static,
{
    type Bundle = ScopedBundle<AccountDetails, S::Endpoint>;

    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        resolve_serving_bundle(&self.store, token)
            .await
            .map_err(|_| ())
    }

    async fn metadata(&self, bundle: &Self::Bundle) -> Result<HeaderMap, ()> {
        self.effects.metadata(&bundle.details).await
    }

    async fn capture_hwid(&self, bundle: &Self::Bundle, headers: &HeaderMap) -> Result<(), ()> {
        self.effects
            .capture_hwid(
                &bundle.details,
                &SubscriptionDeviceHeaders::from_request(headers),
            )
            .await
    }

    async fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
        target: QualityTarget,
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()> {
        self.effects.prepare_happ_json(bundle, target).await
    }
}

/// Compose the four migrated subscription formats over one admitted-store
/// owner. Like the individual factories, this is never mounted by startup;
/// the production application must supply its agreed primary pool and effects.
pub fn subscription_router<S, E>(ports: SqlxSubscriptionPorts<S, E>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: HappTextHttpEffects<S::Endpoint> + HappJsonSqlxEffects<S::Endpoint> + 'static,
{
    subscription_router_shared(Arc::new(ports))
}

fn subscription_router_shared<S, E>(ports: Arc<SqlxSubscriptionPorts<S, E>>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: HappTextHttpEffects<S::Endpoint> + HappJsonSqlxEffects<S::Endpoint> + 'static,
{
    text_subscription_router_shared(Arc::clone(&ports))
        .merge(happ_json_subscription_router_shared(ports))
}

/// Reuses only the existing Smart DNS settings lookup for the admitted account.
pub trait MobileconfigSqlxEffects: Send + Sync {
    fn find_smart_dns_client(
        &self,
        account_id: &str,
    ) -> impl Future<Output = Result<Option<SmartDnsClient>, ()>> + Send;
}

impl<S, E> MobileconfigHttpPorts for SqlxSubscriptionPorts<S, E>
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: MobileconfigSqlxEffects + 'static,
{
    async fn find_account(&self, token: &str) -> Result<Option<AccountIdentity>, ()> {
        resolve_serving_bundle(&self.store, token)
            .await
            .map(|bundle| {
                bundle.map(|b| AccountIdentity {
                    account_id: b.details.account_id,
                    login: b.details.login,
                })
            })
            .map_err(|_| ())
    }

    async fn find_smart_dns(&self, account_id: &str) -> Result<Option<SmartDnsClient>, ()> {
        self.effects.find_smart_dns_client(account_id).await
    }
}

/// Keep endpoint ranking, approved endpoint conversion and probe eligibility
/// with the same owner that supplies other subscription effects.
pub trait SingBoxSqlxEffects<T>: PlainSubscriptionHttpEffects<T> {
    fn prepare_sing_box<'a>(
        &'a self,
        bundle: &'a ScopedBundle<AccountDetails, T>,
    ) -> impl Future<Output = Result<PreparedSubscription<'a>, ()>> + Send;
}

impl<S, E> SingBoxHttpPorts for SqlxSubscriptionPorts<S, E>
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: SingBoxSqlxEffects<S::Endpoint> + 'static,
{
    type Bundle = ScopedBundle<AccountDetails, S::Endpoint>;

    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        resolve_serving_bundle(&self.store, token)
            .await
            .map_err(|_| ())
    }

    async fn capture_hwid(&self, bundle: &Self::Bundle, headers: &HeaderMap) -> Result<(), ()> {
        self.effects
            .capture_hwid(
                &bundle.details,
                &SubscriptionDeviceHeaders::from_request(headers),
            )
            .await
    }

    async fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
    ) -> Result<PreparedSubscription<'a>, ()> {
        self.effects.prepare_sing_box(bundle).await
    }
}

/// All six migrated outputs over one admitted-store owner. The production
/// startup does not mount this candidate router or choose its adapters.
pub fn subscription_output_router<S, E>(ports: SqlxSubscriptionPorts<S, E>) -> Router
where
    S: ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
    E: HappTextHttpEffects<S::Endpoint>
        + HappJsonSqlxEffects<S::Endpoint>
        + MobileconfigSqlxEffects
        + SingBoxSqlxEffects<S::Endpoint>
        + 'static,
{
    let ports = Arc::new(ports);
    subscription_router_shared(Arc::clone(&ports))
        .merge(mobileconfig_subscription_router_shared(Arc::clone(&ports)))
        .merge(sing_box_subscription_router_shared(ports))
}

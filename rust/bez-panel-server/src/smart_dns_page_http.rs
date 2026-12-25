//! Explicit read-only candidate for the native Smart DNS admin page.
//! The default panel startup does not mount this route.
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use std::future::Future;

use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    presentation::{smart_dns_page_html, SmartDnsPageInput, SmartDnsPageSectionsInput},
};

/// A caller-owned snapshot. Returning prepared data rather than HTML keeps
/// the page renderer responsible for escaping and the fixed action paths.
pub trait PreparedSmartDnsPage: Send + 'static {
    fn sections(&self) -> SmartDnsPageSectionsInput<'_>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmartDnsPageLoadError {
    InvalidQuery,
    Stale,
    Unavailable,
}

/// The same trusted eligible-session store as existing admin HTTP handlers,
/// plus a separate read-only page loader. The query supplied to the loader
/// remains untrusted and must be validated there, after administrator admission.
pub trait SmartDnsPageService: AdminUsersService {
    type Prepared: PreparedSmartDnsPage;

    fn load_smart_dns_page(
        &self,
        query: Option<&str>,
    ) -> impl Future<Output = Result<Self::Prepared, SmartDnsPageLoadError>> + Send;
}

pub fn smart_dns_candidate_router<S: SmartDnsPageService>(service: S) -> Router {
    Router::new()
        .route("/admin/smart-dns", get(smart_dns::<S>))
        .with_state(service)
}

fn failed(status: StatusCode) -> Response {
    let payload: &'static str = if status == StatusCode::BAD_REQUEST {
        r#"{"statusCode":400,"error":"Bad Request","message":"Bad Request"}"#
    } else {
        r#"{"statusCode":500,"error":"Internal Server Error","message":"Internal Server Error"}"#
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(payload))
        .expect("static response metadata")
}

async fn smart_dns<S: SmartDnsPageService>(State(service): State<S>, request: Request) -> Response {
    if let Err(response) = admit_admin(&service, request.headers()).await {
        return response;
    }
    #[cfg(feature="subscription-pg-sqlx")]
    if let Err(message)=crate::smart_dns_page_query::parse_page_query(request.uri().query()){
        return Response::builder().status(StatusCode::BAD_REQUEST)
            .header(header::CONTENT_TYPE,"application/json; charset=utf-8")
            .body(Body::from(serde_json::json!({"error":message}).to_string()))
            .expect("static query denial");
    }
    let prepared = match service.load_smart_dns_page(request.uri().query()).await {
        Ok(prepared) => prepared,
        Err(SmartDnsPageLoadError::InvalidQuery) => return failed(StatusCode::BAD_REQUEST),
        Err(SmartDnsPageLoadError::Stale | SmartDnsPageLoadError::Unavailable) => {
            return failed(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    let html = SmartDnsPageInput::from_prepared_sections(prepared.sections())
        .map_err(|error| error.into())
        .and_then(smart_dns_page_html);
    match html {
        Ok(html) => Html(html).into_response(),
        Err(_) => failed(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

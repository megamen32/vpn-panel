//! Authenticated HTTP boundary for the explicitly native-owned catalog draft.
use super::{CatalogDraftWriter, CatalogGenerationPublishError};
use crate::{admin_users_http::{admit_admin, AdminUsersService},admin_write_request::{public_origin,same_origin,form_encoding,parse_form}};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use serde_json::json;

const MAX_FORM_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct WriteState<A, Clock> {
    admin: A,
    writer: CatalogDraftWriter,
    origin: String,
    now: Clock,
}

fn json_error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(json!({"error":message}).to_string()))
        .expect("static catalog error response")
}

fn unavailable() -> Response {
    json_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "service catalog save unavailable",
    )
}

pub fn catalog_draft_write_router<A, Clock>(
    admin: A,
    writer: CatalogDraftWriter,
    base_origin: &str,
    now: Clock,
) -> Result<Router, ()>
where
    A: AdminUsersService,
    Clock: Fn() -> Option<String> + Clone + Send + Sync + 'static,
{
    let origin = public_origin(base_origin).ok_or(())?;
    Ok(Router::new()
        .route("/api/admin/service-catalog", post(save::<A, Clock>))
        .with_state(WriteState {
            admin,
            writer,
            origin,
            now,
        }))
}

async fn save<A, Clock>(State(state): State<WriteState<A, Clock>>, request: Request) -> Response
where
    A: AdminUsersService,
    Clock: Fn() -> Option<String> + Clone + Send + Sync + 'static,
{
    if let Err(denial) = admit_admin(&state.admin, request.headers()).await {
        return denial;
    }
    if !same_origin(request.headers(), &state.origin) {
        return json_error(StatusCode::FORBIDDEN, "invalid request origin");
    }
    let Some(encoding) = form_encoding(request.headers()) else {
        return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
    };
    let bytes = match to_bytes(request.into_body(), MAX_FORM_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Request body is unavailable"),
    };
    let Some(form) = parse_form(&bytes, encoding) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid service catalog form");
    };
    let expected = match CatalogDraftWriter::expected_revision(&form) {
        Ok(value) => value.to_owned(),
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "revision must be a non-empty string",
            )
        }
    };
    let Some(now) = (state.now)() else {
        return unavailable();
    };
    let result = tokio::task::spawn_blocking(move || state.writer.save_form(&form, &now)).await;
    match result {
        Ok(Ok(value)) if value["status"] == "saved" => Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, "/admin/smart-dns#service-catalog")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("static redirect response"),
        Ok(Ok(value)) if value["status"] == "conflict" => {
            let current = value["currentRevision"].as_str().unwrap_or("missing");
            json_error(
                StatusCode::CONFLICT,
                &format!(
                    "service catalog revision conflict: expected {expected}, current {current}"
                ),
            )
        }
        Ok(Err(CatalogGenerationPublishError::InvalidForm)) => {
            json_error(StatusCode::BAD_REQUEST, "invalid service catalog form")
        }
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap,HeaderValue};
    use crate::admin_write_request::FormEncoding;

    #[test]
    fn csrf_origin_is_explicit_and_never_derived_from_host() {
        let origin = "https://panel.example.test";
        assert_eq!(
            public_origin("https://panel.example.test:443/admin").as_deref(),
            Some(origin)
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("panel.example.test"));
        assert!(!same_origin(&headers, origin));
        headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
        assert!(same_origin(&headers, origin));
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(!same_origin(&headers, origin));
        headers.remove("sec-fetch-site");
        headers.append(header::ORIGIN, HeaderValue::from_static(origin));
        assert!(!same_origin(&headers, origin));
        headers.remove(header::ORIGIN);
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://panel.example.test/admin"),
        );
        assert!(same_origin(&headers, origin));
        headers.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!same_origin(&headers, origin));
        headers.remove(header::ORIGIN);
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://panel.example.test.evil.test/admin"),
        );
        assert!(!same_origin(&headers, origin));
    }

    #[test]
    fn form_encoding_keeps_scalar_or_repeated_fields_in_order() {
        let bytes = b"revision=abc&allowedVpsIds=vpn2&allowedVpsIds=vusa&workInLan=on";
        assert_eq!(
            parse_form(bytes, FormEncoding::UrlEncoded),
            Some(json!({
            "revision":"abc","allowedVpsIds":["vpn2","vusa"],"workInLan":"on"}))
        );
        assert_eq!(parse_form(b"[]", FormEncoding::Json), None);
    }
}

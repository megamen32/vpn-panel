//! Session-protected API for the native Tailscale Smart lifecycle.
use super::{ContentType, StatusCode, WebResponse, NATIVE_ACTION_LOCK};
use serde_json::{json, Value};

fn failure(error: &str) -> WebResponse {
    let (status, code) = if error.starts_with("invalid_tailscale_request:") {
        (StatusCode::BadRequest, "invalid_tailscale_request")
    } else if error.contains("local_bez_conflict:") {
        (StatusCode::Conflict, "local_bez_conflict")
    } else {
        (
            StatusCode::ServiceUnavailable,
            "tailscale_smart_unavailable",
        )
    };
    WebResponse::new(
        status,
        ContentType::Json,
        json!({"ok":false,"code":code,
        "error":error.chars().take(800).collect::<String>()})
        .to_string(),
    )
}
async fn read_with(read: fn() -> crate::native_cli::Result<Value>) -> WebResponse {
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(value)) => WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string()),
        Ok(Err(error)) => failure(&error.to_string()),
        Err(_) => failure("Не удалось прочитать состояние"),
    }
}
pub(super) async fn read() -> WebResponse {
    read_with(crate::native_cli::tailscale_smart_status).await
}
pub(super) async fn egress() -> WebResponse {
    read_with(crate::native_cli::egress_status).await
}
pub(super) async fn apply(payload: &Value) -> WebResponse {
    let _guard = match NATIVE_ACTION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            return WebResponse::new(
                StatusCode::Conflict,
                ContentType::Json,
                json!({"code":"operation_busy","error":"Другая операция Bez ещё выполняется"})
                    .to_string(),
            )
        }
    };
    let payload = payload.clone();
    match tokio::task::spawn_blocking(move || crate::native_cli::tailscale_smart_command(&payload))
        .await
    {
        Ok(Ok(value)) => WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string()),
        Ok(Err(error)) => failure(&error.to_string()),
        Err(_) => failure("Не удалось завершить операцию Tailscale Smart"),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tailscale_web_reports_validation_conflict_and_unavailable_without_success() {
        for (error, status) in [
            (
                "invalid_tailscale_request: bad action",
                StatusCode::BadRequest,
            ),
            ("local_bez_conflict: local DNS active", StatusCode::Conflict),
            ("helper is not installed", StatusCode::ServiceUnavailable),
        ] {
            let response = failure(error);
            assert_eq!(response.status, status);
            let value: Value = serde_json::from_str(&response.body).unwrap();
            assert_eq!(value["ok"], false);
            assert!(value["error"].as_str().unwrap().contains(error));
        }
    }
    #[test]
    fn tailscale_web_and_egress_keep_loopback_and_csrf_boundaries() {
        use super::super::{authorize_request, HttpMethod, WebError, WebRequest};
        let mut request = WebRequest {
            method: HttpMethod::Post,
            host: "127.0.0.1".into(),
            target: "/api/tailscale-smart".into(),
            csrf_token: None,
        };
        assert_eq!(
            authorize_request(&request, "token"),
            Err(WebError::CsrfRequired)
        );
        request.csrf_token = Some("token".into());
        assert!(authorize_request(&request, "token").is_ok());
        request.host = "evil.example".into();
        assert_eq!(
            authorize_request(&request, "token"),
            Err(WebError::InvalidHost)
        );
        request.target = "/api/egress".into();
        request.method = HttpMethod::Get;
        assert_eq!(
            authorize_request(&request, "token"),
            Err(WebError::InvalidHost)
        );
    }
}

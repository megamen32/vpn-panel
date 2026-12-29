#[cfg(test)]
mod tests;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::fs;
type Result<T> = std::result::Result<T, String>;
mod config;
use config::*;

pub(super) async fn load_config(secure: Option<&Value>) -> Result<Value> {
    read_config(&Paths::env()?, secure).await.map(|p| p.0)
}
mod actions;
mod deploy;
use super::{
    get, header, post, Form, FromRequest, IntoResponse, Json, Request, Response, Router, StatusCode,
};

#[allow(dead_code)] // Consumed by the separately integrated DNS page.
pub(super) async fn page_config() -> Result<(Value, Value)> {
    let paths = Paths::env()?;
    read_config(&paths, Some(&read(&paths.secure).await?)).await
}
pub(super) fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/api/admin/smart-edge", get(show))
        .route("/api/admin/smart-edge/:action", post(submit))
}
const JSON_TYPE: [(header::HeaderName, &str); 1] =
    [(header::CONTENT_TYPE, "application/json; charset=utf-8")];
fn invalid(issue: Value) -> Response {
    error(
        StatusCode::BAD_REQUEST,
        &serde_json::to_string_pretty(&[issue]).unwrap(),
    )
}
fn wrong_type(body: bool, value: Option<&Value>) -> Response {
    let expected = if body { "object" } else { "string" };
    let kind = match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
        Some(Value::Number(_)) => "number",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::String(_)) => "string",
    };
    let path = if body { json!([]) } else { json!(["targetId"]) };
    invalid(
        json!({"expected":expected,"code":"invalid_type","path":path,"message":format!("Invalid input: expected {expected}, received {kind}")}),
    )
}
fn error(status: StatusCode, message: &str) -> Response {
    (status, JSON_TYPE, Json(json!({"error":message}))).into_response()
}
async fn show() -> Response {
    match load_config(None).await {
        Ok(config) => (JSON_TYPE, Json(json!({"ok":true,"smartEdge":config}))).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}
async fn submit(
    axum::extract::Path(action): axum::extract::Path<String>,
    req: Request,
) -> Response {
    if !matches!(action.as_str(), "deploy" | "validate" | "select-primary") {
        return invalid(
            json!({"code":"invalid_value","values":["deploy","select-primary","validate"],"path":["action"],"message":r#"Invalid option: expected one of "deploy"|"select-primary"|"validate""#}),
        );
    }
    let mime = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let id = if mime.starts_with("application/json") {
        match Json::<Value>::from_request(req, &()).await {
            Ok(Json(v)) if !v.is_object() => return wrong_type(true, Some(&v)),
            Ok(Json(v)) if !v["targetId"].is_string() => {
                return wrong_type(false, v.get("targetId"))
            }
            Ok(Json(v)) => s(&v, "targetId").to_string(),
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.body_text()),
        }
    } else {
        let Ok(Form(fields)) = Form::<Vec<(String, String)>>::from_request(req, &()).await else {
            return wrong_type(true, None);
        };
        let mut ids = fields.into_iter().filter(|(k, _)| k == "targetId");
        let Some((_, id)) = ids.next() else {
            return wrong_type(false, None);
        };
        if ids.next().is_some() {
            return wrong_type(false, Some(&json!([])));
        }
        id
    };
    if id.is_empty() {
        return invalid(
            json!({"origin":"string","code":"too_small","minimum":1,"inclusive":true,"path":["targetId"],"message":"Too small: expected string to have >=1 characters"}),
        );
    }
    match actions::run(&action, &id).await {
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        Ok(ok) => {
            let (key, status) = if ok {
                ("edgeMessage", "OK")
            } else {
                ("edgeError", "FAILED")
            };
            let msg = format!("{action} {id}: {status}");
            const SET: percent_encoding::AsciiSet = percent_encoding::NON_ALPHANUMERIC
                .remove(b'-')
                .remove(b'_')
                .remove(b'.')
                .remove(b'~')
                .remove(b'!')
                .remove(b'*')
                .remove(b'\'')
                .remove(b'(')
                .remove(b')');
            let encoded = percent_encoding::utf8_percent_encode(&msg, &SET).to_string();
            (
                StatusCode::FOUND,
                [(
                    header::LOCATION,
                    format!("/admin/smart-dns?{key}={encoded}"),
                )],
            )
                .into_response()
        }
    }
}

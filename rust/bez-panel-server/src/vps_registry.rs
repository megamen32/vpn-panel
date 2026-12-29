use super::*;
use axum::http::Method;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[cfg(test)]
#[path = "vps_registry_tests.rs"]
mod tests;

pub(super) fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new().route(
        "/api/admin/vps/config",
        post(handle).put(handle).delete(handle),
    )
}

type Failure = (StatusCode, &'static str);
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const IO: Failure = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "Error: Cannot update secure config",
);

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn validate(method: &Method, body: &Value) -> Result<(), Failure> {
    if method == Method::POST {
        if !truthy(&body["host"]) || !truthy(&body["label"]) {
            return Err((BAD, "Host and label are required"));
        }
    } else if !truthy(&body["id"]) {
        return Err((BAD, "VPS id is required"));
    }
    Ok(())
}

fn edit(mut config: Value, method: &Method, body: &Value) -> Result<(Value, Value), Failure> {
    let list = config
        .get_mut("vps_list")
        .and_then(Value::as_array_mut)
        .ok_or(IO)?;
    if method == Method::POST {
        let host = body["host"].as_str().ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "TypeError: body.host.replace is not a function",
        ))?;
        let id = vps_io::host_id(host);
        if list.iter().any(|entry| entry["id"] == id) {
            return Err((BAD, "VPS with this host already exists"));
        }
        let field = |key: &str, default: Value| {
            body.get(key)
                .filter(|v| truthy(v))
                .cloned()
                .unwrap_or(default)
        };
        list.push(
            json!({"id":id,"host":host,"label":body["label"],"port":field("port",json!(22)),
            "username":field("username",json!("root")),"password":field("password",json!("")),
            "private_key":field("private_key",json!("")),"passphrase":""}),
        );
        return Ok((config, json!({"ok":true,"id":id})));
    }
    let index = list
        .iter()
        .position(|v| v["id"] == body["id"])
        .ok_or((StatusCode::NOT_FOUND, "VPS not found"))?;
    if method == Method::DELETE {
        if list.len() <= 1 {
            return Err((BAD, "Cannot delete the last VPS"));
        }
        list.remove(index);
    } else {
        for key in [
            "host",
            "label",
            "port",
            "username",
            "password",
            "private_key",
        ] {
            if let Some(value) = body.get(key) {
                if matches!(key, "password" | "private_key") || truthy(value) {
                    list[index][key] = value.clone();
                }
            }
        }
    }
    Ok((config, json!({"ok":true})))
}

async fn update(path: PathBuf, method: Method, body: Value) -> Result<Value, Failure> {
    let path = tokio::fs::canonicalize(path).await.map_err(|_| IO)?;
    let _guard = dns::lock(path.clone()).await.map_err(|_| IO)?;
    if tokio::fs::metadata(&path)
        .await
        .map_err(|_| IO)?
        .permissions()
        .mode()
        & 0o077
        != 0
    {
        return Err(IO);
    }
    let config = vps_io::read_config(&path).await.map_err(|_| IO)?;

    let (next, reply) = edit(config, &method, &body)?;
    dns::save(path, next).await.map_err(|_| IO)?;
    Ok(reply)
}

async fn handle(method: Method, req: Request) -> Response {
    let result = async {
        let body = accounts::fields(req)
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid request body"))?;
        if body.is_null() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                if method == Method::POST {
                    "Cannot read properties of null (reading 'host')"
                } else {
                    "Cannot read properties of null (reading 'id')"
                },
            ));
        }
        validate(&method, &body)?;
        // Keep the lock through atomic rename even if the client disconnects.
        tokio::spawn(update(vps_io::config_path(), method, body))
            .await
            .map_err(|_| IO)?
    }
    .await;
    let (status, value) = match result {
        Ok(value) => (StatusCode::OK, value),
        Err((status, error)) => (status, json!({"error":error})),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        Json(value),
    )
        .into_response()
}

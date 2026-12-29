use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{Method, Uri},
    Extension,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{net::IpAddr, time::Duration};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const FAILED: StatusCode = StatusCode::BAD_GATEWAY;
pub(super) async fn request(
    uri: Uri,
    method: Method,
    token: Option<&str>,
    body: Option<Value>,
    timeout: Duration,
) -> Result<Value, StatusCode> {
    let host = uri.authority().ok_or(FAILED)?;
    if uri.scheme_str() != Some("http") {
        return Err(FAILED);
    }
    let mut builder = Request::builder()
        .method(method)
        .uri(uri.path_and_query().ok_or(FAILED)?.as_str())
        .header(header::HOST, host.as_str())
        .header(header::ACCEPT, "application/json");
    if let Some(key) = token {
        builder = builder.header("X-Edge-Auth-Token", key);
    }
    let payload = body.map_or_else(Body::empty, |v| Body::from(v.to_string()));
    let req = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(payload)
        .map_err(|_| FAILED)?;
    tokio::time::timeout(timeout, async {
        let tcp = tokio::net::TcpStream::connect((host.host(), host.port_u16().unwrap_or(80)))
            .await
            .map_err(|_| FAILED)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|_| FAILED)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = sender.send_request(req).await.map_err(|_| FAILED)?;
        if !response.status().is_success() {
            return Err(FAILED);
        }
        let data = to_bytes(Body::new(response.into_body()), 4 * 1024 * 1024)
            .await
            .map_err(|_| FAILED)?;
        serde_json::from_slice(&data).map_err(|_| FAILED)
    })
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}
pub(super) async fn gateway(
    method: Method,
    query: &str,
    body: Option<Value>,
) -> Result<Value, StatusCode> {
    let base = std::env::var("SMART_DNS_URL").unwrap_or_else(|_| "http://127.0.0.1:8053".into());
    let token = std::env::var("SMART_DNS_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or(UNAVAILABLE)?;
    let uri = format!("{}/edge-allowlist{query}", base.trim_end_matches('/'))
        .parse()
        .map_err(|_| FAILED)?;
    let value = request(uri, method, Some(&token), body, Duration::from_secs(8)).await?;
    if value["ok"] != true {
        return Err(FAILED);
    }
    Ok(value)
}
pub(super) async fn page(headers: HeaderMap) -> Response {
    let ip = ["x-forwarded-for", "x-real-ip"].iter().find_map(|name| {
        headers
            .get(*name)?
            .to_str()
            .ok()?
            .split(',')
            .next()?
            .trim()
            .parse()
            .ok()
    });
    let data = gateway(Method::GET, "", None).await;
    let message = match data {
        Ok(_) => "",
        Err(UNAVAILABLE) => "Для панели не настроен ключ Smart DNS.",
        Err(_) => "Шлюз Smart DNS не ответил. Список недоступен.",
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(bez_panel_server::allowlist::render(
            data.as_ref().ok(),
            ip,
            message,
        )),
    )
        .into_response()
}
pub(super) async fn update(
    State(s): State<Store>,
    Extension(actor): Extension<SessionPrincipal>,
    req: Request,
) -> Result<Response, StatusCode> {
    let add = req.uri().path().ends_with("/add");
    let body = accounts::fields(req).await?;
    let ip = body["ip"]
        .as_str()
        .ok_or(BAD)?
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| BAD)?
        .to_string();
    if add {
        let ttl = [("ttlMs", 1.), ("ttlHours", 3600000.)]
            .into_iter()
            .filter_map(|(k, scale)| body[k].as_str()?.parse::<f64>().ok().map(|n| n * scale))
            .find(|n| *n != 0.)
            .unwrap_or(86400000.);
        if !ttl.is_finite() || ttl < 1. || ttl > i64::MAX as f64 {
            return Err(BAD);
        }
        let source = match body["source"].as_str().filter(|s| !s.is_empty()) {
            Some(s) => s.to_owned(),
            None => {
                let login =
                    sqlx::query_scalar::<_, String>("SELECT login FROM accounts WHERE id::text=$1")
                        .bind(actor.account_id)
                        .fetch_one(&s.db)
                        .await
                        .map_err(|_| UNAVAILABLE)?;
                format!("panel:{login}")
            }
        };
        gateway(
            Method::POST,
            "",
            Some(json!({"ip":ip,"source":source,"ttlMs":ttl as i64})),
        )
        .await?;
    } else {
        gateway(
            Method::DELETE,
            &format!(
                "?ip={}",
                bez_panel_server::subscription_hysteria2::encoded(&ip, false)
            ),
            None,
        )
        .await?;
    }
    Ok((
        StatusCode::FOUND,
        [(header::LOCATION, "/admin/smart-dns/allowlist")],
    )
        .into_response())
}

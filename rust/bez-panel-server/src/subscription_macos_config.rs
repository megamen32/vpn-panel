//! Self-contained macOS client configuration from the existing scoped
//! sing-box profile and canonical, already-admitted routing policy.
use bez_domain::routing_policy::{compile_vpn_routing_rules, RoutingRule, RoutingTarget};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidMacosProfile;

fn unique_sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    values.dedup();
    values
}
fn domain_projection(rules: &[RoutingRule], direct: bool, prefix: &str) -> Vec<String> {
    unique_sorted(
        compile_vpn_routing_rules(rules)
            .into_iter()
            .filter(|rule| (rule.through.first() == Some(&RoutingTarget::Direct)) == direct)
            .flat_map(|rule| rule.domain)
            .filter_map(|domain| domain.strip_prefix(prefix).map(str::to_owned))
            .collect(),
    )
}
pub fn project_macos(mut cfg: Value, rules: &[RoutingRule]) -> Result<Value, InvalidMacosProfile> {
    let proxy = cfg
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .and_then(|out| out.iter_mut().find(|row| row["tag"] == "proxy"))
        .ok_or(InvalidMacosProfile)?;
    let tags = proxy["outbounds"].as_array().ok_or(InvalidMacosProfile)?;
    let default = tags
        .iter()
        .find(|tag| tag.as_str() == Some("de-httpupgrade"))
        .or(tags.first())
        .and_then(Value::as_str)
        .ok_or(InvalidMacosProfile)?
        .to_owned();
    proxy["default"] = json!(default);
    cfg["dns"] = json!({"servers":[{"type":"local","tag":"local"},
      {"type":"https","tag":"remote","server":"1.1.1.1","path":"/dns-query"}],"rules":[],"final":"remote"});
    cfg["inbounds"] =
        json!([{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]);
    cfg["route"] = json!({"rules":[{"ip_is_private":true,"outbound":"direct"},
      {"domain_suffix":domain_projection(rules,false,"domain:"),"outbound":"proxy"},
      {"domain":domain_projection(rules,false,"full:"),"outbound":"proxy"},
      {"domain_suffix":domain_projection(rules,true,"domain:"),"outbound":"direct"},
      {"domain":domain_projection(rules,true,"full:"),"outbound":"direct"}],
      "final":"direct","default_domain_resolver":"local","auto_detect_interface":true});
    Ok(cfg)
}
use crate::{
    subscription_happ_json::http::optional_query_value,
    subscription_sing_box::{
        http::PreparedSubscription, standard_sing_box_subscription, Mode, SerializationError,
        ShapeError,
    },
};
use axum::{
    extract::{RawQuery, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::{future::Future, sync::Arc};

/// Capability deliberately excludes a device-receipt/HWID operation.
pub trait MacosConfigPorts: Send + Sync + 'static {
    type Bundle: Send + Sync;
    fn find_bundle(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<Self::Bundle>, ()>> + Send;
    fn policy(&self) -> impl Future<Output = Result<Vec<RoutingRule>, ()>> + Send;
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
async fn get_macos<P: MacosConfigPorts>(
    State(p): State<Arc<P>>,
    RawQuery(query): RawQuery,
) -> Response {
    let Ok(Some(token)) = optional_query_value(query.as_deref(), "token") else {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if token.is_empty() {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let bundle = match p.find_bundle(&token).await {
        Ok(Some(bundle)) => bundle,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(()) => return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    let Ok(rules) = p.policy().await else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    };
    let Ok(prepared) = p.prepare(&bundle).await else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    };
    match standard_sing_box_subscription(prepared.endpoints, Mode::All, prepared.public_base_url) {
        Ok(base) => match project_macos(base, &rules) {
            Ok(body) => reply(StatusCode::OK, body),
            Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
        },
        Err(SerializationError::Shape(ShapeError::NoCompatibleEndpoints)) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "client has no sing-box compatible endpoints",
        ),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    }
}
pub fn macos_config_router<P: MacosConfigPorts>(ports: P) -> Router {
    Router::new()
        .route("/api/user/macos-config", get(get_macos::<P>))
        .with_state(Arc::new(ports))
}

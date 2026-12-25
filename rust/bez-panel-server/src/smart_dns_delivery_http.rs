//! Explicit native composition for the existing read-only admin delivery API.
//! Not mounted by default. No job, sync, or credential effects.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    smart_dns_delivery_status::{read_delivery_status, sibling_delivery_status_path},
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
    smart_dns_policy_reader::{read_smart_dns_policy, TrustedPolicyInputs},
    smart_dns_route_check::{check_route,parse_query},
};
use axum::{
    body::Body,
    extract::{RawQuery,State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use bez_domain::smart_dns_policy_normalize::PolicyNormalizationInputs;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDeliveryConfig;
#[derive(Clone)]
pub struct SmartDnsDeliveryConfig {
    policy: PathBuf,
    receipt: PathBuf,
    enabled: bool,
    behavior: NativeSmartDnsPolicyInputs,
}
impl SmartDnsDeliveryConfig {
    /// Composition supplies an approved canonical policy path and trusted inputs.
    /// No filesystem or implicit environment read.
    pub fn new(
        policy: PathBuf,
        receipt_override: Option<PathBuf>,
        enabled: bool,
        behavior: NativeSmartDnsPolicyInputs,
    ) -> Result<Self, InvalidDeliveryConfig> {
        let default = sibling_delivery_status_path(&policy).map_err(|_| InvalidDeliveryConfig)?;
        let receipt = receipt_override.unwrap_or(default);
        if !receipt.is_absolute() {
            return Err(InvalidDeliveryConfig);
        }
        Ok(Self {
            policy,
            receipt,
            enabled,
            behavior,
        })
    }

    pub(crate) async fn observed_policy(&self)->Result<crate::smart_dns_policy_reader::ObservedSmartDnsPolicy,crate::smart_dns_policy_reader::PolicyReadError>{
        let behavior=&self.behavior;
        let protected=refs(&behavior.protected_proxy_suffixes);
        let ai_suffixes=refs(&behavior.openai_lan_suffixes);
        let ai_domains=refs(&behavior.openai_lan_domains);
        read_smart_dns_policy(&self.policy,TrustedPolicyInputs{
            default_rules:&behavior.default_rules,protected_proxy_suffixes:&protected,
            openai_lan_suffixes:&ai_suffixes,openai_lan_domains:&ai_domains,
        }).await
    }

    #[cfg(target_os="linux")]
    pub(crate) fn page_sources(&self,geo_directory:PathBuf)
      ->Result<(crate::smart_dns_page_native_read::NativeSmartDnsPageFiles,NativeSmartDnsPolicyInputs),crate::smart_dns_page_http::SmartDnsPageLoadError>{
        let files=crate::smart_dns_page_native_read::NativeSmartDnsPageFiles::new(self.policy.clone(),
            geo_directory,self.receipt.clone(),self.enabled)?;
        Ok((files,self.behavior.clone()))
    }
}
#[derive(Clone)]
struct DeliveryState<A, Clock> {
    admin: A,
    config: SmartDnsDeliveryConfig,
    now: Clock,
}
pub fn smart_dns_delivery_candidate_router<A, Clock>(
    admin: A,
    config: SmartDnsDeliveryConfig,
    now: Clock,
) -> Router
where
    A: AdminUsersService,
    Clock: Fn() -> String + Clone + Send + Sync + 'static,
{
    smart_dns_delivery_runtime_router(admin, config, move || Ok(now()))
}

pub fn smart_dns_delivery_runtime_router<A, Clock>(
    admin: A,
    config: SmartDnsDeliveryConfig,
    now: Clock,
) -> Router
where
    A: AdminUsersService,
    Clock: Fn() -> Result<String, ()> + Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/api/admin/smart-dns/delivery", get(delivery::<A, Clock>))
        .route("/api/admin/smart-dns/check",get(check::<A,Clock>))
        .with_state(DeliveryState { admin, config, now })
}

fn json_no_store(status: StatusCode, payload: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(payload.to_string()))
        .expect("static response metadata")
}
fn unavailable() -> Response {
    json_no_store(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"statusCode":500,"error":"Internal Server Error","message":"Internal Server Error"}),
    )
}
fn refs(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}
async fn delivery<A, Clock>(
    State(state): State<DeliveryState<A, Clock>>,
    headers: HeaderMap,
) -> Response
where
    A: AdminUsersService,
    Clock: Fn() -> Result<String, ()> + Clone + Send + Sync + 'static,
{
    if let Err(denial) = admit_admin(&state.admin, &headers).await {
        return denial;
    }
    let behavior = &state.config.behavior;
    let protected = refs(&behavior.protected_proxy_suffixes);
    let ai_suffixes = refs(&behavior.openai_lan_suffixes);
    let ai_domains = refs(&behavior.openai_lan_domains);
    let normalization = PolicyNormalizationInputs {
        protected_proxy_suffixes: &protected,
        openai_lan_suffixes: &ai_suffixes,
        openai_lan_domains: &ai_domains,
    };
    let observed = match read_smart_dns_policy(
        &state.config.policy,
        TrustedPolicyInputs {
            default_rules: &behavior.default_rules,
            protected_proxy_suffixes: &protected,
            openai_lan_suffixes: &ai_suffixes,
            openai_lan_domains: &ai_domains,
        },
    )
    .await
    {
        Ok(observed) => observed,
        Err(_) => return unavailable(),
    };
    let revision = match observed.legacy_status_revision(normalization) {
        Ok(revision) => revision,
        Err(_) => return unavailable(),
    };
    let Ok(now) = (state.now)() else {
        return unavailable();
    };
    match read_delivery_status(&state.config.receipt, &revision, state.config.enabled, &now).await {
        Ok(status) => json_no_store(StatusCode::OK, &status),
        Err(_) => unavailable(),
    }
}

async fn check<A,Clock>(
    State(state):State<DeliveryState<A,Clock>>,headers:HeaderMap,RawQuery(query):RawQuery
)->Response
where A:AdminUsersService,Clock:Fn()->Result<String,()>+Clone+Send+Sync+'static{
    if let Err(denial)=admit_admin(&state.admin,&headers).await{return denial}
    let input=match parse_query(query.as_deref()){
        Ok(value)=>value,
        Err(message)=>return json_no_store(StatusCode::BAD_REQUEST,&json!({"error":message})),
    };
    let observed=match state.config.observed_policy().await{Ok(value)=>value,Err(_)=>return unavailable()};
    let policy=match observed.prepare_canonical_revision(){Ok(value)=>value,Err(_)=>return unavailable()};
    match check_route(&input,policy.rules()){
        Ok(result)=>json_no_store(StatusCode::OK,&json!({"ok":true,"policy":policy.to_json(),"result":result})),
        Err(message)=>json_no_store(StatusCode::INTERNAL_SERVER_ERROR,&json!({"error":message})),
    }
}

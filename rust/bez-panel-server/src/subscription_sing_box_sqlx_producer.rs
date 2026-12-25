//! Native sing-box candidate: approved settings, ordered scoped endpoints and the
//! existing best-effort subscription device receipt. No startup or secret loading.
use super::{production::canonical_subscription_id, ExistingScopePolicy, SqlxSubscriptionDriver};
use crate::{
    subscription_pg_port::{AccountDetails, SubscriptionPgPort},
    subscription_sing_box::{
        http::{sing_box_subscription_router, PreparedSubscription, SingBoxHttpPorts},
        PreparedEndpoint,
    },
    subscription_sqlx_http::ranking::{snapshots::SqlxSubscriptionScope, AssignedEndpoint},
    subscription_token::{resolve_serving_bundle, ScopedBundle},
};
use axum::{http::HeaderMap, Router};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{cmp::Ordering, collections::BTreeSet};

/// Values from the established secure defaults and public infrastructure
/// catalog, not request-provided values. There is deliberately no default set.
#[derive(Clone)]
pub struct ApprovedSingBoxSettings {
    pub sni: String,
    pub fingerprint: String,
    pub flow: String,
    pub public_base_url: String,
    pub catalog_user_facing: BTreeSet<String>,
}

fn present<'a>(config: &'a Value, key: &str) -> Option<&'a str> {
    config
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

fn catalog_auto(row: &AssignedEndpoint, settings: &ApprovedSingBoxSettings) -> bool {
    if !row.enabled || row.config["public_catalog"].as_bool() == Some(false) {
        return false;
    }
    let explicit_relay = row.config["relay_entry"].as_bool() == Some(true);
    let known_relay = matches!(
        row.id.as_str(),
        "smart-de-relay"
            | "smart-us-relay"
            | "full-de-relay"
            | "full-us-relay"
            | "fi-helsinki-relay"
    );
    let public = row.config["public_catalog"].as_bool() == Some(true)
        || settings.catalog_user_facing.contains(&row.id);
    explicit_relay || known_relay || (row.kind == "hysteria2" && public)
}

fn project_outbound(
    row: &AssignedEndpoint,
    uuid: &str,
    settings: &ApprovedSingBoxSettings,
) -> Option<Value> {
    if !row.enabled {
        return None;
    }
    let config = &row.config;
    let query = &config["query"];
    match row.kind.as_str() {
        "hysteria2" => {
            let name = present(config, "sni")
                .or_else(|| present(query, "sni"))
                .unwrap_or(&row.address);
            Some(json!({
                "type":"hysteria2","tag":row.id,"server":row.address,"server_port":row.port,
                "password":uuid,"tls":{"enabled":true,"server_name":name},
            }))
        }
        "vless-reality" => {
            let public_key = present(config, "public_key")?;
            let short_id = present(config, "short_id")?;
            Some(json!({
                "type":"vless","tag":row.id,"server":row.address,"server_port":row.port,"uuid":uuid,
                "flow":present(config,"flow").unwrap_or(&settings.flow),
                "tls":{"enabled":true,"server_name":present(config,"sni").unwrap_or(&settings.sni),
                "reality":{"enabled":true,"public_key":public_key,"short_id":short_id},
                "utls":{"enabled":true,"fingerprint":present(config,"fingerprint").unwrap_or(&settings.fingerprint)}},
            }))
        }
        _ => {
            let kind = present(query, "type")?;
            let path = present(query, "path").unwrap_or("/");
            let host = present(query, "host");
            let transport = match kind {
                "ws" => match host {
                    Some(host) => json!({"type":"ws","path":path,"headers":{"Host":host}}),
                    None => json!({"type":"ws","path":path}),
                },
                "httpupgrade" => {
                    json!({"type":"httpupgrade","host":host.unwrap_or(&row.address),"path":path})
                }
                _ => return None,
            };
            Some(json!({
                "type":"vless","tag":row.id,"server":row.address,"server_port":row.port,"uuid":uuid,
                "tls":{"enabled":true,"server_name":present(query,"sni").unwrap_or(&settings.sni),
                    "utls":{"enabled":true,"fingerprint":present(query,"fp").unwrap_or(&settings.fingerprint)}},
                "transport":transport,
            }))
        }
    }
}

fn approved_endpoints<'a>(
    bundle: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
    settings: &ApprovedSingBoxSettings,
) -> Vec<PreparedEndpoint<'a, Value>> {
    bundle
        .endpoints
        .iter()
        .filter_map(|row| {
            Some(PreparedEndpoint {
                tag: &row.id,
                automatic: catalog_auto(row, settings),
                output: project_outbound(row, &bundle.details.xray_uuid, settings)?,
            })
        })
        .collect()
}

const INSTALL_SQL: &str =
    "select install_code, install_limit from happ_installs where account_id = $1";
const KNOWN_SQL: &str = "select count(*), coalesce(bool_or(hwid = $3), false)
    from happ_hwids where account_id = $1 and install_code = $2";
const UPSERT_SQL: &str = "insert into happ_hwids (account_id, install_code, hwid, device_name, device_model, os_version, app_version, last_seen_at)
     values ($1, $2, $3, $4, $5, $6, $7, now())
     on conflict (install_code, hwid) do update set
       device_name = coalesce(excluded.device_name, happ_hwids.device_name),
       device_model = coalesce(excluded.device_model, happ_hwids.device_model),
       os_version = coalesce(excluded.os_version, happ_hwids.os_version),
       app_version = coalesce(excluded.app_version, happ_hwids.app_version),
       last_seen_at = now()";

fn field<'a>(device: &'a HeaderMap, key: &str) -> Option<&'a str> {
    device.get(key).and_then(|v| v.to_str().ok())
}

fn hwid(device: &HeaderMap) -> Option<&str> {
    // At this HTTP boundary only ASCII header values were accepted.
    let id = field(device, "hwid")?.trim_matches(|ch| matches!(ch, '\t'..='\r' | ' '));
    (!id.is_empty() && id.len() <= 128).then_some(id)
}

fn permit_device(limit: i32, count: i64, already_known: bool) -> bool {
    already_known || limit <= 0 || count < i64::from(limit)
}

pub(crate) async fn capture_device(
    primary: &PgPool,
    account_id: &str,
    device: &HeaderMap,
) -> Result<(), sqlx::Error> {
    let Some(id) = hwid(device) else {
        return Ok(());
    };
    let account_id = canonical_subscription_id(account_id)?;
    let Some((code, limit)) = sqlx::query_as::<_, (String, i32)>(INSTALL_SQL)
        .bind(account_id)
        .fetch_optional(primary)
        .await?
    else {
        return Ok(());
    };
    let (count, already_known): (i64, bool) = sqlx::query_as(KNOWN_SQL)
        .bind(account_id)
        .bind(&code)
        .bind(id)
        .fetch_one(primary)
        .await?;
    if permit_device(limit, count, already_known) {
        sqlx::query(UPSERT_SQL)
            .bind(account_id)
            .bind(code)
            .bind(id)
            .bind(field(device, "device-name"))
            .bind(field(device, "device-model"))
            .bind(field(device, "os-version"))
            .bind(field(device, "app-version"))
            .execute(primary)
            .await?;
    }
    Ok(())
}

struct SingBoxSqlx<S> {
    primary: PgPool,
    store: SubscriptionPgPort<SqlxSubscriptionDriver<S>>,
    settings: ApprovedSingBoxSettings,
}

impl<S> SingBoxHttpPorts for SingBoxSqlx<S>
where
    S: ExistingScopePolicy<Endpoint = AssignedEndpoint> + Send + 'static,
{
    type Bundle = ScopedBundle<AccountDetails, AssignedEndpoint>;
    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        resolve_serving_bundle(&self.store, token)
            .await
            .map_err(|_| ())
    }
    async fn capture_hwid(
        &self,
        bundle: &Self::Bundle,
        allowed_headers: &HeaderMap,
    ) -> Result<(), ()> {
        capture_device(&self.primary, &bundle.details.account_id, allowed_headers)
            .await
            .map_err(|_| ())
    }
    async fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
    ) -> Result<PreparedSubscription<'a>, ()> {
        Ok(PreparedSubscription {
            endpoints: approved_endpoints(bundle, &self.settings),
            public_base_url: &self.settings.public_base_url,
        })
    }
}

/// Same approved primary is used for admission, scope and the device receipt.
pub fn native_sing_box_sqlx_router<C, L>(
    primary: &PgPool,
    scope: SqlxSubscriptionScope<C, L>,
    settings: ApprovedSingBoxSettings,
) -> Router
where
    C: Fn() -> Result<i64, sqlx::Error> + Send + Sync + 'static,
    L: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
{
    sing_box_with_scope(primary, scope, settings)
}

/// Diagnostic launcher scope only; normal production collation is not assumed.
pub fn diagnostic_ascii_sing_box_sqlx_router(
    primary: &PgPool,
    settings: ApprovedSingBoxSettings,
) -> Router {
    sing_box_with_scope(
        primary,
        super::mobileconfig_producer::diagnostic_ascii_scope(),
        settings,
    )
}

fn sing_box_with_scope<S>(primary: &PgPool, scope: S, settings: ApprovedSingBoxSettings) -> Router
where
    S: ExistingScopePolicy<Endpoint = AssignedEndpoint> + Send + 'static,
{
    sing_box_subscription_router(SingBoxSqlx {
        primary: primary.clone(),
        store: SubscriptionPgPort(SqlxSubscriptionDriver::from_primary(primary.clone(), scope)),
        settings,
    })
}
/// Diagnostic ASCII scope only, sharing the existing token-serving pool and
/// canonical admitted delivery policy. Never invokes the mobile device port.
struct MacosSqlx<S> {
    store: SubscriptionPgPort<SqlxSubscriptionDriver<S>>,
    settings: ApprovedSingBoxSettings,
    policy: crate::smart_dns_delivery_http::SmartDnsDeliveryConfig,
}
impl<S> crate::subscription_macos_config::MacosConfigPorts for MacosSqlx<S>
where
    S: ExistingScopePolicy<Endpoint = AssignedEndpoint> + Send + 'static,
{
    type Bundle = ScopedBundle<AccountDetails, AssignedEndpoint>;
    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        resolve_serving_bundle(&self.store, token)
            .await
            .map_err(|_| ())
    }
    async fn policy(&self) -> Result<Vec<bez_domain::routing_policy::RoutingRule>, ()> {
        self.policy
            .observed_policy()
            .await
            .map(|p| p.rules().to_vec())
            .map_err(|_| ())
    }
    async fn prepare<'a>(
        &'a self,
        bundle: &'a Self::Bundle,
    ) -> Result<PreparedSubscription<'a>, ()> {
        Ok(PreparedSubscription {
            endpoints: approved_endpoints(bundle, &self.settings),
            public_base_url: &self.settings.public_base_url,
        })
    }
}
pub fn diagnostic_ascii_macos_config_router(
    primary: &PgPool,
    settings: ApprovedSingBoxSettings,
    policy: crate::smart_dns_delivery_http::SmartDnsDeliveryConfig,
) -> Router {
    crate::subscription_macos_config::macos_config_router(MacosSqlx {
        store: SubscriptionPgPort(SqlxSubscriptionDriver::from_primary(
            primary.clone(),
            super::mobileconfig_producer::diagnostic_ascii_scope(),
        )),
        settings,
        policy,
    })
}

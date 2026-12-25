//! Ordinary plain and V2Ray delivery over the exact scoped PG query order.
//! The caller supplies approved defaults and the established Happ metadata
//! authority. No automatic startup, ambient configuration or fallback.
use super::{
    sing_box_producer::capture_device, ApprovedHappRouting, AuthoritativeHappMetadata,
    ExistingPlainDelivery, ExistingScopePolicy, HappAnnounceInputs, SqlxHappMetadataPolicy,
    SqlxSubscriptionPorts, SubscriptionDeviceHeaders, SubscriptionEffectFailure,
    SubscriptionHttpEffects,
};
use crate::{
    account_slot_scope::{OrderedAccountEndpoint, SqlxAccountSlotScope},
    subscription_hysteria2::{hysteria2_link, Hysteria2Endpoint},
    subscription_pg_port::AccountDetails,
    subscription_sqlx_http::{
        plain_v2ray_subscription_router, ranking::snapshots::SqlxSubscriptionScope,
    },
    subscription_token::EndpointScope,
    subscription_vless::{vless_link, VlessDefaults, VlessEndpoint, VlessKind, VlessOptions},
};
use axum::Router;
use sqlx::PgPool;
use std::cmp::Ordering;

pub struct ApprovedPlainDefaults {
    pub flow: String,
    pub sni: String,
    pub fingerprint: String,
    pub fragment: Option<String>,
}

fn endpoint_link(
    row: &OrderedAccountEndpoint,
    port: u16,
    uuid: &str,
    defaults: &ApprovedPlainDefaults,
) -> Option<String> {
    let endpoint = &row.assigned;
    let field = |key: &str| endpoint.config.get(key).and_then(serde_json::Value::as_str);
    let query = row
        .query
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    if endpoint.kind == "hysteria2" {
        return hysteria2_link(
            &Hysteria2Endpoint {
                id: &endpoint.id,
                label: &endpoint.label,
                address: &endpoint.address,
                port,
                enabled: endpoint.enabled,
                sni: field("sni"),
                query_sni: query.iter().find(|(k, _)| *k == "sni").map(|(_, v)| *v),
                obfs: field("obfs"),
                obfs_password: field("obfs_password"),
            },
            uuid,
        );
    }
    let kind = if endpoint.kind.is_empty() || endpoint.kind == "vless-reality" {
        VlessKind::Reality
    } else {
        VlessKind::Transport
    };
    vless_link(
        &VlessEndpoint {
            id: &endpoint.id,
            label: &endpoint.label,
            address: &endpoint.address,
            port,
            enabled: endpoint.enabled,
            kind,
            query: &query,
            public_key: field("public_key"),
            short_id: field("short_id"),
            flow: field("flow"),
            sni: field("sni"),
            fingerprint: field("fingerprint"),
            fragment: field("fragment"),
        },
        uuid,
        &VlessDefaults {
            flow: &defaults.flow,
            sni: &defaults.sni,
            fingerprint: &defaults.fingerprint,
            fragment: defaults.fragment.as_deref(),
        },
        &VlessOptions::default(),
    )
}

/// A typed port distinguishes invalid stored values from a valid endpoint
/// with no compatible link. Do not silently drop an out-of-range stored port.
struct PlainEndpoint {
    row: OrderedAccountEndpoint,
    port: u16,
}
struct PlainScope<S>(S);
impl<S: ExistingScopePolicy<Endpoint = OrderedAccountEndpoint>> ExistingScopePolicy
    for PlainScope<S>
{
    type Endpoint = PlainEndpoint;
    async fn load_ordered(
        &self,
        primary: &PgPool,
        sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        self.0
            .load_ordered(primary, sql, client_id, scope)
            .await?
            .into_iter()
            .map(|row| {
                let port = u16::try_from(row.assigned.port)
                    .map_err(|_| sqlx::Error::Protocol("invalid plain subscription port".into()))?;
                Ok(PlainEndpoint { row, port })
            })
            .collect()
    }
}

struct Delivery {
    primary: PgPool,
    defaults: ApprovedPlainDefaults,
}

impl ExistingPlainDelivery<PlainEndpoint> for Delivery {
    async fn capture_hwid(
        &self,
        account: &AccountDetails,
        headers: &SubscriptionDeviceHeaders,
    ) -> Result<(), SubscriptionEffectFailure> {
        capture_device(&self.primary, &account.account_id, headers.fields())
            .await
            .map_err(|_| SubscriptionEffectFailure)
    }
    fn enabled(&self, endpoint: &PlainEndpoint) -> bool {
        endpoint.row.assigned.enabled
    }
    fn format_links(&self, account: &AccountDetails, endpoint: &PlainEndpoint) -> Vec<String> {
        endpoint_link(
            &endpoint.row,
            endpoint.port,
            &account.xray_uuid,
            &self.defaults,
        )
        .into_iter()
        .collect()
    }
}

/// Native pair around the approved ranking, pool and metadata. No other
/// handler or initialization behavior is changed.
pub fn native_plain_v2ray_sqlx_router<C, L, R, I>(
    primary: &PgPool,
    scope: SqlxSubscriptionScope<C, L>,
    metadata: AuthoritativeHappMetadata<R, I>,
    defaults: ApprovedPlainDefaults,
) -> Router
where
    C: Fn() -> Result<i64, sqlx::Error> + Send + Sync + 'static,
    L: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
    R: ApprovedHappRouting + 'static,
    I: HappAnnounceInputs + 'static,
{
    plain_v2ray_subscription_router(SqlxSubscriptionPorts::from_primary(
        primary.clone(),
        PlainScope(SqlxAccountSlotScope(scope.0)),
        SubscriptionHttpEffects {
            metadata: SqlxHappMetadataPolicy::new(primary, metadata),
            delivery: Delivery {
                primary: primary.clone(),
                defaults,
            },
        },
    ))
}

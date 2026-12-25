//! Candidate adapter. Do not mount or export until the optional SQLx lock gate passes.
#[path = "account_bundle_sqlx.rs"]
pub mod account_bundle_sqlx;
#[path = "subscription_happ_announce.rs"]
pub mod happ_announce;
#[path = "subscription_happ_json_sqlx_producer.rs"]
pub mod happ_json_producer;
#[path = "subscription_mobileconfig_sqlx.rs"]
pub mod mobileconfig_producer;
#[path = "subscription_plain_sqlx_producer.rs"]
pub mod plain_sqlx_producer;
#[path = "subscription_sqlx_production.rs"]
mod production;
#[path = "subscription_sing_box_sqlx_producer.rs"]
pub mod sing_box_producer;
#[cfg(target_os = "linux")]
#[path = "subscription_sing_box_startup.rs"]
pub mod sing_box_startup;
pub use crate::subscription_sqlx_http::{
    plain_subscription_router, text_subscription_router, HappTextHttpEffects,
    PlainSubscriptionHttpEffects, SqlxSubscriptionPorts, SubscriptionDeviceHeaders,
};
use crate::{
    subscription_pg_port::{AccountDetails, PgAdmissionRow, SubscriptionPgDriver},
    subscription_token::EndpointScope,
};
pub use production::{
    ApprovedHappMetadata, ApprovedHappRouting, AuthoritativeHappMetadata, ExistingEndpointRanking,
    ExistingHappMetadataPolicy, ExistingPlainDelivery, HappAnnounceInputs, HappLocalTime,
    SqlxHappMetadataPolicy, SqlxScopedEndpointProvider, SubscriptionEffectFailure,
    SubscriptionHttpEffects,
};
use sqlx::{PgPool, Row};
use std::future::Future;

/// The existing assignment/ranking policy remains the sole scope producer.
pub trait ExistingScopePolicy: Sync {
    type Endpoint: Send;

    fn load_ordered(
        &self,
        pool: &PgPool,
        assignment_sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> impl Future<Output = Result<Vec<Self::Endpoint>, sqlx::Error>> + Send;
}

pub struct SqlxSubscriptionDriver<S> {
    primary: PgPool,
    scope: S,
}

impl<S> SqlxSubscriptionDriver<S> {
    /// Caller supplies the configured primary pool. This port cannot create a
    /// second pool or replace its TLS/auth/trust policy.
    pub fn from_primary(primary: PgPool, scope: S) -> Self {
        Self { primary, scope }
    }
}

impl<S: ExistingScopePolicy> SubscriptionPgDriver for SqlxSubscriptionDriver<S> {
    type Endpoint = S::Endpoint;
    type Error = sqlx::Error;

    async fn select_optional_enabled(
        &self,
        sql: &'static str,
        params: [&str; 1],
    ) -> Result<Option<PgAdmissionRow>, Self::Error> {
        let row = sqlx::query(sql)
            .bind(params[0])
            .fetch_optional(&self.primary)
            .await?;
        row.map(|row| {
            Ok(PgAdmissionRow {
                client_id: row.try_get("client_id")?,
                endpoint_scope: row.try_get("endpoint_scope")?,
                details: AccountDetails {
                    account_id: row.try_get("account_id")?,
                    display_name: row.try_get("display_name")?,
                    login: row.try_get("login")?,
                    xray_uuid: row.try_get("xray_uuid")?,
                },
            })
        })
        .transpose()
    }

    async fn touch_token(&self, sql: &'static str, params: [&str; 1]) -> Result<u64, Self::Error> {
        sqlx::query(sql)
            .bind(params[0])
            .execute(&self.primary)
            .await
            .map(|result| result.rows_affected())
    }

    async fn ordered_scope(
        &self,
        sql: &'static str,
        params: [&str; 1],
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, Self::Error> {
        self.scope
            .load_ordered(&self.primary, sql, params[0], scope)
            .await
    }
}

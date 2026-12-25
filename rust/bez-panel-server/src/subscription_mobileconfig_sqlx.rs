//! Candidate Mobileconfig composition. No new connection or route mount at startup.
use super::{production::canonical_subscription_id, SqlxSubscriptionPorts};
use crate::{
    subscription_mobileconfig::http::{mobileconfig_subscription_router, SmartDnsClient},
    subscription_sqlx_http::{ranking::snapshots::SqlxSubscriptionScope, MobileconfigSqlxEffects},
};
use axum::Router;
use sqlx::{PgPool, Row};
use std::cmp::Ordering;

// Same account-key lookup as getSmartDnsClient. The profile only needs these
// two values, not the administrative timestamps or raw subscription token.
const SMART_DNS_CLIENT_SQL: &str =
    "select client_id, enabled from smart_dns_clients where account_id = $1";

struct SqlxMobileconfigEffects {
    primary: PgPool,
}

impl MobileconfigSqlxEffects for SqlxMobileconfigEffects {
    async fn find_smart_dns_client(&self, account_id: &str) -> Result<Option<SmartDnsClient>, ()> {
        read_smart_dns_client(&self.primary, account_id).await.map_err(|_| ())
    }
}

pub(super) async fn read_smart_dns_client(
    primary: &PgPool,
    account_id: &str,
) -> Result<Option<SmartDnsClient>, sqlx::Error> {
    let account_id = canonical_subscription_id(account_id)?;
    sqlx::query(SMART_DNS_CLIENT_SQL)
        .bind(account_id)
        .fetch_optional(primary)
        .await?
        .map(|row| {
            Ok(SmartDnsClient {
                client_id: row.try_get("client_id")?,
                enabled: row.try_get("enabled")?,
            })
        })
        .transpose()
}

/// Keeps checked legacy lookup, usage receipt and scope before DNS lookup,
/// even though the mobileconfig document itself does not use scoped endpoints.
pub fn native_mobileconfig_sqlx_router<C, L>(
    primary: &PgPool,
    scope: SqlxSubscriptionScope<C, L>,
) -> Router
where
    C: Fn() -> Result<i64, sqlx::Error> + Send + Sync + 'static,
    L: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
{
    mobileconfig_with_scope(primary, scope)
}

fn mobileconfig_with_scope<S>(primary: &PgPool, scope: S) -> Router
where
    S: super::ExistingScopePolicy + Send + 'static,
    S::Endpoint: Sync + 'static,
{
    mobileconfig_subscription_router(SqlxSubscriptionPorts::from_primary(
        primary.clone(),
        scope,
        SqlxMobileconfigEffects {
            primary: primary.clone(),
        },
    ))
}

/// Diagnostic only: this explicitly refuses IDs outside the documented
/// qualified ASCII corpus. It is not a production substitute for the legacy
/// deployment locale or the existing ranking run-size guard.
pub fn diagnostic_ascii_mobileconfig_sqlx_router(primary: &PgPool) -> Router {
    mobileconfig_with_scope(primary, diagnostic_ascii_scope())
}

/// Shared explicitly bounded diagnostic ranking; never selected implicitly.
pub(crate) fn diagnostic_ascii_scope() -> impl super::ExistingScopePolicy<
    Endpoint = crate::subscription_sqlx_http::ranking::AssignedEndpoint,
> + Send
       + 'static {
    use crate::subscription_sqlx_http::ranking::{
        snapshots::SqlxRankingEvidence, AccountEndpointRanking,
    };
    let normal = AccountEndpointRanking::scoped_provider(SqlxRankingEvidence::default(), str::cmp);
    super::SqlxScopedEndpointProvider(AsciiAssignmentGuard(normal.0))
}

struct AsciiAssignmentGuard<P>(P);
impl<P> super::ExistingEndpointRanking for AsciiAssignmentGuard<P>
where
    P: super::ExistingEndpointRanking<
        Endpoint = crate::subscription_sqlx_http::ranking::AssignedEndpoint,
    >,
{
    type Endpoint = P::Endpoint;
    fn decode_assignment(&self, row: sqlx::postgres::PgRow) -> Result<Self::Endpoint, sqlx::Error> {
        self.0.decode_assignment(row)
    }
    async fn rank_scoped(
        &self,
        primary: &PgPool,
        rows: Vec<Self::Endpoint>,
        scope: crate::subscription_token::EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        if rows.iter().any(|endpoint| !qualified_id(&endpoint.id)) {
            return Err(sqlx::Error::Protocol(
                "unqualified mobileconfig diagnostic endpoint ID".into(),
            ));
        }
        self.0.rank_scoped(primary, rows, scope).await
    }
}

fn qualified_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

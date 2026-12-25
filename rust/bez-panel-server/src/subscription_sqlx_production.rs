//! Native subscription port composition. No pool construction, route mount, or defaults.
use super::{ExistingScopePolicy, PlainSubscriptionHttpEffects, SubscriptionDeviceHeaders};
use crate::subscription_sqlx_http::HappTextHttpEffects;
use crate::{subscription_pg_port::AccountDetails, subscription_token::EndpointScope};
use axum::http::{HeaderMap, HeaderValue};
use sqlx::{postgres::PgRow, PgPool};
use std::future::Future;

/// SQL ordering belongs to the existing assignment statement; only this
/// existing policy adapter can project/filter it after loading score and
/// health snapshots. There is deliberately no "return every row" fallback.
pub trait ExistingEndpointRanking: Send + Sync {
    type Endpoint: Send;

    fn decode_assignment(&self, row: PgRow) -> Result<Self::Endpoint, sqlx::Error>;
    fn rank_scoped(
        &self,
        primary: &PgPool,
        rows: Vec<Self::Endpoint>,
        scope: EndpointScope,
    ) -> impl Future<Output = Result<Vec<Self::Endpoint>, sqlx::Error>> + Send;
}

pub struct SqlxScopedEndpointProvider<P>(pub P);

pub(super) fn canonical_subscription_id(client_id: &str) -> Result<i64, sqlx::Error> {
    // Admission returns identifiers as text, while the actual IDs are bigint.
    // Parse the canonical text before binding, without float conversion.
    client_id
        .parse::<i64>()
        .ok()
        .filter(|value| value.to_string() == client_id)
        .ok_or_else(|| sqlx::Error::Protocol("invalid canonical subscription id".into()))
}

impl<P: ExistingEndpointRanking> ExistingScopePolicy for SqlxScopedEndpointProvider<P> {
    type Endpoint = P::Endpoint;
    async fn load_ordered(
        &self,
        pool: &PgPool,
        assignment_sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        let client_id = canonical_subscription_id(client_id)?;
        let rows = sqlx::query(assignment_sql)
            .bind(client_id)
            .fetch_all(pool)
            .await?;
        let decoded = rows
            .into_iter()
            .map(|row| self.0.decode_assignment(row))
            .collect::<Result<Vec<_>, _>>()?;
        self.0.rank_scoped(pool, decoded, scope).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubscriptionEffectFailure;

/// Existing account preferences and approved routing/greeting producers.
/// Each call receives only the admitted account projection, never the token.
pub trait ExistingHappMetadataPolicy: Send + Sync {
    fn routing_enabled(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<bool, SubscriptionEffectFailure>> + Send;
    fn approved_routing_link(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<String, SubscriptionEffectFailure>> + Send;
    fn provider_code(&self) -> HeaderValue;
    fn announce(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<HeaderValue, SubscriptionEffectFailure>> + Send;
}

const USER_ROUTING_FLAG_SQL: &str =
    "select routing_enabled from accounts where id = $1 and role = 'user'";

/// Routing links and headers remain under the approved producer, not SQL.
pub trait ApprovedHappMetadata: Send + Sync {
    fn approved_routing_link(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<String, SubscriptionEffectFailure>> + Send;
    fn provider_code(&self) -> HeaderValue;
    fn announce(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<HeaderValue, SubscriptionEffectFailure>> + Send;
}

/// Uses the provided primary; never infers routing or supplies producer defaults.
pub struct SqlxHappMetadataPolicy<P> {
    primary: PgPool,
    approved: P,
}

impl<P> SqlxHappMetadataPolicy<P> {
    pub fn new(primary: &PgPool, approved: P) -> Self {
        Self {
            primary: primary.clone(),
            approved,
        }
    }
}

impl<P: ApprovedHappMetadata> ExistingHappMetadataPolicy for SqlxHappMetadataPolicy<P> {
    async fn routing_enabled(
        &self,
        account: &AccountDetails,
    ) -> Result<bool, SubscriptionEffectFailure> {
        let id = canonical_subscription_id(&account.account_id)
            .map_err(|_| SubscriptionEffectFailure)?;
        let persisted = sqlx::query_scalar::<_, Option<bool>>(USER_ROUTING_FLAG_SQL)
            .bind(id)
            .fetch_optional(&self.primary)
            .await
            .map_err(|_| SubscriptionEffectFailure)?;
        Ok(matches!(persisted, Some(Some(true))))
    }

    async fn approved_routing_link(
        &self,
        account: &AccountDetails,
    ) -> Result<String, SubscriptionEffectFailure> {
        self.approved.approved_routing_link(account).await
    }

    fn provider_code(&self) -> HeaderValue {
        self.approved.provider_code()
    }

    async fn announce(
        &self,
        account: &AccountDetails,
    ) -> Result<HeaderValue, SubscriptionEffectFailure> {
        self.approved.announce(account).await
    }
}

/// Established routing producer and provider ID are mandatory: this adapter
/// only supplies the announcement and never manufactures a routing link.
pub trait ApprovedHappRouting: Send + Sync {
    fn approved_routing_link(
        &self,
        account: &AccountDetails,
    ) -> impl Future<Output = Result<String, SubscriptionEffectFailure>> + Send;
    fn provider_code(&self) -> HeaderValue;
}

/// A caller-resolved wall-clock observation in the configured local timezone.
/// Weekday uses the legacy convention Sunday = 0.
pub struct HappLocalTime {
    pub weekday: u8,
    pub hour: u8,
}

/// Supplies one observation and a lazy stream. The caller owns clock,
/// timezone and randomness; acquiring the stream must not draw values.
pub trait HappAnnounceInputs: Send + Sync {
    type Draws: Iterator<Item = f64>;
    fn observe_local(&self) -> Result<(HappLocalTime, Self::Draws), SubscriptionEffectFailure>;
}

pub struct AuthoritativeHappMetadata<R, I> {
    routing: R,
    inputs: I,
    overrides: std::sync::Arc<std::collections::BTreeMap<String, String>>,
}

impl<R, I> AuthoritativeHappMetadata<R, I> {
    pub fn new(
        routing: R,
        inputs: I,
        overrides: std::sync::Arc<std::collections::BTreeMap<String, String>>,
    ) -> Self {
        Self {
            routing,
            inputs,
            overrides,
        }
    }
}

impl<R: ApprovedHappRouting, I: HappAnnounceInputs> ApprovedHappMetadata
    for AuthoritativeHappMetadata<R, I>
{
    async fn approved_routing_link(
        &self,
        account: &AccountDetails,
    ) -> Result<String, SubscriptionEffectFailure> {
        self.routing.approved_routing_link(account).await
    }

    fn provider_code(&self) -> HeaderValue {
        self.routing.provider_code()
    }

    async fn announce(
        &self,
        account: &AccountDetails,
    ) -> Result<HeaderValue, SubscriptionEffectFailure> {
        use super::happ_announce::{authoritative_announce, AuthoritativeHappGreeting};

        let (local, mut draws) = self.inputs.observe_local()?;
        let value = authoritative_announce(
            AuthoritativeHappGreeting {
                login: &account.login,
                display_name: &account.display_name,
                weekday: local.weekday,
                hour: local.hour,
                overrides: &self.overrides,
            },
            &mut draws,
        )
        .map_err(|_| SubscriptionEffectFailure)?;
        HeaderValue::from_str(&value).map_err(|_| SubscriptionEffectFailure)
    }
}

pub trait ExistingPlainDelivery<T>: Send + Sync {
    fn capture_hwid(
        &self,
        account: &AccountDetails,
        headers: &SubscriptionDeviceHeaders,
    ) -> impl Future<Output = Result<(), SubscriptionEffectFailure>> + Send;
    fn enabled(&self, endpoint: &T) -> bool;
    fn format_links(&self, account: &AccountDetails, endpoint: &T) -> Vec<String>;
}

pub struct SubscriptionHttpEffects<M, D> {
    pub metadata: M,
    pub delivery: D,
}

impl<T, M, D> PlainSubscriptionHttpEffects<T> for SubscriptionHttpEffects<M, D>
where
    M: ExistingHappMetadataPolicy,
    D: ExistingPlainDelivery<T>,
{
    async fn metadata(&self, account: &AccountDetails) -> Result<HeaderMap, ()> {
        let enabled = self
            .metadata
            .routing_enabled(account)
            .await
            .map_err(|_| ())?;
        let mut headers = HeaderMap::new();
        headers.insert("profile-title", HeaderValue::from_static("BezVPN"));
        headers.insert("profile-update-interval", HeaderValue::from_static("1"));
        headers.insert(
            "routing-enable",
            HeaderValue::from_static(if enabled { "1" } else { "0" }),
        );
        if enabled {
            let link = self
                .metadata
                .approved_routing_link(account)
                .await
                .map_err(|_| ())?;
            headers.insert("routing", HeaderValue::from_str(&link).map_err(|_| ())?);
        }
        headers.insert("providerid", self.metadata.provider_code());
        headers.insert(
            "announce",
            self.metadata.announce(account).await.map_err(|_| ())?,
        );
        Ok(headers)
    }

    async fn capture_hwid(
        &self,
        account: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> Result<(), ()> {
        self.delivery
            .capture_hwid(account, device)
            .await
            .map_err(|_| ())
    }

    fn enabled(&self, endpoint: &T) -> bool {
        self.delivery.enabled(endpoint)
    }

    fn format_links(&self, account: &AccountDetails, endpoint: &T) -> Vec<String> {
        self.delivery.format_links(account, endpoint)
    }
}

impl<T, M, D> HappTextHttpEffects<T> for SubscriptionHttpEffects<M, D>
where
    M: ExistingHappMetadataPolicy,
    D: ExistingPlainDelivery<T>,
{
    async fn routing_prefix(&self, account: &AccountDetails) -> Result<Option<String>, ()> {
        // Fastify checks routing again after best-effort capture for Happ text.
        if self
            .metadata
            .routing_enabled(account)
            .await
            .map_err(|_| ())?
        {
            self.metadata
                .approved_routing_link(account)
                .await
                .map(Some)
                .map_err(|_| ())
        } else {
            Ok(None)
        }
    }
}

//! Detached driver contract for the plain subscription. No pool or HTTP wiring.
use crate::subscription_token::{
    BoundTokenQuery, EligibleBundleRow, EndpointScope, TokenBundleStore,
};
use std::future::Future;

pub const ASSIGNED_ENDPOINTS_SQL: &str = "select e.id, e.label, e.kind, e.address, e.port, e.profile_id, e.enabled, e.sort_order, e.config
     from client_profiles cp
     join endpoints e on e.id = cp.endpoint_id
     where cp.client_id = $1
     order by e.sort_order, e.id";

/// Decode only named columns; the optional driver should ignore st.token.
pub struct PgAdmissionRow {
    pub client_id: String,
    pub endpoint_scope: String,
    pub details: AccountDetails,
}

/// The client UUID is needed by existing approved link serializers.
/// Deliberately no Debug or Display implementation on this carrier.
pub struct AccountDetails {
    pub account_id: String,
    pub display_name: String,
    pub login: String,
    pub xray_uuid: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PgAdmissionError {
    Lookup,
    InvalidScope,
    Touch,
    Scope,
}

/// Existing pool query contract, bound positional values, and existing
/// endpoint policy are kept separate from credential decoding and sequencing.
pub trait SubscriptionPgDriver: Sync {
    type Endpoint: Send;
    type Error: Send;

    fn select_optional_enabled(
        &self,
        sql: &'static str,
        params: [&str; 1],
    ) -> impl Future<Output = Result<Option<PgAdmissionRow>, Self::Error>> + Send;

    fn touch_token(
        &self,
        sql: &'static str,
        params: [&str; 1],
    ) -> impl Future<Output = Result<u64, Self::Error>> + Send;

    /// Read assignments for the provided client, then existing score and health
    /// snapshots, then orderAccountSubscriptionEndpoints with the provided scope.
    fn ordered_scope(
        &self,
        sql: &'static str,
        params: [&str; 1],
        scope: EndpointScope,
    ) -> impl Future<Output = Result<Vec<Self::Endpoint>, Self::Error>> + Send;
}

pub struct SubscriptionPgPort<D>(pub D);

impl<D: SubscriptionPgDriver> TokenBundleStore for SubscriptionPgPort<D> {
    type Details = AccountDetails;
    type Endpoint = D::Endpoint;
    type Error = PgAdmissionError;

    async fn select_enabled(
        &self,
        query: BoundTokenQuery<'_>,
    ) -> Result<Option<EligibleBundleRow<AccountDetails>>, Self::Error> {
        let row = self
            .0
            .select_optional_enabled(query.sql(), query.parameters())
            .await
            .map_err(|_| PgAdmissionError::Lookup)?;
        row.map(|row| {
            let scope = match row.endpoint_scope.as_str() {
                "all" => EndpointScope::All,
                "working" => EndpointScope::Working,
                _ => return Err(PgAdmissionError::InvalidScope),
            };
            Ok(EligibleBundleRow {
                client_id: row.client_id,
                scope,
                details: row.details,
            })
        })
        .transpose()
    }

    async fn touch_last_used(&self, query: BoundTokenQuery<'_>) -> Result<(), Self::Error> {
        // Legacy does not check rows affected and does not retry the touch.
        self.0
            .touch_token(query.sql(), query.parameters())
            .await
            .map(|_| ())
            .map_err(|_| PgAdmissionError::Touch)
    }

    async fn list_scoped_endpoints(
        &self,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<D::Endpoint>, Self::Error> {
        self.0
            .ordered_scope(ASSIGNED_ENDPOINTS_SQL, [client_id], scope)
            .await
            .map_err(|_| PgAdmissionError::Scope)
    }
}

//! Detached adapter for the legacy enabled-join, touch and scoped bundle boundary.
use std::future::Future;

pub const FIND_ENABLED_BUNDLE_SQL: &str = "select
       a.id::text as account_id,
       a.display_name,
       a.login,
       a.endpoint_scope,
       vc.id::text as client_id,
       vc.xray_uuid::text as xray_uuid,
       st.token
     from subscription_tokens st
     join vpn_clients vc on vc.id = st.client_id
     join accounts a on a.id = vc.account_id
     where st.token = $1 and st.enabled = true and vc.enabled = true and a.enabled = true";

pub const TOUCH_TOKEN_SQL: &str =
    "update subscription_tokens set last_used_at = now() where token = $1";

/// SQL and its single bound parameter remain separate. No Debug/Display: never
/// interpolate or log the token. Only the repository adapter needs the bind value.
pub struct BoundTokenQuery<'a> {
    sql: &'static str,
    token: &'a str,
}

impl<'a> BoundTokenQuery<'a> {
    pub fn sql(&self) -> &'static str {
        self.sql
    }
    pub fn parameters(&self) -> [&'a str; 1] {
        [self.token]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EndpointScope {
    All,
    Working,
}

/// Only rows returned from the enabled join may be mapped to this type. The
/// legacy SQL selects the token, but the plain route never carries it forward.
pub struct EligibleBundleRow<D> {
    pub client_id: String,
    pub scope: EndpointScope,
    pub details: D,
}

pub struct ScopedBundle<D, Endpoint> {
    pub details: D,
    pub endpoints: Vec<Endpoint>,
}

pub trait TokenBundleStore {
    type Details;
    type Endpoint;
    type Error;

    fn select_enabled(
        &self,
        query: BoundTokenQuery<'_>,
    ) -> impl Future<Output = Result<Option<EligibleBundleRow<Self::Details>>, Self::Error>>;

    fn touch_last_used(
        &self,
        query: BoundTokenQuery<'_>,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    /// Preserve the existing endpointsForClient scope policy and result order.
    fn list_scoped_endpoints(
        &self,
        client_id: &str,
        scope: EndpointScope,
    ) -> impl Future<Output = Result<Vec<Self::Endpoint>, Self::Error>>;
}

/// Serving-only effect boundary. Call once for a GET routed here; a shadow
/// comparator must reuse its existing authorized snapshot rather than call
/// this function and duplicate the usage touch.
pub async fn resolve_serving_bundle<S: TokenBundleStore>(
    store: &S,
    token: &str,
) -> Result<Option<ScopedBundle<S::Details, S::Endpoint>>, S::Error> {
    let Some(row) = store
        .select_enabled(BoundTokenQuery {
            sql: FIND_ENABLED_BUNDLE_SQL,
            token,
        })
        .await?
    else {
        return Ok(None);
    };
    store
        .touch_last_used(BoundTokenQuery {
            sql: TOUCH_TOKEN_SQL,
            token,
        })
        .await?;
    let endpoints = store
        .list_scoped_endpoints(&row.client_id, row.scope)
        .await?;
    Ok(Some(ScopedBundle {
        details: row.details,
        endpoints,
    }))
}

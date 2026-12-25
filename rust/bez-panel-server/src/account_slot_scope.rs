//! Add ordered account-link query parameters to the same scoped SQL rows and
//! pass the unchanged assignments through the existing endpoint ranking.

use crate::{
    subscription_pg_port::ASSIGNED_ENDPOINTS_SQL,
    subscription_sqlx::{ExistingEndpointRanking, ExistingScopePolicy},
    subscription_sqlx_http::ranking::AssignedEndpoint,
    subscription_token::EndpointScope,
};
use sqlx::{types::Json, PgPool, Row};
use std::collections::HashMap;

const ORDERED_ASSIGNMENT_PREFIX: &str = "select assigned.*, coalesce(
    (select json_agg(json_build_array(q.key, q.value #>> '{}') order by q.ordinality)
       from json_each(case when jsonb_typeof(assigned.config->'query') = 'object'
                           then (assigned.config->'query')::json else '{}'::json end)
            with ordinality as q(key,value,ordinality)
      where json_typeof(q.value) = 'string'), '[]'::json) as ordered_query
    from (";
const ORDERED_ASSIGNMENT_SUFFIX: &str = ") assigned order by assigned.sort_order, assigned.id";

pub struct OrderedAccountEndpoint {
    pub assigned: AssignedEndpoint,
    pub query: Vec<(String, String)>,
}

/// Explicit only in the account source. Other subscription consumers retain
/// their original SQL and data shape.
pub struct SqlxAccountSlotScope<R>(pub R);

impl<R: ExistingEndpointRanking<Endpoint = AssignedEndpoint>> ExistingScopePolicy
    for SqlxAccountSlotScope<R>
{
    type Endpoint = OrderedAccountEndpoint;

    async fn load_ordered(
        &self,
        primary: &PgPool,
        assignment_sql: &'static str,
        client_id: &str,
        scope: EndpointScope,
    ) -> Result<Vec<Self::Endpoint>, sqlx::Error> {
        if assignment_sql != ASSIGNED_ENDPOINTS_SQL {
            return Err(sqlx::Error::Protocol(
                "unqualified account assignment query".into(),
            ));
        }
        let id = client_id
            .parse::<i64>()
            .ok()
            .filter(|n| n.to_string() == client_id)
            .ok_or_else(|| sqlx::Error::Protocol("invalid canonical account client id".into()))?;
        let sql = ordered_assignment_sql(assignment_sql);
        let rows = sqlx::query(&sql).bind(id).fetch_all(primary).await?;
        let (assignments, query_by_id) =
            decode_ordered_assignments(rows, |row| self.0.decode_assignment(row))?;
        let ranked = self.0.rank_scoped(primary, assignments, scope).await?;
        attach_queries(ranked, query_by_id)
    }
}

fn ordered_assignment_sql(assignment_sql: &str) -> String {
    [
        ORDERED_ASSIGNMENT_PREFIX,
        assignment_sql,
        ORDERED_ASSIGNMENT_SUFFIX,
    ]
    .concat()
}
fn decode_ordered_assignments(
    rows: Vec<sqlx::postgres::PgRow>,
    mut decode: impl FnMut(sqlx::postgres::PgRow) -> Result<AssignedEndpoint, sqlx::Error>,
) -> Result<
    (
        Vec<AssignedEndpoint>,
        HashMap<String, Vec<(String, String)>>,
    ),
    sqlx::Error,
> {
    let mut query_by_id = HashMap::with_capacity(rows.len());
    let mut assignments = Vec::with_capacity(rows.len());
    for row in rows {
        let Json(query) = row.try_get::<Json<Vec<(String, String)>>, _>("ordered_query")?;
        let endpoint = decode(row)?;
        if query_by_id.insert(endpoint.id.clone(), query).is_some() {
            return Err(sqlx::Error::Protocol("duplicate account assignment".into()));
        }
        assignments.push(endpoint);
    }
    Ok((assignments, query_by_id))
}
fn attach_queries(
    rows: Vec<AssignedEndpoint>,
    mut query_by_id: HashMap<String, Vec<(String, String)>>,
) -> Result<Vec<OrderedAccountEndpoint>, sqlx::Error> {
    rows.into_iter()
        .map(|assigned| {
            let query = query_by_id.remove(&assigned.id).ok_or_else(|| {
                sqlx::Error::Protocol("unqualified ranked account assignment".into())
            })?;
            Ok(OrderedAccountEndpoint { assigned, query })
        })
        .collect()
}
#[cfg(all(
    feature = "native-login-runtime",
    feature = "native-install-grants",
    target_os = "linux"
))]
pub(crate) async fn load_ordered_in_transaction(
    conn: &mut sqlx::PgConnection,
    client: i64,
    scope: EndpointScope,
    clock: impl FnOnce() -> Result<i64, sqlx::Error>,
) -> Result<Vec<OrderedAccountEndpoint>, sqlx::Error> {
    use crate::subscription_sqlx_http::ranking::{
        rank_assigned_endpoints, snapshots::load_ranking_in_connection,
    };
    let sql = ordered_assignment_sql(ASSIGNED_ENDPOINTS_SQL);
    let rows = sqlx::query(&sql).bind(client).fetch_all(&mut *conn).await?;
    let (assignments, query_by_id) = decode_ordered_assignments(rows, |row| {
        let endpoint = AssignedEndpoint::from_pg_row(&row)?;
        if !crate::runtime_account::qualified_id(&endpoint.id) {
            return Err(sqlx::Error::Protocol(
                "unqualified account endpoint ID".into(),
            ));
        }
        Ok(endpoint)
    })?;
    let evidence = load_ranking_in_connection(conn, clock).await?;
    let ranked =
        rank_assigned_endpoints(assignments, &evidence, scope, &str::cmp).map_err(|_| {
            sqlx::Error::Protocol("subscription ranking not qualified for admin detail".into())
        })?;
    attach_queries(ranked, query_by_id)
}

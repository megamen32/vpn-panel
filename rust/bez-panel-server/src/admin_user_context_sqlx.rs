//! Read-only, minimal backing data for a future admin user overview.
//! This is not the interactive legacy user page, nor a mounted route.
use serde_json::Value;
use sqlx::{postgres::PgRow, PgPool, Row};

use crate::{
    session_admission::{read_session, require_role, Admission, Role},
    session_sqlx::SqlxSessionStore,
};

const USER_CONTEXT: &str = r#"
select a.login, a.display_name, a.enabled as account_enabled, vc.enabled as client_enabled,
       a.routing_enabled, a.endpoint_scope, dns.enabled as smart_dns_enabled,
       hi.status as happ_status, hi.install_limit as happ_limit,
       case when hi.account_id is not null then
         (select count(*) from happ_hwids hw where hw.account_id = a.id)
       end as happ_registered,
       coalesce((
         select jsonb_agg(jsonb_build_object(
           'label', e.label, 'kind', e.kind, 'enabled', e.enabled,
           'health', case when h.endpoint_id is not null then jsonb_build_object(
             'passed', h.pass_count, 'failed', h.fail_count,
             'checkedAt', case when isfinite(h.checked_at)
               then to_char(h.checked_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') end,
             'checkedAtMs', case when isfinite(h.checked_at)
               then floor(extract(epoch from h.checked_at) * 1000)::bigint end
           ) end
         ) order by e.sort_order, e.id)
         from client_profiles cp
         join endpoints e on e.id = cp.endpoint_id
         left join endpoint_health h on h.endpoint_id = e.id
         where cp.client_id = vc.id
       ), '[]'::jsonb)::text as assigned_endpoints
from accounts a
join vpn_clients vc on vc.account_id = a.id
left join smart_dns_clients dns on dns.account_id = a.id
left join happ_installs hi on hi.account_id = a.id
where a.role = 'user' and a.id = ($1::text)::bigint
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AdminContextScope {
    All,
    Working,
}

pub struct AdminEndpointHealthFacts {
    pub passed: i32,
    pub failed: i32,
    pub checked_at: Option<String>,
    pub checked_at_ms: Option<i64>,
}

pub struct AdminAssignedEndpoint {
    pub label: String,
    pub kind: String,
    pub enabled: bool,
    pub health: Option<AdminEndpointHealthFacts>,
}

pub struct AdminHappContext {
    pub status: i32,
    pub limit: i32,
    pub registered: u32,
}

pub struct AdminUserContext {
    pub login: String,
    pub display_name: String,
    pub account_enabled: bool,
    pub client_enabled: bool,
    pub happ_routing_enabled: bool,
    pub scope: AdminContextScope,
    /// None means no persisted Smart DNS client, not a failed query.
    pub smart_dns_enabled: Option<bool>,
    pub happ: Option<AdminHappContext>,
    pub assigned_endpoints: Vec<AdminAssignedEndpoint>,
}

pub enum AdminUserContextOutcome {
    Forbidden,
    NotFound,
    Available(AdminUserContext),
}

/// Database or row errors remain opaque to any presentation caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminUserContextUnavailable;

#[derive(Clone)]
pub struct SqlxAdminUserContext {
    pool: PgPool,
    sessions: SqlxSessionStore,
}

impl SqlxAdminUserContext {
    pub fn from_pool(pool: PgPool) -> Self {
        Self {
            sessions: SqlxSessionStore::from_pool(pool.clone()),
            pool,
        }
    }

    /// The request cookie must be parsed by the existing HTTP boundary.
    /// Read eligibility afresh. Denied requests never reach the target query.
    pub async fn load(
        &self,
        session_cookie: Option<&str>,
        target_id: &str,
    ) -> Result<AdminUserContextOutcome, AdminUserContextUnavailable> {
        let session = read_session(&self.sessions, session_cookie)
            .await
            .map_err(|_| AdminUserContextUnavailable)?;
        if require_role(session.map(|principal| principal.role), Role::Admin, None)
            != Admission::Allow
        {
            return Ok(AdminUserContextOutcome::Forbidden);
        }
        let row = sqlx::query(USER_CONTEXT)
            .bind(target_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AdminUserContextUnavailable)?;
        match row {
            None => Ok(AdminUserContextOutcome::NotFound),
            Some(row) => project(&row)
                .map(AdminUserContextOutcome::Available)
                .ok_or(AdminUserContextUnavailable),
        }
    }
}

fn endpoint(value: &Value) -> Option<AdminAssignedEndpoint> {
    let optional_health = value.get("health")?;
    let health = if optional_health.is_null() {
        None
    } else {
        let date = optional_health.get("checkedAt")?;
        let checked_at = if date.is_null() {
            None
        } else {
            Some(date.as_str()?.to_owned())
        };
        let count = |field| i32::try_from(optional_health.get(field)?.as_i64()?).ok();
        let epoch = optional_health.get("checkedAtMs")?;
        let checked_at_ms = if epoch.is_null() {
            None
        } else {
            Some(epoch.as_i64()?)
        };
        Some(AdminEndpointHealthFacts {
            passed: count("passed")?,
            failed: count("failed")?,
            checked_at,
            checked_at_ms,
        })
    };
    Some(AdminAssignedEndpoint {
        label: value.get("label")?.as_str()?.to_owned(),
        kind: value.get("kind")?.as_str()?.to_owned(),
        enabled: value.get("enabled")?.as_bool()?,
        health,
    })
}

pub(crate) fn project(row: &PgRow) -> Option<AdminUserContext> {
    let scope = match row.try_get::<String, _>("endpoint_scope").ok()?.as_str() {
        "all" => AdminContextScope::All,
        "working" => AdminContextScope::Working,
        _ => return None,
    };
    let happ = match (
        row.try_get::<Option<i32>, _>("happ_status").ok()?,
        row.try_get::<Option<i32>, _>("happ_limit").ok()?,
        row.try_get::<Option<i64>, _>("happ_registered").ok()?,
    ) {
        (None, None, None) => None,
        (Some(status), Some(limit), Some(registered)) => Some(AdminHappContext {
            status,
            limit,
            registered: u32::try_from(registered).ok()?,
        }),
        _ => return None,
    };
    let assigned: Vec<Value> =
        serde_json::from_str(&row.try_get::<String, _>("assigned_endpoints").ok()?).ok()?;
    Some(AdminUserContext {
        login: row.try_get("login").ok()?,
        display_name: row.try_get("display_name").ok()?,
        account_enabled: row.try_get("account_enabled").ok()?,
        client_enabled: row.try_get("client_enabled").ok()?,
        happ_routing_enabled: row.try_get("routing_enabled").ok()?,
        scope,
        smart_dns_enabled: row.try_get("smart_dns_enabled").ok()?,
        happ,
        assigned_endpoints: assigned.iter().map(endpoint).collect::<Option<Vec<_>>>()?,
    })
}

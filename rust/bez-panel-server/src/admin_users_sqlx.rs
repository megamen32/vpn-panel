//! SQLx bridge for the legacy admin read projections. The caller owns the pool.
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Row};

use crate::{
    admin_users_http::{AdminHealthService, AdminUsersService},
    session_admission::{read_session, SessionPrincipal},
    session_sqlx::SqlxSessionStore,
};

// Same joins, role filter, latest enabled token and profile/account order as listUsers.
const LIST_USERS: &str = r#"
select a.id::text as account_id, a.login, a.display_name, a.enabled,
       a.routing_enabled, a.endpoint_scope,
       vc.id::text as client_id, vc.xray_uuid::text as xray_uuid, vc.enabled as client_enabled,
       (select st.token from subscription_tokens st
        where st.client_id = vc.id and st.enabled = true
        order by st.created_at desc limit 1) as token,
       coalesce(array_agg(cp.endpoint_id order by e.sort_order) filter (where cp.endpoint_id is not null), '{}') as profiles,
       (select count(*)::int from happ_hwids hw where hw.account_id = a.id) as device_count,
       (select hi.status from happ_installs hi where hi.account_id = a.id) as happ_status,
       sdc.client_id as smart_dns_client_id, sdc.enabled as smart_dns_enabled
from accounts a
join vpn_clients vc on vc.account_id = a.id
left join client_profiles cp on cp.client_id = vc.id
left join endpoints e on e.id = cp.endpoint_id
left join smart_dns_clients sdc on sdc.account_id = a.id
where a.role = 'user'
group by a.id, vc.id, sdc.client_id, sdc.enabled
order by a.created_at desc
"#;

fn project_user(row: PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "account_id": row.try_get::<String, _>("account_id")?,
        "login": row.try_get::<String, _>("login")?,
        "display_name": row.try_get::<String, _>("display_name")?,
        "enabled": row.try_get::<bool, _>("enabled")?,
        "routing_enabled": row.try_get::<bool, _>("routing_enabled")?,
        "endpoint_scope": row.try_get::<String, _>("endpoint_scope")?,
        "client_id": row.try_get::<String, _>("client_id")?,
        "xray_uuid": row.try_get::<String, _>("xray_uuid")?,
        "client_enabled": row.try_get::<bool, _>("client_enabled")?,
        "token": row.try_get::<Option<String>, _>("token")?,
        "profiles": row.try_get::<Vec<String>, _>("profiles")?,
        "device_count": row.try_get::<i32, _>("device_count")?,
        "happ_status": row.try_get::<Option<i32>, _>("happ_status")?,
        "smart_dns_client_id": row.try_get::<Option<String>, _>("smart_dns_client_id")?,
        "smart_dns_enabled": row.try_get::<Option<bool>, _>("smart_dns_enabled")?,
    }))
}

#[derive(Clone)]
pub struct SqlxAdminUsers {
    pool: PgPool,
    sessions: SqlxSessionStore,
}

impl SqlxAdminUsers {
    pub fn from_pool(pool: PgPool) -> Self {
        Self {
            sessions: SqlxSessionStore::from_pool(pool.clone()),
            pool,
        }
    }
}

impl AdminUsersService for SqlxAdminUsers {
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        read_session(&self.sessions, Some(cookie))
            .await
            .map_err(|_| ())
    }

    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        sqlx::query(LIST_USERS)
            .try_map(project_user)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| ())
    }
}

// node-postgres returns NUMERIC as text and serializes Date in UTC at
// millisecond precision. Do not silently turn speed into a JSON number.
const LIST_ENDPOINT_HEALTH: &str = r#"
select endpoint_id, latency_ms, speed_mbps::text as speed_mbps, exit_ip,
       pass_count, fail_count, sites::text as sites,
       case when isfinite(checked_at)
         then to_char(checked_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       end as checked_at
from endpoint_health
order by endpoint_id
"#;

fn project_endpoint_health(row: PgRow) -> Result<Value, sqlx::Error> {
    let sites: String = row.try_get("sites")?;
    let sites: Value =
        serde_json::from_str(&sites).map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    Ok(json!({
        "endpoint_id": row.try_get::<String, _>("endpoint_id")?,
        "latency_ms": row.try_get::<Option<i32>, _>("latency_ms")?,
        "speed_mbps": row.try_get::<Option<String>, _>("speed_mbps")?,
        "exit_ip": row.try_get::<Option<String>, _>("exit_ip")?,
        "pass_count": row.try_get::<i32, _>("pass_count")?,
        "fail_count": row.try_get::<i32, _>("fail_count")?,
        "sites": sites,
        "checked_at": row.try_get::<Option<String>, _>("checked_at")?,
    }))
}

impl AdminHealthService for SqlxAdminUsers {
    async fn endpoint_health(&self) -> Result<Vec<Value>, ()> {
        sqlx::query(LIST_ENDPOINT_HEALTH)
            .try_map(project_endpoint_health)
            .fetch_all(&self.pool)
            .await
            .map_err(|_| ())
    }
}

// Reuse exact legacy projections, omit endpoint address/config fields not rendered by dashboard.
// A read-only repeatable snapshot keeps global counts and user badges coherent.
#[cfg(all(feature = "native-login-runtime", feature = "native-install-grants"))]
impl SqlxAdminUsers {
    pub(crate) async fn dashboard_rows(&self) -> Result<Value, ()> {
        let mut tx = self.pool.begin().await.map_err(|_| ())?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(|_| ())?;
        let users = sqlx::query(LIST_USERS)
            .try_map(project_user)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ())?;
        let endpoints=sqlx::query("select id,label,kind,enabled from endpoints order by sort_order,id")
            .try_map(|row:PgRow|Ok(json!({"id":row.try_get::<String,_>("id")?,"label":row.try_get::<String,_>("label")?,"kind":row.try_get::<String,_>("kind")?,"enabled":row.try_get::<bool,_>("enabled")?})))
            .fetch_all(&mut *tx).await.map_err(|_|())?;
        let health = sqlx::query(LIST_ENDPOINT_HEALTH)
            .try_map(project_endpoint_health)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ())?;
        let total_devices = sqlx::query_scalar::<_, i64>("select count(*) from happ_hwids")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ())?;
        tx.commit().await.map_err(|_| ())?;
        Ok(
            json!({"users":users,"endpoints":endpoints,"health":health,"totalDevices":total_devices}),
        )
    }
}

#[cfg(target_os = "linux")]
impl SqlxAdminUsers {
    pub(crate) async fn allowlist_admin_login(&self, id: &str) -> Result<Option<String>, ()> {
        let n = id.parse::<i64>().map_err(|_| ())?;
        if n <= 0 || n.to_string() != id {
            return Err(());
        }
        sqlx::query_scalar(
            "select login from accounts where id=$1 and role='admin' and enabled=true",
        )
        .bind(n)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| ())
    }
}

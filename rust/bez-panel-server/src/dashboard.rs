use super::*;
use bez_panel_server::presentation_dashboard::{render, User, UserActivity};
use serde_json::Value;
use std::collections::HashMap;
#[path = "test_center.rs"]
mod center;
#[path = "network.rs"]
pub(super) mod network;
pub(super) async fn tests(State(s): State<Store>) -> Result<Response, StatusCode> {
    let (endpoints, plan, scores) = tokio::join!(
        routes(&s),
        tokio::fs::read(test_plan::path().await?),
        sqlx::query_scalar::<_, String>(include_str!("test_scores.sql")).fetch_all(&s.db)
    );
    let plan = serde_json::from_slice(&plan.map_err(|_| UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
    let scores = scores
        .map_err(|_| UNAVAILABLE)?
        .iter()
        .map(|r| serde_json::from_str(r))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| UNAVAILABLE)?;
    let html = center::render(endpoints?, &plan, &scores);
    Ok(([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response())
}

async fn routes(store: &Store) -> Result<Vec<Value>, StatusCode> {
    let rows = sqlx::query_scalar::<_,String>("SELECT row_to_json(r)::text FROM (
        SELECT e.id,e.label,e.enabled,e.kind,e.address,e.port,h.pass_count,h.fail_count,h.last_ok,h.latency_ms,h.speed_mbps,h.exit_ip,h.sites,
        to_char(h.checked_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI UTC') checked,
        floor(extract(epoch from h.checked_at))::bigint stamp
        FROM endpoints e LEFT JOIN endpoint_health h ON h.endpoint_id=e.id ORDER BY e.sort_order,e.id) r")
        .fetch_all(&store.db).await.map_err(|_|UNAVAILABLE)?;
    let path = std::env::var_os("VPN_PANEL_FOREIGN_HEALTH_CACHE")
        .unwrap_or_else(|| "data/foreign-endpoint-health.json".into());
    let foreign: Value = tokio::fs::read(path)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    rows.iter()
        .map(|r| {
            let mut row: Value = serde_json::from_str(r).map_err(|_| UNAVAILABLE)?;
            if let Some(ok) = row["id"]
                .as_str()
                .and_then(|id| foreign["results"][id].as_bool())
            {
                row["foreign"] = serde_json::json!({
                    "foreign_stamp": foreign["foreign_stamp"],
                    "ok": ok
                });
            }
            Ok(row)
        })
        .collect()
}
async fn router_status() -> Value {
    let path = std::env::var_os("VPN_PANEL_DESYNC_STATUS_CACHE")
        .unwrap_or_else(|| "data/router-desync-status.json".into());
    tokio::fs::read(path)
        .await
        .ok()
        .and_then(|s| serde_json::from_slice(&s).ok())
        .unwrap_or_default()
}
pub(super) async fn detail(
    State(s): State<Store>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Response, StatusCode> {
    let records: Value =
        serde_json::from_str(&accounts::users(&s).await?).map_err(|_| UNAVAILABLE)?;
    let wanted = id.to_string();
    let account = records["users"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["account_id"] == wanted))
        .ok_or(StatusCode::NOT_FOUND)?;
    let (endpoints, details, provider, traffic) = tokio::join!(
        routes(&s),
        sqlx::query_scalar::<_, String>(include_str!("user_detail.sql"))
            .bind(id)
            .fetch_one(&s.db),
        happ_admin::provider(),
        traffic_collect::detail(&s, id)
    );
    let mut data: Value =
        serde_json::from_str(&details.map_err(|_| UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
    data["traffic"] = traffic;
    data["dnsHost"] = s.site.dns_host.as_str().into();
    let html = bez_panel_server::presentation_dashboard::detail(
        &s.base,
        &with_grants(&s, account.clone())?,
        &endpoints?,
        &data,
        &provider?,
        std::env::var("BEZ_CLIENT_VERSION")
            .is_ok_and(|version| bez_panel_server::invitation::read_by(&version)),
    );
    Ok(([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response())
}
fn with_grants(store: &Store, v: Value) -> Result<User, StatusCode> {
    let grants = v["token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|token| {
            let id = v["account_id"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .ok_or(UNAVAILABLE)?;
            Ok::<_, StatusCode>((
                bootstrap::issue_for(store, true, id, token)?,
                bootstrap::issue_for(store, false, id, token)?,
            ))
        })
        .transpose()?;
    Ok(User {
        data: v,
        grants,
        activity: UserActivity::default(),
    })
}
async fn user_activity(store: &Store) -> Result<HashMap<String, UserActivity>, StatusCode> {
    sqlx::query_as::<_, (String, Option<String>, Option<f64>, Option<String>)>(include_str!(
        "user_activity.sql"
    ))
    .fetch_all(&store.db)
    .await
    .map_err(|_| UNAVAILABLE)
    .map(|rows| {
        rows.into_iter()
            .map(|(id, last_check_in, speed, measured_at)| {
                (
                    id,
                    UserActivity {
                        last_check_in,
                        speed_test: speed.zip(measured_at),
                    },
                )
            })
            .collect()
    })
}

pub(super) async fn home(
    State(store): State<Store>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let principal = read_session(&store, sid(&headers)).await?;
    let body = if principal.is_some_and(|p| p.role == Role::Admin) {
        let (records, endpoints, geo, router, activity) = tokio::join!(
            accounts::users(&store),
            routes(&store),
            geo_auto::snapshot(),
            router_status(),
            user_activity(&store)
        );
        #[derive(serde::Deserialize)]
        struct List {
            users: Vec<Value>,
        }
        let list: List = serde_json::from_str(&records?).map_err(|_| UNAVAILABLE)?;
        let activity = activity?;
        let users = list
            .users
            .into_iter()
            .map(|v| {
                let acquired = v["account_id"].as_str().and_then(|id| activity.get(id));
                with_grants(&store, v).map(|user| User {
                    activity: acquired.cloned().unwrap_or_default(),
                    ..user
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let now = std::time::UNIX_EPOCH
            .elapsed()
            .map_err(|_| UNAVAILABLE)?
            .as_secs() as i64;
        render(&store.base, &users, &endpoints?, &geo, &router, now)
    } else {
        login_page(LoginKind::Admin, None)
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Html(body)).into_response())
}

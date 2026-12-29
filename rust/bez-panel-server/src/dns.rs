use super::{health::valid_key, Store, UNAVAILABLE};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use bez_platform::{
    policy::follow::AuthorId,
    routing::*,
    smart_dns::{default_smart_dns_policy, smart_dns_mode_clients, SmartDnsClientInput},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[path = "dns_admin.rs"]
mod admin;
pub(crate) use admin::export;
pub(super) use admin::{check, delivery, delivery_status, route};
#[path = "dns_author.rs"]
mod author;
#[path = "dns_delivery.rs"]
mod worker;
pub(super) use worker::{lock, resume, save, write};

#[derive(Serialize)]
pub(super) struct Policy {
    #[serde(skip)]
    pub(super) updated: Option<String>,
    pub(super) rules: Vec<RoutingRule>,
    pub(super) revision: String,
}
impl Policy {
    pub(super) fn router_domains(self) -> std::collections::BTreeSet<String> {
        compile_dns_routing_rules(&self.rules, RoutingCondition::InternalDns)
            .into_iter()
            .filter(|r| r.through.first() != Some(&RoutingTarget::Direct))
            .map(|r| r.text)
            .collect()
    }
}

#[derive(Deserialize)]
struct Protected {
    #[serde(rename = "proxyOnlySuffixes")]
    suffixes: Vec<String>,
}

fn revision(rules: &[RoutingRule]) -> Option<String> {
    Some(hex::encode(Sha256::digest(serde_json::to_vec(rules).ok()?)))
}
fn normalized(input: Value, protected: &[String], lan: &OpenAiLanPolicy) -> Option<Policy> {
    let updated = input["updatedAt"].as_str().map(String::from);
    let source = match input.get("rules") {
        Some(Value::Array(rows)) => normalize_routing_rules(
            &serde_json::from_value::<Vec<RoutingRule>>(Value::Array(rows.clone())).ok()?,
        )
        .ok()?,
        _ => migrate_legacy_smart_dns_policy_to_routing_rules(&serde_json::from_value(input).ok()?)
            .ok()?,
    };
    let defaults = protected.iter().map(|text| RoutingRule {
        id: format!("protected:{text}"),
        text: text.clone(),
        match_kind: RoutingMatch::Suffix,
        through: vec![RoutingTarget::Vpn2],
        conditions: vec![
            RoutingCondition::ExternalDns,
            RoutingCondition::InternalDns,
            RoutingCondition::Vpn,
        ],
    });
    let kept = source.into_iter().filter(|r| {
        !r.id.starts_with("protected:")
            && (r.through.first() == Some(&RoutingTarget::Vpn2)
                || !protected
                    .iter()
                    .any(|s| &r.text == s || r.text.ends_with(&format!(".{s}"))))
    });
    let combined: Vec<_> = defaults.chain(kept).collect();
    let rules = normalize_routing_rules(&apply_open_ai_lan_policy(&combined, lan)).ok()?;
    let revision = revision(&rules)?;
    Some(Policy {
        rules,
        revision,
        updated,
    })
}
fn normalize(input: Value) -> Result<Policy, StatusCode> {
    let protected: Protected = serde_json::from_str(include_str!(
        "../../../deploy/smartdns/protected-policy.json"
    ))
    .map_err(|_| UNAVAILABLE)?;
    let lan=serde_json::from_str(include_str!("../../../deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json")).map_err(|_|UNAVAILABLE)?;
    normalized(input, &protected.suffixes, &lan).ok_or(UNAVAILABLE)
}
pub(super) async fn read_policy(path: &std::path::Path) -> Result<Policy, StatusCode> {
    for attempt in 0..3 {
        let input = match tokio::fs::read(path).await {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(value) => value,
                Err(_) if attempt < 2 => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    continue;
                }
                Err(_) => return Err(UNAVAILABLE),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                serde_json::to_value(default_smart_dns_policy()).map_err(|_| UNAVAILABLE)?
            }
            Err(_) => return Err(UNAVAILABLE),
        };
        return normalize(input);
    }
    Err(UNAVAILABLE)
}

/// Whose rules a home gateway puts above the common ones.
#[derive(Deserialize)]
pub(super) struct Home {
    author: Option<String>,
}
/// Without shared rules the common ones stay. A question that failed is an
/// error: the gateway then keeps the rules it has.
async fn for_home(store: &Store, home: &Home, policy: Policy) -> Result<Policy, StatusCode> {
    let Some(text) = &home.author else {
        return Ok(policy);
    };
    let id = AuthorId::read(text).ok_or(StatusCode::BAD_REQUEST)?;
    let shared = super::shared_policies::read(&store.db, &id).await?;
    let Some(own) = shared.and_then(|publication| publication.policy) else {
        return Ok(policy);
    };
    let rules =
        normalize_routing_rules(&author::overlay(&policy.rules, &own)).map_err(|_| UNAVAILABLE)?;
    Ok(Policy {
        revision: revision(&rules).ok_or(UNAVAILABLE)?,
        rules,
        ..policy
    })
}

pub(super) async fn sync(
    State(store): State<Store>,
    Query(home): Query<Home>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if !valid_key(&headers, store.health_key.as_deref()) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    }
    let policy = for_home(&store, &home, read_policy(&store.policy).await?).await?;
    let rows = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT a.id::text,a.login,a.display_name,d.client_id FROM smart_dns_clients d
        JOIN accounts a ON a.id=d.account_id JOIN vpn_clients v ON v.account_id=a.id
        WHERE a.role='user' AND d.enabled AND a.enabled AND v.enabled ORDER BY a.created_at DESC",
    )
    .fetch_all(&store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let clients: Vec<_> = rows
        .into_iter()
        .flat_map(|(account_id, login, display_name, client_id)| {
            smart_dns_mode_clients(&SmartDnsClientInput {
                account_id,
                login,
                display_name,
                client_id,
                enabled: true,
            })
        })
        .collect();
    let now: String = sqlx::query_scalar(
        "SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')",
    )
    .fetch_one(&store.db)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(
        Json(json!({"ok":true,"clients":clients,"generatedAt":now,"policy":policy}))
            .into_response(),
    )
}

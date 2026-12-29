//! Which server is good in which kind of network, summed over all clients.
//!
//! The table holds a sum per day: no account, device, address or network. The
//! token only proves that the caller is a client.
use super::{bearer, Json, Reply, Request, Shared, State, StatusCode, UNAVAILABLE};
use axum::{extract::FromRequest, response::IntoResponse};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const KINDS: [&str; 3] = ["wifi", "cellular", "ethernet"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    networks: Vec<Network>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    kind: String,
    waits: BTreeMap<String, u32>,
}

fn valid(body: &Body) -> bool {
    body.networks.len() <= 8
        && body.networks.iter().all(|network| {
            KINDS.contains(&network.kind.as_str())
                && (1..=128).contains(&network.waits.len())
                && network
                    .waits
                    .iter()
                    .all(|(id, wait)| id.len() <= 96 && (10..=600_000).contains(wait))
        })
}

pub(super) async fn exchange(State(c): State<Shared>, req: Request) -> Reply {
    let token = bearer(req.headers()).unwrap_or("");
    if super::device_report::account(&c, token).await?.is_none() {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    }
    let body = Json::<Value>::from_request(req, &())
        .await
        .map_err(|e| e.status())?
        .0;
    let Some(body) = serde_json::from_value::<Body>(body).ok().filter(valid) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid network hints"})),
        )
            .into_response());
    };
    let mut tx = c.store.db.begin().await.map_err(|_| UNAVAILABLE)?;
    // Always in one order, so that two clients never wait for each other.
    let mut networks = body.networks;
    networks.sort_by(|a, b| a.kind.cmp(&b.kind));
    for network in &networks {
        // A server the panel does not know is dropped by the join.
        sqlx::query("INSERT INTO bez_network_hints(day,kind,endpoint_id,voices,log_wait)
            SELECT (now() AT TIME ZONE 'UTC')::date,$1,e.id,1,ln(w.value::float8)
            FROM jsonb_each_text($2::text::jsonb) w JOIN endpoints e ON e.id=w.key ORDER BY e.id
            ON CONFLICT(day,kind,endpoint_id) DO UPDATE SET
            voices=bez_network_hints.voices+1,log_wait=bez_network_hints.log_wait+excluded.log_wait")
            .bind(&network.kind).bind(json!(network.waits).to_string())
            .execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    }
    if !networks.is_empty() {
        sqlx::query("DELETE FROM bez_network_hints WHERE day<(now() AT TIME ZONE 'UTC')::date-60")
            .execute(&mut *tx)
            .await
            .map_err(|_| UNAVAILABLE)?;
    }
    // The geometric mean: one very slow device does not spoil a good server.
    let rows: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT kind,endpoint_id,round(exp(sum(log_wait)/sum(voices)))::int
        FROM bez_network_hints WHERE day>=(now() AT TIME ZONE 'UTC')::date-30 GROUP BY kind,endpoint_id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| UNAVAILABLE)?;
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok(Json(json!({"ok":true,"kinds":best(rows)})).into_response())
}

/// The clients read at most 16 KiB, and only the first servers matter to them.
fn best(mut rows: Vec<(String, String, i32)>) -> BTreeMap<String, BTreeMap<String, i32>> {
    rows.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.1.cmp(&b.1)));
    rows.into_iter()
        .fold(BTreeMap::new(), |mut kinds, (kind, id, wait)| {
            let waits: &mut BTreeMap<_, _> = kinds.entry(kind).or_default();
            if waits.len() < 24 {
                waits.insert(id, wait);
            }
            kinds
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_best_servers_of_a_kind_are_answered() {
        let rows = (0..40)
            .map(|index| ("wifi".to_owned(), format!("s{index}"), 1000 - index))
            .collect();
        let kinds = best(rows);
        assert_eq!(kinds["wifi"].len(), 24);
        assert!(kinds["wifi"].contains_key("s39") && !kinds["wifi"].contains_key("s0"));
    }
}

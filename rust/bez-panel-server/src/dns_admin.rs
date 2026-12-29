use super::*;
use axum::extract::Query;
use std::{ffi::OsString, io, path::PathBuf};

pub(super) fn document(p: &Policy) -> Result<Value, StatusCode> {
    let mut doc = serde_json::to_value(p).map_err(|_| UNAVAILABLE)?;
    if let Some(time) = &p.updated {
        doc["updatedAt"] = json!(time);
    }
    Ok(doc)
}
pub(crate) async fn export(mut args: impl Iterator<Item = OsString>) -> io::Result<()> {
    let invalid = || io::Error::other("expected --file PATH [--revision]");
    if args.next().ok_or_else(invalid)? != "--file" {
        return Err(invalid());
    }
    let file = args.next().ok_or_else(invalid)?;
    let revision = match args.next() {
        None => false,
        Some(s) if s == "--revision" && args.next().is_none() => true,
        _ => return Err(invalid()),
    };
    let data = tokio::fs::read(file).await?;
    let p = normalize(serde_json::from_slice(&data)?)
        .map_err(|_| io::Error::other("invalid DNS policy"))?;
    if revision {
        println!("{}", p.revision)
    } else {
        println!(
            "{}",
            document(&p).map_err(|_| io::Error::other("invalid policy"))?
        )
    }
    Ok(())
}
pub(super) fn host(input: &str) -> Option<String> {
    let raw = input.trim();
    let authority = raw
        .split_once("://")
        .map_or(raw, |(_, s)| s)
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?;
    let host = authority
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    route_decision(&[], &host, RoutingCondition::Vpn)
        .ok()
        .map(|d| d.host)
}
pub(in crate::sessions) fn route(input: &str, rules: &[RoutingRule]) -> Option<Value> {
    let host = host(input)?;
    let matched = |condition| {
        let decision = route_decision(rules, &host, condition).ok()?;
        Some(decision.matched_rule_id.and_then(|id| {
            rules
                .iter()
                .find(|r| r.id == id && Some(&r.text) == decision.matched_text.as_ref())
        }))
    };
    let internal = matched(RoutingCondition::InternalDns)?;
    let external = matched(RoutingCondition::ExternalDns)?;
    let vpn = matched(RoutingCondition::Vpn)?;
    let proxy = |r: &RoutingRule| r.through.first() != Some(&RoutingTarget::Direct);
    let local = if internal.is_some_and(proxy) {
        "proxy"
    } else {
        "direct"
    };
    let lan_override = rules.iter().any(|r| {
        !r.id.starts_with("openai-us:")
            && r.conditions.contains(&RoutingCondition::InternalDns)
            && match r.match_kind {
                RoutingMatch::Exact => r.text == host,
                RoutingMatch::Suffix => r.text == host || host.ends_with(&format!(".{}", r.text)),
                RoutingMatch::Set => false,
            }
    });
    let public = if external.map_or(!lan_override, proxy) {
        "proxy"
    } else {
        "direct"
    };
    let edge = if public == "direct" {
        None
    } else if external.is_some_and(|r| r.through.first() == Some(&RoutingTarget::Vusa)) {
        Some("vusa")
    } else {
        Some("public")
    };
    let route = if edge == Some("vusa") {
        "vusa-proxy"
    } else if local == "proxy" && public == "direct" {
        "local-proxy"
    } else {
        public
    };
    let primary = external.or(internal).or(vpn);
    let reason = match primary.map(|r| r.match_kind) {
        Some(RoutingMatch::Exact) => "routing rule exact",
        Some(RoutingMatch::Suffix) => "routing rule suffix",
        _ => "runtime profile default",
    };
    let geo = rules
        .iter()
        .filter(|r| {
            r.match_kind == RoutingMatch::Set && r.conditions.contains(&RoutingCondition::Vpn)
        })
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let vpn_route = vpn
        .and_then(|r| r.through.first())
        .map_or(json!("unknown"), |t| json!(t));
    Some(
        json!({"input":input,"host":host,"route":route,"localRoute":local,"publicRoute":public,"publicEdgeProfile":edge,"reason":reason,"matched":primary.map(|r|&r.text),"vpnRoute":vpn_route,"vpnMatched":vpn.map(|r|&r.text).or((!geo.is_empty()).then_some(&geo)),"dimensions":{"internalDns":local,"externalDns":public,"lan":local,"vpn":vpn_route}}),
    )
}
#[derive(Deserialize)]
pub(in crate::sessions) struct Check {
    url: String,
}
pub(in crate::sessions) async fn check(
    State(s): State<Store>,
    Query(q): Query<Check>,
) -> Result<Json<Value>, StatusCode> {
    let p = read_policy(&s.policy).await?;
    let result = route(&q.url, &p.rules).ok_or(StatusCode::BAD_REQUEST)?;
    Ok(Json(
        json!({"ok":true,"policy":document(&p)?,"result":result}),
    ))
}
pub(super) fn status_path(s: &Store) -> PathBuf {
    std::env::var_os("VPN_PANEL_SMART_DNS_DELIVERY_STATUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut p = s
                .policy
                .canonicalize()
                .unwrap_or_else(|_| (*s.policy).clone())
                .into_os_string();
            p.push(".delivery.json");
            p.into()
        })
}
pub(super) fn status(revision: &str, now: &str, disabled: bool, saved: Option<Value>) -> Value {
    let unknown = |state: &str| json!({"desiredRevision":revision,"state":state,"requestedAt":now,"updatedAt":now});
    if disabled {
        return unknown("disabled");
    }
    let Some(value) = saved else {
        return unknown("pending");
    };
    if value.is_object() && value["desiredRevision"] != revision {
        return unknown("pending");
    }
    match value["state"].as_str() {
        Some("pending" | "applying" | "failed" | "disabled") => value,
        Some("applied")
            if ["haos", "standby"]
                .iter()
                .all(|k| value["targets"][*k]["appliedPolicyRevision"] == revision) =>
        {
            value
        }
        _ => {
            let mut failed = unknown("failed");
            failed["error"] = json!("Could not verify the saved delivery receipt");
            failed
        }
    }
}
pub(in crate::sessions) async fn delivery(State(s): State<Store>) -> Result<Response, StatusCode> {
    let p = read_policy(&s.policy).await?;
    let result = delivery_status(&s, &p).await;
    Ok(([("cache-control", "no-store")], Json(result)).into_response())
}

pub(in crate::sessions) async fn delivery_status(s: &Store, p: &Policy) -> Value {
    let saved = match tokio::fs::read(status_path(s)).await {
        Ok(bytes) => Some(serde_json::from_slice(&bytes).unwrap_or(Value::Null)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(Value::Null),
    };
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    status(
        &p.revision,
        &now,
        std::env::var("VPN_PANEL_HAOS_POLICY_SYNC").as_deref() == Ok("0"),
        saved,
    )
}

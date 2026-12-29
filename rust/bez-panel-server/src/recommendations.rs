use bez_panel_server::private_json;
use bez_platform::site_rules::{SiteEgressGuard, SiteGroupSelection};
use serde_json::{json, Value};
use std::{collections::HashSet, path::PathBuf};
use tokio::io::AsyncReadExt;

fn host(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
        && !matches!(s.rsplit('.').next(), Some("local" | "localhost" | "lan"))
        && s.split('.').all(|p| {
            (1..=63).contains(&p.len())
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn revision(s: &str) -> Option<(&str, u32)> {
    let (date, n) = s.split_once('.')?;
    (date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        && (1..=9).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_digit()))
    .then_some((date, n.parse().ok()?))
}
fn only(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
}
fn group(mut v: Value) -> Option<Value> {
    if !only(
        &v,
        &[
            "id",
            "name",
            "domains",
            "country",
            "strategy",
            "enabled",
            "routingTag",
            "maxLatencyMs",
            "minSpeedMbps",
            "check",
            "selection",
            "egressGuard",
        ],
    ) {
        return None;
    }
    let name = v["name"].as_str()?;
    if !id(v["id"].as_str()?)
        || name.trim().is_empty()
        || name.encode_utf16().count() > 80
        || !(1..=128).contains(&v["domains"].as_array()?.len())
        || !matches!(v["country"].as_str()?, "auto" | "us" | "de" | "fi")
        || !matches!(v["strategy"].as_str()?, "leastping" | "maxspeed")
    {
        return None;
    }
    if let Some(t) = v.get("routingTag") {
        let t = t.as_str()?;
        let suffix = t.strip_prefix("bez-")?;
        if !id(t)
            || matches!(suffix, "de" | "all" | "api" | "block")
            || [
                "canary-", "dns-", "control-", "site-", "custom-", "heal-", "group-",
            ]
            .iter()
            .any(|p| suffix.starts_with(p))
        {
            return None;
        }
    }
    if let Some(check) = v.get("check") {
        if !matches!(
            check.as_str()?,
            "neutral" | "chatgpt" | "claude" | "youtube" | "telegram"
        ) {
            return None;
        }
    }
    v.as_object_mut()?
        .entry("enabled")
        .or_insert(json!(true))
        .as_bool()?;
    for (k, max) in [("maxLatencyMs", 60000.), ("minSpeedMbps", 100000.)] {
        let n = v.as_object_mut()?.entry(k).or_insert(Value::Null);
        if !n.is_null() {
            n.as_f64().filter(|value| *value > 0. && *value <= max)?;
        }
    }
    if !v["selection"].is_null() {
        v["selection"] =
            json!(serde_json::from_value::<SiteGroupSelection>(v["selection"].clone()).ok()?);
    }
    if !v["egressGuard"].is_null() {
        let guard = serde_json::from_value::<SiteEgressGuard>(v["egressGuard"].clone()).ok()?;
        let mut value = json!(guard);
        if v["egressGuard"].get("denyIps").is_some() {
            value["denyIps"] = json!(guard.deny_ips);
        }
        v["egressGuard"] = value;
    }
    Some(v)
}
fn upgrade(base: &Value, ai: &Value, extra: &[Value]) -> Option<Vec<Value>> {
    let latency = ai["maxLatencyMs"].as_u64()?;
    let speed = ai["minSpeedMbps"].as_f64()?;
    if !only(ai, &["country", "maxLatencyMs", "minSpeedMbps"])
        || !matches!(ai["country"].as_str()?, "auto" | "us")
        || !(1..=60000).contains(&latency)
        || !(0.0..=10000.).contains(&speed)
    {
        return None;
    }
    let defaults = base["groups"]
        .as_array()?
        .iter()
        .filter(|g| !extra.iter().any(|e| e["id"] == g["id"]))
        .filter_map(|g| {
            let mut default = g.clone();
            if g["id"] == "bez-ai-us" {
                default["country"] = ai["country"].clone();
                default["maxLatencyMs"] = json!(latency);
                default["minSpeedMbps"] = if speed == 0. {
                    Value::Null
                } else {
                    ai["minSpeedMbps"].clone()
                };
            }
            let domains = default["domains"].as_array_mut()?;
            domains.retain(|d| {
                !extra
                    .iter()
                    .any(|e| e["domains"].as_array().is_some_and(|a| a.contains(d)))
            });
            (!domains.is_empty()).then_some(default)
        });
    Some(defaults.chain(extra.iter().cloned()).collect())
}
fn parse(base: &Value, mut v: Value) -> Option<Value> {
    let rev = v["revision"].as_str()?;
    let embedded = base["revision"].as_str()?;
    if revision(rev)? < revision(embedded)? {
        return None;
    }
    let same = rev == embedded;
    let sites = v["sites"].as_object()?;
    if sites.len() > 1000
        || sites
            .iter()
            .any(|(k, t)| !host(k) || !matches!(t.as_str(), Some("proxy" | "direct")))
    {
        return None;
    }
    let groups = v["groups"]
        .as_array()?
        .iter()
        .cloned()
        .map(group)
        .collect::<Option<Vec<_>>>()?;
    let groups = match v["schema"].as_u64()? {
        1 if only(&v, &["schema", "revision", "sites", "groups", "ai"]) => {
            upgrade(base, &v["ai"], &groups)?
        }
        2 if only(&v, &["schema", "revision", "sites", "groups"]) => groups,
        _ => return None,
    };
    if groups.len() > 26 {
        return None;
    }
    let (mut ids, mut tags, mut hosts) = (HashSet::new(), HashSet::new(), HashSet::new());
    for g in &groups {
        let id = g["id"].as_str()?;
        let tag = g["routingTag"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("bez-user-{id}"));
        if !ids.insert(id) || !tags.insert(tag) {
            return None;
        }
        for d in g["domains"].as_array()? {
            let s = d.as_str()?;
            if !host(s) || !hosts.insert(s) {
                return None;
            }
        }
    }
    v.as_object_mut()?.remove("ai");
    v["schema"] = json!(2);
    v["groups"] = Value::Array(groups);
    (!same || v == *base).then_some(v)
}
const MAX: usize = 256 * 1024;
/// A missing file is `Ok(None)`, an unusable one is an error.
async fn stored(base: &Value, path: PathBuf) -> Result<Option<Value>, ()> {
    let file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut data = Vec::new();
    file.take(MAX as u64 + 1)
        .read_to_end(&mut data)
        .await
        .map_err(|_| ())?;
    if data.len() > MAX {
        return Err(());
    }
    serde_json::from_slice(&data)
        .ok()
        .and_then(|doc| parse(base, doc))
        .map(Some)
        .ok_or(())
}
fn path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| default.into())
        .into()
}
fn shared_path() -> PathBuf {
    path(
        "VPN_PANEL_SHARED_POLICY_PATH",
        "data/bez-shared-policy.json",
    )
}
/// The recommendations in force and whether they came from the owner's computer.
pub(super) struct Current {
    pub(super) publication: Option<Value>,
    pub(super) shared: bool,
}
/// The newer of the operator's file and the owner's settings.
fn newest(operator: Option<Value>, shared: Option<Value>) -> Current {
    let version = |v: &Value| {
        v["revision"]
            .as_str()
            .and_then(revision)
            .map(|(date, n)| (date.to_owned(), n))
    };
    let wins = shared
        .as_ref()
        .is_some_and(|s| operator.as_ref().is_none_or(|o| version(s) > version(o)));
    Current {
        publication: if wins { shared } else { operator },
        shared: wins,
    }
}
pub(super) async fn load(base: &Value) -> Current {
    let operator = path(
        "VPN_PANEL_BEZ_RECOMMENDATIONS_PATH",
        "/etc/vpn-panel/bez-recommendations.json",
    );
    let operator = match stored(base, operator).await {
        Ok(None) => Some(base.clone()),
        Ok(found) => found,
        Err(()) => None,
    };
    newest(operator, stored(base, shared_path()).await.ok().flatten())
}
/// The owner's sites and groups as the next revision, or nothing if invalid.
fn next(base: &Value, current: &Value, today: &str, body: &Value) -> Option<Value> {
    if !only(body, &["sites", "groups"]) {
        return None;
    }
    let (date, n) = revision(current["revision"].as_str()?)?;
    let revision = if today > date {
        format!("{today}.1")
    } else {
        format!("{date}.{}", n.checked_add(1)?)
    };
    parse(
        base,
        json!({"schema":2,"revision":revision,"sites":body["sites"],"groups":body["groups"]}),
    )
}
pub(super) enum Shared {
    Saved(String),
    Unchanged(String),
    Invalid,
}
pub(super) async fn share(base: &Value, today: &str, body: &Value) -> std::io::Result<Shared> {
    let path = shared_path();
    let _guard = private_json::lock(path.clone()).await?;
    let now = load(base).await;
    let current = now.publication.as_ref().unwrap_or(base);
    let Some(doc) = next(base, current, today, body) else {
        return Ok(Shared::Invalid);
    };
    if now.shared && doc["sites"] == current["sites"] && doc["groups"] == current["groups"] {
        return Ok(Shared::Unchanged(
            current["revision"].as_str().unwrap_or_default().into(),
        ));
    }
    let revision = doc["revision"].as_str().unwrap_or_default().to_owned();
    tokio::task::spawn_blocking(move || private_json::atomic(&path, &doc))
        .await
        .map_err(std::io::Error::other)??;
    Ok(Shared::Saved(revision))
}
pub(super) fn legacy(v: &Value) -> Option<Value> {
    let groups = v["groups"].as_array()?;
    let preset = groups
        .iter()
        .find(|g| g["id"] == "bez-ai-us")
        .unwrap_or(&Value::Null);
    let ai = json!({"country":if preset["country"]=="us"{"us"}else{"auto"},"maxLatencyMs":preset["maxLatencyMs"].as_f64().unwrap_or(60000.).round().max(1.) as u64,"minSpeedMbps":preset["minSpeedMbps"].as_f64().unwrap_or(0.).min(10000.)});
    let custom = groups
        .iter()
        .filter_map(|g| {
            let id = g["id"].as_str()?;
            if id.len() != 12
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || g["enabled"] != true
                || g.get("routingTag")
                    .is_some_and(|t| *t != format!("bez-user-{id}"))
            {
                return None;
            }
            let mut legacy = g.clone();
            for k in ["enabled", "routingTag", "selection", "egressGuard"] {
                legacy.as_object_mut()?.remove(k);
            }
            if legacy["check"] == "claude" {
                legacy["check"] = json!("neutral");
            }
            Some(legacy)
        })
        .collect::<Vec<_>>();
    Some(json!({"schema":1,"revision":v["revision"],"sites":v["sites"],"groups":custom,"ai":ai}))
}

#[cfg(test)]
#[path = "recommendations_tests.rs"]
mod tests;

//! Account membership and transport policy, independent of files and Xray.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize, Serialize)]
pub(super) struct Client {
    pub id: String,
    pub login: String,
    pub endpoints: BTreeSet<String>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    pub owned: BTreeSet<String>,
    pub clients: Vec<Client>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inbound {
    pub endpoints: BTreeSet<String>,
    #[serde(default)]
    pub flow: Flow,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) enum Flow {
    #[default]
    #[serde(rename = "")]
    None,
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

fn flow_value(flow: &Flow) -> &'static str {
    match flow {
        Flow::None => "",
        Flow::Vision => "xtls-rprx-vision",
    }
}

pub(super) type Membership = BTreeMap<String, Vec<Value>>;

pub(super) fn desired(
    inbounds: &BTreeMap<String, Inbound>,
    snapshot: &Snapshot,
) -> Result<Membership> {
    inbounds
        .iter()
        .map(|(tag, rule)| {
            if tag.is_empty() || rule.endpoints.is_empty() {
                return Err("inbound tag and endpoint mapping required");
            }
            let users = snapshot
                .clients
                .iter()
                .filter(|client| !rule.endpoints.is_disjoint(&client.endpoints))
                .map(|client| {
                    json!({
                        "id":client.id,
                        "email":format!("bez-panel:{}:{}", client.login, canonical(&client.id)),
                        "flow":flow_value(&rule.flow)
                    })
                })
                .collect();
            Ok((tag.clone(), users))
        })
        .collect()
}

// Xray normalizes UUIDs and also accepts short custom IDs. Only canonical
// UUIDs from PostgreSQL (including deleted accounts) grant ownership.
// Xray reads a UUID with or without hyphens: both spellings name one client.
fn canonical(id: &str) -> String {
    let hex = id.replace('-', "").to_ascii_lowercase();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return id.to_ascii_lowercase();
    }
    let part = |range: std::ops::Range<usize>| &hex[range];
    [
        part(0..8),
        part(8..12),
        part(12..16),
        part(16..20),
        part(20..32),
    ]
    .join("-")
}

pub(super) fn owned(set: &BTreeSet<String>, user: &Value) -> bool {
    user["id"]
        .as_str()
        .is_some_and(|id| set.contains(&canonical(id)))
}

pub(super) fn email(user: &Value) -> &str {
    user["email"].as_str().unwrap_or_default()
}

fn same(a: &Value, b: &Value) -> bool {
    a["id"]
        .as_str()
        .zip(b["id"].as_str())
        .is_some_and(|(a, b)| canonical(a) == canonical(b))
        && email(a) == email(b)
        && a["flow"].as_str().unwrap_or_default() == b["flow"].as_str().unwrap_or_default()
        && a["level"].as_u64().unwrap_or_default() == b["level"].as_u64().unwrap_or_default()
}

fn check_emails(users: &[Value]) -> Result<()> {
    let mut seen = BTreeSet::new();
    if users
        .iter()
        .map(email)
        .filter(|e| !e.is_empty())
        .any(|e| !seen.insert(e.to_ascii_lowercase()))
    {
        return Err("inbound user email collision");
    }
    Ok(())
}

pub(super) fn candidate(
    mut config: Value,
    want: &Membership,
    set: &BTreeSet<String>,
) -> Result<Value> {
    let inbounds = config["inbounds"]
        .as_array_mut()
        .ok_or("missing config inbounds")?;
    let mut seen = BTreeSet::new();
    for inbound in inbounds {
        let Some(tag) = inbound["tag"].as_str() else {
            continue;
        };
        let Some(want) = want.get(tag) else { continue };
        if !seen.insert(tag.to_owned()) || inbound["protocol"] != "vless" {
            return Err("mapped tag must identify one VLESS inbound");
        }
        let settings = inbound["settings"]
            .as_object_mut()
            .ok_or("missing inbound settings")?;
        if settings.contains_key("users") {
            return Err("unsupported VLESS users field; use clients");
        }
        let empty = vec![];
        let current = match settings.get("clients") {
            Some(value) => value.as_array().ok_or("invalid inbound clients")?,
            None => &empty,
        };
        let users: Vec<_> = current
            .iter()
            .filter(|user| !owned(set, user) || want.iter().any(|desired| same(desired, user)))
            .chain(
                want.iter()
                    .filter(|user| !current.iter().any(|old| same(old, user))),
            )
            .cloned()
            .collect();
        check_emails(&users)?;
        if &users != current {
            settings.insert("clients".into(), Value::Array(users));
        }
    }
    if seen.len() != want.len() {
        return Err("mapped inbound missing from config");
    }
    Ok(config)
}

pub(super) struct Delta {
    pub remove: Vec<String>,
    pub add: Vec<Value>,
}

pub(super) fn delta(live: &[Value], want: &[Value], set: &BTreeSet<String>) -> Result<Delta> {
    check_emails(live)?;
    let remove = live
        .iter()
        .filter(|user| owned(set, user) && !want.iter().any(|w| same(w, user)))
        .map(|user| {
            let name = email(user);
            if name.is_empty() {
                Err("cannot remove a live user without an email")
            } else {
                Ok(name.to_owned())
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let add: Vec<_> = want
        .iter()
        .filter(|user| !live.iter().any(|old| same(user, old)))
        .cloned()
        .collect();
    let next: Vec<_> = live
        .iter()
        .filter(|user| !remove.iter().any(|name| name == email(user)))
        .chain(add.iter())
        .cloned()
        .collect();
    check_emails(&next)?;
    Ok(Delta { remove, add })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_colliding_logins_can_share_an_inbound() {
        let snapshot: Snapshot = serde_json::from_value(json!({
            "owned": ["alice-1","alice-2"],
            "clients": [
                {"id":"alice-1","login":"Alice","endpoints":["endpoint"]},
                {"id":"alice-2","login":"alice","endpoints":["endpoint"]}
            ]
        }))
        .unwrap();
        let routes = serde_json::from_value(json!({"in":{"endpoints":["endpoint"]}})).unwrap();
        let want = desired(&routes, &snapshot).unwrap();
        let old = json!({"id":"alice-1","email":"Alice"});
        let config =
            json!({"inbounds":[{"tag":"in","protocol":"vless","settings":{"clients":[old]}}]});
        let next = candidate(config, &want, &snapshot.owned).unwrap();
        assert_eq!(
            next["inbounds"][0]["settings"]["clients"],
            json!(want["in"])
        );
        let changes = delta(&[old], &want["in"], &snapshot.owned).unwrap();
        assert_eq!(changes.remove, ["Alice"]);
        assert_eq!(changes.add, want["in"]);
    }

    #[test]
    fn assignment_aliases_disabled_deleted_and_service_users() {
        let snapshot: Snapshot = serde_json::from_value(json!({
            "owned": ["active","disabled","deleted"],
            "clients": [{"id":"active","login":"active","endpoints":["endpoint-a","alias-a"]}]
        }))
        .unwrap();
        let routes = serde_json::from_value(json!({
            "in-a":{"endpoints":["endpoint-a","alias-a"],"flow":"xtls-rprx-vision"},
            "in-b":{"endpoints":["endpoint-b"]}
        }))
        .unwrap();
        let want = desired(&routes, &snapshot).unwrap();
        let service = json!({"id":"service","email":"svc","level":4});
        let old_users =
            json!([service,{"id":"disabled","email":"off"},{"id":"deleted","email":"gone"}]);
        let config = json!({"inbounds":[
            {"tag":"in-a","protocol":"vless","settings":{"clients":old_users,"decryption":"none"}},
            {"tag":"in-b","protocol":"vless","settings":{"clients":old_users}},
            {"tag":"not-mapped","settings":{"clients":old_users}}
        ]});
        let updated = candidate(config.clone(), &want, &snapshot.owned).unwrap();
        assert_eq!(
            updated["inbounds"][0]["settings"]["clients"],
            json!([service, want["in-a"][0]])
        );
        assert_eq!(
            updated["inbounds"][1]["settings"]["clients"],
            json!([service])
        );
        assert_eq!(updated["inbounds"][2], config["inbounds"][2]);
        assert_eq!(
            candidate(updated.clone(), &want, &snapshot.owned).unwrap(),
            updated
        );
        let changes = delta(
            old_users.as_array().unwrap(),
            &want["in-a"],
            &snapshot.owned,
        )
        .unwrap();
        assert_eq!(changes.remove, ["off", "gone"]);
        assert_eq!(changes.add, want["in-a"]);
        assert!(delta(
            &[json!({"id":"other","email":email(&want["in-a"][0]).to_ascii_uppercase()})],
            &want["in-a"],
            &snapshot.owned
        )
        .is_err());
    }
}

#[cfg(test)]
mod spelling_tests {
    use super::*;

    #[test]
    fn a_uuid_written_without_hyphens_is_still_ours() {
        let set = BTreeSet::from(["0a1b2c3d-0000-4000-8000-0123456789ab".to_owned()]);
        assert!(owned(
            &set,
            &json!({"id":"0A1B2C3D0000400080000123456789AB"})
        ));
        assert!(owned(
            &set,
            &json!({"id":"0a1b2c3d-0000-4000-8000-0123456789ab"})
        ));
        assert!(!owned(&set, &json!({"id":"short-custom-id"})));
        assert!(!owned(
            &set,
            &json!({"id":"0a1b2c3d000040008000-0123456789ac"})
        ));
    }
}

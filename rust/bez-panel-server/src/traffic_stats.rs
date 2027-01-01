//! Shared read-only Xray query and parser; process accounting stays on the panel.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const USERS: &str = "user>>>";
pub const INBOUNDS: &str = "inbound>>>";
type Pair = [Option<i64>; 2];
pub type Snapshot = BTreeMap<String, Pair>;
pub type Totals = BTreeMap<i64, [i64; 2]>;

/// Callers supply a validated absolute executable path and a loopback port.
pub fn query(binary: &str, port: u16, users_only: bool) -> String {
    let pattern = if users_only {
        " -pattern 'user>>>'"
    } else {
        ""
    };
    format!("{binary} api statsquery --server=127.0.0.1:{port}{pattern}")
}

pub fn parse(body: &str, prefix: &str) -> Result<Vec<(String, Pair)>, &'static str> {
    let doc: Value = serde_json::from_str(body).map_err(|_| "Invalid Xray stats JSON")?;
    if doc.as_object().is_some_and(|obj| obj.is_empty()) {
        return Ok(vec![]); // protobuf omits an empty repeated field
    }
    let stats = doc["stat"].as_array().ok_or("Missing Xray stats array")?;
    let mut positions = BTreeMap::new();
    let mut rows: Vec<(String, Pair)> = vec![];
    for stat in stats {
        let name = stat["name"].as_str().ok_or("Missing Xray stat name")?;
        let Some((id, direction)) = name
            .strip_prefix(prefix)
            .and_then(|s| s.rsplit_once(">>>traffic>>>"))
        else {
            continue;
        };
        if id.is_empty() || id.chars().any(char::is_control) {
            continue;
        }
        let column = match direction {
            "uplink" => 0,
            "downlink" => 1,
            _ => continue,
        };
        let index = *positions.entry(id).or_insert_with(|| {
            rows.push((id.into(), [None; 2]));
            rows.len() - 1
        });
        let value = match stat.get("value") {
            None => Some(0),
            Some(v) => v.as_i64().or_else(|| v.as_str()?.parse().ok()),
        }
        .filter(|n| *n >= 0)
        .ok_or("Invalid Xray counter value")?;
        if rows[index].1[column].replace(value).is_some() {
            return Err("Duplicate Xray counter");
        }
    }
    Ok(rows)
}

pub fn canonical(email: &str) -> String {
    email.to_ascii_lowercase()
}

/// Multiple aliases may identify one account. Ambiguous names, reserved service
/// names, and explicitly excluded transport names are never card identities.
pub fn owners(
    names: impl IntoIterator<Item = (String, i64)>,
    excluded: &BTreeSet<String>,
) -> BTreeMap<String, Option<i64>> {
    names
        .into_iter()
        .fold(BTreeMap::new(), |mut out, (name, id)| {
            let name = canonical(&name);
            if !matches!(name.as_str(), "" | "root" | "relay" | "ru-relay")
                && !excluded.contains(&name)
            {
                out.entry(name)
                    .and_modify(|owner| {
                        if *owner != Some(id) {
                            *owner = None;
                        }
                    })
                    .or_insert(Some(id));
            }
            out
        })
}

/// Keep each alias and direction independent until after differencing. Only
/// fingerprints, not raw counter names (which could contain credentials), go
/// into the panel DB. Unknown/service counters do not contribute to any card.
pub fn delta(
    prior: Option<&Snapshot>,
    observed: Vec<(String, Pair)>,
    owners: &BTreeMap<String, Option<i64>>,
    same_process: bool,
) -> (Snapshot, Totals, bool) {
    let mut next = prior.filter(|_| same_process).cloned().unwrap_or_default();
    let mut changes = Totals::new();
    let mut lost = false;
    for (name, current) in observed {
        let key = hex::encode(Sha256::digest(name.as_bytes()));
        let account = owners.get(&canonical(&name)).copied().flatten();
        let entry = next.entry(key).or_default();
        for (dir, value) in current.into_iter().enumerate() {
            let Some(value) = value else { continue };
            let old = entry[dir].replace(value).unwrap_or_default();
            if let Some(account) = account.filter(|_| prior.is_some()) {
                lost |= value < old;
                let increment = if value < old { value } else { value - old };
                let pair = changes.entry(account).or_default();
                pair[dir] = pair[dir].saturating_add(increment);
            }
        }
    }
    (next, changes, lost)
}

pub fn rows(counters: Totals) -> Value {
    json!(counters
        .into_iter()
        .map(|(id, [up, down])| json!({"account_id":id,"up":up,"down":down}))
        .collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn up(name: &str, n: i64) -> (String, Pair) {
        (name.into(), [Some(n), None])
    }

    #[test]
    fn lost_response_replay_and_new_generation() {
        let owners = owners([("alice".into(), 5)], &BTreeSet::new());
        let (first, seed, _) = delta(None, vec![up("alice", 10)], &owners, false);
        assert!(seed.is_empty());
        // A poll saw 40 remotely but the response never reached the panel.
        let (caught_up, b, _) = delta(Some(&first), vec![up("alice", 70)], &owners, true);
        let (_, duplicate, _) = delta(Some(&caught_up), vec![up("alice", 70)], &owners, true);
        // Drained first process; new generation already exceeds the old count.
        let (_, c, _) = delta(Some(&caught_up), vec![up("alice", 120)], &owners, false);
        assert_eq!(b[&5][0] + duplicate[&5][0] + c[&5][0], 180);
        assert_eq!(delta(Some(&first), vec![], &owners, true).0, first);
        assert!(delta(Some(&first), vec![up("alice", 1)], &owners, true).2);
    }

    #[test]
    fn aliases_are_differenced_before_attribution_and_service_names_are_separate() {
        let owners = owners(
            [
                ("a".into(), 5),
                ("old-a".into(), 5),
                ("transport".into(), 5),
                ("root".into(), 5),
                ("shared".into(), 5),
                ("SHARED".into(), 6),
            ],
            &BTreeSet::from(["transport".into()]),
        );
        let (first, _, _) = delta(None, vec![up("a", 9), up("old-a", 5)], &owners, false);
        let (_, d, reset) = delta(
            Some(&first),
            vec![
                up("a", 1),
                up("old-a", 20),
                up("transport", 100),
                up("root", 100),
                up("shared", 100),
                up("unknown", 100),
            ],
            &owners,
            true,
        );
        assert!(reset);
        assert_eq!(d, BTreeMap::from([(5, [16, 0])]));
    }

    #[test]
    fn parses_protobuf_counters_and_rejects_bad_samples() {
        assert!(parse("{}", USERS).unwrap().is_empty());
        assert_eq!(
            parse(
                r#"{"stat":[{"name":"user>>>alice>>>traffic>>>uplink","value":"30"},
               {"name":"user>>>alice>>>traffic>>>downlink"}]}"#,
                USERS
            ),
            Ok(vec![("alice".into(), [Some(30), Some(0)])])
        );
        assert!(parse("not json", USERS).is_err());
        assert!(parse(
            r#"{"stat":[{"name":"user>>>a>>>traffic>>>uplink","value":"bad"}]}"#,
            USERS
        )
        .is_err());
    }
}

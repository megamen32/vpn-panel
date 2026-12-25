use serde_json::{json, Value};
use std::collections::BTreeSet;

fn names(value: &Value) -> Result<Vec<&str>, &'static str> {
    let invalid = "regional relay order expects arrays of node IDs";
    value
        .as_array()
        .ok_or(invalid)?
        .iter()
        .map(|name| name.as_str().ok_or(invalid))
        .collect()
}

pub fn plan(input: &Value) -> Result<Value, &'static str> {
    let nodes = names(&input["nodes"])?;
    let anchors = names(&input["anchors"])?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let remove = names(&input["remove"])?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let first = nodes
        .iter()
        .position(|node| anchors.contains(node))
        .unwrap_or(0);
    let retained = nodes
        .iter()
        .enumerate()
        .filter_map(|(index, id)| (!remove.contains(id)).then_some(index))
        .collect::<Vec<_>>();
    // Legacy splice clamps its original (not post-filter) position to the retained length.
    Ok(json!({"insertAt": first.min(retained.len()), "retained": retained}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_original_anchor_and_defaults_to_front() {
        for (nodes, expected) in [
            (
                json!(["replace", "kept", "anchor"]),
                json!({"insertAt": 1, "retained": [1]}),
            ),
            (
                json!(["kept", "replace"]),
                json!({"insertAt": 0, "retained": [0]}),
            ),
            (
                json!(["replace", "anchor"]),
                json!({"insertAt": 0, "retained": []}),
            ),
        ] {
            assert_eq!(
                plan(&json!({"nodes": nodes, "anchors":["anchor"], "remove":["replace","anchor"]})),
                Ok(expected)
            );
        }
    }
}

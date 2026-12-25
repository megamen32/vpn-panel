use super::{encode, parse, row, splice, validated, Node, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const KEY: &str = "fixture-key-not-a-credential";
const FI_HOST: &str = "192.0.2.16";
const FI_DOMAIN: &str = "fi-vpn.example.com";
fn id(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 96
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .ok_or(())
}
fn ids(rows: &[Value]) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for r in rows {
        if !ids.insert(id(r.get("id").ok_or(())?)?.to_owned()) {
            return Err(());
        }
    }
    Ok(ids)
}
fn fixture_targets(raw: &[u8]) -> Result<BTreeMap<String, Value>> {
    let value = validated(raw)?;
    let mut targets = BTreeMap::new();
    for v in value.as_object().ok_or(())?.values() {
        let o = v.as_object().ok_or(())?;
        if o.len() != 4 {
            return Err(());
        }
        let ep = id(o.get("endpoint").ok_or(())?)?;
        let label = o
            .get("label")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .ok_or(())?;
        let addr = o
            .get("address")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
            .ok_or(())?;
        let oct = addr.octets();
        if !matches!(
            (oct[0], oct[1], oct[2]),
            (192, 0, 2) | (198, 51, 100) | (203, 0, 113)
        ) {
            return Err(());
        }
        let domain = o
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| {
                s.ends_with(".invalid")
                    && s.len() <= 253
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            })
            .ok_or(())?;
        if ep == "de-xhttp-h2" || targets.insert(ep.to_owned(), json!({"id":ep,"label":format!("{label} · Hysteria2"),"enabled":true,"public_catalog":true,"kind":"hysteria2","address":addr.to_string(),"port":24443,"sni":domain,"query":{"sni":domain},"profiles":[ep]})).is_some() {
            return Err(());
        }
    }
    Ok(targets)
}
fn merge(old: &mut Value, changes: &Value) -> Result<()> {
    for (k, v) in changes.as_object().ok_or(())? {
        old.as_object_mut().ok_or(())?.insert(k.clone(), v.clone());
    }
    Ok(())
}
fn array_edits(
    raw: &[u8],
    node: &Node,
    before: &[Value],
    after: &[Value],
) -> Result<Vec<(std::ops::Range<usize>, Vec<u8>)>> {
    if after.len() < before.len() {
        return Err(());
    }
    let mut edits = Vec::new();
    for (i, (a, b)) in before.iter().zip(after).enumerate() {
        if a != b {
            let item = node.array.get(i).ok_or(())?;
            edits.push((item.span.clone(), row(raw, item, a, b)?));
        }
    }
    let mut append = Vec::new();
    for (i, v) in after.iter().enumerate().skip(before.len()) {
        if i > 0 {
            append.push(b',');
        }
        append.extend(encode(v)?);
    }
    if !append.is_empty() {
        let end = node.span.end - 1;
        edits.push((end..end, append));
    }
    Ok(edits)
}
/// Pure synthetic fleet registration; no registry file discovery or key read.
/// Exact existing lexical fields remain intact; explicitly managed query is
/// replaced as the old Python dict.update did.
pub(in super::super) fn fleet_patch(
    raw: &[u8],
    fleet: &[u8],
    key: &[u8],
    selected: &[String],
) -> Result<Option<Vec<u8>>> {
    if key != KEY.as_bytes() {
        return Err(());
    }
    let targets = fixture_targets(fleet)?;
    let selected: BTreeSet<_> = selected.iter().map(String::as_str).collect();
    if selected
        .iter()
        .any(|ep| *ep != "de-xhttp-h2" && !targets.contains_key(*ep))
    {
        return Err(());
    }
    let (old, root) = parse(raw)?;
    let old_nodes = old.get("nodes").and_then(Value::as_array).ok_or(())?;
    ids(old_nodes)?;
    let empty = Vec::new();
    let old_vps = match old.get("vps_list") {
        Some(v) => v.as_array().ok_or(())?,
        None => &empty,
    };
    let vps_ids = ids(old_vps)?;
    let mut nodes = old_nodes.clone();
    let mut vps = old_vps.clone();
    if !vps.iter().any(|v| {
        matches!(
            v.get("host").and_then(Value::as_str),
            Some(FI_HOST | FI_DOMAIN)
        )
    }) {
        if vps_ids.contains("finland-helsinki") {
            return Err(());
        }
        vps.push(json!({"id":"finland-helsinki","host":FI_HOST,"port":22,"username":"root","label":"Finland Helsinki VPN","password":"","passphrase":"","private_key":KEY}));
    }
    // Match Python JSON object insertion order, including appended nodes.
    let (registry, registry_node) = parse(fleet)?;
    let mut keys: Vec<_> = registry_node.fields.iter().collect();
    keys.sort_by_key(|(_, n)| n.span.start);
    for (name, _) in keys {
        let v = registry.get(name).ok_or(())?;
        let ep = id(v.get("endpoint").ok_or(())?)?;
        if !selected.contains(ep) {
            continue;
        }
        let changes = targets.get(ep).ok_or(())?;
        if let Some(node) = nodes
            .iter_mut()
            .find(|n| n.get("id").and_then(Value::as_str) == Some(ep))
        {
            merge(node, changes)?;
        } else {
            nodes.push(changes.clone());
        }
    }
    if selected.contains("de-xhttp-h2") {
        let node = nodes
            .iter_mut()
            .find(|n| n.get("id").and_then(Value::as_str) == Some("de-xhttp-h2"))
            .ok_or(())?;
        merge(node, &json!({"enabled":true,"public_catalog":true}))?;
    }
    if nodes == *old_nodes && vps == *old_vps {
        return Ok(None);
    }
    let mut edits = array_edits(raw, root.fields.get("nodes").ok_or(())?, old_nodes, &nodes)?;
    if vps != *old_vps {
        if let Some(field) = root.fields.get("vps_list") {
            edits.extend(array_edits(raw, field, old_vps, &vps)?);
        } else {
            let mut append = b",\"vps_list\":".to_vec();
            append.extend(encode(&Value::Array(vps.clone()))?);
            let end = root.span.end - 1;
            edits.push((end..end, append));
        }
    }
    let result = splice(raw, 0, raw.len(), edits)?;
    let mut expected = old;
    expected["nodes"] = Value::Array(nodes);
    if expected.get("vps_list").is_some() || !vps.is_empty() {
        expected["vps_list"] = Value::Array(vps);
    }
    if validated(&result)? != expected {
        return Err(());
    }
    Ok(Some(result))
}

//! Admin-only display fields from the same effective target authority.
//! Raw password/key/passphrase and arbitrary state output never leave it.
use super::{canonical, field_or_empty, merge_targets, registry, selected_edge, string, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

fn or_string(value: &Value, key: &str, fallback: &str) -> Result<String> {
    match value.get(key) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(fallback.to_owned()),
        Some(Value::String(s)) => Ok(if s.is_empty() {
            fallback.to_owned()
        } else {
            s.clone()
        }),
        _ => Err(()),
    }
}
fn strings(value: Option<&Value>) -> Result<Vec<String>> {
    match value.and_then(Value::as_array) {
        None => Ok(Vec::new()),
        Some(rows) => rows
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or(()))
            .collect::<Result<Vec<_>>>()
            .map(|rows| rows.into_iter().filter(|s| !s.is_empty()).collect()),
    }
}
fn routes(value: Option<&Value>) -> Result<Vec<Value>> {
    match value.and_then(Value::as_array) {
        None => Ok(Vec::new()),
        Some(rows) => {
            let mut out = Vec::new();
            for route in rows {
                if !route.is_object() {
                    return Err(());
                }
                let sni = field_or_empty(route, "sni")?;
                let backend = field_or_empty(route, "backend")?;
                if !sni.is_empty() && !backend.is_empty() {
                    out.push(json!({"sni":sni,"backend":backend}));
                }
            }
            Ok(out)
        }
    }
}
fn view(id: &str, label: &str, ssh_host: &str, ssh_user: &str, preset: &Value) -> Result<Value> {
    Ok(
        json!({"id":id,"label":label,"sshHost":ssh_host,"sshUser":ssh_user,
      "publicIp":string(preset,"publicIp")?,"streamConfigPath":string(preset,"streamConfigPath")?,
      "ownSni":strings(preset.get("ownSni"))?,"ownBackend":string(preset,"ownBackend")?,
      "edgeBackend":string(preset,"edgeBackend")?,"specialRoutes":routes(preset.get("specialRoutes"))?}),
    )
}
fn defaults(infra: &Value) -> Result<BTreeMap<String, Value>> {
    let mut result = BTreeMap::new();
    let rows = infra["vpsRegistry"].as_array().ok_or(())?;
    let identities = registry(&infra["vpsRegistry"])?;
    for (key, preset) in infra["smartEdgePresets"].as_object().ok_or(())? {
        let registry_id = canonical(&identities, key).ok_or(())?;
        let record = rows.iter().find(|row| row["id"] == registry_id).ok_or(())?;
        let id = string(preset, "id")?;
        let label = or_string(preset, "label", string(record, "label")?)?;
        let target = view(id, &label, string(record, "sshHost")?, "root", preset)?;
        result.insert(id.to_owned(), target);
    }
    Ok(result)
}
fn effective_vps(secure: &Value) -> Result<Vec<Value>> {
    let rows = match secure.get("vps_list") {
        None => Vec::new(),
        Some(value) => value.as_array().ok_or(())?.clone(),
    };
    if !rows.is_empty() {
        return Ok(rows);
    }
    let Some(vps) = secure.get("vps") else {
        return Ok(rows);
    };
    let host = or_string(vps, "host", "")?;
    if host.is_empty() {
        return Ok(rows);
    }
    if !host.is_ascii() {
        return Err(());
    }
    let id = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .to_ascii_lowercase();
    Ok(vec![
        json!({"id":id,"host":host,"label":or_string(vps,"label","VPS")?,
      "username":or_string(vps,"username","root")?}),
    ])
}
fn from_secure(infra: &Value, secure: &Value) -> Result<BTreeMap<String, Value>> {
    let rows = effective_vps(secure)?;
    if rows.is_empty() {
        return defaults(infra);
    }
    let registry = registry(&infra["vpsRegistry"])?;
    let presets = infra["smartEdgePresets"].as_object().ok_or(())?;
    let mut result = BTreeMap::new();
    for row in rows {
        let id = string(&row, "id")?;
        let host = string(&row, "host")?;
        let label = string(&row, "label")?;
        let preset =
            canonical(&registry, &format!("{id} {host} {label}")).and_then(|id| presets.get(id));
        let target_id = preset.map(|p| string(p, "id")).transpose()?.unwrap_or(id);
        let default_label = preset
            .map(|p| or_string(p, "label", id))
            .transpose()?
            .unwrap_or(id.to_owned());
        let target_label = if label.is_empty() {
            default_label.as_str()
        } else {
            label
        };
        let ssh_user = or_string(&row, "username", "root")?;
        let fallback = json!({"publicIp":host,"streamConfigPath":"/etc/nginx/stream-smart-edge.conf",
          "ownSni":[host],"ownBackend":"127.0.0.1:8444","edgeBackend":"127.0.0.1:9443","specialRoutes":[]});
        result.insert(
            target_id.to_owned(),
            view(
                target_id,
                target_label,
                host,
                &ssh_user,
                preset.unwrap_or(&fallback),
            )?,
        );
    }
    Ok(result)
}
fn from_override(row: &Value) -> Result<Option<(String, Value)>> {
    if !row.is_object() {
        return Err(());
    }
    let id = field_or_empty(row, "id")?;
    let host = field_or_empty(row, "sshHost")?;
    let ip = field_or_empty(row, "publicIp")?;
    if id.is_empty() || host.is_empty() || ip.is_empty() {
        return Ok(None);
    }
    Ok(Some((
        id.to_owned(),
        json!({"id":id,"label":or_string(row,"label",id)?,"sshHost":host,
      "sshUser":or_string(row,"sshUser","root")?,"publicIp":ip,
      "streamConfigPath":or_string(row,"streamConfigPath","/etc/nginx/stream-smart-edge.conf")?,
      "ownSni":strings(row.get("ownSni"))?,"ownBackend":or_string(row,"ownBackend","127.0.0.1:8444")?,
      "edgeBackend":or_string(row,"edgeBackend","127.0.0.1:9443")?,"specialRoutes":routes(row.get("specialRoutes"))?}),
    )))
}
pub fn project_admin_display(
    infra: &Value,
    secure: &Value,
    overrides: Option<&Value>,
    edge: Option<&Value>,
    targets_path: &str,
    approved_output: Option<&str>,
) -> Result<Value> {
    if !Path::new(targets_path).is_absolute() || targets_path.contains('\0') {
        return Err(());
    }
    let capabilities = merge_targets(infra, secure, overrides)?;
    let mut display = from_secure(infra, secure)?;
    if let Some(overrides) = overrides {
        let custom = if overrides.is_array() {
            overrides.as_array()
        } else {
            overrides.get("targets").and_then(Value::as_array)
        };
        if let Some(rows) = custom {
            for row in rows {
                if let Some((id, target)) = from_override(row)? {
                    display.insert(id, target);
                }
            }
        }
    }
    let display = display.into_values().collect::<Vec<_>>();
    if display
        .iter()
        .map(|r| r["id"].as_str())
        .ne(capabilities.iter().map(|r| r["id"].as_str()))
    {
        return Err(());
    }
    let mut state = json!({"activeEdgeId":selected_edge(&capabilities,edge)});
    if let Some(raw) = edge {
        if !raw.is_object() {
            return Err(());
        }
        for key in ["lastAction", "lastActionStatus"] {
            if let Some(value) = raw.get(key) {
                if !value.is_string() {
                    return Err(());
                }
                state[key] = value.clone();
            }
        }
        let raw_output = raw
            .get("lastActionOutput")
            .map(|v| v.as_str().ok_or(()))
            .transpose()?;
        match (raw_output, approved_output) {
            (Some(raw), Some(approved)) if !raw.is_empty() => {
                state["lastActionOutput"] = json!(approved)
            }
            (Some(""), None | Some("")) => {
                state["lastActionOutput"] = json!("");
            }
            (None, None) => {}
            _ => return Err(()),
        }
    } else if approved_output.is_some() {
        return Err(());
    }
    Ok(
        json!({"display":{"targetsPath":targets_path,"state":state,"targets":display},"capabilities":capabilities}),
    )
}

fn safe_href(value: &str) -> Result<Option<String>> {
    let Ok(url) = url::Url::parse(value) else {
        return Ok(None);
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Ok(None);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(());
    }
    Ok(Some(url.to_string()))
}
fn select_strings(value: &Value, keys: &[&str]) -> Result<Value> {
    let mut object = serde_json::Map::new();
    for key in keys {
        object.insert((*key).to_owned(), json!(string(value, key)?));
    }
    Ok(Value::Object(object))
}
fn nonempty<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    let s = string(value, key)?;
    if s.trim_matches(super::js_whitespace).is_empty() {
        Err(())
    } else {
        Ok(s)
    }
}
fn repo_name(value: &str) -> bool {
    let mut parts = value.split('/');
    let valid = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    parts.next().is_some_and(valid) && parts.next().is_some_and(valid) && parts.next().is_none()
}
fn full_restricted_source(value: &Value) -> Result<()> {
    use std::{collections::BTreeSet, net::IpAddr};
    let date = nonempty(value, "updatedAt")?;
    let valid = if date.len() == 10 {
        crate::vpn_test_contract::iso_utc(&format!("{date}T00:00Z"))
    } else {
        crate::vpn_test_contract::iso_utc(date)
    };
    if !valid || nonempty(value, "lanEdgeIp")?.parse::<IpAddr>().is_err() {
        return Err(());
    }
    if value.get("lanDnsServer").is_some()
        && nonempty(value, "lanDnsServer")?.parse::<IpAddr>().is_err()
    {
        return Err(());
    }
    let list = |key: &str| {
        value[key]
            .as_array()
            .filter(|rows| !rows.is_empty())
            .ok_or(())
    };
    let mut source_ids = BTreeSet::new();
    let mut feed_ids = BTreeSet::new();
    let mut lane_ids = BTreeSet::new();
    for source in list("sources")? {
        if !source_ids.insert(nonempty(source, "id")?)
            || !repo_name(nonempty(source, "repository")?)
            || source["role"] != "evidence-only"
            || source["refreshHours"].as_u64().unwrap_or(0) == 0
        {
            return Err(());
        }
        let href = safe_href(nonempty(source, "homepage")?)?.ok_or(())?;
        if !href.starts_with("https://") {
            return Err(());
        }
        for feed in source["feeds"]
            .as_array()
            .filter(|rows| !rows.is_empty())
            .ok_or(())?
        {
            if !feed_ids.insert(nonempty(feed, "id")?) || !repo_name(nonempty(feed, "repository")?)
            {
                return Err(());
            }
            if !safe_href(nonempty(feed, "url")?)?.is_some_and(|s| s.starts_with("https://")) {
                return Err(());
            }
        }
    }
    for edge in list("publicEdges")? {
        if !lane_ids.insert(nonempty(edge, "id")?)
            || nonempty(edge, "label").is_err()
            || nonempty(edge, "ip")?.parse::<IpAddr>().is_err()
        {
            return Err(());
        }
    }
    for proxy in list("lanProxies")? {
        if !lane_ids.insert(nonempty(proxy, "id")?)
            || nonempty(proxy, "label").is_err()
            || safe_href(nonempty(proxy, "url")?)?.is_none()
        {
            return Err(());
        }
    }
    for service in list("services")? {
        let probe = safe_href(nonempty(service, "probeUrl")?)?.ok_or(())?;
        let url = url::Url::parse(&probe).map_err(|_| ())?;
        let host = url.host_str().ok_or(())?;
        if url.scheme() != "https"
            || !service["domains"].as_array().is_some_and(|rows| {
                rows.iter().any(|v| {
                    v.as_str().is_some_and(|domain| {
                        domain == host
                            || host
                                .strip_suffix(domain)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                            || domain
                                .strip_suffix(host)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    })
                })
            })
        {
            return Err(());
        }
    }
    Ok(())
}
pub(crate) fn project_restricted_display(value: &Value, infra: &Value) -> Result<Value> {
    full_restricted_source(value)?;
    let mut result = super::restricted_projection(value)?;
    result["lanEdgeIp"] = json!(string(value, "lanEdgeIp")?);
    if value.get("lanDnsServer").is_some() {
        result["lanDnsServer"] = json!(string(value, "lanDnsServer")?);
    }
    for (field, keys) in [
        ("publicEdges", ["id", "label", "ip"]),
        ("lanProxies", ["id", "label", "url"]),
    ] {
        let rows = value[field].as_array().ok_or(())?;
        let out: Result<Vec<_>> = rows
            .iter()
            .map(|row| {
                if field == "lanProxies" && safe_href(string(row, "url")?)?.is_none() {
                    return Err(());
                }
                select_strings(row, &keys)
            })
            .collect();
        result[field] = json!(out?);
    }
    // Node validates the historical catalog shell, then replaces its public
    // lanes from canonical VPS_REGISTRY in exact configured order.
    result["publicEdges"]=json!(infra["vpsRegistry"].as_array().ok_or(())?.iter().map(|row|{
        let ip=nonempty(row,"publicIp")?;
        if ip.parse::<std::net::IpAddr>().is_err(){return Err(())}
        Ok(json!({"id":format!("{}_sni",nonempty(row,"id")?),"label":format!("{} SNI",nonempty(row,"label")?),"ip":ip}))
    }).collect::<Result<Vec<_>>>()?);
    let sources:Result<Vec<_>>=value["sources"].as_array().ok_or(())?.iter().map(|source|{
        let mut row=json!({"repository":string(source,"repository")?,
            "refreshHours":source["refreshHours"].as_u64().ok_or(())?,
            "feeds":source["feeds"].as_array().ok_or(())?.iter().map(|feed|select_strings(feed,&["id"])).collect::<Result<Vec<_>>>()?});
        if let Some(href)=safe_href(string(source,"homepage")?)?{row["href"]=json!(href);}
        Ok(row)
    }).collect();
    result["sources"] = json!(sources?);
    Ok(result)
}
fn keys(value: &Value, required: &[&str], optional: &[&str]) -> bool {
    value.as_object().is_some_and(|fields| {
        required.iter().all(|key| fields.contains_key(*key))
            && fields
                .keys()
                .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
    })
}
fn string_fields(value: &Value, fields: &[&str]) -> bool {
    fields.iter().all(|field| value[*field].is_string())
}
/// Strict validation for the owner-only page projection. Public catalog
/// preview still sees only the admitted catalog/capabilities.
pub(crate) fn project_control_cidrs(infra: &Value) -> Result<Vec<String>> {
    let Some(routing) = infra.get("routing") else {
        return Ok(Vec::new());
    };
    let fields = routing.as_object().ok_or(())?;
    let Some(values) = fields.get("controlDirectCidrs") else {
        return Ok(Vec::new());
    };
    values
        .as_array()
        .ok_or(())?
        .iter()
        .map(|value| {
            let text = value.as_str().ok_or(())?.trim_matches(super::js_whitespace);
            if text.is_empty() {
                Err(())
            } else {
                Ok(text.to_owned())
            }
        })
        .collect()
}
pub(crate) fn validate_page_display(
    page: &Value,
    restricted: &Value,
    targets: &Value,
    edge: &Value,
) -> Result<()> {
    if !keys(
        page,
        &["smartEdge", "restrictedCatalog", "controlDirectCidrs"],
        &[],
    ) || !page["controlDirectCidrs"].as_array().is_some_and(|rows| {
        rows.iter()
            .all(|v| v.as_str().is_some_and(|text| !text.is_empty()))
    }) {
        return Err(());
    }
    let smart = &page["smartEdge"];
    if !keys(smart, &["targetsPath", "state", "targets"], &[])
        || !Path::new(string(smart, "targetsPath")?).is_absolute()
    {
        return Err(());
    }
    let state = &smart["state"];
    if !keys(
        state,
        &["activeEdgeId"],
        &["lastAction", "lastActionStatus", "lastActionOutput"],
    ) || !state.as_object().ok_or(())?.values().all(Value::is_string)
        || state["activeEdgeId"] != edge["activeEdgeId"]
    {
        return Err(());
    }
    let display = smart["targets"].as_array().ok_or(())?;
    if display.iter().map(|r| r["id"].as_str()).ne(targets
        .as_array()
        .ok_or(())?
        .iter()
        .map(|r| r["id"].as_str()))
    {
        return Err(());
    }
    const TEXT: &[&str] = &[
        "id",
        "label",
        "sshHost",
        "sshUser",
        "publicIp",
        "streamConfigPath",
        "ownBackend",
        "edgeBackend",
    ];
    for target in display {
        let required = [TEXT, &["ownSni", "specialRoutes"]].concat();
        if !keys(target, &required, &[])
            || !string_fields(target, TEXT)
            || !target["ownSni"]
                .as_array()
                .is_some_and(|s| s.iter().all(Value::is_string))
            || !target["specialRoutes"].as_array().is_some_and(|s| {
                s.iter().all(|r| {
                    keys(r, &["sni", "backend"], &[]) && string_fields(r, &["sni", "backend"])
                })
            })
        {
            return Err(());
        }
    }
    let catalog = &page["restrictedCatalog"];
    let required = [
        "schemaVersion",
        "updatedAt",
        "description",
        "services",
        "lanEdgeIp",
        "publicEdges",
        "lanProxies",
        "sources",
    ];
    if !keys(catalog, &required, &["lanDnsServer"])
        || !string_fields(catalog, &["lanEdgeIp"])
        || catalog.get("lanDnsServer").is_some_and(|v| !v.is_string())
        || ["schemaVersion", "updatedAt", "description", "services"]
            .iter()
            .any(|key| catalog[*key] != restricted[*key])
    {
        return Err(());
    }
    for (field, fields) in [
        ("publicEdges", ["id", "label", "ip"]),
        ("lanProxies", ["id", "label", "url"]),
    ] {
        for row in catalog[field].as_array().ok_or(())? {
            if !keys(row, &fields, &[]) || !string_fields(row, &fields) {
                return Err(());
            }
            if field == "lanProxies" && safe_href(string(row, "url")?)?.is_none() {
                return Err(());
            }
        }
    }
    for source in catalog["sources"].as_array().ok_or(())? {
        if !keys(source, &["repository", "refreshHours", "feeds"], &["href"])
            || !source["repository"].is_string()
            || source["refreshHours"].as_u64().is_none()
            || !source["feeds"].as_array().is_some_and(|rows| {
                rows.iter()
                    .all(|r| keys(r, &["id"], &[]) && r["id"].is_string())
            })
        {
            return Err(());
        }
        if source.get("href").is_some() {
            let href = string(source, "href")?;
            if safe_href(href)?.as_deref() != Some(href) {
                return Err(());
            }
        }
    }
    Ok(())
}

use super::*;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::{collections::BTreeMap, io, os::unix::fs::PermissionsExt};
const FI: &str = "fi-helsinki-relay";
fn region(id: &str) -> Option<&'static str> {
    [("de", "DE"), ("us", "US"), ("fi", "FI")]
        .into_iter()
        .find(|(k, _)| id.starts_with(&format!("{k}-")) || id.contains(&format!("-{k}-")))
        .map(|(_, v)| v)
}
fn exit_host<'a>(cfg: &'a Value, id: &str) -> Option<&'a str> {
    let relay = &cfg["server_configs"]["regional-relays"];
    let base = id.strip_suffix("-mobile").unwrap_or(id);
    if relay["geo_auto_enabled"] == true
        && (id == FI
            || matches!(
                base,
                "smart-de-relay" | "full-de-relay" | "smart-us-relay" | "full-us-relay"
            ))
    {
        return None;
    }
    if base == "smart-us-relay" && relay["proxy5_us_auto_enabled"] == true {
        return None;
    }
    if matches!(base, "smart-us-relay" | "full-us-relay") {
        if let Some(host) = relay
            .get("us_tcp_socks_address")
            .unwrap_or(&cfg["server_configs"]["ru"]["us_tcp_socks_address"])
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(host);
        }
    }
    let keys = match region(id)? {
        "DE" => ["de", "germany"],
        "US" => ["us", "america"],
        _ => return None,
    };
    cfg["vps_list"].as_array()?.iter().find(|v| {
        v["label"]
            .as_str()
            .is_some_and(|s| keys.iter().any(|k| s.to_lowercase().contains(k)))
    })?["host"]
        .as_str()
}
fn document(
    mut plan: Value,
    nodes: &[&Value],
    ips: &BTreeMap<String, String>,
    relay: &str,
) -> Value {
    let mut catalog:Vec<_>=nodes.iter().map(|n|{
        let id=n["id"].as_str().unwrap_or_default();
        json!({"id":id,"label":n["label"].as_str().unwrap_or(id),"kind":n["kind"],"address":n["address"],"port":n["port"],"enabled":true,"region":region(id)})
    }).collect();
    // An installation without regional relays has no such exit to test.
    if !relay.is_empty() && !catalog.iter().any(|v| v["id"] == FI) {
        catalog.push(json!({"id":FI,"label":"🇫🇮 Helsinki, Finland","kind":"vless-reality","address":relay,"port":443,"enabled":true,"region":"FI"}))
    }
    let expected=catalog.iter().map(|v|{
        let id=v["id"].as_str().unwrap_or_default();
        let mut item=json!({"mode":if id.starts_with("smart-"){"smart"}else if id.starts_with("full-")||id==FI{"full"}else{"diagnostic"}});
        if let Some(r)=region(id){item["region"]=json!(r)}
        if let Some(ip)=ips.get(id){item["exitIp"]=json!(ip)}
        (id.to_owned(),item)
    }).collect::<serde_json::Map<_,_>>();
    plan["schemaVersion"] = json!(1);
    plan["generatedFrom"] = json!("secure.json:nodes");
    plan["endpointCatalog"] = json!(catalog);
    plan["endpointExpectations"] = Value::Object(expected);
    plan
}
pub(crate) async fn render(args: Vec<PathBuf>) -> io::Result<()> {
    let [output, template] = args.as_slice() else {
        return Err(io::Error::other("render-test-plan OUTPUT TEMPLATE"));
    };
    let path = match tokio::fs::canonicalize(output).await {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !output.is_symlink() => output.clone(),
        Err(e) => return Err(e),
    };
    let config = std::env::var_os("VPN_PANEL_SECURE_CONFIG")
        .unwrap_or_else(|| "/etc/vpn-panel/secure.json".into());
    let file = tokio::fs::File::open(config).await?;
    if file.metadata().await?.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other("secure config permissions"));
    }
    let cfg: Value = serde_json::from_reader(file.into_std().await)?;
    let inventory: Value =
        serde_json::from_slice(&tokio::fs::read(bez_panel_server::operator::path()).await?)?;
    let relay = inventory["regionalRelays"]["address"]
        .as_str()
        .unwrap_or_default();
    let invalid = || io::Error::other("invalid test plan configuration");
    let retired = inventory["catalog"]["retiredEndpointIds"]
        .as_array()
        .ok_or_else(invalid)?;
    let nodes = cfg["nodes"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .filter(|v| v["enabled"] != false && !retired.contains(&v["id"]))
        .collect::<Vec<_>>();
    if nodes.is_empty()
        || nodes.iter().any(|v| {
            !v["id"].is_string()
                || !v["address"].is_string()
                || !v["kind"].is_string()
                || !v["port"].is_u64()
        })
    {
        return Err(invalid());
    }
    let mut ips = BTreeMap::new();
    for node in &nodes {
        let id = node["id"].as_str().ok_or_else(invalid)?;
        if let Some(host) = exit_host(&cfg, id) {
            if let Ok(mut addrs) = tokio::net::lookup_host((host, 0)).await {
                if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                    ips.insert(id.to_owned(), addr.ip().to_string());
                }
            }
        }
    }
    let _lock = dns::lock(path.clone())
        .await
        .map_err(|_| io::Error::other("test plan lock"))?;
    let plan: Value = serde_json::from_slice(&tokio::fs::read(template).await?)?;
    if !plan.is_object() {
        return Err(invalid());
    }
    dns::save(path, document(plan, &nodes, &ips, relay))
        .await
        .map_err(|_| io::Error::other("test plan save"))
}
const BAD: StatusCode = StatusCode::BAD_REQUEST;
fn change(mut plan: Value, id: &str, enabled: bool) -> Result<Value, StatusCode> {
    let targets = plan["testTargets"].as_array_mut().ok_or(UNAVAILABLE)?;
    if targets.iter().any(|t| !t["id"].is_string()) {
        return Err(UNAVAILABLE);
    }
    let mut matched = targets.iter_mut().filter(|t| t["id"] == id);
    let target = matched.next().ok_or(StatusCode::NOT_FOUND)?;
    if matched.next().is_some() {
        return Err(UNAVAILABLE);
    }
    target["enabled"] = Value::Bool(enabled);
    Ok(plan)
}
pub(super) async fn path() -> Result<PathBuf, StatusCode> {
    let file = std::env::var_os("VPN_PANEL_TEST_PLAN")
        .unwrap_or_else(|| "vpn-testing/test-plan.json".into());
    tokio::fs::canonicalize(file).await.map_err(|_| UNAVAILABLE)
}
pub(super) async fn set(
    axum::extract::Path(id): axum::extract::Path<String>,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, StatusCode> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(BAD);
    }
    let enabled = body.map_err(|_| BAD)?["enabled"].as_bool().ok_or(BAD)?;
    let file = path().await?;
    let _guard = dns::lock(file.clone()).await?;
    let raw = tokio::fs::read(&file).await.map_err(|_| UNAVAILABLE)?;
    let plan = serde_json::from_slice(&raw).map_err(|_| UNAVAILABLE)?;
    dns::save(file, change(plan, &id, enabled)?).await?;
    Ok(Json(json!({"target":{"id":id,"enabled":enabled}})))
}

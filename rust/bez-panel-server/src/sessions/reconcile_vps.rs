//! Reconcile only the public Hysteria2 routes. Never print transport credentials.
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::{chown, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
};

fn summary(node: &Value) -> Value {
    let mut fields = json!({});
    for key in ["address", "port", "sni", "exit_vps_id"] {
        if let Some(value) = node.get(key) {
            fields[key] = value.clone();
        }
    }
    if let Some(sni) = node["query"].get("sni") {
        fields["querySni"] = sni.clone();
    }
    fields
}

fn reconcile(fleet: &Value, mut config: Value) -> io::Result<(Value, Vec<Value>)> {
    let mut changes = Vec::new();
    for id in ["vpn2", "vusa", "finland"] {
        let target = &fleet[id];
        let route = &target["clientRoute"];
        let transport = &target["transport"];
        let invalid = || {
            io::Error::other(format!(
                "invalid registry or missing managed endpoint for {id}"
            ))
        };
        let text = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(String::from);
        let endpoint = text(&target["endpoint"]).ok_or_else(invalid)?;
        let address = text(&route["address"])
            .or_else(|| text(&target["address"]))
            .ok_or_else(invalid)?;
        let sni = [&route["sni"], &transport["sni"], &target["domain"]]
            .into_iter()
            .find_map(text)
            .ok_or_else(invalid)?;
        let port = [&route["port"], &transport["port"]]
            .into_iter()
            .find(|v| !v.is_null() && **v != 0 && **v != "")
            .map_or(Some(24443u16), |v| {
                v.as_str()
                    .map_or_else(|| v.to_string(), String::from)
                    .parse()
                    .ok()
            })
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?;
        let node = config
            .get_mut("nodes")
            .and_then(Value::as_array_mut)
            .and_then(|nodes| nodes.iter_mut().find(|n| n["id"] == endpoint))
            .ok_or_else(invalid)?;
        if !node["query"].is_null() && !node["query"].is_object() {
            return Err(invalid());
        }
        let before = summary(node);
        let mut next = node.clone();
        next["address"] = json!(address);
        next["port"] = json!(port);
        next["sni"] = json!(sni);
        next["query"]["sni"] = json!(sni);
        next["exit_vps_id"] = json!(text(&target["vpsId"]).ok_or_else(invalid)?);
        let changed = node["port"] != port
            && node["port"].as_str() != Some(port.to_string().as_str())
            || ["address", "sni", "exit_vps_id", "query"]
                .iter()
                .any(|k| node[*k] != next[*k]);
        changes.push(
            json!({"endpoint":endpoint,"registryId":id,"changed":changed,
            "before":before,"after":summary(&next),"via":route["via"]}),
        );
        if changed {
            *node = next;
        }
    }
    Ok((config, changes))
}

fn sibling(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn protected_copy(path: &Path, data: &[u8], meta: &fs::Metadata) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    chown(path, Some(meta.uid()), Some(meta.gid()))?;
    file.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))?;
    file.sync_all()
}

pub(crate) async fn run() -> io::Result<()> {
    let mut apply = false;
    let mut restart = false;
    for arg in env::args().skip(2) {
        match arg.as_str() {
            "--apply" => apply = true,
            "--restart" => restart = true,
            _ => return Err(io::Error::other("expected --apply or --restart")),
        }
    }
    let configured = env::var("VPN_PANEL_SECURE_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/etc/vpn-panel/secure.json".into());
    let fleet = serde_json::from_slice(&fs::read("deploy/vpn-fleet.json")?)?;
    // Use the same sibling lock as the admin writer, including through a symlink.
    let path = fs::canonicalize(&configured)?;
    let guard = if apply {
        Some(
            super::dns::lock(path.clone())
                .await
                .map_err(|_| io::Error::other("secure config lock unavailable"))?,
        )
    } else {
        None
    };
    let original = fs::read(&path)?;
    let (config, changes) = reconcile(&fleet, serde_json::from_slice(&original)?)?;
    let mode = if apply { "apply" } else { "dry-run" };
    println!(
        "{:#}",
        json!({"mode":mode,"securePath":configured,"changes":changes})
    );
    if !apply || !changes.iter().any(|c| c["changed"] == true) {
        return Ok(());
    }
    let meta = fs::metadata(&path)?;
    let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
    let backup = sibling(
        &path,
        &format!(".bak-vps-registry-{}", now.format("%Y%m%d%H%M%S%f")),
    );
    protected_copy(&backup, &original, &meta)?;
    let tmp = sibling(&path, &format!(".vps-registry.{}.tmp", std::process::id()));
    protected_copy(&tmp, format!("{config:#}\n").as_bytes(), &meta)?;
    fs::rename(tmp, path)?;
    drop(guard);
    println!("updated secure.json; backup={}", backup.display());
    if restart {
        let service = env::var("VPN_PANEL_SERVICE")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "bez-panel-server.service".into());
        if !Command::new("systemctl")
            .args(["restart", &service])
            .status()?
            .success()
        {
            return Err(io::Error::other(
                "panel restart failed after secure.json update",
            ));
        }
    }
    Ok(())
}

#[test]
fn route_overrides_transport_and_repeated_plan_is_empty() {
    let fleet = json!({
        "vpn2":{"endpoint":"de","address":"origin","clientRoute":{"address":"relay","sni":"relay.test","port":24444},"transport":{"sni":"origin.test","port":24443},"vpsId":"de-east"},
        "vusa":{"endpoint":"us","address":"usa","domain":"us.test","transport":{"port":"443","sni":"alt.test"},"vpsId":"us-west"},
        "finland":{"endpoint":"fi","address":"fin","domain":"fi.test","vpsId":"fi-north"}
    });
    let config = json!({"nodes":[{"id":"de"},{"id":"us"},{"id":"fi"}]});
    let (updated, _) = reconcile(&fleet, config).unwrap();
    let nodes = &updated["nodes"];
    assert_eq!(nodes[0]["query"]["sni"], "relay.test");
    assert_eq!(nodes[0]["port"], 24444);
    assert_eq!(nodes[1]["exit_vps_id"], "us-west");
    assert_eq!(nodes[1]["port"], 443);
    assert_eq!(nodes[1]["sni"], "alt.test");
    assert_eq!(nodes[2]["port"], 24443);
    let (_, changes) = reconcile(&fleet, updated).unwrap();
    assert!(changes.iter().all(|c| c["changed"] == false));
}

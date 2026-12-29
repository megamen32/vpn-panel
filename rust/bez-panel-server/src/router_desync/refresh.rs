use super::*;
use live::{cat, entries, exec, quote};
use std::collections::BTreeMap;

async fn optional(key: &str, default: &str) -> Result<Value, String> {
    match load(path(key, default)).await {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e.to_string()),
    }
}
fn canonical(s: &str) -> String {
    s.trim().to_lowercase().replace('_', "-")
}
fn targets(infra: &Value, secure: &Value, custom: &Value) -> Result<Vec<Value>, String> {
    let presets = infra["smartEdgePresets"]
        .as_object()
        .ok_or("missing smart edge presets")?;
    let mut map = BTreeMap::new();
    for v in items(&secure["vps_list"]) {
        let host = text(&v["host"]);
        let needle = canonical(&format!(
            "{} {} {}",
            text(&v["id"]),
            host,
            text(&v["label"])
        ));
        let id = items(&infra["vpsRegistry"])
            .find(|entry| {
                ["id", "domain", "publicIp", "label", "sshHost"]
                    .iter()
                    .map(|k| text(&entry[*k]))
                    .chain(items(&entry["aliases"]).map(text))
                    .map(canonical)
                    .any(|s| !s.is_empty() && (needle.contains(&s) || s.contains(&needle)))
            })
            .map(|e| text(&e["id"]))
            .filter(|id| presets.contains_key(*id))
            .unwrap_or(text(&v["id"]));
        let mut t = presets
            .get(id)
            .cloned()
            .unwrap_or_else(|| json!({"publicIp":host,"ownSni":[host]}));
        t["id"] = json!(id);
        t["sshHost"] = json!(host);
        t["label"] = json!(v["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or(t["label"].as_str())
            .unwrap_or(id));
        map.insert(id.to_owned(), t);
    }
    if map.is_empty() {
        for (id, p) in presets {
            let registry = items(&infra["vpsRegistry"])
                .find(|e| e["id"] == *id)
                .ok_or("VPS registry entry is missing")?;
            let mut t = p.clone();
            t["id"] = json!(id);
            t["sshHost"] = registry["sshHost"].clone();
            if text(&t["label"]).is_empty() {
                t["label"] = registry["label"].clone()
            }
            map.insert(id.clone(), t);
        }
    }
    for t in items(if custom.is_array() {
        custom
    } else {
        &custom["targets"]
    }) {
        if ["id", "sshHost", "publicIp"]
            .iter()
            .all(|k| !text(&t[*k]).trim().is_empty())
        {
            let mut v = t.clone();
            if text(&v["label"]).is_empty() {
                v["label"] = v["id"].clone()
            }
            map.insert(text(&t["id"]).to_owned(), v);
        }
    }
    Ok(map.into_values().collect())
}
async fn edges() -> Result<Vec<Value>, String> {
    let infra = optional("VPN_PANEL_INFRA_CONFIG", "private/infrastructure.json").await?;
    let secure = optional("VPN_PANEL_SECURE_CONFIG", "/etc/vpn-panel/secure.json")
        .await
        .unwrap_or_default();
    let custom = optional(
        "VPN_PANEL_SMART_EDGE_TARGETS",
        "data/smart-edge-targets.json",
    )
    .await?;
    optional("VPN_PANEL_SMART_EDGE_STATE", "data/smart-edge-state.json").await?;
    targets(&infra, &secure, &custom)
}
async fn upload(f: &str, values: &[String]) -> Result<(), String> {
    let mut wanted = values.to_vec();
    wanted.sort();
    wanted.dedup();
    if entries(&cat(f).await) == wanted {
        return Ok(());
    }
    let tmp = quote(&format!("{f}.panel-new"));
    exec(
        &format!("umask 022; cat > {tmp} && mv -f {tmp} {}", quote(f)),
        &format!("{}\n", wanted.join("\n")),
        120,
    )
    .await
    .map_err(|e| format!("router rejected the list write: {e}"))?;
    Ok(())
}
async fn resolve(script: &str, files: &[String]) -> Result<(), String> {
    let mut backups = vec![];
    for f in files {
        let backup = quote(&format!("{f}.panel-backup"));
        let file = quote(f);
        exec(
            &format!("cp -f {file} {backup} 2>/dev/null || true"),
            "",
            20,
        )
        .await?;
        backups.push(format!("mv -f {backup} {file} 2>/dev/null || true"));
    }
    let result = async {
        exec(&format!("sh {}", quote(script)), "", 900)
            .await
            .map_err(|e| {
                format!(
                    "the router resolver failed: {}",
                    e.lines().last().unwrap_or_default()
                )
            })?;
        for f in files {
            if entries(&cat(f).await).is_empty() {
                return Err(format!(
                    "{f} is empty after the resolver run — the previous list was restored"
                ));
            }
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        for cmd in backups {
            let _ = exec(&cmd, "", 20).await;
        }
    }
    result
}
async fn update(plan: &Value, running: bool, ips: &[String]) -> Result<(), String> {
    for f in strings(&plan["panelFiles"]) {
        upload(&f, ips).await?
    }
    let cfg = scope().await.map_err(|e| e.to_string())?;
    if let Some(script) = plan["resolverScript"]
        .as_str()
        .or(plan["hookFile"].as_str())
    {
        upload(
            &format!("{}/desync-domains.lst", live::dir(script)),
            &strings(&cfg["domains"]),
        )
        .await?;
    }
    if let Some(script) = plan["resolverScript"].as_str() {
        resolve(script, &strings(&plan["resolverFiles"])).await?
    }
    if !live::disabled().await {
        match text(&plan["rebuild"]) {
            "delete-table-restart" if running => {
                exec(
                    &format!(
                        "nft delete table inet {} 2>/dev/null; /etc/init.d/zapret restart",
                        text(&plan["tableName"])
                    ),
                    "",
                    180,
                )
                .await
                .map_err(|e| format!("the router could not rebuild the scope set: {e}"))?;
            }
            "create-ipset" => {
                exec(
                    "/opt/zapret/ipset/create_ipset.sh >/dev/null 2>&1 || true",
                    "",
                    120,
                )
                .await?;
            }
            _ => (),
        }
    }
    Ok(())
}
fn domain(s: &str) -> String {
    s.trim().trim_matches('.').to_lowercase()
}
async fn services(policy: &Path, edges: &[Value]) -> Result<Vec<Value>, String> {
    let mut result = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut add = |id: &str, label: &str, source: &str, domains: Vec<String>| {
        let domains = unique(domains.iter().map(|s| domain(s)));
        if !domains.is_empty() && seen.insert(format!("{id}:{source}")) {
            result.push(json!({"id":id,"label":label,"sources":[source],"domains":domains}))
        }
    };
    let catalog = load(path(
        "VPN_PANEL_RESTRICTED_SERVICES_CATALOG",
        "vpn-testing/restricted-services.json",
    ))
    .await
    .map_err(|e| e.to_string())?;
    for s in items(&catalog["services"]).filter(|s| s["route"] != "monitor") {
        add(
            text(&s["id"]),
            text(&s["label"]),
            "resolved service list",
            strings(&s["domains"]),
        );
    }
    if std::env::var("VPN_PANEL_DESYNC_SCOPE")
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("catalog")
    {
        return Ok(result);
    }
    let rules = dns::read_policy(policy)
        .await
        .map_err(|_| "could not load SmartDNS policy")?
        .rules;
    add(
        "smartdns-policy",
        "SmartDNS policy (VPN-routed)",
        "smartdns policy",
        rules
            .into_iter()
            .filter(|r| {
                r.through.iter().any(|t| {
                    matches!(
                        t,
                        bez_platform::routing::RoutingTarget::Vpn2
                            | bez_platform::routing::RoutingTarget::Vusa
                    )
                })
            })
            .map(|r| r.text)
            .collect(),
    );
    for t in edges {
        add(
            &format!("sni-{}", text(&t["id"])),
            &format!("{} — SNI routes", text(&t["label"])),
            "edge SNI route",
            items(&t["specialRoutes"])
                .map(|r| text(&r["sni"]).into())
                .collect(),
        )
    }
    if let Ok(v) = gateway::gateway(axum::http::Method::GET, "", None).await {
        add(
            "dns-allowlist",
            "DNS allow-list domains",
            "DNS allow-list",
            items(&v["allowed"])
                .map(|v| text(&v["domain"]).to_owned())
                .collect(),
        )
    }
    Ok(result)
}
async fn record(
    policy: &Path,
    targets: &[Value],
    ips: Vec<String>,
    after: &Value,
    plan: &Value,
) -> Result<String, String> {
    let mut services = services(policy, targets).await?;
    let edge_names = unique(
        targets
            .iter()
            .flat_map(|t| items(&t["ownSni"]))
            .map(|v| domain(text(v)))
            .chain(targets.iter().map(|t| domain(text(&t["sshHost"])))),
    );
    let words = unique(
        services
            .iter()
            .flat_map(|s| strings(&s["domains"]))
            .chain(edge_names.clone())
            .filter(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            }),
    );
    let mut addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if !words.is_empty() {
        let out = exec(
            &format!("sh -s -- {}", words.join(" ")),
            include_str!("resolve.sh"),
            180,
        )
        .await?;
        for line in out.lines() {
            let mut words = line.split_whitespace();
            if let (Some(d), Some(ip)) = (words.next(), words.next()) {
                addresses.entry(domain(d)).or_default().push(ip.into())
            }
        }
    }
    let lookup = |d: String| addresses.get(&d).cloned().unwrap_or_default();
    let tg = strings(&after["telegramIpsetMembers"]);
    for service in &mut services {
        let mut ips: Vec<_> = strings(&service["domains"])
            .into_iter()
            .flat_map(lookup)
            .collect();
        if service["id"] == "telegram" && !tg.is_empty() {
            ips.extend(tg.clone());
            service["sources"][1] = json!("router ipset telegram_v4")
        }
        service["addresses"] = json!(unique(ips));
    }
    let labels = targets
        .iter()
        .map(|t| text(&t["label"]))
        .collect::<Vec<_>>()
        .join(", ");
    let edge = json!({"label":if labels.is_empty(){"Fleet edges"}else{&labels},"sources":["edge list"],"addresses":unique(ips.iter().cloned().chain(edge_names.into_iter().flat_map(lookup)))});
    let set = strings(&after["set"]["entries"]);
    save("STATE",&json!({"updatedAt":now(),"mode":plan["mode"],"listFile":plan["listFile"],"listKind":plan["listKind"],"lastResult":"refreshed","lastWritten":ips,"setEntries":set,"services":services,"edge":edge})).await.map_err(|e|e.to_string())?;
    Ok(format!(
        "scope refreshed: {} addresses in the {} set",
        set.len(),
        text(&plan["setName"])
    ))
}
async fn refresh(before: &Value, policy: &Path) -> Result<(Value, String), String> {
    let plan = if before["plan"].is_null() {
        live::plan().await?
    } else {
        before["plan"].clone()
    };
    if text(&plan["listFile"]).is_empty() {
        return Err(
            "the router config does not reference an address list — nothing to refresh".into(),
        );
    }
    let targets = edges().await?;
    let ips = unique(targets.iter().map(|v| text(&v["publicIp"]).to_owned()));
    let running = before["serviceRunning"] == true;
    update(&plan, running, &ips).await?;
    let after = live::status().await;
    if after["reachable"] != true {
        return Err("the router became unreachable during the refresh".into());
    }
    if running && after["serviceRunning"] != true {
        return Err("zapret stopped during the refresh".into());
    }
    if after["serviceRunning"] == true && after["set"]["count"].as_u64().unwrap_or_default() == 0 {
        return Err("the scope set is empty after the refresh".into());
    }
    let message = record(policy, &targets, ips, &after, &plan).await?;
    Ok((after, message))
}
pub(crate) async fn scheduled() -> std::io::Result<()> {
    run("system:router-desync-refresh".into(), policy_path()).await
}

pub(super) async fn run(actor: String, policy: Arc<PathBuf>) -> std::io::Result<()> {
    let job = file("JOB");
    fs::create_dir_all(job.parent().unwrap()).await?;
    let _guard = bez_panel_server::private_json::lock(job.clone()).await?;
    match load(job).await {
        Ok(v) if v["running"] == true => {
            return Err(std::io::Error::other("a refresh is already running"))
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let before = live::status().await;
    save("JOB",&json!({"running":true,"actor":actor,"startedAt":now(),"finishedAt":null,"ok":null,"message":"refreshing the desync scope…"})).await?;
    let result = refresh(&before, &policy).await;
    let ok = result.is_ok();
    let (after, message) = result.unwrap_or_else(|e| (before.clone(), e));
    let audit = live::audit(&actor, "refresh-list", ok, &before, &after, &message).await;
    save("JOB",&json!({"running":false,"actor":actor,"startedAt":before["checkedAt"],"finishedAt":now(),"ok":ok,"message":message})).await?;
    audit?;
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::other(message))
    }
}

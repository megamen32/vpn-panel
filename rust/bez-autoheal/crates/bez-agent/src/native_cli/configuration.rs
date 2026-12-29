mod transactions;
pub(super) use transactions::*;
mod following;
mod shared_policy;
mod site_policy;
use super::*;
use bez_platform::policy::{exit_country as country, site_rules as sites};
pub(super) use following::*;
pub(super) use shared_policy::*;
pub(super) use site_policy::*;

mod groups;

// TUN input: project the resolved runtime, never the saved subscription. A
// fallback may be a sticky exit; only unselected alternatives can be omitted.
pub(crate) fn mac_xray_catalog_only(mut config: Value, endpoint: &str) -> Result<Value> {
    let outbounds = config["outbounds"]
        .as_array_mut()
        .ok_or("invalid outbounds")?;
    let unsupported = outbounds
        .iter()
        .filter(|o| o.get("bezBeyond").is_some())
        .map(|o| {
            o["tag"]
                .as_str()
                .map(str::to_owned)
                .ok_or("untagged secondary transport")
        })
        .collect::<std::result::Result<std::collections::BTreeSet<_>, _>>()?;
    if unsupported.is_empty() {
        return Ok(config);
    }
    let reject = |tag: &str| -> Result<()> {
        if unsupported.contains(tag) {
            return Err(
                format!("macOS Xray cannot use selected secondary transport: {tag}").into(),
            );
        }
        Ok(())
    };
    reject(endpoint)?;
    let replacing_default = outbounds
        .first()
        .is_some_and(|o| o.get("bezBeyond").is_some());
    outbounds.retain(|o| o.get("bezBeyond").is_none());
    let native = outbounds
        .iter()
        .position(|o| bez_domain::is_server_protocol(o["protocol"].as_str()))
        .ok_or("no native Xray transport remains")?;
    if replacing_default {
        outbounds.swap(0, native);
    }
    for o in outbounds.iter() {
        reject(o["proxySettings"]["tag"].as_str().unwrap_or_default())?;
        reject(
            o["streamSettings"]["sockopt"]["dialerProxy"]
                .as_str()
                .unwrap_or_default(),
        )?;
    }
    for rule in config["routing"]["rules"]
        .as_array()
        .ok_or("invalid rules")?
    {
        reject(rule["outboundTag"].as_str().unwrap_or_default())?;
    }
    for group in config["routing"]["balancers"]
        .as_array_mut()
        .ok_or("invalid balancers")?
    {
        reject(group["fallbackTag"].as_str().unwrap_or_default())?;
        let members = group["selector"].as_array_mut().ok_or("invalid selector")?;
        members.retain(|tag| !tag.as_str().is_some_and(|s| unsupported.contains(s)));
        if members.is_empty() {
            return Err(format!("no native Xray transport for {}", group["tag"]).into());
        }
    }
    Ok(config)
}

#[test]
fn mac_xray_catalog() {
    let door = bez_domain::second_engine::door(
        "tuic",
        "0123456789abcdef",
        json!({"type":"tuic","tag":"remote","server":"example.org"}),
    )
    .unwrap();
    let base = json!({"observatory":{"subjectSelector":[],"probeUrl":"https://example.org/"},"outbounds":[door,
        {"tag":"hy","protocol":"hysteria","settings":{"version":2,"address":"example.org","port":443},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.org"},"hysteriaSettings":{"version":2,"auth":"fixture"}}},
        {"tag":"reserve","protocol":"vless","settings":{"vnext":[{"address":"example.org","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}},
        {"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"network":"tcp,udp","balancerTag":"sticky"}],"balancers":[{"tag":"sticky","selector":["tuic","hy","reserve"],"fallbackTag":"hy"}]}});
    let clean = mac_xray_catalog_only(base.clone(), "auto").unwrap();
    assert_eq!(
        clean["outbounds"].as_array().unwrap(),
        &base["outbounds"].as_array().unwrap()[1..]
    );
    assert_eq!(
        clean["routing"]["balancers"][0]["selector"],
        json!(["hy", "reserve"])
    );
    assert!(bez_domain::second_engine::config(&clean, None).is_none());
    assert!(mac_xray_catalog_only(base.clone(), "tuic")
        .unwrap_err()
        .to_string()
        .contains("tuic"));
    let mut pinned = base.clone();
    pinned["routing"]["balancers"][0]["fallbackTag"] = json!("tuic");
    assert!(mac_xray_catalog_only(pinned, "auto").is_err());
    if let Ok(engine) = std::env::var("BEZ_TEST_XRAY") {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new(engine)
            .args(["run", "-test", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(clean.to_string().as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}

// Match the installer receipt bound for binary engine assets. JSON and other
// desktop state continue to use the separate 8 MiB MAX_FILE limit.
const MAX_GEO_ASSET: u64 = 256 * 1024 * 1024;
const GEO_ASSET_PATHS: [(&str, &str); 2] = [
    ("geoip.dat", "bin/geoip.dat"),
    ("geosite.dat", "bin/geosite.dat"),
];

fn profile_saved_paths(assets: &BTreeMap<String, Vec<u8>>) -> Vec<&'static str> {
    let mut names = vec!["config-base.json", "config.json", "state"];
    for (name, path) in GEO_ASSET_PATHS {
        if assets.contains_key(name) {
            names.push(path);
        }
    }
    names
}

fn saved_file_limit(name: &str) -> u64 {
    if GEO_ASSET_PATHS.iter().any(|(_, path)| *path == name) {
        MAX_GEO_ASSET
    } else {
        MAX_FILE
    }
}

fn read_geo_asset(path: &Path) -> Result<Vec<u8>> {
    let bytes = read_file(path, MAX_GEO_ASSET, true)?;
    if bytes.is_empty() {
        return Err("empty geo asset".into());
    }
    Ok(bytes)
}

fn decode_country(config: &Value) -> Result<country::ExitPolicyInput> {
    Ok(country::ExitPolicyInput {
        outbounds: serde_json::from_value(config["outbounds"].clone())?,
        balancers: serde_json::from_value(config["routing"]["balancers"].clone())?,
        rules: config["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| country::ExitRoutingRuleInput {
                balancer_tag: r["balancerTag"].as_str().map(str::to_owned),
                inbound_tag: if r.get("inboundTag").is_some() {
                    Some("scoped".into())
                } else {
                    None
                },
            })
            .collect(),
    })
}
fn site_config(root: &Path, config: &Value) -> Result<sites::SiteRoutingConfig> {
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or("missing outbounds")?
        .iter()
        .filter_map(|o| {
            let tag = o["tag"].as_str()?.to_owned();
            let protocol = match o["protocol"].as_str() {
                Some("vless") => sites::SiteOutboundProtocol::Vless,
                Some("hysteria") => sites::SiteOutboundProtocol::Hysteria,
                Some("hysteria2") => sites::SiteOutboundProtocol::Hysteria2,
                other if bez_domain::is_server_protocol(other) => {
                    sites::SiteOutboundProtocol::OtherServer
                }
                _ => sites::SiteOutboundProtocol::Other,
            };
            Some(sites::SiteOutboundInput { tag, protocol })
        })
        .collect();
    let balancers = config["routing"]["balancers"]
        .as_array()
        .ok_or("missing balancers")?
        .iter()
        .map(|b| {
            Ok(sites::SiteBalancerInput {
                tag: b["tag"].as_str().ok_or("invalid balancer")?.into(),
                selector: serde_json::from_value(b["selector"].clone())?,
                fallback_tag: b["fallbackTag"].as_str().map(str::to_owned),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let catalog = super::route_catalog::load_bound(root, config)?;
    let countries = candidates(config)
        .into_iter()
        .filter_map(|tag| {
            let value = if let Some(catalog) = &catalog {
                catalog.declared_country(&tag)?.to_ascii_lowercase()
            } else {
                // Compatibility for servers that have never supplied a catalog.
                serde_json::to_value(country::known_exit_country(&tag)?)
                    .ok()?
                    .as_str()?
                    .to_owned()
            };
            let parsed: sites::SiteCountry = serde_json::from_value(json!(value)).ok()?;
            Some((tag, parsed))
        })
        .collect();
    Ok(sites::SiteRoutingConfig {
        outbounds,
        balancers,
        countries,
    })
}
pub(super) fn merged_site_policy(root: &Path) -> Result<sites::SitePolicy> {
    groups::effective(root, None)
}
pub(super) fn recommended_site_policy(root: &Path) -> Result<sites::SitePolicy> {
    groups::recommended(root, None)
}
pub(super) fn historical_site_groups(root: &Path) -> Result<Value> {
    groups::historical(root)
}
fn custom_domains(policy: &Value, key: &str) -> Result<Vec<String>> {
    let values = policy[key].as_array().cloned().unwrap_or_default();
    let mut output = Vec::new();
    for v in values {
        let raw = v
            .as_str()
            .ok_or("custom domains must be strings")?
            .trim()
            .to_lowercase();
        let exact = raw.starts_with('=');
        let host = raw.trim_start_matches('=').trim_matches('.');
        let host = sites::site_host(host)?;
        let value = format!(
            "{}{}",
            if exact { "full:" } else { "domain:" },
            host.as_str()
        );
        if !output.contains(&value) {
            output.push(value);
        }
    }
    Ok(output)
}
pub(super) fn materialize(
    root: &Path,
    base: &Value,
    profile: &str,
    endpoint: &str,
) -> Result<Value> {
    let d = DesktopSnapshot::read(root)?;
    let mut config = base.clone();
    if !config["inbounds"].is_array()
        || !config["outbounds"].is_array()
        || !config["routing"]["rules"].is_array()
        || !config["routing"]["balancers"].is_array()
    {
        return Err("incomplete Xray base configuration".into());
    }
    for inbound in config["inbounds"]
        .as_array_mut()
        .ok_or("invalid inbounds")?
    {
        match inbound["protocol"].as_str() {
            Some("http") => inbound["port"] = json!(d.http_port),
            Some("socks") => inbound["port"] = json!(d.socks_port),
            _ => {}
        }
    }
    let policy: country::ExitCountrySettings =
        serde_json::from_value(optional_json(&root.join("exit-country.json"), json!({}))?)?;
    let country_input = decode_country(&config)?;
    let constrained = country::apply_main_country(
        &country_input,
        country::stored_main_country(&policy, profile),
    )?;
    for b in config["routing"]["balancers"]
        .as_array_mut()
        .ok_or("invalid balancers")?
    {
        if let Some(changed) = constrained
            .balancers
            .iter()
            .find(|x| Some(x.tag.as_str()) == b["tag"].as_str())
        {
            b["selector"] = json!(changed.selector);
            b["fallbackTag"] = json!(changed.fallback_tag);
        }
    }
    let all = candidates(&config);
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && !all.contains(&endpoint.into())
    {
        return Err("unknown endpoint".into());
    }
    if config["observatory"].is_object() {
        config["observatory"]["subjectSelector"] = json!([]);
    }
    // Disabling Xray's observer is safe only while BezVPN preserves the last known
    // fallback or manually selected endpoint. Background measurements are separate.
    // The list of opened connections names every visited site and fills the disk.
    config["log"] = json!({"loglevel":"warning","access":"none"});
    config["api"] = json!({"tag":"bez-api","services":["RoutingService"]});
    let main = if config["routing"]["balancers"]
        .as_array()
        .ok_or("invalid balancers")?
        .iter()
        .any(|b| b["tag"] == "bez-de")
    {
        "bez-de"
    } else {
        "bez-all"
    };
    let defaults = groups::recommended(root, Some(base))?;
    let defaults = groups::routing_defaults(root, base, &defaults)?;
    let effective = groups::effective(root, Some(base))?;
    let managed = groups::materialized_policy(root, &defaults, &effective)?;
    let input = site_config(root, &config)?;
    let subscription = site_config(root, base)?;
    let overlay = sites::site_materialize(&input, &managed, main, Some(&subscription))?;
    let routed = groups::retarget_source(&config, &defaults, &effective, main);
    let mut group_overlay = overlay
        .overlay
        .iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    groups::preserve_exact_selectors(&mut group_overlay, base, &defaults, &effective);
    let existing = config["routing"]["balancers"]
        .as_array()
        .ok_or("invalid balancers")?
        .clone();
    config["routing"]["balancers"] = json!(overlay
        .balancers
        .iter()
        .map(|b| {
            let mut v = existing
                .iter()
                .find(|old| old["tag"] == b.tag)
                .cloned()
                .unwrap_or_else(|| json!({"tag":b.tag,"strategy":{"type":"leastPing"}}));
            v["selector"] = json!(b.selector);
            v["fallbackTag"] = json!(b.fallback_tag);
            v
        })
        .collect::<Vec<_>>());
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let mut rules = vec![
        json!({"ruleTag":"bez-api","type":"field","inboundTag":["bez-api"],"outboundTag":"bez-api"}),
    ];
    if !infrastructure.routing.control_direct_cidrs.is_empty() {
        rules.push(json!({"ruleTag":"bez-control-direct","type":"field",
            "ip":infrastructure.routing.control_direct_cidrs,"outboundTag":"direct"}));
    }
    if profile == "custom" {
        let policy = optional_json(
            &root.join("custom-policy.json"),
            json!({"block":[],"direct":[],"proxy":[]}),
        )?;
        for key in ["block", "direct", "proxy"] {
            let domains = custom_domains(&policy, key)?;
            if domains.is_empty() {
                continue;
            }
            let mut r =
                json!({"type":"field","ruleTag":format!("bez-custom-{key}"),"domain":domains});
            if key == "proxy" {
                r["balancerTag"] = json!(main);
            } else if key == "block" {
                let target = config["outbounds"]
                    .as_array()
                    .ok_or("outbounds missing")?
                    .iter()
                    .find(|o| o["protocol"] == "blackhole")
                    .and_then(|o| o["tag"].as_str())
                    .unwrap_or("bez-block")
                    .to_owned();
                if target == "bez-block"
                    && !config["outbounds"]
                        .as_array()
                        .ok_or("outbounds")?
                        .iter()
                        .any(|o| o["tag"] == target)
                {
                    config["outbounds"]
                        .as_array_mut()
                        .ok_or("outbounds")?
                        .push(json!({"tag":target,"protocol":"blackhole"}));
                }
                r["outboundTag"] = json!(target);
            } else {
                r["outboundTag"] = json!("direct");
            }
            rules.push(r);
        }
    }
    // Keep source block/private/control rules that preceded the first proxy
    // scope in their original priority. Explicit custom block/direct rules also
    // precede group fallbacks, including when a group is disabled or removed.
    let source_rules = routed["routing"]["rules"]
        .as_array()
        .ok_or("invalid rules")?;
    let protected_end = source_rules
        .iter()
        .position(|rule| rule["balancerTag"].is_string())
        .unwrap_or(0);
    let mut protected = Vec::new();
    for (index, rule) in source_rules.iter().enumerate().take(protected_end) {
        if matches!(
            rule["outboundTag"].as_str(),
            Some("direct" | "block" | "bez-block")
        ) && rule["ruleTag"] != "bez-control-direct"
            && rule.get("inboundTag").is_none()
        {
            protected.push(index);
            rules.push(rule.clone());
        }
    }
    // Preserve deliberate site/group choices ahead of the regional default.
    rules.extend(group_overlay);
    if matches!(profile, "smart" | "ru") {
        let domains = bez_core::policy::smart_dns::RU_DIRECT_SUFFIXES
            .iter()
            .map(|suffix| format!("domain:{suffix}"))
            .collect::<Vec<_>>();
        rules.push(json!({"type":"field","ruleTag":"bez-ru-direct","domain":domains,"outboundTag":"direct"}));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let heals = optional_json(&root.join("heal-rules.json"), json!({"rules":[]}))?;
    for rule in heals["rules"].as_array().into_iter().flatten() {
        if heals["enabled"] != false
            && rule["route"] == "proxy"
            && rule["expiresAt"].as_u64().unwrap_or(0) > now
        {
            let host = sites::site_host(rule["host"].as_str().ok_or("invalid heal host")?)?;
            rules.push(json!({"ruleTag":format!("bez-heal-{}",host.as_str()),"type":"field","domain":[format!("full:{}",host.as_str())],"balancerTag":main}));
        }
    }
    for (index, r) in source_rules.iter().enumerate() {
        if protected.contains(&index) {
            continue;
        }
        let tag = r["ruleTag"].as_str().unwrap_or("");
        if matches!(
            tag,
            "bez-api" | "bez-control-direct" | "bez-dns-no-host" | "bez-ru-direct"
        ) || [
            "bez-canary-",
            "bez-site-",
            "bez-user-",
            "bez-group-overlay-",
            "bez-custom-",
            "bez-heal-",
        ]
        .iter()
        .any(|prefix| tag.starts_with(prefix))
        {
            continue;
        }
        // Old Smart subscriptions ended in an unscoped VPN rule. Only replace
        // that exact default, never a scoped rule or a deliberate block.
        let legacy_default = profile == "smart"
            && index + 1 == source_rules.len()
            && r == &json!({"type":"field","network":"tcp,udp","balancerTag":main});
        rules.push(if legacy_default {
            json!({"type":"field","network":"tcp,udp","outboundTag":"direct"})
        } else {
            r.clone()
        });
    }
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
        for r in &mut rules {
            if r.as_object_mut()
                .ok_or("invalid routing rule")?
                .remove("balancerTag")
                .is_some()
            {
                r["outboundTag"] = json!(endpoint);
            }
        }
    }
    let inbounds = config["inbounds"]
        .as_array_mut()
        .ok_or("invalid inbounds")?;
    inbounds.retain(|i| {
        let tag = i["tag"].as_str().unwrap_or("");
        tag != "bez-api" && !tag.starts_with("bez-canary-") && !tag.starts_with("bez-dns-")
    });
    inbounds.push(json!({"tag":"bez-api","listen":"127.0.0.1","port":28111,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}));
    for (proto, port, dest) in [("http", 28112, 80), ("tls", 28113, 443)] {
        inbounds.push(json!({"tag":format!("bez-dns-{proto}"),"listen":"127.0.0.1","port":port,"protocol":"dokodemo-door",
            "settings":{"address":"192.0.2.1","port":dest,"network":"tcp"},"sniffing":{"enabled":true,"destOverride":[proto]}}));
    }
    let mut checks = Vec::new();
    if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
        for r in &rules {
            if let Some(tag) = r["balancerTag"].as_str() {
                let row = (format!("bez-canary-{tag}"), "balancerTag", tag.to_string());
                if !checks.contains(&row) {
                    checks.push(row);
                }
            }
        }
    }
    checks.extend(
        all.into_iter()
            .map(|tag| (format!("bez-canary-node-{tag}"), "outboundTag", tag)),
    );
    let mut listeners = Vec::new();
    let mut check_rules = Vec::new();
    for (tag, field, target) in checks {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listeners.push(listener);
        inbounds.push(json!({"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}}));
        let mut r = json!({"ruleTag":tag,"type":"field","inboundTag":[tag]});
        r[field] = json!(target);
        check_rules.push(r);
    }
    rules.splice(2..2, check_rules);
    if config["outbounds"]
        .as_array()
        .ok_or("outbounds")?
        .iter()
        .any(|o| o["tag"] == "block")
    {
        rules.insert(2,json!({"ruleTag":"bez-dns-no-host","type":"field","inboundTag":["bez-dns-http","bez-dns-tls"],"ip":["192.0.2.1/32"],"outboundTag":"block"}));
    }
    config["routing"]["rules"] = json!(rules);
    let system_groups = effective
        .groups
        .iter()
        .filter(|group| {
            group.enabled
                && group
                    .selection
                    .as_ref()
                    .is_some_and(|selection| selection.allow_system)
                && matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        })
        .map(sites::site_group_tag)
        .collect::<std::collections::BTreeSet<_>>();
    let system_port = if system_groups.is_empty() {
        None
    } else {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listeners.push(listener);
        Some(port)
    };
    bez_platform::policy::system_route::materialize(&mut config, &system_groups, system_port)?;
    super::egress::materialize_guards(&mut config, &effective)?;
    if cfg!(target_os = "macos") && profile == "smart" {
        let hosts = optional_json(&root.join("claude-voice.json"), json!([]))?;
        let sticky = effective.groups.iter().find(|g| {
            g.enabled
                && g.domains.iter().any(|d| d.as_str() == "claude.ai")
                && g.selection
                    .is_some_and(|s| s.mode == sites::SiteSelectionMode::Sticky)
        });
        if let Some(group) = sticky {
            let tag = if group.egress_guard.is_some() {
                format!("{}{}", super::egress::GUARD_PREFIX, group.id)
            } else {
                sites::site_group_tag(group)
            };
            bez_core::policy::smart_dns::install_voice(&mut config, &hosts, &tag)?;
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            bez_core::policy::smart_dns::prepare_voice(&mut config, &tag, port)?;
        } else if hosts != json!([]) {
            return Err("Claude Voice requires an enabled sticky claude.ai group".into());
        }
    }
    if cfg!(target_os = "macos") {
        return mac_xray_catalog_only(config, endpoint);
    }
    Ok(config)
}
pub(super) fn validate_config(root: &Path, value: &Value) -> Result<()> {
    let engine = engine_binary(root);
    let read = bez_domain::xray_settings::for_engine(value.clone());
    accepted(root, &engine, &["run", "-test", "-config"], &read)?;
    if cfg!(target_os = "macos") {
        if value["outbounds"]
            .as_array()
            .is_some_and(|items| items.iter().any(|o| o.get("bezBeyond").is_some()))
        {
            return Err("macOS requires an Xray-only runtime configuration".into());
        }
        return Ok(());
    }
    match bez_domain::second_engine::config(value, None) {
        Some(second) => {
            let program = bez_platform::release_files::sing_box_beside(&engine)
                .ok_or("в этой установке нет sing-box, без него серверы TUIC не работают")?;
            accepted(root, &program, &["check", "-c"], &second)
        }
        None => Ok(()),
    }
}
/// Asks a program about settings without running with them.
fn accepted(root: &Path, program: &Path, question: &[&str], value: &Value) -> Result<()> {
    let stage = root.join(format!(".native-validate-{}.json", secure_token()?));
    atomic_write(&stage, &serde_json::to_vec(value)?)?;
    let name = stage.to_str().ok_or("invalid config path")?;
    let answer = checked(program, &[question, &[name]].concat(), None, 10);
    remove_if_exists(&stage)?;
    answer.map(|_| ())
}
pub(super) fn change_endpoint(root: &Path, endpoint: &str) -> Result<String> {
    let previous = text(&root.join("endpoint"))?.trim().to_string();
    if endpoint == previous {
        return Ok(format!("BezVPN: endpoint selection is {endpoint}\n"));
    }
    let base = base_config(root)?;
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && !candidates(&base).contains(&endpoint.to_string())
    {
        return Err("unknown endpoint; run bez endpoint list".into());
    }
    if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && matches!(
            previous.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        )
    {
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        let mut settings = optional_json(&root.join("auto-heal.json"), json!({}))?;
        settings["backgroundEnabled"] = json!(true);
        atomic_write(
            &root.join("auto-heal.json"),
            &serde_json::to_vec(&settings)?,
        )?;
        return Ok(format!("BezVPN: endpoint selection is {endpoint}\n"));
    }
    let profile = DesktopSnapshot::read(root)?.profile;
    let mut config = materialize(root, &base, &profile, endpoint)?;
    if bez_domain::auto_route::is_auto_endpoint(endpoint) {
        warm_start(root, &mut config, endpoint);
    }
    validate_config(root, &config)?;
    let saved = SavedFiles::take(root, &["config.json", "endpoint", "auto-heal.json"])?;
    let running = saved.is_running();
    let action = (|| -> Result<String> {
        check_stop()?;
        atomic_write(&root.join("config.json"), &serde_json::to_vec(&config)?)?;
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        if running {
            restart_daemon(root)?;
            check_traffic(root)?;
        }
        if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
            let mut settings = optional_json(&root.join("auto-heal.json"), json!({}))?;
            settings["backgroundEnabled"] = json!(true);
            atomic_write(
                &root.join("auto-heal.json"),
                &serde_json::to_vec(&settings)?,
            )?;
        }
        if text(&root.join("endpoint"))?.trim() != endpoint {
            return Err("endpoint readback failed".into());
        }
        Ok(format!("BezVPN: endpoint selection is {endpoint}\n"))
    })();
    saved.finish(action)
}
pub(super) fn download_profile(root: &Path, profile: &str) -> Result<Value> {
    let conf = client_configuration()?;
    let url = format!(
        "{}/api/user/client-xray-config?mode={profile}",
        conf.base_url.trim_end_matches('/')
    );
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let response = asked(
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--include",
            "--connect-timeout",
            "8",
            "--max-time",
            "25",
            "--max-filesize",
            "8388608",
            &url,
        ],
        Some(auth.as_bytes()),
        28,
    )?;
    let (value, revision) = super::route_catalog::decode_response(&response)?;
    if !value.is_object() {
        return Err("profile response must be an object".into());
    }
    super::route_catalog::bind_profile(root, profile, &value, revision.as_deref())?;
    Ok(value)
}
fn download_geo_assets(root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let conf = client_configuration()?;
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let stage = root.join(format!(".native-geo-{}", secure_token()?));
    fs::create_dir(&stage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
    }
    let result = (|| -> Result<BTreeMap<String, Vec<u8>>> {
        let mut files = BTreeMap::new();
        let maximum = MAX_GEO_ASSET.to_string();
        for (name, _) in GEO_ASSET_PATHS {
            let path = stage.join(name);
            atomic_write(&path, b"")?;
            let url = format!(
                "{}/api/user/client-geo/{name}",
                conf.base_url.trim_end_matches('/')
            );
            asked(
                &[
                    "-q",
                    "--config",
                    "-",
                    "--proto",
                    "=https",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--connect-timeout",
                    "8",
                    "--max-time",
                    "30",
                    "--max-filesize",
                    &maximum,
                    "--output",
                    path.to_str().ok_or("invalid asset path")?,
                    &url,
                ],
                Some(auth.as_bytes()),
                33,
            )?;
            files.insert(name.into(), read_geo_asset(&path)?);
        }
        Ok(files)
    })();
    let _ = fs::remove_dir_all(stage);
    result
}
fn cache_path(root: &Path, profile: &str) -> Result<PathBuf> {
    let conf = client_configuration()?;
    let key = bez_platform::runtime_update::hash_bytes(
        format!("{}\n{}\n", conf.base_url, conf.config_token).as_bytes(),
    );
    Ok(root.join(format!("profile-cache-{key}-{profile}.json")))
}
pub(super) fn change_profile(root: &Path, name: &str, offline: bool) -> Result<String> {
    let profile = if name == "full" {
        "all"
    } else if name == "except-ru" {
        "ru"
    } else {
        name
    };
    if !matches!(profile, "smart" | "all" | "ru" | "custom") {
        return Err("unknown routing profile".into());
    }
    let request = if profile == "custom" {
        "smart"
    } else {
        profile
    };
    let account = !super::sources::without_panel(root)?;
    let cache = if account {
        cache_path(root, request)?
    } else {
        root.join(format!("profile-cache-own-{request}.json"))
    };
    let base = if !account {
        bez_import::sources::own_base(request)
    } else if offline {
        let bundled = root.join(format!("config-{request}.json"));
        let path = if bundled.exists() {
            bundled
        } else {
            cache.clone()
        };
        let value = serde_json::from_slice(&read_file(&path, MAX_FILE, false)?)?;
        validate_config(root, &value)?;
        value
    } else {
        match download_profile(root, request) {
            Ok(v) => v,
            Err(e) => {
                if cache.exists() {
                    let cached = serde_json::from_slice(&read_file(&cache, MAX_FILE, false)?)?;
                    if profile != "ru" && validate_config(root, &cached).is_ok() {
                        return Err("confirmation_required:profile-cache".into());
                    }
                }
                return Err(e);
            }
        }
    };
    let assets = if profile == "ru" && !offline && account {
        download_geo_assets(root)?
    } else {
        BTreeMap::new()
    };
    if profile == "ru"
        && (offline || !account)
        && (!root.join("bin/geoip.dat").exists() || !root.join("bin/geosite.dat").exists())
    {
        return Err("Except RU requires installed verified geo assets".into());
    }
    let endpoint = text(&root.join("endpoint"))?.trim().to_string();
    let mixed = super::sources::mixed(root, &base)?;
    let config = materialize(root, &mixed, profile, &endpoint)?;
    let saved = SavedFiles::take(root, &profile_saved_paths(&assets))?;
    let running = saved.is_running();
    let action = (|| -> Result<String> {
        check_stop()?;
        for (name, bytes) in &assets {
            atomic_write(&root.join("bin").join(name), bytes)?;
        }
        validate_config(root, &config)?;
        atomic_write(&root.join("config-base.json"), &serde_json::to_vec(&base)?)?;
        atomic_write(&root.join("config.json"), &serde_json::to_vec(&config)?)?;
        atomic_write(&root.join("state"), format!("mode={profile}\n").as_bytes())?;
        if running {
            restart_daemon(root)?;
        }
        if DesktopSnapshot::read(root)?.profile != profile {
            return Err("profile readback failed".into());
        }
        atomic_write(&cache, &serde_json::to_vec(&base)?)?;
        Ok(format!("Профиль маршрутизации: {profile}\n"))
    })();
    saved.finish(action)
}
pub(super) fn refresh_routes(root: &Path) -> Result<String> {
    refresh_routes_inner(root, None)
}
fn refresh_routes_inner(
    root: &Path,
    mut transaction: Option<&mut HealTransaction>,
) -> Result<String> {
    let d = DesktopSnapshot::read(root)?;
    let base = base_config(root)?;
    let config = materialize(root, &base, &d.profile, &d.selected_endpoint)?;
    validate_config(root, &config)?;
    let scope = system::dns_scope(root)?;
    let old_config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let secondary = if scope.is_some() && matches!(d.profile.as_str(), "all" | "ru") {
        Some(download_profile(root, "smart")?)
    } else {
        None
    };
    let dns_policy = |engine: &Value| {
        let mut payload = json!({"service":"","socksPort":d.socks_port,"rules":dns_rules(secondary.as_ref().unwrap_or(engine),engine)});
        if cfg!(target_os = "macos") {
            payload["claudeVoice"] = bez_core::policy::smart_dns::voice_hosts(engine);
            payload["voicePort"] = bez_core::policy::smart_dns::voice_port(engine);
        }
        payload
    };
    let previous_policy = dns_policy(&old_config);
    let next_policy = dns_policy(&config);
    let saved = SavedFiles::take(root, &["config.json"])?;
    let running = saved.is_running();
    let mut dns_changed = false;
    let action = (|| -> Result<String> {
        check_stop()?;
        if system::dns_scope(root)? != scope {
            return Err("Smart DNS scope changed before commit".into());
        }
        let bytes = serde_json::to_vec(&config)?;
        if let Some(transaction) = transaction.as_deref_mut() {
            transaction.write_file("config.json", &bytes)?;
        } else {
            atomic_write(&root.join("config.json"), &bytes)?;
        }
        if running {
            restart_daemon(root)?;
        }
        if let Some(scope) = scope.as_ref() {
            dns_changed = true;
            #[cfg(not(target_os = "macos"))]
            system::suspend_dns()?;
            system::apply_dns_scope(root, scope, &next_policy)?;
        }
        Ok("BezVPN: правила маршрутизации обновлены\n".into())
    })();
    saved.finish_with(action, || {
        if dns_changed {
            #[cfg(not(target_os = "macos"))]
            system::suspend_dns()?;
            system::apply_dns_scope(
                root,
                scope.as_ref().ok_or("previous DNS scope missing")?,
                &previous_policy,
            )?;
        }
        Ok(())
    })
}
pub(super) fn set_country(root: &Path, profile: &str, cc: &str, ai: &str) -> Result<String> {
    if DesktopSnapshot::read(root)?.profile != profile {
        return Err("profile changed; reopen settings".into());
    }
    let mut prefs: country::ExitCountrySettings =
        serde_json::from_value(optional_json(&root.join("exit-country.json"), json!({}))?)?;
    let chosen: country::ExitCountry = serde_json::from_value(json!(cc))?;
    let legacy_ai: Option<country::AiCountryPreferences> = serde_json::from_str(ai)?;
    if let Some(value) = legacy_ai {
        country::validate_ai_country(value)?;
    }
    let input = decode_country(&base_config(root)?)?;
    if chosen != country::ExitCountry::Auto
        && !country::main_country_options(&input).contains_key(&chosen)
    {
        return Err("country is unavailable in this profile".into());
    }
    if !matches!(
        DesktopSnapshot::read(root)?.selected_endpoint.as_str(),
        "auto" | "auto-maxspeed" | "auto-balanced"
    ) {
        return Err("enable automatic endpoints before choosing a country".into());
    }
    if chosen == country::ExitCountry::Auto {
        prefs.profiles.remove(profile);
    } else {
        prefs.profiles.insert(profile.into(), chosen);
    }
    let group_patch = legacy_ai
        .map(|ai| groups::legacy_country_patch(root, ai))
        .transpose()?;
    if legacy_ai.is_some() {
        prefs.ai = country::AiCountryOverrides::default();
    }
    let saved = SavedFiles::take(
        root,
        &["exit-country.json", "site-routing.json", "config.json"],
    )?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("exit-country.json"),
            &serde_json::to_vec(&prefs)?,
        )?;
        if let Some(patch) = &group_patch {
            atomic_write(&root.join("site-routing.json"), &serde_json::to_vec(patch)?)?;
        }
        refresh_routes(root)?;
        Ok("BezVPN: выбор страны сохранён\n".into())
    })();
    saved.finish(action)
}
#[cfg(test)]
mod tests;

#[cfg(test)]
mod materialization_tests;

#[test]
fn warm_auto_uses_only_recent_reachable_group_members() {
    let history = json!({"runs":[{"configRevision":"v","network":{"key":"wifi","path":"lan"},"finishedAtUnixMs":1000,"results":[
        {"endpoint":"bad","reachable":false,"latencyMs":1},
        {"endpoint":"outside","reachable":true,"latencyMs":2},
        {"endpoint":"fails-check","reachable":true,"telegramOk":false,"latencyMs":3,"speedMbps":500.0},
        {"endpoint":"slow","reachable":true,"latencyMs":80,"speedMbps":1.0},
        {"endpoint":"fast","reachable":true,"latencyMs":90,"speedMbps":50.0}]}]});
    let members = vec![
        "fails-check".into(),
        "bad".into(),
        "fast".into(),
        "slow".into(),
    ];
    let pick = |mode, key, now| {
        warm_pick(
            &history,
            "v",
            &json!({"key":key,"path":"lan"}),
            now,
            &members,
            &bez_core::route_choice::group_policy(&json!({}), "default", mode).unwrap(),
            None,
        )
    };
    assert_eq!(pick("auto-balanced", "wifi", 2000).as_deref(), Some("fast"));
    assert_eq!(pick("auto", "wifi", 2000).as_deref(), Some("slow"));
    assert_eq!(pick("auto", "other", 2000), None);
    assert_eq!(pick("auto", "wifi", 2_000_000), None);
}

// A pin disables switching, but its independent node probes still describe
// the old running configuration. Never import results from another network.
pub(super) fn warm_pick(
    history: &Value,
    revision: &str,
    network: &Value,
    now: u64,
    members: &[String],
    policy: &bez_core::route_choice::GroupPolicy,
    catalog: Option<&super::route_catalog::BoundCatalog>,
) -> Option<String> {
    use bez_core::route_choice::{initial_target, Sample};
    // Diagnostics cannot attest a guarded egress or the sticky address.
    if policy.egress_guard.is_some() || policy.sticky {
        return None;
    }
    if network["key"]
        .as_str()
        .is_none_or(|s| s.is_empty() || s == "unknown")
        || network["path"].as_str().is_none_or(str::is_empty)
    {
        return None;
    }
    let runs = history["runs"].as_array()?.iter().filter(|r| {
        r["configRevision"] == revision
            && r["network"]["key"] == network["key"]
            && r["network"]["path"] == network["path"]
            && r["contextChanged"] != true
            && r["networkChanged"] != true
            && r["error"].is_null()
            && r["finishedAtUnixMs"]
                .as_u64()
                .is_some_and(|t| t <= now && now - t <= 900_000)
    });
    let samples = members
        .iter()
        .filter(|id| !bez_domain::reserve::is_reserve(id) && *id != "bez-system")
        .filter_map(|id| {
            let mut rows = runs.clone().filter_map(|r| {
                r["results"]
                    .as_array()?
                    .iter()
                    .find(|row| row["endpoint"] == id.as_str())
            });
            let latest = rows.next()?;
            if latest["reachable"] != true || latest["telegramOk"] == false {
                return None;
            }
            let latency = u32::try_from(latest["latencyMs"].as_u64()?).ok()?;
            let speed = std::iter::once(latest)
                .chain(rows)
                .take_while(|row| row["reachable"] == true)
                .find_map(|row| {
                    row["speedMbps"]
                        .as_f64()
                        .filter(|v| v.is_finite() && *v > 0.0)
                });
            Some(Sample {
                endpoint: id.clone(),
                reachable: true,
                latency_ms: Some(latency),
                speed_mbps: speed,
                path: catalog.and_then(|c| c.exit_path(id)),
                route_catalog_present: catalog.is_some(),
                declared_exit_country: catalog
                    .and_then(|c| c.declared_country(id))
                    .map(str::to_owned),
                ..Default::default()
            })
        })
        .collect::<Vec<_>>();
    initial_target(&samples, policy, now)
}

fn warm_start(root: &Path, config: &mut Value, mode: &str) {
    let Ok(history) = optional_json(&root.join("endpoint-diagnostics-history.json"), json!({}))
    else {
        return;
    };
    let Ok(bytes) = read_file(&root.join("config.json"), MAX_FILE, false) else {
        return;
    };
    let revision = bez_platform::runtime_update::hash_bytes(&bytes);
    let network = crate::web::current_network_context();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let Ok(catalog) = super::route_catalog::load_bound(root, config) else {
        return;
    };
    let Ok(sites) = merged_site_policy(root) else {
        return;
    };
    let context = json!({"sites":sites});
    let groups = super::autoheal::configured_groups(config);
    for group in config["routing"]["balancers"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        let Some(members) = group["tag"].as_str().and_then(|tag| groups.get(tag)) else {
            continue;
        };
        let Ok(policy) = bez_core::route_choice::group_policy(
            &context,
            group["tag"].as_str().unwrap_or_default(),
            mode,
        ) else {
            continue;
        };
        if let Some(id) = warm_pick(
            &history,
            &revision,
            &network,
            now,
            members,
            &policy,
            catalog.as_ref(),
        ) {
            group["fallbackTag"] = json!(id);
        }
    }
}

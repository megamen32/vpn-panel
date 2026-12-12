//! Compatibility is resolved at the persistence boundary. Runtime selection
//! consumes the same SitePolicy for presets and user-created groups.
use super::*;
use std::collections::BTreeSet;

const LEGACY_AI_ID: &str = "bez-ai-us";
const TELEGRAM_ID: &str = "telegram";

fn source_config(root: &Path) -> Result<Value> {
    let path = if root.join("config-base.json").exists() {
        root.join("config-base.json")
    } else {
        root.join("config.json")
    };
    optional_json(&path, json!({}))
}

fn selector_host(selector: &str) -> Option<sites::SiteHost> {
    selector
        .strip_prefix("domain:")
        .or_else(|| selector.strip_prefix("full:"))
        .and_then(|host| sites::site_host(host).ok())
}

fn telegram_selector(selector: &str) -> bool {
    if selector == "geosite:telegram" {
        return true;
    }
    selector_host(selector).is_some_and(|host| {
        [
            "telegram.org",
            "telegram.me",
            "t.me",
            "tdesktop.com",
            "telesco.pe",
            "telegra.ph",
            "telegram.dog",
        ]
        .iter()
        .any(|suffix| host.as_str() == *suffix || host.as_str().ends_with(&format!(".{suffix}")))
    })
}

fn telegram_ip(selector: &str) -> bool {
    matches!(
        selector,
        "geoip:telegram"
            | "91.108.4.0/22"
            | "91.108.8.0/22"
            | "91.108.12.0/22"
            | "91.108.16.0/22"
            | "91.108.20.0/22"
            | "91.108.56.0/22"
            | "149.154.160.0/20"
            | "91.105.192.0/23"
            | "185.76.151.0/24"
            | "2001:b28:f23d::/48"
            | "2001:b28:f23f::/48"
            | "2001:67c:4e8::/48"
            | "2001:b28:f23c::/48"
            | "2a0a:f280::/32"
    )
}

/// The old shared AI target also carried Telegram. Split only known selectors;
/// unknown selectors retain their historical managed target.
pub(super) fn migrate_source(base: &Value) -> Value {
    let mut next = base.clone();
    if base["bezPolicy"]["groups"].is_array() {
        return next;
    }
    let mut rules = Vec::new();
    for rule in base["routing"]["rules"].as_array().into_iter().flatten() {
        if rule["balancerTag"] != LEGACY_AI_ID || rule.get("inboundTag").is_some() {
            rules.push(rule.clone());
            continue;
        }
        let field = if rule["domain"].is_array() {
            "domain"
        } else if rule["ip"].is_array() {
            "ip"
        } else {
            rules.push(rule.clone());
            continue;
        };
        let (telegram, remainder): (Vec<_>, Vec<_>) = rule[field]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .partition(|value| {
                value.as_str().is_some_and(|value| {
                    if field == "domain" {
                        telegram_selector(value)
                    } else {
                        telegram_ip(value)
                    }
                })
            });
        if !telegram.is_empty() {
            let mut split = rule.clone();
            split[field] = json!(telegram);
            split["balancerTag"] = json!("bez-user-telegram");
            rules.push(split);
        }
        if !remainder.is_empty() {
            let mut split = rule.clone();
            split[field] = json!(remainder);
            rules.push(split);
        }
    }
    if next["routing"].is_object() {
        next["routing"]["rules"] = json!(rules);
    }
    next
}

fn legacy_defaults(recommended: &Value, base: &Value) -> Result<Vec<Value>> {
    if base["bezPolicy"]["groups"].is_array() {
        return Ok(Vec::new());
    }
    let prefs: country::AiCountryPreferences = if recommended["ai"].is_object() {
        serde_json::from_value(recommended["ai"].clone())?
    } else {
        country::recommended_ai_defaults()
    };
    country::validate_ai_country(prefs)?;
    let legacy = migrate_source(base);
    let mut groups = Vec::new();
    for (id, tag, name, check) in [
        (LEGACY_AI_ID, LEGACY_AI_ID, "AI", "chatgpt"),
        (TELEGRAM_ID, "bez-user-telegram", "Telegram", "telegram"),
    ] {
        let mut domains = BTreeSet::new();
        let mut used = false;
        for rule in legacy["routing"]["rules"].as_array().into_iter().flatten() {
            if rule["balancerTag"] != tag || rule.get("inboundTag").is_some() {
                continue;
            }
            used = true;
            for host in rule["domain"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter_map(selector_host)
            {
                domains.insert(host.as_str().to_owned());
            }
        }
        if !used {
            continue;
        }
        // A legacy IP-only Telegram rule still needs a visible editable scope.
        // This is preset migration data; normal runtime logic is identity-free.
        if domains.is_empty() && id == TELEGRAM_ID {
            domains.insert("telegram.org".into());
        }
        if domains.is_empty() {
            continue;
        }
        // An absent legacy preference must not pin a new AI group to the US.
        // Explicit old preferences and Telegram's historical migration stay intact.
        let country = if id == LEGACY_AI_ID && !recommended["ai"].is_object() {
            country::AiCountry::Auto
        } else {
            prefs.country
        };
        groups.push(json!({"id":id,"routingTag":tag,"name":name,"enabled":true,
            "domains":domains,"country":country,"strategy":"maxspeed","check":check,
            "maxLatencyMs":prefs.max_latency_ms,"minSpeedMbps":(prefs.min_speed_mbps > 0.0).then_some(prefs.min_speed_mbps)}));
    }
    Ok(groups)
}

fn merge_defaults(recommended: &Value, base: &Value) -> Result<sites::SitePolicy> {
    let publication: sites::SitePolicy = serde_json::from_value(json!({
        "sites":recommended.get("sites").cloned().unwrap_or_else(||json!({})),
        "groups":recommended.get("groups").cloned().unwrap_or_else(||json!([]))
    }))?;
    sites::validate_site_policy(&publication)?;
    let mut recommended_owners = BTreeMap::new();
    for group in recommended["groups"].as_array().into_iter().flatten() {
        let id = group["id"]
            .as_str()
            .ok_or("missing recommendation group id")?;
        for host in group["domains"].as_array().into_iter().flatten() {
            let host = sites::site_host(host.as_str().ok_or("invalid group domain")?)?;
            if recommended_owners.insert(host, id.to_owned()).is_some() {
                return Err(sites::SitePolicyError::DuplicateGroupDomain.into());
            }
        }
    }
    let mut groups: BTreeMap<String, Value> = BTreeMap::new();
    for group in base["bezPolicy"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .chain(legacy_defaults(recommended, base)?)
    {
        let id = group["id"]
            .as_str()
            .ok_or("missing subscription group id")?
            .to_owned();
        let source_group: sites::SiteGroup = serde_json::from_value(group.clone())?;
        sites::validate_site_policy(&sites::SitePolicy {
            sites: BTreeMap::new(),
            groups: vec![source_group],
        })?;
        let mut group = group;
        if let Some(domains) = group["domains"].as_array_mut() {
            domains.retain(|host| {
                host.as_str()
                    .and_then(|host| sites::site_host(host).ok())
                    .and_then(|host| recommended_owners.get(&host))
                    .is_none_or(|owner| owner == &id)
            });
        }
        groups.insert(id, group);
    }
    for group in recommended["groups"].as_array().into_iter().flatten() {
        let id = group["id"]
            .as_str()
            .ok_or("missing recommendation group id")?
            .to_owned();
        let mut value = group.clone();
        if let Some(inherited) = groups.get(&id) {
            let mut domains = group["domains"]
                .as_array()
                .cloned()
                .ok_or("invalid group domains")?;
            for host in inherited["domains"].as_array().into_iter().flatten() {
                if !domains.contains(host) {
                    domains.push(host.clone());
                }
            }
            value["domains"] = json!(domains);
            if value.get("routingTag").is_none() {
                if let Some(tag) = inherited.get("routingTag") {
                    value["routingTag"] = tag.clone();
                }
            }
        }
        groups.insert(id, value);
    }
    let sites = recommended
        .get("sites")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let policy: sites::SitePolicy = serde_json::from_value(
        json!({"sites":sites,"groups":groups.into_values().filter(|group| group["domains"].as_array().is_some_and(|domains| !domains.is_empty())).collect::<Vec<_>>()}),
    )?;
    sites::validate_site_policy(&policy)?;
    Ok(policy)
}

pub(super) fn recommended(root: &Path, base: Option<&Value>) -> Result<sites::SitePolicy> {
    let stored = optional_json(
        &root.join("recommended-policy.json"),
        json!({"sites":{},"groups":[]}),
    )?;
    let source = if let Some(base) = base {
        base.clone()
    } else {
        source_config(root)?
    };
    merge_defaults(&stored, &source)
}

pub(super) fn effective(root: &Path, base: Option<&Value>) -> Result<sites::SitePolicy> {
    let mut desired = serde_json::to_value(recommended(root, base)?)?;
    let local = optional_json(
        &root.join("site-routing.json"),
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{}}),
    )?;
    let local = if local["schema"] == 2 {
        local
    } else {
        // Old full snapshots could not delete or disable the built-in routes.
        // Retain their owned groups and full site map during import.
        let old: sites::SitePolicy = serde_json::from_value(local)?;
        sites::validate_site_policy(&old)?;
        desired["sites"] = serde_json::to_value(&old.sites)?;
        let overrides = old
            .groups
            .iter()
            .map(|group| (group.id.clone(), json!({"owned":true,"values":group})))
            .collect::<serde_json::Map<_, _>>();
        json!({"schema":2,"siteOverrides":{},"groupOverrides":overrides})
    };
    for (host, value) in local["siteOverrides"]
        .as_object()
        .ok_or("invalid site overrides")?
    {
        if value.is_null() {
            desired["sites"]
                .as_object_mut()
                .ok_or("invalid sites")?
                .remove(host);
        } else {
            desired["sites"][host] = value.clone();
        }
    }
    let mut groups = desired["groups"]
        .as_array()
        .ok_or("invalid groups")?
        .iter()
        .map(|group| {
            Ok((
                group["id"].as_str().ok_or("missing group id")?.to_owned(),
                group.clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    // Legacy preferences are input compatibility only. Explicit group patches
    // always win; the first generic write migrates these fields durably.
    let legacy = optional_json(&root.join("exit-country.json"), json!({}))?;
    if let Some(prefs) = legacy["ai"]
        .as_object()
        .filter(|prefs| prefs.values().any(|value| !value.is_null()))
    {
        let endpoint = if root.join("endpoint").exists() {
            String::from_utf8(read_file(&root.join("endpoint"), 1024, false)?)?
        } else {
            String::new()
        };
        let strategy = if endpoint.trim() == "auto-maxspeed" {
            "maxspeed"
        } else {
            "leastping"
        };
        for id in [LEGACY_AI_ID, TELEGRAM_ID] {
            if let Some(group) = groups.get_mut(id) {
                group["strategy"] = json!(strategy);
                for key in ["country", "maxLatencyMs", "minSpeedMbps"] {
                    if let Some(value) = prefs.get(key).filter(|v| !v.is_null()) {
                        group[key] = if key == "minSpeedMbps" && value.as_f64() == Some(0.0) {
                            Value::Null
                        } else {
                            value.clone()
                        };
                    }
                }
            }
        }
    }
    let mut local_ids = Vec::new();
    let mut claimed = Vec::new();
    for (id, entry) in local["groupOverrides"]
        .as_object()
        .ok_or("invalid group overrides")?
    {
        if entry.is_null() || entry["deleted"] == true {
            groups.remove(id);
            continue;
        }
        let values = entry["values"].as_object().ok_or("invalid group patch")?;
        if entry["owned"] == true {
            let mut value = Value::Object(values.clone());
            value["id"] = json!(id);
            groups.insert(id.clone(), value);
        } else if let Some(group) = groups.get_mut(id) {
            for (key, value) in values {
                if key != "id" {
                    group[key] = value.clone();
                }
            }
        }
        if entry["owned"] == true || values.contains_key("domains") {
            local_ids.push(id.clone());
            if let Some(group) = groups.get(id) {
                claimed.extend(group["domains"].as_array().into_iter().flatten().cloned());
            }
        }
    }
    for (id, group) in &mut groups {
        if !local_ids.contains(id) {
            if let Some(domains) = group["domains"].as_array_mut() {
                domains.retain(|d| !claimed.contains(d));
            }
        }
    }
    desired["groups"] = json!(groups
        .into_values()
        .filter(|g| g["domains"].as_array().is_some_and(|d| !d.is_empty()))
        .collect::<Vec<_>>());
    let policy: sites::SitePolicy = serde_json::from_value(desired)?;
    sites::validate_site_policy(&policy)?;
    Ok(policy)
}

/// Old country callers are translated into ordinary group field overrides.
/// This adapter never recreates a deleted group or changes its enabled flag.
pub(super) fn legacy_country_patch(
    root: &Path,
    prefs: country::AiCountryPreferences,
) -> Result<Value> {
    let old = optional_json(
        &root.join("site-routing.json"),
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{}}),
    )?;
    let mut local = if old["schema"] == 2 {
        old
    } else {
        let old: sites::SitePolicy = serde_json::from_value(old)?;
        sites::validate_site_policy(&old)?;
        let overrides = old
            .groups
            .iter()
            .map(|group| (group.id.clone(), json!({"owned":true,"values":group})))
            .collect::<serde_json::Map<_, _>>();
        json!({"schema":2,"siteOverrides":old.sites,"groupOverrides":overrides})
    };
    for group in effective(root, None)?
        .groups
        .into_iter()
        .filter(|group| [LEGACY_AI_ID, TELEGRAM_ID].contains(&group.id.as_str()))
    {
        let entry = local["groupOverrides"]
            .as_object_mut()
            .ok_or("invalid group overrides")?
            .entry(group.id)
            .or_insert_with(|| json!({"owned":false,"values":{}}));
        if entry.is_null() || entry["deleted"] == true {
            continue;
        }
        entry["values"]["country"] = serde_json::to_value(prefs.country)?;
        entry["values"]["maxLatencyMs"] = json!(prefs.max_latency_ms);
        entry["values"]["minSpeedMbps"] =
            json!((prefs.min_speed_mbps > 0.0).then_some(prefs.min_speed_mbps));
        entry["values"]["strategy"] = serde_json::to_value(group.strategy)?;
    }
    Ok(local)
}

/// Source identities are retained for routing cleanup even if a publication
/// moves every visible domain to a different group.
pub(super) fn routing_defaults(
    root: &Path,
    base: &Value,
    defaults: &sites::SitePolicy,
) -> Result<sites::SitePolicy> {
    let recommended = optional_json(&root.join("recommended-policy.json"), json!({}))?;
    let mut groups = base["bezPolicy"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .chain(legacy_defaults(&recommended, base)?)
        .map(|value| {
            let group: sites::SiteGroup = serde_json::from_value(value)?;
            Ok((group.id.clone(), group))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    for group in &defaults.groups {
        let mut retained = group.clone();
        if let Some(source) = groups.get(&group.id) {
            for host in &source.domains {
                if !retained.domains.contains(host) {
                    retained.domains.push(host.clone());
                }
            }
        }
        groups.insert(group.id.clone(), retained);
    }
    Ok(sites::SitePolicy {
        sites: defaults.sites.clone(),
        groups: groups.into_values().collect(),
    })
}

pub(super) fn historical(root: &Path) -> Result<Value> {
    let mut groups = recommended(root, None)?
        .groups
        .into_iter()
        .map(|group| (group.id.clone(), group))
        .collect::<BTreeMap<_, _>>();
    let local = optional_json(&root.join("site-routing.json"), json!({}))?;
    for entry in local["groupOverrides"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
        .filter(|entry| entry["deleted"] == true)
    {
        let group: sites::SiteGroup = serde_json::from_value(entry["values"].clone())?;
        groups.insert(group.id.clone(), group);
    }
    for group in effective(root, None)?.groups {
        groups.insert(group.id.clone(), group);
    }
    Ok(serde_json::to_value(
        groups.into_values().collect::<Vec<_>>(),
    )?)
}

/// Deleted recommended groups are materialized only as main-route fallbacks;
/// they never reappear in the editable policy or the probe plan.
pub(super) fn materialized_policy(
    root: &Path,
    defaults: &sites::SitePolicy,
    effective: &sites::SitePolicy,
) -> Result<sites::SitePolicy> {
    let mut policy = effective.clone();
    let mut retired = defaults.groups.clone();
    let local = optional_json(&root.join("site-routing.json"), json!({}))?;
    for entry in local["groupOverrides"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
        .filter(|entry| entry["deleted"] == true)
    {
        let group: sites::SiteGroup = serde_json::from_value(entry["values"].clone())?;
        if !retired.iter().any(|value| value.id == group.id) {
            retired.push(group);
        }
    }
    for group in &retired {
        if policy.groups.iter().any(|value| value.id == group.id) {
            continue;
        }
        let mut removed = group.clone();
        removed.enabled = false;
        removed.domains.retain(|host| {
            !effective
                .groups
                .iter()
                .any(|group| group.domains.contains(host))
        });
        // An empty retired scope still removes its previous balancer.
        policy.groups.push(removed);
    }
    Ok(policy)
}

pub(super) fn retarget_source(
    base: &Value,
    defaults: &sites::SitePolicy,
    effective: &sites::SitePolicy,
    main: &str,
) -> Value {
    let mut next = migrate_source(base);
    let mut rules = Vec::new();
    for rule in next["routing"]["rules"].as_array().into_iter().flatten() {
        let Some(tag) = rule["balancerTag"].as_str() else {
            rules.push(rule.clone());
            continue;
        };
        let Some(original) = defaults
            .groups
            .iter()
            .find(|group| sites::site_group_tag(group) == tag)
        else {
            rules.push(rule.clone());
            continue;
        };
        let selected = effective
            .groups
            .iter()
            .find(|group| group.id == original.id && group.enabled);
        let selected_tag = selected
            .map(sites::site_group_tag)
            .unwrap_or_else(|| main.into());
        if let Some(domains) = rule["domain"].as_array() {
            let (literal, other): (Vec<_>, Vec<_>) = domains
                .iter()
                .cloned()
                .partition(|value| value.as_str().and_then(selector_host).is_some());
            // Literal members are re-created by the overlay; unchanged nonliteral
            // selectors keep their original group association and predicates.
            for (values, target) in [(literal, main.to_owned()), (other, selected_tag)] {
                if values.is_empty() {
                    continue;
                }
                let mut split = rule.clone();
                split["domain"] = json!(values);
                split["balancerTag"] = json!(target);
                rules.push(split);
            }
        } else {
            let mut retained = rule.clone();
            retained["balancerTag"] = json!(selected_tag);
            rules.push(retained);
        }
    }
    if next["routing"].is_object() {
        next["routing"]["rules"] = json!(rules);
    }
    next
}
/// Existing full selectors must not become suffix matches just because their
/// membership is now represented by an ordinary editable group.
pub(super) fn preserve_exact_selectors(
    overlay: &mut [Value],
    base: &Value,
    defaults: &sites::SitePolicy,
    effective: &sites::SitePolicy,
) {
    let source = migrate_source(base);
    for rule in overlay {
        if !rule["ruleTag"]
            .as_str()
            .is_some_and(|tag| tag.starts_with("bez-group-"))
        {
            continue;
        }
        let Some(selector) = rule["domain"][0].as_str() else {
            continue;
        };
        let Some(host) = selector_host(selector) else {
            continue;
        };
        let Some(owner) = effective
            .groups
            .iter()
            .find(|group| group.domains.contains(&host))
            .or_else(|| {
                defaults
                    .groups
                    .iter()
                    .find(|group| group.domains.contains(&host))
            })
        else {
            continue;
        };
        let Some(original) = defaults
            .groups
            .iter()
            .find(|group| group.id == owner.id && group.domains.contains(&host))
        else {
            continue;
        };
        let _ = original;
        let source_tags = defaults
            .groups
            .iter()
            .filter(|group| group.domains.contains(&host))
            .map(sites::site_group_tag)
            .collect::<Vec<_>>();
        let mut full = false;
        let mut suffix = false;
        for source_rule in source["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|rule| {
                rule["balancerTag"]
                    .as_str()
                    .is_some_and(|tag| source_tags.iter().any(|source| source == tag))
            })
        {
            for value in source_rule["domain"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                full |= value == format!("full:{}", host.as_str());
                suffix |= value == format!("domain:{}", host.as_str());
            }
        }
        if full && !suffix {
            rule["domain"] = json!([format!("full:{}", host.as_str())]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bez-group-policy-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        for (name, value) in [
            ("state", "mode=smart\n"),
            ("endpoint", "auto-maxspeed\n"),
            ("proxy-mode", "mode=http\n"),
            ("ports", "socks=28108\nhttp=28109\n"),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        root
    }
    fn base() -> Value {
        json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":28108,"protocol":"socks"},{"tag":"http","listen":"127.0.0.1","port":28109,"protocol":"http"}],
            "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"us-route","protocol":"vless"},{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
            "routing":{"domainStrategy":"AsIs","balancers":[
                {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route","strategy":{"type":"leastPing"}},
                {"tag":"bez-ai-us","selector":["us-route"],"fallbackTag":"us-route","strategy":{"type":"leastPing"}}
            ],"rules":[
                {"type":"field","domain":["full:blocked.openai.com"],"outboundTag":"block"},
                {"type":"field","domain":["full:direct.openai.com"],"outboundTag":"direct"},
                {"type":"field","domain":["domain:openai.com","full:cdn.workos.com","domain:antigravity.google","domain:t.me","domain:telegram.org"],"balancerTag":"bez-ai-us"},
                {"type":"field","ip":["149.154.160.0/20","203.0.113.0/24"],"balancerTag":"bez-ai-us"},
                {"type":"field","domain":["geosite:unknown-service"],"balancerTag":"bez-ai-us"},
                {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
            ]}
        })
    }
    fn write(root: &Path, name: &str, value: &Value) {
        fs::write(root.join(name), serde_json::to_vec(value).unwrap()).unwrap();
    }
    fn enabled_patch(enabled: bool) -> Value {
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{"bez-ai-us":{"owned":false,"values":{"enabled":enabled}}}})
    }
    fn first_target(config: &Value, host: &str) -> Option<String> {
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule.get("inboundTag").is_none())
            .find(|rule| {
                rule["domain"].as_array().is_some_and(|selectors| {
                    selectors.iter().filter_map(Value::as_str).any(|selector| {
                        selector.strip_prefix("full:") == Some(host)
                            || selector.strip_prefix("domain:").is_some_and(|suffix| {
                                host == suffix || host.ends_with(&format!(".{suffix}"))
                            })
                    })
                })
            })
            .and_then(|rule| {
                rule["outboundTag"]
                    .as_str()
                    .or_else(|| rule["balancerTag"].as_str())
            })
            .map(str::to_owned)
    }
    #[test]
    fn legacy_defaults_preserve_preferences_and_split_telegram_membership() {
        let root = fixture();
        write(&root, "config-base.json", &base());
        write(
            &root,
            "exit-country.json",
            &json!({"profiles":{},"ai":{"country":"auto","maxLatencyMs":850,"minSpeedMbps":5}}),
        );
        let policy = effective(&root, None).unwrap();
        let ai = policy
            .groups
            .iter()
            .find(|group| group.id == LEGACY_AI_ID)
            .unwrap();
        let telegram = policy
            .groups
            .iter()
            .find(|group| group.id == TELEGRAM_ID)
            .unwrap();
        assert_eq!(sites::site_group_tag(ai), LEGACY_AI_ID);
        assert!(ai.enabled && telegram.enabled);
        assert_eq!(ai.country.as_str(), "auto");
        assert_eq!(ai.strategy, sites::SiteGroupStrategy::MaxSpeed);
        assert_eq!(ai.max_latency_ms, Some(850.0));
        assert_eq!(ai.min_speed_mbps, Some(5.0));
        assert!(ai
            .domains
            .iter()
            .any(|host| host.as_str() == "antigravity.google"));
        assert!(!ai.domains.iter().any(|host| host.as_str() == "t.me"));
        assert!(telegram.domains.iter().any(|host| host.as_str() == "t.me"));
        assert_eq!(telegram.country.as_str(), "auto");
        let migrated = migrate_source(&base());
        assert!(migrated["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["ip"] == json!(["149.154.160.0/20"])
                && rule["balancerTag"] == "bez-user-telegram"));
        assert!(migrated["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["ip"] == json!(["203.0.113.0/24"])
                && rule["balancerTag"] == "bez-ai-us"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn group_off_on_survives_refresh_and_preserves_exact_and_protected_rules() {
        let root = fixture();
        let source = base();
        write(&root, "config-base.json", &source);
        let before = effective(&root, None).unwrap();
        write(&root, "site-routing.json", &enabled_patch(false));
        let disabled = super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
        let dns = super::super::dns_rules(&source, &disabled);
        assert_eq!(dns[0], json!(["block", [], ["blocked.openai.com"]]));
        assert_eq!(dns[1], json!(["direct", [], ["direct.openai.com"]]));
        assert_eq!(
            first_target(&disabled, "api.openai.com").as_deref(),
            Some("bez-de")
        );
        assert_eq!(
            first_target(&disabled, "blocked.openai.com").as_deref(),
            Some("block")
        );
        assert_eq!(
            first_target(&disabled, "direct.openai.com").as_deref(),
            Some("direct")
        );
        assert_eq!(
            first_target(&disabled, "t.me").as_deref(),
            Some("bez-user-telegram")
        );
        assert!(!disabled["routing"]["balancers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["tag"] == "bez-ai-us"));
        assert!(!disabled["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["tag"] == "bez-canary-bez-ai-us"));
        assert!(
            !crate::native_cli::autoheal::configured_groups(&disabled).contains_key("bez-ai-us")
        );
        // Recommendation refresh retains subscription additions and local off.
        let mut published = serde_json::to_value(recommended(&root, None).unwrap()).unwrap();
        published["schema"] = json!(2);
        published["revision"] = json!("2026-12-09.1");
        published["groups"][0]["enabled"] = json!(true);
        write(&root, "recommended-policy.json", &published);
        let refreshed =
            super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
        assert_eq!(
            first_target(&refreshed, "api.openai.com").as_deref(),
            Some("bez-de")
        );
        write(&root, "site-routing.json", &enabled_patch(true));
        let enabled = super::super::materialize(&root, &source, "smart", "auto-maxspeed").unwrap();
        let after = effective(&root, None).unwrap();
        assert_eq!(before, after);
        assert_eq!(
            first_target(&enabled, "api.openai.com").as_deref(),
            Some("bez-ai-us")
        );
        assert_eq!(
            first_target(&enabled, "cdn.workos.com").as_deref(),
            Some("bez-ai-us")
        );
        assert_eq!(first_target(&enabled, "child.cdn.workos.com"), None);
        write(&root, "config.json", &enabled);
        assert_eq!(
            super::super::route_check(&root, "child.cdn.workos.com").unwrap()["target"],
            "bez-de"
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn deleted_presets_and_user_groups_remain_main_fallbacks() {
        let root = fixture();
        write(&root, "config-base.json", &base());
        let custom = json!({"id":"work-docs","name":"Documents","enabled":false,"domains":["docs.example.org"],"country":"auto","strategy":"leastping","check":"neutral"});
        write(
            &root,
            "site-routing.json",
            &json!({"schema":2,"siteOverrides":{},"groupOverrides":{
                "bez-ai-us":null,
                "work-docs":{"owned":true,"deleted":true,"values":custom}
            }}),
        );
        let actual = effective(&root, None).unwrap();
        assert!(!actual
            .groups
            .iter()
            .any(|g| g.id == "bez-ai-us" || g.id == "work-docs"));
        let runtime = super::super::materialize(&root, &base(), "smart", "auto").unwrap();
        assert_eq!(
            first_target(&runtime, "api.openai.com").as_deref(),
            Some("bez-de")
        );
        assert_eq!(
            first_target(&runtime, "docs.example.org").as_deref(),
            Some("bez-de")
        );
        assert!(!crate::native_cli::autoheal::configured_groups(&runtime)
            .contains_key("bez-user-work-docs"));
        let refreshed = effective(&root, None).unwrap();
        assert_eq!(actual, refreshed);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn legacy_maximum_user_groups_fit_alongside_migrated_presets() {
        let root = fixture();
        write(&root, "config-base.json", &base());
        let groups=(0..24).map(|index| json!({"id":format!("{index:012x}"),"name":format!("Group {index}"),
            "domains":[format!("g{index}.example.org")],"country":"auto","strategy":"leastping","check":"neutral"})).collect::<Vec<_>>();
        write(
            &root,
            "site-routing.json",
            &json!({"sites":{},"groups":groups}),
        );
        let effective = effective(&root, None).unwrap();
        assert_eq!(effective.groups.len(), 26);
        let runtime = super::super::materialize(&root, &base(), "smart", "auto").unwrap();
        assert_eq!(
            crate::native_cli::autoheal::configured_groups(&runtime).len(),
            27
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn zero_legacy_speed_is_imported_as_no_threshold() {
        let root = fixture();
        write(&root, "config-base.json", &base());
        write(
            &root,
            "recommended-policy.json",
            &json!({"schema":1,"sites":{},"groups":[],"ai":{"country":"us","maxLatencyMs":850,"minSpeedMbps":0}}),
        );
        assert!(recommended(&root, None)
            .unwrap()
            .groups
            .iter()
            .all(|group| group.min_speed_mbps.is_none()));
        write(
            &root,
            "exit-country.json",
            &json!({"ai":{"minSpeedMbps":0}}),
        );
        assert!(effective(&root, None)
            .unwrap()
            .groups
            .iter()
            .all(|group| group.min_speed_mbps.is_none()));
        let mut legacy = country::recommended_ai_defaults();
        legacy.min_speed_mbps = 0.0;
        let patch = legacy_country_patch(&root, legacy).unwrap();
        assert!(patch["groupOverrides"]["bez-ai-us"]["values"]["minSpeedMbps"].is_null());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn recommended_domain_move_wins_over_inherited_membership_without_losing_other_extras() {
        let root = fixture();
        let mut source = base();
        source["bezPolicy"] = json!({"schema":1,"groups":[
            {"id":"old","routingTag":"bez-old","name":"Old","domains":["moved.example.org","extra.example.org"],"country":"auto","strategy":"leastping","check":"neutral"},
            {"id":"retired","routingTag":"bez-retired","name":"Retired","domains":["single.example.org"],"country":"auto","strategy":"leastping","check":"neutral"}
        ]});
        source["routing"]["balancers"] = json!([
            {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route"},
            {"tag":"bez-old","selector":["us-route"],"fallbackTag":"us-route"},
            {"tag":"bez-retired","selector":["us-route"],"fallbackTag":"us-route"}
        ]);
        source["routing"]["rules"] = json!([
            {"type":"field","domain":["full:moved.example.org","domain:extra.example.org"],"balancerTag":"bez-old"},
            {"type":"field","domain":["full:single.example.org"],"balancerTag":"bez-retired"},
            {"type":"field","ip":["203.0.113.0/24"],"balancerTag":"bez-retired"},
            {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
        ]);
        write(&root, "config-base.json", &source);
        write(
            &root,
            "recommended-policy.json",
            &json!({"schema":2,"sites":{},"groups":[{
                "id":"new","name":"New owner","domains":["moved.example.org","single.example.org"],"country":"auto","strategy":"leastping","check":"neutral"
            }]}),
        );
        let policy = effective(&root, None).unwrap();
        assert!(policy
            .groups
            .iter()
            .find(|group| group.id == "old")
            .unwrap()
            .domains
            .iter()
            .all(|host| host.as_str() == "extra.example.org"));
        assert!(!policy.groups.iter().any(|group| group.id == "retired"));
        let runtime = super::super::materialize(&root, &source, "smart", "auto").unwrap();
        assert_eq!(
            first_target(&runtime, "moved.example.org").as_deref(),
            Some("bez-user-new")
        );
        assert_eq!(first_target(&runtime, "child.moved.example.org"), None);
        assert_eq!(
            first_target(&runtime, "single.example.org").as_deref(),
            Some("bez-user-new")
        );
        assert_eq!(
            first_target(&runtime, "extra.example.org").as_deref(),
            Some("bez-old")
        );
        assert!(
            !crate::native_cli::autoheal::configured_groups(&runtime).contains_key("bez-retired")
        );
        assert!(
            runtime["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["ip"] == json!(["203.0.113.0/24"])
                    && rule["balancerTag"] == "bez-de")
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn legacy_country_updates_are_translated_without_reenabling_deleted_or_disabled_groups() {
        let root = fixture();
        write(&root, "config-base.json", &base());
        write(
            &root,
            "exit-country.json",
            &json!({"profiles":{},"ai":{"country":"auto"}}),
        );
        write(&root, "site-routing.json", &enabled_patch(false));
        let patch = legacy_country_patch(&root, country::recommended_ai_defaults()).unwrap();
        assert_eq!(
            patch["groupOverrides"]["bez-ai-us"]["values"]["enabled"],
            false
        );
        write(&root, "site-routing.json", &patch);
        write(&root, "exit-country.json", &json!({"profiles":{}}));
        let policy = effective(&root, None).unwrap();
        let group = policy
            .groups
            .iter()
            .find(|group| group.id == LEGACY_AI_ID)
            .unwrap();
        assert!(!group.enabled);
        assert_eq!(group.country.as_str(), "us");
        assert_eq!(group.strategy, sites::SiteGroupStrategy::MaxSpeed);
        write(
            &root,
            "site-routing.json",
            &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"bez-ai-us":null}}),
        );
        let patch = legacy_country_patch(&root, country::recommended_ai_defaults()).unwrap();
        assert!(patch["groupOverrides"]["bez-ai-us"].is_null());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn metadata_defaults_keep_subscription_domains_and_explicit_local_claims() {
        let root = fixture();
        let mut source = base();
        let group = json!({"id":"research","name":"Research","routingTag":"bez-research","enabled":true,"domains":["owned.example.org"],"country":"auto","strategy":"leastping","check":"neutral"});
        source["bezPolicy"] = json!({"schema":1,"groups":[group]});
        write(&root, "config-base.json", &source);
        write(
            &root,
            "recommended-policy.json",
            &json!({"schema":2,"revision":"2026-12-09.1","sites":{},"groups":[{
                "id":"research","name":"Research","domains":["default.example.org"],"country":"us","strategy":"maxspeed","check":"chatgpt","maxLatencyMs":850,"minSpeedMbps":5
            }]}),
        );
        let merged = effective(&root, None).unwrap();
        assert_eq!(merged.groups.len(), 1);
        assert_eq!(sites::site_group_tag(&merged.groups[0]), "bez-research");
        assert_eq!(merged.groups[0].domains.len(), 2);
        write(
            &root,
            "site-routing.json",
            &json!({"schema":2,"siteOverrides":{},"groupOverrides":{"research":{"owned":false,"values":{"enabled":false,"domains":["local.example.org"]}}}}),
        );
        let local = effective(&root, None).unwrap();
        assert!(!local.groups[0].enabled);
        assert_eq!(
            local.groups[0]
                .domains
                .iter()
                .map(|h| h.as_str())
                .collect::<Vec<_>>(),
            vec!["local.example.org"]
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn fallback_without_explicit_ai_preference_has_no_preferred_country() {
        let defaults = merge_defaults(&json!({}), &base()).unwrap();
        let ai = defaults
            .groups
            .iter()
            .find(|group| group.id == LEGACY_AI_ID)
            .unwrap();
        assert_eq!(ai.country.as_str(), "auto");
        assert_eq!(ai.strategy, sites::SiteGroupStrategy::MaxSpeed);
        let telegram = defaults
            .groups
            .iter()
            .find(|group| group.id == TELEGRAM_ID)
            .unwrap();
        assert_eq!(telegram.country.as_str(), "us");
        let explicit = merge_defaults(
            &json!({
                "ai":{"country":"us", "maxLatencyMs":850, "minSpeedMbps":5}
            }),
            &base(),
        )
        .unwrap();
        assert_eq!(
            explicit
                .groups
                .iter()
                .find(|group| group.id == LEGACY_AI_ID)
                .unwrap()
                .country
                .as_str(),
            "us"
        );

        let root = fixture();
        write(&root, "config-base.json", &base());
        write(
            &root,
            "site-routing.json",
            &json!({
                "schema":2, "siteOverrides":{}, "groupOverrides":{
                    "bez-ai-us":{"owned":false, "values":{"country":"fi", "strategy":"leastping"}}
                }
            }),
        );
        let preserved = effective(&root, None).unwrap();
        let ai = preserved
            .groups
            .iter()
            .find(|group| group.id == LEGACY_AI_ID)
            .unwrap();
        assert_eq!(ai.country.as_str(), "fi");
        assert_eq!(ai.strategy, sites::SiteGroupStrategy::LeastPing);
        fs::remove_dir_all(root).unwrap();
    }
}

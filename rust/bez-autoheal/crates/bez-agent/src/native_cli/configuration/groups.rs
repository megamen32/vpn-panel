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
    super::super::sources::mixed(root, &optional_json(&path, json!({}))?)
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

/// What the panel recommends to everybody.
fn from_panel(root: &Path) -> Result<Value> {
    optional_json(
        &root.join("recommended-policy.json"),
        json!({"sites":{},"groups":[]}),
    )
}
/// What stands under the person's own rules: those of the author they follow,
/// and under them the recommendations of the panel.
fn published(root: &Path) -> Result<Value> {
    let mut panel = from_panel(root)?;
    if let Some(author) = super::following::received(root)? {
        let lower: sites::SitePolicy = serde_json::from_value(json!({
            "sites":panel.get("sites").cloned().unwrap_or_else(||json!({})),
            "groups":panel.get("groups").cloned().unwrap_or_else(||json!([]))
        }))?;
        let both = bez_platform::policy::follow::above(&author, &lower);
        panel["sites"] = serde_json::to_value(both.sites)?;
        panel["groups"] = serde_json::to_value(both.groups)?;
    }
    Ok(panel)
}
pub(super) fn recommended(root: &Path, base: Option<&Value>) -> Result<sites::SitePolicy> {
    under(root, base, &published(root)?)
}
fn under(root: &Path, base: Option<&Value>, stored: &Value) -> Result<sites::SitePolicy> {
    match base {
        Some(base) => merge_defaults(stored, base),
        None => merge_defaults(stored, &source_config(root)?),
    }
}

/// The rules of this person without those of the author they follow: only
/// these are shared, so nobody's rules travel further than to their followers.
pub(super) fn own(root: &Path) -> Result<sites::SitePolicy> {
    over(root, under(root, None, &from_panel(root)?)?)
}
pub(super) fn effective(root: &Path, base: Option<&Value>) -> Result<sites::SitePolicy> {
    over(root, recommended(root, base)?)
}
/// Domains that this person put into a group. Nobody else's rule for the
/// single site takes them out of it; what the group had before stays below.
pub(super) fn put_into_groups(below: &Value, local: &Value) -> BTreeSet<String> {
    let domains = |group: &Value| {
        group["domains"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };
    let inherited = |id: &str| {
        let mut groups = below.as_array().into_iter().flatten();
        groups.find(|group| group["id"] == id).map(domains)
    };
    let entries = local["groupOverrides"].as_object().into_iter().flatten();
    entries
        .filter(|(_, entry)| !entry.is_null() && entry["deleted"] != true)
        .flat_map(
            |(id, entry)| match (entry["owned"] == true, inherited(id)) {
                (true, _) => domains(&entry["values"]),
                (false, Some(before)) => &domains(&entry["values"]) - &before,
                (false, None) => BTreeSet::new(),
            },
        )
        .collect()
}
/// The person's own rules above the given ones.
fn over(root: &Path, below: sites::SitePolicy) -> Result<sites::SitePolicy> {
    let mut desired = serde_json::to_value(below)?;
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
        desired["sites"] = json!({});
        let overrides = old
            .groups
            .iter()
            .map(|group| (group.id.clone(), json!({"owned":true,"values":group})))
            .collect::<serde_json::Map<_, _>>();
        json!({"schema":2,"siteOverrides":old.sites,"groupOverrides":overrides})
    };
    let own_sites = local["siteOverrides"]
        .as_object()
        .ok_or("invalid site overrides")?;
    for (host, value) in own_sites {
        if value.is_null() {
            desired["sites"]
                .as_object_mut()
                .ok_or("invalid sites")?
                .remove(host);
        } else {
            desired["sites"][host] = value.clone();
        }
    }
    for host in put_into_groups(&desired["groups"], &local) {
        if !own_sites.contains_key(&host) {
            desired["sites"]
                .as_object_mut()
                .ok_or("invalid sites")?
                .remove(&host);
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
        let strategy = bez_domain::auto_route::endpoint_strategy_name(endpoint.trim());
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
        if group.preferred_countries.is_some() {
            entry["values"]["preferredCountries"] = Value::Null;
        }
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
    let recommended = published(root)?;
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
        // Older Smart subscriptions encoded the Sites service as an apex-only rule.
        if full && !suffix && !(owner.id == LEGACY_AI_ID && host.as_str() == "chatgpt.site") {
            rule["domain"] = json!([format!("full:{}", host.as_str())]);
        }
    }
}

#[cfg(test)]
mod tests;

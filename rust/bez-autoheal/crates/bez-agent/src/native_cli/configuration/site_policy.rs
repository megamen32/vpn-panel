//! What the person decides about sites: which go through the VPN, by which
//! country, and how a new decision gets into the running engine.
use super::*;
use bez_platform::policy::shared_policy::Step;
use std::collections::BTreeSet;

/// Which sites Smart DNS sends through the VPN. A profile that sends everything
/// there names none, so the list of the ordinary profile helps out. Without an
/// account there is no such list, only the person's own rules.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(in crate::native_cli) fn chosen_sites(root: &Path) -> Result<Vec<Value>> {
    let runtime: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    Ok(match DesktopSnapshot::read(root)?.profile.as_str() {
        "all" | "ru" if super::sources::has_account(root) => {
            dns_rules(&download_profile(root, "smart")?, &own_rules(runtime))
        }
        _ => dns_rules(&runtime, &runtime),
    })
}
/// The running configuration speaks only for the person's own rules here.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(super) fn own_rules(mut runtime: Value) -> Value {
    runtime["api"] = Value::Null;
    runtime
}
pub(super) fn dns_rules(base: &Value, runtime: &Value) -> Vec<Value> {
    let local = |v: &Value| {
        v["ruleTag"].as_str().is_some_and(|tag| {
            tag.starts_with("bez-site-")
                || tag.starts_with("bez-user-")
                || tag.starts_with("bez-group-")
        })
    };
    let all = if runtime["api"]["tag"] == "bez-api" {
        // A complete materialized runtime is authoritative, including explicit
        // block/direct precedence ahead of group fallbacks.
        runtime["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    } else {
        // Older callers supplied only local overlay rows.
        runtime["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| local(v))
            .chain(
                base["routing"]["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|v| !local(v)),
            )
            .collect::<Vec<_>>()
    };
    let mut result = Vec::new();
    for rule in all {
        if rule.get("inboundTag").is_some() || rule.get("ip").is_some() {
            continue;
        }
        let action = match rule["outboundTag"].as_str() {
            Some("direct") => "direct",
            Some("block" | "bez-block") => "block",
            _ => "proxy",
        };
        let domains = rule["domain"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        let suffix = domains
            .iter()
            .filter_map(|v| v.strip_prefix("domain:"))
            .filter_map(wire_name)
            .collect::<Vec<_>>();
        let exact = domains
            .iter()
            .filter_map(|v| v.strip_prefix("full:"))
            .filter_map(wire_name)
            .collect::<Vec<_>>();
        if !suffix.is_empty() || !exact.is_empty() {
            result.push(json!([action, suffix, exact]));
        }
    }
    result.push(json!([
        "proxy",
        [],
        bez_platform::policy::hosts::CANONICAL_HOSTS_DOMAINS
    ]));
    result
}

/// A name as DNS carries it: `рф` becomes `xn--p1ai`. Smart DNS refuses the
/// whole list over one name in other letters, so what cannot be carried is left
/// out.
fn wire_name(name: &str) -> Option<String> {
    let name = match url::Host::parse(name) {
        Ok(url::Host::Domain(ascii)) => ascii,
        _ => name.to_owned(),
    };
    let carried = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c);
    (!name.is_empty() && name.len() <= 253 && name.chars().all(carried)).then_some(name)
}

pub(super) fn preserve_selection_compat(current: &Value, desired: &Value) -> Value {
    let mut result = desired.clone();
    if let Some(groups) = result["groups"].as_array_mut() {
        for group in groups {
            let id = group["id"].as_str().map(str::to_owned);
            let previous = id.as_ref().and_then(|id| {
                current["groups"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|row| row["id"] == *id)
            });
            if let Some(selection) = group["selection"].as_object_mut() {
                if !selection.contains_key("allowSystem") {
                    if let Some(value) =
                        previous.and_then(|row| row["selection"].get("allowSystem"))
                    {
                        selection.insert("allowSystem".into(), value.clone());
                    }
                }
            }
        }
    }
    result
}
pub(super) fn changed_group_fields(
    mut fields: serde_json::Map<String, Value>,
    before: Option<&Value>,
    value: &Value,
    default: &Value,
    migrate: bool,
) -> Result<serde_json::Map<String, Value>> {
    let after = value.as_object().ok_or("invalid group")?;
    let mut keys = after
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(before) = before.and_then(Value::as_object) {
        keys.extend(before.keys().cloned());
    }
    for key in keys {
        if key == "id" {
            continue;
        }
        let next = after.get(&key).unwrap_or(&Value::Null);
        let previous = before.and_then(|g| g.get(&key)).unwrap_or(&Value::Null);
        if !migrate && next == previous {
            continue;
        }
        if default.get(&key).unwrap_or(&Value::Null) == next {
            fields.remove(&key);
        } else {
            fields.insert(key, next.clone());
        }
    }
    Ok(fields)
}
/// Sites the person sent directly after being warned that they leave the
/// country check of their group.
const UNGUARDED: &str = "unguarded-sites.json";
pub(super) fn unguarded_sites(root: &Path) -> Result<BTreeSet<sites::SiteHost>> {
    Ok(serde_json::from_value(optional_json(
        &root.join(UNGUARDED),
        json!([]),
    )?)?)
}
/// What the person said about leaving the check, for the sites of one choice.
#[derive(Clone, Copy, Default)]
pub(in crate::native_cli) struct Consent<'a> {
    pub hosts: &'a [sites::SiteHost],
    pub given: bool,
}
/// A consent lives as long as the direct route it was given for.
fn consented(
    old: &BTreeSet<sites::SiteHost>,
    previous: &Value,
    next: &sites::SitePolicy,
    consent: Consent,
) -> BTreeSet<sites::SiteHost> {
    old.iter()
        .filter(|host| {
            !consent.hosts.contains(host) && previous["sites"][host.as_str()] == "direct"
        })
        .chain(consent.hosts.iter().filter(|_| consent.given))
        .filter(|host| next.sites.get(*host) == Some(&sites::SiteRoute::Direct))
        .cloned()
        .collect()
}
pub(in crate::native_cli) fn write_site_policy(root: &Path, desired: &Value) -> Result<String> {
    write_site_choice(root, desired, Consent::default())
}
pub(in crate::native_cli) fn write_site_choice(
    root: &Path,
    desired: &Value,
    consent: Consent,
) -> Result<String> {
    write_with(root, desired, consent, loaded, refresh_routes)
}
#[cfg(test)]
pub(super) fn write_site_policy_with(
    root: &Path,
    desired: &Value,
    running: impl FnOnce(&Path) -> Result<bool>,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<String> {
    write_with(root, desired, Consent::default(), running, refresh)
}
fn write_with(
    root: &Path,
    desired: &Value,
    consent: Consent,
    running: impl FnOnce(&Path) -> Result<bool>,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<String> {
    let previous = serde_json::to_value(merged_site_policy(root)?)?;
    let desired = preserve_selection_compat(&previous, desired);
    let mut policy: sites::SitePolicy = serde_json::from_value(desired)?;
    sites::validate_site_policy(&policy)?;
    // Effective policy reads the persisted group map in ID order. Use the same
    // representation for both no-op imports and committed readback comparisons.
    policy.groups.sort_by(|left, right| left.id.cmp(&right.id));
    let mut next = serde_json::to_value(&policy)?;
    let mut legacy_country = optional_json(&root.join("exit-country.json"), json!({}))?;
    let migrate_legacy = legacy_country["ai"]
        .as_object()
        .is_some_and(|prefs| prefs.values().any(|value| !value.is_null()));
    let old_unguarded = unguarded_sites(root)?;
    let unguarded = consented(&old_unguarded, &previous, &policy, consent);
    if next == previous && !migrate_legacy && unguarded == old_unguarded {
        return Ok(format!("{next}\n"));
    }
    let base = serde_json::to_value(groups::recommended(root, None)?)?;
    let old = optional_json(
        &root.join("site-routing.json"),
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{}}),
    )?;
    let mut local = if old["schema"] == 2 {
        old
    } else {
        let groups = old["groups"]
            .as_array()
            .ok_or("invalid legacy policy")?
            .iter()
            .map(|g| {
                Ok((
                    g["id"].as_str().ok_or("group id missing")?.to_owned(),
                    json!({"owned":true,"values":g}),
                ))
            })
            .collect::<Result<serde_json::Map<_, _>>>()?;
        json!({"schema":2,"siteOverrides":old["sites"],"groupOverrides":groups})
    };
    let grouped_before = groups::put_into_groups(&base["groups"], &local);
    let map = |v: &Value| -> Result<BTreeMap<String, Value>> {
        v.as_array()
            .ok_or_else(|| "invalid group list".into())
            .and_then(|a| {
                a.iter()
                    .map(|g| {
                        Ok((
                            g["id"].as_str().ok_or("missing group id")?.into(),
                            g.clone(),
                        ))
                    })
                    .collect()
            })
    };
    let before = map(&previous["groups"])?;
    let after = map(&next["groups"])?;
    let inherited = map(&base["groups"])?;
    let mut ids = before
        .keys()
        .chain(after.keys())
        .cloned()
        .collect::<Vec<_>>();
    ids.sort();
    ids.dedup();
    for id in ids {
        if before.get(&id) == after.get(&id) && !migrate_legacy {
            continue;
        }
        let Some(value) = after.get(&id) else {
            // A country chosen for a site is taken back whole: nothing
            // recommends it, and the site returns to its former route.
            if bez_core::policy::site_choice::is_country_group(&id) {
                local["groupOverrides"]
                    .as_object_mut()
                    .ok_or("invalid group overrides")?
                    .remove(&id);
                continue;
            }
            // Keep the removed scope as a tombstone so refresh cannot revive
            // it and its former domains continue through the main proxy.
            if let Some(removed) = before.get(&id) {
                local["groupOverrides"][&id] =
                    json!({"owned":true,"deleted":true,"values":removed});
            }
            continue;
        };
        let prior = local["groupOverrides"]
            .get(&id)
            .cloned()
            .unwrap_or(Value::Null);
        let Some(default) = inherited.get(&id) else {
            local["groupOverrides"][&id] = json!({"owned":true,"values":value});
            continue;
        };
        if prior["owned"] == true {
            local["groupOverrides"][&id] = json!({"owned":true,"values":value});
            continue;
        }
        let fields = changed_group_fields(
            prior["values"].as_object().cloned().unwrap_or_default(),
            before.get(&id),
            value,
            default,
            migrate_legacy,
        )?;
        if fields.is_empty() {
            local["groupOverrides"]
                .as_object_mut()
                .ok_or("invalid group overrides")?
                .remove(&id);
        } else {
            local["groupOverrides"][&id] = json!({"owned":false,"values":fields});
        }
    }
    let grouped = groups::put_into_groups(&base["groups"], &local);
    let mut hosts = previous["sites"]
        .as_object()
        .ok_or("sites invalid")?
        .keys()
        .chain(next["sites"].as_object().ok_or("sites invalid")?.keys())
        .cloned()
        .collect::<Vec<_>>();
    hosts.sort();
    hosts.dedup();
    let overrides = local["siteOverrides"]
        .as_object_mut()
        .ok_or("invalid overrides")?;
    for host in hosts {
        let after = next["sites"].get(&host);
        if previous["sites"].get(&host) == after {
            continue;
        }
        // An own group already hides what others say about the single site.
        let below = base["sites"]
            .get(&host)
            .filter(|_| !grouped.contains(&host));
        if after == below {
            overrides.remove(&host);
        } else {
            overrides.insert(host, after.cloned().unwrap_or(Value::Null));
        }
    }
    // Somebody else's rule for a site goes out of sight when the site enters an
    // own group and comes back when it leaves. Neither is a choice to write down.
    for host in grouped_before.union(&grouped) {
        if overrides.contains_key(host) {
            continue;
        }
        let sites = next["sites"].as_object_mut().ok_or("sites invalid")?;
        match base["sites"].get(host).filter(|_| !grouped.contains(host)) {
            Some(rule) => sites.insert(host.clone(), rule.clone()),
            None => sites.remove(host),
        };
    }
    let saved = SavedFiles::capture(
        root,
        &[
            "site-routing.json",
            "exit-country.json",
            UNGUARDED,
            "config.json",
        ],
        running(root)?,
    )?;
    let action = (|| -> Result<String> {
        if migrate_legacy {
            legacy_country
                .as_object_mut()
                .ok_or("invalid country preferences")?
                .remove("ai");
            atomic_write(
                &root.join("exit-country.json"),
                &serde_json::to_vec(&legacy_country)?,
            )?;
        }
        if unguarded != old_unguarded {
            atomic_write(&root.join(UNGUARDED), &serde_json::to_vec(&unguarded)?)?;
        }
        atomic_write(
            &root.join("site-routing.json"),
            &serde_json::to_vec(&local)?,
        )?;
        refresh(root)?;
        let observed = serde_json::to_value(merged_site_policy(root)?)?;
        if observed != next {
            return Err("site policy readback mismatch".into());
        }
        Ok(format!("{observed}\n"))
    })();
    saved.finish(action)
}
pub(in crate::native_cli) fn write_custom_policy(
    root: &Path,
    desired: &Value,
    apply: bool,
) -> Result<String> {
    let object = desired
        .as_object()
        .ok_or("custom policy must be an object")?;
    if object
        .keys()
        .any(|k| !["direct", "proxy", "block"].contains(&k.as_str()))
    {
        return Err("unknown custom policy field".into());
    }
    let mut normalized = json!({});
    for key in ["direct", "proxy", "block"] {
        if !desired[key].is_array() {
            return Err("custom policy requires direct/proxy/block arrays".into());
        }
        normalized[key] = json!(custom_domains(desired, key)?
            .iter()
            .map(|d| {
                d.strip_prefix("full:")
                    .map(|v| format!("={v}"))
                    .unwrap_or_else(|| d.trim_start_matches("domain:").into())
            })
            .collect::<Vec<String>>());
    }
    if !apply {
        atomic_write(
            &root.join("custom-policy.json"),
            &serde_json::to_vec(&normalized)?,
        )?;
        if optional_json(&root.join("custom-policy.json"), Value::Null)? != normalized {
            return Err("custom policy readback mismatch".into());
        }
        return Ok(format!("{normalized}\n"));
    }
    let saved = SavedFiles::take(root, &["custom-policy.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("custom-policy.json"),
            &serde_json::to_vec(&normalized)?,
        )?;
        if DesktopSnapshot::read(root)?.profile == "custom" {
            refresh_routes(root)?;
        }
        Ok(format!("{normalized}\n"))
    })();
    saved.finish(action)
}

pub(in crate::native_cli) fn policy_sync(root: &Path) -> Result<String> {
    if root.join("bundle-offline").exists() {
        return Ok("BezVPN: offline recommendations preserved\n".into());
    }
    // The author's rules do not depend on the account of this computer.
    let panel = panel_sync(root);
    sync_following(root)?;
    panel
}
fn panel_sync(root: &Path) -> Result<String> {
    if super::sources::without_panel(root)? {
        return Ok("BezVPN: рекомендации приходят с панелью, аккаунта на ней нет\n".into());
    }
    let conf = client_configuration()?;
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let url = format!(
        "{}/api/user/client-policy?schema=2",
        conf.base_url.trim_end_matches('/')
    );
    let response = asked(
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--include",
            "--suppress-connect-headers",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            &url,
        ],
        Some(auth.as_bytes()),
        18,
    )?;
    let value = import_client_policy_response(root, &response)?;
    let message = apply_recommendations(root, &value, refresh_routes)?;
    let shared = share_after_sync(root, &value, |body| send_to_panel(&conf, body))?;
    Ok(match shared {
        Step::Nothing => message,
        Step::Send => format!("{message}BezVPN: ваши правила сайтов отправлены подписчикам\n"),
        Step::Withdraw => format!("{message}BezVPN: ваши правила сайтов больше не раздаются\n"),
    })
}

// Only call this with curl output from the credentialed HTTPS fetch above.
// A successful HTTP status is necessary but does not authenticate arbitrary input.
fn import_client_policy_response(root: &Path, response: &str) -> Result<Value> {
    let (body, revision, status) = super::route_catalog::split_response(response)?;
    if status.is_none() {
        return Err("client policy response missing HTTP status".into());
    }
    use super::tailscale::gateway_policy;
    let policy = gateway_policy::parse_client_policy(body)?;
    let value = serde_json::from_str(body)?;
    super::route_catalog::sync_from_policy(root, &value, revision.as_deref())?;
    super::route_catalog::sync_endpoint_labels(root, &value);
    gateway_policy::save(root, &policy)?;
    take_offer(root, &value)?;
    Ok(value)
}

pub(super) fn apply_recommendations(
    root: &Path,
    value: &Value,
    refresh: impl FnOnce(&Path) -> Result<String>,
) -> Result<String> {
    let Some(next) = value.get("bezRecommendations").filter(|v| !v.is_null()) else {
        return Ok("BezVPN: рекомендации актуальны\n".into());
    };
    if next["schema"] != 1 && next["schema"] != 2 {
        return Err("invalid recommended policy schema".into());
    }
    let sites: sites::SitePolicy =
        serde_json::from_value(json!({"sites":next["sites"],"groups":next["groups"]}))?;
    sites::validate_site_policy(&sites)?;
    if next["schema"] == 1 && next["ai"].is_object() {
        country::validate_ai_country(serde_json::from_value(next["ai"].clone())?)?;
    }
    let version = |v: &Value| -> Result<Vec<u64>> {
        v["revision"]
            .as_str()
            .ok_or("missing recommendation revision")?
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<u64>().map_err(Into::into))
            .collect()
    };
    let old = optional_json(
        &root.join("recommended-policy.json"),
        json!({"schema":1,"revision":"2026-11-25.2","sites":{},"groups":[],"ai":{"country":"us","maxLatencyMs":850,"minSpeedMbps":5}}),
    )?;
    let new_version = version(next)?;
    let old_version = version(&old)?;
    if new_version < old_version {
        return Ok("BezVPN: сохранены более новые рекомендации\n".into());
    }
    // Domain membership alone cannot reveal a stale exact selector.
    let runtime = optional_json(&root.join("config.json"), json!({}))?;
    let stale_sites = runtime["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|rule| {
            rule["balancerTag"] == "bez-ai-us"
                && rule.get("inboundTag").is_none()
                && rule["domain"]
                    .as_array()
                    .is_some_and(|d| d.contains(&json!("full:chatgpt.site")))
        });
    if new_version == old_version {
        if *next == old {
            if stale_sites {
                refresh(root)?;
            }
            return Ok("BezVPN: рекомендации актуальны\n".into());
        }
        if !(old["schema"] == 1 && next["schema"] == 2) {
            return Err("recommendation content changed without a revision".into());
        }
        // The legacy API projection and canonical publication intentionally
        // share a revision; upgrading that wire schema is not a content rollback.
    }
    let previous = merged_site_policy(root)?;
    let saved = SavedFiles::take(root, &["recommended-policy.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("recommended-policy.json"),
            &serde_json::to_vec(next)?,
        )?;
        let current = merged_site_policy(root)?;
        if previous != current || stale_sites {
            refresh(root)?;
        }
        Ok("BezVPN: рекомендации обновлены; личные настройки сохранены\n".into())
    })();
    saved.finish(action)
}
pub(in crate::native_cli) fn route_check(root: &Path, address: &str) -> Result<Value> {
    let host = sites::site_host(address)?;
    route_of(&running_config(root)?, &merged_site_policy(root)?, &host)
}
pub(in crate::native_cli) fn running_config(root: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?)?)
}
/// The way of one site through a compiled configuration.
pub(in crate::native_cli) fn route_of(
    config: &Value,
    policy: &sites::SitePolicy,
    host: &sites::SiteHost,
) -> Result<Value> {
    let mut rules = Vec::new();
    let mut evidence = Vec::new();
    for (index, row) in config["routing"]["rules"]
        .as_array()
        .ok_or("routing rules missing")?
        .iter()
        .enumerate()
    {
        let tag = row["ruleTag"].as_str().unwrap_or("");
        let guarded = tag.strip_prefix(egress::GUARD_PREFIX);
        // A guarded group blocks UDP and checks the exit of TCP. Pages open over
        // TCP, so the first of the two rules says nothing about the route.
        if guarded.is_some() && row["network"] == "udp" {
            continue;
        }
        let mut matched = None;
        let mut domains = Vec::new();
        let selectors = row["domain"].as_array();
        for item in selectors.into_iter().flatten() {
            let value = item.as_str().ok_or("invalid domain selector")?;
            let literal = value
                .strip_prefix("full:")
                .map(|name| (name, false))
                .or_else(|| value.strip_prefix("domain:").map(|name| (name, true)));
            if let Some((name, suffix)) = literal {
                // Compiled Xray selectors also contain LAN names and single-label
                // suffixes. They are not public user SitePolicy entries. Project
                // their literal match onto the already validated queried host.
                let normalized = sites::site_host(name)
                    .map(|name| name.as_str().to_owned())
                    .unwrap_or_else(|_| name.trim_end_matches('.').to_ascii_lowercase());
                if host.as_str() == normalized.as_str()
                    || (suffix
                        && host
                            .as_str()
                            .strip_suffix(normalized.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.')))
                {
                    matched.get_or_insert(value);
                    domains.push(sites::ProfileDomainSelector::Full(host.clone()));
                }
            } else {
                domains.push(sites::ProfileDomainSelector::Other(value.into()));
            }
        }
        // Removing nonmatching literals must never turn a domain-scoped rule
        // (including the LAN/direct bootstrap rule) into an unconditional rule.
        if selectors.is_some_and(|items| !items.is_empty()) && domains.is_empty() {
            continue;
        }
        let target = row["outboundTag"]
            .as_str()
            .or_else(|| row["balancerTag"].as_str());
        let mode = match target {
            Some("direct") => sites::SiteMode::Direct,
            Some("block" | "bez-block") => sites::SiteMode::Block,
            Some(_) => sites::SiteMode::Proxy,
            None => sites::SiteMode::Conditional,
        };
        let known = [
            "ruleTag",
            "type",
            "domain",
            "ip",
            "inboundTag",
            "outboundTag",
            "balancerTag",
            "network",
        ];
        evidence.push((index + 1, row["ruleTag"].as_str().unwrap_or(""), matched));
        rules.push(sites::ProfileRuleInput {
            // This is the already compiled configuration: keep local overrides
            // in the actual Xray order instead of re-applying suffix-only policy.
            rule_tag: String::new(),
            has_inbound_selector: row.get("inboundTag").is_some(),
            has_ip_selector: row.get("ip").is_some(),
            domains,
            target: target.map(str::to_owned),
            mode,
            group: target
                .and_then(|tag| match guarded {
                    Some(id) => policy.groups.iter().find(|group| group.id == id),
                    None => sites::site_group_preferences(policy, tag),
                })
                .map(|group| group.name.clone()),
            has_unsupported_conditions: row
                .as_object()
                .ok_or("invalid routing rule")?
                .keys()
                .any(|k| !known.contains(&k.as_str())),
            supports_tcp: row.get("network").is_none()
                || row["network"]
                    .as_str()
                    .is_some_and(|s| s.split(',').any(|v| v.trim() == "tcp")),
        });
    }
    let profile = sites::ProfileRoutingInput {
        domain_strategy: match config["routing"]["domainStrategy"].as_str() {
            Some("IPIfNonMatch") => sites::DomainStrategy::IpIfNonMatch,
            Some("IPOnDemand") => sites::DomainStrategy::IpOnDemand,
            _ => sites::DomainStrategy::AsIs,
        },
        rules,
    };
    let result = sites::site_decision(host, &sites::SitePolicy::default(), &profile);
    let mut decision = serde_json::to_value(&result)?;
    if let Some((number, tag, selector)) = result.matched_index.map(|i| evidence[i]) {
        decision["matchedRule"] =
            json!({"number":number,"selector":selector,"fallback":selector.is_none(),"tag":tag});
        if matches!(
            tag,
            "bez-site-direct" | "bez-site-proxy" | egress::GUARDED_DIRECT
        ) {
            decision["source"] = json!("site");
            decision["overrideRoute"] = decision["mode"].clone();
        }
    }
    if decision["group"].is_string() {
        decision["source"] = json!("group");
    }
    decision["route"] = decision["mode"].clone();
    decision["override"] = decision["overrideRoute"].clone();
    decision["activeRoute"] = Value::Null;
    Ok(decision)
}

#[cfg(test)]
mod consent_tests {
    use super::*;

    #[test]
    fn a_consent_ends_with_the_direct_route_it_was_given_for() {
        let host = |name: &str| sites::SiteHost::parse(name).unwrap();
        let policy = |sites: Value| -> sites::SitePolicy {
            serde_json::from_value(json!({"sites":sites,"groups":[]})).unwrap()
        };
        let direct = json!({"sites":{"a.org":"direct"}});
        let old = BTreeSet::from([host("a.org")]);
        let kept = policy(json!({"a.org":"direct","b.org":"direct"}));
        let none = Consent::default();
        // Another saved rule gets no consent by itself.
        assert_eq!(consented(&old, &direct, &kept, none), old);
        // Back through the VPN, and a later direct rule asks again.
        assert!(consented(&old, &direct, &policy(json!({})), none).is_empty());
        assert!(consented(&old, &json!({"sites":{}}), &kept, none).is_empty());
        let hosts = [host("a.org")];
        let asked = |given| Consent {
            hosts: &hosts,
            given,
        };
        assert!(consented(&old, &direct, &kept, asked(false)).is_empty());
        assert_eq!(
            consented(&BTreeSet::new(), &direct, &kept, asked(true)),
            old
        );
    }
}

#[cfg(test)]
mod client_policy_import_tests {
    use super::*;

    #[test]
    fn gateway_policy_rejects_unauthorized_and_malformed_responses_without_replacing_cache() {
        let root =
            std::env::temp_dir().join(format!("bez-client-policy-{}", secure_token().unwrap()));
        fs::create_dir(&root).unwrap();
        let body = include_str!("../tailscale/fixtures/gateway-policy.json");
        import_client_policy_response(&root, &format!("HTTP/2 200\r\n\r\n{body}")).unwrap();
        let file = root.join("smart-gateway-policy.json");
        let original = fs::read(&file).unwrap();

        // A distinct, otherwise valid snapshot would replace the existing one
        // if the status/provenance boundary were ignored.
        let mut candidate: Value = serde_json::from_str(body).unwrap();
        candidate["rules"][0]["text"] = json!("changed.test");
        let rules: Vec<bez_core::policy::smart_dns::SmartDnsRule> =
            serde_json::from_value(candidate["rules"].clone()).unwrap();
        candidate["revision"] = json!(bez_platform::runtime_update::hash_bytes(
            &serde_json::to_vec(&rules).unwrap()
        ));
        let malformed = format!(
            "HTTP/2 200\r\n\r\n{}",
            candidate.to_string().replace("internalDns", "futureScope")
        );
        for response in [
            candidate.to_string(),
            format!("HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 401\r\n\r\n{candidate}"),
            malformed,
        ] {
            assert!(import_client_policy_response(&root, &response).is_err());
            assert_eq!(fs::read(&file).unwrap(), original);
        }
        import_client_policy_response(&root, &format!("HTTP/2 200\r\n\r\n{candidate}")).unwrap();
        assert_ne!(fs::read(&file).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }
}

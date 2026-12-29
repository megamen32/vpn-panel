use super::*;
use bez_platform::{adapters::egress_guard, policy::site_rules::SiteGroup};

// Follow the installed TCP rules in order, excluding private probe inbounds.
pub(in crate::native_cli) fn tcp_guard<'a>(
    config: &'a Value,
    group: &SiteGroup,
) -> Option<&'a str> {
    let host = guard_site(group)?;
    let rule = config["routing"]["rules"].as_array()?.iter().find(|rule| {
        rule["network"] != "udp"
            && rule["inboundTag"].is_null()
            && rule["domain"].as_array().is_some_and(|domains| {
                domains.iter().filter_map(Value::as_str).any(|d| {
                    if let Some(suffix) = d.strip_prefix("domain:") {
                        host == suffix || host.ends_with(&format!(".{suffix}"))
                    } else {
                        d.strip_prefix("full:").unwrap_or(d) == host
                    }
                })
            })
    })?;
    let tag = rule["balancerTag"].as_str()?;
    (tag.starts_with(GUARD_PREFIX) && rule["ruleTag"] == tag && rule["network"] == "tcp")
        .then_some(tag)
}

pub(in crate::native_cli) fn guard_evidence(root: &Path, revision: &str) -> Result<Value> {
    let pid = owned_child_pid(root, revision)?;
    let read = |name: &str| optional_json(&root.join(name), Value::Null);
    Ok(
        json!({"pid":pid,"revision":revision,"network":crate::web::current_network_context(),
        "lease":read(egress_guard::LEASE_FILE)?,"applied":read(egress_guard::APPLIED_FILE)?,
        "state":read("egress-guard-state.json")?}),
    )
}

// The probe can corroborate a live override, never supply the route itself.
pub(in crate::native_cli) fn guard_choice(
    config: &Value,
    group: &SiteGroup,
    tag: &str,
    data: &Value,
    reply: &str,
    now: u64,
) -> Option<(String, String)> {
    let endpoint = autoheal::parse_observation(reply).ok()?.override_tag?;
    let pid = u32::try_from(data["pid"].as_u64()?).ok()?;
    let revision = data["revision"].as_str()?;
    let key = data["network"]["key"].as_str()?;
    let path = data["network"]["path"].as_str()?;
    let lease = &data["lease"];
    let grant = &lease["grants"][tag];
    let applied = &data["applied"];
    let row = data["state"]["groups"]
        .as_array()?
        .iter()
        .find(|row| row["id"] == group.id)?;
    let obs: EgressObservation = serde_json::from_value(row["observation"].clone()).ok()?;
    let site = guard_site(group)?;
    let expiry = grant["expiresAtUnixMs"].as_u64()?;
    (tag.strip_prefix(GUARD_PREFIX)? == group.id
        && endpoint != "bez-egress-block"
        && !key.is_empty()
        && key != "unknown"
        && lease["schema"] == 1
        && lease["networkKey"] == key
        && lease["networkPath"] == path
        && [lease, applied]
            .iter()
            .all(|v| v["enginePid"] == pid && v["configRevision"] == revision)
        && applied["applied"] == true
        && applied["targets"][tag] == endpoint
        && grant["outboundTag"] == endpoint
        && grant["checkedAtUnixMs"] == obs.checked_at_unix_ms
        && now < expiry
        && expiry <= obs.checked_at_unix_ms.saturating_add(MAX_AGE_MS)
        && row["state"] == "allowed"
        && row["route"] == endpoint
        && row["site"] == site
        && observation_scope_matches(
            &obs,
            revision,
            key,
            path,
            &route_revision(config, &endpoint).ok()?,
            pid,
        )
        && guard_admission(Some(&obs), group.egress_guard.as_ref()?, now)
            == egress::Admission::Allowed
        && obs.checked_at_unix_ms <= now
        && (obs.source == ROUTE_SOURCE || obs.source == format!("{SITE_SOURCE_PREFIX}{site}")))
    .then_some((endpoint, obs.country))
}

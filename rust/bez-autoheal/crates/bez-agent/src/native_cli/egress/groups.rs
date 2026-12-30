//! The country that a group of sites is seen from, and what follows from it.
use super::*;

/// At most this many new trace probes per guarded group and reconcile tick.
pub(super) const PROBES_PER_GROUP: usize = 3;
/// How long the scheduler trusts a country it has seen.
pub(super) const REUSE_MS: u64 = 60_000;
pub(super) fn needs_refresh(checked_at: u64, now: u64, reuse_ms: u64) -> bool {
    checked_at > now || now.saturating_sub(checked_at) >= reuse_ms
}
/// Routes worth checking for a guarded group, best first.
///
/// A manual choice is the only candidate. In automatic mode the group's own
/// selection comes first, then the route granted last time (so the site keeps
/// its exit IP), then the group's balancer order. This removes the deadlock in
/// which the guard waited for a selection that auto-heal never confirmed.
pub(super) fn guard_candidates(
    selected: Option<&str>,
    manual: bool,
    previous: Option<&str>,
    balancer: &[String],
    usable: impl Fn(&str) -> bool,
) -> Vec<String> {
    let rest: Vec<&str> = if manual {
        Vec::new()
    } else {
        previous
            .into_iter()
            .chain(balancer.iter().map(String::as_str))
            .collect()
    };
    selected
        .into_iter()
        .chain(rest)
        .filter(|tag| usable(tag))
        .fold(Vec::<String>::new(), |acc, tag| {
            if acc.iter().any(|seen| seen == tag) {
                acc
            } else {
                acc.into_iter()
                    .chain(std::iter::once(tag.to_owned()))
                    .collect()
            }
        })
}
/// A blocked tick spent its budget without a grant. Resume at the next
/// window of the existing order, without trusting prior admissions.
pub(super) fn retry_order(routes: Vec<String>, previous: &Value, id: &str) -> Vec<String> {
    if routes.len() <= PROBES_PER_GROUP {
        return routes;
    }
    let next = previous["groups"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["id"] == id && row["state"] == "blocked")
        })
        .and_then(|row| row["checked"][0]["route"].as_str())
        .and_then(|first| routes.iter().position(|tag| tag == first))
        .map_or(0, |start| (start + PROBES_PER_GROUP) % routes.len());
    routes[next..]
        .iter()
        .chain(&routes[..next])
        .cloned()
        .collect()
}
/// Fallback first, then the selector order of the group's balancer.
pub(super) fn balancer_routes(config: &Value, tag: &str) -> Vec<String> {
    config["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["tag"] == tag)
        .flat_map(|row| {
            row["fallbackTag"]
                .as_str()
                .into_iter()
                .chain(
                    row["selector"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str),
                )
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}
pub(super) fn previous_grant(lease: &Value, guard_tag: &str) -> Option<String> {
    lease["grants"][guard_tag]["outboundTag"]
        .as_str()
        .map(str::to_owned)
}
/// The host whose own edge reports the exit for this group.
pub(super) fn guard_site(group: &bez_platform::policy::site_rules::SiteGroup) -> Option<String> {
    let preferred = match group.check.as_deref() {
        Some("chatgpt") => Some("chatgpt.com"),
        Some("claude") => Some("claude.ai"),
        _ => None,
    };
    let domains = group
        .domains
        .iter()
        .map(|domain| domain.as_str().trim_start_matches("*.").to_owned())
        .filter(|host| site_trace_host(host))
        .collect::<Vec<_>>();
    preferred
        .filter(|host| domains.iter().any(|d| d == host))
        .map(str::to_owned)
        .or_else(|| domains.into_iter().next())
}
#[derive(Debug, PartialEq)]
pub(super) struct GuardOutcome {
    pub(super) state: &'static str,
    pub(super) reason: &'static str,
    pub(super) route: Option<String>,
}
/// Turns the checked candidates into the group's verdict.
pub(super) fn guard_outcome(
    verdicts: &[(String, egress::Admission)],
    selected: Option<&str>,
) -> GuardOutcome {
    let allowed = verdicts
        .iter()
        .find(|(_, admission)| *admission == egress::Admission::Allowed)
        .map(|(tag, _)| tag.clone());
    match allowed {
        Some(route)
            if Some(route.as_str()) == selected || selected.is_none() && verdicts.len() == 1 =>
        {
            GuardOutcome {
                state: "allowed",
                reason: "observed-egress-allowed",
                route: Some(route),
            }
        }
        Some(route) => GuardOutcome {
            state: "allowed",
            reason: "alternative-route-allowed",
            route: Some(route),
        },
        None => GuardOutcome {
            state: "blocked",
            reason: if verdicts
                .iter()
                .any(|(_, admission)| *admission == egress::Admission::Denied)
            {
                "observed-egress-denied"
            } else {
                "egress-unknown-or-stale"
            },
            route: selected.map(str::to_owned),
        },
    }
}
/// A commit that could not take the runtime lock. The tick is skipped and the
/// previous lease stays: that is what the tick did before its probes ran
/// outside the lock, when it waited for the lock before probing.
pub(super) const COMMIT_DEFERRED: &str =
    "egress commit deferred: another BezVPN operation owns the runtime lock";

/// The CLI check: probes and commit run without the runtime lock, as before.
/// A person who asks for a check gets a new one, never the last answer.
pub(crate) fn reconcile(root: &Path) -> Result<Value> {
    reconcile_with(root, || reconcile_inner(root, 0, &|| Ok(None)))
}

/// For a command that already holds the runtime lock.
pub(in crate::native_cli) fn reconcile_now(root: &Path) -> Result<Value> {
    reconcile_with(root, || reconcile_inner(root, REUSE_MS, &|| Ok(None)))
}

/// The scheduler's tick and auto-heal. Trace probes take up to 6 s each and
/// run without the runtime lock: probe() rechecks the config, engine and
/// network under its own store lock. Only the lease commit takes the runtime
/// lock, after the same recheck. Holding it for the probes kept stop, start,
/// web and runtime updates locked out for as long as routes kept failing.
pub(crate) fn reconcile_committing_under_runtime_lock(root: &Path) -> Result<Value> {
    reconcile_with(root, || {
        reconcile_inner(root, REUSE_MS, &|| match RuntimeLock::acquire(root) {
            Ok(lock) => Ok(Some(lock)),
            Err(error) if error.to_string() == "another BezVPN operation owns the runtime lock" => {
                Err(COMMIT_DEFERRED.into())
            }
            Err(error) => Err(error),
        })
    })
}

pub(super) fn reconcile_with(root: &Path, inner: impl FnOnce() -> Result<Value>) -> Result<Value> {
    match inner() {
        Err(error) if error.to_string() == COMMIT_DEFERRED => Err(error),
        result => finish_reconcile(root, result),
    }
}

pub(super) fn reconcile_inner(
    root: &Path,
    reuse_ms: u64,
    commit_lock: &dyn Fn() -> Result<Option<RuntimeLock>>,
) -> Result<Value> {
    use bez_platform::adapters::egress_guard;
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let config: Value = serde_json::from_slice(&bytes)?;
    if !enabled(&config) {
        return Ok(json!({"enabled":false,"groups":[]}));
    }
    let revision = hash_bytes(&bytes);
    let pid = owned_child_pid(root, &revision)?;
    let policy = configuration::merged_site_policy(root)?;
    let exits = group_exits::in_force(root, &config, &policy)?;
    let network = crate::web::current_network_context();
    let network_key = network["key"].as_str().unwrap_or("unknown");
    let nodes = bez_probes::xray_config::probe_map(&config)?;
    let desktop = DesktopSnapshot::read(root)?;
    let previous_lease = optional_json(
        &root.join(egress_guard::LEASE_FILE),
        json!({"schema":1,"grants":{}}),
    )
    .unwrap_or_else(|_| json!({"grants":{}}));
    let previous_state =
        optional_json(&root.join("egress-guard-state.json"), Value::Null).unwrap_or_default();
    let mut grants = serde_json::Map::new();
    let mut rows = Vec::new();
    let mut refreshed = std::collections::BTreeSet::<(String, Option<String>)>::new();
    for group in policy
        .groups
        .iter()
        .filter(|g| g.enabled && g.egress_guard.is_some())
    {
        let guard = group.egress_guard.as_ref().ok_or("guard disappeared")?;
        let group_tag = bez_platform::policy::site_rules::site_group_tag(group);
        let guard_tag = format!("{GUARD_PREFIX}{}", group.id);
        let picked = if group_exits::automatic(&desktop.selected_endpoint) {
            exits.get(&group_tag).cloned()
        } else {
            Some(desktop.selected_endpoint.clone())
        };
        let manual = picked.is_some();
        let selected = if manual {
            picked
        } else {
            autoheal::selected_route(root, &group_tag).ok().flatten()
        };
        let system_ok = group
            .selection
            .as_ref()
            .is_some_and(|selection| selection.allow_system)
            && system_route_allowed(root);
        let candidates = guard_candidates(
            selected.as_deref(),
            manual,
            previous_grant(&previous_lease, &guard_tag).as_deref(),
            &balancer_routes(&config, &group_tag),
            |tag| {
                nodes.contains_key(tag)
                    && (tag != bez_platform::policy::system_route::TAG || system_ok)
            },
        );
        let candidates = retry_order(candidates, &previous_state, &group.id);
        let site = guard_site(group);
        let path = network["path"].as_str().unwrap_or("");
        let mut probes_left = PROBES_PER_GROUP;
        let mut verdicts = Vec::new();
        if network_key != "unknown" {
            for endpoint in &candidates {
                let cached = observation_at(
                    root,
                    endpoint,
                    &config,
                    &revision,
                    network_key,
                    path,
                    site.as_deref(),
                )?;
                let stale = endpoint == bez_platform::policy::system_route::TAG
                    || cached
                        .as_ref()
                        .is_none_or(|v| needs_refresh(v.checked_at_unix_ms, now_ms(), reuse_ms));
                let observed = if stale
                    && probes_left > 0
                    && refreshed.len() < 8
                    && refreshed.insert((endpoint.clone(), site.clone()))
                {
                    probes_left -= 1;
                    match site.as_deref() {
                        Some(host) => probe_site(
                            root,
                            &revision,
                            network_key,
                            path,
                            endpoint,
                            nodes[endpoint],
                            host,
                        )?,
                        None => probe_route(
                            root,
                            &revision,
                            network_key,
                            path,
                            endpoint,
                            nodes[endpoint],
                        )?,
                    }
                } else {
                    cached
                };
                let admission = guard_admission(observed.as_ref(), guard, now_ms());
                let allowed = admission == egress::Admission::Allowed;
                verdicts.push((endpoint.clone(), admission, observed));
                if allowed {
                    break;
                }
            }
        }
        let summary = verdicts
            .iter()
            .map(|(tag, admission, _)| (tag.clone(), *admission))
            .collect::<Vec<_>>();
        let outcome = guard_outcome(&summary, selected.as_deref());
        let observed = outcome
            .route
            .as_ref()
            .and_then(|route| verdicts.iter().find(|(tag, _, _)| tag == route))
            .and_then(|(_, _, observed)| observed.clone());
        if outcome.state == "allowed" {
            if let (Some(endpoint), Some(observed)) = (outcome.route.as_ref(), observed.as_ref()) {
                grants.insert(guard_tag.clone(), json!({"outboundTag":endpoint,
     "checkedAtUnixMs":observed.checked_at_unix_ms,"expiresAtUnixMs":observed.checked_at_unix_ms.saturating_add(MAX_AGE_MS)}));
            }
        }
        rows.push(json!({"id":group.id,"state":outcome.state,"reason":outcome.reason,"route":outcome.route,
   "selected":selected,"site":site,"observation":observed,"checked":summary.iter().map(|(tag, admission)| json!({"route":tag,"admission":format!("{admission:?}").to_ascii_lowercase()})).collect::<Vec<_>>(),
   "scope":"TCP exit seen by the site; UDP blocked","allowCountries":guard.allow_countries,"denyCountries":guard.deny_countries,"denyIps":guard.deny_ips}));
    }
    let _commit = commit_lock()?;
    // A pick made while the exits were being checked must not be undone.
    if group_exits::in_force(root, &config, &policy)? != exits {
        return Err(COMMIT_DEFERRED.into());
    }
    let current = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let network_now = crate::web::current_network_context();
    if hash_bytes(&current) != revision
        || network_now["key"] != network["key"]
        || network_now["path"] != network["path"]
        || owned_child_pid(root, &revision).ok() != Some(pid)
    {
        grants.clear();
        for row in &mut rows {
            row["state"] = json!("blocked");
            row["reason"] = json!("context-changed");
        }
    }
    atomic_write(
        &root.join(egress_guard::LEASE_FILE),
        &serde_json::to_vec(
            &json!({"schema":1,"configRevision":revision,"enginePid":pid,"networkKey":network["key"],"networkPath":network["path"],"grants":grants}),
        )?,
    )?;
    let applied = egress_guard::sync(&engine_binary(root), &root.join("config.json"), None, pid)?;
    let result = json!({"enabled":true,"groups":rows,"applied":applied,"checkedAtUnixMs":now_ms()});
    atomic_write(
        &root.join("egress-guard-state.json"),
        &serde_json::to_vec(&result)?,
    )?;
    Ok(result)
}

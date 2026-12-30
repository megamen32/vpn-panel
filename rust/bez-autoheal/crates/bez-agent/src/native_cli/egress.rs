//! Route-bound observations and admission for the native proxy path.
use super::*;
#[cfg(windows)]
use bez_platform::adapters::windows_native;
use bez_platform::policy::egress::{self, ObservedEgress};
#[cfg(any(not(windows), test))]
use bez_platform::policy::release::is_program;
use bez_platform::runtime_update::hash_bytes;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

const OBSERVATIONS: &str = "egress-observations.json";
const MAX_AGE_MS: u64 = 120_000;
const ROUTE_SOURCE: &str = "cloudflare-trace-tcp-v4-target";
const SITE_SOURCE_PREFIX: &str = "cloudflare-trace-site:";
pub(super) const GUARD_PREFIX: &str = "bez-egress-guard-";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct EgressObservation {
    pub ip: IpAddr,
    pub country: String,
    pub checked_at_unix_ms: u64,
    pub config_revision: String,
    pub network_key: String,
    #[serde(default)]
    pub network_path: String,
    #[serde(default)]
    pub engine_pid: u32,
    pub route_revision: String,
    pub source: String,
}
fn guard_admission(
    observation: Option<&EgressObservation>,
    guard: &bez_platform::policy::site_rules::SiteEgressGuard,
    now: u64,
) -> egress::Admission {
    let fact = observation.map(|value| ObservedEgress {
        ip: value.ip,
        country: value.country.clone(),
    });
    egress::admit_guard(
        fact.as_ref(),
        Some(guard),
        observation
            .map(|value| value.checked_at_unix_ms)
            .unwrap_or(0),
        now,
        MAX_AGE_MS,
    )
}
pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn store(root: &Path) -> Result<Value> {
    let value = optional_json(&root.join(OBSERVATIONS), json!({"schema":1,"routes":{}}))?;
    if value["schema"] != 1 || !value["routes"].is_object() {
        return Err("invalid egress observation store".into());
    }
    Ok(value)
}
/// The observation map for the route default (`None`) or one site.
fn slot<'a>(state: &'a mut Value, site: Option<&str>) -> Result<&'a mut Value> {
    let place = match site {
        None => &mut state["routes"],
        Some(host) => {
            if !state["sites"].is_object() {
                state["sites"] = json!({});
            }
            let entry = &mut state["sites"][host];
            if !entry.is_object() {
                *entry = json!({});
            }
            entry
        }
    };
    place
        .is_object()
        .then_some(place)
        .ok_or_else(|| "egress routes missing".into())
}
fn with_route(map: Value, endpoint: &str, value: Option<Value>) -> Value {
    let mut map = map.as_object().cloned().unwrap_or_default();
    match value {
        Some(value) => map.insert(endpoint.to_owned(), value),
        None => map.remove(endpoint),
    };
    Value::Object(map)
}
/// The store with a new observation of one route, or without it.
fn remembered(
    mut state: Value,
    site: Option<&str>,
    endpoint: &str,
    value: Option<Value>,
) -> Result<Value> {
    let place = slot(&mut state, site)?;
    *place = with_route(place.take(), endpoint, value);
    Ok(state)
}
/// Drops observations of routes the current config no longer has.
fn retain_bound(state: Value, bound: impl Fn(&str) -> bool) -> Value {
    let keep = |map: &Value| -> Value {
        Value::Object(
            map.as_object()
                .into_iter()
                .flatten()
                .filter(|(tag, _)| bound(tag))
                .map(|(tag, row)| (tag.clone(), row.clone()))
                .collect(),
        )
    };
    let sites = state["sites"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(host, map)| (host.clone(), keep(map)))
        .filter(|(_, map)| map.as_object().is_some_and(|m| !m.is_empty()))
        .collect::<serde_json::Map<_, _>>();
    let mut next = state.clone();
    next["routes"] = keep(&state["routes"]);
    if sites.is_empty() {
        if let Some(object) = next.as_object_mut() {
            object.remove("sites");
        }
    } else {
        next["sites"] = Value::Object(sites);
    }
    next
}
fn route_revision(config: &Value, endpoint: &str) -> Result<String> {
    let outbound = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["tag"] == endpoint)
        .ok_or("egress outbound missing")?;
    Ok(hash_bytes(&serde_json::to_vec(outbound)?))
}
/// Trace targets for one route, best first. A site's own Cloudflare edge
/// reports the exit that site sees, including server-side per-domain routing
/// inside the upstream; the 1.1.1.1 trace is the route's default exit.
fn trace_targets(site: Option<&str>) -> Vec<(String, String)> {
    site.filter(|host| site_trace_host(host))
        .map(|host| {
            (
                format!("https://{host}/cdn-cgi/trace"),
                format!("{SITE_SOURCE_PREFIX}{host}"),
            )
        })
        .into_iter()
        .chain(std::iter::once((
            "https://1.1.1.1/cdn-cgi/trace".to_owned(),
            ROUTE_SOURCE.to_owned(),
        )))
        .collect()
}
/// Only a plain DNS name can be put into a trace URL.
fn site_trace_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}
pub(super) fn trace_once(proxy: SocketAddr, url: &str) -> Result<ObservedEgress> {
    let body = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--proxy",
            &format!("socks5h://{proxy}"),
            "--noproxy",
            "",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "3",
            "--max-time",
            "6",
            "--max-filesize",
            "16384",
            url,
        ],
        None,
        8,
    )?;
    egress::parse_trace(&body).map_err(Into::into)
}
/// The first target that answers decides; later targets are not contacted.
fn first_trace(
    proxy: SocketAddr,
    targets: &[(String, String)],
) -> Result<(ObservedEgress, String)> {
    targets
        .iter()
        .find_map(|(url, source)| {
            trace_once(proxy, url)
                .ok()
                .map(|value| (value, source.clone()))
        })
        .ok_or_else(|| "egress trace failed".into())
}
pub(super) fn probe_route(
    root: &Path,
    config_revision: &str,
    network_key: &str,
    network_path: &str,
    endpoint: &str,
    proxy: SocketAddr,
) -> Result<Option<EgressObservation>> {
    probe(
        root,
        config_revision,
        network_key,
        network_path,
        endpoint,
        proxy,
        None,
    )
}
/// Observes the exit that `site` sees through `endpoint`.
pub(super) fn probe_site(
    root: &Path,
    config_revision: &str,
    network_key: &str,
    network_path: &str,
    endpoint: &str,
    proxy: SocketAddr,
    site: &str,
) -> Result<Option<EgressObservation>> {
    probe(
        root,
        config_revision,
        network_key,
        network_path,
        endpoint,
        proxy,
        Some(site),
    )
}
#[allow(clippy::too_many_arguments)]
fn probe(
    root: &Path,
    config_revision: &str,
    network_key: &str,
    network_path: &str,
    endpoint: &str,
    proxy: SocketAddr,
    site: Option<&str>,
) -> Result<Option<EgressObservation>> {
    if !proxy.ip().is_loopback()
        || proxy.port() == 0
        || network_key.is_empty()
        || network_key == "unknown"
    {
        return Err("egress probe requires a bound local candidate and network".into());
    }
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    if hash_bytes(&bytes) != config_revision {
        return Err("egress context changed".into());
    }
    let config: Value = serde_json::from_slice(&bytes)?;
    let mapping = bez_probes::xray_config::probe_map(&config)?;
    if mapping.get(endpoint) != Some(&proxy) {
        return Err("egress probe is not bound to this route".into());
    }
    let endpoint_revision = route_revision(&config, endpoint)?;
    let engine_pid = current_engine_pid(root, config_revision)?;
    let network_before = crate::web::current_network_context();
    if network_path.is_empty()
        || network_before["key"] != network_key
        || network_before["path"] != network_path
    {
        return Err("egress network changed before probe".into());
    }
    let parsed = first_trace(proxy, &trace_targets(site));
    let lock_root = root.join(".egress-observations");
    if let Ok(meta) = fs::symlink_metadata(&lock_root) {
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("unsafe egress store lock".into());
        }
    } else {
        fs::create_dir(&lock_root)?;
    }
    let _store_lock = RuntimeLock::acquire(&lock_root)?;
    let mut state = store(root)?;
    let observation = match parsed {
        Ok((value, source)) => {
            let current = read_file(&root.join("config.json"), MAX_FILE, false)?;
            let network_after = crate::web::current_network_context();
            if hash_bytes(&current) != config_revision
                || current_engine_pid(root, config_revision).ok() != Some(engine_pid)
                || network_after["key"] != network_key
                || network_after["path"] != network_path
            {
                return Err("egress context changed during probe".into());
            }
            let value = EgressObservation {
                ip: value.ip,
                country: value.country,
                checked_at_unix_ms: now_ms(),
                config_revision: config_revision.into(),
                network_key: network_key.into(),
                network_path: network_path.into(),
                engine_pid,
                route_revision: endpoint_revision,
                source,
            };
            state = remembered(state, site, endpoint, Some(serde_json::to_value(&value)?))?;
            Some(value)
        }
        Err(_) => {
            state = remembered(state, site, endpoint, None)?;
            None
        }
    };
    state = retain_bound(state, |tag| mapping.contains_key(tag));
    atomic_write(&root.join(OBSERVATIONS), &serde_json::to_vec(&state)?)?;
    Ok(observation)
}
pub(super) fn observation(
    root: &Path,
    endpoint: &str,
    config: &Value,
    revision: &str,
    network: &str,
    network_path: &str,
) -> Result<Option<EgressObservation>> {
    observation_at(
        root,
        endpoint,
        config,
        revision,
        network,
        network_path,
        None,
    )
}
fn observation_at(
    root: &Path,
    endpoint: &str,
    config: &Value,
    revision: &str,
    network: &str,
    network_path: &str,
    site: Option<&str>,
) -> Result<Option<EgressObservation>> {
    let state = store(root)?;
    let stored = match site {
        None => state["routes"].get(endpoint),
        Some(host) => state["sites"].get(host).and_then(|map| map.get(endpoint)),
    };
    let Some(value) = stored else {
        return Ok(None);
    };
    let value: EgressObservation = match serde_json::from_value(value.clone()) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if !observation_scope_matches(
        &value,
        revision,
        network,
        network_path,
        &route_revision(config, endpoint)?,
        current_engine_pid(root, revision).unwrap_or(0),
    ) {
        return Ok(None);
    }
    Ok(Some(value))
}
pub(super) fn status(root: &Path) -> Result<Value> {
    let state = store(root)?;
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let config: Value = serde_json::from_slice(&bytes)?;
    let revision = hash_bytes(&bytes);
    let network = crate::web::current_network_context();
    let key = network["key"].as_str().unwrap_or("unknown");
    let path = network["path"].as_str().unwrap_or("");
    let engine_pid = current_engine_pid(root, &revision).unwrap_or(0);
    let now = now_ms();
    let annotate = |tag: &str, row: &Value, scope: &str| -> Value {
        let bound = key != "unknown"
            && engine_pid > 1
            && row["enginePid"] == engine_pid
            && !path.is_empty()
            && row["networkPath"] == path
            && row["networkKey"] == key
            && row["configRevision"] == revision
            && route_revision(&config, tag).is_ok_and(|hash| row["routeRevision"] == hash);
        let fresh = bound
            && row["checkedAtUnixMs"]
                .as_u64()
                .is_some_and(|at| at <= now && now - at < MAX_AGE_MS);
        let mut next = row.clone();
        next["fresh"] = json!(fresh);
        next["scope"] = json!(scope);
        next
    };
    let annotate_map = |map: &Value, scope: &str| -> Value {
        Value::Object(
            map.as_object()
                .into_iter()
                .flatten()
                .map(|(tag, row)| (tag.clone(), annotate(tag, row, scope)))
                .collect(),
        )
    };
    let mut result = state.clone();
    result["routes"] = annotate_map(
        &state["routes"],
        "tested TCP path; declared topology is separate",
    );
    if let Some(sites) = state["sites"].as_object() {
        result["sites"] = Value::Object(
            sites
                .iter()
                .map(|(host, map)| {
                    (
                        host.clone(),
                        annotate_map(map, "exit seen by this site through the route"),
                    )
                })
                .collect(),
        );
    }
    result["guard"] = optional_json(
        &root.join("egress-guard-state.json"),
        json!({"enabled":enabled(&config),"groups":[]}),
    )?;
    if let Some(groups) = result["guard"]["groups"].as_array_mut() {
        for group in groups {
            if let (Some(route), true) = (group["route"].as_str(), group["observation"].is_object())
            {
                group["observation"] =
                    annotate(route, &group["observation"], "exit that opened this group");
            }
        }
    }
    Ok(result)
}
pub(super) fn enabled(config: &Value) -> bool {
    config["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|rule| {
            rule["ruleTag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with(GUARD_PREFIX))
        })
}
/// The person's direct sites that a guarded group would otherwise hold.
pub(super) const GUARDED_DIRECT: &str = "bez-site-direct-guarded";
pub(super) fn materialize_guards(
    config: &mut Value,
    policy: &bez_platform::policy::site_rules::SitePolicy,
    unguarded: &std::collections::BTreeSet<bez_platform::policy::site_rules::SiteHost>,
) -> Result<()> {
    use bez_platform::policy::site_rules::{domain_in_scope, SiteRoute};
    let rules = config["routing"]["rules"]
        .as_array_mut()
        .ok_or("missing rules")?;
    rules.retain(|rule| {
        !rule["ruleTag"]
            .as_str()
            .is_some_and(|tag| tag.starts_with(GUARD_PREFIX) || tag == GUARDED_DIRECT)
    });
    let balancers = config["routing"]["balancers"]
        .as_array_mut()
        .ok_or("missing balancers")?;
    balancers.retain(|row| {
        !row["tag"]
            .as_str()
            .is_some_and(|tag| tag.starts_with(GUARD_PREFIX))
    });
    let groups = policy
        .groups
        .iter()
        .filter(|g| g.enabled && g.egress_guard.is_some())
        .collect::<Vec<_>>();
    if groups.is_empty() {
        return Ok(());
    }
    for group in &groups {
        balancers.push(
            json!({"tag":format!("{GUARD_PREFIX}{}",group.id),"selector":["bez-egress-block"],
    "fallbackTag":"bez-egress-block","strategy":{"type":"random"}}),
        );
    }
    let outbounds = config["outbounds"]
        .as_array_mut()
        .ok_or("missing outbounds")?;
    if !outbounds.iter().any(|row| row["tag"] == "bez-egress-block") {
        outbounds.push(json!({"tag":"bez-egress-block","protocol":"blackhole"}));
    }
    bez_platform::adapters::egress_guard::validate_blocker(config)?;
    let rules = config["routing"]["rules"]
        .as_array_mut()
        .ok_or("missing rules")?;
    // A site leaves its group only with the consent of the person: a direct rule
    // saved long ago or received from someone else does not lift the check. The
    // ordinary rule for direct sites stands lower, where the guard would have
    // taken the site already. Its tag is another one: the engine refuses rules
    // with equal tags.
    let own = policy
        .sites
        .iter()
        .filter(|(host, route)| {
            **route == SiteRoute::Direct
                && unguarded.contains(*host)
                && groups
                    .iter()
                    .any(|g| g.domains.iter().any(|d| domain_in_scope(host, d)))
        })
        .map(|(host, _)| format!("full:{}", host.as_str()))
        .collect::<Vec<_>>();
    let mut guards = Vec::new();
    if !own.is_empty() {
        guards.push(
            json!({"ruleTag":GUARDED_DIRECT,"type":"field","domain":own,"outboundTag":"direct"}),
        );
    }
    for group in groups {
        let tag = format!("{GUARD_PREFIX}{}", group.id);
        let domains = group
            .domains
            .iter()
            .map(|d| format!("domain:{}", d.as_str()))
            .collect::<Vec<_>>();
        guards.push(json!({"ruleTag":format!("{tag}-udp"),"type":"field","network":"udp","domain":domains,"outboundTag":"bez-egress-block"}));
        guards.push(json!({"ruleTag":tag,"type":"field","network":"tcp","domain":domains,"balancerTag":tag}));
    }
    let (own, others): (Vec<_>, Vec<_>) = std::mem::take(rules).into_iter().partition(own_listener);
    *rules = own.into_iter().chain(guards).chain(others).collect();
    Ok(())
}
/// A rule for a listener of the client itself. It stands before the guards: a
/// check of one server must leave through that server, also for a guarded site.
fn own_listener(rule: &Value) -> bool {
    let tag = rule["ruleTag"].as_str().unwrap_or("");
    matches!(tag, "bez-api" | "bez-control-direct" | "bez-dns-no-host")
        || tag.starts_with("bez-canary-")
}
pub(super) fn system_route_allowed(root: &Path) -> bool {
    ["vpn-native", "native-xray-state.json", "service-smart-dns"]
        .iter()
        .all(|name| {
            matches!(root.join(name).symlink_metadata(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        })
        && !system::legacy_vpn_state_present()
        && super::tailscale::system_dns_clear(root)
}
#[cfg(any(not(windows), test))]
fn process_record(text: &str) -> Option<(u32, u32, u32, String)> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let mut fields = line.split_whitespace();
    let pid = fields.next()?.parse().ok()?;
    let parent = fields.next()?.parse().ok()?;
    let owner = fields.next()?.parse().ok()?;
    let command = fields.collect::<Vec<_>>().join(" ");
    let name = Path::new(&command).file_name()?.to_str()?.to_owned();
    Some((pid, parent, owner, name))
}
#[cfg(any(not(windows), test))]
fn owned_process_pair(supervisor: &str, child: &str, parent: u32, pid: u32, owner: u32) -> bool {
    let (Some(supervisor), Some(child)) = (process_record(supervisor), process_record(child))
    else {
        return false;
    };
    parent > 1
        && pid > 1
        && parent != pid
        && supervisor.0 == parent
        && supervisor.2 == owner
        && is_program(&supervisor.3, TUNNEL_PROGRAM)
        && child.0 == pid
        && child.1 == parent
        && child.2 == owner
        && child.3 == "xray"
}
#[cfg(target_os = "linux")]
fn process_status(pid: u32) -> Result<String> {
    let found = bez_platform::adapters::linux_process::process(pid)
        .ok_or("the engine process is not observed")?;
    Ok(format!(
        "{} {} {} {}",
        found.pid, found.parent, found.owner, found.name
    ))
}
#[cfg(target_os = "android")]
use super::android::process_status;
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn process_status(pid: u32) -> Result<String> {
    checked(
        Path::new("/bin/ps"),
        &["-p", &pid.to_string(), "-o", "pid=,ppid=,uid=,comm="],
        None,
        3,
    )
}
fn observation_scope_matches(
    value: &EgressObservation,
    revision: &str,
    network: &str,
    path: &str,
    route: &str,
    pid: u32,
) -> bool {
    pid > 1
        && value.engine_pid == pid
        && !path.is_empty()
        && value.network_path == path
        && value.config_revision == revision
        && value.network_key == network
        && value.route_revision == route
}
pub(super) fn owned_child_pid(root: &Path, revision: &str) -> Result<u32> {
    for name in ["native-xray-proxy-state.json", "native-xray-state.json"] {
        let path = root.join(name);
        if !path.is_file() {
            continue;
        }
        let value: Value = serde_json::from_slice(&read_file(&path, 262144, false)?)?;
        let proxy = name == "native-xray-proxy-state.json";
        if (proxy && (value["backend"] != "native-proxy" || value["configRevision"] != revision))
            || (!proxy && value["backend"] != "xray")
        {
            continue;
        }
        let valid_pid = |key: &str| {
            value[key]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 1)
        };
        let (Some(parent), Some(pid)) = (valid_pid("pid"), valid_pid("childPid")) else {
            continue;
        };
        #[cfg(windows)]
        {
            if windows_native::job_running(root, "xray-supervisor")? == Some(parent)
                && windows_native::managed_child(
                    root,
                    "xray-supervisor",
                    pid,
                    &engine_binary(root),
                )?
            {
                return Ok(pid);
            }
            continue;
        }
        #[cfg(not(windows))]
        {
            let (Ok(parent_status), Ok(child_status)) =
                (process_status(parent), process_status(pid))
            else {
                continue;
            };
            if owned_process_pair(&parent_status, &child_status, parent, pid, uid())
                || (!proxy && owned_process_pair(&parent_status, &child_status, parent, pid, 0))
            {
                return Ok(pid);
            }
        }
    }
    Err("egress guard requires the owned Xray supervisor and child".into())
}
fn current_engine_pid(root: &Path, revision: &str) -> Result<u32> {
    if let Ok(pid) = owned_child_pid(root, revision) {
        return Ok(pid);
    }
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    if enabled(&config) {
        return Err("guarded Xray requires its owned supervisor".into());
    }
    system::unsupervised_engine_pid()
}
/// Refuses a process that is not this user's engine.
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn owned_engine_process(pid: u32) -> Result<()> {
    let process = process_status(pid)?;
    let record = process_record(&process).ok_or("Xray process identity is not observed")?;
    if record.0 != pid || record.2 != uid() || record.3 != "xray" {
        return Err("launchd process is not the owned Xray engine".into());
    }
    Ok(())
}
fn finish_reconcile(root: &Path, result: Result<Value>) -> Result<Value> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            let lease =
                serde_json::to_vec(&json!({"schema":1,"grants":{},"revokedAtUnixMs":now_ms()}))?;
            if let Err(revoke) = atomic_write(
                &root.join(bez_platform::adapters::egress_guard::LEASE_FILE),
                &lease,
            ) {
                return Err(format!("{error}; cannot invalidate egress grant: {revoke}").into());
            }
            let state = json!({"enabled":true,"groups":[],"error":error.to_string(),
                "enforcement":"revocation-pending","checkedAtUnixMs":now_ms()});
            atomic_write(
                &root.join("egress-guard-state.json"),
                &serde_json::to_vec(&state)?,
            )?;
            Err(error)
        }
    }
}
mod groups;
mod snapshot;
pub(crate) use groups::*;
pub(super) use snapshot::{guard_choice, guard_evidence, tcp_guard};
#[cfg(test)]
mod tests;

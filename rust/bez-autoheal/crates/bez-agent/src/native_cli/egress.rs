//! Route-bound observations and admission for the native proxy path.
use super::*;
#[cfg(windows)]
use bez_platform::adapters::windows_native;
use bez_platform::policy::egress::{self, ObservedEgress};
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
    egress::admit(
        fact.as_ref(),
        &guard.deny_countries,
        &guard.deny_ips,
        observation
            .map(|value| value.checked_at_unix_ms)
            .unwrap_or(0),
        now,
        MAX_AGE_MS,
        true,
    )
}
fn now_ms() -> u64 {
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
fn trace_once(proxy: SocketAddr, url: &str) -> Result<ObservedEgress> {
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
            let current = std::mem::take(slot(&mut state, site)?);
            *slot(&mut state, site)? =
                with_route(current, endpoint, Some(serde_json::to_value(&value)?));
            Some(value)
        }
        Err(_) => {
            let current = std::mem::take(slot(&mut state, site)?);
            *slot(&mut state, site)? = with_route(current, endpoint, None);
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
pub(super) fn materialize_guards(
    config: &mut Value,
    policy: &bez_platform::policy::site_rules::SitePolicy,
) -> Result<()> {
    let rules = config["routing"]["rules"]
        .as_array_mut()
        .ok_or("missing rules")?;
    rules.retain(|rule| {
        !rule["ruleTag"]
            .as_str()
            .is_some_and(|tag| tag.starts_with(GUARD_PREFIX))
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
    let position = rules
        .iter()
        .position(|rule| {
            let tag = rule["ruleTag"].as_str().unwrap_or("");
            tag != "bez-api"
                && tag != "bez-control-direct"
                && !tag.starts_with("bez-canary-")
                && tag != "bez-dns-no-host"
        })
        .unwrap_or(rules.len());
    let mut guards = Vec::new();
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
    rules.splice(position..position, guards);
    Ok(())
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
        && supervisor.3 == "bez-native-xray"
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
#[cfg(not(any(windows, target_os = "linux")))]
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
/// At most this many new trace probes per guarded group and reconcile tick.
const PROBES_PER_GROUP: usize = 3;
/// How long the scheduler trusts a country it has seen.
const REUSE_MS: u64 = 60_000;
fn needs_refresh(checked_at: u64, now: u64, reuse_ms: u64) -> bool {
    checked_at > now || now.saturating_sub(checked_at) >= reuse_ms
}
/// Routes worth checking for a guarded group, best first.
///
/// A manual choice is the only candidate. In automatic mode the group's own
/// selection comes first, then the route granted last time (so the site keeps
/// its exit IP), then the group's balancer order. This removes the deadlock in
/// which the guard waited for a selection that auto-heal never confirmed.
fn guard_candidates(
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
/// Fallback first, then the selector order of the group's balancer.
fn balancer_routes(config: &Value, tag: &str) -> Vec<String> {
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
fn previous_grant(lease: &Value, guard_tag: &str) -> Option<String> {
    lease["grants"][guard_tag]["outboundTag"]
        .as_str()
        .map(str::to_owned)
}
/// The host whose own edge reports the exit for this group.
fn guard_site(group: &bez_platform::policy::site_rules::SiteGroup) -> Option<String> {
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
struct GuardOutcome {
    state: &'static str,
    reason: &'static str,
    route: Option<String>,
}
/// Turns the checked candidates into the group's verdict.
fn guard_outcome(verdicts: &[(String, egress::Admission)], selected: Option<&str>) -> GuardOutcome {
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
const COMMIT_DEFERRED: &str = "egress commit deferred: another Bez operation owns the runtime lock";

/// The CLI check: probes and commit run without the runtime lock, as before.
/// A person who asks for a check gets a new one, never the last answer.
pub(super) fn reconcile(root: &Path) -> Result<Value> {
    reconcile_with(root, || reconcile_inner(root, 0, &|| Ok(None)))
}

/// The scheduler's tick and auto-heal. Trace probes take up to 6 s each and
/// run without the runtime lock: probe() rechecks the config, engine and
/// network under its own store lock. Only the lease commit takes the runtime
/// lock, after the same recheck. Holding it for the probes kept stop, start,
/// web and runtime updates locked out for as long as routes kept failing.
pub(super) fn reconcile_committing_under_runtime_lock(root: &Path) -> Result<Value> {
    reconcile_with(root, || {
        reconcile_inner(root, REUSE_MS, &|| match RuntimeLock::acquire(root) {
            Ok(lock) => Ok(Some(lock)),
            Err(error) if error.to_string() == "another Bez operation owns the runtime lock" => {
                Err(COMMIT_DEFERRED.into())
            }
            Err(error) => Err(error),
        })
    })
}

fn reconcile_with(root: &Path, inner: impl FnOnce() -> Result<Value>) -> Result<Value> {
    match inner() {
        Err(error) if error.to_string() == COMMIT_DEFERRED => Err(error),
        result => finish_reconcile(root, result),
    }
}

fn reconcile_inner(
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
    let network = crate::web::current_network_context();
    let network_key = network["key"].as_str().unwrap_or("unknown");
    let nodes = bez_probes::xray_config::probe_map(&config)?;
    let desktop = DesktopSnapshot::read(root)?;
    let previous_lease = optional_json(
        &root.join(egress_guard::LEASE_FILE),
        json!({"schema":1,"grants":{}}),
    )
    .unwrap_or_else(|_| json!({"grants":{}}));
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
        let manual = !matches!(
            desktop.selected_endpoint.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        );
        let selected = if manual {
            Some(desktop.selected_endpoint.clone())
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
   "scope":"TCP exit seen by the site; UDP blocked","denyCountries":guard.deny_countries,"denyIps":guard.deny_ips}));
    }
    let _commit = commit_lock()?;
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
#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> bez_platform::policy::site_rules::SitePolicy {
        serde_json::from_value(json!({"sites":{},"groups":[{"id":"claude","enabled":true,"name":"Claude","domains":["claude.ai"],"country":"any","strategy":"leastping","egressGuard":{"denyCountries":["RU"],"unknown":"block"}}]})).unwrap()
    }
    #[test]
    fn guards_precede_direct_but_allow_private_canary_and_start_blocked() {
        let mut config = json!({"outbounds":[{"tag":"foreign","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],
   "routing":{"balancers":[],"rules":[{"ruleTag":"bez-api","outboundTag":"api"},
   {"ruleTag":"bez-canary-node-foreign","inboundTag":["probe"],"outboundTag":"foreign"},
   {"ruleTag":"direct-sites","domain":["domain:claude.ai"],"outboundTag":"direct"}]}});
        materialize_guards(&mut config, &policy()).unwrap();
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[1]["ruleTag"], "bez-canary-node-foreign");
        assert_eq!(rules[2]["network"], "udp");
        assert_eq!(rules[2]["outboundTag"], "bez-egress-block");
        assert_eq!(rules[3]["balancerTag"], "bez-egress-guard-claude");
        assert_eq!(
            config["routing"]["balancers"][0]["fallbackTag"],
            "bez-egress-block"
        );
        assert_eq!(rules[4]["ruleTag"], "direct-sites");
        materialize_guards(
            &mut config,
            &bez_platform::policy::site_rules::SitePolicy::default(),
        )
        .unwrap();
        assert!(!enabled(&config));
    }
    #[test]
    fn materializer_rejects_reserved_blocker_collision_and_duplicate() {
        for blockers in [
            vec![json!({"tag":"bez-egress-block","protocol":"freedom"})],
            vec![
                json!({"tag":"bez-egress-block","protocol":"blackhole"}),
                json!({"tag":"bez-egress-block","protocol":"blackhole"}),
            ],
        ] {
            let mut config = json!({"outbounds":blockers,"routing":{"balancers":[],"rules":[]}});
            assert!(materialize_guards(&mut config, &policy()).is_err());
        }
    }

    #[test]
    fn process_binding_requires_owned_supervisor_and_its_actual_xray_child() {
        let supervisor =
            " 40 1 501 /Users/example/Library/Application Support/BezVPN/bez-native-xray";
        let child = " 41 40 501 /Users/example/Library/Application Support/BezVPN/bin/xray";
        assert!(owned_process_pair(supervisor, child, 40, 41, 501));
        assert!(!owned_process_pair(supervisor, child, 40, 41, 502));
        assert!(!owned_process_pair(
            supervisor,
            "41 99 501 /usr/local/bin/xray",
            40,
            41,
            501
        ));
        assert!(!owned_process_pair(
            "40 1 501 /bin/sleep",
            child,
            40,
            41,
            501
        ));
        assert!(!owned_process_pair(
            supervisor,
            "41 40 501 /bin/sleep",
            40,
            41,
            501
        ));
    }
    #[test]
    fn observation_scope_rejects_restarted_engine_or_changed_overlay() {
        let value = EgressObservation {
            ip: "1.2.3.4".parse().unwrap(),
            country: "US".into(),
            checked_at_unix_ms: 1000,
            config_revision: "config".into(),
            network_key: "wifi".into(),
            network_path: "wifi+vpn-a".into(),
            route_revision: "route".into(),
            engine_pid: 41,
            source: "test".into(),
        };
        assert!(observation_scope_matches(
            &value,
            "config",
            "wifi",
            "wifi+vpn-a",
            "route",
            41
        ));
        assert!(!observation_scope_matches(
            &value,
            "config",
            "wifi",
            "wifi+vpn-b",
            "route",
            41
        ));
        assert!(!observation_scope_matches(
            &value,
            "config",
            "wifi",
            "wifi+vpn-a",
            "route",
            42
        ));
        assert!(!observation_scope_matches(
            &value,
            "config",
            "wifi",
            "wifi+vpn-a",
            "route",
            0
        ));
    }

    #[test]
    fn busy_runtime_lock_defers_the_commit_and_keeps_the_previous_grant() {
        let root = std::env::temp_dir().join(format!("bez-egress-deferred-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let lease = root.join(bez_platform::adapters::egress_guard::LEASE_FILE);
        let granted = br#"{"schema":1,"grants":{"bez-egress-guard-claude":{"outboundTag":"de"}}}"#;
        fs::write(&lease, granted).unwrap();
        let deferred = reconcile_with(&root, || Err(COMMIT_DEFERRED.into()));
        assert_eq!(deferred.unwrap_err().to_string(), COMMIT_DEFERRED);
        assert_eq!(
            fs::read(&lease).unwrap(),
            granted,
            "a deferred tick must not revoke"
        );
        let failed = reconcile_with(&root, || Err("egress context changed during probe".into()));
        assert!(failed.is_err(), "other failures still fail the tick");
        let revoked: Value = serde_json::from_slice(&fs::read(&lease).unwrap()).unwrap();
        assert_eq!(revoked["grants"], json!({}));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn probes_run_before_the_commit_takes_the_runtime_lock() {
        // The only runtime lock in the reconcile is the commit's, and it is
        // taken after the probe loop; the tick itself takes none.
        let source = include_str!("egress.rs");
        let inner = &source
            [source.find("fn reconcile_inner(").unwrap()..source.find("#[cfg(test)]").unwrap()];
        let commit = inner.find("let _commit = commit_lock()?;").unwrap();
        assert!(inner.rfind("probe_route(").unwrap() < commit);
        assert!(inner.rfind("probe_site(").unwrap() < commit);
        assert!(!inner.contains("RuntimeLock::acquire"));
        let cli = include_str!("../native_cli.rs");
        let tick = &cli[cli.find("pub(crate) fn egress_guard_tick").unwrap()..];
        let tick = &tick[..tick
            .find(
                "
}
",
            )
            .unwrap()];
        assert!(tick.contains("reconcile_committing_under_runtime_lock"));
        assert!(!tick.contains("RuntimeLock::acquire"));
    }
    #[test]
    fn failed_reconcile_invalidates_previous_grant_for_watchdog() {
        let root = std::env::temp_dir().join(format!(
            "bez-egress-revoke-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let lease = root.join(bez_platform::adapters::egress_guard::LEASE_FILE);
        atomic_write(&lease, br#"{"schema":1,"configRevision":"old","enginePid":41,"grants":{"bez-egress-guard-claude":{"outboundTag":"foreign"}}}"#).unwrap();
        let result = finish_reconcile(&root, Err("egress context changed during probe".into()));
        assert!(result.is_err());
        let value: Value = serde_json::from_slice(&fs::read(&lease).unwrap()).unwrap();
        assert_eq!(value["grants"], json!({}));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn guard_recheck_revokes_denied_exit_ips_even_in_an_allowed_country() {
        let mut observation = EgressObservation {
            ip: "8.8.8.8".parse().unwrap(),
            country: "FI".into(),
            checked_at_unix_ms: 1000,
            config_revision: "config".into(),
            network_key: "wifi".into(),
            network_path: "wifi+vpn".into(),
            engine_pid: 41,
            route_revision: "route".into(),
            source: "test".into(),
        };
        let open_guard =
            serde_json::from_value(json!({"denyCountries":[], "unknown":"block"})).unwrap();
        assert_eq!(
            guard_admission(Some(&observation), &open_guard, 2000),
            egress::Admission::Allowed
        );
        let restricted = serde_json::from_value(json!({
            "denyCountries":[], "denyIps":["8.8.8.0/24"], "unknown":"block"
        }))
        .unwrap();
        assert_eq!(
            guard_admission(Some(&observation), &restricted, 2000),
            egress::Admission::Denied
        );
        observation.ip = "1.1.1.1".parse().unwrap();
        assert_eq!(
            guard_admission(Some(&observation), &restricted, 2000),
            egress::Admission::Allowed
        );
        assert_eq!(
            guard_admission(Some(&observation), &restricted, 1000 + MAX_AGE_MS),
            egress::Admission::Unknown
        );
        assert_eq!(
            guard_admission(None, &restricted, 2000),
            egress::Admission::Unknown
        );
    }

    fn tags(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }
    #[test]
    fn unconfirmed_auto_selection_still_offers_balancer_routes() {
        let balancer = tags(&["de-hysteria2", "de-hysteria2", "us-cdn", "bez-system"]);
        let usable = |tag: &str| tag != "bez-system";
        assert_eq!(
            guard_candidates(None, false, None, &balancer, usable),
            tags(&["de-hysteria2", "us-cdn"])
        );
        assert_eq!(
            guard_candidates(Some("us-cdn"), false, Some("fi"), &balancer, |_| true),
            tags(&["us-cdn", "fi", "de-hysteria2", "bez-system"])
        );
    }
    #[test]
    fn manual_choice_is_the_only_guard_candidate() {
        let balancer = tags(&["de-hysteria2", "us-cdn"]);
        assert_eq!(
            guard_candidates(Some("bez-system"), true, Some("us-cdn"), &balancer, |_| {
                true
            }),
            tags(&["bez-system"])
        );
        assert!(guard_candidates(Some("gone"), true, None, &balancer, |t| t != "gone").is_empty());
    }
    #[test]
    fn balancer_routes_put_fallback_first() {
        let config = json!({"routing":{"balancers":[
            {"tag":"other","selector":["x"]},
            {"tag":"bez-user-claude","fallbackTag":"de","selector":["us","de"]}]}});
        assert_eq!(
            balancer_routes(&config, "bez-user-claude"),
            tags(&["de", "us", "de"])
        );
        assert!(balancer_routes(&config, "missing").is_empty());
    }
    #[test]
    fn previous_grant_reads_the_lease() {
        let lease = json!({"grants":{"bez-egress-guard-claude":{"outboundTag":"us-cdn"}}});
        assert_eq!(
            previous_grant(&lease, "bez-egress-guard-claude").as_deref(),
            Some("us-cdn")
        );
        assert_eq!(previous_grant(&json!({}), "bez-egress-guard-claude"), None);
    }
    #[test]
    fn guard_outcome_names_alternatives_and_denials() {
        use egress::Admission::*;
        let allowed_alt =
            guard_outcome(&[("ru".into(), Denied), ("de".into(), Allowed)], Some("ru"));
        assert_eq!(allowed_alt.state, "allowed");
        assert_eq!(allowed_alt.reason, "alternative-route-allowed");
        assert_eq!(allowed_alt.route.as_deref(), Some("de"));
        let selected = guard_outcome(&[("de".into(), Allowed)], Some("de"));
        assert_eq!(selected.reason, "observed-egress-allowed");
        let first = guard_outcome(&[("de".into(), Allowed)], None);
        assert_eq!(first.reason, "observed-egress-allowed");
        let denied = guard_outcome(&[("ru".into(), Denied), ("x".into(), Unknown)], Some("ru"));
        assert_eq!(
            (denied.state, denied.reason),
            ("blocked", "observed-egress-denied")
        );
        let unknown = guard_outcome(&[], None);
        assert_eq!(
            (unknown.state, unknown.reason, unknown.route),
            ("blocked", "egress-unknown-or-stale", None)
        );
    }
    #[test]
    fn site_trace_targets_ask_the_site_first_then_the_route_default() {
        let targets = trace_targets(Some("claude.ai"));
        assert_eq!(targets[0].0, "https://claude.ai/cdn-cgi/trace");
        assert_eq!(targets[0].1, "cloudflare-trace-site:claude.ai");
        assert_eq!(targets[1].0, "https://1.1.1.1/cdn-cgi/trace");
        assert_eq!(trace_targets(None).len(), 1);
        for bad in [
            "evil.com/x?",
            "a b.com",
            "localhost",
            "-x.com",
            "x..com",
            "EVIL.com",
        ] {
            assert_eq!(trace_targets(Some(bad)).len(), 1, "{bad}");
        }
    }
    #[test]
    fn guard_site_prefers_the_service_host() {
        let group: bez_platform::policy::site_rules::SiteGroup = serde_json::from_value(json!({
            "id":"claude","name":"Claude","domains":["anthropic.com","claude.ai"],
            "country":"any","strategy":"leastping","check":"claude"}))
        .unwrap();
        assert_eq!(guard_site(&group).as_deref(), Some("claude.ai"));
        let plain: bez_platform::policy::site_rules::SiteGroup = serde_json::from_value(json!({
            "id":"x","name":"X","domains":["example.org","example.net"],
            "country":"any","strategy":"leastping"}))
        .unwrap();
        assert_eq!(guard_site(&plain).as_deref(), Some("example.org"));
    }
    #[test]
    fn site_observations_are_kept_apart_and_pruned_with_their_routes() {
        let mut state = json!({"schema":1,"routes":{"de":{"ip":"1"}}});
        let current = std::mem::take(slot(&mut state, Some("claude.ai")).unwrap());
        *slot(&mut state, Some("claude.ai")).unwrap() =
            with_route(current, "de", Some(json!({"ip":"2"})));
        assert_eq!(state["routes"]["de"]["ip"], "1");
        assert_eq!(state["sites"]["claude.ai"]["de"]["ip"], "2");
        let pruned = retain_bound(state.clone(), |tag| tag != "de");
        assert_eq!(pruned["routes"], json!({}));
        assert!(pruned.get("sites").is_none());
        let kept = retain_bound(state, |_| true);
        assert_eq!(kept["sites"]["claude.ai"]["de"]["ip"], "2");
    }
    #[test]
    fn refresh_window_rejects_future_and_old_samples() {
        assert!(!needs_refresh(1_000, 30_000, REUSE_MS));
        assert!(needs_refresh(1_000, 62_000, REUSE_MS));
        assert!(needs_refresh(5_000, 1_000, REUSE_MS));
        assert!(
            needs_refresh(1_000, 1_000, 0),
            "a person asked for a new check"
        );
    }
}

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
fn route_revision(config: &Value, endpoint: &str) -> Result<String> {
    let outbound = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["tag"] == endpoint)
        .ok_or("egress outbound missing")?;
    Ok(hash_bytes(&serde_json::to_vec(outbound)?))
}
pub(super) fn probe_route(
    root: &Path,
    config_revision: &str,
    network_key: &str,
    network_path: &str,
    endpoint: &str,
    proxy: SocketAddr,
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
    let response = checked(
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
            "https://1.1.1.1/cdn-cgi/trace",
        ],
        None,
        8,
    );
    let parsed = response.and_then(|body| egress::parse_trace(&body).map_err(Into::into));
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
        Ok(value) => {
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
                source: "cloudflare-trace-tcp-v4-target".into(),
            };
            state["routes"][endpoint] = serde_json::to_value(&value)?;
            Some(value)
        }
        Err(_) => {
            state["routes"]
                .as_object_mut()
                .ok_or("egress routes missing")?
                .remove(endpoint);
            None
        }
    };
    state["routes"]
        .as_object_mut()
        .ok_or("egress routes missing")?
        .retain(|tag, _| mapping.contains_key(tag));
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
    let state = store(root)?;
    let Some(value) = state["routes"].get(endpoint) else {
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
    let mut state = store(root)?;
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let config: Value = serde_json::from_slice(&bytes)?;
    let revision = hash_bytes(&bytes);
    let network = crate::web::current_network_context();
    let key = network["key"].as_str().unwrap_or("unknown");
    let engine_pid = current_engine_pid(root, &revision).unwrap_or(0);
    let now = now_ms();
    for (tag, row) in state["routes"]
        .as_object_mut()
        .ok_or("egress routes missing")?
    {
        let bound = key != "unknown"
            && engine_pid > 1
            && row["enginePid"] == engine_pid
            && network["path"]
                .as_str()
                .is_some_and(|path| !path.is_empty() && row["networkPath"] == path)
            && row["networkKey"] == key
            && row["configRevision"] == revision
            && route_revision(&config, tag).is_ok_and(|hash| row["routeRevision"] == hash);
        row["fresh"] = json!(
            bound
                && row["checkedAtUnixMs"]
                    .as_u64()
                    .is_some_and(|at| at <= now && now - at < MAX_AGE_MS)
        );
        row["scope"] = json!("tested TCP path; declared topology is separate");
    }
    state["guard"] = optional_json(
        &root.join("egress-guard-state.json"),
        json!({"enabled":enabled(&config),"groups":[]}),
    )?;
    Ok(state)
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
        && !legacy_vpn_state_present()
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
#[cfg(not(windows))]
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
    #[cfg(windows)]
    return Err("Xray requires its owned Windows supervisor and child".into());
    #[cfg(not(windows))]
    {
        let config: Value =
            serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
        if enabled(&config) {
            return Err("guarded Xray requires its owned supervisor".into());
        }
        let job = checked(
            Path::new("/bin/launchctl"),
            &["print", &format!("gui/{}/{LABEL}", uid())],
            None,
            3,
        )?;
        let pid = job
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("pid = ")
                    .and_then(|v| v.parse::<u32>().ok())
            })
            .filter(|v| *v > 1)
            .ok_or("Xray launchd process is not observed")?;
        let process = process_status(pid)?;
        let record = process_record(&process).ok_or("Xray process identity is not observed")?;
        if record.0 != pid || record.2 != uid() || record.3 != "xray" {
            return Err("launchd process is not the owned Xray engine".into());
        }
        Ok(pid)
    }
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
pub(super) fn reconcile(root: &Path) -> Result<Value> {
    finish_reconcile(root, reconcile_inner(root))
}
fn reconcile_inner(root: &Path) -> Result<Value> {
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
    let mut grants = serde_json::Map::new();
    let mut rows = Vec::new();
    let mut refreshed = std::collections::BTreeSet::new();
    for group in policy
        .groups
        .iter()
        .filter(|g| g.enabled && g.egress_guard.is_some())
    {
        let guard = group.egress_guard.as_ref().ok_or("guard disappeared")?;
        let group_tag = bez_platform::policy::site_rules::site_group_tag(group);
        let selected = if matches!(desktop.selected_endpoint.as_str(), "auto" | "auto-maxspeed") {
            autoheal::selected_route(root, &group_tag).ok().flatten()
        } else {
            Some(desktop.selected_endpoint.clone())
        };
        let selected = selected.filter(|tag| {
            tag != bez_platform::policy::system_route::TAG
                || (group
                    .selection
                    .as_ref()
                    .is_some_and(|selection| selection.allow_system)
                    && system_route_allowed(root))
        });
        let mut observed = None;
        if network_key != "unknown" {
            if let Some(endpoint) = selected
                .as_ref()
                .filter(|endpoint| nodes.contains_key(*endpoint))
            {
                observed = observation(
                    root,
                    endpoint,
                    &config,
                    &revision,
                    network_key,
                    network["path"].as_str().unwrap_or(""),
                )?;
                let refresh = endpoint == bez_platform::policy::system_route::TAG
                    || observed.as_ref().is_none_or(|v| {
                        v.checked_at_unix_ms > now_ms()
                            || now_ms().saturating_sub(v.checked_at_unix_ms) > 60_000
                    });
                if refresh && refreshed.len() < 8 && refreshed.insert(endpoint.clone()) {
                    observed = probe_route(
                        root,
                        &revision,
                        network_key,
                        network["path"].as_str().unwrap_or(""),
                        endpoint,
                        nodes[endpoint],
                    )?;
                }
            }
        }
        let now = now_ms();
        let admission = guard_admission(observed.as_ref(), guard, now);
        let (state, reason) = match admission {
            egress::Admission::Allowed => ("allowed", "observed-egress-allowed"),
            egress::Admission::Denied => ("blocked", "observed-egress-denied"),
            egress::Admission::Unknown => ("blocked", "egress-unknown-or-stale"),
        };
        if admission == egress::Admission::Allowed {
            if let (Some(endpoint), Some(observed)) = (selected.as_ref(), observed.as_ref()) {
                grants.insert(format!("{GUARD_PREFIX}{}",group.id),json!({"outboundTag":endpoint,
     "checkedAtUnixMs":observed.checked_at_unix_ms,"expiresAtUnixMs":observed.checked_at_unix_ms.saturating_add(MAX_AGE_MS)}));
            }
        }
        rows.push(json!({"id":group.id,"state":state,"reason":reason,"route":selected,"observation":observed,
   "scope":"observed TCP egress; UDP blocked","denyCountries":guard.deny_countries,"denyIps":guard.deny_ips}));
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
}

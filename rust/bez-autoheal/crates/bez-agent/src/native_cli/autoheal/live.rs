//! Live macOS effects for scoped autoheal. The desktop scheduler is the sole
//! owner; this module has no timer, daemon restart or system network writer.
use super::*;
use bez_probes::SocksProbeExecutor;
use std::sync::{Arc, Mutex, OnceLock};

struct Context {
    identity: Identity,
    network: Value,
    config: Value,
    catalog: Option<crate::native_cli::route_catalog::BoundCatalog>,
    policy: Value,
    settings: Settings,
    groups: BTreeMap<String, Vec<String>>,
    nodes: BTreeMap<String, SocketAddr>,
    group_sockets: BTreeMap<String, SocketAddr>,
}
fn engine_pid() -> Result<u32> {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::job_running(&state_dir()?, "xray-supervisor")?
        .ok_or_else(|| "Xray supervisor is not observed".into());
    #[cfg(not(windows))]
    {
        let output = checked(
            Path::new("/bin/launchctl"),
            &["print", &format!("gui/{}/{LABEL}", uid())],
            None,
            3,
        )?;
        output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("pid = ")
                    .and_then(|value| value.parse::<u32>().ok())
            })
            .filter(|value| *value > 1)
            .ok_or_else(|| "Xray launchd process is not observed".into())
    }
}
fn context(root: &Path, manual: bool) -> Result<Context> {
    read_context(root, manual, false)
}
fn read_context(root: &Path, manual: bool, permit_pin: bool) -> Result<Context> {
    check_stop()?;
    let settings = Settings::read(root)?;
    if !settings.enabled && !manual {
        return Err("background checks are disabled".into());
    }
    let desktop = DesktopSnapshot::read(root)?;
    if !desktop.socks_listening {
        return Err("Xray is stopped".into());
    }
    if !permit_pin
        && !matches!(
            desktop.selected_endpoint.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        )
    {
        return Err("pinned endpoint is preserved".into());
    }
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let mut config: Value = serde_json::from_slice(&bytes)?;
    let catalog = crate::native_cli::route_catalog::load_bound(root, &config)?;
    let network = crate::web::current_network_context();
    let key = network["key"]
        .as_str()
        .filter(|v| !v.is_empty() && *v != "unknown")
        .ok_or("physical network identity is unknown")?;
    let path = network["path"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or("physical network path is unknown")?;
    let sites = configuration::merged_site_policy(root)?;
    let system_allowed = crate::native_cli::egress::system_route_allowed(root)
        && matches!(
            desktop.selected_endpoint.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        );
    let system_groups = sites
        .groups
        .iter()
        .filter(|group| {
            system_allowed
                && group.enabled
                && group
                    .selection
                    .is_some_and(|selection| selection.allow_system)
        })
        .map(bez_platform::policy::site_rules::site_group_tag)
        .collect::<BTreeSet<_>>();
    config = bez_platform::policy::system_route::planning_config(&config, &system_groups)?;
    let policy = json!({"sites":sites,"settings":settings,"systemRouteAllowed":system_allowed});
    let identity = Identity {
        config_revision: hash_bytes(&bytes),
        policy_revision: hash_bytes(&serde_json::to_vec(&policy)?),
        network_key: key.into(),
        network_path: path.into(),
        profile: desktop.profile,
        endpoint: desktop.selected_endpoint,
        process_id: engine_pid()?,
    };
    let mut groups = configured_groups(&config);
    groups.retain(|tag, _| {
        !sites.groups.iter().any(|group| {
            !group.enabled && bez_platform::policy::site_rules::site_group_tag(group) == *tag
        })
    });
    let mut nodes = bez_probes::xray_config::probe_map(&config)?;
    if !system_allowed {
        nodes.remove(bez_platform::policy::system_route::TAG);
    }
    let group_sockets = group_sockets(&config, &groups)?;
    Ok(Context {
        identity,
        network,
        config,
        catalog,
        policy,
        settings,
        groups,
        nodes,
        group_sockets,
    })
}

pub(super) fn quick_group_probe_plan() -> Result<Value> {
    platform_required()?;
    let root = state_dir()?;
    let ctx = read_context(&root, true, true)?;
    if ctx.groups.len() > 27 {
        return Err("quick check exceeds the bounded group plan".into());
    }
    let mut checks = Vec::new();
    for (group, allowed) in &ctx.groups {
        let policy = group_policy(&ctx.policy, group, &ctx.identity.endpoint)?;
        let observed = observe(&root, group);
        let active = observed
            .as_ref()
            .ok()
            .and_then(|v| v.effective_tag(None))
            .filter(|value| allowed.contains(value));
        let port = ctx.group_sockets.get(group).map(SocketAddr::port);
        let mut error = if active.is_none() {
            Some(
                observed
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "Xray did not confirm an active route in this group".into()),
            )
        } else if port.is_none() {
            Some("independent group SOCKS canary is missing".into())
        } else {
            None
        };
        if error.is_none() {
            if let Some(active) = active.as_deref() {
                let observed = crate::native_cli::egress::observation(
                    &root,
                    active,
                    &ctx.config,
                    &ctx.identity.config_revision,
                    &ctx.identity.network_key,
                    &ctx.identity.network_path,
                )
                .ok()
                .flatten();
                let sample = egress_sample(active, observed.as_ref());
                if !service_probe_admitted(&sample, &policy, true) {
                    error=Some("Проверка защищённого сервиса пропущена: выход не подтверждён или страна запрещена".into());
                }
            }
        }
        let service = policy.service.as_ref().filter(|_| error.is_none());
        let reach = error.is_none().then_some(policy.witness.url.as_str());
        checks.push(json!({
            "group":group,"active":active,"proxyPort":port,"error":error,
            "strategy":match policy.strategy{Strategy::MaxSpeed=>"maxspeed",Strategy::LeastPing=>"leastping",Strategy::Balanced=>"balanced"},
            "maxLatencyMs":policy.max_latency_ms,"minSpeedMbps":policy.min_speed_mbps,
            "selectionMode":if policy.sticky {"sticky"} else {"adaptive"},"allowSystem":policy.allow_system,"egressGuard":policy.egress_guard,
            "reachUrl":reach,"reachCodes":policy.witness.accepted_statuses,
            "checkUrl":service.map(|value|&value.url),
            "checkCodes":service.map(|value|&value.accepted_statuses),
        }));
    }
    if !matches!(
        ctx.identity.endpoint.as_str(),
        "auto" | "auto-maxspeed" | "auto-balanced"
    ) {
        let endpoint = &ctx.identity.endpoint;
        let port = ctx.nodes.get(endpoint).map(SocketAddr::port);
        checks.push(json!({
            "group":"manual","active":endpoint,"proxyPort":port,
            "error":port.is_none().then_some("selected endpoint has no independent SOCKS canary"),
            "strategy":"leastping","maxLatencyMs":null,"minSpeedMbps":null,
            "reachUrl":bez_probes::macos_plan::AUTO_NEUTRAL_URL,"reachCodes":[204],
            "checkUrl":null,"checkCodes":null,
        }));
    }
    let current = read_context(&root, true, true).is_ok_and(|value| value.identity == ctx.identity);
    Ok(
        json!({"configRevision":ctx.identity.config_revision,"network":ctx.network,"checks":checks,
        "contextChanged":!current,"checkedAtUnixMs":now_ms()}),
    )
}

fn group_sockets(
    config: &Value,
    groups: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, SocketAddr>> {
    let inbounds = config["inbounds"]
        .as_array()
        .ok_or("inbounds are missing")?;
    let rules = config["routing"]["rules"]
        .as_array()
        .ok_or("routing rules are missing")?;
    let mut result = BTreeMap::new();
    for group in groups.keys() {
        if !valid_label(group) {
            return Err("invalid selector group".into());
        }
        let tag = format!("bez-canary-{group}");
        let matches: Vec<_> = inbounds
            .iter()
            .filter(|value| value["tag"] == tag)
            .collect();
        if matches.len() != 1 {
            continue;
        }
        let inbound = matches[0];
        let Some(port) = inbound["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0)
        else {
            continue;
        };
        let selected: Vec<_> = rules
            .iter()
            .filter(|r| {
                r["inboundTag"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|v| v == &tag))
            })
            .collect();
        if inbound["listen"] != "127.0.0.1"
            || inbound["protocol"] != "socks"
            || inbound["settings"]["auth"] != "noauth"
            || inbounds
                .iter()
                .filter(|v| v["port"].as_u64() == Some(u64::from(port)))
                .count()
                != 1
            || selected.len() != 1
        {
            continue;
        }
        let rule = selected[0];
        if rule["type"] != "field"
            || rule["balancerTag"] != *group
            || rule["inboundTag"].as_array().map(Vec::len) != Some(1)
            || rule.as_object().is_none_or(|o| {
                o.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "type" | "ruleTag" | "inboundTag" | "balancerTag"
                    )
                })
            })
        {
            continue;
        }
        result.insert(group.clone(), SocketAddr::from(([127, 0, 0, 1], port)));
    }
    Ok(result)
}
pub(super) fn observe(root: &Path, group: &str) -> Result<SelectorObservation> {
    if !valid_label(group) {
        return Err("invalid selector group".into());
    }
    let output = checked(
        &engine_binary(root),
        &[
            "api",
            "bi",
            "--server=127.0.0.1:28111",
            "--timeout=2",
            group,
        ],
        None,
        3,
    )?;
    parse_observation(&output)
}
fn apply(root: &Path, ctx: &Context, group: &str, target: Option<&str>) -> Result<()> {
    if !valid_label(group)
        || !ctx.groups.contains_key(group)
        || target.is_some_and(|value| {
            !valid_label(value) || !ctx.groups[group].contains(&value.to_owned())
        })
    {
        return Err("selector mutation is outside its configured scope".into());
    }
    check_stop()?;
    checked(
        &engine_binary(root),
        &[
            "api",
            "bo",
            "--server=127.0.0.1:28111",
            "--timeout=2",
            "-b",
            group,
            target.unwrap_or("-r"),
        ],
        None,
        3,
    )?;
    Ok(())
}
pub(in crate::native_cli) fn block_on<F: std::future::Future>(future: F) -> Result<F::Output> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future))
}
fn witness(executor: &SocksProbeExecutor, endpoint: &str, policy: &GroupPolicy) -> bool {
    block_on(async {
        let first = executor
            .probe_http(endpoint, &policy.witness.url, 6_000)
            .await;
        if !first.is_ok_and(|(code, _)| policy.witness.accepted_statuses.contains(&code)) {
            return false;
        }
        if let Some(service) = &policy.service {
            if service.url != policy.witness.url {
                return executor
                    .probe_http(endpoint, &service.url, 6_000)
                    .await
                    .is_ok_and(|(code, _)| service.accepted_statuses.contains(&code));
            }
        }
        true
    })
    .unwrap_or(false)
}
struct Effects<'a> {
    root: &'a Path,
    ctx: &'a Context,
    manual: bool,
    guard: &'a dyn Fn() -> bool,
}
impl SelectionEffects for Effects<'_> {
    fn admitted(&mut self) -> bool {
        (self.guard)()
    }
    fn context_valid(&mut self, expected: &Identity) -> Result<bool> {
        Ok(context(self.root, self.manual).is_ok_and(|next| next.identity == *expected))
    }
    fn observe(&mut self, group: &str) -> Result<SelectorObservation> {
        observe(self.root, group)
    }
    fn apply(&mut self, group: &str, target: Option<&str>) -> Result<()> {
        apply(self.root, self.ctx, group, target)
    }
    fn group_reachable(&mut self, group: &str) -> Result<bool> {
        let socket = self
            .ctx
            .group_sockets
            .get(group)
            .ok_or("independent group canary is missing")?;
        let executor = SocksProbeExecutor::new(BTreeMap::from([(group.to_owned(), *socket)]))?;
        let policy = group_policy(&self.ctx.policy, group, &self.ctx.identity.endpoint)?;
        let Some(target) = observe(self.root, group)?.effective_tag(None) else {
            return Ok(false);
        };
        if !self
            .ctx
            .groups
            .get(group)
            .is_some_and(|allowed| allowed.contains(&target))
            || !refresh_service_admission(self.root, self.ctx, &policy, &target)?
        {
            return Ok(false);
        }
        Ok(witness(&executor, group, &policy))
    }
    fn save_pending(&mut self, pending: &Pending) -> Result<()> {
        atomic_write(&self.root.join(JOURNAL), &serde_json::to_vec(pending)?)
    }
    fn save_last_good(&mut self, pending: &Pending) -> Result<()> {
        save_last_good(self.root, self.ctx, pending)
    }
    fn clear_pending(&mut self) -> Result<()> {
        remove_if_exists(&self.root.join(JOURNAL))?;
        File::open(self.root)?.sync_all()?;
        Ok(())
    }
    fn archive_pending(&mut self, pending: &Pending) -> Result<()> {
        atomic_write(
            &self.root.join("native-autoheal-superseded.json"),
            &serde_json::to_vec(pending)?,
        )?;
        self.clear_pending()
    }
}
fn route_revision(ctx: &Context, endpoint: &str) -> Option<String> {
    ctx.config["outbounds"]
        .as_array()?
        .iter()
        .find(|value| value["tag"] == endpoint)
        .and_then(|value| serde_json::to_vec(value).ok())
        .map(|bytes| hash_bytes(&bytes))
}
fn last_good_key(ctx: &Context, group: &str) -> String {
    hash_bytes(
        format!(
            "{}\n{}\n{}\n{group}",
            ctx.identity.network_key, ctx.identity.network_path, ctx.identity.profile
        )
        .as_bytes(),
    )
}
fn last_good_store(root: &Path) -> Result<Value> {
    let path = root.join(LAST_GOOD);
    if !path.exists() {
        return Ok(json!({"schema":"bez.native.autoheal.last-good.v1","groups":{}}));
    }
    let value: Value = serde_json::from_slice(&read_file(&path, 256 * 1024, true)?)?;
    if value["schema"] != "bez.native.autoheal.last-good.v1" || !value["groups"].is_object() {
        return Err("invalid last-good receipt".into());
    }
    Ok(value)
}
fn save_last_good(root: &Path, ctx: &Context, pending: &Pending) -> Result<()> {
    let mut store = last_good_store(root)?;
    let key = last_good_key(ctx, &pending.group);
    store["groups"][key] = json!({"group":pending.group,"endpoint":pending.target,
        "networkKey":ctx.identity.network_key,"networkPath":ctx.identity.network_path,"profile":ctx.identity.profile,
        "policyRevision":ctx.identity.policy_revision,"routeRevision":route_revision(ctx,&pending.target),
        "verifiedAtUnixMs":now_ms()});
    // A bounded audit cache is sufficient; none of these records substitutes
    // for the fresh candidate witness required by every selection.
    let groups = store["groups"]
        .as_object_mut()
        .ok_or("invalid last-good records")?;
    while groups.len() > 128 {
        let oldest = groups
            .iter()
            .min_by_key(|(_, value)| value["verifiedAtUnixMs"].as_u64().unwrap_or(0))
            .map(|(key, _)| key.clone())
            .ok_or("empty receipt map")?;
        groups.remove(&oldest);
    }
    atomic_write(&root.join(LAST_GOOD), &serde_json::to_vec(&store)?)
}
fn last_good(root: &Path, ctx: &Context, group: &str) -> Option<String> {
    let store = last_good_store(root).ok()?;
    let row = &store["groups"][last_good_key(ctx, group)];
    let endpoint = row["endpoint"].as_str()?;
    if !ctx.groups.get(group)?.contains(&endpoint.into())
        || row["policyRevision"] != ctx.identity.policy_revision
        || row["routeRevision"].as_str() != route_revision(ctx, endpoint).as_deref()
        || now_ms().saturating_sub(row["verifiedAtUnixMs"].as_u64()?) > 7 * 24 * 3600 * 1000
    {
        return None;
    }
    Some(endpoint.into())
}
struct Memory {
    identity: Option<Identity>,
    reducer: reducer::ReducerState,
    turn: usize,
}
fn memory() -> &'static Mutex<Memory> {
    static MEMORY: OnceLock<Mutex<Memory>> = OnceLock::new();
    MEMORY.get_or_init(|| {
        Mutex::new(Memory {
            identity: None,
            reducer: reducer::ReducerState::new(Generation(0), 600_000, 600_000),
            turn: 0,
        })
    })
}
struct GroupRound {
    group: String,
    observed: SelectorObservation,
    active: Option<String>,
    pending_candidate: Option<String>,
    policy: GroupPolicy,
    endpoints: Vec<String>,
}
fn prepare_group_round(
    ctx: &Context,
    round: &Value,
    group: &str,
    observed: SelectorObservation,
    remembered: Option<String>,
    vote: Option<String>,
    turn: usize,
) -> Result<GroupRound> {
    let allowed = ctx
        .groups
        .get(group)
        .ok_or("selector group is unavailable")?;
    let active = observed_active(&observed, allowed)?;
    let pending_candidate = vote.clone();
    let endpoints = shortlist(ctx, round, group, active.as_deref(), remembered, vote, turn);
    let policy = group_policy(&ctx.policy, group, &ctx.identity.endpoint)?;
    Ok(GroupRound {
        group: group.into(),
        observed,
        active,
        pending_candidate,
        policy,
        endpoints,
    })
}
type ProbeKey = (String, String);
#[derive(Clone, Debug)]
struct Measurement {
    code: Option<u16>,
    latency: Option<u32>,
    checked: u64,
}
fn shortlist(
    ctx: &Context,
    round: &Value,
    group: &str,
    active: Option<&str>,
    remembered: Option<String>,
    vote: Option<String>,
    turn: usize,
) -> Vec<String> {
    let allowed = &ctx.groups[group];
    let mut order = allowed
        .iter()
        .filter(|id| Some(id.as_str()) != active)
        .cloned()
        .collect::<Vec<_>>();
    let rows = round["results"].as_array();
    let quality = |id: &str| {
        rows.and_then(|rows| rows.iter().find(|v| v["endpoint"] == id))
            .map(|v| {
                (
                    v["reachable"] != true,
                    v["latencyMs"].as_u64().unwrap_or(u64::MAX),
                )
            })
            .unwrap_or((true, u64::MAX))
    };
    let policy = group_policy(&ctx.policy, group, &ctx.identity.endpoint).ok();
    let preferred = policy.as_ref().and_then(|p| p.country);
    let sticky = policy.as_ref().is_some_and(|p| p.sticky);
    order.sort_by_key(|id| {
        (
            sticky
                && !active.is_some_and(|current| {
                    ctx.catalog
                        .as_ref()
                        .is_some_and(|catalog| catalog.may_share_exit(current, id))
                }),
            preferred.is_some_and(|cc| {
                let declared = match &ctx.catalog {
                    Some(catalog) => catalog
                        .declared_country(id)
                        .and_then(|value| {
                            country::ExitCountry::parse(&value.to_ascii_lowercase()).ok()
                        })
                        .filter(|cc| cc.is_real()),
                    None => country::known_exit_country(id),
                };
                declared != Some(cc)
            }),
            quality(id),
            id.clone(),
        )
    });
    let mut endpoints = active.into_iter().map(str::to_owned).collect::<Vec<_>>();
    for id in vote
        .into_iter()
        .chain(remembered)
        .chain(
            allowed
                .iter()
                .find(|tag| tag.as_str() == bez_platform::policy::system_route::TAG)
                .cloned(),
        )
        .chain(order.iter().take(2).cloned())
        .chain(order.get(turn % order.len().max(1)).cloned())
    {
        if allowed.contains(&id) && !endpoints.contains(&id) {
            endpoints.push(id);
        }
    }
    endpoints.truncate(5);
    endpoints
}
fn probe_queries(
    ctx: &Context,
    groups: &[GroupRound],
    egress: &BTreeMap<String, crate::native_cli::egress::EgressObservation>,
) -> Result<BTreeMap<ProbeKey, Measurement>> {
    let mut queries = BTreeSet::new();
    for group in groups {
        for endpoint in &group.endpoints {
            if !ctx.nodes.contains_key(endpoint)
                || !service_probe_admitted(
                    &egress_sample(endpoint, egress.get(endpoint)),
                    &group.policy,
                    group.active.as_deref() == Some(endpoint.as_str()),
                )
            {
                continue;
            }
            queries.insert((endpoint.clone(), group.policy.witness.url.clone()));
            if let Some(service) = &group.policy.service {
                queries.insert((endpoint.clone(), service.url.clone()));
            }
        }
    }
    if queries.len() > MAX_SAMPLES {
        return Err("diagnostic scope exceeds the bounded probe plan".into());
    }
    let executor = SocksProbeExecutor::new(ctx.nodes.clone())?;
    block_on(async {
        let gate = Arc::new(tokio::sync::Semaphore::new(4));
        let mut tasks = tokio::task::JoinSet::new();
        for (endpoint, url) in queries {
            let executor = executor.clone();
            let gate = Arc::clone(&gate);
            tasks.spawn(async move {
                let _permit = gate.acquire_owned().await.ok();
                let result = executor.probe_http(&endpoint, &url, 6_000).await;
                let (code, latency) = result
                    .map(|(code, latency)| (Some(code), Some(latency)))
                    .unwrap_or((None, None));
                (
                    (endpoint, url),
                    Measurement {
                        code,
                        latency,
                        checked: now_ms(),
                    },
                )
            });
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let mut output = BTreeMap::new();
        while !tasks.is_empty() {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(Ok((key, value)))) => {
                    output.insert(key, value);
                }
                Ok(Some(Err(_))) => {}
                _ => break,
            }
        }
        tasks.abort_all();
        output
    })
}
fn samples_for(group: &GroupRound, measurements: &BTreeMap<ProbeKey, Measurement>) -> Vec<Sample> {
    group
        .endpoints
        .iter()
        .filter_map(|endpoint| {
            let first = measurements.get(&(endpoint.clone(), group.policy.witness.url.clone()))?;
            let primary = first
                .code
                .is_some_and(|code| group.policy.witness.accepted_statuses.contains(&code));
            let service = group.policy.service.as_ref().and_then(|policy| {
                measurements
                    .get(&(endpoint.clone(), policy.url.clone()))
                    .map(|m| (policy, m))
            });
            if group.policy.service.is_some() && service.is_none() {
                return None;
            }
            let healthy = primary
                && service.is_none_or(|(policy, m)| {
                    m.code
                        .is_some_and(|code| policy.accepted_statuses.contains(&code))
                });
            Some(Sample {
                group: group.group.clone(),
                strategy: match group.policy.strategy {
                    Strategy::LeastPing => "leastping",
                    Strategy::MaxSpeed => "maxspeed",
                    Strategy::Balanced => "balanced",
                }
                .into(),
                endpoint: endpoint.clone(),
                reachable: healthy,
                http_code: first.code,
                latency_ms: primary.then_some(first.latency).flatten(),
                service_latency_ms: service.and_then(|(policy, m)| {
                    m.code
                        .is_some_and(|code| policy.accepted_statuses.contains(&code))
                        .then_some(m.latency)
                        .flatten()
                }),
                checked_at_unix_ms: first
                    .checked
                    .max(service.map(|(_, m)| m.checked).unwrap_or(0)),
                ..Default::default()
            })
        })
        .collect()
}
fn measured_egress(
    root: &Path,
    ctx: &Context,
    groups: &[GroupRound],
    deadline: Instant,
) -> BTreeMap<String, crate::native_cli::egress::EgressObservation> {
    let guarded = groups
        .iter()
        .filter(|group| {
            group.policy.sticky || group.policy.egress_guard.is_some() || group.policy.allow_system
        })
        .collect::<Vec<_>>();
    let mut order = Vec::new();
    for group in &guarded {
        if let Some(active) = &group.active {
            order.push(active.clone());
        }
    }
    if guarded.iter().any(|group| {
        group
            .endpoints
            .iter()
            .any(|tag| tag == bez_platform::policy::system_route::TAG)
    }) {
        order.push(bez_platform::policy::system_route::TAG.to_owned());
    }
    for group in &guarded {
        order.extend(group.endpoints.iter().cloned());
    }
    let started = Instant::now();
    let mut seen = BTreeSet::new();
    let mut observed = BTreeMap::new();
    for endpoint in order
        .into_iter()
        .filter(|endpoint| seen.insert(endpoint.clone()))
        .take(8)
    {
        if started.elapsed() >= Duration::from_secs(24)
            || Instant::now() + Duration::from_secs(40) >= deadline
        {
            break;
        }
        let Some(socket) = ctx.nodes.get(&endpoint) else {
            continue;
        };
        if let Ok(Some(value)) = crate::native_cli::egress::probe_route(
            root,
            &ctx.identity.config_revision,
            &ctx.identity.network_key,
            &ctx.identity.network_path,
            &endpoint,
            *socket,
        ) {
            observed.insert(endpoint, value);
        }
    }
    observed
}
fn egress_sample(
    endpoint: &str,
    observed: Option<&crate::native_cli::egress::EgressObservation>,
) -> Sample {
    Sample {
        endpoint: endpoint.to_owned(),
        egress_ip: observed.map(|value| value.ip),
        egress_country: observed.map(|value| value.country.clone()),
        egress_checked_at_unix_ms: observed.map(|value| value.checked_at_unix_ms),
        ..Sample::default()
    }
}
fn refresh_service_admission(
    root: &Path,
    ctx: &Context,
    policy: &GroupPolicy,
    endpoint: &str,
) -> Result<bool> {
    let system = endpoint == bez_platform::policy::system_route::TAG;
    if system && !crate::native_cli::egress::system_route_allowed(root) {
        return Ok(false);
    }
    if policy.egress_guard.is_none() && !system {
        return Ok(true);
    }
    let Some(socket) = ctx.nodes.get(endpoint) else {
        return Ok(false);
    };
    let observed = crate::native_cli::egress::probe_route(
        root,
        &ctx.identity.config_revision,
        &ctx.identity.network_key,
        &ctx.identity.network_path,
        endpoint,
        *socket,
    )
    .ok()
    .flatten();
    Ok(service_probe_admitted(
        &egress_sample(endpoint, observed.as_ref()),
        policy,
        false,
    ))
}
fn attach_catalog(ctx: &Context, samples: &mut [Sample]) {
    for sample in samples {
        sample.route_catalog_present = ctx.catalog.is_some();
        sample.declared_exit_country = ctx
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.declared_country(&sample.endpoint))
            .map(str::to_owned);
    }
}
fn attach_egress(
    samples: &mut [Sample],
    observations: &BTreeMap<String, crate::native_cli::egress::EgressObservation>,
) {
    for sample in samples {
        if let Some(value) = observations.get(&sample.endpoint) {
            sample.egress_ip = Some(value.ip);
            sample.egress_country = Some(value.country.clone());
            sample.egress_checked_at_unix_ms = Some(value.checked_at_unix_ms);
        }
    }
}
fn needs_sticky_override(group: &GroupRound, samples: &[Sample]) -> Option<String> {
    if !group.policy.sticky || group.observed.override_tag.is_some() {
        return None;
    }
    let active = group.active.as_ref()?;
    samples
        .iter()
        .find(|row| &row.endpoint == active)
        .filter(|row| {
            row.reachable
                && egress_admitted(row, &group.policy)
                && quality(row, &group.policy) != Quality::Fail
        })
        .map(|_| active.clone())
}
fn clear_interrupted_sticky_vote(
    state: &mut reducer::ReducerState,
    group: &GroupRound,
    samples: &[Sample],
) {
    if !group.policy.sticky {
        return;
    }
    let failed = group
        .active
        .as_ref()
        .and_then(|active| samples.iter().find(|row| &row.endpoint == active))
        .is_some_and(|row| quality(row, &group.policy) == Quality::Fail);
    if !failed {
        if let Some(entry) = state.groups.get_mut(&group.group) {
            entry.vote = None;
        }
    }
}

fn reserve_speed(root: &Path, count: usize, expected: &Settings) -> Result<bool> {
    let _lock = RuntimeLock::acquire(root)?;
    let settings = Settings::read(root)?;
    if settings != *expected {
        return Ok(false);
    }
    let raw = optional_json(&root.join("auto-speed-budget.json"), json!([]))?;
    let plan = budget_plan(
        &raw,
        now_ms() as f64 / 1000.0,
        settings.speed_limit_mib_per_hour,
        count,
    )?;
    if plan.admitted {
        atomic_write(
            &root.join("auto-speed-budget.json"),
            &serde_json::to_vec(&plan.attempts)?,
        )?;
    }
    Ok(plan.admitted)
}
#[derive(Clone, Debug)]
struct SpeedMeasurement {
    http_code: Option<u16>,
    downloaded_bytes: Option<u64>,
    first_byte_ms: Option<f64>,
    total_ms: Option<f64>,
    speed_mbps: Option<f64>,
    curl_status: i32,
}
fn decode_speed_result(result: ProcessResult, expected_bytes: u64) -> SpeedMeasurement {
    let fields = result.stdout.split_whitespace().collect::<Vec<_>>();
    let field = |index: usize| fields.get(index).copied();
    let code = field(0)
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|v| (100..=599).contains(v));
    let first = field(1)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let total = field(2)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let bytes = field(3).and_then(|v| v.parse::<u64>().ok());
    let rate = if result.status == 0
        && fields.len() == 4
        && code == Some(200)
        && bytes == Some(expected_bytes)
    {
        first.zip(total).and_then(|(first, total)| {
            if first <= 0.0 || total <= first {
                return None;
            }
            let rate = expected_bytes as f64 * 8.0 / ((total - first) * 1_000_000.0);
            (rate.is_finite() && rate > 0.0 && rate <= 100_000.0).then_some(rate)
        })
    } else {
        None
    };
    SpeedMeasurement {
        http_code: code,
        downloaded_bytes: bytes,
        first_byte_ms: first.map(|v| v * 1000.0),
        total_ms: total.map(|v| v * 1000.0),
        speed_mbps: rate,
        curl_status: result.status,
    }
}
fn download_speed(socket: SocketAddr, bytes: u64) -> Result<SpeedMeasurement> {
    if !matches!(bytes, SPEED_BYTES | 4_194_304) {
        return Err("invalid speed probe size".into());
    }
    let size = bytes.to_string();
    let socket = socket.to_string();
    let url = format!("https://speed.cloudflare.com/__down?bytes={size}");
    let result = run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--noproxy",
            "",
            "--socks5-hostname",
            &socket,
            "--silent",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--max-filesize",
            &size,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_starttransfer} %{time_total} %{size_download}",
            &url,
        ],
        None,
        9,
    )?;
    Ok(decode_speed_result(result, bytes))
}
fn vpn_throughput_candidate(endpoint: &str) -> bool {
    endpoint != "bez-system"
}

fn speed_sample(root: &Path, ctx: &Context, endpoint: &str) -> Option<f64> {
    if !vpn_throughput_candidate(endpoint) {
        return None;
    }
    check_stop().ok()?;
    if hash_bytes(&read_file(&root.join("config.json"), MAX_FILE, false).ok()?)
        != ctx.identity.config_revision
    {
        return None;
    }
    download_speed(*ctx.nodes.get(endpoint)?, SPEED_BYTES)
        .ok()?
        .speed_mbps
}

struct DiagnosticContext {
    identity: Identity,
    network: Value,
    settings: Settings,
    socket: SocketAddr,
}
fn diagnostic_context(root: &Path, endpoint: &str) -> Result<DiagnosticContext> {
    check_stop()?;
    let desktop = DesktopSnapshot::read(root)?;
    if !desktop.socks_listening {
        return Err("Xray is stopped".into());
    }
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let config: Value = serde_json::from_slice(&bytes)?;
    let socket = *bez_probes::xray_config::probe_map(&config)?
        .get(endpoint)
        .ok_or("endpoint has no independent SOCKS probe")?;
    let network = crate::web::current_network_context();
    let key = network["key"]
        .as_str()
        .filter(|v| !v.is_empty() && *v != "unknown")
        .ok_or("physical network identity is unknown")?;
    let path = network["path"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or("physical network path is unknown")?;
    let settings = Settings::read(root)?;
    let identity = Identity {
        config_revision: hash_bytes(&bytes),
        policy_revision: hash_bytes(&serde_json::to_vec(&settings)?),
        network_key: key.into(),
        network_path: path.into(),
        profile: desktop.profile,
        endpoint: desktop.selected_endpoint,
        process_id: engine_pid()?,
    };
    Ok(DiagnosticContext {
        identity,
        network,
        settings,
        socket,
    })
}
pub(super) fn diagnostic_speed(endpoint: &str) -> Result<Value> {
    platform_required()?;
    if !valid_label(endpoint) {
        return Err("invalid speed probe endpoint".into());
    }
    let root = state_dir()?;
    let ctx = diagnostic_context(&root, endpoint)?;
    let started = now_ms();
    let base = |status: &str| {
        json!({
            "endpoint":endpoint,"strategy":"maxspeed","status":status,"speedProbeStatus":status,
            "speedMbps":null,"speedProbeBytes":null,"checkedAtUnixMs":started,"finishedAtUnixMs":now_ms(),
            "network":ctx.network,"configRevision":ctx.identity.config_revision,"changed":false,
        })
    };
    if !vpn_throughput_candidate(endpoint) {
        let mut result = base("not-applicable");
        result["detail"] = json!("Системный выход не измеряется как VPN-маршрут");
        return Ok(result);
    }
    // The existing ledger records one timestamp per MiB. Reserve all four units
    // under the shared command lock before starting any transfer.
    if !reserve_speed(&root, 4, &ctx.settings)? {
        let mut result = base("budget-limited");
        result["detail"] =
            json!("Лимит трафика проверки скорости исчерпан или настройки изменились");
        return Ok(result);
    }
    if !diagnostic_context(&root, endpoint).is_ok_and(|next| next.identity == ctx.identity) {
        return Ok(base("superseded"));
    }
    let measured = download_speed(ctx.socket, 4_194_304)?;
    let still_current =
        diagnostic_context(&root, endpoint).is_ok_and(|next| next.identity == ctx.identity);
    let status = if !still_current {
        "superseded"
    } else if measured.speed_mbps.is_some() {
        "measured"
    } else {
        "failed"
    };
    let mut result = base(status);
    result["httpCode"] = json!(measured.http_code);
    result["downloadedBytes"] = json!(measured.downloaded_bytes);
    result["speedFirstByteMs"] = json!(measured.first_byte_ms);
    result["speedTotalMs"] = json!(measured.total_ms);
    result["curlStatus"] = json!(measured.curl_status);
    if still_current {
        result["speedMbps"] = json!(measured.speed_mbps);
        result["speedProbeBytes"] = json!(measured.speed_mbps.map(|_| 4_194_304u64));
    }
    Ok(result)
}

fn speed_retry_candidate(
    group: &GroupRound,
    samples: &[Sample],
    candidates: &[usize],
    first: usize,
    turn: usize,
) -> Option<usize> {
    let active = samples
        .iter()
        .find(|row| group.active.as_deref() == Some(row.endpoint.as_str()))?;
    if !group.policy.sticky
        || quality(active, &group.policy) != Quality::Fail
        || quality(samples.get(first)?, &group.policy) == Quality::Pass
    {
        return None;
    }
    let alternatives = candidates
        .iter()
        .copied()
        .filter(|index| *index != first)
        .filter(|index| {
            samples.get(*index).is_some_and(|row| {
                row.reachable
                    && candidate_admitted(row, &group.policy)
                    && group.policy.max_latency_ms.is_none_or(|maximum| {
                        row.service_latency_ms
                            .or(row.latency_ms)
                            .is_some_and(|latency| f64::from(latency) <= maximum)
                    })
            })
        })
        .collect::<Vec<_>>();
    if alternatives.is_empty() {
        return None;
    }
    // A confirmed replacement must be measured again in the next round.
    // Otherwise rotate this extra slot so a slow preferred exit cannot starve
    // every other IP while the current exit already fails its quality limits.
    alternatives
        .iter()
        .copied()
        .find(|index| group.pending_candidate.as_deref() == Some(samples[*index].endpoint.as_str()))
        .or_else(|| Some(alternatives[turn % alternatives.len()]))
}
fn measure_speeds(
    root: &Path,
    ctx: &Context,
    group: &GroupRound,
    samples: &mut [Sample],
    turn: usize,
    remaining: &mut usize,
    deadline: Instant,
) -> Result<()> {
    measure_speeds_with(
        group,
        samples,
        turn,
        remaining,
        |count| Instant::now() + Duration::from_secs(11 * count as u64) < deadline,
        |count| reserve_speed(root, count, &ctx.settings),
        |endpoint| speed_sample(root, ctx, endpoint),
    )
}
fn measure_speeds_with(
    group: &GroupRound,
    samples: &mut [Sample],
    turn: usize,
    remaining: &mut usize,
    mut time_left: impl FnMut(usize) -> bool,
    mut reserve: impl FnMut(usize) -> Result<bool>,
    mut measure: impl FnMut(&str) -> Option<f64>,
) -> Result<()> {
    if !needs_speed_probe(group, samples) || *remaining == 0 || !time_left((*remaining).min(2)) {
        return Ok(());
    }
    if group.active.is_none() {
        let mut candidates = samples
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                vpn_throughput_candidate(&row.endpoint)
                    && row.reachable
                    && candidate_admitted(row, &group.policy)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        candidates.sort_by_key(|index| {
            (
                group
                    .policy
                    .country
                    .is_some_and(|cc| sample_country(&samples[*index]) != Some(cc)),
                samples[*index]
                    .service_latency_ms
                    .or(samples[*index].latency_ms)
                    .unwrap_or(u32::MAX),
            )
        });
        candidates.truncate((*remaining).min(2));
        if candidates.is_empty() || candidates.len() > *remaining || !reserve(candidates.len())? {
            return Ok(());
        }
        *remaining -= candidates.len();
        for index in candidates {
            samples[index].speed_mbps = measure(&samples[index].endpoint);
            samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
        }
        return Ok(());
    }
    let Some(active) = samples
        .iter()
        .position(|row| group.active.as_deref() == Some(row.endpoint.as_str()) && row.reachable)
    else {
        return Ok(());
    };
    let mut candidates = samples
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            group.active.as_deref() != Some(row.endpoint.as_str())
                && vpn_throughput_candidate(&row.endpoint)
                && row.reachable
                && candidate_admitted(row, &group.policy)
        })
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let active_ip = fresh_egress_ip(&samples[active], now_ms());
    candidates.sort_by_key(|i| {
        (
            group.policy.sticky
                && active_ip.is_some()
                && fresh_egress_ip(&samples[*i], now_ms()) != active_ip,
            group
                .policy
                .country
                .is_some_and(|cc| sample_country(&samples[*i]) != Some(cc)),
            samples[*i]
                .service_latency_ms
                .or(samples[*i].latency_ms)
                .unwrap_or(u32::MAX),
        )
    });
    if candidates.is_empty() || *remaining == 1 {
        if reserve(1)? {
            samples[active].speed_mbps = measure(&samples[active].endpoint);
            samples[active].speed_probe_bytes = samples[active].speed_mbps.map(|_| SPEED_BYTES);
            *remaining -= 1;
        }
        return Ok(());
    }
    let candidate = candidates[if group.policy.sticky {
        0
    } else {
        turn % candidates.len()
    }];
    if !reserve(2)? {
        return Ok(());
    }
    *remaining -= 2;
    for index in [active, candidate] {
        samples[index].speed_mbps = measure(&samples[index].endpoint);
        samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
    }
    if *remaining > 0 && time_left(1) {
        if let Some(index) = speed_retry_candidate(group, samples, &candidates, candidate, turn) {
            if reserve(1)? {
                *remaining -= 1;
                samples[index].speed_mbps = measure(&samples[index].endpoint);
                samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
            }
        }
    }
    Ok(())
}
fn needs_speed_probe(group: &GroupRound, samples: &[Sample]) -> bool {
    (matches!(
        group.policy.strategy,
        Strategy::MaxSpeed | Strategy::Balanced
    ) || group.policy.min_speed_mbps.is_some())
        && match group.active.as_deref() {
            Some(active) => samples.iter().any(|row| {
                row.endpoint == active && vpn_throughput_candidate(active) && row.reachable
            }),
            None => samples.iter().any(|row| {
                vpn_throughput_candidate(&row.endpoint)
                    && row.reachable
                    && candidate_admitted(row, &group.policy)
            }),
        }
}
/// Keep one measurement for each selected group before spending the remaining
/// bounded budget on comparisons or the existing sticky recovery retry.
fn measure_group_speeds(
    groups: &[GroupRound],
    grouped: &mut BTreeMap<String, Vec<Sample>>,
    mut remaining: usize,
    mut measure: impl FnMut(&GroupRound, &mut [Sample], &mut usize) -> Result<()>,
) -> Result<()> {
    let mut needed = Vec::with_capacity(groups.len());
    for group in groups {
        let samples = grouped
            .get(&group.group)
            .ok_or("group speed samples missing")?;
        needed.push(needs_speed_probe(group, samples));
    }
    for (index, group) in groups.iter().enumerate() {
        if !needed[index] || remaining == 0 {
            continue;
        }
        let reserved = needed[index + 1..]
            .iter()
            .filter(|needed| **needed)
            .count()
            .min(remaining - 1);
        let allocated = remaining - reserved;
        let mut allowance = allocated;
        let samples = grouped
            .get_mut(&group.group)
            .ok_or("group speed samples missing")?;
        measure(group, samples, &mut allowance)?;
        let spent = allocated
            .checked_sub(allowance)
            .ok_or("invalid speed probe accounting")?;
        remaining -= spent;
    }
    Ok(())
}
/// Initial guarded scopes are otherwise fail-closed until a later quality round.
/// Give their already planned, freshly admitted target the first ordinary slots;
/// existing route changes retain their order, confirmation rules and global cap.
fn prioritize_initial_guard_admission(
    planned: &mut [reducer::Effect],
    groups: &[GroupRound],
    samples: &BTreeMap<String, Vec<Sample>>,
) {
    planned.sort_by_cached_key(|effect| {
        let reducer::Effect::ConfirmRoute { group, target, .. } = effect else {
            return true;
        };
        !groups
            .iter()
            .find(|scope| scope.group == *group)
            .is_some_and(|scope| {
                scope.active.is_none()
                    && scope.policy.egress_guard.is_some()
                    && samples.get(group).is_some_and(|rows| {
                        rows.iter().any(|row| {
                            row.endpoint == *target
                                && row.reachable
                                && candidate_admitted(row, &scope.policy)
                        })
                    })
            })
    });
}

fn round_reason(initial: bool, quality: Option<Quality>, candidate: bool) -> &'static str {
    if initial {
        if candidate {
            match quality {
                Some(Quality::Fail) => {
                    "Нет подходящей по качеству альтернативы; выбран доступный разрешённый маршрут"
                }
                Some(Quality::Unknown) => {
                    "Нет полностью проверенной альтернативы; выбран доступный разрешённый маршрут"
                }
                _ => "Первый маршрут по свежим измерениям разрешённых кандидатов",
            }
        } else {
            "Нет кандидата, соответствующего правилам группы"
        }
    } else {
        match quality {
            Some(Quality::Pass) => "Свежие измерения в пределах правил группы",
            Some(Quality::Fail) if candidate => {
                "Текущий маршрут не соответствует правилам; проверяем подходящую замену"
            }
            Some(Quality::Fail) => {
                "Текущий маршрут не соответствует правилам; подходящая замена пока не найдена"
            }
            Some(Quality::Unknown) => "Недостаточно свежих измерений для оценки качества маршрута",
            None => "Проверка активного маршрута не завершена",
        }
    }
}
fn round_input_for(group: &GroupRound, samples: &[Sample]) -> Result<reducer::RoundGroup> {
    let active = group
        .active
        .as_ref()
        .and_then(|tag| samples.iter().find(|row| &row.endpoint == tag));
    if group.active.is_some() && active.is_none() {
        return Err("Проверка активного маршрута не завершена".into());
    }
    let target = match group.active.as_deref() {
        Some(active) => proposed_target(active, samples, &group.policy),
        None => initial_target(samples, &group.policy),
    };
    let mut ranked = samples
        .iter()
        .filter(|row| row.reachable && candidate_admitted(row, &group.policy))
        .filter(|row| {
            group.active.is_some()
                || (strategy_measured(row, &group.policy)
                    && (quality(row, &group.policy) == Quality::Pass
                        || permits_degraded_start(&group.policy)))
        })
        .collect::<Vec<_>>();
    ranked.sort_by_key(|row| {
        (
            target.as_ref() != Some(&row.endpoint),
            row.latency_ms.unwrap_or(u32::MAX),
        )
    });
    Ok(reducer::RoundGroup {
        group: group.group.clone(),
        active: group.active.clone(),
        active_reachable: active
            .is_some_and(|row| row.reachable && egress_admitted(row, &group.policy)),
        candidate: target.clone(),
        recovery_candidates: ranked
            .iter()
            .enumerate()
            .map(|(rank, row)| reducer::RouteObservation {
                route: row.endpoint.clone(),
                reachable: true,
                rank: rank as u32,
            })
            .collect(),
        urgent: false,
        strategy: group.policy.strategy,
        reason: round_reason(
            group.active.is_none(),
            active
                .or_else(|| {
                    target
                        .as_ref()
                        .and_then(|target| samples.iter().find(|row| &row.endpoint == target))
                })
                .map(|row| quality(row, &group.policy)),
            target.is_some(),
        )
        .into(),
    })
}

fn status_name(status: PromotionStatus) -> &'static str {
    match status {
        PromotionStatus::Hold => "hold",
        PromotionStatus::ConfirmNext => "confirm-next",
        PromotionStatus::Checking => "checking",
        PromotionStatus::Cooldown => "cooldown",
        PromotionStatus::Recovered => "recovered",
        PromotionStatus::Confirmed => "confirmed",
        PromotionStatus::PreflightFailed => "preflight-failed",
        PromotionStatus::Superseded => "superseded",
        PromotionStatus::Interrupted => "interrupted",
        PromotionStatus::Rollback => "rollback",
        PromotionStatus::RollbackFailed => "rollback-failed",
        PromotionStatus::Unavailable => "unavailable",
    }
}
fn record_outcome(memory: &mut Memory, group: &GroupRound, target: &str, result: &Receipt) {
    let generation = memory.reducer.generation;
    let observed = result
        .observed
        .as_ref()
        .and_then(|value| value.effective_tag(None));
    let previous = group.active.clone();
    if result.outcome == Outcome::Superseded {
        memory.reducer.groups.remove(&group.group);
        return;
    }
    let input = reducer::ConfirmInput {
        generation,
        now_ms: now_ms(),
        group: group.group.clone(),
        target: target.into(),
        previous: previous.clone(),
        observed_before: previous.clone(),
        target_reachable: result.outcome != Outcome::PreflightFailed,
        apply_succeeded: result.outcome == Outcome::Confirmed,
        observed_after: if result.outcome == Outcome::Confirmed {
            observed.clone()
        } else {
            previous
        },
        post_check_succeeded: result.outcome == Outcome::Confirmed,
        policy_context_valid: true,
    };
    if let Ok(transition) = reducer::confirm_route(memory.reducer.clone(), input) {
        memory.reducer = transition.state;
    }
    if result.outcome == Outcome::RollbackFailed {
        memory.reducer.rollback_failed = true;
        if let Some(state) = memory.reducer.groups.get_mut(&group.group) {
            state.pending = None;
            state.vote = None;
            state.last_status = Some(PromotionStatus::RollbackFailed);
        }
    }
}
fn brief(status: &str, detail: &str) -> Value {
    json!({"status":status,"detail":detail,"managedBy":"rust","checks":[],"decisions":{},"network":Value::Null,
        "running":false,"healing":false,"finishedAtUnixMs":now_ms()})
}
pub(super) fn step(round: &Value, manual: bool, guard: &dyn Fn() -> bool) -> Result<Value> {
    if !cfg!(any(target_os = "macos", windows)) {
        return Ok(brief(
            "unavailable",
            "Автовосстановление недоступно на этой платформе",
        ));
    }
    if !guard() {
        return Err("support_consent_expired".into());
    }
    let mut memory = match memory().try_lock() {
        Ok(value) => value,
        Err(_) => return Ok(brief("busy", "Выполняется другой раунд проверки")),
    };
    let root = state_dir()?;
    if check_stop().is_err() {
        return Ok(brief("paused", "Проверки приостановлены защитой STOP"));
    }
    let initial = Settings::read(&root)?;
    if !initial.enabled && !manual {
        return Ok(brief("off", "Фоновые проверки выключены"));
    }
    let desktop = DesktopSnapshot::read(&root)?;
    if !desktop.socks_listening {
        return Ok(brief("off", "Локальный Xray остановлен"));
    }
    if !matches!(
        desktop.selected_endpoint.as_str(),
        "auto" | "auto-maxspeed" | "auto-balanced"
    ) {
        return Ok(brief("pinned", "Ручной выбор маршрута сохранён"));
    }
    let ctx = match context(&root, manual) {
        Ok(value) => value,
        Err(error) => return Ok(brief("unknown", &error.to_string())),
    };
    if let Err(error) = validate_round(round, &ctx.identity, now_ms()) {
        return Ok(brief("superseded", &error.to_string()));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(110);
    if memory.identity.as_ref() != Some(&ctx.identity) {
        let generation = Generation(memory.reducer.generation.0.wrapping_add(1));
        memory.reducer = reducer::ReducerState::new(
            generation,
            (2 * ctx.settings.interval_seconds).clamp(60, 900) * 1000,
            (2 * ctx.settings.interval_seconds).max(600) * 1000,
        );
        memory.identity = Some(ctx.identity.clone());
    }
    if root.join(JOURNAL).symlink_metadata().is_ok() {
        let pending: Pending =
            serde_json::from_slice(&read_file(&root.join(JOURNAL), 64 * 1024, true)?)?;
        if pending.schema != "bez.native.autoheal.pending.v1"
            || !valid_label(&pending.group)
            || !valid_label(&pending.target)
        {
            return Err("invalid pending autoheal receipt".into());
        }
        let _lock = RuntimeLock::acquire(&root)?;
        let mut effects = Effects {
            root: &root,
            ctx: &ctx,
            manual,
            guard,
        };
        if pending.context != ctx.identity {
            effects.archive_pending(&pending)?;
        } else {
            let result = restore_pending(&mut effects, &pending)?;
            memory.reducer.rollback_failed = result.outcome == Outcome::RollbackFailed;
            return Ok(
                json!({"status":result.outcome.wire(),"detail":result.reason,"managedBy":"rust","checks":[],
                "decisions":{pending.group:{"status":result.outcome.wire(),"active":result.observed.and_then(|v|v.effective_tag(None))}},
                "network":ctx.network,"running":false,"healing":false,"finishedAtUnixMs":now_ms()}),
            );
        }
    }
    if memory.reducer.rollback_failed {
        return Ok(brief(
            "rollback-failed",
            "Сначала необходимо восстановить незавершённое переключение",
        ));
    }
    // This worker is synchronous and serialized. Any leftover in-memory
    // proposal belongs to an interrupted earlier round; durable effects were
    // recovered above before a new proposal is admitted.
    for state in memory.reducer.groups.values_mut() {
        state.pending = None;
    }
    let names = ctx
        .groups
        .keys()
        .filter(|name| ctx.group_sockets.contains_key(*name))
        .cloned()
        .collect::<Vec<_>>();
    if names.is_empty() {
        return Ok(brief(
            "unavailable",
            "В конфигурации нет независимых проверок активных групп",
        ));
    }
    let selected = (0..names.len().min(MAX_GROUPS))
        .map(|offset| names[(memory.turn + offset) % names.len()].clone())
        .collect::<Vec<_>>();
    let mut groups = Vec::new();
    let mut decisions = serde_json::Map::new();
    for group in selected {
        if started.elapsed() > Duration::from_secs(20) {
            break;
        }
        match observe(&root, &group) {
            Ok(observed) => {
                let vote = memory
                    .reducer
                    .groups
                    .get(&group)
                    .and_then(|value| value.vote.as_ref())
                    .map(|value| value.target.clone());
                match prepare_group_round(
                    &ctx,
                    round,
                    &group,
                    observed,
                    last_good(&root, &ctx, &group),
                    vote,
                    memory.turn,
                ) {
                    Ok(scope) => groups.push(scope),
                    Err(error) => {
                        decisions.insert(
                            group,
                            json!({"status":"unknown","reason":error.to_string()}),
                        );
                    }
                }
            }
            Err(error) => {
                decisions.insert(
                    group,
                    json!({"status":"unknown","reason":error.to_string()}),
                );
            }
        }
    }
    let egress_observations = measured_egress(&root, &ctx, &groups, deadline);
    let measurements = probe_queries(&ctx, &groups, &egress_observations)?;
    let mut grouped = BTreeMap::new();
    for group in &groups {
        let mut samples = samples_for(group, &measurements);
        attach_catalog(&ctx, &mut samples);
        attach_egress(&mut samples, &egress_observations);
        grouped.insert(group.group.clone(), samples);
    }
    measure_group_speeds(&groups, &mut grouped, 6, |group, samples, remaining| {
        measure_speeds(
            &root,
            &ctx,
            group,
            samples,
            memory.turn,
            remaining,
            deadline,
        )
    })?;
    let checks = groups
        .iter()
        .flat_map(|group| grouped[&group.group].iter().cloned())
        .collect::<Vec<_>>();
    memory.turn = memory.turn.wrapping_add(1);
    if !context(&root, manual).is_ok_and(|value| value.identity == ctx.identity) {
        return Ok(
            json!({"status":"superseded","detail":"Сеть или настройки изменились во время проверки","managedBy":"rust",
            "checks":checks,"decisions":decisions,"network":ctx.network,"running":false,"healing":false,"finishedAtUnixMs":now_ms()}),
        );
    }
    let mut inputs = Vec::new();
    let mut pins = BTreeMap::new();
    for group in &groups {
        let samples = &grouped[&group.group];
        clear_interrupted_sticky_vote(&mut memory.reducer, group, samples);
        if let Some(target) = needs_sticky_override(group, samples) {
            pins.insert(group.group.clone(), target);
            continue;
        }
        match round_input_for(group, samples) {
            Ok(input) => inputs.push(input),
            Err(error) => {
                decisions.insert(
                    group.group.clone(),
                    json!({"status":"unknown","reason":error.to_string()}),
                );
            }
        }
    }
    let mut changed = 0;
    let mut rollback_error = None;
    if !inputs.is_empty() || !pins.is_empty() {
        let mut planned = Vec::new();
        if !inputs.is_empty() {
            let transition = reducer::round(
                memory.reducer.clone(),
                reducer::RoundInput {
                    generation: memory.reducer.generation,
                    now_ms: now_ms(),
                    groups: inputs,
                },
            )?;
            memory.reducer = transition.state;
            for decision in transition.decisions {
                decisions.insert(decision.group,json!({"active":decision.active,"candidate":decision.candidate,
                    "status":status_name(decision.status),"reason":decision.reason,"retryAtUnixMs":decision.retry_at_ms}));
            }
            planned = transition.effects;
        }
        for (group, target) in &pins {
            planned.push(reducer::Effect::ConfirmRoute {
                group: group.clone(),
                target: target.clone(),
                previous: Some(target.clone()),
                generation: memory.reducer.generation,
            });
            decisions.insert(
                group.clone(),
                json!({"active":target,"candidate":target,"status":"checking",
                "reason":"Закрепляем проверенный текущий маршрут для сохранения IP"}),
            );
        }
        prioritize_initial_guard_admission(&mut planned, &groups, &grouped);
        for effect in planned {
            let reducer::Effect::ConfirmRoute { group, target, .. } = effect else {
                continue;
            };
            let Some(scope) = groups.iter().find(|value| value.group == group) else {
                continue;
            };
            if changed >= 2 || Instant::now() + Duration::from_secs(30) >= deadline || !guard() {
                if let Some(entry) = memory.reducer.groups.get_mut(&group) {
                    entry.pending = None;
                }
                decisions[&group]["status"] = json!("deferred");
                continue;
            }
            let executor = SocksProbeExecutor::new(ctx.nodes.clone())?;
            let preflight = grouped[&group]
                .iter()
                .find(|row| row.endpoint == target)
                .is_some_and(|row| candidate_admitted(row, &scope.policy))
                && refresh_service_admission(&root, &ctx, &scope.policy, &target)?
                && witness(&executor, &target, &scope.policy);
            let result = {
                let _lock = RuntimeLock::acquire(&root)?;
                let mut effects = Effects {
                    root: &root,
                    ctx: &ctx,
                    manual,
                    guard,
                };
                commit_selection(
                    &mut effects,
                    &decode_selector(&ctx.config),
                    &ctx.identity,
                    &group,
                    &target,
                    &scope.observed,
                    preflight,
                )?
            };
            if pins.contains_key(&group) {
                memory.reducer.groups.remove(&group);
                if result.outcome == Outcome::RollbackFailed {
                    memory.reducer.rollback_failed = true;
                }
            } else {
                record_outcome(&mut memory, scope, &target, &result);
            }
            if result.outcome == Outcome::Confirmed {
                changed += 1;
            }
            if result.outcome == Outcome::RollbackFailed {
                rollback_error = Some(result.reason.clone());
            }
            decisions[&group] = json!({"active":result.observed.as_ref().and_then(|v|v.effective_tag(None)),
                "candidate":target,"status":result.outcome.wire(),"reason":result.reason});
            if root.join(JOURNAL).symlink_metadata().is_ok() {
                break;
            }
        }
    }
    let budget = budget_plan(
        &optional_json(&root.join("auto-speed-budget.json"), json!([]))?,
        now_ms() as f64 / 1000.0,
        ctx.settings.speed_limit_mib_per_hour,
        0,
    )?;
    let mut degraded = false;
    let mut limited = names.len() > groups.len();
    for group in &groups {
        let active = decisions
            .get(&group.group)
            .and_then(|decision| decision["active"].as_str());
        match active.and_then(|active| {
            grouped[&group.group]
                .iter()
                .find(|row| row.endpoint == active)
        }) {
            Some(sample) => {
                let current_quality = quality(sample, &group.policy);
                let no_healthy_alternative = !grouped[&group.group].iter().any(|row| {
                    row.reachable
                        && egress_admitted(row, &group.policy)
                        && quality(row, &group.policy) == Quality::Pass
                });
                if let Some(decision) = decisions.get_mut(&group.group) {
                    if group.policy.egress_guard.is_some() {
                        let admitted = egress_admitted(sample, &group.policy);
                        decision["admission"] = json!(if admitted { "allowed" } else { "blocked" });
                        if !admitted {
                            degraded = true;
                        }
                    }
                    decision["quality"] = json!(match current_quality {
                        Quality::Pass => "healthy",
                        Quality::Fail => "degraded",
                        Quality::Unknown => "unknown",
                    });
                    decision["noHealthyAlternative"] = json!(no_healthy_alternative);
                    if group.active.is_none() && no_healthy_alternative {
                        decision["qualityReason"]=json!("Выбран доступный разрешённый маршрут; подходящей по качеству альтернативы пока нет");
                        degraded = true;
                    }
                }
                match current_quality {
                    Quality::Fail => degraded = true,
                    Quality::Unknown => limited = true,
                    Quality::Pass => {}
                }
            }
            None => limited = true,
        }
    }
    // Probes run outside the runtime lock; the lease commit takes it.
    let egress_guard_state =
        crate::native_cli::egress::reconcile_committing_under_runtime_lock(&root)?;
    let status = if rollback_error.is_some() {
        "rollback-failed"
    } else if checks.is_empty() {
        "unknown"
    } else if degraded {
        "degraded"
    } else if limited {
        "limited"
    } else if changed > 0 {
        "repaired"
    } else {
        "healthy"
    };
    Ok(
        json!({"status":status,"detail":"Проверены независимые маршруты активных групп","managedBy":"rust",
        "checks":checks,"decisions":decisions,"network":ctx.network,"configRevision":ctx.identity.config_revision,
        "changedGroups":changed,"deferredGroups":names.len().saturating_sub(groups.len()),
        "lastRollbackError":rollback_error,"egressGuard":egress_guard_state,"running":false,"healing":false,"finishedAtUnixMs":now_ms(),
        "speedBudget":{"accountedMiB":budget.attempts.len(),"nextSlotAtUnixMs":budget.next_slot_at.map(|value|value*1000.0),
            "limitMiBPerHour":ctx.settings.speed_limit_mib_per_hour}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_vpn_candidates_are_eligible_for_throughput() {
        assert!(!vpn_throughput_candidate("bez-system"));
        assert!(vpn_throughput_candidate("smart-de-relay"));
    }

    #[test]
    fn speed_requires_exact_complete_body_and_finite_transfer_interval() {
        let reply = |status, body: &str| ProcessResult {
            status,
            stdout: body.into(),
            stderr: String::new(),
        };
        let measured = decode_speed_result(reply(0, "200 0.2 1.2 4194304"), 4_194_304);
        assert_eq!(measured.downloaded_bytes, Some(4_194_304));
        assert_eq!(measured.speed_mbps, Some(33.554432));
        for (status, body) in [
            (0, "200 0.2 1.2 1048576"),
            (0, "200 1.2 0.2 4194304"),
            (0, "200 NaN 1.2 4194304"),
            (18, "200 0.2 1.2 4194304"),
            (0, "403 0.2 1.2 4194304"),
            (0, "200 0.2 inf 4194304"),
        ] {
            assert!(
                decode_speed_result(reply(status, body), 4_194_304)
                    .speed_mbps
                    .is_none(),
                "{body}"
            );
        }
    }
    #[test]
    fn group_postcheck_rejects_conditional_or_shared_canary() {
        let mut config = json!({"inbounds":[{"tag":"bez-canary-bez-de","listen":"127.0.0.1","protocol":"socks","port":49152,"settings":{"auth":"noauth"}}],
            "routing":{"rules":[{"type":"field","inboundTag":["bez-canary-bez-de"],"balancerTag":"bez-de"}]}});
        let groups = BTreeMap::from([("bez-de".into(), vec!["de-a".into()])]);
        assert_eq!(
            group_sockets(&config, &groups).unwrap()["bez-de"].port(),
            49152
        );
        config["routing"]["rules"][0]["domain"] = json!(["full:t.me"]);
        assert!(group_sockets(&config, &groups).unwrap().is_empty());
    }
    #[test]
    fn actual_empty_xray_reply_enters_bounded_probe_plan_and_initial_commit() {
        let config = json!({
            "outbounds":[{"tag":"de-a","protocol":"vless"},{"tag":"de-b","protocol":"vless"}],
            "routing":{"rules":[{"balancerTag":"bez-de"}],"balancers":[
                {"tag":"bez-de","selector":["de-a","de-b"],"fallbackTag":"de-a"}
            ]}
        });
        let ctx = Context {
            identity: Identity {
                config_revision: "config".into(),
                policy_revision: "policy".into(),
                network_key: "wifi".into(),
                network_path: "en0".into(),
                profile: "smart".into(),
                endpoint: "auto-maxspeed".into(),
                process_id: 123,
            },
            network: json!({}),
            groups: configured_groups(&config),
            config,
            catalog: None,
            policy: json!({}),
            settings: Settings {
                enabled: true,
                interval_seconds: 300,
                speed_limit_mib_per_hour: 0,
            },
            nodes: BTreeMap::new(),
            group_sockets: BTreeMap::new(),
        };
        let observed = parse_observation("  - Selecting Override:\n    1                 \n  - Selects:\n    1                 \n").unwrap();
        let group =
            prepare_group_round(&ctx, &json!({}), "bez-de", observed, None, None, 0).unwrap();
        assert_eq!(group.active, None);
        assert_eq!(group.endpoints, vec!["de-a", "de-b"]);
        let samples = vec![
            Sample {
                endpoint: "de-a".into(),
                reachable: true,
                latency_ms: Some(50),
                speed_mbps: Some(20.0),
                ..Default::default()
            },
            Sample {
                endpoint: "de-b".into(),
                reachable: true,
                latency_ms: Some(60),
                speed_mbps: Some(10.0),
                ..Default::default()
            },
        ];
        let input = round_input_for(&group, &samples).unwrap();
        assert_eq!(input.active, None);
        assert!(!input.active_reachable);
        assert_eq!(input.candidate.as_deref(), Some("de-a"));
        let transition = reducer::round(
            reducer::ReducerState::new(Generation(1), 60_000, 60_000),
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 1000,
                groups: vec![input],
            },
        )
        .unwrap();
        assert_eq!(
            transition.effects,
            vec![reducer::Effect::ConfirmRoute {
                group: "bez-de".into(),
                target: "de-a".into(),
                previous: None,
                generation: Generation(1),
            }]
        );
        let prepared = selector::prepare_initial_selection(
            &decode_selector(&ctx.config),
            &selector::SelectionRequest {
                group: "bez-de".into(),
                ordered_candidates: vec!["de-a".into()],
                generation: 1,
            },
            &group.observed,
        )
        .unwrap();
        assert!(prepared.commit.is_some());
        assert_eq!(prepared.rollback.unwrap().previous_override, None);
    }
}

#[cfg(test)]
mod quality_reason_tests {
    use super::*;
    #[test]
    fn failed_quality_without_replacement_never_claims_rules_passed() {
        let reason = round_reason(false, Some(Quality::Fail), false);
        assert!(reason.contains("не соответствует"));
        assert!(reason.contains("замена пока не найдена"));
        assert!(!reason.contains("в пределах"));
        assert!(round_reason(false, Some(Quality::Unknown), false).contains("Недостаточно"));
        assert!(round_reason(false, Some(Quality::Pass), false).contains("в пределах"));
    }
}

#[cfg(test)]
mod fair_speed_budget_tests {
    use super::*;

    fn scope(id: &str) -> (GroupRound, Vec<Sample>) {
        let tag = format!("bez-user-{id}");
        let policy = group_policy(
            &json!({"sites":{"groups":[{
                "id":id,"name":id,"domains":["example.com"],"country":"auto","strategy":"maxspeed",
                "maxLatencyMs":2000,"minSpeedMbps":5
            }]}}),
            &tag,
            "auto-maxspeed",
        )
        .unwrap();
        (
            GroupRound {
                group: tag,
                observed: SelectorObservation {
                    override_tag: Some("active".into()),
                    selected_tag: None,
                },
                active: Some("active".into()),
                pending_candidate: None,
                policy,
                endpoints: vec!["active".into(), "alternative".into()],
            },
            vec![
                Sample {
                    endpoint: "active".into(),
                    reachable: true,
                    latency_ms: Some(100),
                    ..Sample::default()
                },
                Sample {
                    endpoint: "alternative".into(),
                    reachable: true,
                    latency_ms: Some(120),
                    ..Sample::default()
                },
            ],
        )
    }

    #[test]
    fn four_groups_keep_fresh_active_quality_without_increasing_the_six_probe_limit() {
        for rotation in 0..4 {
            let mut groups = Vec::new();
            let mut rows = BTreeMap::new();
            for name in ["ai", "main", "custom-docs", "messenger"] {
                let (group, samples) = scope(name);
                rows.insert(group.group.clone(), samples);
                groups.push(group);
            }
            groups.rotate_left(rotation);
            let mut downloads = 0;
            let mut reservations = Vec::new();
            measure_group_speeds(&groups, &mut rows, 6, |group, samples, allowance| {
                measure_speeds_with(
                    group,
                    samples,
                    rotation,
                    allowance,
                    |_| true,
                    |count| {
                        reservations.push(count);
                        Ok(true)
                    },
                    |_| {
                        downloads += 1;
                        Some(10.0)
                    },
                )
            })
            .unwrap();
            assert_eq!(downloads, 6);
            assert_eq!(reservations.iter().sum::<usize>(), 6);
            for group in &groups {
                let active = rows[&group.group]
                    .iter()
                    .find(|row| row.endpoint == "active")
                    .unwrap();
                assert_eq!(
                    active.speed_probe_bytes,
                    Some(SPEED_BYTES),
                    "{} was not measured",
                    group.group
                );
                assert_eq!(
                    quality(active, &group.policy),
                    Quality::Pass,
                    "{} remains unknown",
                    group.group
                );
            }
        }
    }

    #[test]
    fn one_slot_measures_the_active_route_and_uses_a_one_probe_deadline() {
        let (group, mut rows) = scope("active-only");
        let mut remaining = 1;
        let mut calls = Vec::new();
        measure_speeds_with(
            &group,
            &mut rows,
            0,
            &mut remaining,
            |count| count == 1,
            |count| {
                assert_eq!(count, 1);
                Ok(true)
            },
            |endpoint| {
                calls.push(endpoint.to_owned());
                Some(9.0)
            },
        )
        .unwrap();
        assert_eq!(calls, ["active"]);
        assert_eq!(remaining, 0);
        assert_eq!(quality(&rows[0], &group.policy), Quality::Pass);
        assert_eq!(rows[1].speed_mbps, None);
    }

    #[test]
    fn one_initial_slot_and_zero_slots_are_bounded_and_quota_rejection_is_unchanged() {
        let (mut group, mut rows) = scope("initial");
        group.active = None;
        let mut remaining = 1;
        measure_speeds_with(
            &group,
            &mut rows,
            0,
            &mut remaining,
            |_| true,
            |count| {
                assert_eq!(count, 1);
                Ok(true)
            },
            |_| Some(8.0),
        )
        .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(
            rows.iter().filter(|row| row.speed_mbps.is_some()).count(),
            1
        );
        let (group, mut rows) = scope("quota");
        let mut remaining = 2;
        measure_speeds_with(
            &group,
            &mut rows,
            0,
            &mut remaining,
            |_| true,
            |count| {
                assert_eq!(count, 2);
                Ok(false)
            },
            |_| panic!("quota rejected download"),
        )
        .unwrap();
        assert_eq!(remaining, 2);
        assert!(rows.iter().all(|row| row.speed_mbps.is_none()));
        let mut remaining = 0;
        measure_speeds_with(
            &group,
            &mut rows,
            0,
            &mut remaining,
            |_| true,
            |_| panic!("zero budget reserved"),
            |_| panic!("zero budget downloaded"),
        )
        .unwrap();
    }

    #[test]
    fn failing_sticky_route_keeps_its_bounded_extra_candidate_retry() {
        let (mut group, mut rows) = scope("sticky");
        group.policy.sticky = true;
        group.endpoints.push("second-alternative".into());
        rows.push(Sample {
            endpoint: "second-alternative".into(),
            reachable: true,
            latency_ms: Some(150),
            ..Sample::default()
        });
        let mut remaining = 3;
        let mut calls = Vec::new();
        measure_speeds_with(
            &group,
            &mut rows,
            0,
            &mut remaining,
            |_| true,
            |_| Ok(true),
            |endpoint| {
                calls.push(endpoint.to_owned());
                Some(if endpoint == "second-alternative" {
                    20.0
                } else {
                    4.0
                })
            },
        )
        .unwrap();
        assert_eq!(calls, ["active", "alternative", "second-alternative"]);
        assert_eq!(remaining, 0);
        assert_eq!(quality(&rows[2], &group.policy), Quality::Pass);
    }

    #[test]
    fn groups_that_do_not_require_speed_do_not_take_reserved_slots() {
        let (mut unused, samples) = scope("ping-only");
        unused.policy.strategy = Strategy::LeastPing;
        unused.policy.min_speed_mbps = None;
        let (active, active_samples) = scope("measured");
        let mut rows = BTreeMap::from([
            (unused.group.clone(), samples),
            (active.group.clone(), active_samples),
        ]);
        let mut calls = 0;
        measure_group_speeds(
            &[unused, active],
            &mut rows,
            2,
            |group, samples, allowance| {
                measure_speeds_with(
                    group,
                    samples,
                    0,
                    allowance,
                    |_| true,
                    |_| Ok(true),
                    |_| {
                        calls += 1;
                        Some(10.0)
                    },
                )
            },
        )
        .unwrap();
        assert_eq!(calls, 2);
        assert!(rows["bez-user-ping-only"]
            .iter()
            .all(|row| row.speed_mbps.is_none()));
        assert!(rows["bez-user-measured"]
            .iter()
            .all(|row| row.speed_mbps.is_some()));
    }
}

#[cfg(test)]
mod sticky_live_tests {
    use super::*;
    fn scope() -> GroupRound {
        let policy=group_policy(&json!({"sites":{"groups":[{
            "id":"docs","name":"Docs","domains":["claude.ai"],"country":"us","strategy":"leastping",
            "selection":{"mode":"sticky","affinity":"egress-ip"},"maxLatencyMs":2000,"minSpeedMbps":5
        }]}}),"bez-user-docs","auto").unwrap();
        GroupRound {
            group: "bez-user-docs".into(),
            observed: SelectorObservation {
                override_tag: Some("de-hysteria2".into()),
                selected_tag: None,
            },
            active: Some("de-hysteria2".into()),
            pending_candidate: None,
            policy,
            endpoints: vec!["de-hysteria2".into(), "us-hysteria2".into()],
        }
    }
    fn samples() -> Vec<Sample> {
        vec![
            Sample {
                endpoint: "de-hysteria2".into(),
                reachable: true,
                latency_ms: Some(2500),
                speed_mbps: Some(4.0),
                ..Sample::default()
            },
            Sample {
                endpoint: "us-hysteria2".into(),
                reachable: true,
                latency_ms: Some(500),
                speed_mbps: Some(20.0),
                ..Sample::default()
            },
        ]
    }
    #[test]
    fn sticky_slow_first_alternative_does_not_starve_other_exits_or_confirmation() {
        let mut group = scope();
        let mut rows = samples();
        rows[1].speed_mbps = Some(4.0);
        rows.push(Sample {
            endpoint: "de-fast".into(),
            reachable: true,
            latency_ms: Some(300),
            ..Sample::default()
        });
        rows.push(Sample {
            endpoint: "fi-fast".into(),
            reachable: true,
            latency_ms: Some(400),
            ..Sample::default()
        });
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0),
            Some(2)
        );
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 1),
            Some(3)
        );
        group.pending_candidate = Some("fi-fast".into());
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0),
            Some(3)
        );
        rows[1].speed_mbps = Some(6.0);
        assert_eq!(speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0), None);
        rows[1].speed_mbps = None;
        rows[0].latency_ms = Some(1000);
        rows[0].speed_mbps = Some(10.0);
        assert_eq!(speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0), None);
    }
    #[test]
    fn sticky_confirmation_requires_consecutive_bad_rounds() {
        let group = scope();
        let mut rows = samples();
        let initial = reducer::ReducerState::new(Generation(1), 600_000, 600_000);
        let first = reducer::round(
            initial,
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 1000,
                groups: vec![round_input_for(&group, &rows).unwrap()],
            },
        )
        .unwrap();
        assert_eq!(first.decisions[0].status, PromotionStatus::ConfirmNext);
        let mut state = first.state;
        rows[0].latency_ms = Some(1500);
        rows[0].speed_mbps = None;
        clear_interrupted_sticky_vote(&mut state, &group, &rows);
        assert!(state.groups[&group.group].vote.is_none());
        let held = reducer::round(
            state,
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 2000,
                groups: vec![round_input_for(&group, &rows).unwrap()],
            },
        )
        .unwrap();
        assert_eq!(held.decisions[0].status, PromotionStatus::Hold);
        rows[0].speed_mbps = Some(4.0);
        let bad_again = reducer::round(
            held.state,
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 3000,
                groups: vec![round_input_for(&group, &rows).unwrap()],
            },
        )
        .unwrap();
        assert_eq!(bad_again.decisions[0].status, PromotionStatus::ConfirmNext);
        assert!(bad_again.effects.is_empty());
        let confirmed = reducer::round(
            bad_again.state,
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 4000,
                groups: vec![round_input_for(&group, &rows).unwrap()],
            },
        )
        .unwrap();
        assert_eq!(confirmed.effects.len(), 1);
    }
    #[test]
    fn sticky_unreachable_route_recovers_immediately() {
        let group = scope();
        let mut rows = samples();
        rows[0].reachable = false;
        let initial = reducer::ReducerState::new(Generation(1), 600_000, 600_000);
        let transition = reducer::round(
            initial,
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: 1000,
                groups: vec![round_input_for(&group, &rows).unwrap()],
            },
        )
        .unwrap();
        assert_eq!(transition.effects.iter().filter(|effect| matches!(effect, reducer::Effect::ConfirmRoute { target, .. } if target == "us-hysteria2")).count(),1);
        assert_ne!(transition.decisions[0].status, PromotionStatus::ConfirmNext);
    }
    #[test]
    fn sticky_only_claims_an_unowned_acceptable_current_route() {
        let mut group = scope();
        let mut rows = samples();
        rows[0].latency_ms = Some(1500);
        rows[0].speed_mbps = Some(5.0);
        assert_eq!(needs_sticky_override(&group, &rows), None);
        group.observed.override_tag = None;
        group.observed.selected_tag = group.active.clone();
        assert_eq!(needs_sticky_override(&group, &rows), group.active);
        group.policy.egress_guard = Some(
            serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"})).unwrap(),
        );
        assert_eq!(needs_sticky_override(&group, &rows), None);
        rows[0].egress_ip = Some("8.8.8.8".parse().unwrap());
        rows[0].egress_country = Some("NL".into());
        rows[0].egress_checked_at_unix_ms = Some(now_ms());
        assert_eq!(needs_sticky_override(&group, &rows), group.active);
    }
    fn startup_guard_case() -> (
        Vec<GroupRound>,
        BTreeMap<String, Vec<Sample>>,
        Vec<reducer::Effect>,
    ) {
        let names = [
            "bez-ai-us",
            "bez-de",
            "bez-user-claude",
            "bez-user-telegram",
        ];
        let groups = names
            .iter()
            .map(|name| {
                let mut group = scope();
                group.group = (*name).into();
                group.active = None;
                group.observed = SelectorObservation {
                    override_tag: None,
                    selected_tag: None,
                };
                group.endpoints = vec!["us-hysteria2".into()];
                if *name == "bez-user-claude" {
                    group.policy.egress_guard = Some(
                        serde_json::from_value(json!({"denyCountries":["RU"],"unknown":"block"}))
                            .unwrap(),
                    );
                }
                group
            })
            .collect::<Vec<_>>();
        let row = Sample {
            endpoint: "us-hysteria2".into(),
            reachable: true,
            latency_ms: Some(500),
            speed_mbps: Some(10.0),
            egress_ip: Some("8.8.8.8".parse().unwrap()),
            egress_country: Some("US".into()),
            egress_checked_at_unix_ms: Some(now_ms()),
            ..Sample::default()
        };
        let samples = groups
            .iter()
            .map(|group| (group.group.clone(), vec![row.clone()]))
            .collect::<BTreeMap<_, _>>();
        let transition = reducer::round(
            reducer::ReducerState::new(Generation(1), 600_000, 600_000),
            reducer::RoundInput {
                generation: Generation(1),
                now_ms: now_ms(),
                groups: groups
                    .iter()
                    .map(|group| round_input_for(group, &samples[&group.group]).unwrap())
                    .collect(),
            },
        )
        .unwrap();
        (groups, samples, transition.effects)
    }
    fn planned_groups(effects: &[reducer::Effect]) -> Vec<&str> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                reducer::Effect::ConfirmRoute { group, .. } => Some(group.as_str()),
                _ => None,
            })
            .collect()
    }
    #[test]
    fn initial_guard_admission_receives_one_of_two_restart_slots_across_four_groups() {
        let (groups, samples, mut planned) = startup_guard_case();
        assert_eq!(
            planned_groups(&planned),
            [
                "bez-ai-us",
                "bez-de",
                "bez-user-claude",
                "bez-user-telegram"
            ]
        );
        prioritize_initial_guard_admission(&mut planned, &groups, &samples);
        // Keep the existing two-change ceiling; a blocked initial scope gets a
        // slot before ordinary initialization, and other proposals remain stable.
        let selected = planned_groups(&planned)
            .into_iter()
            .take(2)
            .collect::<Vec<_>>();
        assert_eq!(selected, ["bez-user-claude", "bez-ai-us"]);
        assert_eq!(
            planned_groups(&planned)[2..],
            ["bez-de", "bez-user-telegram"]
        );
    }
    #[test]
    fn initial_guard_priority_requires_fresh_admission_and_no_existing_route() {
        for case in [
            "denied",
            "unknown",
            "stale",
            "unreachable",
            "already-active",
            "unguarded",
        ] {
            let (mut groups, mut samples, mut planned) = startup_guard_case();
            let row = &mut samples.get_mut("bez-user-claude").unwrap()[0];
            match case {
                "denied" => row.egress_country = Some("RU".into()),
                "unknown" => row.egress_ip = None,
                "stale" => {
                    row.egress_checked_at_unix_ms =
                        Some(now_ms().saturating_sub(EGRESS_MAX_AGE_MS + 1))
                }
                "unreachable" => row.reachable = false,
                "already-active" => groups[2].active = Some("de-hysteria2".into()),
                "unguarded" => groups[2].policy.egress_guard = None,
                _ => unreachable!(),
            }
            prioritize_initial_guard_admission(&mut planned, &groups, &samples);
            assert_eq!(
                planned_groups(&planned)[..2],
                ["bez-ai-us", "bez-de"],
                "{case}"
            );
        }
    }
}

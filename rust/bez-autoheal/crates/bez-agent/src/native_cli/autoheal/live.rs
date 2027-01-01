//! Live macOS effects for scoped autoheal. The desktop scheduler is the sole
//! owner; this module has no timer, daemon restart or system network writer.
use super::decisions::Decisions;
use super::engine::*;
use super::probing::*;
use super::speed::{
    budget_plan, download_speed, measure_group_speeds, measure_speeds, reserve_speed,
    vpn_throughput_candidate,
};
use super::*;
use bez_core::control::MeasuredTogether;
use bez_core::policy::home_gateway::TAG as HOME_GATEWAY;
use bez_core::route_choice::{measurement_batches, MeasurementScope};
use bez_probes::SocksProbeExecutor;
use std::sync::{Mutex, OnceLock};

pub(super) fn quick_group_probe_plan() -> Result<Value> {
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
            .filter(|value| allowed.contains(value) || value == HOME_GATEWAY);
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
                if !service_probe_admitted(&sample, &policy, true, now_ms()) {
                    error=Some("Проверка защищённого сервиса пропущена: выход не подтверждён или страна запрещена".into());
                }
            }
        }
        let service = policy.service.as_ref().filter(|_| error.is_none());
        let site = policy.site.as_ref().filter(|_| error.is_none());
        let reach = error.is_none().then_some(policy.witness.url.as_str());
        checks.push(json!({
            "group":group,"active":active,"proxyPort":port,"error":error,
            "strategy":match policy.strategy{Strategy::MaxSpeed=>"maxspeed",Strategy::LeastPing=>"leastping",Strategy::Balanced=>"balanced"},
            "maxLatencyMs":policy.max_latency_ms,"minSpeedMbps":policy.min_speed_mbps,
            "selectionMode":if policy.sticky {"sticky"} else {"adaptive"},"allowSystem":policy.allow_system,"egressGuard":policy.egress_guard,
            "reachUrl":reach,"reachCodes":policy.witness.accepted_statuses,
            "checkUrl":service.map(|value|&value.url),
            "checkCodes":service.map(|value|&value.accepted_statuses),
            "siteUrl":site.map(|value|&value.url),
            "siteCodes":site.map(|value|&value.accepted_statuses),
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

pub(in crate::native_cli) fn block_on<F: std::future::Future>(future: F) -> Result<F::Output> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future))
}
pub(super) struct Effects<'a> {
    pub(super) root: &'a Path,
    pub(super) ctx: &'a Context,
    pub(super) manual: bool,
    pub(super) guard: &'a dyn Fn() -> bool,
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
        bez_platform::runtime_update::sync_directory(self.root)?;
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
/// What the person asked of this very group. A new rule for another site does
/// not make the server that served this one unknown.
fn group_revision(ctx: &Context, group: &str) -> Option<String> {
    let policy = group_policy(&ctx.policy, group, &ctx.identity.endpoint).ok()?;
    Some(hash_bytes(&serde_json::to_vec(&policy).ok()?))
}
/// A record of an earlier version knows only the revision of all rules together.
fn same_policy(row: &Value, ctx: &Context, group: &str) -> bool {
    match row["groupRevision"].as_str() {
        Some(revision) => group_revision(ctx, group).as_deref() == Some(revision),
        None => row["policyRevision"] == ctx.identity.policy_revision.as_str(),
    }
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
        "groupRevision":group_revision(ctx,&pending.group),"routeRevision":route_revision(ctx,&pending.target),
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
pub(super) fn last_good(root: &Path, ctx: &Context, group: &str) -> Option<String> {
    let store = last_good_store(root).ok()?;
    let row = &store["groups"][last_good_key(ctx, group)];
    let endpoint = row["endpoint"].as_str()?;
    if !ctx.groups.get(group)?.contains(&endpoint.into())
        || !same_policy(row, ctx, group)
        || row["routeRevision"].as_str() != route_revision(ctx, endpoint).as_deref()
        || now_ms().saturating_sub(row["verifiedAtUnixMs"].as_u64()?) > 7 * 24 * 3600 * 1000
    {
        return None;
    }
    Some(endpoint.into())
}
struct Memory {
    identity: Option<Identity>,
    decisions: Decisions,
    turn: usize,
}
fn memory() -> &'static Mutex<Memory> {
    static MEMORY: OnceLock<Mutex<Memory>> = OnceLock::new();
    MEMORY.get_or_init(|| {
        Mutex::new(Memory {
            identity: None,
            decisions: Decisions::new(),
            turn: 0,
        })
    })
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
        process_id: crate::native_cli::system::engine_pid(root)?,
    };
    Ok(DiagnosticContext {
        identity,
        network,
        settings,
        socket,
    })
}
pub(super) fn diagnostic_speed(endpoint: &str) -> Result<Value> {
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

fn brief(status: &str, detail: &str) -> Value {
    json!({"status":status,"detail":detail,"managedBy":"rust","checks":[],"decisions":{},"network":Value::Null,
        "running":false,"healing":false,"finishedAtUnixMs":now_ms()})
}
fn picked_decisions(ctx: &Context) -> serde_json::Map<String, Value> {
    ctx.picked
        .iter()
        .map(|(group, server)| (group.clone(), group_exits::decision(server)))
        .collect()
}
pub(super) fn step(round: &Value, manual: bool, guard: &dyn Fn() -> bool) -> Result<Value> {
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
        memory.decisions.advance(
            &root,
            &Event::ContextChanged {
                cooldown_ms: (2 * ctx.settings.interval_seconds).clamp(60, 900) * 1000,
                vote_ttl_ms: (2 * ctx.settings.interval_seconds).max(600) * 1000,
            },
        )?;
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
            memory.decisions.advance(
                &root,
                &Event::Restored {
                    failed: result.outcome == Outcome::RollbackFailed,
                },
            )?;
            return Ok(
                json!({"status":result.outcome.wire(),"detail":result.reason,"managedBy":"rust","checks":[],
                "decisions":{pending.group:{"status":result.outcome.wire(),"active":result.observed.and_then(|v|v.effective_tag(None))}},
                "network":ctx.network,"running":false,"healing":false,"finishedAtUnixMs":now_ms()}),
            );
        }
    }
    if memory.decisions.state.rollback_failed {
        return Ok(brief(
            "rollback-failed",
            "Сначала необходимо восстановить незавершённое переключение",
        ));
    }
    let names = ctx
        .groups
        .keys()
        .filter(|name| ctx.group_sockets.contains_key(*name) && !ctx.picked.contains_key(*name))
        .cloned()
        .collect::<Vec<_>>();
    if names.is_empty() && !ctx.picked.is_empty() {
        let mut result = brief("pinned", "Серверы всех групп выбраны вручную");
        result["decisions"] = picked_decisions(&ctx).into();
        return Ok(result);
    }
    if names.is_empty() {
        return Ok(brief(
            "unavailable",
            "В конфигурации нет независимых проверок активных групп",
        ));
    }
    let selected = names
        .iter()
        .cycle()
        .skip(memory.turn % names.len())
        .take(names.len());
    let mut groups = Vec::new();
    let mut at_router = 0;
    let mut decisions = picked_decisions(&ctx);
    let known = asks_memory(round, memory.turn).then(|| {
        (
            crate::network_memory::read(&root),
            crate::network_hints::read(&root).kinds,
        )
    });
    for group in selected.cloned() {
        if started.elapsed() > Duration::from_secs(20) {
            break;
        }
        match observe(&root, &group) {
            // The router carries this group: there is nothing to choose here.
            Ok(observed) if observed.override_tag.as_deref() == Some(HOME_GATEWAY) => {
                at_router += 1;
                decisions.insert(
                    group,
                    json!({"status":"home-gateway","active":HOME_GATEWAY,"reason":"VPN для этих сайтов держит роутер"}),
                );
            }
            Ok(observed) => {
                let vote = memory
                    .decisions
                    .state
                    .groups
                    .get(&group)
                    .and_then(|value| value.vote.as_ref())
                    .map(|value| value.target.clone());
                let favorite = known
                    .as_ref()
                    .and_then(|known| advised(known, &ctx, &group, &observed));
                match prepare_group_round(
                    &ctx,
                    round,
                    &group,
                    observed,
                    last_good(&root, &ctx, &group),
                    vote.or(favorite),
                    memory.turn,
                ) {
                    Ok(round) => groups.push(MeasurementScope {
                        check_voice: checks_voice(&ctx, &round),
                        allowed: &ctx.groups[&round.group],
                        round,
                    }),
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
    let batches = measurement_batches(groups)
        .into_iter()
        .take(MAX_GROUPS)
        .collect::<Vec<_>>();
    let groups = batches
        .iter()
        .map(|batch| batch.scope.round.clone())
        .collect::<Vec<_>>();
    let scopes = batches
        .iter()
        .flat_map(|batch| {
            let round = &batch.scope.round;
            std::iter::once(&round.group)
                .chain(&batch.aliases)
                .map(move |name| (name, round))
        })
        .collect::<BTreeMap<_, _>>();
    let egress_observations = measured_egress(&root, &ctx, &groups, deadline);
    let measurements = probe_queries(&ctx, &groups, &egress_observations)?;
    let mut grouped = BTreeMap::new();
    for group in &groups {
        let mut samples = samples_for(group, &measurements);
        attach_catalog(&ctx, &mut samples);
        attach_egress(&mut samples, &egress_observations);
        measure_voice(&root, &ctx, group, &mut samples);
        grouped.insert(group.group.clone(), samples);
    }
    measure_group_speeds(
        &groups,
        &mut grouped,
        6,
        |group, samples, remaining| {
            measure_speeds(
                &root,
                &ctx,
                group,
                samples,
                memory.turn,
                remaining,
                deadline,
            )
        },
        now_ms(),
    )?;
    let checks = scopes
        .iter()
        .flat_map(|(&name, &scope)| {
            grouped[&scope.group].iter().map(move |sample| Sample {
                group: name.clone(),
                ..sample.clone()
            })
        })
        .collect::<Vec<_>>();
    memory.turn = memory.turn.wrapping_add(1);
    if !context(&root, manual).is_ok_and(|value| value.identity == ctx.identity) {
        return Ok(
            json!({"status":"superseded","detail":"Сеть или настройки изменились во время проверки","managedBy":"rust",
            "checks":checks,"decisions":decisions,"network":ctx.network,"running":false,"healing":false,"finishedAtUnixMs":now_ms()}),
        );
    }
    let mut changed = 0;
    let mut rollback_error = None;
    if !groups.is_empty() {
        let measured = batches
            .iter()
            .filter_map(|batch| {
                let round = &batch.scope.round;
                // Keep sharing probes, but never let the background reducer
                // choose for the fast loop's group, even when it is an alias.
                let mut names =
                    std::iter::once(&round.group)
                        .chain(&batch.aliases)
                        .filter(|&name| {
                            if manual || !super::failover::owns(&ctx, name, &round.policy) {
                                return true;
                            }
                            decisions.insert(
                                name.clone(),
                                json!({"active":round.active,"status":"hold"}),
                            );
                            false
                        });
                let group = names.next()?.clone();
                Some(MeasuredTogether {
                    measured: Measured {
                        round: GroupRound {
                            group,
                            ..round.clone()
                        },
                        samples: grouped[&round.group].clone(),
                    },
                    aliases: names.cloned().collect(),
                })
            })
            .collect();
        let step = memory.decisions.advance(
            &root,
            &Event::MeasuredTogether {
                at_ms: now_ms(),
                groups: measured,
            },
        )?;
        for (group, decision) in &step.decisions {
            decisions.insert(group.clone(), json!(decision));
        }
        let mut preflights = BTreeMap::new();
        for switch in step.switches {
            let Switch { group, target, .. } = switch.clone();
            let Some(&scope) = scopes.get(&group) else {
                continue;
            };
            if changed >= 2 || Instant::now() + Duration::from_secs(30) >= deadline || !guard() {
                memory.decisions.advance(
                    &root,
                    &Event::Postponed {
                        group: group.clone(),
                    },
                )?;
                decisions[&group]["status"] = json!("deferred");
                continue;
            }
            let key = (&scope.group, target.clone());
            let admitted = grouped[&scope.group]
                .iter()
                .find(|row| row.endpoint == target)
                .is_some_and(|row| candidate_admitted(row, &scope.policy, now_ms()));
            let preflight = if let Some(&passed) = preflights.get(&key) {
                admitted && passed
            } else {
                let executor = SocksProbeExecutor::new(ctx.nodes.clone())?;
                let passed = admitted
                    && refresh_service_admission(&root, &ctx, &scope.policy, &target)?
                    && witness(&executor, &target, &scope.policy);
                preflights.insert(key, passed);
                passed
            };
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
            memory.decisions.advance(
                &root,
                &Event::Switched {
                    at_ms: now_ms(),
                    switch,
                    outcome: result.outcome,
                    observed: result
                        .observed
                        .as_ref()
                        .and_then(|value| value.effective_tag(None)),
                },
            )?;
            if result.outcome == Outcome::Confirmed {
                changed += 1;
            }
            if result.outcome == Outcome::RollbackFailed {
                rollback_error = Some(result.reason.clone());
            }
            // The outcome replaces the plan, but the person still learns why.
            let why = step
                .decisions
                .get(&group)
                .map(|plan| after_switch(plan.why.clone(), result.outcome));
            decisions[&group] = json!({"active":result.observed.as_ref().and_then(|v|v.effective_tag(None)),
                "candidate":target,"status":result.outcome.wire(),"reason":result.reason,"why":why});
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
    let mut limited = names.len() > scopes.len() + at_router;
    for (&name, &group) in &scopes {
        let active = decisions
            .get(name)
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
                        && egress_admitted(row, &group.policy, now_ms())
                        && quality(row, &group.policy) == Quality::Pass
                });
                if let Some(decision) = decisions.get_mut(name) {
                    if group.policy.egress_guard.is_some() {
                        let admitted = egress_admitted(sample, &group.policy, now_ms());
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
    // Scheduled rounds share the independent guard loop's latest receipt.
    let egress_guard_state = if manual {
        crate::native_cli::egress::reconcile_committing_under_runtime_lock(&root)?
    } else {
        Value::Null
    };
    let status = if rollback_error.is_some() {
        "rollback-failed"
    } else if checks.is_empty() && at_router == 0 {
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
        "changedGroups":changed,"deferredGroups":names.len().saturating_sub(scopes.len() + at_router),
        "lastRollbackError":rollback_error,"egressGuard":egress_guard_state,"running":false,"healing":false,"finishedAtUnixMs":now_ms(),
        "speedBudget":{"accountedMiB":budget.attempts.len(),"nextSlotAtUnixMs":budget.next_slot_at.map(|value|value*1000.0),
            "limitMiBPerHour":ctx.settings.speed_limit_mib_per_hour}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn a_rule_for_another_site_keeps_the_known_server_of_a_group() {
        let root = std::env::temp_dir().join(format!("bez-last-good-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let config = json!({"outbounds":[{"tag":"de-a","protocol":"vless"}],
            "routing":{"rules":[{"balancerTag":"bez-user-work"}],"balancers":[
                {"tag":"bez-user-work","selector":["de-a"],"fallbackTag":"de-a"}]}});
        let policy = |country: &str, sites: Value| {
            json!({"sites":{"sites":sites,"groups":[{"id":"work","name":"Work",
                "domains":["work.example"],"country":country,"strategy":"leastping"}]}})
        };
        let mut ctx = Context {
            picked: BTreeMap::new(),
            identity: Identity {
                config_revision: "config".into(),
                policy_revision: "before".into(),
                network_key: "wifi".into(),
                network_path: "en0".into(),
                profile: "smart".into(),
                endpoint: "auto".into(),
                process_id: 123,
            },
            network: json!({}),
            groups: configured_groups(&config),
            config,
            catalog: None,
            policy: policy("de", json!({})),
            settings: Settings::read(&root).unwrap(),
            nodes: BTreeMap::new(),
            group_sockets: BTreeMap::new(),
        };
        let pending = Pending {
            schema: "bez.native.autoheal.pending.v1".into(),
            context: ctx.identity.clone(),
            group: "bez-user-work".into(),
            target: "de-a".into(),
            previous: SelectorObservation::default(),
            created_at_unix_ms: 1,
        };
        save_last_good(&root, &ctx, &pending).unwrap();
        ctx.identity.policy_revision = "after".into();
        ctx.policy = policy("de", json!({"example.org":"direct"}));
        assert_eq!(
            last_good(&root, &ctx, "bez-user-work").as_deref(),
            Some("de-a")
        );
        ctx.policy = policy("us", json!({}));
        assert_eq!(last_good(&root, &ctx, "bez-user-work"), None);

        // As versions up to 1.5.2 wrote it.
        let mut store = last_good_store(&root).unwrap();
        let row = &mut store["groups"][last_good_key(&ctx, "bez-user-work")];
        row.as_object_mut().unwrap().remove("groupRevision");
        row["policyRevision"] = json!("after");
        atomic_write(&root.join(LAST_GOOD), &serde_json::to_vec(&store).unwrap()).unwrap();
        assert_eq!(
            last_good(&root, &ctx, "bez-user-work").as_deref(),
            Some("de-a")
        );
        ctx.identity.policy_revision = "later".into();
        assert_eq!(last_good(&root, &ctx, "bez-user-work"), None);
        fs::remove_dir_all(root).unwrap();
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
            picked: BTreeMap::new(),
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
        let step = control::advance(
            &control::initial(),
            &Event::Measured {
                at_ms: now_ms(),
                groups: vec![Measured {
                    round: group.clone(),
                    samples,
                }],
            },
        )
        .unwrap();
        assert_eq!(
            step.switches,
            [Switch {
                group: "bez-de".into(),
                target: "de-a".into(),
                previous: None,
                pinned: false,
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

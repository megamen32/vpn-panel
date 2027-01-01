//! Measures the routes of a round through the running engine.

use super::engine::*;
use super::live::block_on;
use super::speed::vpn_throughput_candidate;
use super::*;
use bez_core::route_choice::{ProbeFailure, ProbeFailureReason as Reason};
use bez_domain::ErrorClass;
use bez_probes::{ProbeError, SocksProbeExecutor};
use std::sync::Arc;

pub(super) type ProbeKey = (String, String);

#[derive(Clone, Debug)]
pub(super) struct Measurement {
    error: Option<ProbeError>,
    pub(super) code: Option<u16>,
    pub(super) latency: Option<u32>,
    pub(super) checked: u64,
}

fn measurement(result: std::result::Result<(u16, u32), ProbeError>, checked: u64) -> Measurement {
    Measurement {
        code: result.as_ref().ok().map(|r| r.0),
        latency: result.as_ref().ok().map(|r| r.1),
        error: result.err(),
        checked,
    }
}

fn failure(
    policy: &bez_core::probe_plan::ProbeWitness,
    measured: &Measurement,
) -> Option<ProbeFailure> {
    use ProbeError::*;
    let reason = match measured.error.as_ref() {
        Some(Timeout | Failed(ErrorClass::Timeout)) => Reason::Timeout,
        Some(IncompleteBody) => Reason::IncompleteBody,
        Some(Unavailable) => Reason::Unavailable,
        Some(Failed(ErrorClass::ConnectionRefused)) => Reason::ConnectionRefused,
        Some(Failed(ErrorClass::TlsHandshake)) => Reason::TlsHandshake,
        Some(Failed(ErrorClass::HttpStatus)) => Reason::HttpStatus,
        Some(Failed(ErrorClass::UploadReset)) => Reason::UploadReset,
        Some(Failed(ErrorClass::Protocol)) => Reason::Protocol,
        Some(Failed(ErrorClass::SelectorAck)) => Reason::SelectorAck,
        Some(Failed(ErrorClass::Unknown)) => Reason::Unknown,
        None if !policy.accepted_statuses.contains(&measured.code?) => Reason::HttpStatus,
        None => return None,
    };
    let url = url::Url::parse(&policy.url).ok()?;
    let host = url.domain()?;
    if !matches!(url.scheme(), "http" | "https")
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(ProbeFailure {
        host: host.into(),
        reason,
    })
}

pub(super) fn probe_queries(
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
                    now_ms(),
                )
            {
                continue;
            }
            queries.insert((endpoint.clone(), group.policy.witness.url.clone()));
            for service in group.policy.service.iter().chain(&group.policy.site) {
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
                ((endpoint, url), measurement(result, now_ms()))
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

pub(super) fn samples_for(
    group: &GroupRound,
    measurements: &BTreeMap<ProbeKey, Measurement>,
) -> Vec<Sample> {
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
            let site = match &group.policy.site {
                Some(policy) => Some((
                    policy,
                    measurements.get(&(endpoint.clone(), policy.url.clone()))?,
                )),
                None => None,
            };
            let healthy = primary
                && site.is_none_or(|(policy, m)| {
                    m.code
                        .is_some_and(|code| policy.accepted_statuses.contains(&code))
                })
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
                probe_failures: failure(&group.policy.witness, first)
                    .into_iter()
                    .chain(service.and_then(|(policy, m)| failure(policy, m)))
                    .chain(site.and_then(|(policy, m)| failure(policy, m)))
                    .collect(),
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

pub(super) fn measured_egress(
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

pub(super) fn egress_sample(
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

pub(super) fn refresh_service_admission(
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
        now_ms(),
    ))
}

pub(super) fn attach_catalog(ctx: &Context, samples: &mut [Sample]) {
    for sample in samples {
        sample.path = ctx
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.exit_path(&sample.endpoint));
        sample.route_catalog_present = ctx.catalog.is_some();
        sample.declared_exit_country = ctx
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.declared_country(&sample.endpoint))
            .map(str::to_owned);
    }
}

pub(super) fn attach_egress(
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

#[cfg(any(unix, test))]
fn apply_voice(samples: &mut Vec<Sample>, states: &[Option<bool>], active: Option<&str>) {
    // An expired call or a missing watcher must never manufacture an outage.
    if samples.len() != states.len()
        || !samples
            .iter()
            .zip(states)
            .any(|(s, v)| s.reachable && *v == Some(true))
    {
        return;
    }
    let mut iter = states.iter();
    samples.retain_mut(|sample| {
        let state = iter.next().copied().flatten();
        if state == Some(false) {
            sample.reachable = false;
        }
        state.is_some() || active == Some(sample.endpoint.as_str())
    });
}

pub(super) fn checks_voice(ctx: &Context, group: &GroupRound) -> bool {
    #[cfg(unix)]
    {
        use bez_platform::policy::site_rules::{site_group_tag, SiteGroup};
        if !group.policy.sticky {
            return false;
        }
        let Some(site) = ctx.policy["sites"]["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| serde_json::from_value::<SiteGroup>(s.clone()).ok())
            .find(|s| {
                site_group_tag(s) == group.group
                    && s.domains.iter().any(|d| d.as_str() == "claude.ai")
            })
        else {
            return false;
        };
        let tag = if site.egress_guard.is_some() {
            format!("{}{}", crate::native_cli::egress::GUARD_PREFIX, site.id)
        } else {
            group.group.clone()
        };
        ctx.config["routing"]["rules"]
            .as_array()
            .is_some_and(|rules| {
                rules.iter().any(|r| {
                    (r["ruleTag"] == "bez-voice-udp" || r["ruleTag"] == "bez-live-udp")
                        && r["balancerTag"] == tag
                })
            })
    }
    #[cfg(not(unix))]
    {
        let _ = (ctx, group);
        false
    }
}

pub(super) fn measure_voice(
    root: &Path,
    ctx: &Context,
    group: &GroupRound,
    samples: &mut Vec<Sample>,
) {
    #[cfg(unix)]
    {
        use std::io::{Read, Write};
        let live = crate::native_cli::optional_json(
            &root.join("voice-live.json"),
            serde_json::Value::Null,
        )
        .unwrap_or_default();
        let ips = if !live.is_null()
            && live["port"] == bez_core::policy::smart_dns::voice_port(&ctx.config)
        {
            live["ips"].clone()
        } else {
            bez_core::policy::smart_dns::voice_hosts(&ctx.config)
        };
        if !group.policy.sticky || !ips.as_array().is_some_and(|a| !a.is_empty()) {
            return;
        }
        if !checks_voice(ctx, group) {
            return;
        }
        let ports = samples
            .iter()
            .map(|s| {
                ctx.nodes
                    .get(&s.endpoint)
                    .filter(|_| s.reachable && candidate_admitted(s, &group.policy, now_ms()))
                    .map(SocketAddr::port)
            })
            .collect::<Vec<_>>();
        let query = || -> Result<Vec<Option<bool>>> {
            let mut socket = std::os::unix::net::UnixStream::connect(root.join("voice.sock"))?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            socket.set_write_timeout(Some(Duration::from_secs(1)))?;
            socket.write_all(&serde_json::to_vec(&json!({"ips":ips,"ports":ports}))?)?;
            Ok(serde_json::from_reader(socket.take(128))?)
        };
        if let Ok(states) = query() {
            apply_voice(samples, &states, group.active.as_deref());
        }
    }
    #[cfg(not(unix))]
    let _ = (root, ctx, group, samples);
}

pub(super) fn witness(executor: &SocksProbeExecutor, endpoint: &str, policy: &GroupPolicy) -> bool {
    block_on(async {
        let first = executor
            .probe_http(endpoint, &policy.witness.url, 6_000)
            .await;
        if !first.is_ok_and(|(code, _)| policy.witness.accepted_statuses.contains(&code)) {
            return false;
        }
        for service in policy.service.iter().chain(&policy.site) {
            if service.url != policy.witness.url
                && !executor
                    .probe_http(endpoint, &service.url, 6_000)
                    .await
                    .is_ok_and(|(code, _)| service.accepted_statuses.contains(&code))
            {
                return false;
            }
        }
        true
    })
    .unwrap_or(false)
}

pub(super) fn shortlist(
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
    // A sticky exit can have several transports that all fail together.
    // Keep an independent probe slot for a responsive route outside that
    // preference. Neutral results only schedule probes, never admit a route.
    let mut responsive = order
        .iter()
        .filter(|id| !quality(id).0)
        .cloned()
        .collect::<Vec<_>>();
    responsive.sort_by_key(|id| quality(id));
    fn rotated(routes: &[String], turn: usize) -> impl Iterator<Item = String> + '_ {
        let count = routes.len();
        routes
            .iter()
            .cycle()
            .skip(turn % count.max(1))
            .take(count)
            .cloned()
    }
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
        .chain(responsive.first().cloned())
        // Stale neutral winners must not occupy every slot on every retry.
        .chain(
            rotated(&order, turn)
                .take(1)
                .filter(|_| policy.as_ref().is_some_and(|p| p.site.is_some())),
        )
        .chain(order.iter().take(2).cloned())
        .chain(rotated(&responsive, turn))
        .chain(rotated(&order, turn))
    {
        if allowed.contains(&id) && !endpoints.contains(&id) {
            endpoints.push(id);
            if endpoints.len() == 5 {
                break;
            }
        }
    }
    endpoints
}

/// The person's button asks the memory at once. In the background it speaks in
/// every fifth round: the rotation over at most four candidates still reaches
/// each of them in the other rounds.
pub(super) fn asks_memory(round: &Value, turn: usize) -> bool {
    round["askMemory"] == true || turn % 5 == 0
}

/// The server that was best in this network, except the one already in use. A
/// group that keeps its exit is not compared for the sake of speed.
pub(super) fn advised(
    known: &(
        bez_core::network_memory::NetworkMemory,
        bez_core::network_memory::Waits,
    ),
    ctx: &Context,
    group: &str,
    observed: &SelectorObservation,
) -> Option<String> {
    if group_policy(&ctx.policy, group, &ctx.identity.endpoint)
        .ok()?
        .sticky
    {
        return None;
    }
    let active = observed.effective_tag(None);
    let candidates = ctx
        .groups
        .get(group)?
        .iter()
        .filter(|id| Some(*id) != active.as_ref() && vpn_throughput_candidate(id))
        .cloned()
        .collect::<Vec<_>>();
    bez_core::network_memory::advise(
        &known.0,
        &known.1,
        &ctx.identity.network_key,
        ctx.network["kind"].as_str().unwrap_or(""),
        &candidates,
    )
    .map(|advice| advice.endpoint)
}

pub(super) fn prepare_group_round(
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
    let pending_candidate = if active.is_none() {
        remembered.clone()
    } else {
        vote.clone()
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_exit_requires_positive_alternative_and_preserves_sticky_unknown() {
        let policy = group_policy(&json!({"sites":{"groups":[{
            "id":"claude","name":"Claude","domains":["claude.ai"],"country":"any",
            "strategy":"leastping","check":"claude","selection":{"mode":"sticky","affinity":"egress-ip"}
        }]}}), "bez-user-claude", "auto").unwrap();
        let rows = ["de", "fi", "us"].map(|id| {
            let mut row = egress_sample(id, None);
            row.reachable = true;
            row.http_code = Some(200);
            row.latency_ms = Some(if id == "us" { 1 } else { 50 });
            row.checked_at_unix_ms = 1000;
            row.egress_ip = Some(
                if id == "de" { "8.8.8.8" } else { "1.1.1.1" }
                    .parse()
                    .unwrap(),
            );
            row.egress_checked_at_unix_ms = Some(1000);
            row
        });
        let pick = |states: Vec<Option<bool>>| {
            let mut samples = rows.to_vec();
            apply_voice(&mut samples, &states, Some("de"));
            bez_core::route_choice::proposed_target("de", &samples, &policy, 1000)
        };
        assert_eq!(
            pick(vec![Some(false), Some(true), None]).as_deref(),
            Some("fi")
        );
        assert_eq!(pick(vec![Some(true), Some(true), None]), None);
        assert_eq!(pick(vec![None, Some(true), None]), None);
        assert_eq!(pick(vec![Some(false), None, None]), None);
    }

    #[tokio::test]
    async fn diagnostic_failure_uses_only_measured_reason_and_hostname() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let executor = SocksProbeExecutor::new(BTreeMap::from([(
            "stalled".into(),
            listener.local_addr().unwrap(),
        )]))
        .unwrap();
        let target = bez_core::probe_plan::ProbeWitness {
            url: "http://example.test:8080/private?token=secret".into(),
            accepted_statuses: BTreeSet::from([204]),
        };
        for (endpoint, reason) in [("stalled", "timeout"), ("missing", "unavailable")] {
            let result = executor.probe_http(endpoint, &target.url, 100).await;
            assert_eq!(
                json!(failure(&target, &measurement(result, 1000))),
                json!({"host":"example.test","reason":reason})
            );
        }
        for (result, reason) in [
            (Err(ProbeError::IncompleteBody), "incompleteBody"),
            (Err(ProbeError::Failed(ErrorClass::Protocol)), "protocol"),
            (Ok((403, 10)), "httpStatus"),
        ] {
            assert_eq!(
                json!(failure(&target, &measurement(result, 1000))),
                json!({"host":"example.test","reason":reason})
            );
        }
    }

    #[test]
    fn sticky_shortlist_keeps_room_for_reachable_alternatives() {
        let group = "bez-user-openai";
        let active = "full-de-relay";
        let ctx = Context {
            picked: BTreeMap::new(),
            identity: Identity {
                config_revision: "config".into(),
                policy_revision: "policy".into(),
                network_key: "wifi".into(),
                network_path: "en0".into(),
                profile: "smart".into(),
                endpoint: "auto".into(),
                process_id: 123,
            },
            network: json!({}),
            config: json!({}),
            catalog: None,
            policy: json!({"sites":{"groups":[{
                "id":"openai","name":"OpenAI","domains":["chatgpt.com"],"country":"de",
                "strategy":"leastping","check":"chatgpt","selection":{"mode":"sticky","affinity":"egress-ip"}
            }]}}),
            settings: Settings {
                enabled: true,
                interval_seconds: 300,
                speed_limit_mib_per_hour: 0,
            },
            groups: BTreeMap::from([(
                group.into(),
                [
                    active,
                    "de-cdn",
                    "de-cdn2",
                    "de-grpc",
                    "de-direct",
                    "full-us-relay",
                    "fi-helsinki-relay",
                ]
                .map(str::to_owned)
                .to_vec(),
            )]),
            nodes: BTreeMap::new(),
            group_sockets: BTreeMap::new(),
        };
        let round = json!({"results":[
            {"endpoint":"fi-helsinki-relay","reachable":true,"latencyMs":320},
            {"endpoint":"full-us-relay","reachable":true,"latencyMs":400}
        ]});
        let picks = shortlist(
            &ctx,
            &round,
            group,
            Some(active),
            Some(active.into()),
            None,
            0,
        );
        assert_eq!(picks.len(), 5);
        assert_eq!(picks[0], active);
        assert!(picks.contains(&"fi-helsinki-relay".to_owned()));
        assert!(picks.contains(&"full-us-relay".to_owned()));
    }

    #[test]
    fn the_best_server_of_this_network_is_the_next_rival() {
        let network = |key: &str| json!({"key":key,"kind":"wifi"});
        let known = [("home", "de-tcp"), ("cafe", "fi-tcp")].into_iter().fold(
            bez_core::network_memory::NetworkMemory::default(),
            |known, (key, best)| {
                let rows = ["de-tcp", "fi-tcp", "us-tcp"].map(|id| {
                    json!({"endpoint":id,"reachable":true,"latencyMs":80,
                        "speedMbps":if id == best { 50.0 } else { 1.0 }})
                });
                bez_core::network_memory::learn(
                    &known,
                    &json!({"network":network(key),"finishedAtUnixMs":1,"results":rows}),
                )
            },
        );
        let known = (known, Default::default());
        let ctx = |key: &str, sticky: bool| Context {
            picked: BTreeMap::new(),
            identity: Identity {
                config_revision: "c".into(),
                policy_revision: "p".into(),
                network_key: key.into(),
                network_path: "en0".into(),
                profile: "smart".into(),
                endpoint: "auto-balanced".into(),
                process_id: 1,
            },
            network: network(key),
            config: json!({}),
            catalog: None,
            policy: if sticky {
                json!({"sites":{"groups":[{"id":"g","name":"G","domains":["example.org"],"country":"auto",
                    "strategy":"balanced","selection":{"mode":"sticky","affinity":"egress-ip"}}]}})
            } else {
                json!({})
            },
            settings: Settings {
                enabled: true,
                interval_seconds: 300,
                speed_limit_mib_per_hour: 0,
            },
            groups: BTreeMap::from([(
                "bez-user-g".into(),
                ["us-tcp", "de-tcp", "fi-tcp"].map(str::to_owned).to_vec(),
            )]),
            nodes: BTreeMap::new(),
            group_sockets: BTreeMap::new(),
        };
        let using = |id: &str| SelectorObservation {
            override_tag: Some(id.into()),
            selected_tag: None,
        };
        let rival = |key: &str, sticky, active| {
            advised(&known, &ctx(key, sticky), "bez-user-g", &using(active))
        };
        assert_eq!(rival("home", false, "us-tcp").as_deref(), Some("de-tcp"));
        assert_eq!(rival("cafe", false, "us-tcp").as_deref(), Some("fi-tcp"));
        assert_ne!(rival("home", false, "de-tcp").as_deref(), Some("de-tcp"));
        assert_eq!(rival("home", true, "us-tcp"), None);

        let context = ctx("cafe", false);
        let round = prepare_group_round(
            &context,
            &json!({}),
            "bez-user-g",
            using("us-tcp"),
            None,
            rival("cafe", false, "us-tcp"),
            0,
        )
        .unwrap();
        assert_eq!(round.pending_candidate.as_deref(), Some("fi-tcp"));
        assert_eq!(round.endpoints[..2], ["us-tcp", "fi-tcp"]);
    }

    #[test]
    fn the_background_still_reaches_every_rival() {
        for rivals in 1..=4 {
            let met = (0..40)
                .filter(|turn| !asks_memory(&json!({}), *turn))
                .map(|turn| turn % rivals)
                .collect::<BTreeSet<_>>();
            assert_eq!(met.len(), rivals);
        }
        assert!(asks_memory(&json!({"askMemory":true}), 1));
    }

    #[test]
    fn codex_stall_overrides_a_healthy_api_and_neutral_probe() {
        chatgpt_failure(false, None);
    }

    #[test]
    fn site_timeout_overrides_healthy_codex_api_and_neutral() {
        chatgpt_failure(true, None);
    }

    fn chatgpt_failure(site: bool, engine: Option<SelectorObservation>) -> String {
        let active = "full-us-relay-mobile";
        let backup = "us-grpc";
        let policy = group_policy(&json!({"sites":{"groups":[{
            "id":"openai","name":"OpenAI","domains":["chatgpt.com","chatgpt.site"],"country":"auto",
            "strategy":"leastping","check":"chatgpt","selection":{"mode":"sticky","affinity":"egress-ip"}
        }]}}), "bez-user-openai", "auto").unwrap();
        let group = GroupRound {
            group: "bez-user-openai".into(),
            observed: SelectorObservation {
                override_tag: Some(active.into()),
                selected_tag: None,
            },
            active: Some(active.into()),
            pending_candidate: None,
            policy,
            endpoints: vec![active.into(), backup.into()],
        };
        let probe = |endpoint: &str, url: &str, code: Option<u16>| {
            (
                (endpoint.to_owned(), url.to_owned()),
                measurement(
                    code.map(|status| (status, 100)).ok_or(ProbeError::Timeout),
                    1000,
                ),
            )
        };
        let api = "https://api.openai.com/v1/models";
        let codex = "https://chatgpt.com/backend-api/codex/responses";
        let measurements = BTreeMap::from([
            probe(active, bez_core::probe_plan::AUTO_NEUTRAL_URL, Some(204)),
            probe(active, api, Some(401)),
            probe(active, codex, site.then_some(405)),
            probe(
                active,
                "https://chatgpt.site/robots.txt",
                (!site).then_some(301),
            ),
            probe(backup, "https://chatgpt.site/robots.txt", Some(301)),
            probe(backup, api, Some(401)),
            probe(backup, codex, Some(405)),
        ]);
        assert!(samples_for(&group, &BTreeMap::new()).is_empty());
        let samples = samples_for(&group, &measurements);
        let wire = serde_json::to_value(&samples).unwrap();
        assert_eq!(
            wire[0]["probeFailures"],
            serde_json::json!([{"host":if site {"chatgpt.site"} else {"chatgpt.com"},"reason":"timeout"}])
        );
        assert!(wire[1].get("probeFailures").is_none());
        if site {
            assert!(group.policy.country.is_none());
            let mut reload = group.clone();
            reload.active = None;
            reload.observed.override_tag = None;
            let engine_fixture = engine.is_some();
            if let Some(observed) = engine {
                assert_eq!(observed, reload.observed);
                reload.observed = observed;
            }
            let decide = |round: &GroupRound, rows: &[Sample]| {
                control::advance(
                    &control::initial(),
                    &Event::Measured {
                        at_ms: 1000,
                        groups: vec![Measured {
                            round: round.clone(),
                            samples: rows.to_vec(),
                        }],
                    },
                )
                .unwrap()
                .switches
            };
            assert!(decide(&reload, &samples[..1]).is_empty());
            let selected = decide(&reload, &samples)[0].target.clone();
            assert_eq!(selected, backup);
            reload.pending_candidate = Some(selected.clone());
            let mut restored = samples.clone();
            restored[0].reachable = true;
            restored[0].service_latency_ms = Some(1);
            assert_eq!(decide(&reload, &restored)[0].target, backup);
            reload.active = Some(backup.into());
            reload.observed.override_tag = reload.active.clone();
            assert!(decide(&reload, &restored).is_empty());
            if engine_fixture {
                return selected;
            }
        }
        let step = control::advance(
            &control::initial(),
            &Event::Measured {
                at_ms: 1000,
                groups: vec![Measured {
                    round: group,
                    samples,
                }],
            },
        )
        .unwrap();
        assert_eq!(step.switches.len(), 1);
        assert_eq!(step.switches[0].target, backup);
        step.switches[0].target.clone()
    }

    #[test]
    #[ignore = "requires xray on PATH"]
    fn xray_reload_loses_override_and_recovers_from_site_timeout() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        for _ in 0..2 {
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            let config = json!({
                "api":{"tag":"api","listen":addr.to_string(),"services":["RoutingService"]},
                "outbounds":[{"protocol":"blackhole","tag":"full-us-relay-mobile"},{"protocol":"blackhole","tag":"us-grpc"}],
                "routing":{"balancers":[{"tag":"bez-user-openai","selector":["full-us-relay-mobile","us-grpc"],"fallbackTag":"full-us-relay-mobile","strategy":{"type":"leastPing"}}],"rules":[{"network":"tcp","balancerTag":"bez-user-openai"}]},
                "observatory":{"subjectSelector":["full-us-relay-mobile","us-grpc"],"probeURL":"http://127.0.0.1:1","probeInterval":"1m"}
            });
            drop(socket);
            let mut child = Command::new("xray")
                .args(["run", "-config", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(config.to_string().as_bytes())
                    .unwrap();
                for _ in 0..100 {
                    if std::net::TcpStream::connect(addr).is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let api = |verb: &str, args: &[&str]| {
                    let out = Command::new("xray")
                        .args(["api", verb, &format!("--server={addr}"), "--timeout=2"])
                        .args(args)
                        .output()
                        .unwrap();
                    assert!(out.status.success());
                    String::from_utf8(out.stdout).unwrap()
                };
                let read = || parse_observation(&api("bi", &["bez-user-openai"])).unwrap();
                let target = chatgpt_failure(true, Some(read()));
                api("bo", &["-b", "bez-user-openai", &target]);
                assert_eq!(read().override_tag, Some(target));
            }));
            let _ = child.kill();
            child.wait().unwrap();
            if let Err(error) = result {
                std::panic::resume_unwind(error);
            }
        }
    }
}

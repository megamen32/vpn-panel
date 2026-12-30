//! Collects what is known about the way of one site and asks a few questions of
//! the network. The conclusions are made in `bez_core::diagnostics::site`.
use super::*;
use bez_core::diagnostics::{
    checks::{checks, Checks},
    lane::check_lane,
    site::{as_text, diagnose, Author, Facts, HomeRouter, Opened, Server, Way},
};
use bez_core::policy::home_gateway;
use bez_platform::policy::site_rules::{site_group_tag, SiteHost, SitePolicy};

const DAY_MS: u64 = 86_400_000;
/// The saved word about the router is written with a round of checks.
const ROUTER_WORD_MS: u64 = 900_000;
/// The balancer of a closed group leads here.
const CLOSED: &str = "bez-egress-block";

/// The group whose servers are compared for the site: a guard only lets its
/// choice through, the choice itself is made for the group.
fn group_tag(target: &str, policy: &SitePolicy) -> String {
    target
        .strip_prefix(egress::GUARD_PREFIX)
        .and_then(|id| policy.groups.iter().find(|group| group.id == id))
        .map_or_else(|| target.to_owned(), site_group_tag)
}
fn way(decision: &Value) -> Way {
    match decision["route"].as_str() {
        Some("proxy") => Way::Vpn,
        Some("direct") => Way::Direct,
        Some("block") => Way::Blocked,
        _ => Way::Unknown,
    }
}
fn author(decision: &Value) -> Author {
    if decision["source"] == "site" {
        Author::Person
    } else if decision["matchedRule"]["fallback"] == false {
        Author::Profile
    } else {
        Author::Default
    }
}
/// The engine tells whether the router leads the group. The saved words explain
/// it only while they are fresh and speak of the same state.
fn home_router(saved: &Value, group: &str, active: Option<&str>, now: u64) -> HomeRouter {
    let leads = active == Some(home_gateway::TAG);
    let row = &saved["groups"][group];
    let fresh = saved["atUnixMs"]
        .as_u64()
        .is_some_and(|at| now.saturating_sub(at) <= ROUTER_WORD_MS);
    let why = (fresh && (row["carrier"] == "router") == leads)
        .then(|| row["why"]["text"].as_str().map(str::to_owned))
        .flatten();
    HomeRouter { leads, why }
}
/// Whether the server of this group is left to the automatic choice.
fn chosen_automatically(by_groups: bool, picked: &BTreeMap<String, String>, group: &str) -> bool {
    by_groups && !picked.contains_key(group)
}
/// Everything about the site that the saved files tell.
fn known(
    host: &SiteHost,
    config: &Value,
    decision: &Value,
    names: &[(String, String, Option<String>)],
    seen: Checks,
) -> Facts {
    let servers = names
        .iter()
        .map(|(id, name, country)| {
            let numbers = seen.servers.get(id).cloned().unwrap_or_default();
            Server {
                id: id.clone(),
                name: name.clone(),
                country: country.clone(),
                lane: check_lane(config, id, host),
                latency_ms: numbers.latency_ms,
                speed_mbps: numbers.speed_mbps,
            }
        })
        .collect();
    Facts {
        host: host.as_str().to_owned(),
        way: way(decision),
        author: author(decision),
        group: decision["group"].as_str().map(str::to_owned),
        servers,
        rounds: seen.rounds,
        empty_rounds: seen.empty,
        reason: seen.reason,
        ..Facts::default()
    }
}

/// Opens the site as a program would, through the common entrance of the engine.
fn open(host: &str, proxy: SocketAddr) -> Option<Opened> {
    let reply = run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--proxy",
            &format!("socks5h://{proxy}"),
            "--noproxy",
            "",
            "--silent",
            "--connect-timeout",
            "6",
            "--max-time",
            "10",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_starttransfer}",
            &format!("https://{host}/"),
        ],
        None,
        12,
    )
    .ok()?;
    Some(opened(reply.status, &reply.stdout))
}
fn opened(exit: i32, written: &str) -> Opened {
    let mut words = written.split_whitespace();
    let code = words.next().and_then(|word| word.parse().ok());
    let seconds = words.next().and_then(|word| word.parse::<f64>().ok());
    Opened {
        code: code.filter(|code| *code != 0),
        exit,
        first_byte_ms: seconds
            .filter(|value| *value > 0.0)
            .map(|value| (value * 1000.0).round() as u64),
    }
}
/// A server too slow to finish the test within its time has a speed all the
/// same: what did arrive, divided by the time it took.
fn speed_of(measured: &Value) -> Option<f64> {
    if let Some(speed) = measured["speedMbps"].as_f64() {
        return Some(speed);
    }
    let ran_out_of_time = measured["status"] == "failed" && measured["curlStatus"] == 28;
    let bytes = measured["downloadedBytes"].as_f64()?;
    let ms = measured["speedTotalMs"].as_f64()?;
    (ran_out_of_time && bytes > 0.0 && ms > 0.0).then(|| bytes * 8.0 / ms / 1000.0)
}

fn names(root: &Path, config: &Value, ids: Vec<String>) -> Vec<(String, String, Option<String>)> {
    let catalog = route_catalog::load_bound(root, config).ok().flatten();
    route_catalog::candidate_rows(root, config, ids)
        .into_iter()
        .filter_map(|row| {
            let id = row["id"].as_str()?.to_owned();
            let country = catalog
                .as_ref()
                .and_then(|catalog| catalog.declared_country(&id))
                .map(str::to_owned);
            Some((id, row["label"].as_str()?.to_owned(), country))
        })
        .collect()
}

fn facts(root: &Path, address: &str) -> Result<Facts> {
    let host = SiteHost::parse(address)?;
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let desktop = DesktopSnapshot::read(root)?;
    let decision = configuration::route_check(root, host.as_str())?;
    let policy = configuration::merged_site_policy(root)?;
    let target = decision["target"].as_str().unwrap_or_default();
    let group = group_tag(target, &policy);
    // One pick for everything is in the configuration, a pick for a group is
    // told to the engine, so only the first one replaces the question to it.
    let by_groups = group_exits::automatic(&desktop.selected_endpoint);
    let picked = group_exits::in_force(root, &config, &policy)?;
    let automatic = chosen_automatically(by_groups, &picked, &group);
    let entrances = bez_probes::xray_config::probe_map(&config).unwrap_or_default();
    let mut members = if by_groups {
        autoheal::configured_groups(&config)
            .remove(&group)
            .unwrap_or_default()
    } else {
        // Chosen by hand, it still may be worth knowing that another is faster.
        entrances
            .keys()
            .filter(|id| *id != bez_platform::policy::system_route::TAG)
            .cloned()
            .collect()
    };
    let running = desktop.socks_listening;
    // The engine itself says where the site goes now.
    let selected = if !running || way(&decision) != Way::Vpn {
        None
    } else if by_groups {
        autoheal::selected_route(root, target).ok().flatten()
    } else {
        Some(desktop.selected_endpoint.clone())
    };
    let closed = selected.as_deref() == Some(CLOSED);
    let active = selected.filter(|id| id != CLOSED);
    // The server in use is told by name even if the group no longer lists it.
    members.extend(
        active
            .clone()
            .filter(|id| id != home_gateway::TAG && !members.contains(id)),
    );
    let state = optional_json(&root.join("auto-heal-state.json"), json!({})).unwrap_or_default();
    let router = home_router(
        &state["homeGateway"],
        &group,
        active.as_deref(),
        egress::now_ms(),
    );
    let network = crate::web::current_network_context();
    let since = egress::now_ms().saturating_sub(DAY_MS);
    // Without the history there is still the rule, the server and the exit.
    let history = crate::web::recent_history().unwrap_or_default();
    let runs = history["runs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|run| {
            run["finishedAtUnixMs"]
                .as_u64()
                .is_some_and(|at| at >= since)
        })
        .cloned()
        .collect::<Vec<_>>();
    let seen = checks(
        &runs,
        &group,
        network["key"].as_str().unwrap_or("unknown"),
        &members,
    );
    let mut facts = known(
        &host,
        &config,
        &decision,
        &names(root, &config, members),
        seen,
    );
    facts.automatic = automatic;
    facts.running = running;
    facts.router = router;
    (facts.closed, facts.active) = (closed, active);
    if !facts.running {
        return Ok(facts);
    }
    let common = SocketAddr::from(([127, 0, 0, 1], desktop.socks_port));
    let own = facts
        .active
        .as_ref()
        .and_then(|id| entrances.get(id).copied());
    let country = |proxy: SocketAddr, name: &str| {
        egress::trace_once(proxy, &format!("https://{name}/cdn-cgi/trace"))
            .ok()
            .map(|exit| exit.country)
    };
    let through_vpn = facts.active.is_some();
    std::thread::scope(|scope| {
        let site = scope.spawn(|| open(host.as_str(), common));
        let inside = scope.spawn(|| through_vpn.then(|| country(common, host.as_str()))?);
        let outside = scope.spawn(|| country(own?, "1.1.1.1"));
        facts.opened = site.join().ok().flatten();
        facts.seen_by_site = inside.join().ok().flatten();
        facts.seen_outside = outside.join().ok().flatten();
    });
    // Alone and last: a download would slow the answers above down.
    facts.speed_mbps = facts
        .active
        .as_deref()
        .and_then(|id| autoheal::diagnostic_speed(id).ok())
        .and_then(|measured| speed_of(&measured));
    Ok(facts)
}

pub(super) fn text_for(root: &Path, address: &str) -> Result<String> {
    Ok(as_text(&diagnose(&facts(root, address)?)))
}
pub(super) fn json_for(root: &Path, address: &str) -> Result<String> {
    Ok(serde_json::to_string(&diagnose(&facts(root, address)?))? + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_core::diagnostics::{checks::Numbers, lane::Lane, site::Trouble};

    #[test]
    fn a_guarded_site_is_judged_by_the_checks_of_its_group() {
        let policy: SitePolicy = serde_json::from_value(json!({"sites":{},"groups":[
            {"id":"claude","enabled":true,"name":"Claude","domains":["claude.ai"],"country":"auto",
             "strategy":"maxspeed","egressGuard":{"denyCountries":["RU"],"unknown":"block"}}]}))
        .unwrap();
        let tag = group_tag("bez-egress-guard-claude", &policy);
        assert_eq!(tag, site_group_tag(&policy.groups[0]));
        assert_eq!(group_tag("bez-de", &policy), "bez-de");
    }

    #[test]
    fn a_server_picked_for_the_group_is_the_choice_of_the_person() {
        let picked = BTreeMap::from([("bez-user-claude".to_owned(), "fi".to_owned())]);
        assert!(!chosen_automatically(true, &picked, "bez-user-claude"));
        assert!(chosen_automatically(true, &picked, "bez-de"));
        assert!(!chosen_automatically(false, &BTreeMap::new(), "bez-de"));
    }

    #[test]
    fn words_about_the_router_must_fit_what_the_engine_does() {
        let saved = |carrier: &str| {
            json!({"atUnixMs":1_000,
            "groups":{"bez-de":{"carrier":carrier,"why":{"code":"x","text":"потому"}}}})
        };
        let at_router = Some(home_gateway::TAG);
        let told = |carrier: &str, active, now| home_router(&saved(carrier), "bez-de", active, now);
        assert_eq!(
            told("router", at_router, 2_000).why.as_deref(),
            Some("потому")
        );
        assert!(told("own", at_router, 2_000).leads);
        assert_eq!(told("own", at_router, 2_000).why, None);
        assert_eq!(
            told("own", Some("fi"), 2_000).why.as_deref(),
            Some("потому")
        );
        assert_eq!(told("own", Some("fi"), 1_001 + ROUTER_WORD_MS).why, None);
        assert_eq!(
            home_router(&Value::Null, "bez-de", Some("fi"), 0),
            HomeRouter::default()
        );
    }

    /// The guard stands above the rules of the group and does not hide them.
    #[test]
    fn a_guarded_group_still_has_its_servers() {
        let config = json!({"outbounds":[{"tag":"us","protocol":"vless"},{"tag":"fi","protocol":"vless"}],
            "routing":{"rules":[
                {"type":"field","domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"},
                {"type":"field","domain":["domain:claude.ai"],"balancerTag":"bez-user-claude"}],
            "balancers":[{"tag":"bez-user-claude","selector":["us","fi"]},
                {"tag":"bez-egress-guard-claude","selector":["bez-egress-block"]}]}});
        let mut members = autoheal::configured_groups(&config)
            .remove("bez-user-claude")
            .unwrap();
        members.sort();
        assert_eq!(members, ["fi", "us"]);
    }

    /// The files of the slow evening lead to the faults that were really there.
    #[test]
    fn saved_files_alone_show_that_the_checks_were_wrong() {
        let entrance = |id: &str| json!({"type":"field","inboundTag":[format!("bez-canary-node-{id}")],"outboundTag":id});
        let config = json!({"routing":{"rules":[
            {"type":"field","network":"tcp","domain":["domain:claude.ai"],"balancerTag":"bez-egress-guard-claude"},
            entrance("us"), entrance("fi")]}});
        let decision = json!({"route":"proxy","source":"group","group":"Claude",
            "matchedRule":{"fallback":false}});
        let mut facts = known(
            &SiteHost::parse("claude.ai").unwrap(),
            &config,
            &decision,
            &[
                ("us".into(), "США".into(), Some("US".into())),
                ("fi".into(), "Финляндия".into(), Some("FI".into())),
            ],
            Checks {
                rounds: 99,
                empty: 99,
                servers: [(
                    "fi".to_owned(),
                    Numbers {
                        latency_ms: None,
                        speed_mbps: Some(39.0),
                    },
                )]
                .into(),
                ..Checks::default()
            },
        );
        assert!(facts
            .servers
            .iter()
            .all(|server| server.lane == Lane::Taken));
        (facts.running, facts.automatic) = (true, true);
        facts.active = Some("us".into());
        facts.speed_mbps = speed_of(&json!({"status":"failed","curlStatus":28,"speedMbps":null,
            "downloadedBytes":400_000,"speedTotalMs":8000.0}));
        assert_eq!(facts.speed_mbps, Some(0.4));
        assert_eq!(
            diagnose(&facts)
                .problems
                .iter()
                .map(|problem| problem.code)
                .collect::<Vec<_>>(),
            [
                Trouble::SlowServer,
                Trouble::ChecksTakenOver,
                Trouble::NothingMeasured
            ]
        );
    }

    #[test]
    fn an_unfinished_test_is_a_speed_only_when_its_time_ran_out() {
        let broken = json!({"status":"failed","curlStatus":56,"downloadedBytes":400_000,"speedTotalMs":100.0});
        assert_eq!(speed_of(&broken), None);
        assert_eq!(speed_of(&json!({"status":"budget-limited"})), None);
        assert_eq!(speed_of(&json!({"speedMbps":12.5})), Some(12.5));
    }

    #[test]
    fn a_reply_that_never_came_has_no_code() {
        assert_eq!(
            opened(28, "000 0.000000"),
            Opened {
                code: None,
                exit: 28,
                first_byte_ms: None
            }
        );
        assert_eq!(opened(0, "200 0.4804").first_byte_ms, Some(480));
    }
}

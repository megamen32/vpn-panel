//! What the engine and the system say about themselves right now.
use super::*;

pub(super) fn hosts_status(root: &Path) -> Result<String> {
    let content = text(Path::new("/etc/hosts"))?;
    let begin = bez_platform::policy::hosts::HOSTS_BLOCK_BEGIN;
    let end = bez_platform::policy::hosts::HOSTS_BLOCK_END;
    let block = content
        .split_once(begin)
        .and_then(|(_, tail)| tail.split_once(end).map(|(b, _)| b))
        .unwrap_or("");
    let count = block
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .count();
    let edge = block
        .lines()
        .find_map(|l| {
            l.strip_prefix("# OpenAI/Claude via ")
                .and_then(|v| v.split_whitespace().next())
        })
        .unwrap_or("");
    Ok(format!("BEZ hosts: {count} active address entries; selected edge: {edge}\nBEZ hosts: wildcard artifact frames use SmartDNS (not /etc/hosts)\n{}",
        if root.join("hosts-disabled").exists(){"BEZ hosts: automatic updates disabled\n"}else{""}))
}
pub fn normalize_health(v: &Value) -> Result<Value> {
    let object = v
        .as_object()
        .ok_or("Smart DNS settings must be an object")?;
    let mut defaults =
        json!({"mode":"warn","timeout":12,"attempts":2,"retryDelay":1,"interval":60,"grace":2});
    for (key, value) in object {
        if defaults.get(key).is_none() {
            return Err("unknown Smart DNS health field".into());
        }
        defaults[key] = value.clone();
    }
    let mode = defaults["mode"].as_str().ok_or("invalid health mode")?;
    if !matches!(mode, "off" | "warn" | "strict") {
        return Err("invalid health mode".into());
    }
    for (key, low, high) in [
        ("timeout", 2, 25),
        ("attempts", 1, 3),
        ("retryDelay", 0, 5),
        ("interval", 15, 600),
        ("grace", 0, 10),
    ] {
        let value = defaults[key]
            .as_i64()
            .ok_or("health setting must be an integer")?;
        if !(low..=high).contains(&value) {
            return Err("health setting is out of range".into());
        }
    }
    if mode == "strict"
        && 2 * defaults["timeout"].as_i64().unwrap_or(0)
            * defaults["attempts"].as_i64().unwrap_or(0)
            + defaults["retryDelay"].as_i64().unwrap_or(0)
                * (defaults["attempts"].as_i64().unwrap_or(0) - 1)
            + defaults["grace"].as_i64().unwrap_or(0)
            > 85
    {
        return Err("strict health budget exceeds 85 seconds".into());
    }
    Ok(defaults)
}

pub(super) fn check_json(root: &Path) -> Result<Value> {
    let d = DesktopSnapshot::read(root)?;
    let start = Instant::now();
    let proxy = format!("http://127.0.0.1:{}", d.http_port);
    let response = if d.socks_listening {
        run(
            Path::new("/usr/bin/curl"),
            &[
                "-q",
                "--silent",
                "--show-error",
                "--max-time",
                "8",
                "--proxy",
                &proxy,
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "https://t.me/",
            ],
            None,
            10,
        )
        .ok()
    } else {
        None
    };
    let code = response
        .as_ref()
        .and_then(|r| r.stdout.trim().parse::<u16>().ok());
    let good = response.as_ref().is_some_and(|r| r.status == 0)
        && code.is_some_and(|n| (200..400).contains(&n));
    Ok(
        json!({"ok":good,"checkedAtUnix":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(),
        "checks":[{"id":"telegram","path":"http-proxy","reachable":good,"httpCode":code,
            "classification":if good{"reachable"}else if d.socks_listening{"failed"}else{"proxy-off"},"latencyMs":start.elapsed().as_millis()}]}),
    )
}
pub(super) fn check_traffic(root: &Path) -> Result<String> {
    let d = DesktopSnapshot::read(root)?;
    if !d.socks_listening {
        return Err("local Xray is not running".into());
    }
    let proxy = format!("http://127.0.0.1:{}", d.http_port);
    let r = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--silent",
            "--show-error",
            "--max-time",
            "8",
            "--proxy",
            &proxy,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://t.me/",
        ],
        None,
        10,
    )?;
    if !r.starts_with(['2', '3']) {
        return Err(format!("Telegram traffic check failed: HTTP {r}").into());
    }
    Ok(format!(
        "✓ Telegram: HTTP {r}\nПроверка завершена успешно\n"
    ))
}
pub(super) fn balancer_fallback(config: &Value, group: &str) -> Option<String> {
    config["routing"]["balancers"]
        .as_array()?
        .iter()
        .find(|balancer| balancer["tag"] == group)?["fallbackTag"]
        .as_str()
        .map(str::to_owned)
}
/// BezVPN disables Xray's observer, so a balancer with no override and no pick
/// sends its traffic to the configured fallback. Only a strictly decoded
/// reply with both observations empty proves that the fallback is in use.
pub(super) fn effective_route(
    readback: &str,
    fallback: Option<String>,
) -> Option<(String, &'static str)> {
    autoheal::parse_observation(readback)
        .ok()?
        .effective_tag(None)
        .map(|endpoint| (endpoint, "selected"))
        .or_else(|| fallback.map(|endpoint| (endpoint, "fallback")))
}
/// Identifies the running engine so a restart, which drops every override,
/// can be noticed without waiting for the next scheduled round.
/// The engine's own state record: which file it came from and what it says.
/// A supervisor that died without cleaning up leaves its record behind, so
/// only a record whose engine process still exists describes the engine.
pub(super) fn engine_state(root: &Path) -> Option<(&'static str, Value)> {
    live_engine_state(root, process_alive)
}
pub(super) fn live_engine_state(
    root: &Path,
    alive: impl Fn(u32) -> bool,
) -> Option<(&'static str, Value)> {
    ["native-xray-proxy-state.json", "native-xray-state.json"]
        .into_iter()
        .find_map(|name| {
            serde_json::from_slice(&read_file(&root.join(name), 262_144, false).ok()?)
                .ok()
                .filter(|value: &Value| {
                    value["childPid"]
                        .as_u64()
                        .and_then(|pid| u32::try_from(pid).ok())
                        .is_some_and(&alive)
                })
                .map(|value| (name, value))
        })
}
pub(super) fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::process_running(pid);
    #[cfg(unix)]
    return pid > 1
        && i32::try_from(pid).is_ok_and(|pid| {
            (unsafe { libc::kill(pid, 0) }) == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        });
    #[cfg(not(any(unix, windows)))]
    return pid > 1;
}
pub(super) fn generation_from_state((name, value): &(&str, Value)) -> String {
    format!(
        "{name}:{}:{}:{}",
        value["childPid"], value["startedAtUnixMs"], value["configRevision"]
    )
}
pub fn engine_generation(root: &Path) -> Option<String> {
    engine_state(root).as_ref().map(generation_from_state)
}
/// A fallback read from a configuration describes the running engine only
/// when that engine was started from the same bytes the configuration was
/// parsed from; during a reload the old engine may still answer with the
/// previous configuration's fallback. An engine that records no revision is
/// never trusted with a fallback.
pub(super) fn engine_runs_config(record: Option<&Value>, revision: Option<&str>) -> bool {
    record
        .and_then(|value| value["configRevision"].as_str())
        .is_some_and(|running| revision == Some(running))
}
pub(super) fn active_routes(
    root: &Path,
    config: &Value,
    revision: Option<&str>,
    running: bool,
) -> Vec<Value> {
    if !running {
        return Vec::new();
    }
    let configured = autoheal::configured_groups(config);
    let policy = configuration::merged_site_policy(root).ok();
    let allowed = candidates(config);
    let engine = engine_state(root);
    let generation = engine.as_ref().map(generation_from_state);
    let loaded = engine_runs_config(engine.as_ref().map(|(_, record)| record), revision);
    let groups = configured
        .keys()
        .filter(|tag| {
            !policy.as_ref().is_some_and(|policy| {
                policy.groups.iter().any(|group| {
                    !group.enabled
                        && bez_platform::policy::site_rules::site_group_tag(group) == tag.as_str()
                })
            })
        })
        .take(27)
        .map(|tag| {
            let group = policy.as_ref().and_then(|policy| {
                bez_platform::policy::site_rules::site_group_preferences(policy, tag)
            });
            let role = group
                .map(|group| group.name.clone())
                .unwrap_or_else(|| "Main".into());
            let guard = group.and_then(|g| egress::tcp_guard(config, g).map(|target| (g, target)));
            (tag.clone(), role, guard)
        })
        .collect::<Vec<_>>();
    // Each observed group retains the existing RPC/process deadline. Parallel
    // readback prevents a configurable group count multiplying API latency.
    let evidence = &std::sync::OnceLock::new();
    std::thread::scope(|scope| {
        let jobs = groups
            .into_iter()
            .map(|(tag, role,guard)| {
                let allowed = &allowed;
                let engine = &engine;
                let fallback = loaded.then(|| balancer_fallback(config, &tag)).flatten();
                scope.spawn(move || {
                    let target = guard.map_or(tag.as_str(), |(_,target)| target);
                    let reply = run(
                        &engine_binary(root),
                        &["api", "bi", "--server=127.0.0.1:28111", "--timeout=1", target],
                        None,
                        2,
                    )
                    .ok()
                    .filter(|result| result.status == 0);
                    if let Some((group,guard_tag)) = guard {
                        let choice = reply.and_then(|result| {
                            let data = evidence.get_or_init(|| egress::guard_evidence(root,revision?).ok()).as_ref()?;
                            if data["pid"] != engine.as_ref()?.1["childPid"] { return None; }
                            egress::guard_choice(config,group,guard_tag,data,&result.stdout,egress::now_ms())
                        });
                        return Some(json!({"role":role,"group":tag,"tag":choice.as_ref().map(|c|&c.0),
                            "verified":choice.is_some(),"source":"guard-tcp","country":choice.map(|c|c.1)}));
                    }
                    let endpoint = reply.and_then(|result| effective_route(&result.stdout, fallback))
                    .filter(|(endpoint, _)| allowed.contains(endpoint));
                    let source = endpoint.as_ref().map(|(_, source)| *source);
                    let endpoint = endpoint.map(|(endpoint, _)| endpoint);
                    Some(json!({"role":role,"group":tag,"tag":endpoint,"verified":source==Some("selected"),"source":source}))
                })
            })
            .collect::<Vec<_>>();
        let routes = jobs
            .into_iter()
            .filter_map(|job| job.join().ok().flatten())
            .collect::<Vec<_>>();
        same_engine_routes(routes, loaded && generation == engine_generation(root))
    })
}
pub(super) fn same_engine_routes(routes: Vec<Value>, same_engine: bool) -> Vec<Value> {
    routes
        .into_iter()
        .map(|mut route| {
            if !same_engine {
                route["country"] = Value::Null;
                route["tag"] = Value::Null;
                route["source"] = Value::Null;
                route["verified"] = json!(false);
            }
            route
        })
        .collect()
}
pub fn snapshot() -> Result<Value> {
    snapshot_at(&state_dir()?)
}
pub(super) fn snapshot_at(root: &Path) -> Result<Value> {
    snapshot_base(root).map(|mut value| {
        value["connectionCheck"] = json!(verification::view(root));
        value["connectionEvents"] = progress::journal(root);
        with_transition(value, progress::view(root))
    })
}
/// Adds the running change, so a momentary unknown readback shows its stage.
pub(super) fn with_transition(mut value: Value, transition: Option<Value>) -> Value {
    if let Some(view) = transition {
        if view["active"] == true || view["stage"] == "failed" {
            value["connectionStatus"] = view["statusLabel"].clone();
        }
        value["transition"] = view;
    }
    value
}

/// What only the running system can tell; the rest of the status is shared.
pub(super) struct SystemReading {
    pub(super) running: bool,
    pub(super) connection: &'static str,
    pub(super) proxy_managed: bool,
    pub(super) proxy_error: Option<String>,
    pub(super) network: Value,
    pub(super) smart_dns: Value,
}
pub(super) fn snapshot_base(root: &Path) -> Result<Value> {
    let d = match DesktopSnapshot::read(root) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json!({
                "platform":std::env::consts::OS,
                "running":null,"connection":"unknown","transport":"unknown","connectionStatus":"Требуется установка или восстановление",
                "configuration":{"available":false,"error":error.to_string()},
                "routing":{"mode":"unknown"},"profile":"unknown",
                "endpoint":{"selected":"unknown","active":null,"activeVerified":false,"routes":[],"strategy":"unknown","candidates":[]},
                "proxy":{"http":null,"socks":null},"proxyManaged":null,
                "network":{"available":false,"state":"unknown","services":[],"error":"installed desktop state is unavailable"},
                "smartDns":{"configured":null,"active":null,"running":null,"state":"unknown","scoped":null},
                "telemetry":{"enabled":null},"clientVersion":release_version(),"nativeRuntime":true
            }));
        }
    };
    let reading = system::reading(root, &d)?;
    let (base, config_error) = match base_config(root) {
        Ok(value) => (value, None),
        Err(error) => (json!({}), Some(error.to_string())),
    };
    let (runtime, revision, runtime_error) =
        match revisioned_json(&root.join("config.json"), base.clone()) {
            Ok((value, revision)) => (value, revision, None),
            Err(error) => (json!({}), None, Some(error.to_string())),
        };
    let routes = active_routes(root, &runtime, revision.as_deref(), reading.running);
    let active = routes
        .iter()
        .find(|r| r["role"] == "Main" && r["verified"] == true)
        .and_then(|r| r["tag"].as_str())
        .map(str::to_owned);
    let selected = group_exits::main_endpoint(root, &d.selected_endpoint);
    let groups = group_exits::view(root, &runtime, &d.selected_endpoint, &routes);
    let nodes = route_catalog::candidate_rows(root, &base, candidates(&base));
    let status = connection_label(reading.connection);
    let telemetry = match macos_user_cli::telemetry(root, TelemetryAction::Status) {
        Ok(value) => json!({"enabled":value=="on"}),
        Err(error) => json!({"enabled":null,"error":error.to_string()}),
    };
    Ok(json!({
        "platform":std::env::consts::OS,
        "running":reading.running,"connection":reading.connection,"transport":d.proxy_mode,"connectionStatus":status,
        "configuration":{"available":config_error.is_none()&&runtime_error.is_none(),"error":config_error.or(runtime_error)},
        "routing":{"mode":match d.profile.as_str(){"all"=>"full","ru"=>"except-ru",v=>v}},"profile":d.profile,
        "endpoint":{"selected":selected,"active":active,"activeVerified":active.is_some(),"routes":routes,"groups":groups,
          "strategy":bez_domain::auto_route::endpoint_strategy_name(&selected),"candidates":nodes},
        "proxy":{"http":format!("http://127.0.0.1:{}",d.http_port),"socks":format!("socks5h://127.0.0.1:{}",d.socks_port),
            "readbackAvailable":reading.proxy_error.is_none(),"error":reading.proxy_error},
        "proxyManaged":reading.proxy_managed,"network":reading.network,"smartDns":reading.smart_dns,
        "telemetry":telemetry,"clientVersion":release_version(),"nativeRuntime":true
    }))
}
fn connection_label(connection: &str) -> &'static str {
    match connection {
        "off" => "Выключено",
        "local" => "Локальный прокси",
        "global" => "Системный прокси",
        "smart-dns" => "Smart DNS",
        "vpn" => "VPN",
        _ => "Требуется проверка",
    }
}
/// The two CLI renderers use a single observation of the installed desktop
/// and the same system readback as the page/tray. Marker files are only facts
/// about requested configuration, never the observed connection mode.
fn cli_status_readback(root: &Path) -> Result<(DesktopSnapshot, Value)> {
    let desktop = DesktopSnapshot::read(root)?;
    let reading = system::reading(root, &desktop)?;
    // Only connection facts are rendered here. Do not read route candidates,
    // issue Xray route RPCs or read telemetry to print status.
    let observed = json!({
        "connection": reading.connection,
        "connectionStatus": connection_label(reading.connection),
        "running": reading.running,
        "endpoint": {
            "selected": group_exits::main_endpoint(root, &desktop.selected_endpoint),
            "groups": group_exits::listed(root, &desktop.selected_endpoint),
        },
    });
    Ok((desktop, with_transition(observed, progress::view(root))))
}
fn human_status_document(d: &DesktopSnapshot, observed: &Value) -> String {
    let running = match observed["running"].as_bool() {
        Some(true) => "запущен",
        Some(false) => "выключен",
        None => "не определено",
    };
    format!("BezVPN — текущий статус\nСостояние: {}\nПрофиль: {}\nПодключение: {}\nHTTP/HTTPS: 127.0.0.1:{}\nSOCKS: 127.0.0.1:{}\nРежим системного proxy (Global): {}\nEndpoint: {}\nWeb: http://127.0.0.1:28110\n",running,d.profile,observed["connectionStatus"].as_str().unwrap_or("не определено"),d.http_port,d.socks_port,d.proxy_mode,observed["endpoint"]["selected"].as_str().unwrap_or(&d.selected_endpoint))
}
fn json_status_document(desktop: &DesktopSnapshot, observed: &Value) -> Value {
    json!({
        "schema": "bez.native.status.v1",
        "connection": observed["connection"],
        "connectionStatus": observed["connectionStatus"],
        "running": observed["running"],
        "endpoint": observed["endpoint"],
        "desktop": desktop,
        "health": {
            // Existing v1 field: the raw listener fact is not proof that the
            // owned engine is running or that the system selected Smart DNS.
            "source": "installed-macos-readback",
            "socksListening": desktop.socks_listening
        }
    })
}
pub(super) fn human_status(root: &Path) -> Result<String> {
    let (desktop, observed) = cli_status_readback(root)?;
    Ok(human_status_document(&desktop, &observed))
}
pub(crate) fn json_status(root: &Path) -> Result<Value> {
    let (desktop, observed) = cli_status_readback(root)?;
    Ok(json_status_document(&desktop, &observed))
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn cli_renderers_use_observed_mode_not_listener_or_request_markers() {
        let desktop = DesktopSnapshot {
            profile: "smart".into(),
            selected_endpoint: "auto".into(),
            proxy_mode: "http".into(),
            http_port: 28109,
            socks_port: 28108,
            socks_listening: true,
            smart_dns_configured: false,
            global_proxy_requested: false,
            vpn_configured: false,
        };
        // This is the old JSON projection even if the operating system
        // verifies Smart DNS. It also mistakes any listener for this engine.
        assert_eq!(desktop.observed_connection(), "local");
        for (connection, running, running_label) in [
            ("smart-dns", json!(true), "запущен"),
            ("global", json!(true), "запущен"),
            ("vpn", json!(true), "запущен"),
            ("local", json!(true), "запущен"),
            ("off", json!(false), "выключен"),
            ("unknown", json!(null), "не определено"),
        ] {
            let label = connection_label(connection);
            let observed =
                json!({"connection":connection,"connectionStatus":label,"running":running});
            let machine = json_status_document(&desktop, &observed);
            let human = human_status_document(&desktop, &observed);
            assert_eq!(machine["schema"], "bez.native.status.v1");
            assert_eq!(machine["connection"], connection);
            assert_eq!(machine["connectionStatus"], label);
            assert_eq!(machine["running"], running);
            assert_eq!(machine["desktop"]["selectedEndpoint"], "auto");
            assert_eq!(machine["health"]["socksListening"], true);
            assert!(human.contains(&format!("Подключение: {label}\n")));
            assert!(human.contains(&format!("Состояние: {running_label}\n")));
        }
        let observed = with_transition(
            json!({"connection":"unknown","connectionStatus":connection_label("unknown"),"running":false}),
            Some(json!({"active":true,"stage":"connecting","statusLabel":"Подключение"})),
        );
        let machine = json_status_document(&desktop, &observed);
        assert_eq!(machine["connection"], "unknown");
        assert_eq!(machine["connectionStatus"], "Подключение");
        assert!(human_status_document(&desktop, &observed).contains("Подключение: Подключение\n"));
    }
}

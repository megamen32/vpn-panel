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
/// What confirms that a switched route carries traffic. Telegram alone cannot
/// veto a switch: an exit that answers every other site but not t.me is a
/// working exit, so a second neutral witness is accepted as well.
pub(super) const TRAFFIC_WITNESSES: [(&str, &str); 2] = [
    ("Telegram", "https://t.me/"),
    ("HTTP", "http://cp.cloudflare.com/generate_204"),
];
pub(super) fn check_traffic(root: &Path) -> Result<String> {
    let d = DesktopSnapshot::read(root)?;
    if !d.socks_listening {
        return Err("local Xray is not running".into());
    }
    let proxy = format!("http://127.0.0.1:{}", d.http_port);
    let mut failures = Vec::new();
    for (label, url) in TRAFFIC_WITNESSES {
        let probe = checked(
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
                url,
            ],
            None,
            10,
        );
        match probe {
            Ok(code) if code.starts_with(['2', '3']) => {
                return Ok(format!(
                    "✓ {label}: HTTP {code}\nПроверка завершена успешно\n"
                ));
            }
            Ok(code) => failures.push(format!("{label} traffic check failed: HTTP {code}")),
            Err(error) => failures.push(format!("{label}: {error}")),
        }
    }
    Err(failures.join("; ").into())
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
            let role = policy
                .as_ref()
                .and_then(|policy| {
                    bez_platform::policy::site_rules::site_group_preferences(policy, tag)
                })
                .map(|group| group.name.clone())
                .unwrap_or_else(|| "Main".into());
            (tag.clone(), role)
        })
        .collect::<Vec<_>>();
    // Each observed group retains the existing RPC/process deadline. Parallel
    // readback prevents a configurable group count multiplying API latency.
    std::thread::scope(|scope| {
        let jobs = groups
            .into_iter()
            .map(|(tag, role)| {
                let allowed = &allowed;
                let fallback = loaded.then(|| balancer_fallback(config, &tag)).flatten();
                scope.spawn(move || {
                    let endpoint = run(
                        &engine_binary(root),
                        &["api", "bi", "--server=127.0.0.1:28111", "--timeout=1", &tag],
                        None,
                        2,
                    )
                    .ok()
                    .filter(|result| result.status == 0)
                    .and_then(|result| {
                        effective_route(&result.stdout, fallback)
                    })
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
        // A fallback speaks for the engine checked before the readback; if
        // another engine answered meanwhile, it may not be that engine's.
        same_engine_routes(routes, generation == engine_generation(root))
    })
}
pub(super) fn same_engine_routes(routes: Vec<Value>, same_engine: bool) -> Vec<Value> {
    routes
        .into_iter()
        .map(|mut route| {
            if !same_engine && route["source"] == "fallback" {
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
        .find(|r| r["role"] == "Main")
        .and_then(|r| r["tag"].as_str())
        .map(str::to_owned);
    let nodes = route_catalog::candidate_rows(root, &base, candidates(&base));
    let status = match reading.connection {
        "off" => "Выключено",
        "local" => "Локальный прокси",
        "global" => "Системный прокси",
        "smart-dns" => "Smart DNS",
        "vpn" => "VPN",
        _ => "Требуется проверка",
    };
    let telemetry = match macos_user_cli::telemetry(root, TelemetryAction::Status) {
        Ok(value) => json!({"enabled":value=="on"}),
        Err(error) => json!({"enabled":null,"error":error.to_string()}),
    };
    Ok(json!({
        "platform":std::env::consts::OS,
        "running":reading.running,"connection":reading.connection,"transport":d.proxy_mode,"connectionStatus":status,
        "configuration":{"available":config_error.is_none()&&runtime_error.is_none(),"error":config_error.or(runtime_error)},
        "routing":{"mode":match d.profile.as_str(){"all"=>"full","ru"=>"except-ru",v=>v}},"profile":d.profile,
        "endpoint":{"selected":d.selected_endpoint,"active":active,"activeVerified":active.is_some(),"routes":routes,
          "strategy":bez_domain::auto_route::endpoint_strategy_name(&d.selected_endpoint),"candidates":nodes},
        "proxy":{"http":format!("http://127.0.0.1:{}",d.http_port),"socks":format!("socks5h://127.0.0.1:{}",d.socks_port),
            "readbackAvailable":reading.proxy_error.is_none(),"error":reading.proxy_error},
        "proxyManaged":reading.proxy_managed,"network":reading.network,"smartDns":reading.smart_dns,
        "telemetry":telemetry,"clientVersion":release_version(),"nativeRuntime":true
    }))
}
pub(super) fn human_status(root: &Path) -> Result<String> {
    let s = snapshot()?;
    let d = DesktopSnapshot::read(root)?;
    Ok(format!("BezVPN — текущий статус\nСостояние: {}\nПрофиль: {}\nПодключение: {}\nHTTP/HTTPS: 127.0.0.1:{}\nSOCKS: 127.0.0.1:{}\nРежим системного proxy (Global): {}\nEndpoint: {}\nWeb: http://127.0.0.1:28110\n",if d.socks_listening{"запущен"}else{"выключен"},d.profile,s["connectionStatus"].as_str().unwrap_or("не определено"),d.http_port,d.socks_port,d.proxy_mode,d.selected_endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A local stand-in for the running engine: it answers a plain HTTP
    /// request with 204 and resets every HTTPS CONNECT, which is exactly what
    /// an exit that works for everything except Telegram looks like.
    fn engine(https_resets: bool) -> (PathBuf, TcpListener) {
        let socks = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = proxy.local_addr().unwrap().port();
        let root = std::env::temp_dir().join(format!(
            "bez-traffic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("state"), "mode=smart\n").unwrap();
        fs::write(root.join("endpoint"), "us-hysteria2\n").unwrap();
        fs::write(root.join("proxy-mode"), "mode=socks\n").unwrap();
        fs::write(
            root.join("ports"),
            format!("socks={socks_port}\nhttp={http_port}\n"),
        )
        .unwrap();
        std::thread::spawn(move || {
            for stream in proxy.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buffer = [0u8; 2048];
                let read = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                if request.starts_with("CONNECT") {
                    if https_resets {
                        drop(stream);
                        continue;
                    }
                    let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    let _ = stream.flush();
                    continue;
                }
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.flush();
            }
        });
        (root, socks)
    }

    #[test]
    fn a_route_that_cannot_reach_telegram_still_confirms_through_a_neutral_witness() {
        let (root, _socks) = engine(true);
        let result = check_traffic(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(
            result.is_ok(),
            "a working route was refused because t.me failed: {result:?}"
        );
    }
}

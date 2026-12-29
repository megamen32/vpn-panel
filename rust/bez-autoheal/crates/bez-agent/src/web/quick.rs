//! Explicit user-initiated connection verification and guarded recovery.
use super::{desktop_state, native_failure, operations, ContentType, StatusCode, WebResponse};
use bez_domain::State;
use bez_platform::policy::improvement;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;

const SITE: &str = "https://chatgpt.com/cdn-cgi/trace";

fn current() -> Result<Value, String> {
    let root = crate::native_cli::state_dir().map_err(|error| error.to_string())?;
    let before = std::fs::read(root.join("config.json")).map_err(|error| error.to_string())?;
    let mut snapshot = crate::native_cli::snapshot().map_err(|error| error.to_string())?;
    snapshot["network"] = super::current_network_context();
    let after = std::fs::read(root.join("config.json")).map_err(|error| error.to_string())?;
    if before != after {
        return Err("Настройки изменились во время чтения".into());
    }
    snapshot["quickRevision"] = json!(bez_platform::runtime_update::hash_bytes(&after));
    snapshot["quickPerService"] = json!(root.join("service-smart-dns").exists());
    Ok(snapshot)
}
async fn live() -> Result<Value, WebResponse> {
    match tokio::task::spawn_blocking(current).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(native_failure("quick_setup_unavailable", &error)),
        Err(_) => Err(native_failure(
            "quick_setup_unavailable",
            "Не удалось прочитать подключение",
        )),
    }
}
fn context(snapshot: &Value) -> Value {
    // A group riding its configured fallback is where traffic goes, not a
    // selection anyone made, so it is no evidence that Quick Setup owns it.
    let mut routes=snapshot["endpoint"]["routes"].as_array().into_iter().flatten()
        .filter(|row| row["source"] != "fallback").map(|row|{
        json!({"group":row.get("group").or(row.get("balancer")),"tag":row["tag"],"role":row["role"]})
    }).collect::<Vec<_>>();
    routes.sort_by_key(Value::to_string);
    json!({"connection":snapshot["connection"],"transport":snapshot["transport"],
        "profile":snapshot["routing"]["mode"],"selection":snapshot["endpoint"]["selected"],
        "strategy":snapshot["endpoint"]["strategy"],"revision":snapshot["quickRevision"],
        "active":routes,"perService":snapshot["quickPerService"],"proxyDiagnostics":snapshot["proxyDiagnostics"],
        "networkKey":snapshot["network"]["key"],"networkPath":snapshot["network"]["path"]})
}
fn same_scope(a: &Value, b: &Value) -> bool {
    let mut a = context(a);
    let mut b = context(b);
    for value in [&mut a, &mut b] {
        if let Some(fields) = value.as_object_mut() {
            fields.remove("connection");
            fields.remove("transport");
            fields.remove("proxyDiagnostics");
        }
    }
    a == b
}

fn owns_recovery(previous: &Value, observed: &Value, receipt: &Value) -> bool {
    let mut before = context(previous);
    let mut after = context(observed);
    let old = before
        .as_object_mut()
        .and_then(|object| object.remove("active"))
        .unwrap_or(Value::Null);
    let new = after
        .as_object_mut()
        .and_then(|object| object.remove("active"))
        .unwrap_or(Value::Null);
    if before != after {
        return false;
    }
    let (Some(old), Some(new)) = (old.as_array(), new.as_array()) else {
        return false;
    };
    if old.len() != new.len() {
        return false;
    }
    new.iter().all(|route| {
        let Some(prior) = old
            .iter()
            .find(|prior| prior["group"] == route["group"] && prior["role"] == route["role"])
        else {
            return false;
        };
        if prior["tag"] == route["tag"] {
            return true;
        }
        let Some(group) = route["group"].as_str() else {
            return false;
        };
        let decision = &receipt["decisions"][group];
        receipt["changedGroups"]
            .as_u64()
            .is_some_and(|count| count > 0)
            && decision["status"] == "confirmed"
            && decision["active"] == route["tag"]
            && decision["candidate"] == route["tag"]
    })
}
async fn command(
    arguments: Vec<String>,
    expected: Value,
    consent: Option<String>,
) -> Result<(), WebResponse> {
    let output = tokio::task::spawn_blocking(move || {
        crate::native_cli::execute_guarded(&arguments, || {
            if consent
                .as_ref()
                .is_some_and(|key| !super::support::still_active(key))
            {
                return false;
            }
            current().is_ok_and(|observed| context(&observed) == expected)
        })
    })
    .await;
    match output {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(native_failure("quick_setup_changed", &error.to_string())),
        Err(_) => Err(native_failure(
            "quick_setup_failed",
            "Операция подключения не завершена",
        )),
    }
}
fn port(snapshot: &Value, key: &str) -> Option<u16> {
    snapshot["proxy"][key].as_str().and_then(|value| {
        let address = value.split_once("://").map_or(value, |(_, tail)| tail);
        address
            .strip_prefix("127.0.0.1:")
            .and_then(|number| number.parse().ok())
            .filter(|port| *port != 0)
    })
}
#[derive(Clone, Copy)]
enum PathKind {
    Direct,
    Http(u16),
    Socks(u16),
}
fn http_probe(url: &str, codes: &[u16], path: PathKind) -> Value {
    if !url.starts_with("https://") || url.len() > 2048 || url.chars().any(char::is_whitespace) {
        return json!({"state":"error","httpCode":null,"detail":"Не удалось определить контрольный адрес"});
    }
    let mut args = vec![
        "-q".to_owned(),
        "--silent".into(),
        "--connect-timeout".into(),
        "3".into(),
        "--max-time".into(),
        "6".into(),
        "--max-filesize".into(),
        "1048576".into(),
        "--output".into(),
        "/dev/null".into(),
        "--proto".into(),
        "=https".into(),
        "--write-out".into(),
        "%{http_code} %{time_total}".into(),
    ];
    match path {
        PathKind::Direct => args.extend(["--noproxy".into(), "*".into()]),
        PathKind::Http(port) => args.extend([
            "--noproxy".into(),
            "".into(),
            "--proxy".into(),
            format!("http://127.0.0.1:{port}"),
        ]),
        PathKind::Socks(port) => args.extend([
            "--noproxy".into(),
            "".into(),
            "--socks5-hostname".into(),
            format!("127.0.0.1:{port}"),
        ]),
    }
    args.extend(["--url".into(), url.into()]);
    let argv = args.iter().map(String::as_str).collect::<Vec<_>>();
    let result = crate::native_cli::run(Path::new("/usr/bin/curl"), &argv, None, 8);
    let response = match result {
        Ok(value) => value,
        Err(_) => {
            return json!({"state":"error","httpCode":null,"detail":"Контрольный адрес не ответил"})
        }
    };
    let fields = response.stdout.split_whitespace().collect::<Vec<_>>();
    let code = fields
        .first()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value));
    let latency = fields
        .get(1)
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|seconds| (seconds * 1000.0).round() as u64);
    let ok = response.status == 0 && code.is_some_and(|code| codes.contains(&code));
    json!({"state":if ok{"ok"}else if code.is_some_and(|code|!codes.contains(&code)){"limited"}else{"error"},
        "httpCode":code,"totalMs":latency,"curlStatus":response.status,
        "detail":if ok{"Контрольный адрес ответил"}else{"Ожидаемый ответ не подтверждён"}})
}
fn codes(value: &Value) -> Vec<u16> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_u64().and_then(|code| u16::try_from(code).ok()))
        .filter(|code| (100..=599).contains(code))
        .collect()
}
fn group_latency(latency: &Value, configured: &Value) -> (f64, bool) {
    let limit = configured
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(1500.0);
    let allowed = latency
        .as_f64()
        .is_some_and(|value| value.is_finite() && value >= 0.0 && value <= limit);
    (limit, allowed)
}
fn group_probe(plan: Value) -> Value {
    let group = plan["group"].clone();
    let active = plan["active"].clone();
    let Some(port) = plan["proxyPort"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .filter(|_| plan["error"].is_null() && active.is_string())
    else {
        return json!({"group":group,"endpoint":active,"state":"error","latencyMs":null,"fast":false,"error":plan["error"]});
    };
    let reach = http_probe(
        plan["reachUrl"].as_str().unwrap_or(""),
        &codes(&plan["reachCodes"]),
        PathKind::Socks(port),
    );
    let service = plan["checkUrl"]
        .as_str()
        .filter(|url| Some(*url) != plan["reachUrl"].as_str())
        .map(|url| http_probe(url, &codes(&plan["checkCodes"]), PathKind::Socks(port)));
    let site = plan["siteUrl"]
        .as_str()
        .map(|url| http_probe(url, &codes(&plan["siteCodes"]), PathKind::Socks(port)));
    let ok = reach["state"] == "ok"
        && service
            .iter()
            .chain(&site)
            .all(|value| value["state"] == "ok");
    let latency = service.as_ref().unwrap_or(&reach)["totalMs"].clone();
    let (limit, within_limit) = group_latency(&latency, &plan["maxLatencyMs"]);
    json!({"group":group,"endpoint":active,"state":if ok{"ok"}else{"error"},"latencyMs":latency,
        "limitMs":limit,"fast":ok&&within_limit,
        "reach":reach,"service":service,"site":site})
}
fn groups_good(probe: &Value) -> bool {
    probe["groups"]
        .as_array()
        .is_some_and(|groups| !groups.is_empty() && groups.iter().all(|row| row["state"] == "ok"))
}
fn good(probe: &Value) -> bool {
    probe["contextChanged"] != true
        && probe["proxyConflict"] != true
        && probe["smartDnsProof"]
            .as_bool()
            .unwrap_or(probe["path"]["state"] == "ok")
        && groups_good(probe)
}
fn fast(probe: &Value) -> bool {
    good(probe)
        && probe["path"]["state"] == "ok"
        && probe["path"]["totalMs"]
            .as_u64()
            .is_some_and(|value| value < 1500)
        && probe["groups"]
            .as_array()
            .is_some_and(|groups| groups.iter().all(|row| row["fast"] == true))
}
fn isolated(probe: &Value) -> bool {
    probe["contextChanged"] != true
        && probe["proxyConflict"] != true
        && probe["systemPathVerified"] == true
        && probe["smartDnsActive"] == true
        && probe["smartDnsProof"] != true
        && probe["path"]["state"] == "error"
        && probe["path"]["httpCode"].is_null()
        && groups_good(probe)
        && probe["socks"]["state"] == "ok"
        && probe["upstream"]["state"] == "ok"
}
async fn probe(snapshot: &Value) -> Result<Value, WebResponse> {
    let initial = context(snapshot);
    let plan = match tokio::task::spawn_blocking(crate::native_cli::quick_group_probe_plan).await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            return Err(native_failure(
                "quick_probe_unavailable",
                &error.to_string(),
            ))
        }
        Err(_) => {
            return Err(native_failure(
                "quick_probe_unavailable",
                "Проверка групп не завершена",
            ))
        }
    };
    let changed = plan["contextChanged"] == true
        || plan["configRevision"] != snapshot["quickRevision"]
        || plan["network"]["key"] != snapshot["network"]["key"]
        || plan["network"]["path"] != snapshot["network"]["path"];
    if changed {
        return Ok(json!({"contextChanged":true,"groups":[],"path":{"state":"skipped"}}));
    }
    let mut tasks = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(4));
    for row in plan["checks"].as_array().into_iter().flatten() {
        let row = row.clone();
        let limit = Arc::clone(&limit);
        tasks.spawn(async move {
            let _permit = limit.acquire_owned().await.expect("quick probe semaphore");
            tokio::task::spawn_blocking(move || group_probe(row)).await
        });
    }
    let mut result = json!({"groups":[],"contextChanged":false,"proxyConflict":snapshot["proxyDiagnostics"]["conflict"],
        "path":{"state":"skipped","httpCode":null},"systemPathVerified":false});
    if snapshot["connection"] == "smart-dns" {
        // A comparison with one website cannot establish or disprove tunnel ownership.
        let proof = (cfg!(target_os = "macos") && snapshot["quickPerService"] != true).then(|| {
            tokio::task::spawn_blocking(|| {
                crate::native_cli::execute(&["smart-dns-health".into(), "verify".into()]).is_ok()
            })
        });
        let response = super::details::connection_compare().await;
        if let Some(proof) = proof {
            result["smartDnsProof"] = json!(proof.await.unwrap_or(false));
        }
        if response.status != StatusCode::Ok {
            return Err(response);
        }
        let report = serde_json::from_str::<Value>(&response.body).unwrap_or(Value::Null);
        result["smartDnsActive"] = report["smartDnsActive"].clone();
        for row in report["rows"].as_array().into_iter().flatten() {
            match row["id"].as_str() {
                Some("smart_dns") => result["path"] = row.clone(),
                Some("socks") => result["socks"] = row.clone(),
                Some("upstream") => result["upstream"] = row.clone(),
                _ => {}
            }
        }
        let route = tokio::task::spawn_blocking(|| {
            crate::native_cli::execute(&["route-check".into(), "chatgpt.com".into()])
        })
        .await;
        if let Ok(Ok(output)) = route {
            if let Ok(route) = serde_json::from_str::<Value>(&output) {
                result["systemPathVerified"] = json!(
                    route["route"] == "proxy"
                        && plan["checks"].as_array().is_some_and(|checks| {
                            checks.iter().any(|row| {
                                route["target"] == row["group"] || route["target"] == row["active"]
                            })
                        })
                );
            }
        }
    } else {
        let path = match snapshot["connection"].as_str() {
            Some("local") => port(snapshot, "socks").map(PathKind::Socks),
            Some("global") => match snapshot["transport"].as_str() {
                Some("socks") => port(snapshot, "socks").map(PathKind::Socks),
                Some("http") => port(snapshot, "http").map(PathKind::Http),
                _ => None,
            },
            // On Android this program is outside its own tunnel.
            Some("vpn") if cfg!(target_os = "android") => {
                port(snapshot, "socks").map(PathKind::Socks)
            }
            Some("vpn") => Some(PathKind::Direct),
            _ => None,
        };
        if let Some(path) = path {
            result["path"] = tokio::task::spawn_blocking(move || http_probe(SITE, &[200], path))
                .await
                .unwrap_or_else(|_| json!({"state":"error","httpCode":null}));
        }
    }
    let mut groups = Vec::new();
    while let Some(row) = tasks.join_next().await {
        match row {
            Ok(Ok(row)) => groups.push(row),
            _ => groups
                .push(json!({"state":"error","fast":false,"error":"Проверка группы не завершена"})),
        }
    }
    result["groups"] = json!(groups);
    let after = live().await?;
    result["contextChanged"] = json!(context(&after) != initial);
    Ok(result)
}
fn reply(value: Value) -> WebResponse {
    WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string())
}

fn start_command(macos: bool, available: impl Fn(&str) -> bool) -> Vec<String> {
    let mode = if macos {
        bez_platform::policy::connection_check::preferred_mode(true, available)
    } else if available("global") {
        "global"
    } else {
        // A phone has no proxy settings for all applications.
        "vpn"
    };
    vec!["connection".into(), mode.into(), "--unverified".into()]
}

#[test]
fn mac_on_web_uses_smart_dns() {
    assert_eq!(
        start_command(true, |_| true),
        ["connection", "smart-dns", "--unverified"]
    );
    assert_eq!(
        start_command(false, |_| true),
        ["connection", "global", "--unverified"]
    );
    assert_eq!(
        start_command(false, |mode| mode != "global"),
        ["connection", "vpn", "--unverified"]
    );
}

fn active_route(snapshot: &Value, group: &str) -> Option<String> {
    snapshot["endpoint"]["routes"]
        .as_array()?
        .iter()
        .find(|row| row.get("group").or(row.get("balancer")) == Some(&json!(group)))
        .and_then(|row| row["tag"].as_str())
        .map(str::to_owned)
}
fn shown_name(snapshot: &Value, id: &str) -> String {
    let label = snapshot["endpoint"]["candidates"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["id"] == id)
        .and_then(|row| row["label"].as_str());
    bez_platform::policy::server_name::server_name(id, label)
}
/// One look at every server. A background round may be under way; the person
/// who asked for the best server waits for it instead of getting a refusal.
async fn measured_round(
    state: &Arc<RwLock<State>>,
    csrf_token: &str,
    wait: bool,
) -> Result<Value, WebResponse> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let response = loop {
        let response = operations::diagnostic_round(
            "/internal/manual-repair",
            &json!({}),
            Arc::clone(state),
            csrf_token,
        )
        .await;
        let busy = response.status == StatusCode::Conflict;
        if !(busy && wait && tokio::time::Instant::now() < deadline) {
            break response;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    };
    if response.status != StatusCode::Ok {
        return Err(response);
    }
    serde_json::from_str::<Value>(&response.body)
        .map(|result| result["run"].clone())
        .map_err(|_| {
            native_failure(
                "quick_setup_failed",
                "Не удалось прочитать результаты проверки",
            )
        })
}

pub(super) async fn run(
    state: Arc<RwLock<State>>,
    csrf_token: &str,
    consent: Option<String>,
    improve: bool,
) -> WebResponse {
    let guard = match super::NATIVE_ACTION_LOCK.try_lock() {
        Ok(value) => value,
        Err(_) => return WebResponse::new(
            StatusCode::Conflict,
            ContentType::Json,
            "{\"code\":\"operation_busy\",\"error\":\"Другая операция BezVPN ещё выполняется\"}",
        ),
    };
    let before = match live().await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let mut current = before.clone();
    let mut started = false;
    let mut transport_changed = false;
    let mut owned_context = None;
    if before["running"] != true {
        if before["connection"] != "off" || before["smartDns"]["configured"] == true {
            return reply(
                json!({"outcome":"limited","message":"Сначала проверьте оставшиеся настройки подключения macOS","checks":[],"state":before}),
            );
        }
        let refused = crate::native_cli::refused_modes();
        if let Err(response) = command(
            start_command(cfg!(target_os = "macos"), |mode| {
                !refused.contains_key(mode)
            }),
            context(&before),
            consent.clone(),
        )
        .await
        {
            return response;
        }
        started = true;
        current = match live().await {
            Ok(value) => value,
            Err(response) => return response,
        };
        owned_context = Some(context(&current));
    }
    let mut checks = Vec::new();
    let mut error = None;
    for _ in 0..2 {
        match probe(&current).await {
            Ok(value) => {
                let finished = fast(&value) || value["contextChanged"] == true;
                checks.push(value);
                if finished {
                    break;
                }
            }
            Err(response) => {
                error = Some(response);
                break;
            }
        }
    }
    let mut restored = false;
    if error.is_none()
        && checks.len() == 2
        && checks.iter().all(isolated)
        && current["connection"] == "smart-dns"
        && current["quickPerService"] != true
        && current["network"]["key"]
            .as_str()
            .is_some_and(|key| key != "unknown")
        && current["network"]["path"]
            .as_str()
            .is_some_and(|path| !path.is_empty())
    {
        let old = current.clone();
        match command(
            vec!["connection".into(), "socks".into(), "--unverified".into()],
            context(&old),
            consent.clone(),
        )
        .await
        {
            Ok(()) => {
                current = match live().await {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let own = context(&current);
                let owns_mode = same_scope(&old, &current)
                    && current["connection"] == "global"
                    && current["transport"] == "socks";
                if owns_mode {
                    match probe(&current).await {
                        Ok(value) => checks.push(value),
                        Err(response) => error = Some(response),
                    }
                    transport_changed = error.is_none() && checks.last().is_some_and(good);
                }
                if !owns_mode {
                    checks.push(
                        json!({"contextChanged":true,"groups":[],"path":{"state":"skipped"}}),
                    );
                } else if !transport_changed {
                    restored = command(
                        vec![
                            "connection".into(),
                            "smart-dns".into(),
                            "--unverified".into(),
                        ],
                        own,
                        None,
                    )
                    .await
                    .is_ok();
                    current = match live().await {
                        Ok(value) => value,
                        Err(response) => return response,
                    };
                } else {
                    owned_context = Some(context(&current));
                }
            }
            Err(response) => error = Some(response),
        }
    }
    // A comparison of servers takes minutes. It must not keep the person from
    // switching BezVPN off; every change below checks its own context.
    let improve = improve && !started && !transport_changed;
    let _guard = (!improve).then_some(guard);
    let mut recovery = Value::Null;
    let mut moves = Vec::new();
    let selected = current["endpoint"]["selected"].as_str().unwrap_or("");
    let automatic = matches!(
        selected,
        "auto" | "auto-leastping" | "auto-maxspeed" | "auto-balanced"
    );
    if error.is_none()
        && automatic
        && checks
            .last()
            .is_some_and(|probe| (improve || !fast(probe)) && probe["contextChanged"] != true)
    {
        for done in 1.. {
            let recovery_baseline = current.clone();
            let mut round = match measured_round(&state, csrf_token, improve).await {
                Ok(round) => round,
                Err(response) => {
                    error = Some(response);
                    break;
                }
            };
            round["askMemory"] = json!(improve && done == 1);
            recovery = match operations::recover(round, consent.clone()).await {
                Ok(value) => value,
                Err(response) => {
                    error = Some(response);
                    break;
                }
            };
            super::scheduler::record(recovery.clone());
            current = match live().await {
                Ok(value) => value,
                Err(response) => return response,
            };
            if !owns_recovery(&recovery_baseline, &current, &recovery) {
                checks.push(json!({"contextChanged":true,"groups":[],"path":{"state":"skipped"}}));
                break;
            }
            if started {
                owned_context = Some(context(&current));
            }
            moves.extend(improvement::moves(
                &recovery,
                |group| active_route(&recovery_baseline, group),
                |id| shown_name(&current, id),
            ));
            if improve && improvement::another_round(&recovery, done, !moves.is_empty()) {
                continue;
            }
            match probe(&current).await {
                Ok(value) => checks.push(value),
                Err(response) => error = Some(response),
            }
            break;
        }
    }
    let connected = error.is_none() && checks.last().is_some_and(good);
    let verified = connected
        && checks.last().is_some_and(fast)
        && (recovery.is_null()
            || matches!(recovery["status"].as_str(), Some("healthy" | "repaired"))
            || improve && recovery["status"] == "limited");
    if started && !connected {
        if let Some(expected) = owned_context {
            restored = command(vec!["connection".into(), "off".into()], expected, None)
                .await
                .is_ok();
        }
    }
    let changed = checks
        .last()
        .is_some_and(|value| value["contextChanged"] == true);
    let repaired = started
        || transport_changed
        || !moves.is_empty()
        || recovery["changedGroups"]
            .as_u64()
            .is_some_and(|value| value > 0);
    let outcome = if changed {
        "changed"
    } else if verified {
        if repaired {
            "repaired"
        } else {
            "healthy"
        }
    } else {
        "limited"
    };
    let improved = (improve && connected).then(|| {
        let slow = if checks.last().is_some_and(fast) {
            ""
        } else {
            " Сайты открываются, но медленно."
        };
        improvement::verdict(automatic, &recovery, &moves) + slow
    });
    let detail = if changed {
        "Во время проверки изменились сеть или настройки. Проверьте ещё раз."
    } else if let Some(improved) = &improved {
        improved
    } else if verified && transport_changed {
        "Связь восстановлена: Smart DNS не отвечал, поэтому включён системный прокси."
    } else if verified && started {
        "BezVPN включён и проверен."
    } else if verified && current["connection"] == "local" {
        "Прокси для программ работает, но браузер идёт мимо BezVPN."
    } else if verified {
        "Проверено: сайты через VPN открываются."
    } else if restored {
        "Не получилось, вернули всё как было."
    } else if connected
        && checks
            .last()
            .is_some_and(|probe| probe["path"]["state"] != "ok")
    {
        "Smart DNS работает, но контрольный сайт не ответил."
    } else if connected {
        "Сайты открываются, но медленно."
    } else {
        "Часть проверок не прошла. Подробности в расширенных настройках."
    };
    let error_detail = error
        .as_ref()
        .and_then(|response| serde_json::from_str::<Value>(&response.body).ok())
        .map(|value| value["error"].clone());
    reply(
        json!({"ok":verified,"outcome":outcome,"message":detail,"checks":checks,"auto":recovery,
        "transportChanged":transport_changed,"restored":restored,"errorDetail":error_detail,
        "state":desktop_state(state,csrf_token).await.ok()}),
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn quick_group_latency_uses_configured_float_threshold_inclusively() {
        assert_eq!(
            group_latency(&json!(2000.0), &json!(2000.0)),
            (2000.0, true)
        );
        assert_eq!(group_latency(&json!(2000), &json!(2000)), (2000.0, true));
        assert!(!group_latency(&json!(2000.1), &json!(2000.0)).1);
        assert!(!group_latency(&Value::Null, &json!(2000.0)).1);
    }
    use super::*;
    #[test]
    fn mac_on_quick_requires_tunnel_evidence_and_keeps_a_proven_path() {
        let mut probe =
            json!({"path":{"state":"ok"},"groups":[{"state":"ok"}],"smartDnsProof":false});
        assert!(!good(&probe));
        probe["path"]["state"] = json!("error");
        probe["smartDnsProof"] = json!(true);
        assert!(good(&probe));
        probe["contextChanged"] = json!(true);
        assert!(!good(&probe));
    }

    #[test]
    fn fallback_requires_two_complete_scoped_observations_and_no_http_denial() {
        let mut probe = json!({"contextChanged":false,"systemPathVerified":true,"smartDnsActive":true,
            "path":{"state":"error","httpCode":null},"socks":{"state":"ok"},"upstream":{"state":"ok"},
            "groups":[{"state":"ok","fast":true}]});
        assert!(isolated(&probe));
        probe["smartDnsProof"] = json!(true);
        assert!(!isolated(&probe));
        probe["smartDnsProof"] = json!(false);
        probe["path"]["httpCode"] = json!(403);
        assert!(!isolated(&probe));
        probe["path"]["httpCode"] = Value::Null;
        probe["systemPathVerified"] = json!(false);
        assert!(!isolated(&probe));
        probe["systemPathVerified"] = json!(true);
        probe["groups"] = json!([]);
        assert!(!isolated(&probe));
        probe["groups"] = json!([{"state":"error"}]);
        assert!(!isolated(&probe));
    }
    #[test]
    fn quick_health_requires_current_path_groups_and_stable_context() {
        let mut probe =
            json!({"path":{"state":"ok","totalMs":20},"groups":[{"state":"ok","fast":true}]});
        assert!(good(&probe));
        assert!(fast(&probe));
        probe["contextChanged"] = json!(true);
        assert!(!good(&probe));
        probe["contextChanged"] = json!(false);
        probe["proxyConflict"] = json!(true);
        assert!(!good(&probe));
        probe["proxyConflict"] = json!(false);
        probe["groups"][0]["fast"] = json!(false);
        assert!(good(&probe));
        assert!(!fast(&probe));
    }
    #[test]
    fn mutation_guard_includes_active_routes_configuration_and_physical_network() {
        let mut before = json!({"connection":"smart-dns","transport":"smart-dns","routing":{"mode":"smart"},
            "endpoint":{"selected":"auto","strategy":"leastping","routes":[{"group":"main","tag":"a"}]},
            "network":{"key":"net-a","path":"en0"},"quickRevision":"config-a"});
        let mut after = before.clone();
        after["connection"] = json!("global");
        after["transport"] = json!("socks");
        assert!(same_scope(&before, &after));
        assert_ne!(context(&before), context(&after));
        after["endpoint"]["routes"][0]["tag"] = json!("b");
        assert!(!same_scope(&before, &after));
        after = before.clone();
        after["quickRevision"] = json!("config-b");
        assert_ne!(context(&before), context(&after));
        before["network"]["key"] = json!("net-b");
        assert!(!same_scope(&before, &after));
    }
    #[test]
    fn rollback_never_adopts_an_unowned_route_change() {
        let before = json!({"connection":"global","transport":"socks","quickRevision":"a","endpoint":{"routes":[{"group":"main","tag":"old"}]}});
        let mut after = before.clone();
        after["endpoint"]["routes"][0]["tag"] = json!("new");
        assert!(!owns_recovery(
            &before,
            &after,
            &json!({"status":"healthy","changedGroups":0})
        ));
        let receipt = json!({"changedGroups":1,"decisions":{"main":{"status":"confirmed","active":"new","candidate":"new"}}});
        assert!(owns_recovery(&before, &after, &receipt));
        after["quickRevision"] = json!("foreign");
        assert!(!owns_recovery(&before, &after, &receipt));
    }
    #[test]
    fn a_selection_lost_to_its_fallback_is_not_owned() {
        let before = json!({"connection":"global","transport":"socks","quickRevision":"a",
            "endpoint":{"routes":[{"group":"main","tag":"de","source":"selected"}]}});
        let mut after = before.clone();
        after["endpoint"]["routes"][0]["source"] = json!("fallback");
        assert!(!same_scope(&before, &after));
        assert!(!owns_recovery(
            &before,
            &after,
            &json!({"status":"healthy","changedGroups":0})
        ));
    }
}

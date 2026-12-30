//! Compatibility projections for the existing advanced dashboard.
use super::{operations, ContentType, StatusCode, WebResponse};
use bez_platform::policy::exit_country as country;
use bez_platform::ui::desktop_status;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

fn reply(value: Value) -> WebResponse {
    WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string())
}
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn array(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}
fn config() -> Value {
    crate::native_cli::state_dir()
        .ok()
        .and_then(|root| operations::read_json(&root.join("config.json")).ok())
        .unwrap_or_else(|| json!({}))
}
fn base_config() -> Value {
    crate::native_cli::state_dir()
        .ok()
        .and_then(|_| crate::native_cli::base_configuration().ok())
        .unwrap_or_else(config)
}
fn country_model(base: &Value, profile: &str, manual: bool) -> Value {
    let input = country::ExitPolicyInput {
        outbounds: serde_json::from_value(base["outbounds"].clone()).unwrap_or_default(),
        balancers: serde_json::from_value(base["routing"]["balancers"].clone()).unwrap_or_default(),
        rules: array(&base["routing"]["rules"])
            .iter()
            .map(|rule| country::ExitRoutingRuleInput {
                balancer_tag: rule["balancerTag"].as_str().map(str::to_owned),
                inbound_tag: rule.get("inboundTag").map(|_| "scoped".into()),
            })
            .collect(),
    };
    let root = crate::native_cli::state_dir().ok();
    let settings = root
        .as_ref()
        .and_then(|root| operations::read_json(&root.join("exit-country.json")).ok())
        .and_then(|value| serde_json::from_value::<country::ExitCountrySettings>(value).ok())
        .unwrap_or_default();
    // Compatibility fields for a cached pre-group dashboard. Preferences are
    // projected from the ordinary group, never from a second policy engine.
    let policy =
        crate::native_cli::effective_site_policy().unwrap_or_else(|_| json!({"groups":[]}));
    let group = array(&policy["groups"])
        .into_iter()
        .find(|group| group["routingTag"] == "bez-ai-us");
    let ai = group
        .as_ref()
        .map(|group| {
            json!({
                "country": group["country"],
                "maxLatencyMs": group["maxLatencyMs"].as_f64().unwrap_or(60_000.0),
                "minSpeedMbps": group["minSpeedMbps"].as_f64().unwrap_or(0.0),
            })
        })
        .unwrap_or_else(|| json!({"country":"auto","maxLatencyMs":60_000,"minSpeedMbps":0}));
    let ai_available = group
        .as_ref()
        .is_some_and(|group| group["enabled"] != false);
    let available = country::main_country_options(&input)
        .keys()
        .map(|cc| json!({"code":cc,"label":cc.label()}))
        .collect::<Vec<_>>();
    json!({"profile":profile,"manual":manual,"main":country::stored_main_country(&settings,profile),
        "available":available,"aiAvailable":ai_available,"ai":ai})
}
pub(super) fn status(mut snapshot: Value) -> Value {
    super::add_main_status(&mut snapshot);
    let config = config();
    let base = base_config();
    let policy =
        crate::native_cli::effective_site_policy().unwrap_or_else(|_| json!({"groups":[]}));
    let recommended =
        json!({"groups":crate::native_cli::historical_site_groups().unwrap_or_else(|_| json!([]))});
    let proxy_configured =
        crate::native_cli::state_dir().is_ok_and(|root| root.join("proxy-state").exists());
    let desktop_status::LegacyStatusView { mut state, manual } =
        desktop_status::legacy_status_view(desktop_status::LegacyStatusInput {
            state: snapshot,
            config: &config,
            base: &base,
            policy: &policy,
            recommended: &recommended,
            proxy_configured,
        });
    let profile = state["profile"].as_str().unwrap_or("unknown").to_owned();
    state["exitCountry"] = country_model(&base, &profile, manual);
    state["routingRevision"] = json!(bez_platform::runtime_update::hash_bytes(
        config.to_string().as_bytes()
    ));
    let root = crate::native_cli::state_dir().ok();
    state["smartDns"]["perService"] = json!(root
        .as_ref()
        .is_some_and(|root| root.join("service-smart-dns").exists()));
    let vpn = crate::native_cli::vpn_status();
    state["vpn"] = vpn_projection(
        vpn.as_ref().ok(),
        crate::native_cli::vpn_installed(),
        // Only the Mac has two carriers of the tunnel to choose from.
        cfg!(target_os = "macos")
            && crate::native_cli::native_runner().is_ok_and(|runner| runner.is_file()),
    );
    let offer = json!(crate::native_cli::vpn_offer());
    for name in ["killSwitch", "setup", "setupHere"] {
        state["vpn"][name] = offer[name].clone();
    }
    state["routeHistory"] = history_view(&state["network"], &config);
    state
}
fn vpn_projection(
    vpn: Option<&crate::native_cli::VpnStatus>,
    installed: bool,
    native_available: bool,
) -> Value {
    use crate::native_cli::VpnStatus;
    let running = vpn.and_then(VpnStatus::running);
    let (backend, interface, state) = match vpn {
        Some(VpnStatus::NativeXray { interface }) => {
            (Some("xray"), Some(interface.as_str()), "running")
        }
        Some(VpnStatus::SingBox) => (Some("sing-box"), None, "running"),
        Some(VpnStatus::Configured) => (None, None, "configured"),
        Some(VpnStatus::Disabled) => (None, None, "off"),
        Some(VpnStatus::Unavailable) => (None, None, "unavailable"),
        None => (None, None, "unknown"),
    };
    json!({"running":running,"installed":installed||running==Some(true),
        "backend":backend,"nativeAvailable":native_available,"interface":interface,
        "state":state,"readbackAvailable":running.is_some()})
}
fn query(target: &str) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for pair in target
        .split_once('?')
        .map_or("", |(_, q)| q)
        .split('&')
        .filter(|v| !v.is_empty())
    {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        fn decode(value: &str) -> Result<String, String> {
            let mut out = Vec::new();
            let mut bytes = value.bytes();
            while let Some(b) = bytes.next() {
                match b {
                    b'+' => out.push(b' '),
                    b'%' => {
                        let a = bytes
                            .next()
                            .and_then(|b| (b as char).to_digit(16))
                            .ok_or("invalid query")?;
                        let b = bytes
                            .next()
                            .and_then(|b| (b as char).to_digit(16))
                            .ok_or("invalid query")?;
                        out.push((a * 16 + b) as u8);
                    }
                    _ => out.push(b),
                }
            }
            String::from_utf8(out).map_err(|_| "invalid query".into())
        }
        let key = decode(key)?;
        let value = decode(value)?;
        if values.insert(key, value).is_some() {
            return Err("duplicate query field".into());
        }
    }
    Ok(values)
}
fn stamp(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite()).or_else(|| {
        value
            .as_str()
            .and_then(super::support::timestamp)
            .map(|n| n as f64)
    })
}
fn run_stamp(run: &Value) -> Option<f64> {
    run["finishedAtUnixMs"]
        .as_f64()
        .map(|n| n / 1000.0)
        .or_else(|| stamp(&run["finishedAt"]))
        .or_else(|| stamp(&run["startedAt"]))
}
fn sample_stamp(row: &Value, run: &Value) -> Option<f64> {
    row["checkedAtUnixMs"]
        .as_f64()
        .map(|n| n / 1000.0)
        .or_else(|| stamp(&row["checkedAt"]))
        .or_else(|| run_stamp(run))
}
fn successful(row: &Value) -> bool {
    row["reachable"].as_bool().or(row["ok"].as_bool()) == Some(true)
}
fn completed(run: &Value) -> bool {
    !array(&run["results"]).is_empty()
        && run["error"].is_null()
        && run["networkChanged"] != true
        && run["contextChanged"] != true
}
fn network(run: &Value) -> Value {
    let mut value = run["network"].clone();
    if !value.is_object() {
        value = json!({});
    }
    if value["key"].as_str().is_none() {
        value["key"] = json!("unknown");
    }
    if value["label"].as_str().is_none() {
        value["label"] = json!("Сеть не определена");
    }
    value
}
fn daily_summary(day: &Value, key: &str) -> Option<Value> {
    if key != "all" {
        return day["networks"].get(key).filter(|v| v.is_object()).cloned();
    }
    if day["routes"]
        .as_object()
        .is_some_and(|routes| !routes.is_empty())
    {
        return Some(day.clone());
    }
    let mut result = json!({"runs":day["runs"],"failedRuns":day["failedRuns"],"routes":{}});
    for network in day["networks"]
        .as_object()
        .into_iter()
        .flat_map(|v| v.values())
    {
        for (group, routes) in network["routes"].as_object().into_iter().flatten() {
            if !result["routes"][group].is_object() {
                result["routes"][group] = json!({});
            }
            for (tag, source) in routes.as_object().into_iter().flatten() {
                if !result["routes"][group][tag].is_object() {
                    result["routes"][group][tag] =
                        json!({"samples":0,"succeeded":0,"latencyMs":[0.0,0],"speedMbps":[0.0,0]});
                }
                let target = &mut result["routes"][group][tag];
                for field in ["samples", "succeeded"] {
                    target[field] = json!(
                        target[field].as_u64().unwrap_or(0) + source[field].as_u64().unwrap_or(0)
                    );
                }
                for field in ["latencyMs", "speedMbps"] {
                    target[field] = json!([
                        target[field][0].as_f64().unwrap_or(0.0)
                            + source[field][0].as_f64().unwrap_or(0.0),
                        target[field][1].as_u64().unwrap_or(0)
                            + source[field][1].as_u64().unwrap_or(0)
                    ]);
                }
            }
        }
    }
    Some(result)
}
fn archived_rows(summary: &Value) -> Vec<Value> {
    let mut rows = Vec::new();
    for (group, routes) in summary["routes"].as_object().into_iter().flatten() {
        for (tag, row) in routes.as_object().into_iter().flatten() {
            let average = |field: &str| {
                row[field][1]
                    .as_f64()
                    .filter(|n| *n > 0.0)
                    .and_then(|n| row[field][0].as_f64().map(|total| total / n))
            };
            rows.push(json!({"group":group,"endpoint":tag,"samples":row["samples"],"succeeded":row["succeeded"],"latencyMs":average("latencyMs"),"speedMbps":average("speedMbps")}));
        }
    }
    rows
}

fn run_summary(run: &Value) -> Value {
    let rows = array(&run["results"]);
    let speed = rows
        .iter()
        .filter(|row| row["speedMbps"].is_number())
        .count();
    let total = rows
        .iter()
        .filter(|r| r["speedMbps"].is_number() || r["speedProbeStatus"].is_string())
        .count();
    let attempted = rows
        .iter()
        .filter(|r| {
            r["speedMbps"].is_number()
                || matches!(
                    r["speedProbeStatus"].as_str(),
                    Some("failed" | "superseded")
                )
        })
        .count();
    json!({"id":run["id"],"source":run["source"],"startedAt":run["startedAt"],"finishedAt":run["finishedAt"],"completed":completed(run),
        "speedCount":speed,"speedTotal":total,"speedAttempted":attempted,"network":network(run)})
}

pub(super) fn diagnostics(target: &str) -> WebResponse {
    let q = match query(target) {
        Ok(q) => q,
        Err(_) => return super::action_error_response("invalid_value"),
    };
    let current = super::current_network_context();
    let filter = q.get("network").map(String::as_str).unwrap_or("all");
    let key = if filter == "current" {
        current["key"].as_str().unwrap_or("unknown")
    } else {
        filter
    };
    let requested = q.get("run").map(String::as_str).unwrap_or("");
    let history = match operations::diagnostic_history(requested, key) {
        Ok(value) => value,
        Err(error) => return super::native_failure("history_unavailable", &error),
    };
    let runs = array(&history["runs"])
        .into_iter()
        .filter(|run| key == "all" || key != "unknown" && network(run)["key"] == key)
        .collect::<Vec<_>>();
    let selected = runs
        .iter()
        .find(|run| {
            if requested == "latest-speed" {
                completed(run)
                    && array(&run["results"])
                        .iter()
                        .any(|row| row["speedMbps"].is_number())
            } else if requested.is_empty() {
                completed(run)
            } else {
                run["id"] == requested
            }
        })
        .cloned()
        .unwrap_or(Value::Null);
    let mut days = history["daily"]
        .as_object()
        .into_iter()
        .flat_map(|days| days.iter())
        .filter(|(_, value)| daily_summary(value, key).is_some())
        .map(|(day, _)| day.clone())
        .collect::<Vec<_>>();
    days.sort_by(|a, b| b.cmp(a));
    let day = requested.strip_prefix("day:");
    let summary = day
        .and_then(|day| history["daily"].get(day))
        .and_then(|value| daily_summary(value, key));
    let selected_id = if summary.is_some() {
        json!(requested)
    } else {
        selected["id"].clone()
    };
    let day_view = summary
        .as_ref()
        .map(|value| json!({"date":day,"runs":value["runs"],"failedRuns":value["failedRuns"]}));
    let result_rows = summary
        .as_ref()
        .map(archived_rows)
        .unwrap_or_else(|| array(&selected["results"]));
    let snapshot_warning = selected["id"].as_str().and_then(|_| {
        decision_warning(
            current["key"]
                .as_str()
                .is_some_and(|key| key != "unknown" && selected["network"]["key"] == key),
            run_stamp(&selected),
            now(),
        )
    });
    let summaries = runs.iter().map(run_summary).collect::<Vec<_>>();
    let mut networks = BTreeMap::new();
    for run in array(&history["runs"]) {
        let n = network(&run);
        if let Some(key) = n["key"].as_str().filter(|key| *key != "unknown") {
            networks.insert(key.to_owned(), n);
        }
    }
    for day in history["daily"]
        .as_object()
        .into_iter()
        .flat_map(|days| days.values())
    {
        for (key, scope) in day["networks"].as_object().into_iter().flatten() {
            if key != "unknown" && !networks.contains_key(key) {
                let mut n = scope["network"].clone();
                if !n.is_object() {
                    n = json!({"label":"Сохранённая сеть"});
                }
                n["key"] = json!(key);
                networks.insert(key.clone(), n);
            }
        }
    }
    let mut measurements = Map::new();
    for run in runs.iter().rev().filter(|run| {
        completed(run)
            && current["key"]
                .as_str()
                .is_some_and(|key| key != "unknown" && run["network"]["key"] == key)
    }) {
        for row in array(&run["results"]) {
            if let Some(tag) = row["endpoint"].as_str() {
                measurements.insert(tag.into(), row);
            }
        }
    }
    let progress = operations::diagnostic_progress();
    let schedule = super::scheduler::check_schedule();
    reply(
        json!({"running":operations::diagnostics_running(),"queued":false,"source":progress["source"],
        "startedAt":progress["startedAt"],"phase":progress["phase"],"done":progress["done"],"total":progress["total"],
        "runs":summaries,"archivedRuns":history["archivedRuns"],"days":days,"nextCheckAt":schedule["nextCheckAt"],"checkSchedule":schedule,"network":current,"networks":networks.values().collect::<Vec<_>>(),
        "selectedNetwork":filter,"selected":selected_id,"day":day_view,"finishedAt":selected["finishedAt"],
        "checkWarning":snapshot_warning,"results":result_rows,"endpointMeasurements":measurements,"error":selected["error"],"historyImport":history["historyImport"]}),
    )
}
fn groups(config: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let nodes = array(&config["outbounds"])
        .into_iter()
        .filter(|row| bez_domain::is_server_protocol(row["protocol"].as_str()))
        .filter_map(|row| row["tag"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    array(&config["routing"]["balancers"])
        .into_iter()
        .filter_map(|row| {
            let tag = row["tag"].as_str()?.to_owned();
            let prefixes = array(&row["selector"]);
            let members = nodes
                .iter()
                .filter(|node| {
                    prefixes.iter().any(|prefix| {
                        prefix
                            .as_str()
                            .is_some_and(|prefix| node.starts_with(prefix))
                    })
                })
                .cloned()
                .collect();
            Some((tag, members))
        })
        .collect()
}
fn percentile(mut values: Vec<f64>, fraction: f64) -> Option<f64> {
    values.retain(|v| v.is_finite() && *v >= 0.0);
    values.sort_by(f64::total_cmp);
    if values.is_empty() {
        return None;
    }
    let position = (values.len() - 1) as f64 * fraction;
    let low = position.floor() as usize;
    let high = position.ceil() as usize;
    Some(values[low] + (values[high] - values[low]) * (position - low as f64))
}
use bez_platform::policy::choice_status::{check_fresh, decision_warning};

fn metric(values: &[(f64, f64)], current: f64, speed: bool) -> Value {
    let samples = values.iter().map(|(_, value)| *value).collect::<Vec<_>>();
    let latest = values
        .iter()
        .filter(|(_, v)| v.is_finite() && *v >= 0.0)
        .max_by(|a, b| a.0.total_cmp(&b.0));
    let measured = latest.map(|v| v.0);
    let median = percentile(samples.clone(), 0.5);
    let tail = percentile(samples, if speed { 0.25 } else { 0.9 });
    json!({"median":median,"tail":tail,"score":median,"latest":latest.map(|v| v.1),"fresh":measured.is_some_and(|at|check_fresh(at,current)),
        "ready":values.len()>=3,"lastMeasuredAt":measured,"samples":values.len()})
}
/// What the automatic choice is doing, for every group of sites.
fn choices<'a>(
    runtime: &Value,
    decisions: &Value,
    groups: impl Iterator<Item = &'a String>,
) -> Value {
    use bez_platform::policy::choice_status::{choice_status, Facts};
    let desktop = crate::native_cli::state_dir()
        .ok()
        .and_then(|root| bez_platform::adapters::macos_live::DesktopSnapshot::read(&root).ok());
    let state = &runtime["state"];
    let facts = Facts {
        running: desktop.as_ref().is_some_and(|value| value.socks_listening),
        automatic: desktop
            .as_ref()
            .is_some_and(|value| value.selected_endpoint.starts_with("auto")),
        enabled: runtime["enabled"] == true,
        measuring: runtime["running"] == true,
        round: state["status"].as_str(),
        round_detail: state["error"].as_str().or(state["detail"].as_str()),
        decision: None,
    };
    groups
        .map(|group| {
            let shown = choice_status(&Facts {
                decision: decisions[group]["status"].as_str(),
                ..facts
            });
            (group.clone(), json!(shown))
        })
        .collect::<Map<_, _>>()
        .into()
}
/// Whether it was made with the present settings, its time and its row.
type Sample = (bool, f64, Value);
/// Measurements of the present settings, or, until they appear, those made
/// before the settings changed. An old number with its time says more than an
/// empty chart.
fn current_or_earlier(rows: Vec<Sample>) -> (Vec<(f64, Value)>, bool) {
    let current = rows.iter().any(|(current, _, _)| *current);
    let rows = rows
        .into_iter()
        .filter(|(of_current, _, _)| *of_current || !current)
        .map(|(_, at, row)| (at, row))
        .collect();
    (rows, !current)
}
fn history_view(network: &Value, config: &Value) -> Value {
    let history = match operations::recent_history() {
        Ok(history) => history,
        Err(error) => {
            return json!({"network":network,"ranking":{},"decisions":{},
            "historyAvailable":false,"historyError":error,"rankingSource":"unavailable"})
        }
    };
    let current = now();
    let key = network["key"].as_str().unwrap_or("unknown");
    let configured = groups(config);
    let revision = operations::config_revision();
    let mut observed: BTreeMap<(String, String), Vec<Sample>> = BTreeMap::new();
    if key != "unknown" {
        for run in array(&history["runs"])
            .iter()
            .filter(|run| completed(run) && run["network"]["key"] == key)
        {
            let of_current = revision
                .as_ref()
                .is_some_and(|revision| run["configRevision"] == *revision);
            for row in array(&run["results"]) {
                let Some(tag) = row["endpoint"].as_str() else {
                    continue;
                };
                let Some(at) =
                    sample_stamp(&row, run).filter(|at| *at <= current && current - *at <= 86400.0)
                else {
                    continue;
                };
                for (group, members) in &configured {
                    if members.contains(tag)
                        && row["group"].as_str().is_none_or(|value| value == group)
                    {
                        observed
                            .entry((group.clone(), tag.into()))
                            .or_default()
                            .push((of_current, at, row.clone()));
                    }
                }
            }
        }
    }
    let mut ranking = Map::new();
    for ((group, tag), rows) in observed {
        let (rows, earlier) = current_or_earlier(rows);
        let ping = rows
            .iter()
            .filter(|(_, r)| successful(r))
            .filter_map(|(at, r)| r["latencyMs"].as_f64().map(|v| (*at, v)))
            .collect::<Vec<_>>();
        let speed = rows
            .iter()
            .filter(|(_, r)| successful(r))
            .filter_map(|(at, r)| r["speedMbps"].as_f64().map(|v| (*at, v)))
            .collect::<Vec<_>>();
        let last = rows
            .iter()
            .max_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(at, row)| {
                json!({
                    "at":at, "fresh":check_fresh(*at,current),
                    "reachable":row["reachable"].as_bool().or(row["ok"].as_bool()),
                    "probeFailures":row["probeFailures"],"error":row["error"].as_str()
                })
            });
        let weight = |at: f64| 2_f64.powf(-(current - at) / 3600.0);
        let total: f64 = rows
            .iter()
            .filter(|(_, r)| r["reachable"].is_boolean() || r["ok"].is_boolean())
            .map(|(at, _)| weight(*at))
            .sum();
        let succeeded: f64 = rows
            .iter()
            .filter(|(_, r)| successful(r))
            .map(|(at, _)| weight(*at))
            .sum();
        ranking.entry(group).or_insert_with(|| json!({}))[&tag] = json!({"endpoint":tag,"lastCheck":last,"ping":metric(&ping,current,false),"speed":metric(&speed,current,true),
            "reliability":if total>0.0{Some(succeeded/total)}else{None},"samples":rows.len(),"earlierSettings":earlier});
    }
    let runtime = super::scheduler::payload();
    let state = &runtime["state"];
    let same_network = key != "unknown" && state["network"]["key"] == key;
    let warning = (!state["lastCheck"].is_null() || state["decisions"].is_object())
        .then(|| decision_warning(same_network, stamp(&state["lastCheck"]), current))
        .flatten();
    let decisions = if same_network && warning.is_none() {
        let mut decisions = state["decisions"].clone();
        crate::native_cli::group_exits::current(&mut decisions);
        if let Some(groups) = decisions.as_object_mut() {
            for (group, decision) in groups {
                let failures = state["checks"].as_array().into_iter().flatten()
                    .filter(|row| row["group"].as_str() == Some(group.as_str())
                        && row["probeFailures"].as_array().is_some_and(|items| !items.is_empty()))
                    .map(|row| json!({"endpoint":row["endpoint"],"probeFailures":row["probeFailures"]}))
                    .collect::<Vec<_>>();
                decision["failedChecks"] = json!(failures);
            }
        }
        decisions
    } else {
        json!({})
    };
    let choices = choices(&runtime, &decisions, configured.keys());
    json!({"network":network,"historyAvailable":true,"historyImport":history["historyImport"],"ranking":ranking,"rankingSource":if key=="unknown"{"unknown-network"}else{"history"},
        "decisions":decisions,"choices":choices,
        "decisionWarning":warning,"decisionAt":state["lastCheck"],"decisionSource":"history","autoEnabled":runtime["enabled"],
        "autoChecking":runtime["running"],"autoStrategy":null,"probePlan":null,"activity24h":null})
}
/// The connection as the person had it, whichever server carried it.
fn connection(history: &Value, group: &str, from: f64, to: f64) -> Value {
    use bez_platform::policy::connection_history::{story, Round, Seen};
    let mut rounds = array(&history["runs"])
        .iter()
        .filter(|run| completed(run))
        .filter_map(|run| {
            let decision = &run["autoResult"]["decisions"][group];
            let number = |row: &Value, key: &str| {
                row[key]
                    .as_f64()
                    .filter(|value| value.is_finite() && *value >= 0.0)
            };
            Some(Round {
                at: run_stamp(run)?,
                network: run["network"]["key"].as_str().unwrap_or("").into(),
                active: decision["active"].as_str().map(str::to_owned),
                switched: decision["status"] == "confirmed",
                seen: array(&run["results"])
                    .iter()
                    .filter(|row| row["group"].as_str().is_none_or(|value| value == group))
                    .filter_map(|row| {
                        Some(Seen {
                            at: sample_stamp(row, run).filter(|at| *at >= from && *at <= to)?,
                            server: row["endpoint"].as_str()?.to_owned(),
                            reachable: successful(row),
                            latency_ms: number(row, "latencyMs"),
                            speed_mbps: number(row, "speedMbps"),
                        })
                    })
                    .collect(),
            })
        })
        .collect::<Vec<_>>();
    rounds.sort_by(|a, b| a.at.total_cmp(&b.at));
    let told = story(&rounds);
    let values = |read: fn(&Seen) -> Option<f64>| {
        told.points
            .iter()
            .filter(|seen| seen.reachable)
            .filter_map(|seen| Some(json!([seen.at, read(seen)?, seen.server])))
            .collect::<Vec<_>>()
    };
    let reach = told
        .points
        .iter()
        .map(|seen| json!([seen.at, seen.reachable, seen.server]))
        .collect::<Vec<_>>();
    let changes = told
        .changes
        .iter()
        .filter(|change| change.at >= from && change.at <= to)
        .map(|change| json!({"at":change.at,"from":change.from,"to":change.to,"why":change.why}))
        .collect::<Vec<_>>();
    json!({"group":group,"from":from,"to":to,"ping":values(|seen|seen.latency_ms),
        "speed":values(|seen|seen.speed_mbps),"reach":reach,"changes":changes})
}
pub(super) fn trend(target: &str) -> WebResponse {
    let q = match query(target) {
        Ok(value) => value,
        Err(_) => return super::action_error_response("invalid_value"),
    };
    let key = q.get("network").map(String::as_str).unwrap_or("unknown");
    let group = q.get("group").map(String::as_str).unwrap_or("");
    let whole = !q.contains_key("route");
    let tag = q.get("route").map(String::as_str).unwrap_or("");
    let hours = q.get("hours").map(String::as_str).unwrap_or("6");
    if !matches!(hours, "6" | "24") || key.len() > 128 || group.len() > 128 || tag.len() > 128 {
        return super::action_error_response("invalid_value");
    }
    let current = now();
    let from = current - if hours == "24" { 86400.0 } else { 21600.0 };
    let history = match operations::history_since(from as u64) {
        Ok(value) => value,
        Err(error) => return super::native_failure("history_unavailable", &error),
    };
    if whole {
        return reply(connection(&history, group, from, current));
    }
    let revision = operations::config_revision();
    let mut ping = Vec::new();
    let mut speed = Vec::new();
    let mut reach = Vec::new();
    let mut found = Vec::new();
    if key != "unknown" {
        for run in array(&history["runs"])
            .iter()
            .filter(|run| completed(run) && run["network"]["key"] == key)
        {
            let of_current = revision
                .as_ref()
                .is_some_and(|revision| run["configRevision"] == *revision);
            for row in array(&run["results"]).iter().filter(|row| {
                row["endpoint"] == tag && row["group"].as_str().is_none_or(|value| value == group)
            }) {
                if let Some(at) = sample_stamp(row, run).filter(|at| *at >= from && *at <= current)
                {
                    found.push((of_current, at, row.clone()));
                }
            }
        }
    }
    let (rows, earlier) = current_or_earlier(found);
    for (at, row) in &rows {
        reach.push(json!([at, successful(row)]));
        let value = |key: &str| row[key].as_f64().filter(|v| v.is_finite() && *v >= 0.0);
        if successful(row) {
            ping.extend(value("latencyMs").map(|value| json!([at, value])));
            speed.extend(value("speedMbps").map(|value| json!([at, value])));
        }
    }
    for values in [&mut ping, &mut speed, &mut reach] {
        values.sort_by(|a, b| {
            a[0].as_f64()
                .unwrap_or(0.0)
                .total_cmp(&b[0].as_f64().unwrap_or(0.0))
        });
    }
    reply(
        json!({"networkKey":key,"group":group,"endpoint":tag,"from":from,"to":current,"ping":ping,"speed":speed,"reach":reach,
            "earlierSettings":earlier&&!rows.is_empty()}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    // Protects: the charts of the main page follow the server that was in use.
    #[test]
    fn the_connection_is_told_from_the_saved_rounds() {
        let round = |at: u64, active: &str, status: &str, rows: Value| {
            json!({"finishedAtUnixMs":at*1000,"finishedAt":"2026-12-25T00:00:00Z","error":null,
                "network":{"key":"home"},"results":rows,
                "autoResult":{"decisions":{"main":{"active":active,"status":status}}}})
        };
        let row = |at: u64, server: &str, latency: Option<u32>| {
            json!({"group":"main","endpoint":server,"reachable":latency.is_some(),
                "latencyMs":latency,"speedMbps":null,"checkedAtUnixMs":at*1000})
        };
        // The newest round is saved first.
        let history = json!({"runs":[
            round(200, "b", "confirmed", json!([row(200, "a", None), row(200, "b", Some(40))])),
            round(100, "a", "stable", json!([row(100, "a", Some(90)), row(100, "b", Some(50))])),
        ]});
        let told = connection(&history, "main", 50.0, 300.0);
        assert_eq!(
            told["ping"],
            json!([[100.0, 90.0, "a"], [200.0, 40.0, "b"]])
        );
        assert_eq!(
            told["reach"],
            json!([[100.0, true, "a"], [200.0, false, "a"], [200.0, true, "b"]])
        );
        assert_eq!(
            told["changes"][0]["why"],
            "прежний сервер перестал отвечать"
        );
        assert_eq!(told["changes"][0]["from"], "a");
        assert_eq!(
            connection(&history, "other", 50.0, 300.0)["reach"],
            json!([])
        );
    }
    #[test]
    fn earlier_measurements_show_only_until_new_ones_appear() {
        let old = (false, 1.0, json!("old"));
        let new = (true, 2.0, json!("new"));
        assert_eq!(
            current_or_earlier(vec![old.clone(), new]),
            (vec![(2.0, json!("new"))], false)
        );
        assert_eq!(
            current_or_earlier(vec![old]),
            (vec![(1.0, json!("old"))], true)
        );
    }
    #[test]
    fn group_metadata_preserves_names_for_disabled_and_removed_presets_without_live_balancers() {
        let recommended = json!({"groups":[
            {"id":"bez-ai-us","routingTag":"bez-ai-us","name":"AI","strategy":"maxspeed"},
            {"id":"telegram","routingTag":"bez-telegram","name":"Telegram","strategy":"leastping"}
        ]});
        let policy = json!({"groups":[
            {"id":"bez-ai-us","routingTag":"bez-ai-us","name":"Работа","strategy":"leastping","enabled":false},
            {"id":"abcdef123456","name":"Видео","strategy":"maxspeed"}
        ]});
        let view = desktop_status::legacy_status_view(desktop_status::LegacyStatusInput {
            state: json!({}),
            config: &Value::Null,
            base: &Value::Null,
            policy: &policy,
            recommended: &recommended,
            proxy_configured: false,
        });
        let names = &view.state["siteGroupNames"];
        let strategies = &view.state["siteGroupStrategies"];
        let enabled = &view.state["siteGroupEnabled"];
        assert_eq!(names["bez-ai-us"], "Работа");
        assert_eq!(names["bez-telegram"], "Telegram");
        assert_eq!(names["bez-user-abcdef123456"], "Видео");
        assert_eq!(strategies["bez-ai-us"], "leastping");
        assert_eq!(enabled["bez-ai-us"], false);
        assert_eq!(enabled["bez-telegram"], false);
        assert_eq!(enabled["bez-user-abcdef123456"], true);
        assert!(names.get("bez-de").is_none());
    }

    #[test]
    fn vpn_projection_reports_active_native_vpn_from_the_actual_cli_contract() {
        let observed = crate::native_cli::VpnStatus::NativeXray {
            interface: "utun12".into(),
        };
        assert_eq!(
            format!("VPN tunnel: {observed}\n"),
            "VPN tunnel: enabled (native Xray, utun12)\n"
        );
        let value = vpn_projection(Some(&observed), true, true);
        assert_eq!(value["running"], true);
        assert_eq!(value["backend"], "xray");
        assert_eq!(value["interface"], "utun12");
        assert_eq!(value["nativeAvailable"], true);
    }
    #[test]
    fn vpn_projection_reports_active_fallback_vpn_from_the_actual_cli_contract() {
        let observed = crate::native_cli::VpnStatus::SingBox;
        assert_eq!(
            format!("VPN tunnel: {observed}\n"),
            "VPN tunnel: enabled (sing-box)\n"
        );
        let value = vpn_projection(Some(&observed), true, true);
        assert_eq!(value["running"], true);
        assert_eq!(value["backend"], "sing-box");
        assert_eq!(value["interface"], Value::Null);
    }
    #[test]
    fn vpn_projection_preserves_unknown_instead_of_reporting_disabled() {
        use crate::native_cli::VpnStatus;
        for observed in [None, Some(&VpnStatus::Unavailable)] {
            let value = vpn_projection(observed, true, true);
            assert_eq!(value["running"], Value::Null);
            assert_eq!(value["readbackAvailable"], false);
            assert_eq!(value["backend"], Value::Null);
            assert_eq!(value["interface"], Value::Null);
            assert!(matches!(
                value["state"].as_str(),
                Some("unknown" | "unavailable")
            ));
        }
        for observed in [VpnStatus::Configured, VpnStatus::Disabled] {
            let value = vpn_projection(Some(&observed), true, false);
            assert_eq!(value["running"], false);
            assert_eq!(value["readbackAvailable"], true);
            assert_eq!(value["nativeAvailable"], false);
        }
    }
    #[test]
    fn query_and_metrics_reject_ambiguous_or_missing_observations() {
        assert_eq!(
            query("/api/x?network=a%20b&route=x").unwrap()["network"],
            "a b"
        );
        assert!(query("/api/x?route=a&route=b").is_err());
        assert!(query("/api/x?route=%GG").is_err());
        assert_eq!(percentile(vec![], 0.5), None);
        assert_eq!(percentile(vec![10.0, 30.0], 0.5), Some(20.0));
        let ping = metric(&[(99.0, 12.345), (1.0, 90.0)], 100.0, false);
        assert_eq!(ping["latest"], 12.345);
        assert_eq!(ping["median"], 51.1725);
        assert_eq!(metric(&[], 100.0, true)["median"], Value::Null);
        assert_eq!(metric(&[(1.0, 5.0)], 2000.0, true)["fresh"], false);
    }
}

#[test]
fn warm_speed_summary_counts_failed_and_skipped_separately() {
    let r = run_summary(&json!({"source":"background","results":[
        {"speedMbps":2.5,"speedProbeStatus":"measured"},
        {"speedProbeStatus":"failed"},{"speedProbeStatus":"budget-limited"},{"reachable":false}]}));
    assert_eq!(r["speedCount"], 1);
    assert_eq!(r["speedAttempted"], 2);
    assert_eq!(r["speedTotal"], 3);
}
